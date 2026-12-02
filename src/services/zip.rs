//! Zip archive creation and extraction operating over `laravel::storage::Disk` with Zip Slip
//! and decompression-bomb safeguards (ADR-006, ADR-008).

use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};
use std::sync::Arc;

use laravel::storage::Disk;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::acl::{AclEvaluator, AclService};
use crate::config::ConfigRepository;
use crate::error::{FileManagerError, FmResult};
use crate::path::{
    is_hidden, new_path, normalize_non_empty_path, normalize_optional_path, path_parts,
    resolve_unzip_target_folder, sanitize_filename, slugify_filename, validate_extension,
};
use crate::store::FileMetadataStore;
use crate::types::{UnzipData, ZipData, ZipElements};

use super::transfer::{build_file_record, collect_directory_tree};

/// Pure-Rust zip archive service operating across any `laravel::storage::Disk`.
#[derive(Clone)]
pub struct ZipService {
    config: Arc<dyn ConfigRepository>,
    acl: Arc<AclService>,
    metadata: Arc<dyn FileMetadataStore>,
}

impl ZipService {
    /// Creates a new [`ZipService`] enforcing configuration policies and ACL rules.
    #[must_use]
    pub fn new(
        config: Arc<dyn ConfigRepository>,
        acl: Arc<AclService>,
        metadata: Arc<dyn FileMetadataStore>,
    ) -> Self {
        Self {
            config,
            acl,
            metadata,
        }
    }

    /// Creates a `.zip` archive in `(disk, base_path)` containing `elements`.
    pub async fn create_archive(
        &self,
        disk_name: &str,
        disk: &Disk,
        base_path: Option<&str>,
        name: &str,
        elements: &ZipElements,
        user_id: Option<&str>,
    ) -> FmResult<ZipData> {
        let clean_disk = disk_name.trim();
        let evaluator = self.acl.evaluator(user_id).await?;
        let show_hidden = self.config.hidden_files();
        let store_metadata = self.config.store_metadata();
        let max_zip_bytes = self.config.max_zip_bytes();
        let max_zip_entries = self.config.max_zip_entries();
        let max_listing = self.config.max_listing_entries();

        let element_count = elements
            .files
            .len()
            .saturating_add(elements.directories.len());
        if element_count == 0 {
            if !evaluator.can_write_any_on_disk(clean_disk) {
                return Err(FileManagerError::Forbidden(format!(
                    "write permission denied on `{clean_disk}`"
                )));
            }
            return Err(FileManagerError::validation_field(
                "elements",
                "At least one file or directory must be selected to create a zip archive.",
            ));
        }

        let clean_base = normalize_optional_path(base_path)?.unwrap_or_default();
        let mut archive_name = sanitize_filename(name)?;
        if !archive_name.to_ascii_lowercase().ends_with(".zip") {
            archive_name.push_str(".zip");
        }

        let archive_path = if clean_base.is_empty() {
            archive_name.clone()
        } else {
            format!("{clean_base}/{archive_name}")
        };

        evaluator.require_write(clean_disk, &archive_path)?;
        if !show_hidden
            && (!clean_base.is_empty() && is_hidden(&clean_base) || is_hidden(&archive_path))
        {
            return Err(FileManagerError::Forbidden(
                "access to hidden files is disabled".to_owned(),
            ));
        }

        let max_batch = self.config.max_batch_items();
        if element_count > max_batch {
            return Err(FileManagerError::validation_field(
                "elements",
                format!("zip element batch exceeds max_batch_items ({max_batch})"),
            ));
        }

        let mut normalized_explicit_files = Vec::with_capacity(elements.files.len());
        for raw_file in &elements.files {
            let file_path = normalize_non_empty_path(raw_file)?;
            evaluator.require_read(clean_disk, &file_path)?;
            if !show_hidden && is_hidden(&file_path) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }
            normalized_explicit_files.push(file_path);
        }

        let mut normalized_explicit_dirs = Vec::with_capacity(elements.directories.len());
        for raw_dir in &elements.directories {
            let dir_path = normalize_non_empty_path(raw_dir)?;
            evaluator.require_read(clean_disk, &dir_path)?;
            if !show_hidden && is_hidden(&dir_path) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }
            normalized_explicit_dirs.push(dir_path);
        }

        validate_configured_disk(self.config.disk_list(), clean_disk)?;

        if !clean_base.is_empty()
            && !disk
                .directory_exists(&clean_base)
                .await
                .map_err(map_storage)?
        {
            return Err(FileManagerError::NotFound(format!(
                "directory `{clean_base}` not found"
            )));
        }

        if disk.exists(&archive_path).await.map_err(map_storage)?
            || disk
                .directory_exists(&archive_path)
                .await
                .map_err(map_storage)?
        {
            return Err(FileManagerError::AlreadyExists(format!(
                "archive `{archive_path}` already exists"
            )));
        }

        let mut collected_files = BTreeSet::new();
        let mut collected_dirs = BTreeSet::new();

        for file_path in normalized_explicit_files {
            if !disk.exists(&file_path).await.map_err(map_storage)? {
                return Err(FileManagerError::NotFound(format!(
                    "file `{file_path}` not found"
                )));
            }
            let archive_entry = relative_archive_name(&file_path, &clean_base);
            collected_files.insert((file_path, archive_entry));
        }

        for dir_path in normalized_explicit_dirs {
            if !disk
                .directory_exists(&dir_path)
                .await
                .map_err(map_storage)?
            {
                return Err(FileManagerError::NotFound(format!(
                    "directory `{dir_path}` not found"
                )));
            }
            collected_dirs.insert(relative_archive_name(&dir_path, &clean_base));

            let (subdirs, subfiles) = collect_directory_tree(disk, &dir_path, max_listing).await?;
            for rel_sub in subdirs {
                if (!show_hidden && is_hidden(&rel_sub))
                    || !evaluator.access_level(clean_disk, &rel_sub).can_read()
                {
                    continue;
                }
                collected_dirs.insert(relative_archive_name(&rel_sub, &clean_base));
            }

            for rel_file in subfiles {
                if (!show_hidden && is_hidden(&rel_file))
                    || !evaluator.access_level(clean_disk, &rel_file).can_read()
                {
                    continue;
                }
                let archive_entry = relative_archive_name(&rel_file, &clean_base);
                collected_files.insert((rel_file, archive_entry));
            }
        }

        let total_entries = collected_dirs.len().saturating_add(collected_files.len());
        if total_entries > max_zip_entries {
            return Err(FileManagerError::ZipError(format!(
                "archive entry count ({total_entries}) exceeds limit of {max_zip_entries}"
            )));
        }

        let mut total_bytes: u64 = 0;
        let mut loaded_files = Vec::with_capacity(collected_files.len());
        for (disk_path, entry_name) in collected_files {
            let meta = disk.metadata(&disk_path).await.map_err(map_storage)?;
            let remaining = max_zip_bytes.saturating_sub(total_bytes);
            if meta.size > remaining {
                return Err(FileManagerError::ZipError(format!(
                    "archive input size exceeds limit of {max_zip_bytes} bytes"
                )));
            }

            let data = disk
                .get_with_limit(&disk_path, remaining)
                .await
                .map_err(map_storage)?;
            let read_len = data.len() as u64;
            if read_len > remaining {
                return Err(FileManagerError::ZipError(format!(
                    "archive input size exceeds limit of {max_zip_bytes} bytes"
                )));
            }
            total_bytes = total_bytes.saturating_add(read_len);
            loaded_files.push((entry_name, data));
        }

        let zip_bytes = laravel::task::spawn_blocking(move || -> FmResult<Vec<u8>> {
            let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

            for dir in collected_dirs {
                let entry_dir = if dir.ends_with('/') {
                    dir
                } else {
                    format!("{dir}/")
                };
                writer.add_directory(entry_dir, options).map_err(|err| {
                    FileManagerError::ZipError(format!("failed to add directory entry: {err}"))
                })?;
            }

            for (entry_name, data) in loaded_files {
                writer.start_file(&entry_name, options).map_err(|err| {
                    FileManagerError::ZipError(format!(
                        "failed to start zip entry `{entry_name}`: {err}"
                    ))
                })?;
                writer.write_all(&data).map_err(|err| {
                    FileManagerError::ZipError(format!(
                        "failed to write zip entry `{entry_name}`: {err}"
                    ))
                })?;
            }

            let cursor = writer.finish().map_err(|err| {
                FileManagerError::ZipError(format!("failed to finalize zip archive: {err}"))
            })?;
            Ok(cursor.into_inner())
        })
        .await
        .map_err(|err| FileManagerError::Internal(format!("zip worker failed: {err}")))??;

        disk.put(&archive_path, zip_bytes)
            .await
            .map_err(map_storage)?;

        if store_metadata {
            let sync_res: FmResult<()> = async {
                let record = build_file_record(clean_disk, disk, &archive_path).await?;
                self.metadata.upsert(&record).await
            }
            .await;
            if let Err(err) = sync_res {
                let _ = disk.delete(&archive_path).await;
                return Err(err);
            }
        }

        Ok(ZipData {
            disk: clean_disk.to_owned(),
            path: clean_base,
            name: archive_name,
            archive_path,
        })
    }

    /// Authorizes an archive's central-directory entries against ACL and hidden-file policies
    /// without decompressing entry payloads or mutating storage.
    pub(crate) async fn preflight_extract_acl(
        &self,
        disk_name: &str,
        disk: &Disk,
        archive_path: &str,
        folder: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<()> {
        let clean_disk = disk_name.trim();
        let clean_archive = normalize_non_empty_path(archive_path)?;
        let target_folder = resolve_unzip_target_folder(&clean_archive, folder)?;
        let evaluator = self.acl.evaluator(user_id).await?;
        let show_hidden = self.config.hidden_files();

        evaluator.require_read(clean_disk, &clean_archive)?;
        evaluator.require_write(clean_disk, &target_folder)?;
        if !show_hidden && (is_hidden(&clean_archive) || is_hidden(&target_folder)) {
            return Err(FileManagerError::Forbidden(
                "access to hidden files is disabled".to_owned(),
            ));
        }

        if !has_zip_extension(&clean_archive)
            || !disk.exists(&clean_archive).await.map_err(map_storage)?
        {
            return Ok(());
        }

        let archive_bytes = disk
            .get_with_limit(&clean_archive, self.config.max_zip_bytes())
            .await
            .map_err(map_storage)?;

        let slugify = self.config.slugify_names();
        let max_zip_entries = self.config.max_zip_entries();
        let entries = laravel::task::spawn_blocking(move || {
            collect_zip_preflight_entries(archive_bytes, slugify, max_zip_entries, show_hidden)
        })
        .await
        .map_err(|err| {
            FileManagerError::Internal(format!("zip preflight worker failed: {err}"))
        })??;

        for (clean_entry, is_dir) in entries {
            authorize_relative_target(
                &evaluator,
                clean_disk,
                &target_folder,
                &clean_entry,
                is_dir,
            )?;
        }

        Ok(())
    }

    /// Extracts an archive on `disk` at `archive_path` into `folder`.
    ///
    /// Rejects any Zip Slip traversal entries, enforces ACL, upload policies (`allow_file_types`,
    /// `slugify_names`, `max_upload_file_size_kb`), `hidden_files`, and aborts if limits are exceeded.
    pub async fn extract_archive(
        &self,
        disk_name: &str,
        disk: &Disk,
        archive_path: &str,
        folder: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<UnzipData> {
        let clean_disk = disk_name.trim();
        let clean_archive = normalize_non_empty_path(archive_path)?;
        let target_folder = resolve_unzip_target_folder(&clean_archive, folder)?;
        let evaluator = self.acl.evaluator(user_id).await?;
        let show_hidden = self.config.hidden_files();
        let max_zip_bytes = self.config.max_zip_bytes();
        let max_zip_entries = self.config.max_zip_entries();
        let slugify = self.config.slugify_names();
        let allow_types = self.config.allow_file_types();
        let max_file_bytes = self
            .config
            .max_upload_file_size_kb()
            .map(|kb| kb.saturating_mul(1024));
        let store_metadata = self.config.store_metadata();

        evaluator.require_read(clean_disk, &clean_archive)?;
        evaluator.require_write(clean_disk, &target_folder)?;
        if !show_hidden && (is_hidden(&clean_archive) || is_hidden(&target_folder)) {
            return Err(FileManagerError::Forbidden(
                "access to hidden files is disabled".to_owned(),
            ));
        }

        validate_configured_disk(self.config.disk_list(), clean_disk)?;

        if !has_zip_extension(&clean_archive) {
            return Err(FileManagerError::UnsupportedMediaType(format!(
                "file `{clean_archive}` must have a .zip extension"
            )));
        }

        if !disk.exists(&clean_archive).await.map_err(map_storage)? {
            return Err(FileManagerError::NotFound(format!(
                "archive `{clean_archive}` not found"
            )));
        }

        let archive_bytes = disk
            .get_with_limit(&clean_archive, max_zip_bytes)
            .await
            .map_err(map_storage)?;

        let params = ExtractWorkerParams {
            owned_disk: clean_disk.to_owned(),
            owned_folder: target_folder.clone(),
            evaluator,
            allow_types: allow_types.to_vec(),
            show_hidden,
            slugify,
            max_zip_entries,
            max_zip_bytes,
            max_file_bytes,
        };

        let extract_plan =
            laravel::task::spawn_blocking(move || plan_zip_extract_entries(archive_bytes, &params))
                .await
                .map_err(|err| {
                    FileManagerError::Internal(format!("unzip worker failed: {err}"))
                })??;

        let extracted_count = extract_plan.planned_files.len();
        let write_target = ExtractWriteTarget {
            clean_disk,
            disk,
            target_folder: &target_folder,
            store_metadata,
        };
        let mut created = CreatedExtractPaths::default();

        let extract_res = self
            .write_extracted_entries(&write_target, extract_plan, &mut created)
            .await;

        if let Err(err) = extract_res {
            rollback_extracted_paths(&self.metadata, &write_target, &created).await;
            return Err(err);
        }

        Ok(UnzipData {
            disk: clean_disk.to_owned(),
            path: clean_archive,
            folder: target_folder,
            extracted_files: extracted_count,
        })
    }

    async fn write_extracted_entries(
        &self,
        target: &ExtractWriteTarget<'_>,
        extract_plan: ExtractPlanState,
        created: &mut CreatedExtractPaths,
    ) -> FmResult<()> {
        if !target.target_folder.is_empty() {
            ensure_extracted_dir(
                &self.metadata,
                target.clean_disk,
                target.disk,
                target.target_folder,
                target.store_metadata,
                &mut created.dirs,
            )
            .await?;
        }

        for dir in extract_plan.planned_dirs {
            let full_dir = join_folder(target.target_folder, &dir);
            ensure_extracted_dir(
                &self.metadata,
                target.clean_disk,
                target.disk,
                &full_dir,
                target.store_metadata,
                &mut created.dirs,
            )
            .await?;
        }

        for (rel_path, contents) in extract_plan.planned_files {
            let full_path = join_folder(target.target_folder, &rel_path);
            let (parent, _, _, _) = path_parts(&full_path);
            if !parent.is_empty()
                && !target
                    .disk
                    .directory_exists(&parent)
                    .await
                    .map_err(map_storage)?
            {
                target
                    .disk
                    .make_directory(&parent)
                    .await
                    .map_err(map_storage)?;
                created.dirs.push(parent);
            }
            let file_existed = target.disk.exists(&full_path).await.map_err(map_storage)?;
            target
                .disk
                .put(&full_path, contents)
                .await
                .map_err(map_storage)?;
            if !file_existed {
                created.files.push(full_path.clone());
            }
            if target.store_metadata {
                let record = build_file_record(target.clean_disk, target.disk, &full_path).await?;
                self.metadata.upsert(&record).await?;
            }
        }

        Ok(())
    }
}

struct ExtractWriteTarget<'a> {
    clean_disk: &'a str,
    disk: &'a Disk,
    target_folder: &'a str,
    store_metadata: bool,
}

#[derive(Default)]
struct CreatedExtractPaths {
    dirs: Vec<String>,
    files: Vec<String>,
}

struct ExtractWorkerParams {
    owned_disk: String,
    owned_folder: String,
    evaluator: AclEvaluator,
    allow_types: Vec<String>,
    show_hidden: bool,
    slugify: bool,
    max_zip_entries: usize,
    max_zip_bytes: u64,
    max_file_bytes: Option<u64>,
}

struct ExtractPlanState {
    planned_dirs: BTreeSet<String>,
    planned_files: Vec<(String, Vec<u8>)>,
    seen_files: BTreeSet<String>,
    total_uncompressed: u64,
}

fn collect_zip_preflight_entries(
    archive_bytes: laravel::storage::Bytes,
    slugify: bool,
    max_zip_entries: usize,
    show_hidden: bool,
) -> FmResult<Vec<(String, bool)>> {
    let mut archive = ZipArchive::new(Cursor::new(archive_bytes))
        .map_err(|err| FileManagerError::ZipError(format!("invalid zip archive: {err}")))?;

    if archive
        .has_overlapping_entries()
        .map_err(|err| FileManagerError::ZipError(format!("corrupt zip archive: {err}")))?
    {
        return Err(FileManagerError::ZipError(
            "archive contains overlapping entries".to_owned(),
        ));
    }

    if archive.len() > max_zip_entries {
        return Err(FileManagerError::ZipError(format!(
            "archive entry count ({}) exceeds limit of {max_zip_entries}",
            archive.len()
        )));
    }

    let mut collected = Vec::with_capacity(archive.len());
    for idx in 0..archive.len() {
        if let Some(item) = parse_zip_preflight_entry(&mut archive, idx, slugify, show_hidden)? {
            collected.push(item);
        }
    }
    Ok(collected)
}

fn parse_zip_preflight_entry(
    archive: &mut ZipArchive<Cursor<laravel::storage::Bytes>>,
    idx: usize,
    slugify: bool,
    show_hidden: bool,
) -> FmResult<Option<(String, bool)>> {
    let entry = archive
        .by_index_data(idx)
        .map_err(|err| FileManagerError::ZipError(format!("corrupt zip entry: {err}")))?;
    let raw_name = entry
        .name()
        .map_err(|err| FileManagerError::InvalidPath(format!("invalid archive entry name: {err}")))?
        .into_owned();
    if entry.enclosed_name().is_none() {
        return Err(FileManagerError::InvalidPath(format!(
            "unsafe archive entry path `{raw_name}`"
        )));
    }

    let is_dir = entry.is_dir() || raw_name.ends_with('/');
    if is_dir {
        let trimmed = raw_name.trim_end_matches('/');
        if trimmed.is_empty() {
            return Ok(None);
        }
        let clean_entry = normalize_non_empty_path(trimmed)?;
        if !show_hidden && is_hidden(&clean_entry) {
            return Err(FileManagerError::Forbidden(
                "access to hidden files is disabled".to_owned(),
            ));
        }
        return Ok(Some((clean_entry, true)));
    }

    let clean_entry = normalize_zip_file_entry(&raw_name, slugify)?;
    if !show_hidden && is_hidden(&clean_entry) {
        return Err(FileManagerError::Forbidden(
            "access to hidden files is disabled".to_owned(),
        ));
    }
    Ok(Some((clean_entry, false)))
}

fn plan_zip_extract_entries(
    archive_bytes: laravel::storage::Bytes,
    params: &ExtractWorkerParams,
) -> FmResult<ExtractPlanState> {
    let mut archive = ZipArchive::new(Cursor::new(archive_bytes))
        .map_err(|err| FileManagerError::ZipError(format!("invalid zip archive: {err}")))?;

    if archive
        .has_overlapping_entries()
        .map_err(|err| FileManagerError::ZipError(format!("corrupt zip archive: {err}")))?
    {
        return Err(FileManagerError::ZipError(
            "archive contains overlapping entries".to_owned(),
        ));
    }

    if archive.len() > params.max_zip_entries {
        return Err(FileManagerError::ZipError(format!(
            "archive entry count ({}) exceeds limit of {}",
            archive.len(),
            params.max_zip_entries
        )));
    }

    let mut state = ExtractPlanState {
        planned_dirs: BTreeSet::new(),
        planned_files: Vec::new(),
        seen_files: BTreeSet::new(),
        total_uncompressed: 0,
    };

    for idx in 0..archive.len() {
        process_zip_extract_entry(&mut archive, idx, params, &mut state)?;
    }

    Ok(state)
}

fn process_zip_extract_entry(
    archive: &mut ZipArchive<Cursor<laravel::storage::Bytes>>,
    idx: usize,
    params: &ExtractWorkerParams,
    state: &mut ExtractPlanState,
) -> FmResult<()> {
    let entry = archive
        .by_index(idx)
        .map_err(|err| FileManagerError::ZipError(format!("corrupt zip entry: {err}")))?;

    let raw_name = entry
        .name()
        .map_err(|err| FileManagerError::InvalidPath(format!("invalid archive entry name: {err}")))?
        .into_owned();
    if entry.enclosed_name().is_none() {
        return Err(FileManagerError::InvalidPath(format!(
            "unsafe archive entry path `{raw_name}`"
        )));
    }

    if entry.is_dir() || raw_name.ends_with('/') {
        let trimmed = raw_name.trim_end_matches('/');
        if !trimmed.is_empty() {
            plan_zip_dir_entry(trimmed, params, &mut state.planned_dirs)?;
        }
        return Ok(());
    }

    let clean_entry = normalize_zip_file_entry(&raw_name, params.slugify)?;
    if !params.show_hidden && is_hidden(&clean_entry) {
        return Err(FileManagerError::Forbidden(
            "access to hidden files is disabled".to_owned(),
        ));
    }
    if !state.seen_files.insert(clean_entry.clone()) {
        return Err(FileManagerError::ZipError(format!(
            "archive contains colliding normalized entry `{clean_entry}`"
        )));
    }

    authorize_relative_target(
        &params.evaluator,
        &params.owned_disk,
        &params.owned_folder,
        &clean_entry,
        false,
    )?;

    let (_, basename, _, ext) = path_parts(&clean_entry);
    validate_extension(&params.allow_types, ext.as_deref(), &basename)?;

    let contents = read_zip_file_entry(entry, &clean_entry, params, state.total_uncompressed)?;
    state.total_uncompressed = state
        .total_uncompressed
        .saturating_add(contents.len() as u64);
    state.planned_files.push((clean_entry, contents));
    Ok(())
}

fn plan_zip_dir_entry(
    trimmed: &str,
    params: &ExtractWorkerParams,
    planned_dirs: &mut BTreeSet<String>,
) -> FmResult<()> {
    let clean_entry = normalize_non_empty_path(trimmed)?;
    if !params.show_hidden && is_hidden(&clean_entry) {
        return Err(FileManagerError::Forbidden(
            "access to hidden files is disabled".to_owned(),
        ));
    }
    authorize_relative_target(
        &params.evaluator,
        &params.owned_disk,
        &params.owned_folder,
        &clean_entry,
        true,
    )?;
    planned_dirs.insert(clean_entry);
    Ok(())
}

fn read_zip_file_entry(
    entry: ::zip::read::ZipFile<'_, Cursor<laravel::storage::Bytes>>,
    clean_entry: &str,
    params: &ExtractWorkerParams,
    total_uncompressed: u64,
) -> FmResult<Vec<u8>> {
    if let Some(file_limit) = params.max_file_bytes
        && entry.size() > file_limit
    {
        return Err(FileManagerError::FileTooLarge(format!(
            "`{clean_entry}` exceeds maximum upload size limit of {} KB",
            file_limit / 1024
        )));
    }

    let remaining = params.max_zip_bytes.saturating_sub(total_uncompressed);
    if entry.size() > remaining {
        return Err(FileManagerError::ZipError(format!(
            "extracted archive size exceeds limit of {} bytes",
            params.max_zip_bytes
        )));
    }

    let read_cap = params
        .max_file_bytes
        .map_or(remaining, |limit| remaining.min(limit));
    let mut limited_reader = entry.take(read_cap.saturating_add(1));
    let mut contents = Vec::new();
    limited_reader.read_to_end(&mut contents).map_err(|err| {
        FileManagerError::ZipError(format!("failed reading zip entry `{clean_entry}`: {err}"))
    })?;

    let read_len = contents.len() as u64;
    if let Some(file_limit) = params.max_file_bytes
        && read_len > file_limit
    {
        return Err(FileManagerError::FileTooLarge(format!(
            "`{clean_entry}` exceeds maximum upload size limit of {} KB",
            file_limit / 1024
        )));
    }
    if read_len > remaining {
        return Err(FileManagerError::ZipError(format!(
            "extracted archive size exceeds limit of {} bytes",
            params.max_zip_bytes
        )));
    }
    Ok(contents)
}

async fn ensure_extracted_dir(
    metadata: &Arc<dyn FileMetadataStore>,
    clean_disk: &str,
    disk: &Disk,
    dir: &str,
    store_metadata: bool,
    created_dirs: &mut Vec<String>,
) -> FmResult<()> {
    let dir_existed = disk.directory_exists(dir).await.map_err(map_storage)?;
    if !dir_existed {
        disk.make_directory(dir).await.map_err(map_storage)?;
        created_dirs.push(dir.to_owned());
    }
    if store_metadata {
        metadata
            .upsert(&crate::types::FileMetadataRecord::directory(
                clean_disk, dir,
            ))
            .await?;
    }
    Ok(())
}

async fn rollback_extracted_paths(
    metadata: &Arc<dyn FileMetadataStore>,
    target: &ExtractWriteTarget<'_>,
    created: &CreatedExtractPaths,
) {
    for created_file in created.files.iter().rev() {
        let _ = target.disk.delete(created_file).await;
        if target.store_metadata {
            let _ = metadata.delete(target.clean_disk, created_file).await;
        }
    }
    for created_dir in created.dirs.iter().rev() {
        let _ = target.disk.delete_directory(created_dir).await;
        if target.store_metadata {
            let _ = metadata.delete_prefix(target.clean_disk, created_dir).await;
        }
    }
}

fn validate_configured_disk(disk_list: &[String], disk: &str) -> FmResult<()> {
    if disk.is_empty() || !disk_list.iter().any(|d| d == disk) {
        return Err(FileManagerError::InvalidDisk(format!(
            "disk `{disk}` is not configured in disk_list"
        )));
    }
    Ok(())
}

fn has_zip_extension(path: &str) -> bool {
    let (_, _, _, ext) = path_parts(path);
    ext.as_deref()
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
}

fn normalize_zip_file_entry(raw_name: &str, slugify: bool) -> FmResult<String> {
    let clean = normalize_non_empty_path(raw_name)?;
    if !slugify {
        return Ok(clean);
    }
    let (parent, basename, _, _) = path_parts(&clean);
    let slug_name = slugify_filename(&basename)?;
    new_path((!parent.is_empty()).then_some(parent.as_str()), &slug_name)
}

fn authorize_relative_target(
    evaluator: &AclEvaluator,
    disk: &str,
    target_folder: &str,
    rel_entry: &str,
    is_dir: bool,
) -> FmResult<()> {
    let full = join_folder(target_folder, rel_entry);
    let (parent, _, _, _) = path_parts(&full);
    if !parent.is_empty() && parent != target_folder {
        let start = if target_folder.is_empty() {
            String::new()
        } else {
            format!("{target_folder}/")
        };
        let mut prefix = target_folder.to_owned();
        let rel_parent = parent.strip_prefix(&start).unwrap_or(&parent);
        for seg in rel_parent.split('/').filter(|s| !s.is_empty()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            evaluator.require_write(disk, &prefix)?;
        }
    }
    if is_dir || !full.is_empty() {
        evaluator.require_write(disk, &full)?;
    }
    Ok(())
}

fn relative_archive_name(full_path: &str, base_path: &str) -> String {
    if base_path.is_empty() {
        full_path.to_owned()
    } else if let Some(rest) = full_path.strip_prefix(&format!("{base_path}/")) {
        rest.to_owned()
    } else {
        full_path.to_owned()
    }
}

fn join_folder(folder: &str, rel: &str) -> String {
    if folder.is_empty() {
        rel.to_owned()
    } else {
        format!("{folder}/{rel}")
    }
}

fn map_storage(err: laravel::Error) -> FileManagerError {
    FileManagerError::from(err)
}

#[cfg(test)]
#[path = "tests_zip.rs"]
mod tests;
