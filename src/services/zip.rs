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
        let entries = laravel::task::spawn_blocking(move || -> FmResult<Vec<(String, bool)>> {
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
                let entry = archive.by_index_data(idx).map_err(|err| {
                    FileManagerError::ZipError(format!("corrupt zip entry: {err}"))
                })?;
                let raw_name = entry
                    .name()
                    .map_err(|err| {
                        FileManagerError::InvalidPath(format!("invalid archive entry name: {err}"))
                    })?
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
                        continue;
                    }
                    let clean_entry = normalize_non_empty_path(trimmed)?;
                    if !show_hidden && is_hidden(&clean_entry) {
                        return Err(FileManagerError::Forbidden(
                            "access to hidden files is disabled".to_owned(),
                        ));
                    }
                    collected.push((clean_entry, true));
                    continue;
                }

                let clean_entry = normalize_zip_file_entry(&raw_name, slugify)?;
                if !show_hidden && is_hidden(&clean_entry) {
                    return Err(FileManagerError::Forbidden(
                        "access to hidden files is disabled".to_owned(),
                    ));
                }
                collected.push((clean_entry, false));
            }
            Ok(collected)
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

        let owned_disk = clean_disk.to_owned();
        let owned_folder = target_folder.clone();
        let allow_types_owned = allow_types.to_vec();

        type ExtractedPlan = (BTreeSet<String>, Vec<(String, Vec<u8>)>);

        let (planned_dirs, planned_files) =
            laravel::task::spawn_blocking(move || -> FmResult<ExtractedPlan> {
                let mut archive = ZipArchive::new(Cursor::new(archive_bytes)).map_err(|err| {
                    FileManagerError::ZipError(format!("invalid zip archive: {err}"))
                })?;

                if archive.has_overlapping_entries().map_err(|err| {
                    FileManagerError::ZipError(format!("corrupt zip archive: {err}"))
                })? {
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

                let mut planned_dirs = BTreeSet::new();
                let mut planned_files: Vec<(String, Vec<u8>)> = Vec::new();
                let mut seen_files = BTreeSet::new();
                let mut total_uncompressed: u64 = 0;

                for idx in 0..archive.len() {
                    let entry = archive.by_index(idx).map_err(|err| {
                        FileManagerError::ZipError(format!("corrupt zip entry: {err}"))
                    })?;

                    let raw_name = entry
                        .name()
                        .map_err(|err| {
                            FileManagerError::InvalidPath(format!(
                                "invalid archive entry name: {err}"
                            ))
                        })?
                        .into_owned();
                    if entry.enclosed_name().is_none() {
                        return Err(FileManagerError::InvalidPath(format!(
                            "unsafe archive entry path `{raw_name}`"
                        )));
                    }

                    let is_dir = entry.is_dir() || raw_name.ends_with('/');
                    if is_dir {
                        let trimmed = raw_name.trim_end_matches('/');
                        if !trimmed.is_empty() {
                            let clean_entry = normalize_non_empty_path(trimmed)?;
                            if !show_hidden && is_hidden(&clean_entry) {
                                return Err(FileManagerError::Forbidden(
                                    "access to hidden files is disabled".to_owned(),
                                ));
                            }
                            authorize_relative_target(
                                &evaluator,
                                &owned_disk,
                                &owned_folder,
                                &clean_entry,
                                true,
                            )?;
                            planned_dirs.insert(clean_entry);
                        }
                        continue;
                    }

                    let clean_entry = normalize_zip_file_entry(&raw_name, slugify)?;
                    if !show_hidden && is_hidden(&clean_entry) {
                        return Err(FileManagerError::Forbidden(
                            "access to hidden files is disabled".to_owned(),
                        ));
                    }
                    if !seen_files.insert(clean_entry.clone()) {
                        return Err(FileManagerError::ZipError(format!(
                            "archive contains colliding normalized entry `{clean_entry}`"
                        )));
                    }

                    authorize_relative_target(
                        &evaluator,
                        &owned_disk,
                        &owned_folder,
                        &clean_entry,
                        false,
                    )?;

                    let (_, basename, _, ext) = path_parts(&clean_entry);
                    validate_extension(&allow_types_owned, ext.as_deref(), &basename)?;

                    if let Some(file_limit) = max_file_bytes
                        && entry.size() > file_limit
                    {
                        return Err(FileManagerError::FileTooLarge(format!(
                            "`{clean_entry}` exceeds maximum upload size limit of {} KB",
                            file_limit / 1024
                        )));
                    }

                    let remaining = max_zip_bytes.saturating_sub(total_uncompressed);
                    if entry.size() > remaining {
                        return Err(FileManagerError::ZipError(format!(
                            "extracted archive size exceeds limit of {max_zip_bytes} bytes"
                        )));
                    }

                    let read_cap = max_file_bytes.map_or(remaining, |limit| remaining.min(limit));
                    let mut limited_reader = entry.take(read_cap.saturating_add(1));
                    let mut contents = Vec::new();
                    limited_reader.read_to_end(&mut contents).map_err(|err| {
                        FileManagerError::ZipError(format!(
                            "failed reading zip entry `{clean_entry}`: {err}"
                        ))
                    })?;

                    let read_len = contents.len() as u64;
                    if let Some(file_limit) = max_file_bytes
                        && read_len > file_limit
                    {
                        return Err(FileManagerError::FileTooLarge(format!(
                            "`{clean_entry}` exceeds maximum upload size limit of {} KB",
                            file_limit / 1024
                        )));
                    }
                    if read_len > remaining {
                        return Err(FileManagerError::ZipError(format!(
                            "extracted archive size exceeds limit of {max_zip_bytes} bytes"
                        )));
                    }
                    total_uncompressed = total_uncompressed.saturating_add(read_len);
                    planned_files.push((clean_entry, contents));
                }

                Ok((planned_dirs, planned_files))
            })
            .await
            .map_err(|err| FileManagerError::Internal(format!("unzip worker failed: {err}")))??;

        let extracted_count = planned_files.len();
        let mut created_dirs: Vec<String> = Vec::new();
        let mut created_files: Vec<String> = Vec::new();

        let extract_res: FmResult<()> = async {
            if !target_folder.is_empty() {
                let folder_existed = disk
                    .directory_exists(&target_folder)
                    .await
                    .map_err(map_storage)?;
                if !folder_existed {
                    disk.make_directory(&target_folder)
                        .await
                        .map_err(map_storage)?;
                    created_dirs.push(target_folder.clone());
                }
                if store_metadata {
                    self.metadata
                        .upsert(&crate::types::FileMetadataRecord::directory(
                            clean_disk,
                            &target_folder,
                        ))
                        .await?;
                }
            }

            for dir in planned_dirs {
                let full_dir = join_folder(&target_folder, &dir);
                let dir_existed = disk
                    .directory_exists(&full_dir)
                    .await
                    .map_err(map_storage)?;
                if !dir_existed {
                    disk.make_directory(&full_dir).await.map_err(map_storage)?;
                    created_dirs.push(full_dir.clone());
                }
                if store_metadata {
                    self.metadata
                        .upsert(&crate::types::FileMetadataRecord::directory(
                            clean_disk, &full_dir,
                        ))
                        .await?;
                }
            }

            for (rel_path, contents) in planned_files {
                let full_path = join_folder(&target_folder, &rel_path);
                let (parent, _, _, _) = path_parts(&full_path);
                if !parent.is_empty()
                    && !disk.directory_exists(&parent).await.map_err(map_storage)?
                {
                    disk.make_directory(&parent).await.map_err(map_storage)?;
                    created_dirs.push(parent);
                }
                let file_existed = disk.exists(&full_path).await.map_err(map_storage)?;
                disk.put(&full_path, contents).await.map_err(map_storage)?;
                if !file_existed {
                    created_files.push(full_path.clone());
                }
                if store_metadata {
                    let record = build_file_record(clean_disk, disk, &full_path).await?;
                    self.metadata.upsert(&record).await?;
                }
            }

            Ok(())
        }
        .await;

        if let Err(err) = extract_res {
            for created_file in created_files.iter().rev() {
                let _ = disk.delete(created_file).await;
                if store_metadata {
                    let _ = self.metadata.delete(clean_disk, created_file).await;
                }
            }
            for created_dir in created_dirs.iter().rev() {
                let _ = disk.delete_directory(created_dir).await;
                if store_metadata {
                    let _ = self.metadata.delete_prefix(clean_disk, created_dir).await;
                }
            }
            return Err(err);
        }

        Ok(UnzipData {
            disk: clean_disk.to_owned(),
            path: clean_archive,
            folder: target_folder,
            extracted_files: extracted_count,
        })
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
mod tests {
    use super::*;
    use crate::acl::ConfigAclRepository;
    use crate::config::{DefaultConfigRepository, FileManagerAclRules, FileManagerConfig};
    use crate::store::NoopMetadataStore;
    use laravel::storage;

    fn make_zip_service(max_zip_bytes: u64) -> ZipService {
        let cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
            max_zip_bytes,
            ..Default::default()
        }));
        let acl = Arc::new(AclService::new(
            Arc::clone(&cfg) as Arc<dyn ConfigRepository>,
            Arc::new(ConfigAclRepository::new(FileManagerAclRules::new())),
        ));
        ZipService::new(cfg, acl, Arc::new(NoopMetadataStore))
    }

    #[test]
    fn rejects_zip_slip_and_bomb_limits() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let app = laravel::Application::configure()
                .replace_env(laravel::config::Env::default())
                .create();

            app.scope(async || {
                let disk = storage::fake("public").unwrap();
                let mut bad_zip = Cursor::new(Vec::new());
                {
                    let mut w = ZipWriter::new(&mut bad_zip);
                    w.start_file("../escape.txt", SimpleFileOptions::default())
                        .unwrap();
                    w.write_all(b"boom").unwrap();
                    w.finish().unwrap();
                }
                disk.put("bad.zip", bad_zip.into_inner()).await.unwrap();

                let svc = make_zip_service(1024 * 1024);
                let err = svc
                    .extract_archive("public", &disk, "bad.zip", Some("out"), None)
                    .await
                    .unwrap_err();
                assert!(matches!(err, FileManagerError::InvalidPath(_)));

                let mut big_zip = Cursor::new(Vec::new());
                {
                    let mut w = ZipWriter::new(&mut big_zip);
                    w.start_file("big.bin", SimpleFileOptions::default())
                        .unwrap();
                    w.write_all(&vec![b'A'; 4096]).unwrap();
                    w.finish().unwrap();
                }
                disk.put("big.zip", big_zip.into_inner()).await.unwrap();
                let strict = make_zip_service(512);
                let bomb_err = strict
                    .extract_archive("public", &disk, "big.zip", Some("out"), None)
                    .await
                    .unwrap_err();
                assert!(matches!(bomb_err, FileManagerError::ZipError(_)));

                let tiny = make_zip_service(32);
                let raw_err = tiny
                    .extract_archive("public", &disk, "big.zip", Some("out"), None)
                    .await
                    .unwrap_err();
                assert!(matches!(raw_err, FileManagerError::FileTooLarge(_)));

                // Excess entry cardinality rejected cleanly via max_zip_entries
                let mut many_zip = Cursor::new(Vec::new());
                {
                    let mut w = ZipWriter::new(&mut many_zip);
                    for i in 0..3 {
                        w.start_file(format!("f{i}.txt"), SimpleFileOptions::default())
                            .unwrap();
                        w.write_all(b"x").unwrap();
                    }
                    w.finish().unwrap();
                }
                disk.put("many.zip", many_zip.into_inner()).await.unwrap();
                let capped_cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
                    max_zip_entries: 2,
                    ..Default::default()
                }));
                let capped_acl = Arc::new(AclService::new(
                    Arc::clone(&capped_cfg) as Arc<dyn ConfigRepository>,
                    Arc::new(ConfigAclRepository::new(FileManagerAclRules::new())),
                ));
                let capped_svc =
                    ZipService::new(capped_cfg, capped_acl, Arc::new(NoopMetadataStore));
                let count_err = capped_svc
                    .extract_archive("public", &disk, "many.zip", Some("out2"), None)
                    .await
                    .unwrap_err();
                assert!(matches!(count_err, FileManagerError::ZipError(_)));
            })
            .await;
        });
    }

    fn make_overlapping_zip() -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            let mut w = ZipWriter::new(&mut cur);
            w.start_file("a.txt", opts).unwrap();
            w.write_all(b"AAAA").unwrap();
            w.start_file("b.txt", opts).unwrap();
            w.write_all(b"BBBB").unwrap();
            w.finish().unwrap();
        }
        let mut bytes = cur.into_inner();
        let sig = [0x50u8, 0x4b, 0x01, 0x02];
        let mut positions = bytes
            .windows(4)
            .enumerate()
            .filter_map(|(idx, w)| (w == sig).then_some(idx));
        let first_cd = positions.next().expect("first central dir header");
        let second_cd = positions.next().expect("second central dir header");
        assert!(second_cd > first_cd);
        // Point the second entry's relative local header offset at offset 0 so spans overlap.
        bytes[second_cd + 42..second_cd + 46].copy_from_slice(&0u32.to_le_bytes());
        bytes
    }

    #[test]
    fn rejects_overlapping_zip_entries() {
        let overlap_bytes = make_overlapping_zip();
        assert!(
            ZipArchive::new(Cursor::new(&overlap_bytes))
                .unwrap()
                .has_overlapping_entries()
                .unwrap()
        );

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let app = laravel::Application::configure()
                .replace_env(laravel::config::Env::default())
                .create();

            app.scope(async || {
                let disk = storage::fake("public").unwrap();
                disk.put("overlap.zip", overlap_bytes).await.unwrap();
                let svc = make_zip_service(1024 * 1024);
                let err = svc
                    .extract_archive("public", &disk, "overlap.zip", Some("out"), None)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err, FileManagerError::ZipError(ref msg) if msg.contains("overlapping")),
                    "expected ZipError mentioning overlapping entries, got {err:?}"
                );
            })
            .await;
        });
    }
}
