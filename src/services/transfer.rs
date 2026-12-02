//! Same-disk and cross-disk copy/move transfer service for files and directories.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use futures_util::TryStreamExt;
use laravel::storage::{self, Disk, EntryStream};

use crate::acl::{AclEvaluator, AclService};
use crate::config::ConfigRepository;
use crate::error::{FileManagerError, FmResult};
use crate::manager::DiskBackingIdentity;
use crate::path::{
    is_hidden, is_same_or_descendant_ci, normalize_non_empty_path, normalize_optional_path,
    path_parts, validate_extension,
};
use crate::store::FileMetadataStore;
use crate::types::{ClipboardPayload, EntryType, PasteData, PasteOperation};

/// Transfers files and directories within a disk or across disks.
#[derive(Clone)]
pub struct TransferService {
    config: Arc<dyn ConfigRepository>,
    acl: Arc<AclService>,
    metadata: Arc<dyn FileMetadataStore>,
    disk_backings: BTreeMap<String, BTreeSet<DiskBackingIdentity>>,
}

impl TransferService {
    /// Creates a new [`TransferService`].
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
            disk_backings: BTreeMap::new(),
        }
    }

    /// Attaches canonical disk backing identities for aliased cross-disk overlap detection.
    #[must_use]
    pub(crate) fn with_disk_backings(
        mut self,
        disk_backings: BTreeMap<String, BTreeSet<DiskBackingIdentity>>,
    ) -> Self {
        self.disk_backings = disk_backings;
        self
    }

    fn shares_backing(&self, src_disk: &str, dst_disk: &str) -> bool {
        src_disk == dst_disk
            || self
                .disk_backings
                .get(src_disk)
                .zip(self.disk_backings.get(dst_disk))
                .is_some_and(|(a, b)| !a.is_disjoint(b))
    }

    fn is_case_insensitive_disk(&self, disk: &str) -> bool {
        cfg!(any(target_os = "windows", target_os = "macos"))
            || self.disk_backings.get(disk).is_some_and(|backings| {
                backings
                    .iter()
                    .any(|b| matches!(b, DiskBackingIdentity::Local(_)))
            })
    }

    fn same_path_on_backing(&self, disk: &str, a: &str, b: &str) -> bool {
        if self.is_case_insensitive_disk(disk) {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    }

    fn target_dedup_key(&self, dst_disk: &str, path: &str) -> String {
        if self.is_case_insensitive_disk(dst_disk) {
            path.to_lowercase()
        } else {
            path.to_owned()
        }
    }

    /// Executes a copy or cut [`ClipboardPayload`] into `(dest_disk_name, dest_path)`.
    pub async fn paste(
        &self,
        dest_disk_name: &str,
        dest_path: Option<&str>,
        clipboard: &ClipboardPayload,
        overwrite: bool,
        user_id: Option<&str>,
    ) -> FmResult<PasteData> {
        let clean_src_disk = clipboard.disk.trim();
        let clean_dst_disk = dest_disk_name.trim();
        let evaluator = self.acl.evaluator(user_id).await?;
        let show_hidden = self.config.hidden_files();

        if clipboard.files.is_empty() && clipboard.directories.is_empty() {
            let src_ok = match clipboard.operation {
                PasteOperation::Copy => evaluator.can_access_disk(clean_src_disk),
                PasteOperation::Cut => evaluator.can_write_any_on_disk(clean_src_disk),
            };
            if !src_ok || !evaluator.can_write_any_on_disk(clean_dst_disk) {
                return Err(FileManagerError::Forbidden(
                    "clipboard operation denied on source or destination disk".to_owned(),
                ));
            }
            return Err(FileManagerError::validation_field(
                "clipboard",
                "Clipboard must include at least one file or directory.",
            ));
        }

        let dest_dir = normalize_optional_path(dest_path)?.unwrap_or_default();
        evaluator.require_write(clean_dst_disk, &dest_dir)?;
        if !show_hidden && !dest_dir.is_empty() && is_hidden(&dest_dir) {
            return Err(FileManagerError::Forbidden(
                "access to hidden files is disabled".to_owned(),
            ));
        }

        let allow_types = self.config.allow_file_types();
        let max_listing = self.config.max_listing_entries();
        let max_batch = self.config.max_batch_items();
        let store_metadata = self.config.store_metadata();

        let total_batch = clipboard
            .files
            .len()
            .saturating_add(clipboard.directories.len());
        if total_batch > max_batch {
            return Err(FileManagerError::validation_field(
                "clipboard",
                format!("paste batch exceeds max_batch_items ({max_batch})"),
            ));
        }

        let unique_files = deduplicate_paths(&clipboard.files)?;
        let unique_dirs = deduplicate_paths(&clipboard.directories)?;
        for src in unique_files.iter().chain(unique_dirs.iter()) {
            authorize_source(&evaluator, clean_src_disk, src, clipboard.operation)?;
            if !show_hidden && is_hidden(src) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }
            let (_, basename, _, _) = path_parts(src);
            let dst = join_dest(&dest_dir, &basename);
            evaluator.require_write(clean_dst_disk, &dst)?;
            if !show_hidden && is_hidden(&dst) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }
        }

        validate_configured_disk(self.config.disk_list(), clean_src_disk)?;
        validate_configured_disk(self.config.disk_list(), clean_dst_disk)?;

        let src_disk = storage::disk(clean_src_disk)
            .map_err(|err| FileManagerError::DiskNotFound(format!("{clean_src_disk}: {err}")))?;
        let dst_disk = storage::disk(clean_dst_disk)
            .map_err(|err| FileManagerError::DiskNotFound(format!("{clean_dst_disk}: {err}")))?;

        if !dest_dir.is_empty()
            && !dst_disk
                .directory_exists(&dest_dir)
                .await
                .map_err(map_storage)?
        {
            return Err(FileManagerError::NotFound(format!(
                "destination directory `{dest_dir}` not found on disk `{clean_dst_disk}`"
            )));
        }

        let same_disk = clean_src_disk == clean_dst_disk;
        let same_backing = self.shares_backing(clean_src_disk, clean_dst_disk);
        let mut seen_targets = BTreeSet::new();

        // Phase A: Preflight every single file, directory, and descendant before any write.
        let mut planned_files = Vec::with_capacity(unique_files.len());
        for src in unique_files {
            authorize_source(&evaluator, clean_src_disk, &src, clipboard.operation)?;
            if !show_hidden && is_hidden(&src) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }

            let (_, basename, _, ext) = path_parts(&src);
            let dst = join_dest(&dest_dir, &basename);
            evaluator.require_write(clean_dst_disk, &dst)?;
            if !show_hidden && is_hidden(&dst) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }
            validate_extension(allow_types, ext.as_deref(), &basename)?;

            if !seen_targets.insert(self.target_dedup_key(clean_dst_disk, &dst)) {
                return Err(FileManagerError::AlreadyExists(format!(
                    "duplicate destination path `{dst}` in paste batch"
                )));
            }

            if !src_disk.exists(&src).await.map_err(map_storage)? {
                return Err(FileManagerError::NotFound(format!(
                    "source file `{src}` not found on disk `{clean_src_disk}`"
                )));
            }
            if same_backing && self.same_path_on_backing(clean_dst_disk, &src, &dst) {
                return Err(FileManagerError::AlreadyExists(format!(
                    "cannot transfer file `{src}` onto itself"
                )));
            }
            if dst_disk.directory_exists(&dst).await.map_err(map_storage)? {
                return Err(FileManagerError::AlreadyExists(format!(
                    "directory `{dst}` already exists on disk `{clean_dst_disk}`"
                )));
            }
            if !overwrite && dst_disk.exists(&dst).await.map_err(map_storage)? {
                return Err(FileManagerError::AlreadyExists(format!(
                    "file `{dst}` already exists on disk `{clean_dst_disk}`"
                )));
            }

            planned_files.push((src, dst));
        }

        struct PlannedDirectory {
            src_dir: String,
            dst_dir: String,
            subdirs: Vec<String>,
            files: Vec<(String, String)>,
        }

        let mut planned_dirs = Vec::with_capacity(unique_dirs.len());
        for src_dir in unique_dirs {
            authorize_source(&evaluator, clean_src_disk, &src_dir, clipboard.operation)?;
            if !show_hidden && is_hidden(&src_dir) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }

            let (_, basename, _, _) = path_parts(&src_dir);
            let dst_dir = join_dest(&dest_dir, &basename);
            evaluator.require_write(clean_dst_disk, &dst_dir)?;
            if !show_hidden && is_hidden(&dst_dir) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }

            if !seen_targets.insert(self.target_dedup_key(clean_dst_disk, &dst_dir)) {
                return Err(FileManagerError::AlreadyExists(format!(
                    "duplicate destination directory `{dst_dir}` in paste batch"
                )));
            }

            if same_backing && is_same_or_descendant_ci(&dst_dir, &src_dir) {
                return Err(FileManagerError::InvalidPath(format!(
                    "cannot transfer directory `{src_dir}` into itself or a descendant `{dst_dir}`"
                )));
            }

            if !src_disk
                .directory_exists(&src_dir)
                .await
                .map_err(map_storage)?
            {
                return Err(FileManagerError::NotFound(format!(
                    "source directory `{src_dir}` not found on disk `{clean_src_disk}`"
                )));
            }
            if dst_disk.exists(&dst_dir).await.map_err(map_storage)? {
                return Err(FileManagerError::AlreadyExists(format!(
                    "file `{dst_dir}` already exists on disk `{clean_dst_disk}`"
                )));
            }
            if !overwrite
                && dst_disk
                    .directory_exists(&dst_dir)
                    .await
                    .map_err(map_storage)?
            {
                return Err(FileManagerError::AlreadyExists(format!(
                    "directory `{dst_dir}` already exists on disk `{clean_dst_disk}`"
                )));
            }

            let (subdirs_raw, subfiles_raw) =
                collect_directory_tree(&src_disk, &src_dir, max_listing).await?;
            let prefix = format!("{}/", src_dir.trim_matches('/'));
            let dir_ctx = DirPlanContext {
                clean_src_disk,
                clean_dst_disk,
                dst_disk: &dst_disk,
                dst_dir: &dst_dir,
                prefix: &prefix,
                op: clipboard.operation,
                overwrite,
                show_hidden,
                allow_types,
                evaluator: &evaluator,
            };

            let mut subdirs = Vec::new();
            for rel in subdirs_raw {
                if let Some(target) = self
                    .plan_directory_subdir(&dir_ctx, &rel, &mut seen_targets)
                    .await?
                {
                    subdirs.push(target);
                }
            }

            let mut files = Vec::new();
            for rel in subfiles_raw {
                if let Some(pair) = self
                    .plan_directory_file(&dir_ctx, rel, &mut seen_targets)
                    .await?
                {
                    files.push(pair);
                }
            }

            planned_dirs.push(PlannedDirectory {
                src_dir,
                dst_dir,
                subdirs,
                files,
            });
        }

        // Phase B: Materialize all copies to destination before deleting any Cut sources.
        let mut created = CreatedTargets::default();
        let phase_b_res: FmResult<(Vec<String>, Vec<String>)> = async {
            let mut transferred_files = Vec::with_capacity(planned_files.len());
            for (src, dst) in &planned_files {
                let existed_before = dst_disk.exists(dst).await.map_err(map_storage)?;
                copy_file(&src_disk, &dst_disk, src, dst, same_disk).await?;
                if !existed_before {
                    created.files.push(dst.clone());
                }
                if store_metadata {
                    let record = build_file_record(clean_dst_disk, &dst_disk, dst).await?;
                    self.metadata.upsert(&record).await?;
                }
                transferred_files.push(dst.clone());
            }

            let mut transferred_dirs = Vec::with_capacity(planned_dirs.len());
            for dir_plan in &planned_dirs {
                execute_planned_directory(
                    &src_disk,
                    &dst_disk,
                    clean_src_disk,
                    clean_dst_disk,
                    &dir_plan.src_dir,
                    &dir_plan.dst_dir,
                    &dir_plan.subdirs,
                    &dir_plan.files,
                    PasteOperation::Copy,
                    store_metadata.then_some(&self.metadata),
                    Some(&mut created),
                )
                .await?;
                transferred_dirs.push(dir_plan.dst_dir.clone());
            }

            Ok((transferred_files, transferred_dirs))
        }
        .await;

        let (transferred_files, transferred_dirs) = match phase_b_res {
            Ok(transferred) => transferred,
            Err(err) => {
                rollback_created_targets(
                    &dst_disk,
                    clean_dst_disk,
                    store_metadata.then_some(&self.metadata),
                    &created,
                )
                .await;
                return Err(err);
            }
        };

        // Phase C: Only delete source files and directories on Cut after all copies succeed.
        if matches!(clipboard.operation, PasteOperation::Cut) {
            for (src, _) in &planned_files {
                src_disk.delete(src).await.map_err(map_storage)?;
                if store_metadata {
                    self.metadata.delete(clean_src_disk, src).await?;
                }
            }
            for dir_plan in &planned_dirs {
                src_disk
                    .delete_directory(&dir_plan.src_dir)
                    .await
                    .map_err(map_storage)?;
                if store_metadata {
                    self.metadata
                        .delete_prefix(clean_src_disk, &dir_plan.src_dir)
                        .await?;
                }
            }
        }

        Ok(PasteData {
            disk: clean_dst_disk.to_owned(),
            path: dest_dir,
            operation: clipboard.operation,
            files: transferred_files,
            directories: transferred_dirs,
        })
    }

    async fn plan_directory_subdir(
        &self,
        ctx: &DirPlanContext<'_>,
        rel: &str,
        seen_targets: &mut BTreeSet<String>,
    ) -> FmResult<Option<String>> {
        let Some(suffix) = rel.strip_prefix(ctx.prefix) else {
            return Ok(None);
        };
        if !ctx.show_hidden && is_hidden(rel) {
            if matches!(ctx.op, PasteOperation::Cut) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }
            return Ok(None);
        }
        authorize_source(ctx.evaluator, ctx.clean_src_disk, rel, ctx.op)?;
        let target = format!("{}/{}", ctx.dst_dir, suffix);
        ctx.evaluator.require_write(ctx.clean_dst_disk, &target)?;
        if !seen_targets.insert(self.target_dedup_key(ctx.clean_dst_disk, &target)) {
            return Err(FileManagerError::AlreadyExists(format!(
                "duplicate destination directory `{target}` in paste batch"
            )));
        }
        if ctx.dst_disk.exists(&target).await.map_err(map_storage)? {
            return Err(FileManagerError::AlreadyExists(format!(
                "file `{target}` already exists on disk `{}`",
                ctx.clean_dst_disk
            )));
        }
        if !ctx.overwrite
            && ctx
                .dst_disk
                .directory_exists(&target)
                .await
                .map_err(map_storage)?
        {
            return Err(FileManagerError::AlreadyExists(format!(
                "directory `{target}` already exists on disk `{}`",
                ctx.clean_dst_disk
            )));
        }
        Ok(Some(target))
    }

    async fn plan_directory_file(
        &self,
        ctx: &DirPlanContext<'_>,
        rel: String,
        seen_targets: &mut BTreeSet<String>,
    ) -> FmResult<Option<(String, String)>> {
        let Some(suffix) = rel.strip_prefix(ctx.prefix) else {
            return Ok(None);
        };
        if !ctx.show_hidden && is_hidden(&rel) {
            if matches!(ctx.op, PasteOperation::Cut) {
                return Err(FileManagerError::Forbidden(
                    "access to hidden files is disabled".to_owned(),
                ));
            }
            return Ok(None);
        }
        authorize_source(ctx.evaluator, ctx.clean_src_disk, &rel, ctx.op)?;
        let target = format!("{}/{}", ctx.dst_dir, suffix);
        ctx.evaluator.require_write(ctx.clean_dst_disk, &target)?;
        let (_, file_name, _, file_ext) = path_parts(&target);
        validate_extension(ctx.allow_types, file_ext.as_deref(), &file_name)?;
        if !seen_targets.insert(self.target_dedup_key(ctx.clean_dst_disk, &target)) {
            return Err(FileManagerError::AlreadyExists(format!(
                "duplicate destination file `{target}` in paste batch"
            )));
        }
        if ctx
            .dst_disk
            .directory_exists(&target)
            .await
            .map_err(map_storage)?
        {
            return Err(FileManagerError::AlreadyExists(format!(
                "directory `{target}` already exists on disk `{}`",
                ctx.clean_dst_disk
            )));
        }
        if !ctx.overwrite && ctx.dst_disk.exists(&target).await.map_err(map_storage)? {
            return Err(FileManagerError::AlreadyExists(format!(
                "file `{target}` already exists on disk `{}`",
                ctx.clean_dst_disk
            )));
        }
        Ok(Some((rel, target)))
    }
}

struct DirPlanContext<'a> {
    clean_src_disk: &'a str,
    clean_dst_disk: &'a str,
    dst_disk: &'a Disk,
    dst_dir: &'a str,
    prefix: &'a str,
    op: PasteOperation,
    overwrite: bool,
    show_hidden: bool,
    allow_types: &'a [String],
    evaluator: &'a AclEvaluator,
}

fn validate_configured_disk(disk_list: &[String], disk: &str) -> FmResult<()> {
    if disk.is_empty() || !disk_list.iter().any(|d| d == disk) {
        return Err(FileManagerError::InvalidDisk(format!(
            "disk `{disk}` is not configured in disk_list"
        )));
    }
    Ok(())
}

fn authorize_source(
    evaluator: &AclEvaluator,
    disk: &str,
    path: &str,
    op: PasteOperation,
) -> FmResult<()> {
    match op {
        PasteOperation::Copy => evaluator.require_read(disk, path),
        PasteOperation::Cut => evaluator.require_write(disk, path),
    }
}

pub(crate) fn deduplicate_paths(raw_paths: &[String]) -> FmResult<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        let norm = normalize_non_empty_path(raw)?;
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

pub(crate) async fn collect_stream_bounded(
    mut stream: EntryStream,
    max_entries: usize,
    context: &str,
) -> FmResult<Vec<String>> {
    let mut items = Vec::new();
    while let Some(raw) = stream.try_next().await.map_err(map_storage)? {
        let norm = normalize_non_empty_path(&raw)?;
        if items.len() >= max_entries {
            return Err(FileManagerError::BadRequest(format!(
                "{context} exceeds max_listing_entries ({max_entries})"
            )));
        }
        items.push(norm);
    }
    Ok(items)
}

pub(crate) async fn collect_directory_tree(
    disk: &Disk,
    root: &str,
    max_entries: usize,
) -> FmResult<(BTreeSet<String>, Vec<String>)> {
    let subdirs =
        collect_stream_bounded(disk.all_directories(root), max_entries, "directory scan").await?;
    let mut ordered_dirs = BTreeSet::new();
    for dir in subdirs {
        ordered_dirs.insert(dir);
    }
    let remaining = max_entries.saturating_sub(ordered_dirs.len());
    let files = collect_stream_bounded(disk.all_files(root), remaining, "directory scan").await?;
    Ok((ordered_dirs, files))
}

async fn copy_file(
    src_disk: &Disk,
    dst_disk: &Disk,
    src: &str,
    dst: &str,
    same_disk: bool,
) -> FmResult<()> {
    if same_disk {
        src_disk.copy(src, dst).await.map_err(map_storage)
    } else {
        src_disk
            .copy_to_disk_as(dst_disk, src, dst)
            .await
            .map_err(map_storage)
    }
}

#[derive(Default)]
struct CreatedTargets {
    files: Vec<String>,
    dirs: Vec<String>,
}

async fn rollback_created_targets(
    dst_disk: &Disk,
    dst_disk_name: &str,
    metadata: Option<&Arc<dyn FileMetadataStore>>,
    created: &CreatedTargets,
) {
    for created_file in created.files.iter().rev() {
        let _ = dst_disk.delete(created_file).await;
        if let Some(store) = metadata {
            let _ = store.delete(dst_disk_name, created_file).await;
        }
    }
    for created_dir in created.dirs.iter().rev() {
        let _ = dst_disk.delete_directory(created_dir).await;
        if let Some(store) = metadata {
            let _ = store.delete_prefix(dst_disk_name, created_dir).await;
        }
    }
}

/// Recursively copies or moves a directory tree between two disks (or within one disk).
///
/// Always performs directory-aware copying and subsequent source deletion on [`PasteOperation::Cut`]
/// because `Disk::move_to` only moves regular files in `laravel-rust`.
#[expect(clippy::too_many_arguments)]
pub(crate) async fn transfer_directory(
    src_disk: &Disk,
    dst_disk: &Disk,
    src_disk_name: &str,
    dst_disk_name: &str,
    src_dir: &str,
    dst_dir: &str,
    op: PasteOperation,
    metadata: Option<&Arc<dyn FileMetadataStore>>,
    max_listing_entries: usize,
) -> FmResult<()> {
    let (ordered_dirs, subfiles) =
        collect_directory_tree(src_disk, src_dir, max_listing_entries).await?;
    let prefix = format!("{}/", src_dir.trim_matches('/'));
    let subdirs: Vec<String> = ordered_dirs
        .into_iter()
        .filter_map(|rel| {
            rel.strip_prefix(&prefix)
                .map(|suffix| format!("{dst_dir}/{suffix}"))
        })
        .collect();
    let files: Vec<(String, String)> = subfiles
        .into_iter()
        .filter_map(|rel| {
            rel.strip_prefix(&prefix)
                .map(|suffix| (rel.clone(), format!("{dst_dir}/{suffix}")))
        })
        .collect();

    let mut created = CreatedTargets::default();
    if let Err(err) = execute_planned_directory(
        src_disk,
        dst_disk,
        src_disk_name,
        dst_disk_name,
        src_dir,
        dst_dir,
        &subdirs,
        &files,
        op,
        metadata,
        Some(&mut created),
    )
    .await
    {
        rollback_created_targets(dst_disk, dst_disk_name, metadata, &created).await;
        return Err(err);
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
async fn execute_planned_directory(
    src_disk: &Disk,
    dst_disk: &Disk,
    src_disk_name: &str,
    dst_disk_name: &str,
    src_dir: &str,
    dst_dir: &str,
    subdirs: &[String],
    files: &[(String, String)],
    op: PasteOperation,
    metadata: Option<&Arc<dyn FileMetadataStore>>,
    mut created: Option<&mut CreatedTargets>,
) -> FmResult<()> {
    let dst_existed = dst_disk
        .directory_exists(dst_dir)
        .await
        .map_err(map_storage)?;
    if !dst_existed {
        dst_disk
            .make_directory(dst_dir)
            .await
            .map_err(map_storage)?;
        if let Some(tracked) = created.as_deref_mut() {
            tracked.dirs.push(dst_dir.to_owned());
        }
    }
    if let Some(store) = metadata {
        store
            .upsert(&crate::types::FileMetadataRecord::directory(
                dst_disk_name,
                dst_dir,
            ))
            .await?;
    }

    for target in subdirs {
        let sub_existed = dst_disk
            .directory_exists(target)
            .await
            .map_err(map_storage)?;
        if !sub_existed {
            dst_disk.make_directory(target).await.map_err(map_storage)?;
            if let Some(tracked) = created.as_deref_mut() {
                tracked.dirs.push(target.clone());
            }
        }
        if let Some(store) = metadata {
            store
                .upsert(&crate::types::FileMetadataRecord::directory(
                    dst_disk_name,
                    target,
                ))
                .await?;
        }
    }

    for (rel, target) in files {
        let file_existed = dst_disk.exists(target).await.map_err(map_storage)?;
        if src_disk_name == dst_disk_name {
            src_disk.copy(rel, target).await.map_err(map_storage)?;
        } else {
            src_disk
                .copy_to_disk_as(dst_disk, rel, target)
                .await
                .map_err(map_storage)?;
        }
        if !file_existed && let Some(tracked) = created.as_deref_mut() {
            tracked.files.push(target.clone());
        }
        if let Some(store) = metadata {
            let record = build_file_record(dst_disk_name, dst_disk, target).await?;
            store.upsert(&record).await?;
        }
    }

    if matches!(op, PasteOperation::Cut) {
        src_disk
            .delete_directory(src_dir)
            .await
            .map_err(map_storage)?;
        if let Some(store) = metadata {
            store.delete_prefix(src_disk_name, src_dir).await?;
        }
    }

    Ok(())
}

pub(crate) async fn build_file_record(
    disk_name: &str,
    disk: &Disk,
    path: &str,
) -> FmResult<crate::types::FileMetadataRecord> {
    let meta = disk.metadata(path).await.map_err(map_storage)?;
    let (_, basename, _, extension) = path_parts(path);
    Ok(crate::types::FileMetadataRecord {
        disk: disk_name.to_owned(),
        path: path.to_owned(),
        name: basename,
        entry_type: EntryType::File,
        extension,
        mime_type: meta.content_type,
        size: meta.size,
        visibility: crate::types::Visibility::Public,
    })
}

pub(crate) fn join_dest(dest_dir: &str, basename: &str) -> String {
    if dest_dir.is_empty() {
        basename.to_owned()
    } else {
        format!("{dest_dir}/{basename}")
    }
}

fn map_storage(err: laravel::Error) -> FileManagerError {
    FileManagerError::from(err)
}
