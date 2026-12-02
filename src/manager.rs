//! Core [`FileManager`] domain service implementing all file, directory, transfer, media,
//! and archive operations.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, PoisonError, Weak};
use std::time::UNIX_EPOCH;

use futures_util::TryStreamExt;
use laravel::storage::{self, Disk, FileResponse};
use laravel::time::{Dates, ToSpan};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use crate::acl::{AclEvaluator, AclService};
use crate::config::ConfigRepository;
use crate::error::{FileManagerError, FmResult};
use crate::path::{
    ensure_safe_presign_extension, is_hidden, is_same_or_descendant_ci, new_path,
    normalize_non_empty_path, normalize_optional_path, normalize_path, path_parts, rename_path,
    sanitize_filename, slugify_filename, validate_extension,
};
use crate::services::transfer::{
    TransferService, build_file_record, collect_directory_tree, collect_stream_bounded, join_dest,
    transfer_directory,
};
#[cfg(feature = "zip")]
use crate::services::zip::ZipService;
use crate::store::FileMetadataStore;
use crate::types::{
    AccessLevel, ClipboardPayload, ContentData, CreateDirectoryData, CreateFileData, DeleteData,
    DeleteItem, DirectoryEntry, DirectoryExistsData, DiskInfo, EntryType, FileEntry, FileInfoData,
    FileMetadataRecord, InitializeData, PasteData, PasteOperation, PresignedUploadUrlData,
    PresignedUrlData, RenameData, SelectDiskData, TreeData, TreeDirectoryEntry, TreeProps,
    UpdateFileData, UploadData, UploadPayload, UploadedFileResult, UrlData, Visibility,
};
#[cfg(feature = "zip")]
use crate::types::{UnzipData, ZipData, ZipElements};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DiskBackingIdentity {
    Local(String),
    S3 {
        endpoint: Option<String>,
        bucket: String,
    },
    LaravelCloud {
        endpoint: String,
        bucket: String,
    },
    Named(String),
}

impl DiskBackingIdentity {
    pub(crate) fn lock_namespace(&self) -> String {
        match self {
            Self::Local(root) => format!("local:{root}"),
            Self::S3 { endpoint, bucket } => {
                format!("s3:{}:{bucket}", endpoint.as_deref().unwrap_or(""))
            }
            Self::LaravelCloud { endpoint, bucket } => format!("lc:{endpoint}:{bucket}"),
            Self::Named(name) => format!("named:{name}"),
        }
    }
}

#[derive(Default)]
struct PathLockRegistry {
    locks: StdMutex<HashMap<String, Weak<AsyncMutex<()>>>>,
}

static GLOBAL_PATH_LOCKS: OnceLock<PathLockRegistry> = OnceLock::new();

fn global_path_locks() -> &'static PathLockRegistry {
    GLOBAL_PATH_LOCKS.get_or_init(PathLockRegistry::default)
}

impl PathLockRegistry {
    async fn lock_paths(&self, keys: impl IntoIterator<Item = String>) -> Vec<OwnedMutexGuard<()>> {
        let unique: BTreeSet<String> = keys.into_iter().collect();
        let mutexes: Vec<Arc<AsyncMutex<()>>> = {
            let mut map = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
            if map.len() > 256 {
                map.retain(|_, weak| weak.strong_count() > 0);
            }
            unique
                .into_iter()
                .map(|key| {
                    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
                        existing
                    } else {
                        let created = Arc::new(AsyncMutex::new(()));
                        map.insert(key, Arc::downgrade(&created));
                        created
                    }
                })
                .collect()
        };

        let mut guards = Vec::with_capacity(mutexes.len());
        for mutex in mutexes {
            guards.push(mutex.lock_owned().await);
        }
        guards
    }
}

/// Binary payload returned by preview endpoints when `image` renders or reads bytes in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryResponse {
    /// Raw or resized bytes.
    pub bytes: Vec<u8>,
    /// Content type header value.
    pub content_type: String,
}

/// Core backend service coordinating storage disks, ACL filtering, and metadata stores.
#[derive(Clone)]
pub struct FileManager {
    config: Arc<dyn ConfigRepository>,
    acl: Arc<AclService>,
    metadata: Arc<dyn FileMetadataStore>,
    disk_drivers: BTreeMap<String, String>,
    disk_backings: BTreeMap<String, BTreeSet<DiskBackingIdentity>>,
}

impl FileManager {
    /// Creates a new [`FileManager`] instance.
    #[must_use]
    pub fn new(
        config: Arc<dyn ConfigRepository>,
        acl: Arc<AclService>,
        metadata: Arc<dyn FileMetadataStore>,
        disk_drivers: BTreeMap<String, String>,
    ) -> Self {
        Self {
            config,
            acl,
            metadata,
            disk_drivers,
            disk_backings: BTreeMap::new(),
        }
    }

    /// Attaches canonical disk backing identities for cross-disk alias & lock namespace detection.
    #[must_use]
    pub(crate) fn with_disk_backings(
        mut self,
        disk_backings: BTreeMap<String, BTreeSet<DiskBackingIdentity>>,
    ) -> Self {
        self.disk_backings = disk_backings;
        self
    }

    fn lock_namespaces(&self, disk: &str) -> Vec<String> {
        let clean_disk = disk.trim();
        match self.disk_backings.get(clean_disk) {
            Some(identities) if !identities.is_empty() => identities
                .iter()
                .map(DiskBackingIdentity::lock_namespace)
                .collect(),
            _ => vec![format!("named:{clean_disk}")],
        }
    }

    fn lock_keys_with_ancestors(&self, disk: &str, path: &str) -> Vec<String> {
        let namespaces = self.lock_namespaces(disk);
        let clean = path.trim_matches('/');
        if clean.is_empty() {
            return namespaces.into_iter().map(|ns| format!("{ns}::")).collect();
        }
        let mut prefixes = Vec::new();
        let mut acc = String::new();
        for segment in clean.split('/') {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(&segment.to_lowercase());
            prefixes.push(acc.clone());
        }
        let mut keys = Vec::with_capacity(namespaces.len().saturating_mul(prefixes.len()));
        for ns in namespaces {
            for prefix in &prefixes {
                keys.push(format!("{ns}::{prefix}"));
            }
        }
        keys
    }

    /// Returns the active [`ConfigRepository`].
    #[must_use]
    pub fn config(&self) -> &dyn ConfigRepository {
        self.config.as_ref()
    }

    /// Returns the active [`AclService`].
    #[must_use]
    pub fn acl(&self) -> &AclService {
        self.acl.as_ref()
    }

    /// Resolves `(old_path, new_path)` for a rename request consistently across handlers and ACL
    /// middleware.
    pub fn resolve_rename_paths(
        &self,
        old_path: &str,
        new_name_or_path: &str,
    ) -> FmResult<(String, String)> {
        let clean_old = normalize_non_empty_path(old_path)?;
        let clean_new = if new_name_or_path.contains('/') {
            normalize_non_empty_path(new_name_or_path)?
        } else {
            rename_path(&clean_old, new_name_or_path)?
        };
        Ok((clean_old, clean_new))
    }

    /// Resolves `(final_filename, normalized_target_path)` consistently across handlers and ACL
    /// middleware for `upload`, `create-file`, and `presigned-upload-url` (including filename
    /// sanitization and optional `slugify_names`).
    pub fn resolve_upload_target_path(
        &self,
        path: Option<&str>,
        name: &str,
    ) -> FmResult<(String, String)> {
        let clean_parent = normalize_optional_path(path)?;
        let safe_name = sanitize_filename(name)?;
        let final_name = if self.config.slugify_names() {
            slugify_filename(&safe_name)?
        } else {
            safe_name
        };
        let target = new_path(clean_parent.as_deref(), &final_name)?;
        Ok((final_name, target))
    }

    /// Resolves the target relative path for a presigned upload request consistently across
    /// handlers and ACL middleware (including filename sanitization and optional `slugify_names`).
    pub fn resolve_presigned_upload_path(
        &self,
        path: Option<&str>,
        name: &str,
    ) -> FmResult<String> {
        let (_, target) = self.resolve_upload_target_path(path, name)?;
        Ok(target)
    }

    pub(crate) fn ensure_path_visible(&self, path: &str) -> FmResult<()> {
        if !self.config.hidden_files() && !path.is_empty() && is_hidden(path) {
            return Err(FileManagerError::Forbidden(
                "access to hidden files is disabled".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates that `disk_name` is permitted in `disk_list` and opens its storage [`Disk`].
    pub fn resolve_disk(&self, disk_name: &str) -> FmResult<Disk> {
        let clean = disk_name.trim();
        if clean.is_empty() || !self.config.disk_list().iter().any(|d| d == clean) {
            return Err(FileManagerError::InvalidDisk(format!(
                "disk `{clean}` is not configured in disk_list"
            )));
        }

        storage::disk(clean).map_err(|err| {
            tracing::warn!(disk = clean, error = %err, "storage disk resolution failed");
            FileManagerError::DiskNotFound(format!("disk `{clean}` is unavailable"))
        })
    }

    /// Validates disk and returns metadata configuration needed by client applications.
    pub async fn initialize(&self, user_id: Option<&str>) -> FmResult<InitializeData> {
        let cfg = self.config.get_config();
        let evaluator = self.acl.evaluator(user_id).await?;
        let show_hidden = cfg.hidden_files;

        let allowed_disks: Vec<String> = cfg
            .disk_list
            .iter()
            .filter(|name| evaluator.can_access_disk(name))
            .cloned()
            .collect();

        if evaluator.is_enabled() && allowed_disks.is_empty() {
            return Err(FileManagerError::Forbidden(
                "no readable disks permitted for caller".to_owned(),
            ));
        }

        let disks = allowed_disks
            .iter()
            .map(|name| DiskInfo {
                name: name.clone(),
                driver: self
                    .disk_drivers
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| "local".to_owned()),
            })
            .collect();

        let filter_pane =
            |disk: &Option<String>, path: &Option<String>| -> (Option<String>, Option<String>) {
                let Some(d) = disk
                    .as_ref()
                    .filter(|d| allowed_disks.iter().any(|a| a == *d))
                else {
                    return (None, None);
                };
                let safe_path = path.as_ref().and_then(|raw| {
                    let clean = normalize_optional_path(Some(raw)).ok().flatten()?;
                    let hidden_ok = show_hidden || !is_hidden(&clean);
                    let acl_ok = evaluator.access_level(d, &clean).can_read();
                    (hidden_ok && acl_ok).then_some(clean)
                });
                (Some(d.clone()), safe_path)
            };

        let (left_disk, left_path) = filter_pane(&cfg.left_disk, &cfg.left_path);
        let (right_disk, right_path) = filter_pane(&cfg.right_disk, &cfg.right_path);

        Ok(InitializeData {
            acl: cfg.acl,
            acl_hide_from_fm: cfg.acl_hide_from_fm,
            hidden_files: cfg.hidden_files,
            windows_config: cfg.windows_config,
            disks,
            left_disk,
            right_disk,
            left_path,
            right_path,
            allow_file_types: cfg.allow_file_types.clone(),
            max_upload_file_size_kb: cfg.max_upload_file_size_kb,
        })
    }

    /// Lists visible subdirectories and files inside `(disk_name, path)`.
    pub async fn content(
        &self,
        disk_name: &str,
        path: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<ContentData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_optional_path(path)?.unwrap_or_default();
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_path).await?;

        let show_hidden = self.config.hidden_files();
        let hide_acl = evaluator.is_enabled() && self.config.acl_hide_from_fm();
        let max_entries = self.config.max_listing_entries();

        let raw_dirs = collect_stream_bounded(
            disk.directories(&clean_path),
            max_entries,
            "directory listing",
        )
        .await?;
        let raw_dir_count = raw_dirs.len();
        let mut directories = Vec::new();
        for norm in raw_dirs {
            if !show_hidden && is_hidden(&norm) {
                continue;
            }
            let level = evaluator.access_level(clean_disk, &norm);
            if hide_acl && level == AccessLevel::Deny {
                continue;
            }
            let (dirname, basename, _, _) = path_parts(&norm);
            directories.push(DirectoryEntry {
                path: norm,
                dirname,
                basename,
                timestamp: None,
                entry_type: EntryType::Dir,
                visibility: Visibility::Public,
                acl: evaluator.is_enabled().then_some(level),
            });
        }
        directories.sort_by(|a, b| a.basename.cmp(&b.basename));

        let remaining_entries = max_entries.saturating_sub(raw_dir_count);
        let raw_files = collect_stream_bounded(
            disk.files(&clean_path),
            remaining_entries,
            "directory listing",
        )
        .await?;
        let mut files = Vec::new();
        for norm in raw_files {
            if !show_hidden && is_hidden(&norm) {
                continue;
            }
            let level = evaluator.access_level(clean_disk, &norm);
            if hide_acl && level == AccessLevel::Deny {
                continue;
            }
            let mut entry = build_file_entry(&disk, &norm).await?;
            if evaluator.is_enabled() {
                entry.acl = Some(level);
            }
            files.push(entry);
        }
        files.sort_by(|a, b| a.basename.cmp(&b.basename));

        Ok(ContentData {
            disk: clean_disk.to_owned(),
            path: clean_path,
            directories,
            files,
        })
    }

    /// Returns direct child directories of `(disk_name, path)` for lazy tree expansion.
    pub async fn tree(
        &self,
        disk_name: &str,
        path: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<TreeData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_optional_path(path)?.unwrap_or_default();
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_path).await?;

        let show_hidden = self.config.hidden_files();
        let hide_acl = evaluator.is_enabled() && self.config.acl_hide_from_fm();
        let max_entries = self.config.max_listing_entries();

        let raw_dirs =
            collect_stream_bounded(disk.directories(&clean_path), max_entries, "tree listing")
                .await?;
        let mut scan_ctx = TreeScanContext {
            disk_name: clean_disk,
            show_hidden,
            hide_acl,
            max_entries,
            scanned_entries: raw_dirs.len(),
        };
        let mut nodes = Vec::new();
        for norm in raw_dirs {
            if !show_hidden && is_hidden(&norm) {
                continue;
            }
            let level = evaluator.access_level(clean_disk, &norm);
            if hide_acl && level == AccessLevel::Deny {
                continue;
            }
            let has_subdirectories =
                has_visible_subdirectories(&disk, &evaluator, &norm, &mut scan_ctx).await?;
            let (dirname, basename, _, _) = path_parts(&norm);
            nodes.push(TreeDirectoryEntry {
                path: norm,
                dirname,
                basename,
                timestamp: None,
                entry_type: EntryType::Dir,
                props: TreeProps { has_subdirectories },
                acl: evaluator.is_enabled().then_some(level),
            });
        }
        nodes.sort_by(|a, b| a.basename.cmp(&b.basename));

        Ok(TreeData {
            disk: clean_disk.to_owned(),
            path: clean_path,
            directories: nodes,
        })
    }

    /// Validates that `disk_name` is configured, permitted under ACL, and reachable.
    pub async fn select_disk(
        &self,
        disk_name: &str,
        user_id: Option<&str>,
    ) -> FmResult<SelectDiskData> {
        let clean = disk_name.trim();
        let evaluator = self.acl.evaluator(user_id).await?;
        if !evaluator.can_access_disk(clean) {
            return Err(FileManagerError::Forbidden(format!(
                "disk access denied on `{clean}`"
            )));
        }
        let _ = self.resolve_disk(clean)?;
        Ok(SelectDiskData {
            disk: clean.to_owned(),
        })
    }

    /// Validates and writes uploaded files into `(disk_name, path)`.
    pub async fn upload(
        &self,
        disk_name: &str,
        path: Option<&str>,
        files: Vec<UploadPayload>,
        overwrite: bool,
        user_id: Option<&str>,
    ) -> FmResult<UploadData> {
        let clean_disk = disk_name.trim();
        let clean_dir = normalize_optional_path(path)?.unwrap_or_default();
        let evaluator = self.acl.evaluator(user_id).await?;

        if files.is_empty() {
            evaluator.require_write(clean_disk, &clean_dir)?;
            self.ensure_path_visible(&clean_dir)?;
            return Err(FileManagerError::validation_field(
                "files",
                "At least one uploaded file is required.",
            ));
        }

        self.ensure_path_visible(&clean_dir)?;

        let max_batch = self.config.max_batch_items();
        if files.len() > max_batch {
            return Err(FileManagerError::validation_field(
                "files",
                format!("upload batch exceeds max_batch_items ({max_batch})"),
            ));
        }

        let max_kb = self.config.max_upload_file_size_kb();
        let allow_types = self.config.allow_file_types();

        struct PreparedUpload {
            stored_name: String,
            stored_path: String,
            extension: Option<String>,
            mime_type: Option<String>,
            bytes: Vec<u8>,
        }

        let mut prepared = Vec::with_capacity(files.len());
        for payload in files {
            let (final_name, stored_path) =
                self.resolve_upload_target_path(path, &payload.filename)?;
            evaluator.require_write(clean_disk, &stored_path)?;
            self.ensure_path_visible(&stored_path)?;

            if let Some(limit_kb) = max_kb {
                let limit_bytes = limit_kb.saturating_mul(1024);
                if payload.bytes.len() as u64 > limit_bytes {
                    return Err(FileManagerError::FileTooLarge(format!(
                        "`{final_name}` exceeds maximum upload size of {limit_kb} KB"
                    )));
                }
            }

            let (_, _, _, extension) = path_parts(&stored_path);
            validate_extension(allow_types, extension.as_deref(), &final_name)?;

            prepared.push(PreparedUpload {
                stored_name: final_name,
                stored_path,
                extension,
                mime_type: payload.content_type,
                bytes: payload.bytes,
            });
        }

        let mut lock_keys = self.lock_keys_with_ancestors(clean_disk, &clean_dir);
        for item in &prepared {
            lock_keys.extend(self.lock_keys_with_ancestors(clean_disk, &item.stored_path));
        }
        let _locks = global_path_locks().lock_paths(lock_keys).await;

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_dir).await?;

        let mut results = Vec::with_capacity(prepared.len());
        let mut skipped_count = 0usize;
        let mut newly_created = Vec::new();
        let store_metadata = self.config.store_metadata();

        let upload_outcome: FmResult<()> = async {
            for item in prepared {
                if disk
                    .directory_exists(&item.stored_path)
                    .await
                    .map_err(FileManagerError::from)?
                {
                    return Err(FileManagerError::AlreadyExists(format!(
                        "directory `{}` already exists on disk `{clean_disk}`",
                        item.stored_path
                    )));
                }

                let existed_before = disk
                    .exists(&item.stored_path)
                    .await
                    .map_err(FileManagerError::from)?;
                let byte_len = item.bytes.len() as u64;
                if !overwrite && existed_before {
                    skipped_count += 1;
                    results.push(UploadedFileResult {
                        name: item.stored_name,
                        path: item.stored_path,
                        size: byte_len,
                        mime_type: item.mime_type,
                        extension: item.extension,
                        skipped: true,
                        reason: Some("File already exists".to_owned()),
                    });
                    continue;
                }

                disk.put(&item.stored_path, item.bytes)
                    .await
                    .map_err(FileManagerError::from)?;
                if !existed_before {
                    newly_created.push(item.stored_path.clone());
                }

                let meta = disk
                    .metadata(&item.stored_path)
                    .await
                    .map_err(FileManagerError::from)?;
                let mime = meta.content_type.or(item.mime_type);

                if store_metadata {
                    let record = FileMetadataRecord {
                        disk: clean_disk.to_owned(),
                        path: item.stored_path.clone(),
                        name: item.stored_name.clone(),
                        entry_type: EntryType::File,
                        extension: item.extension.clone(),
                        mime_type: mime.clone(),
                        size: meta.size,
                        visibility: Visibility::Public,
                    };
                    self.metadata.upsert(&record).await?;
                }

                results.push(UploadedFileResult {
                    name: item.stored_name,
                    path: item.stored_path,
                    size: meta.size,
                    mime_type: mime,
                    extension: item.extension,
                    skipped: false,
                    reason: None,
                });
            }
            Ok(())
        }
        .await;

        if let Err(err) = upload_outcome {
            for created_path in newly_created.iter().rev() {
                let _ = disk.delete(created_path).await;
                if store_metadata {
                    let _ = self.metadata.delete(clean_disk, created_path).await;
                }
            }
            return Err(err);
        }

        Ok(UploadData {
            disk: clean_disk.to_owned(),
            path: clean_dir,
            uploaded: results,
            skipped_count,
        })
    }

    pub(crate) async fn authorize_delete_descendants(
        &self,
        disk_name: &str,
        items: &[DeleteItem],
        user_id: Option<&str>,
    ) -> FmResult<()> {
        let max_batch = self.config.max_batch_items();
        if items.len() > max_batch {
            return Err(FileManagerError::validation_field(
                "items",
                format!(
                    "Delete batch size ({}) exceeds limit of {max_batch}.",
                    items.len()
                ),
            ));
        }
        let clean_disk = disk_name.trim();
        let evaluator = self.acl.evaluator(user_id).await?;
        if items.is_empty() {
            if !evaluator.can_write_any_on_disk(clean_disk) {
                return Err(FileManagerError::Forbidden(format!(
                    "write permission denied on `{clean_disk}`"
                )));
            }
            return Err(FileManagerError::validation_field(
                "items",
                "At least one item must be specified for deletion.",
            ));
        }
        let mut dir_paths = Vec::new();
        for item in items {
            let clean = normalize_non_empty_path(&item.path)?;
            evaluator.require_write(clean_disk, &clean)?;
            self.ensure_path_visible(&clean)?;
            if matches!(item.entry_type, EntryType::Dir) {
                dir_paths.push(clean);
            }
        }
        if dir_paths.is_empty() || !evaluator.is_enabled() {
            return Ok(());
        }
        let disk = self.resolve_disk(clean_disk)?;
        let max_listing = self.config.max_listing_entries();
        for dir in dir_paths {
            if disk
                .directory_exists(&dir)
                .await
                .map_err(FileManagerError::from)?
            {
                let (subdirs, subfiles) = collect_directory_tree(&disk, &dir, max_listing).await?;
                for sub in subdirs {
                    evaluator.require_write(clean_disk, &sub)?;
                }
                for file in subfiles {
                    evaluator.require_write(clean_disk, &file)?;
                }
            }
        }
        Ok(())
    }

    /// Deletes one or more files and directories on `disk_name`.
    pub async fn delete(
        &self,
        disk_name: &str,
        items: Vec<DeleteItem>,
        user_id: Option<&str>,
    ) -> FmResult<DeleteData> {
        let clean_disk = disk_name.trim();
        let evaluator = self.acl.evaluator(user_id).await?;
        if items.is_empty() {
            if !evaluator.can_write_any_on_disk(clean_disk) {
                return Err(FileManagerError::Forbidden(format!(
                    "write permission denied on `{clean_disk}`"
                )));
            }
            return Err(FileManagerError::validation_field(
                "items",
                "At least one item must be specified for deletion.",
            ));
        }
        let max_batch = self.config.max_batch_items();
        if items.len() > max_batch {
            return Err(FileManagerError::validation_field(
                "items",
                format!(
                    "Delete batch size ({}) exceeds limit of {max_batch}.",
                    items.len()
                ),
            ));
        }

        let mut seen = BTreeSet::new();
        let mut normalized = Vec::with_capacity(items.len());
        for item in items {
            let clean = normalize_non_empty_path(&item.path)?;
            evaluator.require_write(clean_disk, &clean)?;
            self.ensure_path_visible(&clean)?;
            let is_dir = matches!(item.entry_type, EntryType::Dir);
            if seen.insert((is_dir, clean.clone())) {
                normalized.push(DeleteItem {
                    path: clean,
                    entry_type: item.entry_type,
                });
            }
        }

        let mut lock_keys = Vec::new();
        for item in &normalized {
            lock_keys.extend(self.lock_keys_with_ancestors(clean_disk, &item.path));
        }
        let _locks = global_path_locks().lock_paths(lock_keys).await;

        let disk = self.resolve_disk(clean_disk)?;
        let max_listing = self.config.max_listing_entries();
        for item in &normalized {
            let exists = match item.entry_type {
                EntryType::Dir => disk
                    .directory_exists(&item.path)
                    .await
                    .map_err(FileManagerError::from)?,
                EntryType::File => disk
                    .exists(&item.path)
                    .await
                    .map_err(FileManagerError::from)?,
            };
            if !exists {
                return Err(FileManagerError::NotFound(format!(
                    "{} `{}` not found on disk `{clean_disk}`",
                    item.entry_type, item.path
                )));
            }
            if matches!(item.entry_type, EntryType::Dir) && evaluator.is_enabled() {
                let (subdirs, subfiles) =
                    collect_directory_tree(&disk, &item.path, max_listing).await?;
                for sub in subdirs {
                    evaluator.require_write(clean_disk, &sub)?;
                }
                for file in subfiles {
                    evaluator.require_write(clean_disk, &file)?;
                }
            }
        }

        for item in &normalized {
            match item.entry_type {
                EntryType::Dir => {
                    disk.delete_directory(&item.path)
                        .await
                        .map_err(FileManagerError::from)?;
                    if self.config.store_metadata() {
                        self.metadata.delete_prefix(clean_disk, &item.path).await?;
                    }
                }
                EntryType::File => {
                    disk.delete(&item.path)
                        .await
                        .map_err(FileManagerError::from)?;
                    if self.config.store_metadata() {
                        self.metadata.delete(clean_disk, &item.path).await?;
                    }
                }
            }
        }

        Ok(DeleteData {
            disk: clean_disk.to_owned(),
            deleted: normalized,
        })
    }

    pub(crate) async fn authorize_paste_descendants(
        &self,
        dest_disk: &str,
        dest_path: Option<&str>,
        clipboard: &ClipboardPayload,
        user_id: Option<&str>,
    ) -> FmResult<()> {
        let clean_src_disk = clipboard.disk.trim();
        let clean_dst_disk = dest_disk.trim();
        let max_batch = self.config.max_batch_items();
        if clipboard
            .files
            .len()
            .saturating_add(clipboard.directories.len())
            > max_batch
        {
            return Err(FileManagerError::validation_field(
                "clipboard",
                format!("paste batch exceeds max_batch_items ({max_batch})"),
            ));
        }
        let dest_dir = normalize_optional_path(dest_path)?.unwrap_or_default();
        let evaluator = self.acl.evaluator(user_id).await?;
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
            self.ensure_path_visible(&dest_dir)?;
            return Err(FileManagerError::validation_field(
                "clipboard",
                "Clipboard must include at least one file or directory.",
            ));
        }
        evaluator.require_write(clean_dst_disk, &dest_dir)?;
        self.ensure_path_visible(&dest_dir)?;

        let all_sources = clipboard.files.iter().chain(clipboard.directories.iter());
        for raw_src in all_sources {
            let src = normalize_non_empty_path(raw_src)?;
            match clipboard.operation {
                PasteOperation::Copy => evaluator.require_read(clean_src_disk, &src)?,
                PasteOperation::Cut => evaluator.require_write(clean_src_disk, &src)?,
            }
            self.ensure_path_visible(&src)?;
            let (_, basename, _, _) = path_parts(&src);
            let dst = join_dest(&dest_dir, &basename);
            evaluator.require_write(clean_dst_disk, &dst)?;
            self.ensure_path_visible(&dst)?;
        }

        if clipboard.directories.is_empty() || !evaluator.is_enabled() {
            return Ok(());
        }

        let src_disk = self.resolve_disk(clean_src_disk)?;
        let max_listing = self.config.max_listing_entries();
        for raw_dir in &clipboard.directories {
            let src_dir = normalize_non_empty_path(raw_dir)?;
            if !src_disk
                .directory_exists(&src_dir)
                .await
                .map_err(FileManagerError::from)?
            {
                continue;
            }
            let (_, basename, _, _) = path_parts(&src_dir);
            let dst_dir = join_dest(&dest_dir, &basename);
            let (subdirs, subfiles) =
                collect_directory_tree(&src_disk, &src_dir, max_listing).await?;
            let prefix = format!("{}/", src_dir.trim_matches('/'));
            for rel in subdirs.into_iter().chain(subfiles) {
                if let Some(suffix) = rel.strip_prefix(&prefix) {
                    match clipboard.operation {
                        PasteOperation::Copy => evaluator.require_read(clean_src_disk, &rel)?,
                        PasteOperation::Cut => evaluator.require_write(clean_src_disk, &rel)?,
                    }
                    let target = format!("{dst_dir}/{suffix}");
                    evaluator.require_write(clean_dst_disk, &target)?;
                }
            }
        }
        Ok(())
    }

    /// Pastes (copies or cuts) clipboard files/directories to `(dest_disk, dest_path)`.
    pub async fn paste(
        &self,
        dest_disk: &str,
        dest_path: Option<&str>,
        clipboard: &ClipboardPayload,
        overwrite: bool,
        user_id: Option<&str>,
    ) -> FmResult<PasteData> {
        let clean_src_disk = clipboard.disk.trim();
        let clean_dst_disk = dest_disk.trim();
        let evaluator = self.acl.evaluator(user_id).await?;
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

        let clean_dest = normalize_optional_path(dest_path)?.unwrap_or_default();
        evaluator.require_write(clean_dst_disk, &clean_dest)?;
        self.ensure_path_visible(&clean_dest)?;

        let max_batch = self.config.max_batch_items();
        if clipboard
            .files
            .len()
            .saturating_add(clipboard.directories.len())
            > max_batch
        {
            return Err(FileManagerError::validation_field(
                "clipboard",
                format!("paste batch exceeds max_batch_items ({max_batch})"),
            ));
        }

        let mut lock_keys = self.lock_keys_with_ancestors(clean_dst_disk, &clean_dest);
        for raw_src in clipboard.files.iter().chain(clipboard.directories.iter()) {
            let clean_src = normalize_non_empty_path(raw_src)?;
            match clipboard.operation {
                PasteOperation::Copy => evaluator.require_read(clean_src_disk, &clean_src)?,
                PasteOperation::Cut => evaluator.require_write(clean_src_disk, &clean_src)?,
            }
            self.ensure_path_visible(&clean_src)?;
            lock_keys.extend(self.lock_keys_with_ancestors(clean_src_disk, &clean_src));
            let (_, basename, _, _) = path_parts(&clean_src);
            let dst_target = join_dest(&clean_dest, &basename);
            evaluator.require_write(clean_dst_disk, &dst_target)?;
            self.ensure_path_visible(&dst_target)?;
            lock_keys.extend(self.lock_keys_with_ancestors(clean_dst_disk, &dst_target));
        }

        let _locks = global_path_locks().lock_paths(lock_keys).await;
        let _ = self.resolve_disk(clean_src_disk)?;
        let _ = self.resolve_disk(clean_dst_disk)?;

        let transfer = TransferService::new(
            Arc::clone(&self.config),
            Arc::clone(&self.acl),
            Arc::clone(&self.metadata),
        )
        .with_disk_backings(self.disk_backings.clone());
        transfer
            .paste(dest_disk, dest_path, clipboard, overwrite, user_id)
            .await
    }

    pub(crate) async fn authorize_rename_descendants(
        &self,
        disk_name: &str,
        entry_type: EntryType,
        old_path: &str,
        new_name_or_path: &str,
        user_id: Option<&str>,
    ) -> FmResult<()> {
        let clean_disk = disk_name.trim();
        let (clean_old, clean_new) = self.resolve_rename_paths(old_path, new_name_or_path)?;
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_write(clean_disk, &clean_old)?;
        evaluator.require_write(clean_disk, &clean_new)?;
        self.ensure_path_visible(&clean_old)?;
        self.ensure_path_visible(&clean_new)?;

        if !matches!(entry_type, EntryType::Dir)
            || clean_old == clean_new
            || !evaluator.is_enabled()
        {
            return Ok(());
        }

        let disk = self.resolve_disk(clean_disk)?;
        if !disk
            .directory_exists(&clean_old)
            .await
            .map_err(FileManagerError::from)?
        {
            return Ok(());
        }
        let max_listing = self.config.max_listing_entries();
        let (subdirs, subfiles) = collect_directory_tree(&disk, &clean_old, max_listing).await?;
        let prefix = format!("{}/", clean_old.trim_matches('/'));
        for rel in subdirs.into_iter().chain(subfiles) {
            if let Some(suffix) = rel.strip_prefix(&prefix) {
                evaluator.require_write(clean_disk, &rel)?;
                let target = format!("{clean_new}/{suffix}");
                evaluator.require_write(clean_disk, &target)?;
            }
        }
        Ok(())
    }

    /// Renames a file or directory on `disk_name`.
    pub async fn rename(
        &self,
        disk_name: &str,
        entry_type: EntryType,
        old_path: &str,
        new_name_or_path: &str,
        user_id: Option<&str>,
    ) -> FmResult<RenameData> {
        let clean_disk = disk_name.trim();
        let (clean_old, clean_new) = self.resolve_rename_paths(old_path, new_name_or_path)?;
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_write(clean_disk, &clean_old)?;
        evaluator.require_write(clean_disk, &clean_new)?;
        self.ensure_path_visible(&clean_old)?;
        self.ensure_path_visible(&clean_new)?;

        if matches!(entry_type, EntryType::File) {
            let (_, new_basename, _, new_ext) = path_parts(&clean_new);
            validate_extension(
                self.config.allow_file_types(),
                new_ext.as_deref(),
                &new_basename,
            )?;
        }

        let mut lock_keys = self.lock_keys_with_ancestors(clean_disk, &clean_old);
        lock_keys.extend(self.lock_keys_with_ancestors(clean_disk, &clean_new));
        let _locks = global_path_locks().lock_paths(lock_keys).await;

        let disk = self.resolve_disk(clean_disk)?;
        let source_exists = match entry_type {
            EntryType::Dir => disk
                .directory_exists(&clean_old)
                .await
                .map_err(FileManagerError::from)?,
            EntryType::File => disk
                .exists(&clean_old)
                .await
                .map_err(FileManagerError::from)?,
        };
        if !source_exists {
            return Err(FileManagerError::NotFound(format!(
                "{entry_type} `{clean_old}` not found on disk `{clean_disk}`"
            )));
        }

        if clean_old == clean_new {
            return Ok(RenameData {
                disk: clean_disk.to_owned(),
                entry_type,
                old_path: clean_old,
                new_path: clean_new,
            });
        }

        if matches!(entry_type, EntryType::Dir) && is_same_or_descendant_ci(&clean_new, &clean_old)
        {
            return Err(FileManagerError::InvalidPath(format!(
                "cannot rename directory `{clean_old}` into descendant `{clean_new}`"
            )));
        }

        let max_listing = self.config.max_listing_entries();
        if matches!(entry_type, EntryType::Dir) && evaluator.is_enabled() {
            let (subdirs, subfiles) =
                collect_directory_tree(&disk, &clean_old, max_listing).await?;
            let prefix = format!("{}/", clean_old.trim_matches('/'));
            for rel in subdirs.into_iter().chain(subfiles) {
                if let Some(suffix) = rel.strip_prefix(&prefix) {
                    evaluator.require_write(clean_disk, &rel)?;
                    let target = format!("{clean_new}/{suffix}");
                    evaluator.require_write(clean_disk, &target)?;
                }
            }
        }

        let dest_occupied = disk
            .exists(&clean_new)
            .await
            .map_err(FileManagerError::from)?
            || disk
                .directory_exists(&clean_new)
                .await
                .map_err(FileManagerError::from)?;
        if dest_occupied {
            return Err(FileManagerError::AlreadyExists(format!(
                "target path `{clean_new}` already exists"
            )));
        }

        match entry_type {
            EntryType::File => {
                disk.move_to(&clean_old, &clean_new)
                    .await
                    .map_err(FileManagerError::from)?;
            }
            EntryType::Dir => {
                transfer_directory(
                    &disk,
                    &disk,
                    clean_disk,
                    clean_disk,
                    &clean_old,
                    &clean_new,
                    PasteOperation::Cut,
                    None,
                    max_listing,
                )
                .await?;
            }
        }

        if self.config.store_metadata()
            && let Err(err) = self
                .metadata
                .rename(
                    clean_disk,
                    &clean_old,
                    &clean_new,
                    matches!(entry_type, EntryType::Dir),
                )
                .await
        {
            match entry_type {
                EntryType::File => {
                    let _ = disk.move_to(&clean_new, &clean_old).await;
                }
                EntryType::Dir => {
                    let _ = transfer_directory(
                        &disk,
                        &disk,
                        clean_disk,
                        clean_disk,
                        &clean_new,
                        &clean_old,
                        PasteOperation::Cut,
                        None,
                        max_listing,
                    )
                    .await;
                }
            }
            return Err(err);
        }

        Ok(RenameData {
            disk: clean_disk.to_owned(),
            entry_type,
            old_path: clean_old,
            new_path: clean_new,
        })
    }

    /// Prepares a download [`FileResponse`] with `Content-Disposition: attachment`.
    pub async fn download(
        &self,
        disk_name: &str,
        path: &str,
        user_id: Option<&str>,
    ) -> FmResult<FileResponse> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_non_empty_path(path)?;
        self.acl
            .evaluator(user_id)
            .await?
            .require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let disk = self.resolve_disk(clean_disk)?;
        if !disk
            .exists(&clean_path)
            .await
            .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::NotFound(format!(
                "file `{clean_path}` not found on disk `{clean_disk}`"
            )));
        }
        let (_, basename, _, _) = path_parts(&clean_path);
        disk.download(&clean_path)
            .map(|res| res.name(basename))
            .map_err(FileManagerError::from)
    }

    /// Prepares an inline streaming [`FileResponse`] (supports HTTP byte-range `206` responses).
    pub async fn stream_file(
        &self,
        disk_name: &str,
        path: &str,
        user_id: Option<&str>,
    ) -> FmResult<FileResponse> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_non_empty_path(path)?;
        self.acl
            .evaluator(user_id)
            .await?
            .require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let disk = self.resolve_disk(clean_disk)?;
        if !disk
            .exists(&clean_path)
            .await
            .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::NotFound(format!(
                "file `{clean_path}` not found on disk `{clean_disk}`"
            )));
        }
        disk.response(&clean_path).map_err(FileManagerError::from)
    }

    /// Generates an `80x80` (or custom size) thumbnail without upscaling.
    pub async fn thumbnails(
        &self,
        disk_name: &str,
        path: &str,
        width: Option<u32>,
        height: Option<u32>,
        user_id: Option<&str>,
    ) -> FmResult<BinaryResponse> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_non_empty_path(path)?;
        self.acl
            .evaluator(user_id)
            .await?
            .require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        #[cfg(not(feature = "image"))]
        {
            let _ = (width, height);
            Err(FileManagerError::FeatureDisabled(
                "thumbnails require the `image` Cargo feature".to_owned(),
            ))
        }

        #[cfg(feature = "image")]
        {
            let req_w = width.unwrap_or(80);
            let req_h = height.unwrap_or(80);
            crate::services::image::validate_thumbnail_dimensions(req_w, req_h)?;

            let disk = self.resolve_disk(clean_disk)?;
            if !disk
                .exists(&clean_path)
                .await
                .map_err(FileManagerError::from)?
            {
                return Err(FileManagerError::NotFound(format!(
                    "file `{clean_path}` not found on disk `{clean_disk}`"
                )));
            }

            let meta = disk
                .metadata(&clean_path)
                .await
                .map_err(FileManagerError::from)?;
            let max_bytes = self.config.max_image_bytes();
            if meta.size > max_bytes {
                return Err(FileManagerError::FileTooLarge(format!(
                    "image `{clean_path}` exceeds max_image_bytes ({max_bytes})"
                )));
            }

            let bytes = disk
                .get_with_limit(&clean_path, max_bytes)
                .await
                .map_err(FileManagerError::from)?;
            let fallback_mime = meta.content_type;
            let rendered = laravel::task::spawn_blocking(move || {
                crate::services::image::render_thumbnail(
                    &bytes,
                    req_w,
                    req_h,
                    fallback_mime.as_deref(),
                    max_bytes,
                )
            })
            .await
            .map_err(|err| {
                FileManagerError::Internal(format!("thumbnail worker failed: {err}"))
            })??;

            Ok(BinaryResponse {
                bytes: rendered.bytes,
                content_type: rendered.content_type,
            })
        }
    }

    /// Returns inline image preview bytes for `(disk_name, path)`.
    pub async fn preview(
        &self,
        disk_name: &str,
        path: &str,
        user_id: Option<&str>,
    ) -> FmResult<BinaryResponse> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_non_empty_path(path)?;
        self.acl
            .evaluator(user_id)
            .await?
            .require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let disk = self.resolve_disk(clean_disk)?;
        if !disk
            .exists(&clean_path)
            .await
            .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::NotFound(format!(
                "file `{clean_path}` not found on disk `{clean_disk}`"
            )));
        }

        let meta = disk
            .metadata(&clean_path)
            .await
            .map_err(FileManagerError::from)?;
        let max_bytes = self.config.max_image_bytes();
        if meta.size > max_bytes {
            return Err(FileManagerError::FileTooLarge(format!(
                "file `{clean_path}` exceeds max_image_bytes ({max_bytes})"
            )));
        }

        let bytes = disk
            .get_with_limit(&clean_path, max_bytes)
            .await
            .map_err(FileManagerError::from)?;

        #[cfg(feature = "image")]
        {
            let rendered = crate::services::image::render_preview(
                &bytes,
                meta.content_type.as_deref(),
                max_bytes,
            )?;
            Ok(BinaryResponse {
                bytes: rendered.bytes,
                content_type: rendered.content_type,
            })
        }

        #[cfg(not(feature = "image"))]
        {
            Ok(BinaryResponse {
                bytes: bytes.to_vec(),
                content_type: meta
                    .content_type
                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
            })
        }
    }

    /// Resolves a public URL or signed temporary fallback URL for `(disk_name, path)`.
    pub async fn url(
        &self,
        disk_name: &str,
        path: &str,
        user_id: Option<&str>,
    ) -> FmResult<UrlData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_non_empty_path(path)?;
        self.acl
            .evaluator(user_id)
            .await?
            .require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        if self.config.presigned_block_active_web_extensions() {
            ensure_safe_presign_extension(&clean_path)?;
        }

        let disk = self.resolve_disk(clean_disk)?;
        if !disk
            .exists(&clean_path)
            .await
            .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::NotFound(format!(
                "file `{clean_path}` not found on disk `{clean_disk}`"
            )));
        }

        let resolved = match disk.url(&clean_path).await {
            Ok(url) => url,
            Err(_) => {
                let max_secs = self.config.presigned_max_ttl_seconds().max(1);
                let requested_secs = self.config.temporary_url_minutes().saturating_mul(60);
                let ttl_secs = requested_secs.clamp(1, max_secs);
                let ttl_i64 = i64::try_from(ttl_secs).unwrap_or(3600);
                disk.temporary_url(&clean_path, laravel::now().plus(ttl_i64.seconds()))
                    .await
                    .map_err(FileManagerError::from)?
            }
        };

        Ok(UrlData {
            disk: clean_disk.to_owned(),
            path: clean_path,
            url: resolved,
        })
    }

    /// Generates a signed temporary download URL for an existing file at `(disk_name, path)`.
    pub async fn presigned_url(
        &self,
        disk_name: &str,
        path: &str,
        expires_in_seconds: Option<u64>,
        user_id: Option<&str>,
    ) -> FmResult<PresignedUrlData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_non_empty_path(path)?;
        self.acl
            .evaluator(user_id)
            .await?
            .require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let ttl = self.resolve_presign_ttl(expires_in_seconds)?;

        if self.config.presigned_block_active_web_extensions() {
            ensure_safe_presign_extension(&clean_path)?;
        }

        let disk = self.resolve_disk(clean_disk)?;
        if !disk
            .exists(&clean_path)
            .await
            .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::NotFound(format!(
                "file `{clean_path}` not found on disk `{clean_disk}`"
            )));
        }

        let ttl_i64 = i64::try_from(ttl).unwrap_or(300);
        let expires = laravel::now().plus(ttl_i64.seconds());
        let expires_at = expires.timestamp().as_second();

        let url = disk
            .temporary_url(&clean_path, &expires)
            .await
            .map_err(FileManagerError::from)?;

        Ok(PresignedUrlData {
            disk: clean_disk.to_owned(),
            path: clean_path,
            url,
            method: "GET".to_owned(),
            expires_in_seconds: ttl,
            expires_at,
        })
    }

    /// Generates a signed temporary upload URL (`PUT`) and required signed headers for
    /// uploading a file directly to `(disk_name, path, name)`.
    ///
    /// Note on `laravel-rust 0.1.4` upstream driver bounds: `Disk::temporary_upload_url` cannot
    /// enforce `max_upload_file_size_kb` across S3/Laravel Cloud (signs only `host`), mounted
    /// `LocalDisk` (uses framework `LimitUploads::DEFAULT` = 16 MiB), or `ReadThrough` (delegates
    /// to primary), and cannot bind `Content-Type` or single-use `If-None-Match` constraints. When
    /// `max_upload_file_size_kb` is configured, issuing presigned upload URLs fails closed unless
    /// `presigned_allow_unconstrained_uploads` (`FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS`) is `true`.
    pub async fn presigned_upload_url(
        &self,
        disk_name: &str,
        path: Option<&str>,
        name: &str,
        overwrite: bool,
        expires_in_seconds: Option<u64>,
        user_id: Option<&str>,
    ) -> FmResult<PresignedUploadUrlData> {
        let clean_disk = disk_name.trim();
        let clean_parent = normalize_optional_path(path)?.unwrap_or_default();
        let raw_name = sanitize_filename(name)?;
        let target_path = self.resolve_presigned_upload_path(path, name)?;
        self.acl
            .evaluator(user_id)
            .await?
            .require_write(clean_disk, &target_path)?;
        self.ensure_path_visible(&clean_parent)?;
        self.ensure_path_visible(&target_path)?;

        let ttl = self.resolve_presign_ttl(expires_in_seconds)?;
        let (_, final_name, _, extension) = path_parts(&target_path);

        validate_extension(
            self.config.allow_file_types(),
            extension.as_deref(),
            &final_name,
        )?;

        if self.config.presigned_block_active_web_extensions() {
            ensure_safe_presign_extension(&raw_name)?;
            ensure_safe_presign_extension(&target_path)?;
        }

        if self.config.max_upload_file_size_kb().is_some()
            && !self.config.presigned_allow_unconstrained_uploads()
        {
            return Err(FileManagerError::FeatureDisabled(
                "presigned upload URLs cannot enforce max_upload_file_size_kb in laravel-rust 0.1.4; use POST /upload or enable FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS".to_owned(),
            ));
        }

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_parent).await?;

        if disk
            .directory_exists(&target_path)
            .await
            .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::AlreadyExists(format!(
                "directory `{target_path}` already exists on disk `{clean_disk}`"
            )));
        }

        if !overwrite
            && disk
                .exists(&target_path)
                .await
                .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::AlreadyExists(format!(
                "file `{target_path}` already exists on disk `{clean_disk}`"
            )));
        }

        let ttl_i64 = i64::try_from(ttl).unwrap_or(300);
        let expires = laravel::now().plus(ttl_i64.seconds());
        let expires_at = expires.timestamp().as_second();

        let signed = disk
            .temporary_upload_url(&target_path, &expires)
            .await
            .map_err(FileManagerError::from)?;

        let mut headers = BTreeMap::new();
        for (header_name, header_value) in &signed.headers {
            if let Ok(val) = header_value.to_str() {
                headers.insert(header_name.as_str().to_owned(), val.to_owned());
            }
        }

        Ok(PresignedUploadUrlData {
            disk: clean_disk.to_owned(),
            path: target_path,
            url: signed.url,
            method: signed.method.as_str().to_owned(),
            headers,
            expires_in_seconds: ttl,
            expires_at,
        })
    }

    fn resolve_presign_ttl(&self, requested: Option<u64>) -> FmResult<u64> {
        let max_ttl = self.config.presigned_max_ttl_seconds().max(1);
        let default_ttl = self
            .config
            .presigned_default_ttl_seconds()
            .clamp(1, max_ttl);
        let ttl = requested.unwrap_or(default_ttl);
        if ttl == 0 || ttl > max_ttl {
            return Err(FileManagerError::validation_field(
                "expires_in_seconds",
                format!("expires_in_seconds must be between 1 and {max_ttl}"),
            ));
        }
        Ok(ttl)
    }

    /// Returns detailed file or directory metadata for `(disk_name, path)`.
    pub async fn info(
        &self,
        disk_name: &str,
        path: &str,
        user_id: Option<&str>,
    ) -> FmResult<FileInfoData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_non_empty_path(path)?;
        let (_, name, _, extension) = path_parts(&clean_path);
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let acl_level = evaluator
            .is_enabled()
            .then(|| evaluator.access_level(clean_disk, &clean_path));

        let disk = self.resolve_disk(clean_disk)?;
        if disk
            .exists(&clean_path)
            .await
            .map_err(FileManagerError::from)?
        {
            let meta = disk
                .metadata(&clean_path)
                .await
                .map_err(FileManagerError::from)?;
            return Ok(FileInfoData {
                disk: clean_disk.to_owned(),
                path: clean_path,
                name,
                entry_type: EntryType::File,
                extension,
                mime_type: meta.content_type,
                size: meta.size,
                timestamp: system_time_to_unix(meta.last_modified),
                visibility: Visibility::Public,
                acl: acl_level,
            });
        }

        if disk
            .directory_exists(&clean_path)
            .await
            .map_err(FileManagerError::from)?
        {
            return Ok(FileInfoData {
                disk: clean_disk.to_owned(),
                path: clean_path,
                name,
                entry_type: EntryType::Dir,
                extension: None,
                mime_type: None,
                size: 0,
                timestamp: None,
                visibility: Visibility::Public,
                acl: acl_level,
            });
        }

        Err(FileManagerError::NotFound(format!(
            "path `{clean_path}` not found on disk `{clean_disk}`"
        )))
    }

    /// Creates a directory at `(disk_name, path, name)`.
    pub async fn create_directory(
        &self,
        disk_name: &str,
        path: Option<&str>,
        name: &str,
        user_id: Option<&str>,
    ) -> FmResult<CreateDirectoryData> {
        let clean_disk = disk_name.trim();
        let clean_parent = normalize_optional_path(path)?.unwrap_or_default();
        let target = new_path(
            (!clean_parent.is_empty()).then_some(clean_parent.as_str()),
            name,
        )?;
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_write(clean_disk, &target)?;
        self.ensure_path_visible(&clean_parent)?;
        self.ensure_path_visible(&target)?;

        let _locks = global_path_locks()
            .lock_paths(self.lock_keys_with_ancestors(clean_disk, &target))
            .await;

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_parent).await?;

        if disk.exists(&target).await.map_err(FileManagerError::from)?
            || disk
                .directory_exists(&target)
                .await
                .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::AlreadyExists(format!(
                "path `{target}` already exists"
            )));
        }

        disk.make_directory(&target)
            .await
            .map_err(FileManagerError::from)?;

        if self.config.store_metadata()
            && let Err(err) = self
                .metadata
                .upsert(&FileMetadataRecord::directory(clean_disk, &target))
                .await
        {
            let _ = disk.delete_directory(&target).await;
            return Err(err);
        }

        let (dirname, basename, _, _) = path_parts(&target);
        let acl_level = evaluator
            .is_enabled()
            .then(|| evaluator.access_level(clean_disk, &target));

        let directory = DirectoryEntry {
            path: target.clone(),
            dirname: dirname.clone(),
            basename: basename.clone(),
            timestamp: None,
            entry_type: EntryType::Dir,
            visibility: Visibility::Public,
            acl: acl_level,
        };

        let tree_node = TreeDirectoryEntry {
            path: target,
            dirname,
            basename,
            timestamp: None,
            entry_type: EntryType::Dir,
            props: TreeProps {
                has_subdirectories: false,
            },
            acl: acl_level,
        };

        Ok(CreateDirectoryData {
            disk: clean_disk.to_owned(),
            path: clean_parent,
            directory,
            tree: vec![tree_node],
        })
    }

    /// Checks whether a directory exists at `(disk_name, path)`.
    pub async fn directory_exists(
        &self,
        disk_name: &str,
        path: &str,
        user_id: Option<&str>,
    ) -> FmResult<DirectoryExistsData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_path(path)?;
        self.acl
            .evaluator(user_id)
            .await?
            .require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let disk = self.resolve_disk(clean_disk)?;
        let exists = if clean_path.is_empty() {
            true
        } else {
            disk.directory_exists(&clean_path)
                .await
                .map_err(FileManagerError::from)?
        };

        Ok(DirectoryExistsData {
            disk: clean_disk.to_owned(),
            path: clean_path,
            exists,
        })
    }

    /// Creates a new file at `(disk_name, path, name)` with optional initial text content.
    pub async fn create_file(
        &self,
        disk_name: &str,
        path: Option<&str>,
        name: &str,
        content: Option<String>,
        user_id: Option<&str>,
    ) -> FmResult<CreateFileData> {
        let clean_disk = disk_name.trim();
        let clean_parent = normalize_optional_path(path)?.unwrap_or_default();
        let (final_name, target) = self.resolve_upload_target_path(path, name)?;
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_write(clean_disk, &target)?;
        self.ensure_path_visible(&clean_parent)?;
        self.ensure_path_visible(&target)?;

        let (_, _, _, ext) = path_parts(&target);
        validate_extension(self.config.allow_file_types(), ext.as_deref(), &final_name)?;

        let body = content.unwrap_or_default();
        if let Some(limit_kb) = self.config.max_upload_file_size_kb()
            && body.len() as u64 > limit_kb.saturating_mul(1024)
        {
            return Err(FileManagerError::FileTooLarge(format!(
                "`{final_name}` exceeds maximum upload size of {limit_kb} KB"
            )));
        }

        let _locks = global_path_locks()
            .lock_paths(self.lock_keys_with_ancestors(clean_disk, &target))
            .await;

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_parent).await?;

        if disk.exists(&target).await.map_err(FileManagerError::from)?
            || disk
                .directory_exists(&target)
                .await
                .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::AlreadyExists(format!(
                "path `{target}` already exists"
            )));
        }

        disk.put(&target, body)
            .await
            .map_err(FileManagerError::from)?;

        let mut file = match build_file_entry(&disk, &target).await {
            Ok(entry) => entry,
            Err(err) => {
                let _ = disk.delete(&target).await;
                return Err(err);
            }
        };
        if evaluator.is_enabled() {
            file.acl = Some(evaluator.access_level(clean_disk, &target));
        }

        if self.config.store_metadata() {
            let record = match build_file_record(clean_disk, &disk, &target).await {
                Ok(rec) => rec,
                Err(err) => {
                    let _ = disk.delete(&target).await;
                    return Err(err);
                }
            };
            if let Err(err) = self.metadata.upsert(&record).await {
                let _ = disk.delete(&target).await;
                return Err(err);
            }
        }

        Ok(CreateFileData {
            disk: clean_disk.to_owned(),
            path: target,
            file,
        })
    }

    /// Replaces the contents of an existing file at `(disk_name, path, payload.filename)`.
    pub async fn update_file(
        &self,
        disk_name: &str,
        path: Option<&str>,
        payload: UploadPayload,
        user_id: Option<&str>,
    ) -> FmResult<UpdateFileData> {
        let clean_disk = disk_name.trim();
        let clean_parent = normalize_optional_path(path)?.unwrap_or_default();
        let safe_name = sanitize_filename(&payload.filename)?;
        let target = new_path(
            (!clean_parent.is_empty()).then_some(clean_parent.as_str()),
            &safe_name,
        )?;
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_write(clean_disk, &target)?;
        self.ensure_path_visible(&clean_parent)?;
        self.ensure_path_visible(&target)?;

        if let Some(limit_kb) = self.config.max_upload_file_size_kb()
            && payload.bytes.len() as u64 > limit_kb.saturating_mul(1024)
        {
            return Err(FileManagerError::FileTooLarge(format!(
                "`{safe_name}` exceeds maximum upload size of {limit_kb} KB"
            )));
        }

        let (_, _, _, ext) = path_parts(&target);
        validate_extension(self.config.allow_file_types(), ext.as_deref(), &safe_name)?;

        let _locks = global_path_locks()
            .lock_paths(self.lock_keys_with_ancestors(clean_disk, &target))
            .await;

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_parent).await?;

        if !disk.exists(&target).await.map_err(FileManagerError::from)? {
            return Err(FileManagerError::NotFound(format!(
                "file `{target}` not found on disk `{clean_disk}`"
            )));
        }

        disk.put(&target, payload.bytes)
            .await
            .map_err(FileManagerError::from)?;

        let mut file = build_file_entry(&disk, &target).await?;
        if evaluator.is_enabled() {
            file.acl = Some(evaluator.access_level(clean_disk, &target));
        }

        if self.config.store_metadata() {
            let record = build_file_record(clean_disk, &disk, &target).await?;
            self.metadata.upsert(&record).await?;
        }

        Ok(UpdateFileData {
            disk: clean_disk.to_owned(),
            path: target,
            file,
        })
    }

    #[cfg(feature = "zip")]
    pub(crate) async fn authorize_unzip_entries(
        &self,
        disk_name: &str,
        archive_path: &str,
        folder: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<()> {
        let clean_disk = disk_name.trim();
        let clean_archive = normalize_non_empty_path(archive_path)?;
        let target_folder = crate::path::resolve_unzip_target_folder(&clean_archive, folder)?;
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_read(clean_disk, &clean_archive)?;
        evaluator.require_write(clean_disk, &target_folder)?;
        self.ensure_path_visible(&clean_archive)?;
        self.ensure_path_visible(&target_folder)?;

        let disk = self.resolve_disk(clean_disk)?;
        let svc = ZipService::new(
            Arc::clone(&self.config),
            Arc::clone(&self.acl),
            Arc::clone(&self.metadata),
        );
        svc.preflight_extract_acl(clean_disk, &disk, &clean_archive, folder, user_id)
            .await
    }

    /// Creates a `.zip` archive from `elements` at `(disk_name, path, name)`.
    #[cfg(feature = "zip")]
    pub async fn zip(
        &self,
        disk_name: &str,
        path: Option<&str>,
        name: &str,
        elements: &ZipElements,
        user_id: Option<&str>,
    ) -> FmResult<ZipData> {
        let clean_disk = disk_name.trim();
        let clean_base = normalize_optional_path(path)?.unwrap_or_default();
        let mut archive_name = sanitize_filename(name)?;
        if !archive_name.to_ascii_lowercase().ends_with(".zip") {
            archive_name.push_str(".zip");
        }
        let archive_path = new_path(
            (!clean_base.is_empty()).then_some(clean_base.as_str()),
            &archive_name,
        )?;

        let evaluator = self.acl.evaluator(user_id).await?;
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

        evaluator.require_write(clean_disk, &archive_path)?;
        self.ensure_path_visible(&clean_base)?;
        self.ensure_path_visible(&archive_path)?;

        let max_batch = self.config.max_batch_items();
        if element_count > max_batch {
            return Err(FileManagerError::validation_field(
                "elements",
                format!("zip element batch exceeds max_batch_items ({max_batch})"),
            ));
        }

        let mut lock_keys = self.lock_keys_with_ancestors(clean_disk, &archive_path);
        for raw in elements.files.iter().chain(elements.directories.iter()) {
            let clean_src = normalize_non_empty_path(raw)?;
            evaluator.require_read(clean_disk, &clean_src)?;
            self.ensure_path_visible(&clean_src)?;
            lock_keys.extend(self.lock_keys_with_ancestors(clean_disk, &clean_src));
        }
        let _locks = global_path_locks().lock_paths(lock_keys).await;

        let disk = self.resolve_disk(clean_disk)?;
        let svc = ZipService::new(
            Arc::clone(&self.config),
            Arc::clone(&self.acl),
            Arc::clone(&self.metadata),
        );
        svc.create_archive(clean_disk, &disk, path, name, elements, user_id)
            .await
    }

    /// Extracts a `.zip` archive at `(disk_name, path)` into optional `folder`.
    #[cfg(feature = "zip")]
    pub async fn unzip(
        &self,
        disk_name: &str,
        path: &str,
        folder: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<UnzipData> {
        let clean_disk = disk_name.trim();
        let clean_archive = normalize_non_empty_path(path)?;
        let target_folder = crate::path::resolve_unzip_target_folder(&clean_archive, folder)?;
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_read(clean_disk, &clean_archive)?;
        evaluator.require_write(clean_disk, &target_folder)?;
        self.ensure_path_visible(&clean_archive)?;
        self.ensure_path_visible(&target_folder)?;

        let mut lock_keys = self.lock_keys_with_ancestors(clean_disk, &clean_archive);
        lock_keys.extend(self.lock_keys_with_ancestors(clean_disk, &target_folder));
        let _locks = global_path_locks().lock_paths(lock_keys).await;

        let disk = self.resolve_disk(clean_disk)?;
        let svc = ZipService::new(
            Arc::clone(&self.config),
            Arc::clone(&self.acl),
            Arc::clone(&self.metadata),
        );
        svc.extract_archive(clean_disk, &disk, &clean_archive, folder, user_id)
            .await
    }

    async fn ensure_directory_exists(&self, disk: &Disk, clean_dir: &str) -> FmResult<()> {
        if clean_dir.is_empty() {
            return Ok(());
        }
        if !disk
            .directory_exists(clean_dir)
            .await
            .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::NotFound(format!(
                "directory `{clean_dir}` not found"
            )));
        }
        Ok(())
    }
}

struct TreeScanContext<'a> {
    disk_name: &'a str,
    show_hidden: bool,
    hide_acl: bool,
    max_entries: usize,
    scanned_entries: usize,
}

async fn has_visible_subdirectories(
    disk: &Disk,
    evaluator: &AclEvaluator,
    dir_path: &str,
    ctx: &mut TreeScanContext<'_>,
) -> FmResult<bool> {
    let mut stream = disk.directories(dir_path);
    while let Some(child) = stream.try_next().await.map_err(FileManagerError::from)? {
        ctx.scanned_entries = ctx.scanned_entries.saturating_add(1);
        if ctx.scanned_entries > ctx.max_entries {
            return Err(FileManagerError::InvalidPath(format!(
                "tree subdirectory scan exceeded max_listing_entries limit ({})",
                ctx.max_entries
            )));
        }
        let norm = normalize_non_empty_path(&child)?;
        if !ctx.show_hidden && is_hidden(&norm) {
            continue;
        }
        if ctx.hide_acl && evaluator.access_level(ctx.disk_name, &norm) == AccessLevel::Deny {
            continue;
        }
        return Ok(true);
    }

    Ok(false)
}

async fn build_file_entry(disk: &Disk, clean_path: &str) -> FmResult<FileEntry> {
    let meta = disk
        .metadata(clean_path)
        .await
        .map_err(FileManagerError::from)?;
    let (dirname, basename, filename, extension) = path_parts(clean_path);
    Ok(FileEntry {
        path: clean_path.to_owned(),
        dirname,
        basename,
        filename,
        extension,
        entry_type: EntryType::File,
        size: meta.size,
        timestamp: system_time_to_unix(meta.last_modified),
        visibility: Visibility::Public,
        mime_type: meta.content_type,
        acl: None,
    })
}

fn system_time_to_unix(time: Option<std::time::SystemTime>) -> Option<i64> {
    let st = time?;
    let secs = st.duration_since(UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(secs).ok()
}
