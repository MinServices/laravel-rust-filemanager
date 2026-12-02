//! Delete, directory creation, file creation, and file content update operations for [`FileManager`].

use std::collections::BTreeSet;

use laravel::storage::Disk;

use super::listing::build_file_entry;
use super::{FileManager, global_path_locks};
use crate::acl::AclEvaluator;
use crate::error::{FileManagerError, FmResult};
use crate::path::{
    new_path, normalize_non_empty_path, normalize_optional_path, path_parts, sanitize_filename,
    validate_extension,
};
use crate::services::transfer::{build_file_record, collect_directory_tree};
use crate::types::{
    CreateDirectoryData, CreateFileData, DeleteData, DeleteItem, DirectoryEntry, EntryType,
    FileMetadataRecord, TreeDirectoryEntry, TreeProps, UpdateFileData, UploadPayload, Visibility,
};

impl FileManager {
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
            return empty_delete_acl_or_validation(&evaluator, clean_disk);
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
            authorize_existing_dir_tree_write(&disk, &evaluator, clean_disk, &dir, max_listing)
                .await?;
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
            return empty_delete_acl_or_validation(&evaluator, clean_disk);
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
            verify_delete_target(&disk, &evaluator, clean_disk, item, max_listing).await?;
        }

        let store_metadata = self.config.store_metadata();
        for item in &normalized {
            self.delete_single_item(&disk, clean_disk, item, store_metadata)
                .await?;
        }

        Ok(DeleteData {
            disk: clean_disk.to_owned(),
            deleted: normalized,
        })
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
            self.persist_created_file_metadata(&disk, clean_disk, &target)
                .await?;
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

    async fn delete_single_item(
        &self,
        disk: &Disk,
        clean_disk: &str,
        item: &DeleteItem,
        store_metadata: bool,
    ) -> FmResult<()> {
        match item.entry_type {
            EntryType::Dir => {
                disk.delete_directory(&item.path)
                    .await
                    .map_err(FileManagerError::from)?;
                if store_metadata {
                    self.metadata.delete_prefix(clean_disk, &item.path).await?;
                }
            }
            EntryType::File => {
                disk.delete(&item.path)
                    .await
                    .map_err(FileManagerError::from)?;
                if store_metadata {
                    self.metadata.delete(clean_disk, &item.path).await?;
                }
            }
        }
        Ok(())
    }

    async fn persist_created_file_metadata(
        &self,
        disk: &Disk,
        clean_disk: &str,
        target: &str,
    ) -> FmResult<()> {
        let record = match build_file_record(clean_disk, disk, target).await {
            Ok(rec) => rec,
            Err(err) => {
                let _ = disk.delete(target).await;
                return Err(err);
            }
        };
        if let Err(err) = self.metadata.upsert(&record).await {
            let _ = disk.delete(target).await;
            return Err(err);
        }
        Ok(())
    }
}

fn empty_delete_acl_or_validation<T>(evaluator: &AclEvaluator, clean_disk: &str) -> FmResult<T> {
    if !evaluator.can_write_any_on_disk(clean_disk) {
        return Err(FileManagerError::Forbidden(format!(
            "write permission denied on `{clean_disk}`"
        )));
    }
    Err(FileManagerError::validation_field(
        "items",
        "At least one item must be specified for deletion.",
    ))
}

async fn authorize_existing_dir_tree_write(
    disk: &Disk,
    evaluator: &AclEvaluator,
    clean_disk: &str,
    dir: &str,
    max_listing: usize,
) -> FmResult<()> {
    if !disk
        .directory_exists(dir)
        .await
        .map_err(FileManagerError::from)?
    {
        return Ok(());
    }
    let (subdirs, subfiles) = collect_directory_tree(disk, dir, max_listing).await?;
    for sub in subdirs {
        evaluator.require_write(clean_disk, &sub)?;
    }
    for file in subfiles {
        evaluator.require_write(clean_disk, &file)?;
    }
    Ok(())
}

async fn verify_delete_target(
    disk: &Disk,
    evaluator: &AclEvaluator,
    clean_disk: &str,
    item: &DeleteItem,
    max_listing: usize,
) -> FmResult<()> {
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
        let (subdirs, subfiles) = collect_directory_tree(disk, &item.path, max_listing).await?;
        for sub in subdirs {
            evaluator.require_write(clean_disk, &sub)?;
        }
        for file in subfiles {
            evaluator.require_write(clean_disk, &file)?;
        }
    }
    Ok(())
}
