//! Zip archive creation and extraction wrappers with ACL, batch, and path locking for [`FileManager`].

use std::sync::Arc;

use super::{FileManager, global_path_locks};
use crate::error::{FileManagerError, FmResult};
use crate::path::{
    new_path, normalize_non_empty_path, normalize_optional_path, resolve_unzip_target_folder,
    sanitize_filename,
};
use crate::services::zip::ZipService;
use crate::types::{UnzipData, ZipData, ZipElements};

impl FileManager {
    pub(crate) async fn authorize_unzip_entries(
        &self,
        disk_name: &str,
        archive_path: &str,
        folder: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<()> {
        let clean_disk = disk_name.trim();
        let clean_archive = normalize_non_empty_path(archive_path)?;
        let target_folder = resolve_unzip_target_folder(&clean_archive, folder)?;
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
    pub async fn unzip(
        &self,
        disk_name: &str,
        path: &str,
        folder: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<UnzipData> {
        let clean_disk = disk_name.trim();
        let clean_archive = normalize_non_empty_path(path)?;
        let target_folder = resolve_unzip_target_folder(&clean_archive, folder)?;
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
}
