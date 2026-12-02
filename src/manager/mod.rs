//! Core [`FileManager`] domain service implementing all file, directory, transfer, media,
//! and archive operations.

#[cfg(feature = "zip")]
mod archive;
mod listing;
mod locking;
mod media;
mod mutations;
mod presigned;
mod transfer_ops;
mod upload;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use laravel::storage::{self, Disk};

use crate::acl::AclService;
use crate::config::ConfigRepository;
use crate::error::{FileManagerError, FmResult};
use crate::path::{
    is_hidden, new_path, normalize_non_empty_path, normalize_optional_path, rename_path,
    sanitize_filename, slugify_filename,
};
use crate::store::FileMetadataStore;

pub(crate) use locking::DiskBackingIdentity;
use locking::global_path_locks;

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
