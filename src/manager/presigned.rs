//! Public URLs and signed temporary download/upload URLs with XSS and TTL safeguards.

use std::collections::BTreeMap;

use laravel::time::{Dates, ToSpan};

use super::FileManager;
use crate::error::{FileManagerError, FmResult};
use crate::path::{
    ensure_safe_presign_extension, normalize_non_empty_path, normalize_optional_path, path_parts,
    sanitize_filename, validate_extension,
};
use crate::types::{PresignedUploadUrlData, PresignedUrlData, UrlData};

impl FileManager {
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
    /// Note on `laravel-rust 0.2.0` upstream driver bounds: `Disk::temporary_upload_url` cannot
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
                "presigned upload URLs cannot enforce max_upload_file_size_kb in laravel-rust 0.2.0; use POST /upload or enable FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS".to_owned(),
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
}
