//! Binary download, byte-range streaming, image thumbnails, and inline previews for [`FileManager`].

use laravel::storage::FileResponse;

use super::{BinaryResponse, FileManager};
use crate::error::{FileManagerError, FmResult};
use crate::path::{normalize_non_empty_path, path_parts};

impl FileManager {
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
}
