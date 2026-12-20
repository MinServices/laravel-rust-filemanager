//! Route-aware ACL enforcement middleware ([`FileManagerAcl`]).

use std::sync::Arc;

use laravel::http::{IntoResponse, Middleware, Next, Request, Response, header};
use laravel::time::ToSpan;

use crate::error::{FileManagerError, FmResult};
use crate::path::{new_path, normalize_non_empty_path, normalize_optional_path, sanitize_filename};
use crate::provider::{FileManagerState, ResolvedUserId};

use super::handlers;
use super::request::{
    CreateDirectoryInput, CreateFileInput, DeleteInput, DiskPathQuery, DiskQuery, PasteInput,
    PresignedUploadUrlInput, RenameInput, RequiredDiskPathQuery, ThumbnailQuery, UpdateFileInput,
    UploadMetaInput, extract_optional_disk_path, extract_presigned_url_input,
    extract_required_disk_path, extract_upload_target_names,
};
#[cfg(feature = "zip")]
use super::request::{UnzipInput, ZipInput};

/// Enforces ACL read (`>= 1`) and write (`== 2`) rules across every affected path of each
/// file manager endpoint.
///
/// Mirrors PHP `FileManagerACL` middleware semantics, failing closed with HTTP `403 Forbidden`
/// [`crate::error::ApiErrorResponse`] JSON payloads.
#[derive(Clone)]
pub struct FileManagerAcl {
    state: Arc<FileManagerState>,
}

impl FileManagerAcl {
    /// Creates middleware backed by shared [`FileManagerState`].
    #[must_use]
    pub fn new(state: Arc<FileManagerState>) -> Self {
        Self { state }
    }

    async fn check(&self, request: &mut Request) -> FmResult<()> {
        // Laravel 0.4 only rejects a known length up front if it exceeds both body limits.
        if is_multipart_request(request)
            && !request.route_is(handlers::upload)
            && !request.route_is(handlers::update_file)
        {
            if request
                .header("content-length")
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|bytes| bytes > 0)
            {
                return Err(FileManagerError::FileTooLarge(
                    "this endpoint accepts no multipart data".to_owned(),
                ));
            }
            return Err(FileManagerError::UnsupportedMediaType(
                "multipart/form-data is not supported on this endpoint".to_owned(),
            ));
        }

        if !self.state.manager.acl().is_enabled() {
            return Ok(());
        }

        let user_id = self.state.resolve_user_id(request).await?;
        request
            .extensions_mut()
            .insert(ResolvedUserId(user_id.clone()));
        let uid = user_id.as_deref();

        if request.route_is(handlers::initialize) {
            let evaluator = self.state.manager.acl().evaluator(uid).await?;
            let allowed = self
                .state
                .manager
                .config()
                .disk_list()
                .iter()
                .any(|d| evaluator.can_access_disk(d));
            if !allowed {
                return Err(FileManagerError::Forbidden(
                    "no readable disks permitted for caller".to_owned(),
                ));
            }
            return Ok(());
        }

        if request.route_is(handlers::select_disk) {
            let q: DiskQuery = request.query().await?;
            let clean_disk = q.disk.trim();
            let evaluator = self.state.manager.acl().evaluator(uid).await?;
            if !evaluator.can_access_disk(clean_disk) {
                return Err(FileManagerError::Forbidden(format!(
                    "disk access denied on `{clean_disk}`"
                )));
            }
            if !self
                .state
                .manager
                .config()
                .disk_list()
                .iter()
                .any(|d| d == clean_disk)
            {
                return Err(FileManagerError::InvalidDisk(format!(
                    "disk `{clean_disk}` is not configured in disk_list"
                )));
            }
            return Ok(());
        }

        if request.route_is(handlers::content) || request.route_is(handlers::tree) {
            let q: DiskPathQuery = request.query().await?;
            let path = normalize_optional_path(q.path.as_deref())?.unwrap_or_default();
            return self.require_read(&q.disk, &path, uid).await;
        }

        if request.route_is(handlers::download)
            || request.route_is(handlers::preview)
            || request.route_is(handlers::url)
            || request.route_is(handlers::stream_file)
        {
            let q: RequiredDiskPathQuery = request.query().await?;
            let path = normalize_non_empty_path(&q.path)?;
            return self.require_read(&q.disk, &path, uid).await;
        }

        if request.route_is(handlers::thumbnails) {
            let q: ThumbnailQuery = request.query().await?;
            let path = normalize_non_empty_path(&q.path)?;
            return self.require_read(&q.disk, &path, uid).await;
        }

        let is_get = *request.method() == laravel::http::Method::GET;
        if is_get && request.route_is(handlers::info) {
            let input = extract_required_disk_path(request).await?;
            let path = normalize_non_empty_path(&input.path)?;
            return self.require_read(&input.disk, &path, uid).await;
        }
        if is_get && request.route_is(handlers::presigned_url) {
            let input = extract_presigned_url_input(request).await?;
            let path = normalize_non_empty_path(&input.path)?;
            return self.require_read(&input.disk, &path, uid).await;
        }
        if is_get && request.route_is(handlers::directory_exists) {
            let input = extract_optional_disk_path(request).await?;
            let path = normalize_optional_path(input.path.as_deref())?.unwrap_or_default();
            return self.require_read(&input.disk, &path, uid).await;
        }

        let is_read_body_route = request.route_is(handlers::info)
            || request.route_is(handlers::presigned_url)
            || request.route_is(handlers::directory_exists);
        let is_upload_route =
            request.route_is(handlers::upload) || request.route_is(handlers::update_file);
        let is_known_write_route = is_upload_route
            || request.route_is(handlers::presigned_upload_url)
            || request.route_is(handlers::create_directory)
            || request.route_is(handlers::create_file)
            || request.route_is(handlers::delete)
            || request.route_is(handlers::rename)
            || request.route_is(handlers::paste)
            || Self::is_zip_route(request);

        if !is_read_body_route && !is_known_write_route {
            return Err(FileManagerError::Forbidden(
                "route is not authorized by FileManagerAcl".to_owned(),
            ));
        }

        if !self
            .state
            .manager
            .acl()
            .has_any_access_for_level(
                !is_read_body_route,
                self.state.manager.config().disk_list(),
                uid,
            )
            .await?
        {
            return Err(FileManagerError::Forbidden(
                "caller has no ACL permissions on any configured disk".to_owned(),
            ));
        }

        laravel::task::timeout(30.seconds(), request.load_input())
            .await
            .map_err(|_| FileManagerError::BadRequest("request input read timed out".to_owned()))?
            .map_err(FileManagerError::from)?;

        if request.route_is(handlers::info) {
            let input = extract_required_disk_path(request).await?;
            let path = normalize_non_empty_path(&input.path)?;
            return self.require_read(&input.disk, &path, uid).await;
        }

        if request.route_is(handlers::presigned_url) {
            let input = extract_presigned_url_input(request).await?;
            let path = normalize_non_empty_path(&input.path)?;
            return self.require_read(&input.disk, &path, uid).await;
        }

        if request.route_is(handlers::presigned_upload_url) {
            let input: PresignedUploadUrlInput = request.parse()?;
            let clean_parent = normalize_optional_path(input.path.as_deref())?.unwrap_or_default();
            let target = self
                .state
                .manager
                .resolve_presigned_upload_path(input.path.as_deref(), &input.name)?;
            self.require_write(&input.disk, &target, uid).await?;
            self.state.manager.ensure_path_visible(&clean_parent)?;
            return self.state.manager.ensure_path_visible(&target);
        }

        if request.route_is(handlers::directory_exists) {
            let input = extract_optional_disk_path(request).await?;
            let path = normalize_optional_path(input.path.as_deref())?.unwrap_or_default();
            self.require_read(&input.disk, &path, uid).await?;
            return self.state.manager.ensure_path_visible(&path);
        }

        let max_batch = self.state.manager.config().max_batch_items();

        if request.route_is(handlers::upload) {
            let (disk, path, names) = extract_upload_target_names(request).await?;
            if names.len() > max_batch {
                return Err(FileManagerError::validation_field(
                    "files",
                    format!("upload batch exceeds max_batch_items ({max_batch})"),
                ));
            }
            let clean_dir = normalize_optional_path(path.as_deref())?.unwrap_or_default();
            self.state.manager.ensure_path_visible(&clean_dir)?;
            if names.is_empty() {
                return self.require_write(&disk, &clean_dir, uid).await;
            }
            for name in &names {
                let (_, target) = self
                    .state
                    .manager
                    .resolve_upload_target_path(path.as_deref(), name)?;
                self.require_write(&disk, &target, uid).await?;
                self.state.manager.ensure_path_visible(&target)?;
            }
            return Ok(());
        }

        if request.route_is(handlers::update_file) {
            return self.check_update_file(request, uid).await;
        }

        if request.route_is(handlers::create_directory) {
            let input: CreateDirectoryInput = request.parse()?;
            let parent = normalize_optional_path(input.path.as_deref())?;
            let target = new_path(parent.as_deref(), &input.name)?;
            self.require_write(&input.disk, &target, uid).await?;
            if let Some(clean_parent) = parent.as_deref() {
                self.state.manager.ensure_path_visible(clean_parent)?;
            }
            return self.state.manager.ensure_path_visible(&target);
        }

        if request.route_is(handlers::create_file) {
            let input: CreateFileInput = request.parse()?;
            let parent = normalize_optional_path(input.path.as_deref())?;
            let (_, target) = self
                .state
                .manager
                .resolve_upload_target_path(input.path.as_deref(), &input.name)?;
            self.require_write(&input.disk, &target, uid).await?;
            if let Some(clean_parent) = parent.as_deref() {
                self.state.manager.ensure_path_visible(clean_parent)?;
            }
            return self.state.manager.ensure_path_visible(&target);
        }

        if request.route_is(handlers::delete) {
            let input: DeleteInput = request.parse()?;
            return self
                .state
                .manager
                .authorize_delete_descendants(&input.disk, &input.items, uid)
                .await;
        }

        if request.route_is(handlers::rename) {
            let input: RenameInput = request.parse()?;
            return self
                .state
                .manager
                .authorize_rename_descendants(
                    &input.disk,
                    input.entry_type,
                    &input.old_path,
                    &input.new_name,
                    uid,
                )
                .await;
        }

        if request.route_is(handlers::paste) {
            let input: PasteInput = request.parse()?;
            return self
                .state
                .manager
                .authorize_paste_descendants(
                    &input.disk,
                    input.path.as_deref(),
                    &input.clipboard,
                    uid,
                )
                .await;
        }

        #[cfg(feature = "zip")]
        if request.route_is(handlers::zip) {
            let input: ZipInput = request.parse()?;
            let count = input
                .elements
                .files
                .len()
                .saturating_add(input.elements.directories.len());
            if count > max_batch {
                return Err(FileManagerError::validation_field(
                    "elements",
                    format!("zip element batch exceeds max_batch_items ({max_batch})"),
                ));
            }
            let dir = normalize_optional_path(input.path.as_deref())?;
            let mut archive_name = sanitize_filename(&input.name)?;
            if !archive_name.to_ascii_lowercase().ends_with(".zip") {
                archive_name.push_str(".zip");
            }
            let archive_path = new_path(dir.as_deref(), &archive_name)?;
            self.require_write(&input.disk, &archive_path, uid).await?;
            if let Some(clean_dir) = dir.as_deref() {
                self.state.manager.ensure_path_visible(clean_dir)?;
            }
            self.state.manager.ensure_path_visible(&archive_path)?;

            for src in input
                .elements
                .files
                .iter()
                .chain(input.elements.directories.iter())
            {
                let clean = normalize_non_empty_path(src)?;
                self.require_read(&input.disk, &clean, uid).await?;
                self.state.manager.ensure_path_visible(&clean)?;
            }
            return Ok(());
        }

        #[cfg(feature = "zip")]
        if request.route_is(handlers::unzip) {
            let input: UnzipInput = request.parse()?;
            return self
                .state
                .manager
                .authorize_unzip_entries(&input.disk, &input.path, input.folder.as_deref(), uid)
                .await;
        }

        Err(FileManagerError::Forbidden(
            "route is not authorized by FileManagerAcl".to_owned(),
        ))
    }

    fn is_zip_route(_request: &Request) -> bool {
        #[cfg(feature = "zip")]
        {
            _request.route_is(handlers::zip) || _request.route_is(handlers::unzip)
        }
        #[cfg(not(feature = "zip"))]
        {
            false
        }
    }

    async fn require_read(&self, disk: &str, path: &str, user_id: Option<&str>) -> FmResult<()> {
        let level = self
            .state
            .manager
            .acl()
            .access_level(disk, path, user_id)
            .await?;
        if !level.can_read() {
            return Err(FileManagerError::Forbidden(format!(
                "read permission denied on `{disk}:{path}`"
            )));
        }
        Ok(())
    }

    async fn check_update_file(&self, request: &Request, uid: Option<&str>) -> FmResult<()> {
        if let Ok(input) = request.validate::<UpdateFileInput>().await {
            let parent = normalize_optional_path(input.path.as_deref())?;
            let name = input
                .name
                .unwrap_or_else(|| input.file.client_name().to_owned());
            let target = new_path(parent.as_deref(), &sanitize_filename(&name)?)?;
            self.require_write(&input.disk, &target, uid).await?;
            if let Some(clean_parent) = parent.as_deref() {
                self.state.manager.ensure_path_visible(clean_parent)?;
            }
            return self.state.manager.ensure_path_visible(&target);
        }
        let meta: UploadMetaInput = request.parse()?;
        let dir = normalize_optional_path(meta.path.as_deref())?.unwrap_or_default();
        self.require_write(&meta.disk, &dir, uid).await?;
        self.state.manager.ensure_path_visible(&dir)
    }

    async fn require_write(&self, disk: &str, path: &str, user_id: Option<&str>) -> FmResult<()> {
        let level = self
            .state
            .manager
            .acl()
            .access_level(disk, path, user_id)
            .await?;
        if !level.can_write() {
            return Err(FileManagerError::Forbidden(format!(
                "write permission denied on `{disk}:{path}`"
            )));
        }
        Ok(())
    }
}

impl Middleware for FileManagerAcl {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        request.extensions_mut().insert(Arc::clone(&self.state));
        if let Err(err) = self.check(&mut request).await {
            return Ok(err.into_response());
        }
        Ok(next.run(request).await)
    }
}

fn is_multipart_request(request: &Request) -> bool {
    request
        .header(header::CONTENT_TYPE)
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| {
            media_type
                .trim()
                .eq_ignore_ascii_case("multipart/form-data")
        })
}
