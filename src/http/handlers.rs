//! HTTP route handlers dispatching domain operations and events.

use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{HeaderValue, IntoResponse, Request, Response, StatusCode, header};

use crate::error::{FileManagerError, FmResult};
use crate::events::{
    BeforeInitialization, Deleted, Deleting, DirectoryCreated, DirectoryCreating, DiskSelected,
    Download, FileCreated, FileCreating, FileUpdate, FilesUploaded, FilesUploading, Paste,
    PresignedUploadUrlGenerated, PresignedUrlGenerated, Rename,
};
#[cfg(feature = "zip")]
use crate::events::{Unzip, UnzipCreated, UnzipFailed, Zip, ZipCreated, ZipFailed};
use crate::path::{
    is_active_web_extension, is_active_web_mime, normalize_optional_path, path_parts,
};
use crate::provider::{FileManagerState, ResolvedUserId};
use crate::types::{
    ApiResponse, ContentData, CreateDirectoryData, CreateFileData, CreatedResponse, DeleteData,
    DirectoryExistsData, FileInfoData, InitializeData, PasteData, RenameData, SelectDiskData,
    TreeData, UpdateFileData, UploadData,
};
#[cfg(feature = "zip")]
use crate::types::{UnzipData, ZipData};

use super::request::{
    CreateDirectoryInput, CreateFileInput, DeleteInput, DiskPathQuery, DiskQuery, PasteInput,
    PresignedUploadUrlInput, RenameInput, RequiredDiskPathQuery, ThumbnailQuery, UpdateFileInput,
    extract_optional_disk_path, extract_presigned_url_input, extract_required_disk_path,
    extract_upload_batch, uploaded_file_to_payload,
};
#[cfg(feature = "zip")]
use super::request::{UnzipInput, ZipInput};

fn resolve_state(injected: Inject<FileManagerState>, request: &Request) -> Arc<FileManagerState> {
    request
        .extension::<Arc<FileManagerState>>()
        .cloned()
        .unwrap_or_else(|| Arc::from(injected))
}

async fn resolve_cached_user_id(
    state: &FileManagerState,
    request: &Request,
) -> FmResult<Option<String>> {
    if !state.manager.acl().is_enabled() {
        return Ok(None);
    }
    if let Some(cached) = request.extension::<ResolvedUserId>() {
        return Ok(cached.0.clone());
    }
    state.resolve_user_id(request).await
}

/// `GET /initialize` — returns file manager configuration, disks, and capability flags.
pub async fn initialize(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<InitializeData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    BeforeInitialization.dispatch().await?;
    let data = state.manager.initialize(user_id.as_deref()).await?;
    Ok(ApiResponse::ok(data))
}

/// `GET /content` — lists directories and files inside a disk directory.
pub async fn content(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<ContentData>> {
    let state = resolve_state(injected, &request);
    let query: DiskPathQuery = request.query().await?;
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let data = state
        .manager
        .content(&query.disk, query.path.as_deref(), user_id.as_deref())
        .await?;
    Ok(ApiResponse::ok(data))
}

/// `GET /tree` — lists direct child directories for tree navigation.
pub async fn tree(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<TreeData>> {
    let state = resolve_state(injected, &request);
    let query: DiskPathQuery = request.query().await?;
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let data = state
        .manager
        .tree(&query.disk, query.path.as_deref(), user_id.as_deref())
        .await?;
    Ok(ApiResponse::ok(data))
}

/// `GET /select-disk` — validates disk availability and dispatches [`DiskSelected`].
pub async fn select_disk(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<SelectDiskData>> {
    let state = resolve_state(injected, &request);
    let query: DiskQuery = request.query().await?;
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let data = state
        .manager
        .select_disk(&query.disk, user_id.as_deref())
        .await?;
    DiskSelected {
        disk: data.disk.clone(),
    }
    .dispatch()
    .await?;
    Ok(ApiResponse::ok(data))
}

/// `POST /upload` — stores uploaded multipart files (`files[]`, `files`, or `file`).
pub async fn upload(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<UploadData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let batch = extract_upload_batch(&request).await?;
    let clean_dir = normalize_optional_path(batch.path.as_deref())?.unwrap_or_default();
    state.manager.ensure_path_visible(&clean_dir)?;
    for p in &batch.payloads {
        let (_, target) = state
            .manager
            .resolve_upload_target_path(batch.path.as_deref(), &p.filename)?;
        state.manager.ensure_path_visible(&target)?;
    }
    let client_names: Vec<String> = batch.payloads.iter().map(|p| p.filename.clone()).collect();

    FilesUploading {
        disk: batch.disk.clone(),
        path: clean_dir,
        files: client_names,
        overwrite: batch.overwrite,
    }
    .dispatch()
    .await?;

    let data = state
        .manager
        .upload(
            &batch.disk,
            batch.path.as_deref(),
            batch.payloads,
            batch.overwrite,
            user_id.as_deref(),
        )
        .await?;

    let stored_paths: Vec<String> = data
        .uploaded
        .iter()
        .filter(|item| !item.skipped)
        .map(|item| item.path.clone())
        .collect();

    FilesUploaded {
        disk: data.disk.clone(),
        path: data.path.clone(),
        files: stored_paths,
        overwrite: batch.overwrite,
    }
    .dispatch()
    .await?;

    if data.skipped_count > 0 {
        Ok(ApiResponse::warning("partial_upload_skipped", data))
    } else {
        Ok(ApiResponse::ok_with_code("files_uploaded", data))
    }
}

/// `POST /delete` — removes one or more files/directories and dispatches `Deleting`/`Deleted`.
pub async fn delete(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<DeleteData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input: DeleteInput = request.parse()?;
    if input.items.is_empty() {
        return Err(FileManagerError::validation_field(
            "items",
            "At least one item must be specified for deletion.",
        ));
    }
    for item in &input.items {
        state.manager.ensure_path_visible(&item.path)?;
    }

    Deleting {
        disk: input.disk.clone(),
        items: input.items.clone(),
    }
    .dispatch()
    .await?;

    let data = state
        .manager
        .delete(&input.disk, input.items, user_id.as_deref())
        .await?;

    Deleted {
        disk: data.disk.clone(),
        items: data.deleted.clone(),
    }
    .dispatch()
    .await?;

    Ok(ApiResponse::ok_with_code("deleted", data))
}

/// `POST /paste` — copies or cuts clipboard items into destination disk/directory.
pub async fn paste(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<PasteData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input: PasteInput = request.parse()?;
    let data = state
        .manager
        .paste(
            &input.disk,
            input.path.as_deref(),
            &input.clipboard,
            input.overwrite,
            user_id.as_deref(),
        )
        .await?;

    Paste {
        disk: data.disk.clone(),
        path: data.path.clone(),
        clipboard: input.clipboard,
    }
    .dispatch()
    .await?;

    Ok(ApiResponse::ok_with_code("pasted", data))
}

/// `POST /rename` — renames a file or directory on a disk.
pub async fn rename(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<RenameData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input: RenameInput = request.parse()?;
    let data = state
        .manager
        .rename(
            &input.disk,
            input.entry_type,
            &input.old_path,
            &input.new_name,
            user_id.as_deref(),
        )
        .await?;

    Rename {
        disk: data.disk.clone(),
        new_name: data.new_path.clone(),
        old_name: data.old_path.clone(),
        entry_type: data.entry_type,
    }
    .dispatch()
    .await?;

    Ok(ApiResponse::ok_with_code("renamed", data))
}

/// `GET /download` — streams a file as an attachment download.
pub async fn download(injected: Inject<FileManagerState>, request: Request) -> FmResult<Response> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let query: RequiredDiskPathQuery = request.query().await?;
    let response = state
        .manager
        .download(&query.disk, &query.path, user_id.as_deref())
        .await?;
    Download {
        disk: query.disk,
        path: query.path,
    }
    .dispatch()
    .await?;
    Ok(with_no_store(response.into_response()))
}

/// `GET /thumbnails` — renders an image thumbnail (`80x80` default cover-down resize).
pub async fn thumbnails(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<Response> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let query: ThumbnailQuery = request.query().await?;
    let rendered = state
        .manager
        .thumbnails(
            &query.disk,
            &query.path,
            query.width,
            query.height,
            user_id.as_deref(),
        )
        .await?;
    binary_http_response(rendered.bytes, &rendered.content_type, None)
}

/// `GET /preview` — renders inline image preview bytes.
pub async fn preview(injected: Inject<FileManagerState>, request: Request) -> FmResult<Response> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let query: RequiredDiskPathQuery = request.query().await?;
    let rendered = state
        .manager
        .preview(&query.disk, &query.path, user_id.as_deref())
        .await?;
    let force_attachment =
        if is_active_web_extension(&query.path) || is_active_web_mime(&rendered.content_type) {
            let (_, basename, _, _) = path_parts(&query.path);
            Some(basename)
        } else {
            None
        };
    binary_http_response(
        rendered.bytes,
        &rendered.content_type,
        force_attachment.as_deref(),
    )
}

/// `GET /url` — resolves public or temporary signed URL for a file.
pub async fn url(injected: Inject<FileManagerState>, request: Request) -> FmResult<Response> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let query: RequiredDiskPathQuery = request.query().await?;
    let data = state
        .manager
        .url(&query.disk, &query.path, user_id.as_deref())
        .await?;
    Ok(with_no_store(ApiResponse::ok(data).into_response()))
}

/// `GET|POST /presigned-url` — generates a temporary signed download URL for an existing file.
pub async fn presigned_url(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<Response> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input = extract_presigned_url_input(&request).await?;
    let data = state
        .manager
        .presigned_url(
            &input.disk,
            &input.path,
            input.expires_in_seconds,
            user_id.as_deref(),
        )
        .await?;

    PresignedUrlGenerated {
        disk: data.disk.clone(),
        path: data.path.clone(),
        expires_in_seconds: data.expires_in_seconds,
    }
    .dispatch()
    .await?;

    Ok(with_no_store(ApiResponse::ok(data).into_response()))
}

/// `POST /presigned-upload-url` — generates a temporary signed upload URL (`PUT`) and headers.
pub async fn presigned_upload_url(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<Response> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input: PresignedUploadUrlInput = request.parse()?;
    let data = state
        .manager
        .presigned_upload_url(
            &input.disk,
            input.path.as_deref(),
            &input.name,
            input.overwrite,
            input.expires_in_seconds,
            user_id.as_deref(),
        )
        .await?;

    PresignedUploadUrlGenerated {
        disk: data.disk.clone(),
        path: data.path.clone(),
        expires_in_seconds: data.expires_in_seconds,
    }
    .dispatch()
    .await?;

    Ok(with_no_store(ApiResponse::ok(data).into_response()))
}

/// `GET /stream-file` — streams a file inline with HTTP `Range` (`206`) support.
pub async fn stream_file(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<Response> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let query: RequiredDiskPathQuery = request.query().await?;
    let response = state
        .manager
        .stream_file(&query.disk, &query.path, user_id.as_deref())
        .await?;
    Ok(with_no_store(response.into_response()))
}

/// `GET|POST /info` — returns detailed metadata for a file or directory.
pub async fn info(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<FileInfoData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input = extract_required_disk_path(&request).await?;
    let data = state
        .manager
        .info(&input.disk, &input.path, user_id.as_deref())
        .await?;
    Ok(ApiResponse::ok(data))
}

/// `GET|POST /directory-exists` — checks whether a directory exists on a disk.
pub async fn directory_exists(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<DirectoryExistsData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input = extract_optional_disk_path(&request).await?;
    let data = state
        .manager
        .directory_exists(
            &input.disk,
            input.path.as_deref().unwrap_or_default(),
            user_id.as_deref(),
        )
        .await?;
    Ok(ApiResponse::ok(data))
}

/// `POST /create-directory` — creates a directory and returns HTTP `201 Created`.
pub async fn create_directory(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<CreatedResponse<CreateDirectoryData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input: CreateDirectoryInput = request.parse()?;
    let clean_parent = normalize_optional_path(input.path.as_deref())?.unwrap_or_default();
    state.manager.ensure_path_visible(&clean_parent)?;
    state.manager.ensure_path_visible(&input.name)?;

    DirectoryCreating {
        disk: input.disk.clone(),
        path: clean_parent.clone(),
        name: input.name.clone(),
    }
    .dispatch()
    .await?;

    let data = state
        .manager
        .create_directory(
            &input.disk,
            input.path.as_deref(),
            &input.name,
            user_id.as_deref(),
        )
        .await?;

    DirectoryCreated {
        disk: data.disk.clone(),
        path: data.path.clone(),
        name: data.directory.basename.clone(),
    }
    .dispatch()
    .await?;

    Ok(CreatedResponse(ApiResponse::ok_with_code(
        "directory_created",
        data,
    )))
}

/// `POST /create-file` — creates a file and returns HTTP `201 Created`.
pub async fn create_file(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<CreatedResponse<CreateFileData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input: CreateFileInput = request.parse()?;
    let clean_parent = normalize_optional_path(input.path.as_deref())?.unwrap_or_default();
    state.manager.ensure_path_visible(&clean_parent)?;
    let (_, target) = state
        .manager
        .resolve_upload_target_path(input.path.as_deref(), &input.name)?;
    state.manager.ensure_path_visible(&target)?;

    FileCreating {
        disk: input.disk.clone(),
        path: clean_parent.clone(),
        name: input.name.clone(),
    }
    .dispatch()
    .await?;

    let data = state
        .manager
        .create_file(
            &input.disk,
            input.path.as_deref(),
            &input.name,
            input.content,
            user_id.as_deref(),
        )
        .await?;

    FileCreated {
        disk: data.disk.clone(),
        path: clean_parent,
        name: data.file.basename.clone(),
    }
    .dispatch()
    .await?;

    Ok(CreatedResponse(ApiResponse::ok_with_code(
        "file_created",
        data,
    )))
}

/// `POST /update-file` — replaces an existing file's bytes via multipart upload.
pub async fn update_file(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<UpdateFileData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input: UpdateFileInput = request.validate().await?;
    let payload = uploaded_file_to_payload(input.file, input.name).await?;
    let clean_parent = normalize_optional_path(input.path.as_deref())?.unwrap_or_default();

    let data = state
        .manager
        .update_file(
            &input.disk,
            input.path.as_deref(),
            payload,
            user_id.as_deref(),
        )
        .await?;

    FileUpdate {
        disk: data.disk.clone(),
        path: clean_parent,
        file: data.file.basename.clone(),
    }
    .dispatch()
    .await?;

    Ok(ApiResponse::ok_with_code("file_updated", data))
}

/// `POST /zip` — archives selected files and directories into a `.zip` file (`201 Created`).
#[cfg(feature = "zip")]
pub async fn zip(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<CreatedResponse<ZipData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input: ZipInput = request.parse()?;
    let clean_path = normalize_optional_path(input.path.as_deref())?.unwrap_or_default();
    state.manager.ensure_path_visible(&clean_path)?;
    state.manager.ensure_path_visible(&input.name)?;
    for src in input
        .elements
        .files
        .iter()
        .chain(input.elements.directories.iter())
    {
        state.manager.ensure_path_visible(src)?;
    }

    Zip {
        disk: input.disk.clone(),
        path: clean_path.clone(),
        name: input.name.clone(),
        elements: input.elements.clone(),
    }
    .dispatch()
    .await?;

    match state
        .manager
        .zip(
            &input.disk,
            input.path.as_deref(),
            &input.name,
            &input.elements,
            user_id.as_deref(),
        )
        .await
    {
        Ok(data) => {
            ZipCreated {
                disk: data.disk.clone(),
                path: data.path.clone(),
                name: data.name.clone(),
                elements: input.elements,
            }
            .dispatch()
            .await?;

            Ok(CreatedResponse(ApiResponse::ok_with_code(
                "zip_created",
                data,
            )))
        }
        Err(err) => {
            ZipFailed {
                disk: input.disk,
                path: clean_path,
                name: input.name,
                elements: input.elements,
                reason: err.public_message(),
            }
            .dispatch()
            .await?;
            Err(err)
        }
    }
}

/// `POST /unzip` — extracts an archive on disk with Zip Slip and size safeguards.
#[cfg(feature = "zip")]
pub async fn unzip(
    injected: Inject<FileManagerState>,
    request: Request,
) -> FmResult<ApiResponse<UnzipData>> {
    let state = resolve_state(injected, &request);
    let user_id = resolve_cached_user_id(&state, &request).await?;
    let input: UnzipInput = request.parse()?;
    state.manager.ensure_path_visible(&input.path)?;
    let folder_label = input.folder.clone().unwrap_or_default();
    state.manager.ensure_path_visible(&folder_label)?;

    Unzip {
        disk: input.disk.clone(),
        path: input.path.clone(),
        folder: folder_label.clone(),
    }
    .dispatch()
    .await?;

    match state
        .manager
        .unzip(
            &input.disk,
            &input.path,
            input.folder.as_deref(),
            user_id.as_deref(),
        )
        .await
    {
        Ok(data) => {
            UnzipCreated {
                disk: data.disk.clone(),
                path: data.path.clone(),
                folder: data.folder.clone(),
            }
            .dispatch()
            .await?;

            Ok(ApiResponse::ok_with_code("unzipped", data))
        }
        Err(err) => {
            UnzipFailed {
                disk: input.disk,
                path: input.path,
                folder: folder_label,
                reason: err.public_message(),
            }
            .dispatch()
            .await?;
            Err(err)
        }
    }
}

fn with_no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
}

fn binary_http_response(
    bytes: Vec<u8>,
    content_type: &str,
    force_attachment_name: Option<&str>,
) -> FmResult<Response> {
    let ct = HeaderValue::try_from(content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, ct),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("sandbox; default-src 'none'"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            ),
        ],
        bytes,
    )
        .into_response();
    if let Some(name) = force_attachment_name {
        let safe_name: String = name
            .chars()
            .filter(|ch| !ch.is_control() && *ch != '"' && *ch != '\\')
            .collect();
        let disposition = if safe_name.is_empty() {
            HeaderValue::from_static("attachment")
        } else {
            HeaderValue::try_from(format!("attachment; filename=\"{safe_name}\""))
                .unwrap_or_else(|_| HeaderValue::from_static("attachment"))
        };
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, disposition);
    }
    Ok(response)
}
