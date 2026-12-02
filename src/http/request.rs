//! Typed request extractors and user-identity resolver helpers for HTTP endpoints.

use std::fmt::Display;
use std::future::Future;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use laravel::auth::Authenticatable;
use laravel::http::{Method, Request, UploadedFile};
use laravel::validation::Validate;
use serde::Deserialize;

use crate::error::{FileManagerError, FmResult};
#[cfg(feature = "zip")]
use crate::types::ZipElements;
use crate::types::{ClipboardPayload, DeleteItem, EntryType, UploadPayload};

/// Async request hook trait modeled after `laravel-rust-admin` for resolving caller identity.
pub trait RequestFn<'a, T>: Send + Sync + 'static {
    /// Future returned by calling this hook on `&'a Request`.
    type Future: Future<Output = laravel::Result<T>> + Send + 'a;

    /// Evaluates the hook on `request`.
    fn call(&self, request: &'a Request) -> Self::Future;
}

impl<'a, T, F, Fut> RequestFn<'a, T> for F
where
    F: Fn(&'a Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = laravel::Result<T>> + Send + 'a,
{
    type Future = Fut;

    fn call(&self, request: &'a Request) -> Fut {
        self(request)
    }
}

/// Boxed async resolver returning an optional string user ID (`None` = guest / global ACL).
pub type UserIdResolver = Arc<
    dyn for<'a> Fn(&'a Request) -> BoxFuture<'a, laravel::Result<Option<String>>> + Send + Sync,
>;

/// Builds a [`UserIdResolver`] from an [`RequestFn`] function or closure.
#[must_use]
pub fn make_user_id_resolver<F>(func: F) -> UserIdResolver
where
    F: for<'a> RequestFn<'a, Option<String>>,
{
    Arc::new(move |request| Box::pin(func.call(request)))
}

/// Builds a [`UserIdResolver`] reading `request.user::<U>()` and converting `U::Id` via `Display`.
#[must_use]
pub fn user_id_from<U>() -> UserIdResolver
where
    U: Authenticatable,
    U::Id: Display,
{
    Arc::new(|request| {
        Box::pin(async move {
            let user = request.user::<U>().await?;
            Ok(user.map(|u| u.auth_id().to_string()))
        })
    })
}

/// Query string parameters specifying only `disk`.
#[derive(Debug, Clone)]
#[laravel::query]
pub struct DiskQuery {
    /// Target storage disk name.
    pub disk: String,
}

/// Query string parameters specifying `disk` and optional `path`.
#[derive(Debug, Clone)]
#[laravel::query]
pub struct DiskPathQuery {
    /// Target storage disk name.
    pub disk: String,
    /// Optional relative directory path.
    #[default]
    pub path: Option<String>,
}

/// Query string parameters requiring both `disk` and `path`.
#[derive(Debug, Clone)]
#[laravel::query]
pub struct RequiredDiskPathQuery {
    /// Target storage disk name.
    pub disk: String,
    /// Relative path to file or directory.
    pub path: String,
}

/// Query string parameters for `GET /thumbnails`.
#[derive(Debug, Clone)]
#[laravel::query]
pub struct ThumbnailQuery {
    /// Target storage disk name.
    pub disk: String,
    /// Relative image file path.
    pub path: String,
    /// Optional thumbnail width override (defaults to `80`).
    #[default]
    pub width: Option<u32>,
    /// Optional thumbnail height override (defaults to `80`).
    #[default]
    pub height: Option<u32>,
}

/// Query string parameters for `GET /presigned-url`.
#[derive(Debug, Clone)]
#[laravel::query]
pub struct PresignedUrlQuery {
    /// Target storage disk name.
    pub disk: String,
    /// Relative file path on disk (optional when `key` is supplied).
    #[default]
    pub path: Option<String>,
    /// Optional alias for `path` matching S3 object key naming.
    #[default]
    pub key: Option<String>,
    /// Optional expiration window in seconds.
    #[default]
    pub expires_in_seconds: Option<u64>,
}

/// Request input for `GET|POST /presigned-url`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct PresignedUrlInput {
    /// Target storage disk name.
    pub disk: String,
    /// Relative file path on disk (also accepts `"key"`).
    #[serde(alias = "key")]
    pub path: String,
    /// Optional expiration window in seconds.
    #[serde(default)]
    pub expires_in_seconds: Option<u64>,
}

/// Request input for `POST /presigned-upload-url`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct PresignedUploadUrlInput {
    /// Target storage disk name.
    pub disk: String,
    /// Optional target directory path (`null`/empty refers to disk root).
    #[serde(default)]
    pub path: Option<String>,
    /// Desired filename to upload.
    pub name: String,
    /// Whether an existing file at the target path may be overwritten (default: `false`).
    #[serde(default)]
    pub overwrite: bool,
    /// Optional expiration window in seconds.
    #[serde(default)]
    pub expires_in_seconds: Option<u64>,
}

/// Body input payload for endpoints requiring `(disk, path)`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct RequiredDiskPathInput {
    /// Target storage disk name.
    pub disk: String,
    /// Relative file or directory path.
    pub path: String,
}

/// Body input payload for endpoints taking `disk` and optional `path`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct OptionalDiskPathInput {
    /// Target storage disk name.
    pub disk: String,
    /// Optional relative file or directory path (empty/`null` refers to disk root).
    #[serde(default)]
    pub path: Option<String>,
}

/// Non-file upload metadata read during ACL middleware checks.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct UploadMetaInput {
    /// Target storage disk name.
    pub disk: String,
    /// Optional target directory path.
    #[serde(default)]
    pub path: Option<String>,
}

/// Request input for `POST /delete`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct DeleteInput {
    /// Storage disk name.
    pub disk: String,
    /// Files and directories to delete.
    pub items: Vec<DeleteItem>,
}

/// Request input for `POST /paste`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct PasteInput {
    /// Destination storage disk name.
    pub disk: String,
    /// Optional destination directory path.
    #[serde(default)]
    pub path: Option<String>,
    /// Source clipboard items and operation (`copy` or `cut`).
    pub clipboard: ClipboardPayload,
    /// Whether existing destination entries may be overwritten (default: `false`).
    #[serde(default)]
    pub overwrite: bool,
}

/// Request input for `POST /rename`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct RenameInput {
    /// Storage disk name.
    pub disk: String,
    /// Entry kind (`file` or `dir`).
    #[serde(rename = "type", alias = "entry_type")]
    pub entry_type: EntryType,
    /// Existing relative path on disk.
    #[serde(alias = "oldName")]
    pub old_path: String,
    /// New basename or target path on disk.
    #[serde(alias = "new_path", alias = "newName")]
    pub new_name: String,
}

/// Request input for `POST /create-directory`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct CreateDirectoryInput {
    /// Storage disk name.
    pub disk: String,
    /// Optional parent directory path.
    #[serde(default)]
    pub path: Option<String>,
    /// New directory name.
    pub name: String,
}

/// Request input for `POST /create-file`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct CreateFileInput {
    /// Storage disk name.
    pub disk: String,
    /// Optional parent directory path.
    #[serde(default)]
    pub path: Option<String>,
    /// New file name.
    pub name: String,
    /// Optional initial file content.
    #[serde(default)]
    pub content: Option<String>,
}

/// Request input for `POST /zip`.
#[cfg(feature = "zip")]
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct ZipInput {
    /// Storage disk name.
    pub disk: String,
    /// Optional directory where archive should be written.
    #[serde(default)]
    pub path: Option<String>,
    /// Archive name (`.zip` suffix added automatically if omitted).
    pub name: String,
    /// Directories and files to include in the archive.
    pub elements: ZipElements,
}

/// Request input for `POST /unzip`.
#[cfg(feature = "zip")]
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct UnzipInput {
    /// Storage disk name.
    pub disk: String,
    /// Relative path to `.zip` archive on disk.
    pub path: String,
    /// Optional target extraction directory name/path.
    #[serde(default)]
    pub folder: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
struct UploadManyInput {
    disk: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    files: Vec<UploadedFile>,
    #[serde(default)]
    file: Option<UploadedFile>,
}

#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
struct UploadSingleFilesInput {
    disk: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    files: Option<UploadedFile>,
    #[serde(default)]
    file: Option<UploadedFile>,
}

/// Multipart request input for `POST /update-file`.
#[derive(Debug, Clone, Deserialize, Validate)]
#[validate(anyone)]
pub struct UpdateFileInput {
    /// Storage disk name.
    pub disk: String,
    /// Optional parent directory path.
    #[serde(default)]
    pub path: Option<String>,
    /// Uploaded replacement file.
    pub file: UploadedFile,
    /// Optional explicit filename override (defaults to uploaded file's client name).
    #[serde(default)]
    pub name: Option<String>,
}

/// Parsed multipart upload batch extracted from `POST /upload`.
#[derive(Debug)]
pub struct ParsedUpload {
    /// Storage disk name.
    pub disk: String,
    /// Optional directory path.
    pub path: Option<String>,
    /// Whether existing files may be overwritten.
    pub overwrite: bool,
    /// Normalized in-memory upload payloads.
    pub payloads: Vec<UploadPayload>,
}

/// Reads `(disk, path)` for routes that accept either `GET` query params or `POST` body.
pub async fn extract_required_disk_path(request: &Request) -> FmResult<RequiredDiskPathInput> {
    if *request.method() == Method::GET || request.content().is_none_or(|b| b.is_empty()) {
        let q: RequiredDiskPathQuery = request.query().await.map_err(FileManagerError::from)?;
        Ok(RequiredDiskPathInput {
            disk: q.disk,
            path: q.path,
        })
    } else {
        request
            .parse::<RequiredDiskPathInput>()
            .map_err(FileManagerError::from)
    }
}

/// Reads `(disk, optional path)` for `directory-exists` across `GET` and `POST`, treating
/// empty or `null` paths as disk root `""`.
pub async fn extract_optional_disk_path(request: &Request) -> FmResult<OptionalDiskPathInput> {
    if *request.method() == Method::GET || request.content().is_none_or(|b| b.is_empty()) {
        let q: DiskPathQuery = request.query().await.map_err(FileManagerError::from)?;
        Ok(OptionalDiskPathInput {
            disk: q.disk,
            path: q.path,
        })
    } else {
        request
            .parse::<OptionalDiskPathInput>()
            .map_err(FileManagerError::from)
    }
}

/// Reads `(disk, path, optional expires_in_seconds)` for `GET|POST /presigned-url`, accepting
/// either `path` or `key`.
pub async fn extract_presigned_url_input(request: &Request) -> FmResult<PresignedUrlInput> {
    if *request.method() == Method::GET || request.content().is_none_or(|b| b.is_empty()) {
        let q: PresignedUrlQuery = request.query().await.map_err(FileManagerError::from)?;
        let path = q
            .path
            .or(q.key)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                FileManagerError::validation_field("path", "The path field is required.")
            })?;
        Ok(PresignedUrlInput {
            disk: q.disk,
            path,
            expires_in_seconds: q.expires_in_seconds,
        })
    } else {
        request
            .parse::<PresignedUrlInput>()
            .map_err(FileManagerError::from)
    }
}

/// Extracts `(disk, optional path, uploaded client filenames)` from multipart upload requests
/// without loading uploaded file bytes into heap memory.
pub async fn extract_upload_target_names(
    request: &Request,
) -> FmResult<(String, Option<String>, Vec<String>)> {
    match request.validate::<UploadManyInput>().await {
        Ok(many) => {
            let mut names: Vec<String> = many
                .files
                .iter()
                .map(|file| file.client_name().to_owned())
                .collect();
            if let Some(single) = many.file {
                names.push(single.client_name().to_owned());
            }
            Ok((many.disk, many.path, names))
        }
        Err(first_err) => match request.validate::<UploadSingleFilesInput>().await {
            Ok(single_form) => {
                let mut names = Vec::new();
                if let Some(f) = single_form.files {
                    names.push(f.client_name().to_owned());
                }
                if let Some(f) = single_form.file {
                    names.push(f.client_name().to_owned());
                }
                Ok((single_form.disk, single_form.path, names))
            }
            Err(_) => Err(FileManagerError::from(first_err)),
        },
    }
}

/// Extracts multipart upload batch supporting `files[]`, `files`, and `file` field conventions.
pub async fn extract_upload_batch(request: &Request) -> FmResult<ParsedUpload> {
    match request.validate::<UploadManyInput>().await {
        Ok(many) => {
            let mut uploads = many.files;
            if let Some(single) = many.file {
                uploads.push(single);
            }
            let payloads = read_uploaded_files(uploads).await?;
            Ok(ParsedUpload {
                disk: many.disk,
                path: many.path,
                overwrite: many.overwrite,
                payloads,
            })
        }
        Err(first_err) => match request.validate::<UploadSingleFilesInput>().await {
            Ok(single_form) => {
                let mut uploads = Vec::new();
                if let Some(f) = single_form.files {
                    uploads.push(f);
                }
                if let Some(f) = single_form.file {
                    uploads.push(f);
                }
                let payloads = read_uploaded_files(uploads).await?;
                Ok(ParsedUpload {
                    disk: single_form.disk,
                    path: single_form.path,
                    overwrite: single_form.overwrite,
                    payloads,
                })
            }
            Err(_) => Err(FileManagerError::from(first_err)),
        },
    }
}

/// Converts an [`UploadedFile`] into an [`UploadPayload`].
pub async fn uploaded_file_to_payload(
    file: UploadedFile,
    override_name: Option<String>,
) -> FmResult<UploadPayload> {
    let filename = override_name.unwrap_or_else(|| file.client_name().to_owned());
    let content_type = file
        .content_type()
        .or_else(|| file.client_content_type())
        .map(str::to_owned);
    let bytes = file
        .bytes()
        .await
        .map_err(|err| FileManagerError::Storage(format!("failed to read uploaded file: {err}")))?;
    Ok(UploadPayload {
        filename,
        content_type,
        bytes,
    })
}

async fn read_uploaded_files(files: Vec<UploadedFile>) -> FmResult<Vec<UploadPayload>> {
    let mut payloads = Vec::with_capacity(files.len());
    for file in files {
        payloads.push(uploaded_file_to_payload(file, None).await?);
    }
    Ok(payloads)
}
