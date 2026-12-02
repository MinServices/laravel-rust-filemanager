//! Standardized `snake_case` request/response DTOs and domain enums.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use laravel::http::{IntoResponse, Json, Response, StatusCode};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::FileManagerError;

/// Top-level response outcome indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseStatus {
    /// Request completed normally.
    Success,
    /// Request completed with partial or non-fatal warnings.
    Warning,
    /// Request failed with an error.
    Error,
}

/// Standardized JSON envelope returned for successful responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    /// Response outcome indicator (`"success"` or `"warning"`).
    pub status: ResponseStatus,
    /// Optional domain code describing the outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Endpoint-specific response payload.
    pub data: T,
}

impl<T> ApiResponse<T> {
    /// Creates a `success` envelope with the given payload.
    #[must_use]
    pub const fn ok(data: T) -> Self {
        Self {
            status: ResponseStatus::Success,
            code: None,
            data,
        }
    }

    /// Creates a `success` envelope with a machine-readable status code.
    #[must_use]
    pub fn ok_with_code(code: impl Into<String>, data: T) -> Self {
        Self {
            status: ResponseStatus::Success,
            code: Some(code.into()),
            data,
        }
    }

    /// Creates a `warning` envelope with a machine-readable status code.
    #[must_use]
    pub fn warning(code: impl Into<String>, data: T) -> Self {
        Self {
            status: ResponseStatus::Warning,
            code: Some(code.into()),
            data,
        }
    }
}

impl<T: Serialize> IntoResponse for ApiResponse<T> {
    fn into_response(self) -> Response {
        (StatusCode::OK, Json(self)).into_response()
    }
}

/// Wrapper returning HTTP `201 Created` with a standardized [`ApiResponse`] body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedResponse<T>(pub ApiResponse<T>);

impl<T: Serialize> IntoResponse for CreatedResponse<T> {
    fn into_response(self) -> Response {
        (StatusCode::CREATED, Json(self.0)).into_response()
    }
}

/// Filesystem item kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, laravel::Enum)]
#[serde(rename_all = "snake_case")]
pub enum EntryType {
    /// Directory node.
    Dir,
    /// Regular file.
    File,
}

impl EntryType {
    /// Returns the lowercase wire name (`"dir"` or `"file"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dir => "dir",
            Self::File => "file",
        }
    }
}

impl fmt::Display for EntryType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Visibility setting stored on file entries and metadata records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    /// Publicly readable entry.
    Public,
    /// Private entry.
    Private,
}

impl Visibility {
    /// Returns `"public"` or `"private"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }
}

/// ACL permission level (`0` = deny, `1` = read-only, `2` = read-write).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AccessLevel {
    /// Access denied (`0`).
    Deny = 0,
    /// Read-only access (`1`).
    Read = 1,
    /// Full read/write access (`2`).
    ReadWrite = 2,
}

impl AccessLevel {
    /// Converts a numeric level (`0`, `1`, `2`) into an [`AccessLevel`].
    pub fn from_u8(value: u8) -> Result<Self, FileManagerError> {
        match value {
            0 => Ok(Self::Deny),
            1 => Ok(Self::Read),
            2 => Ok(Self::ReadWrite),
            other => Err(FileManagerError::validation_field(
                "access",
                format!("Invalid ACL access level `{other}`; expected 0, 1, or 2."),
            )),
        }
    }

    /// Returns the numeric representation (`0`, `1`, or `2`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns `true` when reading is permitted (`Read` or `ReadWrite`).
    #[must_use]
    pub const fn can_read(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    /// Returns `true` when reading and writing are permitted (`ReadWrite`).
    #[must_use]
    pub const fn can_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

impl Serialize for AccessLevel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for AccessLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = AccessLevel;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("0, 1, 2, or an access level name")
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<AccessLevel, E> {
                match value {
                    0 => Ok(AccessLevel::Deny),
                    1 => Ok(AccessLevel::Read),
                    2 => Ok(AccessLevel::ReadWrite),
                    _ => Err(E::custom(format!("invalid access level `{value}`"))),
                }
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<AccessLevel, E> {
                match value {
                    0 => Ok(AccessLevel::Deny),
                    1 => Ok(AccessLevel::Read),
                    2 => Ok(AccessLevel::ReadWrite),
                    _ => Err(E::custom(format!("invalid access level `{value}`"))),
                }
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<AccessLevel, E> {
                match value.trim().to_ascii_lowercase().as_str() {
                    "0" | "deny" => Ok(AccessLevel::Deny),
                    "1" | "read" | "r" => Ok(AccessLevel::Read),
                    "2" | "read_write" | "read-write" | "rw" => Ok(AccessLevel::ReadWrite),
                    _ => Err(E::custom(format!("invalid access level `{value}`"))),
                }
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// Default ACL evaluation strategy when no rule matches a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclStrategy {
    /// Default to `ReadWrite` (`2`) unless restricted by a matching rule.
    #[default]
    Blacklist,
    /// Default to `Deny` (`0`) unless granted by a matching rule.
    Whitelist,
}

impl AclStrategy {
    /// Returns the default access level when no ACL rule matches.
    #[must_use]
    pub const fn default_access(self) -> AccessLevel {
        match self {
            Self::Blacklist => AccessLevel::ReadWrite,
            Self::Whitelist => AccessLevel::Deny,
        }
    }

    /// Returns `"blacklist"` or `"whitelist"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blacklist => "blacklist",
            Self::Whitelist => "whitelist",
        }
    }
}

impl FromStr for AclStrategy {
    type Err = FileManagerError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "blacklist" => Ok(Self::Blacklist),
            "whitelist" => Ok(Self::Whitelist),
            other => Err(FileManagerError::validation_field(
                "acl_strategy",
                format!("Unsupported ACL strategy `{other}`; expected `blacklist` or `whitelist`."),
            )),
        }
    }
}

/// Single ACL rule matching a path wildcard on a storage disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRule {
    /// Target storage disk name.
    pub disk: String,
    /// Glob pattern matched using POSIX `fnmatch`-style semantics.
    pub path: String,
    /// Access level granted or denied when matched.
    pub access: AccessLevel,
}

impl AclRule {
    /// Creates an ACL rule for `disk` and wildcard `path`.
    #[must_use]
    pub fn new(disk: impl Into<String>, path: impl Into<String>, access: AccessLevel) -> Self {
        Self {
            disk: disk.into(),
            path: path.into(),
            access,
        }
    }

    /// Creates a deny rule (`AccessLevel::Deny`).
    #[must_use]
    pub fn deny(disk: impl Into<String>, path: impl Into<String>) -> Self {
        Self::new(disk, path, AccessLevel::Deny)
    }

    /// Creates a read-only rule (`AccessLevel::Read`).
    #[must_use]
    pub fn read(disk: impl Into<String>, path: impl Into<String>) -> Self {
        Self::new(disk, path, AccessLevel::Read)
    }

    /// Creates a read-write rule (`AccessLevel::ReadWrite`).
    #[must_use]
    pub fn read_write(disk: impl Into<String>, path: impl Into<String>) -> Self {
        Self::new(disk, path, AccessLevel::ReadWrite)
    }
}

/// File entry returned by directory content listings and file creation/update responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative path from the disk root.
    pub path: String,
    /// Parent directory relative path (`""` at root).
    pub dirname: String,
    /// File name including extension.
    pub basename: String,
    /// File stem without extension.
    pub filename: String,
    /// Lowercase extension without leading dot, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// Always [`EntryType::File`].
    pub entry_type: EntryType,
    /// File size in bytes.
    pub size: u64,
    /// Unix modification timestamp in seconds, if reported by the disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    /// File visibility.
    pub visibility: Visibility,
    /// Detected MIME type, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Resolved ACL access level when `acl` is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acl: Option<AccessLevel>,
}

/// Directory entry returned by content listings and directory creation responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    /// Relative path from the disk root.
    pub path: String,
    /// Parent directory relative path (`""` at root).
    pub dirname: String,
    /// Directory name.
    pub basename: String,
    /// Unix modification timestamp in seconds, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    /// Always [`EntryType::Dir`].
    pub entry_type: EntryType,
    /// Directory visibility.
    pub visibility: Visibility,
    /// Resolved ACL access level when `acl` is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acl: Option<AccessLevel>,
}

/// Extra tree properties attached to directory nodes in `GET /tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeProps {
    /// Whether this directory contains at least one visible subdirectory.
    pub has_subdirectories: bool,
}

/// Directory node returned by `GET /tree` and embedded in `POST /create-directory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDirectoryEntry {
    /// Relative path from the disk root.
    pub path: String,
    /// Parent directory relative path (`""` at root).
    pub dirname: String,
    /// Directory name.
    pub basename: String,
    /// Unix modification timestamp in seconds, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    /// Always [`EntryType::Dir`].
    pub entry_type: EntryType,
    /// Nested tree node properties.
    pub props: TreeProps,
    /// Resolved ACL access level when `acl` is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acl: Option<AccessLevel>,
}

/// Metadata describing an exposed storage disk in `GET /initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskInfo {
    /// Configured disk key.
    pub name: String,
    /// Storage driver name (for example `"local"` or `"s3"`).
    pub driver: String,
}

/// Response payload for `GET /initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitializeData {
    /// Whether ACL enforcement is enabled.
    pub acl: bool,
    /// Whether denied entries are omitted from directory and tree listings.
    pub acl_hide_from_fm: bool,
    /// Whether dotfiles and dot-directories are shown.
    pub hidden_files: bool,
    /// Layout mode (`1`, `2`, or `3`).
    pub windows_config: u8,
    /// Allowed disks configured for the file manager.
    pub disks: Vec<DiskInfo>,
    /// Initial left-pane disk, if configured.
    pub left_disk: Option<String>,
    /// Initial right-pane disk, if configured.
    pub right_disk: Option<String>,
    /// Initial left-pane path, if configured.
    pub left_path: Option<String>,
    /// Initial right-pane path, if configured.
    pub right_path: Option<String>,
    /// Allowed upload file extensions (empty means all extensions allowed).
    pub allow_file_types: Vec<String>,
    /// Maximum upload size per file in kilobytes, if capped.
    pub max_upload_file_size_kb: Option<u64>,
}

/// Response payload for `GET /content`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentData {
    /// Storage disk name.
    pub disk: String,
    /// Normalized directory path (`""` for root).
    pub path: String,
    /// Visible child directories.
    pub directories: Vec<DirectoryEntry>,
    /// Visible child files.
    pub files: Vec<FileEntry>,
}

/// Response payload for `GET /tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeData {
    /// Storage disk name.
    pub disk: String,
    /// Parent directory path (`""` for root).
    pub path: String,
    /// Visible child directory tree nodes.
    pub directories: Vec<TreeDirectoryEntry>,
}

/// Response payload for `GET /select-disk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectDiskData {
    /// Validated disk name.
    pub disk: String,
}

/// Binary file upload input passed to [`crate::FileManager::upload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadPayload {
    /// Client-provided filename before sanitization/slugification.
    pub filename: String,
    /// Client-provided or sniffed MIME type.
    pub content_type: Option<String>,
    /// Raw file bytes.
    pub bytes: Vec<u8>,
}

/// Per-file outcome returned in `POST /upload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedFileResult {
    /// Stored (or attempted) file name.
    pub name: String,
    /// Stored relative path on disk.
    pub path: String,
    /// Byte length of the upload.
    pub size: u64,
    /// Resolved MIME type, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Lowercase extension without leading dot, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// Whether this file was skipped (for example due to overwrite = false).
    pub skipped: bool,
    /// Skip reason when `skipped == true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response payload for `POST /upload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadData {
    /// Target storage disk.
    pub disk: String,
    /// Target directory path.
    pub path: String,
    /// Per-file upload results.
    pub uploaded: Vec<UploadedFileResult>,
    /// Number of files skipped because they already existed and `overwrite` was `false`.
    pub skipped_count: usize,
}

/// Single item reference for `POST /delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, laravel::validation::Validate)]
#[validate(anyone)]
pub struct DeleteItem {
    /// Relative path to delete.
    pub path: String,
    /// Whether the target is a file or directory.
    #[serde(rename = "type", alias = "entry_type")]
    pub entry_type: EntryType,
}

/// Response payload for `POST /delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteData {
    /// Storage disk name.
    pub disk: String,
    /// Items that were deleted.
    pub deleted: Vec<DeleteItem>,
}

/// Clipboard operation kind for `POST /paste`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, laravel::Enum)]
#[serde(rename_all = "snake_case")]
pub enum PasteOperation {
    /// Duplicate files/directories to destination.
    Copy,
    /// Move files/directories to destination and delete originals.
    Cut,
}

impl PasteOperation {
    /// Returns `"copy"` or `"cut"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Cut => "cut",
        }
    }
}

/// Clipboard specification submitted to `POST /paste`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, laravel::validation::Validate)]
#[validate(anyone)]
pub struct ClipboardPayload {
    /// Source storage disk name.
    pub disk: String,
    /// Transfer operation (`copy` or `cut`).
    #[serde(rename = "type", alias = "operation")]
    pub operation: PasteOperation,
    /// Relative directory paths to copy or move.
    #[serde(default)]
    pub directories: Vec<String>,
    /// Relative file paths to copy or move.
    #[serde(default)]
    pub files: Vec<String>,
}

/// Response payload for `POST /paste`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteData {
    /// Destination disk name.
    pub disk: String,
    /// Destination directory path.
    pub path: String,
    /// Operation executed (`copy` or `cut`).
    pub operation: PasteOperation,
    /// Copied or moved file destination paths.
    pub files: Vec<String>,
    /// Copied or moved directory destination paths.
    pub directories: Vec<String>,
}

/// Response payload for `POST /rename`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameData {
    /// Storage disk name.
    pub disk: String,
    /// Renamed entry type (`file` or `dir`).
    pub entry_type: EntryType,
    /// Previous normalized path.
    pub old_path: String,
    /// New normalized path.
    pub new_path: String,
}

/// Response payload for `GET /url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlData {
    /// Storage disk name.
    pub disk: String,
    /// Relative file path.
    pub path: String,
    /// Resolved public or temporary signed URL.
    pub url: String,
}

/// Response payload for `GET|POST /presigned-url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignedUrlData {
    /// Storage disk name.
    pub disk: String,
    /// Normalized relative file path on disk.
    pub path: String,
    /// Signed temporary download URL.
    pub url: String,
    /// HTTP method to use with the signed URL (always `"GET"`).
    pub method: String,
    /// Effective expiration window in seconds.
    pub expires_in_seconds: u64,
    /// Expiration timestamp as Unix epoch seconds.
    pub expires_at: i64,
}

/// Response payload for `POST /presigned-upload-url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignedUploadUrlData {
    /// Storage disk name.
    pub disk: String,
    /// Normalized relative destination path on disk (after sanitization and optional slugification).
    pub path: String,
    /// Signed temporary upload URL.
    pub url: String,
    /// HTTP method required by the signed upload request (typically `"PUT"`).
    pub method: String,
    /// Signed request headers that the client must send unchanged alongside the upload.
    pub headers: BTreeMap<String, String>,
    /// Effective expiration window in seconds.
    pub expires_in_seconds: u64,
    /// Expiration timestamp as Unix epoch seconds.
    pub expires_at: i64,
}

/// Response payload for `GET|POST /info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfoData {
    /// Storage disk name.
    pub disk: String,
    /// Relative entry path.
    pub path: String,
    /// Base file or directory name.
    pub name: String,
    /// Entry type (`file` or `dir`).
    pub entry_type: EntryType,
    /// Extension without leading dot, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension: Option<String>,
    /// Detected MIME type, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Size in bytes (`0` for directories unless stored).
    pub size: u64,
    /// Modification timestamp (Unix seconds), if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    /// Entry visibility.
    pub visibility: Visibility,
    /// Resolved ACL access level when `acl` is enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acl: Option<AccessLevel>,
}

/// Response payload for `POST /create-directory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateDirectoryData {
    /// Storage disk name.
    pub disk: String,
    /// Parent directory path.
    pub path: String,
    /// Newly created directory entry.
    pub directory: DirectoryEntry,
    /// Corresponding tree node entry for immediate tree refresh.
    pub tree: Vec<TreeDirectoryEntry>,
}

/// Response payload for `GET|POST /directory-exists`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryExistsData {
    /// Storage disk name.
    pub disk: String,
    /// Checked directory path.
    pub path: String,
    /// Whether the directory exists on the disk.
    pub exists: bool,
}

/// Response payload for `POST /create-file`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateFileData {
    /// Storage disk name.
    pub disk: String,
    /// Created file path.
    pub path: String,
    /// Created file entry metadata.
    pub file: FileEntry,
}

/// Response payload for `POST /update-file`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFileData {
    /// Storage disk name.
    pub disk: String,
    /// Updated file path.
    pub path: String,
    /// Updated file entry metadata.
    pub file: FileEntry,
}

/// Elements selected for archiving in `POST /zip`.
#[derive(
    Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, laravel::validation::Validate,
)]
#[validate(anyone)]
pub struct ZipElements {
    /// Relative directory paths to include recursively.
    #[serde(default)]
    pub directories: Vec<String>,
    /// Relative file paths to include.
    #[serde(default)]
    pub files: Vec<String>,
}

/// Response payload for `POST /zip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZipData {
    /// Storage disk name.
    pub disk: String,
    /// Directory where the zip archive was created.
    pub path: String,
    /// Archive filename (always `.zip`).
    pub name: String,
    /// Full relative path of the created archive.
    pub archive_path: String,
}

/// Response payload for `POST /unzip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnzipData {
    /// Storage disk name.
    pub disk: String,
    /// Source archive path.
    pub path: String,
    /// Destination directory where files were extracted.
    pub folder: String,
    /// Number of extracted files.
    pub extracted_files: usize,
}

/// Metadata record persisted by [`crate::store::FileMetadataStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataRecord {
    /// Storage disk name.
    pub disk: String,
    /// Normalized relative path on disk.
    pub path: String,
    /// Base file or directory name.
    pub name: String,
    /// Entry kind (`file` or `dir`).
    pub entry_type: EntryType,
    /// Lowercase extension without leading dot.
    pub extension: Option<String>,
    /// Detected MIME type.
    pub mime_type: Option<String>,
    /// Byte size (`0` for directories).
    pub size: u64,
    /// Visibility (`public` or `private`).
    pub visibility: Visibility,
}

impl FileMetadataRecord {
    /// Creates a metadata record representing a directory at `(disk, path)`.
    #[must_use]
    pub fn directory(disk: impl Into<String>, path: &str) -> Self {
        let (_, name, _, _) = crate::path::path_parts(path);
        Self {
            disk: disk.into(),
            path: path.trim_matches('/').to_owned(),
            name,
            entry_type: EntryType::Dir,
            extension: None,
            mime_type: None,
            size: 0,
            visibility: Visibility::Public,
        }
    }
}
