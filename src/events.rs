//! Domain events dispatched during file manager operations.
//!
//! All 22 core, archive, and presigned URL lifecycle events (20 ported from the PHP package plus 2
//! presigned URL events) are modeled using `#[derive(laravel::event::Event)]`.

use laravel::event::Event;

use crate::types::{ClipboardPayload, DeleteItem, EntryType, ZipElements};

/// Dispatched before returning file manager initialization settings (`GET /initialize`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Event)]
pub struct BeforeInitialization;

/// Dispatched when validating/selecting a disk (`GET /select-disk`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct DiskSelected {
    /// Selected disk name.
    pub disk: String,
}

/// Dispatched immediately before processing uploaded files (`POST /upload`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct FilesUploading {
    /// Target storage disk.
    pub disk: String,
    /// Normalized target directory path.
    pub path: String,
    /// Client file names submitted in this batch.
    pub files: Vec<String>,
    /// Whether existing files may be overwritten.
    pub overwrite: bool,
}

/// Dispatched after files have been stored on disk (`POST /upload`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct FilesUploaded {
    /// Target storage disk.
    pub disk: String,
    /// Normalized target directory path.
    pub path: String,
    /// Uploaded file relative paths.
    pub files: Vec<String>,
    /// Whether existing files could be overwritten.
    pub overwrite: bool,
}

/// Dispatched before deleting items (`POST /delete`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct Deleting {
    /// Target storage disk.
    pub disk: String,
    /// Items scheduled for deletion.
    pub items: Vec<DeleteItem>,
}

/// Dispatched after deleting items (`POST /delete`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct Deleted {
    /// Target storage disk.
    pub disk: String,
    /// Items that were deleted.
    pub items: Vec<DeleteItem>,
}

/// Dispatched before creating a directory (`POST /create-directory`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct DirectoryCreating {
    /// Target storage disk.
    pub disk: String,
    /// Parent directory path.
    pub path: String,
    /// Directory name being created.
    pub name: String,
}

/// Dispatched after a directory has been created (`POST /create-directory`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct DirectoryCreated {
    /// Target storage disk.
    pub disk: String,
    /// Parent directory path.
    pub path: String,
    /// Created directory name.
    pub name: String,
}

/// Dispatched before creating a file (`POST /create-file`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct FileCreating {
    /// Target storage disk.
    pub disk: String,
    /// Parent directory path.
    pub path: String,
    /// File name being created.
    pub name: String,
}

/// Dispatched after creating a file (`POST /create-file`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct FileCreated {
    /// Target storage disk.
    pub disk: String,
    /// Parent directory path.
    pub path: String,
    /// Created file name.
    pub name: String,
}

/// Dispatched after updating an existing file (`POST /update-file`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct FileUpdate {
    /// Target storage disk.
    pub disk: String,
    /// Parent directory path.
    pub path: String,
    /// Updated file name.
    pub file: String,
}

/// Dispatched before downloading a file (`GET /download`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct Download {
    /// Source storage disk.
    pub disk: String,
    /// File path being downloaded.
    pub path: String,
}

/// Dispatched after pasting (copy/cut) files or directories (`POST /paste`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct Paste {
    /// Destination storage disk.
    pub disk: String,
    /// Destination directory path.
    pub path: String,
    /// Original clipboard payload executed.
    pub clipboard: ClipboardPayload,
}

/// Dispatched after renaming a file or directory (`POST /rename`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct Rename {
    /// Storage disk.
    pub disk: String,
    /// New normalized path.
    pub new_name: String,
    /// Old normalized path.
    pub old_name: String,
    /// Entry kind renamed (`file` or `dir`).
    pub entry_type: EntryType,
}

/// Dispatched before creating a zip archive (`POST /zip`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct Zip {
    /// Storage disk.
    pub disk: String,
    /// Target directory path.
    pub path: String,
    /// Zip archive name.
    pub name: String,
    /// Selected directories and files.
    pub elements: ZipElements,
}

/// Dispatched after a zip archive has been created (`POST /zip`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct ZipCreated {
    /// Storage disk.
    pub disk: String,
    /// Target directory path.
    pub path: String,
    /// Zip archive name.
    pub name: String,
    /// Selected directories and files.
    pub elements: ZipElements,
}

/// Dispatched when creating a zip archive fails (`POST /zip`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct ZipFailed {
    /// Storage disk.
    pub disk: String,
    /// Target directory path.
    pub path: String,
    /// Zip archive name.
    pub name: String,
    /// Selected directories and files.
    pub elements: ZipElements,
    /// Error summary message.
    pub reason: String,
}

/// Dispatched before extracting a zip archive (`POST /unzip`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct Unzip {
    /// Storage disk.
    pub disk: String,
    /// Archive path on disk.
    pub path: String,
    /// Target extraction folder name/path.
    pub folder: String,
}

/// Dispatched after extracting a zip archive (`POST /unzip`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct UnzipCreated {
    /// Storage disk.
    pub disk: String,
    /// Archive path on disk.
    pub path: String,
    /// Target extraction folder name/path.
    pub folder: String,
}

/// Dispatched when extracting a zip archive fails (`POST /unzip`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct UnzipFailed {
    /// Storage disk.
    pub disk: String,
    /// Archive path on disk.
    pub path: String,
    /// Target extraction folder name/path.
    pub folder: String,
    /// Error summary message.
    pub reason: String,
}

/// Dispatched after generating a temporary presigned download URL (`GET|POST /presigned-url`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct PresignedUrlGenerated {
    /// Storage disk name.
    pub disk: String,
    /// Normalized relative file path on disk.
    pub path: String,
    /// Effective expiration window in seconds.
    pub expires_in_seconds: u64,
}

/// Dispatched after generating a temporary presigned upload URL (`POST /presigned-upload-url`).
#[derive(Debug, Clone, PartialEq, Eq, Event)]
pub struct PresignedUploadUrlGenerated {
    /// Storage disk name.
    pub disk: String,
    /// Normalized relative target file path on disk.
    pub path: String,
    /// Effective expiration window in seconds.
    pub expires_in_seconds: u64,
}
