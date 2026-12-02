//! Error types and standardized JSON error responses for `laravel-rust-filemanager`.

use std::collections::BTreeMap;

use laravel::errors::Status;
use laravel::http::{IntoResponse, Json, Response, StatusCode};
use serde::{Deserialize, Serialize};

use crate::types::ResponseStatus;

/// Convenience result alias using [`FileManagerError`].
pub type FmResult<T> = std::result::Result<T, FileManagerError>;

/// Standardized JSON error envelope returned by all HTTP endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    /// Always [`ResponseStatus::Error`] (`"error"`).
    pub status: ResponseStatus,
    /// Stable machine-readable error code (`snake_case`).
    pub code: String,
    /// Human-readable diagnostic message.
    pub message: String,
    /// Optional per-field validation errors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<BTreeMap<String, Vec<String>>>,
}

/// Domain and HTTP errors returned by file manager operations and handlers.
#[derive(Debug, thiserror::Error, Status)]
pub enum FileManagerError {
    /// Requested storage disk is missing from `disk_list` or empty.
    #[error("Invalid disk: {0}")]
    #[status(422)]
    InvalidDisk(String),

    /// Configured storage disk does not exist in `laravel::storage`.
    #[error("Disk not found: {0}")]
    #[status(404)]
    DiskNotFound(String),

    /// Path failed normalization, traversal check, or filename validation.
    #[error("Invalid path: {0}")]
    #[status(422)]
    InvalidPath(String),

    /// Target file, directory, or archive does not exist.
    #[error("Not found: {0}")]
    #[status(404)]
    NotFound(String),

    /// Target file or directory already exists when overwrite is disabled.
    #[error("Already exists: {0}")]
    #[status(409)]
    AlreadyExists(String),

    /// Caller lacks required ACL permission for the disk or path.
    #[error("Forbidden: {0}")]
    #[status(403)]
    Forbidden(String),

    /// Malformed request syntax or invalid JSON/query input.
    #[error("Bad request: {0}")]
    #[status(400)]
    BadRequest(String),

    /// Request validation or domain constraint check failed.
    #[error("{message}")]
    #[status(422)]
    Validation {
        /// Validation summary message.
        message: String,
        /// Per-field validation messages.
        errors: BTreeMap<String, Vec<String>>,
    },

    /// Uploaded file or read payload exceeds the configured byte limit.
    #[error("File too large: {0}")]
    #[status(413)]
    FileTooLarge(String),

    /// Uploaded file type or extension is not permitted.
    #[error("Unsupported media type: {0}")]
    #[status(415)]
    UnsupportedMediaType(String),

    /// Zip archive creation or extraction failed.
    #[error("Zip error: {0}")]
    #[status(400)]
    ZipError(String),

    /// Image decode or thumbnail processing failed.
    #[error("Image processing error: {0}")]
    #[status(422)]
    ImageError(String),

    /// Optional Cargo feature or configuration capability is disabled.
    #[error("Feature disabled: {0}")]
    #[status(400)]
    FeatureDisabled(String),

    /// Underlying storage backend error.
    #[error("Storage error: {0}")]
    #[status(500)]
    Storage(String),

    /// Underlying database query or migration error.
    #[error("Database error: {0}")]
    #[status(500)]
    Database(String),

    /// Unexpected internal error.
    #[error("Internal error: {0}")]
    #[status(500)]
    Internal(String),
}

impl FileManagerError {
    /// Creates a validation error for a single field.
    #[must_use]
    pub fn validation_field(field: impl Into<String>, message: impl Into<String>) -> Self {
        let message = message.into();
        let mut errors = BTreeMap::new();
        errors.insert(field.into(), vec![message.clone()]);
        Self::Validation { message, errors }
    }

    /// Creates a validation error from a message without field breakdown.
    #[must_use]
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation {
            message: message.into(),
            errors: BTreeMap::new(),
        }
    }

    /// Returns the semantic HTTP status code for this error.
    #[must_use]
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidDisk(_)
            | Self::InvalidPath(_)
            | Self::Validation { .. }
            | Self::ImageError(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::DiskNotFound(_) | Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::AlreadyExists(_) => StatusCode::CONFLICT,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::BadRequest(_) | Self::ZipError(_) | Self::FeatureDisabled(_) => {
                StatusCode::BAD_REQUEST
            }
            Self::FileTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Storage(_) | Self::Database(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    /// Returns the stable `snake_case` error code string.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidDisk(_) => "invalid_disk",
            Self::DiskNotFound(_) => "disk_not_found",
            Self::InvalidPath(_) => "invalid_path",
            Self::NotFound(_) => "not_found",
            Self::AlreadyExists(_) => "already_exists",
            Self::Forbidden(_) => "forbidden",
            Self::BadRequest(_) => "bad_request",
            Self::Validation { .. } => "validation_failed",
            Self::FileTooLarge(_) => "file_too_large",
            Self::UnsupportedMediaType(_) => "unsupported_media_type",
            Self::ZipError(_) => "zip_error",
            Self::ImageError(_) => "image_error",
            Self::FeatureDisabled(_) => "feature_disabled",
            Self::Storage(_) => "storage_error",
            Self::Database(_) => "database_error",
            Self::Internal(_) => "internal_error",
        }
    }

    /// Returns an HTTP-safe diagnostic message that redacts internal storage, database, and server
    /// error details unless `APP_DEBUG` is enabled in the active application context.
    #[must_use]
    pub fn public_message(&self) -> String {
        let debug =
            laravel::context::Context::current().is_some_and(|_| laravel::config().app.debug);
        if debug {
            return self.to_string();
        }
        match self {
            Self::Storage(_) => "An internal storage error occurred.".to_owned(),
            Self::Database(_) => "An internal database error occurred.".to_owned(),
            Self::Internal(_) => "An internal server error occurred.".to_owned(),
            Self::DiskNotFound(_) => "The requested storage disk is unavailable.".to_owned(),
            other => other.to_string(),
        }
    }

    /// Converts the error into an [`ApiErrorResponse`] payload.
    #[must_use]
    pub fn into_error_response(&self) -> ApiErrorResponse {
        let errors = match self {
            Self::Validation { errors, .. } if !errors.is_empty() => Some(errors.clone()),
            _ => None,
        };

        ApiErrorResponse {
            status: ResponseStatus::Error,
            code: self.code().to_owned(),
            message: self.public_message(),
            errors,
        }
    }
}

impl IntoResponse for FileManagerError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        if status.is_server_error() {
            tracing::error!(code = self.code(), error = %self, "file manager internal error");
        }
        let body = self.into_error_response();
        (status, Json(body)).into_response()
    }
}

impl From<laravel::Error> for FileManagerError {
    fn from(error: laravel::Error) -> Self {
        if let Some(invalid) = error.downcast_ref::<laravel::validation::InvalidInput>() {
            let mut errors = BTreeMap::new();
            for (field, messages) in invalid.errors() {
                errors.insert(field.clone(), messages.clone());
            }
            return Self::Validation {
                message: invalid.to_string(),
                errors,
            };
        }

        if error.is::<laravel::storage::NotFound>() {
            return Self::NotFound(error.to_string());
        }
        if error.is::<laravel::storage::InvalidPath>() {
            return Self::InvalidPath(error.to_string());
        }
        if error.is::<laravel::storage::TooLarge>() {
            return Self::FileTooLarge(error.to_string());
        }

        match error.status() {
            StatusCode::BAD_REQUEST => Self::BadRequest(error.to_string()),
            StatusCode::FORBIDDEN => Self::Forbidden(error.to_string()),
            StatusCode::NOT_FOUND => Self::NotFound(error.to_string()),
            StatusCode::CONFLICT => Self::AlreadyExists(error.to_string()),
            StatusCode::PAYLOAD_TOO_LARGE => Self::FileTooLarge(error.to_string()),
            StatusCode::UNSUPPORTED_MEDIA_TYPE => Self::UnsupportedMediaType(error.to_string()),
            StatusCode::UNPROCESSABLE_ENTITY => Self::validation(error.to_string()),
            _ => Self::Internal(error.to_string()),
        }
    }
}

impl From<laravel::validation::ValidationError> for FileManagerError {
    fn from(error: laravel::validation::ValidationError) -> Self {
        match error {
            laravel::validation::ValidationError::Invalid(invalid) => {
                let mut errors = BTreeMap::new();
                for (field, messages) in invalid.errors() {
                    errors.insert(field.clone(), messages.clone());
                }
                Self::Validation {
                    message: invalid.to_string(),
                    errors,
                }
            }
            laravel::validation::ValidationError::Failed(err) => Self::from(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FileManagerError;

    #[test]
    fn redacts_internal_details_outside_debug_mode() {
        let db = FileManagerError::Database("SELECT secret_token FROM users failed".to_owned());
        let storage = FileManagerError::Storage("EACCES /srv/private/key".to_owned());
        let internal = FileManagerError::Internal("panic backtrace secret".to_owned());
        let disk = FileManagerError::DiskNotFound("missing driver details".to_owned());

        assert!(!db.public_message().contains("SELECT"));
        assert!(!storage.public_message().contains("EACCES"));
        assert!(!internal.public_message().contains("backtrace"));
        assert!(!disk.public_message().contains("driver"));

        let validation = FileManagerError::InvalidPath("unsafe segment".to_owned());
        assert!(validation.public_message().contains("unsafe segment"));
    }
}
