//! Supporting domain services for transfers, image processing, and zip archives.
//!
//! `transfer` and `zip` remain crate-internal so all operations pass through
//! [`crate::FileManager`] and enforce `disk_list`, path locking, visibility, and ACL policies.
//!
//! ```compile_fail
//! use laravel_rust_filemanager::services::transfer::TransferService;
//! ```

#[cfg(feature = "image")]
pub mod image;
pub(crate) mod transfer;
#[cfg(feature = "zip")]
pub(crate) mod zip;
