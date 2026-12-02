#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Backend file manager package for **Laravel for Rust** (`laravel-rust`).
//!
//! Provides REST endpoints, ACL wildcard rules (`blacklist`/`whitelist`), presigned download &
//! upload URLs with active-web-extension XSS protection, 22 domain events, same-disk and
//! cross-disk transfers, optional image thumbnails/previews (`image`), optional zip create/extract
//! (`zip`), and optional SQL migrations/metadata/ACL stores (`database`).
//!
//! # Quick Start
//!
//! ```no_run
//! use laravel::Application;
//! use laravel_rust_filemanager::prelude::*;
//!
//! let fm = FileManagerServiceProvider::new()
//!     .prefix("/file-manager")
//!     .route_group(RouteGroup::Api)
//!     .disks(["public"])
//!     .acl(true)
//!     .acl_strategy(AclStrategy::Whitelist)
//!     .add_global_acl_rule(AclRule::read("public", "*"));
//!
//! let _app = Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(fm);
//!     })
//!     .create();
//! ```

pub mod acl;
pub mod config;
pub mod error;
pub mod events;
pub mod http;
pub mod manager;
pub mod path;
pub mod provider;
pub mod services;
pub mod store;
pub mod types;

#[cfg(feature = "database")]
pub use crate::acl::DbAclRepository;
pub use crate::acl::{AclRepository, AclService, ConfigAclRepository};
pub use crate::config::{
    ConfigRepository, DefaultConfigRepository, FileManagerAclRules, FileManagerConfig, RouteGroup,
};
pub use crate::error::{ApiErrorResponse, FileManagerError, FmResult};
pub use crate::http::middleware::FileManagerAcl;
pub use crate::manager::{BinaryResponse, FileManager};
pub use crate::provider::{FileManagerServiceProvider, FileManagerState};
#[cfg(feature = "database")]
pub use crate::store::DbMetadataStore;
pub use crate::store::{FileMetadataStore, NoopMetadataStore};
pub use crate::types::{
    AccessLevel, AclRule, AclStrategy, ApiResponse, ClipboardPayload, ContentData,
    CreateDirectoryData, CreateFileData, CreatedResponse, DeleteData, DeleteItem, DirectoryEntry,
    DirectoryExistsData, DiskInfo, EntryType, FileEntry, FileInfoData, FileMetadataRecord,
    InitializeData, PasteData, PasteOperation, PresignedUploadUrlData, PresignedUrlData,
    RenameData, ResponseStatus, SelectDiskData, TreeData, TreeDirectoryEntry, TreeProps,
    UpdateFileData, UploadData, UploadPayload, UploadedFileResult, UrlData, Visibility,
};
#[cfg(feature = "zip")]
pub use crate::types::{UnzipData, ZipData, ZipElements};

/// Convenient re-exports for consumers registering `laravel-rust-filemanager`.
pub mod prelude {
    #[cfg(feature = "database")]
    pub use crate::acl::DbAclRepository;
    pub use crate::acl::{AclRepository, AclService, ConfigAclRepository};
    pub use crate::config::{ConfigRepository, FileManagerAclRules, FileManagerConfig, RouteGroup};
    pub use crate::error::{ApiErrorResponse, FileManagerError, FmResult};
    pub use crate::events;
    pub use crate::manager::FileManager;
    pub use crate::provider::FileManagerServiceProvider;
    #[cfg(feature = "database")]
    pub use crate::store::DbMetadataStore;
    pub use crate::store::FileMetadataStore;
    pub use crate::types::{
        AccessLevel, AclRule, AclStrategy, ApiResponse, EntryType, ResponseStatus, Visibility,
    };
}
