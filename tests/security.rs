//! Modular security regression integration test suite covering audit findings #1-#42.

#[path = "security/acl.rs"]
mod acl;
#[cfg(any(feature = "image", feature = "zip"))]
#[path = "security/archive_media.rs"]
mod archive_media;
#[path = "security/common.rs"]
mod common;
#[cfg(feature = "database")]
#[path = "security/database.rs"]
mod database;
#[path = "security/dos_rollback.rs"]
mod dos_rollback;
#[path = "security/identity_cache.rs"]
mod identity_cache;
#[path = "security/path_transfer.rs"]
mod path_transfer;
#[path = "security/xss_presign.rs"]
mod xss_presign;
