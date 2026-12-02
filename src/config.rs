//! Configuration sections (`FM_*` env vars), route mount modes, and config repository trait.

use std::collections::BTreeMap;

use laravel::config::Section;
use serde::{Deserialize, Serialize};

use crate::error::FmResult;
use crate::types::{AclRule, AclStrategy};

/// Route group where file manager endpoints are mounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteGroup {
    /// Mount under `routing.routes(...)` without adding `api` or `web` middleware groups.
    #[default]
    Bare,
    /// Mount under `routing.api(...)`.
    Api,
    /// Mount under `routing.web(...)`.
    Web,
}

/// Primary configuration section for `laravel-rust-filemanager`.
///
/// Automatically discovered from `FM_*` environment variables when
/// [`crate::FileManagerServiceProvider`] runs `config.discover(...)`, and overridable either via
/// `ApplicationBuilder::with_config` or fluent methods on [`crate::FileManagerServiceProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Section, Serialize, Deserialize)]
pub struct FileManagerConfig {
    /// URL prefix under which all file manager routes are mounted (default: `"file-manager"`).
    #[env("FM_ROUTE_PREFIX", default = "file-manager")]
    pub route_prefix: String,

    /// Storage disk names exposed by the file manager (default: `["public"]`).
    #[env("FM_DISK_LIST", separator = ",", default = vec!["public".to_owned()])]
    pub disk_list: Vec<String>,

    /// Optional initial disk for the left pane in dual-pane UIs.
    #[env("FM_LEFT_DISK")]
    pub left_disk: Option<String>,

    /// Optional initial disk for the right pane in dual-pane UIs.
    #[env("FM_RIGHT_DISK")]
    pub right_disk: Option<String>,

    /// Optional initial path for the left pane.
    #[env("FM_LEFT_PATH")]
    pub left_path: Option<String>,

    /// Optional initial path for the right pane.
    #[env("FM_RIGHT_PATH")]
    pub right_path: Option<String>,

    /// Layout configuration number (`1` single, `2` directory tree + content, `3` dual-pane).
    #[env("FM_WINDOWS_CONFIG", default = 2)]
    pub windows_config: u8,

    /// Whether dotfiles and dot-directories are included in directory/tree listings.
    #[env("FM_HIDDEN_FILES", default = true)]
    pub hidden_files: bool,

    /// Maximum single uploaded file size in kilobytes (`None` = unlimited).
    #[env("FM_MAX_UPLOAD_FILE_SIZE_KB")]
    pub max_upload_file_size_kb: Option<u64>,

    /// Allowed uploaded extensions (empty = allow all extensions).
    #[env("FM_ALLOW_FILE_TYPES", separator = ",")]
    pub allow_file_types: Vec<String>,

    /// Whether uploaded filenames are slugified before storage.
    #[env("FM_SLUGIFY_NAMES", default = false)]
    pub slugify_names: bool,

    /// Optional cache duration in minutes for metadata/listing hints.
    #[env("FM_CACHE_MINUTES")]
    pub cache_minutes: Option<u64>,

    /// Enables ACL enforcement middleware and listing filtering.
    #[env("FM_ACL", default = false)]
    pub acl: bool,

    /// Hides denied (`AccessLevel::Deny`) entries from `content` and `tree` responses.
    #[env("FM_ACL_HIDE_FROM_FM", default = true)]
    pub acl_hide_from_fm: bool,

    /// Default ACL evaluation strategy (`"blacklist"` or `"whitelist"`).
    #[env("FM_ACL_STRATEGY", default = "blacklist")]
    pub acl_strategy: String,

    /// Optional ACL rules cache TTL in minutes (`None` = uncached).
    #[env("FM_ACL_RULES_CACHE_MINUTES")]
    pub acl_rules_cache_minutes: Option<u64>,

    /// Maximum raw bytes processed for image thumbnail/preview decoding (default: 20 MiB).
    #[env("FM_MAX_IMAGE_BYTES", default = 20_971_520)]
    pub max_image_bytes: u64,

    /// Maximum cumulative uncompressed bytes allowed when zipping or unzipping (default: 100 MiB).
    #[env("FM_MAX_ZIP_BYTES", default = 104_857_600)]
    pub max_zip_bytes: u64,

    /// Expiration window in minutes when generating temporary fallback URLs (default: 60).
    #[env("FM_TEMPORARY_URL_MINUTES", default = 60)]
    pub temporary_url_minutes: u64,

    /// Synchronizes file/directory metadata to [`crate::store::FileMetadataStore`] when enabled.
    #[env("FM_STORE_METADATA", default = false)]
    pub store_metadata: bool,

    /// Default lifetime in seconds for presigned download and upload URLs (default: `300`).
    #[env("FM_PRESIGNED_DEFAULT_TTL_SECONDS", default = 300)]
    pub presigned_default_ttl_seconds: u64,

    /// Maximum allowed lifetime in seconds for presigned download and upload URLs (default: `3600`).
    #[env("FM_PRESIGNED_MAX_TTL_SECONDS", default = 3600)]
    pub presigned_max_ttl_seconds: u64,

    /// Blocks active web/script/executable extensions on presigned URL endpoints to mitigate Stored XSS (default: `true`).
    #[env("FM_PRESIGNED_BLOCK_ACTIVE_WEB_EXTENSIONS", default = true)]
    pub presigned_block_active_web_extensions: bool,

    /// Allows issuing presigned upload URLs across all disk drivers even when `max_upload_file_size_kb` is configured (default: `false`).
    #[env("FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS", default = false)]
    pub presigned_allow_unconstrained_uploads: bool,

    /// Maximum cumulative number of entries allowed when creating or extracting a zip archive (default: `10000`).
    #[env("FM_MAX_ZIP_ENTRIES", default = 10000)]
    pub max_zip_entries: usize,

    /// Maximum directory or file entries returned per listing or recursive scan (default: `10000`).
    #[env("FM_MAX_LISTING_ENTRIES", default = 10000)]
    pub max_listing_entries: usize,

    /// Maximum number of items accepted in batch requests (`upload`, `delete`, `paste`, `zip`) (default: `500`).
    #[env("FM_MAX_BATCH_ITEMS", default = 500)]
    pub max_batch_items: usize,

    /// Overrides ACL path matching case sensitivity (`None` auto-enables case-insensitive matching on Windows/macOS local disks).
    #[env("FM_ACL_CASE_INSENSITIVE")]
    pub acl_case_insensitive: Option<bool>,
}

impl FileManagerConfig {
    /// Parses [`Self::acl_strategy`] into an [`AclStrategy`].
    pub fn parsed_acl_strategy(&self) -> FmResult<AclStrategy> {
        self.acl_strategy.parse()
    }
}

/// Config section holding static ACL rules keyed by optional `user_id`.
///
/// Key `None` applies globally to every request (merged before user-specific rules).
#[derive(Debug, Clone, PartialEq, Eq, Section, Serialize, Deserialize)]
pub struct FileManagerAclRules {
    /// Rules mapped from `Option<String>` user ID (`None` = global rules).
    pub rules: BTreeMap<Option<String>, Vec<AclRule>>,
}

impl FileManagerAclRules {
    /// Creates an empty ACL rules collection.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a global rule applied before user-specific rules.
    pub fn add_global_rule(&mut self, rule: AclRule) -> &mut Self {
        self.rules.entry(None).or_default().push(rule);
        self
    }

    /// Appends a rule for a specific user ID.
    pub fn add_user_rule(&mut self, user_id: impl Into<String>, rule: AclRule) -> &mut Self {
        self.rules
            .entry(Some(user_id.into()))
            .or_default()
            .push(rule);
        self
    }

    /// Sets the complete rule list for `user_id` (`None` sets global rules).
    pub fn set_rules(&mut self, user_id: Option<String>, rules: Vec<AclRule>) -> &mut Self {
        self.rules.insert(user_id, rules);
        self
    }

    /// Convenience helper granting full read-write access (`*`) on `disk` for `user_id`.
    pub fn allow_all_for(&mut self, user_id: Option<String>, disk: impl Into<String>) -> &mut Self {
        self.rules
            .entry(user_id)
            .or_default()
            .push(AclRule::read_write(disk, "*"));
        self
    }

    /// Returns merged global rules followed by rules specific to `user_id`.
    #[must_use]
    pub fn rules_for(&self, user_id: Option<&str>) -> Vec<AclRule> {
        let mut combined = self.rules.get(&None).cloned().unwrap_or_default();
        if let Some(uid) = user_id
            && let Some(user_rules) = self.rules.get(&Some(uid.to_owned()))
        {
            combined.extend(user_rules.iter().cloned());
        }
        combined
    }
}

/// Configuration abstraction backing [`crate::FileManager`] and [`crate::acl::AclService`].
///
/// Mirrors PHP's `ConfigRepository` interface so applications can supply dynamic per-tenant
/// settings if needed.
pub trait ConfigRepository: Send + Sync {
    /// Returns the resolved configuration snapshot.
    fn get_config(&self) -> &FileManagerConfig;

    /// Returns allowed storage disk names.
    fn disk_list(&self) -> &[String] {
        &self.get_config().disk_list
    }

    /// Whether dotfiles and dot-directories are shown.
    fn hidden_files(&self) -> bool {
        self.get_config().hidden_files
    }

    /// Maximum upload file size in kilobytes, if capped.
    fn max_upload_file_size_kb(&self) -> Option<u64> {
        self.get_config().max_upload_file_size_kb
    }

    /// Allowed uploaded extensions (`empty` means any extension is accepted).
    fn allow_file_types(&self) -> &[String] {
        &self.get_config().allow_file_types
    }

    /// Whether uploaded filenames should be slugified.
    fn slugify_names(&self) -> bool {
        self.get_config().slugify_names
    }

    /// Whether ACL enforcement is enabled.
    fn acl(&self) -> bool {
        self.get_config().acl
    }

    /// Whether ACL hides denied entries from listings.
    fn acl_hide_from_fm(&self) -> bool {
        self.get_config().acl_hide_from_fm
    }

    /// Active ACL fallback strategy.
    fn acl_strategy(&self) -> FmResult<AclStrategy> {
        self.get_config().parsed_acl_strategy()
    }

    /// Optional ACL cache TTL in minutes.
    fn acl_rules_cache_minutes(&self) -> Option<u64> {
        self.get_config().acl_rules_cache_minutes
    }

    /// Maximum raw image byte size allowed for thumbnail/preview decoding.
    fn max_image_bytes(&self) -> u64 {
        self.get_config().max_image_bytes
    }

    /// Maximum cumulative uncompressed byte size allowed during zip/unzip.
    fn max_zip_bytes(&self) -> u64 {
        self.get_config().max_zip_bytes
    }

    /// Temporary fallback URL lifetime in minutes.
    fn temporary_url_minutes(&self) -> u64 {
        self.get_config().temporary_url_minutes
    }

    /// Whether DB/custom metadata synchronization is enabled.
    fn store_metadata(&self) -> bool {
        self.get_config().store_metadata
    }

    /// Default lifetime in seconds for presigned download and upload URLs.
    fn presigned_default_ttl_seconds(&self) -> u64 {
        self.get_config().presigned_default_ttl_seconds
    }

    /// Maximum allowed lifetime in seconds for presigned download and upload URLs.
    fn presigned_max_ttl_seconds(&self) -> u64 {
        self.get_config().presigned_max_ttl_seconds
    }

    /// Whether active web/script/executable extensions are rejected on presigned URL endpoints.
    fn presigned_block_active_web_extensions(&self) -> bool {
        self.get_config().presigned_block_active_web_extensions
    }

    /// Whether presigned upload URLs are allowed across all disk drivers when `max_upload_file_size_kb` is configured.
    fn presigned_allow_unconstrained_uploads(&self) -> bool {
        self.get_config().presigned_allow_unconstrained_uploads
    }

    /// Maximum number of entries allowed when creating or extracting a zip archive.
    fn max_zip_entries(&self) -> usize {
        self.get_config().max_zip_entries
    }

    /// Maximum directory or file entries collected per listing or recursive scan.
    fn max_listing_entries(&self) -> usize {
        self.get_config().max_listing_entries
    }

    /// Maximum batch item count for `upload`, `delete`, `paste`, and `zip`.
    fn max_batch_items(&self) -> usize {
        self.get_config().max_batch_items
    }

    /// Optional explicit ACL path case-sensitivity override (`None` = platform/driver aware).
    fn acl_case_insensitive(&self) -> Option<bool> {
        self.get_config().acl_case_insensitive
    }
}

/// Default immutable implementation of [`ConfigRepository`] backed by [`FileManagerConfig`].
#[derive(Debug, Clone)]
pub struct DefaultConfigRepository {
    config: FileManagerConfig,
}

impl DefaultConfigRepository {
    /// Wraps a resolved [`FileManagerConfig`].
    #[must_use]
    pub const fn new(config: FileManagerConfig) -> Self {
        Self { config }
    }
}

impl ConfigRepository for DefaultConfigRepository {
    fn get_config(&self) -> &FileManagerConfig {
        &self.config
    }
}
