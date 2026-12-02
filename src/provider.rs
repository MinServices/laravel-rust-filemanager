//! [`FileManagerServiceProvider`] and container-managed runtime state ([`FileManagerState`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use laravel::auth::Authenticatable;
use laravel::config::filesystems::{DiskConfig, Filesystems};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::{IntoMiddleware, MiddlewareGroup, Request};

#[cfg(feature = "database")]
use crate::acl::DbAclRepository;
use crate::acl::{AclRepository, AclService, ConfigAclRepository};
use crate::config::{
    ConfigRepository, DefaultConfigRepository, FileManagerAclRules, FileManagerConfig, RouteGroup,
};
use crate::error::{FileManagerError, FmResult};
use crate::http::middleware::FileManagerAcl;
use crate::http::request::{RequestFn, UserIdResolver, make_user_id_resolver, user_id_from};
use crate::http::routes::register_routes;
use crate::manager::{DiskBackingIdentity, FileManager};
#[cfg(feature = "database")]
use crate::store::DbMetadataStore;
use crate::store::{FileMetadataStore, NoopMetadataStore};
use crate::types::{AclRule, AclStrategy};

/// Shared runtime state registered in Laravel's service container for handlers and middleware.
#[derive(Clone)]
pub struct FileManagerState {
    /// Core backend file manager service.
    pub manager: Arc<FileManager>,
    pub(crate) user_id_resolver: Option<UserIdResolver>,
}

/// Request extension holding the per-request user ID resolved once by [`FileManagerAcl`].
#[derive(Clone)]
pub(crate) struct ResolvedUserId(pub(crate) Option<String>);

impl FileManagerState {
    /// Resolves the caller user ID for ACL evaluation via the configured resolver (if any).
    pub async fn resolve_user_id(&self, request: &Request) -> FmResult<Option<String>> {
        match &self.user_id_resolver {
            Some(resolver) => resolver(request).await.map_err(FileManagerError::from),
            None => Ok(None),
        }
    }
}

/// Fluent Laravel `ServiceProvider` configuring and mounting `laravel-rust-filemanager`.
///
/// Honors `FM_*` environment variables via [`FileManagerConfig`] and lets applications override any
/// setting, ACL rules, route mount group, user resolver, middleware, or backing store fluently.
pub struct FileManagerServiceProvider {
    route_prefix: Option<String>,
    route_group: RouteGroup,
    disk_list: Option<Vec<String>>,
    left_disk: Option<String>,
    right_disk: Option<String>,
    left_path: Option<String>,
    right_path: Option<String>,
    windows_config: Option<u8>,
    hidden_files: Option<bool>,
    max_upload_file_size_kb: Option<u64>,
    allow_file_types: Option<Vec<String>>,
    slugify_names: Option<bool>,
    acl: Option<bool>,
    acl_hide_from_fm: Option<bool>,
    acl_strategy: Option<AclStrategy>,
    acl_rules_cache_minutes: Option<u64>,
    max_image_bytes: Option<u64>,
    max_zip_bytes: Option<u64>,
    temporary_url_minutes: Option<u64>,
    presigned_default_ttl_seconds: Option<u64>,
    presigned_max_ttl_seconds: Option<u64>,
    presigned_block_active_web_extensions: Option<bool>,
    presigned_allow_unconstrained_uploads: Option<bool>,
    max_zip_entries: Option<usize>,
    max_listing_entries: Option<usize>,
    max_batch_items: Option<usize>,
    acl_case_insensitive: Option<bool>,
    store_metadata: Option<bool>,
    acl_rules: Option<FileManagerAclRules>,
    middleware: MiddlewareGroup,
    user_id_resolver: Option<UserIdResolver>,
    config_repository: Option<Arc<dyn ConfigRepository>>,
    acl_repository: Option<Arc<dyn AclRepository>>,
    metadata_store: Option<Arc<dyn FileMetadataStore>>,
    #[cfg(feature = "database")]
    use_database_acl: bool,
    #[cfg(feature = "database")]
    use_database_metadata: bool,
}

impl Default for FileManagerServiceProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl FileManagerServiceProvider {
    /// Creates a new provider using [`FileManagerConfig`] environment/config defaults.
    #[must_use]
    pub fn new() -> Self {
        Self {
            route_prefix: None,
            route_group: RouteGroup::default(),
            disk_list: None,
            left_disk: None,
            right_disk: None,
            left_path: None,
            right_path: None,
            windows_config: None,
            hidden_files: None,
            max_upload_file_size_kb: None,
            allow_file_types: None,
            slugify_names: None,
            acl: None,
            acl_hide_from_fm: None,
            acl_strategy: None,
            acl_rules_cache_minutes: None,
            max_image_bytes: None,
            max_zip_bytes: None,
            temporary_url_minutes: None,
            presigned_default_ttl_seconds: None,
            presigned_max_ttl_seconds: None,
            presigned_block_active_web_extensions: None,
            presigned_allow_unconstrained_uploads: None,
            max_zip_entries: None,
            max_listing_entries: None,
            max_batch_items: None,
            acl_case_insensitive: None,
            store_metadata: None,
            acl_rules: None,
            middleware: MiddlewareGroup::new(),
            user_id_resolver: None,
            config_repository: None,
            acl_repository: None,
            metadata_store: None,
            #[cfg(feature = "database")]
            use_database_acl: false,
            #[cfg(feature = "database")]
            use_database_metadata: false,
        }
    }

    /// Sets the URL route prefix (e.g. `"/file-manager"` or `"/api/files"`).
    #[must_use]
    pub fn prefix(mut self, prefix: impl Into<String>) -> Self {
        self.route_prefix = Some(prefix.into());
        self
    }

    /// Selects the router group ([`RouteGroup::Bare`], [`RouteGroup::Api`], or [`RouteGroup::Web`]).
    #[must_use]
    pub const fn route_group(mut self, group: RouteGroup) -> Self {
        self.route_group = group;
        self
    }

    /// Sets the allowed storage disk names exposed by the file manager.
    #[must_use]
    pub fn disks<I, S>(mut self, disks: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.disk_list = Some(disks.into_iter().map(Into::into).collect());
        self
    }

    /// Sets default initial left pane disk and optional path.
    #[must_use]
    pub fn left_pane(mut self, disk: impl Into<String>, path: Option<String>) -> Self {
        self.left_disk = Some(disk.into());
        self.left_path = path;
        self
    }

    /// Sets default initial right pane disk and optional path.
    #[must_use]
    pub fn right_pane(mut self, disk: impl Into<String>, path: Option<String>) -> Self {
        self.right_disk = Some(disk.into());
        self.right_path = path;
        self
    }

    /// Sets layout mode (`1`, `2`, or `3`).
    #[must_use]
    pub const fn windows_config(mut self, mode: u8) -> Self {
        self.windows_config = Some(mode);
        self
    }

    /// Configures whether dotfiles and dot-directories are visible.
    #[must_use]
    pub const fn hidden_files(mut self, show: bool) -> Self {
        self.hidden_files = Some(show);
        self
    }

    /// Sets maximum uploaded file size in kilobytes.
    #[must_use]
    pub const fn max_upload_file_size_kb(mut self, kilobytes: u64) -> Self {
        self.max_upload_file_size_kb = Some(kilobytes);
        self
    }

    /// Restricts uploads and file creation to specific extensions (for example `["png", "pdf"]`).
    #[must_use]
    pub fn allow_file_types<I, S>(mut self, extensions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allow_file_types = Some(extensions.into_iter().map(Into::into).collect());
        self
    }

    /// Slugifies uploaded filenames before storage.
    #[must_use]
    pub const fn slugify_names(mut self, enabled: bool) -> Self {
        self.slugify_names = Some(enabled);
        self
    }

    /// Enables or disables ACL enforcement and listing filtering.
    #[must_use]
    pub const fn acl(mut self, enabled: bool) -> Self {
        self.acl = Some(enabled);
        self
    }

    /// Configures whether denied entries are omitted from `content` and `tree` responses.
    #[must_use]
    pub const fn acl_hide_from_fm(mut self, hide: bool) -> Self {
        self.acl_hide_from_fm = Some(hide);
        self
    }

    /// Sets the ACL default fallback strategy (`Blacklist` or `Whitelist`).
    #[must_use]
    pub const fn acl_strategy(mut self, strategy: AclStrategy) -> Self {
        self.acl_strategy = Some(strategy);
        self
    }

    /// Sets static ACL rules directly on the provider builder.
    #[must_use]
    pub fn acl_rules(mut self, rules: FileManagerAclRules) -> Self {
        self.acl_rules = Some(rules);
        self
    }

    /// Appends a global ACL rule applying to all requests.
    #[must_use]
    pub fn add_global_acl_rule(mut self, rule: AclRule) -> Self {
        self.acl_rules
            .get_or_insert_with(FileManagerAclRules::new)
            .add_global_rule(rule);
        self
    }

    /// Appends a user-scoped ACL rule for `user_id`.
    #[must_use]
    pub fn add_user_acl_rule(mut self, user_id: impl Into<String>, rule: AclRule) -> Self {
        self.acl_rules
            .get_or_insert_with(FileManagerAclRules::new)
            .add_user_rule(user_id, rule);
        self
    }

    /// Caches ACL rules per user in Laravel's default cache store for `minutes`.
    #[must_use]
    pub const fn acl_rules_cache_minutes(mut self, minutes: u64) -> Self {
        self.acl_rules_cache_minutes = Some(minutes);
        self
    }

    /// Sets maximum image bytes read for thumbnail/preview processing.
    #[must_use]
    pub const fn max_image_bytes(mut self, bytes: u64) -> Self {
        self.max_image_bytes = Some(bytes);
        self
    }

    /// Sets maximum cumulative uncompressed bytes allowed during zip/unzip.
    #[must_use]
    pub const fn max_zip_bytes(mut self, bytes: u64) -> Self {
        self.max_zip_bytes = Some(bytes);
        self
    }

    /// Sets temporary fallback URL TTL in minutes.
    #[must_use]
    pub const fn temporary_url_minutes(mut self, minutes: u64) -> Self {
        self.temporary_url_minutes = Some(minutes);
        self
    }

    /// Sets the default lifetime in seconds for presigned download and upload URLs.
    #[must_use]
    pub const fn presigned_default_ttl_seconds(mut self, seconds: u64) -> Self {
        self.presigned_default_ttl_seconds = Some(seconds);
        self
    }

    /// Sets the maximum allowed lifetime in seconds for presigned download and upload URLs.
    #[must_use]
    pub const fn presigned_max_ttl_seconds(mut self, seconds: u64) -> Self {
        self.presigned_max_ttl_seconds = Some(seconds);
        self
    }

    /// Configures whether active web/script/executable extensions are blocked on presigned URL endpoints.
    #[must_use]
    pub const fn presigned_block_active_web_extensions(mut self, block: bool) -> Self {
        self.presigned_block_active_web_extensions = Some(block);
        self
    }

    /// Configures whether presigned upload URLs are allowed across all disk drivers when `max_upload_file_size_kb` is configured.
    #[must_use]
    pub const fn presigned_allow_unconstrained_uploads(mut self, allow: bool) -> Self {
        self.presigned_allow_unconstrained_uploads = Some(allow);
        self
    }

    /// Sets the maximum cumulative entries allowed when creating or extracting a zip archive.
    #[must_use]
    pub const fn max_zip_entries(mut self, entries: usize) -> Self {
        self.max_zip_entries = Some(entries);
        self
    }

    /// Sets the maximum entries returned per listing or recursive scan.
    #[must_use]
    pub const fn max_listing_entries(mut self, entries: usize) -> Self {
        self.max_listing_entries = Some(entries);
        self
    }

    /// Sets the maximum batch cardinality accepted by `upload`, `delete`, `paste`, and `zip`.
    #[must_use]
    pub const fn max_batch_items(mut self, items: usize) -> Self {
        self.max_batch_items = Some(items);
        self
    }

    /// Explicitly sets ACL path matching case sensitivity (`false` = case-sensitive, `true` = case-insensitive).
    #[must_use]
    pub const fn acl_case_insensitive(mut self, case_insensitive: bool) -> Self {
        self.acl_case_insensitive = Some(case_insensitive);
        self
    }

    /// Enables metadata synchronization with [`FileMetadataStore`].
    #[must_use]
    pub const fn store_metadata(mut self, enabled: bool) -> Self {
        self.store_metadata = Some(enabled);
        self
    }

    /// Appends middleware to the file manager route group (runs before [`FileManagerAcl`]).
    #[must_use]
    pub fn middleware(mut self, middleware: impl IntoMiddleware) -> Self {
        self.middleware.append(middleware);
        self
    }

    /// Configures a custom async callback resolving the caller's ACL user ID.
    #[must_use]
    pub fn user_id_resolver<F>(mut self, resolver: F) -> Self
    where
        F: for<'a> RequestFn<'a, Option<String>>,
    {
        self.user_id_resolver = Some(make_user_id_resolver(resolver));
        self
    }

    /// Resolves ACL user IDs from Laravel's authenticated `request.user::<U>()`.
    #[must_use]
    pub fn user_id_from<U>(mut self) -> Self
    where
        U: Authenticatable,
        U::Id: Display,
    {
        self.user_id_resolver = Some(user_id_from::<U>());
        self
    }

    /// Supplies a custom [`ConfigRepository`] implementation.
    #[must_use]
    pub fn with_config_repository(mut self, repo: Arc<dyn ConfigRepository>) -> Self {
        self.config_repository = Some(repo);
        self
    }

    /// Supplies a custom [`AclRepository`] implementation.
    #[must_use]
    pub fn with_acl_repository(mut self, repo: Arc<dyn AclRepository>) -> Self {
        self.acl_repository = Some(repo);
        self
    }

    /// Supplies a custom [`FileMetadataStore`] implementation.
    #[must_use]
    pub fn with_metadata_store(mut self, store: Arc<dyn FileMetadataStore>) -> Self {
        self.metadata_store = Some(store);
        self
    }

    /// Uses [`DbAclRepository`] backed by the `acl_rules` table.
    #[cfg(feature = "database")]
    #[must_use]
    pub const fn with_database_acl(mut self) -> Self {
        self.use_database_acl = true;
        self
    }

    /// Uses [`DbMetadataStore`] backed by the `file_systems` table and enables metadata sync.
    #[cfg(feature = "database")]
    #[must_use]
    pub const fn with_database_metadata(mut self) -> Self {
        self.use_database_metadata = true;
        self.store_metadata = Some(true);
        self
    }

    fn resolve_config(&self, app_config: &Config) -> FileManagerConfig {
        let mut cfg = app_config.section::<FileManagerConfig>().clone();
        if let Some(ref prefix) = self.route_prefix {
            cfg.route_prefix = prefix.clone();
        }
        if let Some(ref disks) = self.disk_list {
            cfg.disk_list = disks.clone();
        }
        if let Some(ref disk) = self.left_disk {
            cfg.left_disk = Some(disk.clone());
        }
        if let Some(ref disk) = self.right_disk {
            cfg.right_disk = Some(disk.clone());
        }
        if let Some(ref path) = self.left_path {
            cfg.left_path = Some(path.clone());
        }
        if let Some(ref path) = self.right_path {
            cfg.right_path = Some(path.clone());
        }
        if let Some(mode) = self.windows_config {
            cfg.windows_config = mode;
        }
        if let Some(hidden) = self.hidden_files {
            cfg.hidden_files = hidden;
        }
        if let Some(max_kb) = self.max_upload_file_size_kb {
            cfg.max_upload_file_size_kb = Some(max_kb);
        }
        if let Some(ref allowed) = self.allow_file_types {
            cfg.allow_file_types = allowed.clone();
        }
        if let Some(slugify) = self.slugify_names {
            cfg.slugify_names = slugify;
        }
        if let Some(acl) = self.acl {
            cfg.acl = acl;
        }
        if let Some(hide) = self.acl_hide_from_fm {
            cfg.acl_hide_from_fm = hide;
        }
        if let Some(strategy) = self.acl_strategy {
            cfg.acl_strategy = strategy.as_str().to_owned();
        }
        if let Some(minutes) = self.acl_rules_cache_minutes {
            cfg.acl_rules_cache_minutes = Some(minutes);
        }
        if let Some(max_img) = self.max_image_bytes {
            cfg.max_image_bytes = max_img;
        }
        if let Some(max_zip) = self.max_zip_bytes {
            cfg.max_zip_bytes = max_zip;
        }
        if let Some(ttl) = self.temporary_url_minutes {
            cfg.temporary_url_minutes = ttl;
        }
        if let Some(secs) = self.presigned_default_ttl_seconds {
            cfg.presigned_default_ttl_seconds = secs;
        }
        if let Some(max_secs) = self.presigned_max_ttl_seconds {
            cfg.presigned_max_ttl_seconds = max_secs;
        }
        if let Some(block) = self.presigned_block_active_web_extensions {
            cfg.presigned_block_active_web_extensions = block;
        }
        if let Some(allow) = self.presigned_allow_unconstrained_uploads {
            cfg.presigned_allow_unconstrained_uploads = allow;
        }
        if let Some(max_entries) = self.max_zip_entries {
            cfg.max_zip_entries = max_entries;
        }
        if let Some(max_listing) = self.max_listing_entries {
            cfg.max_listing_entries = max_listing;
        }
        if let Some(max_batch) = self.max_batch_items {
            cfg.max_batch_items = max_batch;
        }
        if let Some(ci) = self.acl_case_insensitive {
            cfg.acl_case_insensitive = Some(ci);
        }
        if let Some(store) = self.store_metadata {
            cfg.store_metadata = store;
        }
        cfg
    }
}

impl ServiceProvider for FileManagerServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let resolved_cfg = self.resolve_config(app.config());
        let section_acl_rules = app.config().section::<FileManagerAclRules>().clone();
        let filesystems = app.config().section::<Filesystems>();
        let acl_disk_drivers = collect_acl_disk_drivers(filesystems);
        let display_disk_drivers = collect_display_disk_drivers(filesystems);
        let disk_backings = collect_disk_backings(filesystems, &app.config().app.base_path);

        if resolved_cfg.acl && self.user_id_resolver.is_none() {
            tracing::warn!(
                "file manager ACL is enabled without a user_id_resolver; all HTTP requests will be evaluated as anonymous/guest"
            );
        }
        #[cfg(feature = "database")]
        if self.use_database_acl && self.acl_rules.is_some() {
            tracing::warn!(
                "both with_database_acl and static acl_rules are configured; database ACL rules take precedence and static acl_rules are ignored"
            );
        }
        if self.acl_repository.is_some() && self.acl_rules.is_some() {
            tracing::warn!(
                "both a custom AclRepository and static acl_rules are configured; the custom repository takes precedence and static acl_rules are ignored"
            );
        }

        let prefix = normalize_route_prefix(&resolved_cfg.route_prefix);
        let upload_limit_bytes = resolved_cfg.max_upload_file_size_kb.map(|kb| {
            let cap = kb.saturating_mul(1024).saturating_add(1024 * 1024);
            usize::try_from(cap).unwrap_or(usize::MAX)
        });

        let config_repo: Arc<dyn ConfigRepository> = self
            .config_repository
            .clone()
            .unwrap_or_else(|| Arc::new(DefaultConfigRepository::new(resolved_cfg)));

        let acl_repo: Arc<dyn AclRepository> = if let Some(custom) = &self.acl_repository {
            Arc::clone(custom)
        } else {
            #[cfg(feature = "database")]
            {
                if self.use_database_acl {
                    Arc::new(DbAclRepository::new())
                } else {
                    let rules = self.acl_rules.clone().unwrap_or(section_acl_rules);
                    Arc::new(ConfigAclRepository::new(rules))
                }
            }
            #[cfg(not(feature = "database"))]
            {
                let rules = self.acl_rules.clone().unwrap_or(section_acl_rules);
                Arc::new(ConfigAclRepository::new(rules))
            }
        };

        let metadata_store: Arc<dyn FileMetadataStore> = if let Some(custom) = &self.metadata_store
        {
            Arc::clone(custom)
        } else {
            #[cfg(feature = "database")]
            {
                if self.use_database_metadata {
                    Arc::new(DbMetadataStore::new())
                } else {
                    Arc::new(NoopMetadataStore)
                }
            }
            #[cfg(not(feature = "database"))]
            {
                Arc::new(NoopMetadataStore)
            }
        };

        let acl_service = Arc::new(
            AclService::new(Arc::clone(&config_repo), acl_repo).with_disk_drivers(acl_disk_drivers),
        );
        let manager = Arc::new(
            FileManager::new(
                config_repo,
                Arc::clone(&acl_service),
                metadata_store,
                display_disk_drivers,
            )
            .with_disk_backings(disk_backings),
        );

        let state = Arc::new(FileManagerState {
            manager: Arc::clone(&manager),
            user_id_resolver: self.user_id_resolver.clone(),
        });

        app.instance((*state).clone());
        app.instance((*manager).clone());
        app.instance((*acl_service).clone());

        let mut middleware = self.middleware.clone();
        middleware.append(FileManagerAcl::new(Arc::clone(&state)));

        match self.route_group {
            RouteGroup::Bare => {
                app.routing().routes(move |router| {
                    register_routes(router, &prefix, middleware, upload_limit_bytes);
                });
            }
            RouteGroup::Api => {
                app.routing().api(move |router| {
                    register_routes(router, &prefix, middleware, upload_limit_bytes);
                });
            }
            RouteGroup::Web => {
                app.routing().web(move |router| {
                    register_routes(router, &prefix, middleware, upload_limit_bytes);
                });
            }
        }

        #[cfg(feature = "database")]
        {
            let migrations = app.migrations();
            let already_registered = {
                let existing = migrations.by_name();
                existing.contains_key("2026_01_01_000001_create_acl_rules_table")
                    && existing.contains_key("2026_01_01_000002_create_file_systems_table")
            };
            if !already_registered {
                migrations.add(laravel::db::migrations!("database/migrations"));
            }
        }
    }
}

fn normalize_route_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        "/file-manager".to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn collect_display_disk_drivers(filesystems: &Filesystems) -> BTreeMap<String, String> {
    filesystems
        .disks
        .iter()
        .map(|(name, cfg)| {
            let driver = match cfg {
                DiskConfig::Local(_) => "local",
                DiskConfig::S3(_) => "s3",
                DiskConfig::LaravelCloud(_) => "laravel_cloud",
                DiskConfig::ReadThrough(_) => "read_through",
            };
            (name.clone(), driver.to_owned())
        })
        .collect()
}

fn collect_acl_disk_drivers(filesystems: &Filesystems) -> BTreeMap<String, String> {
    filesystems
        .disks
        .keys()
        .map(|name| {
            let mut visited = BTreeSet::new();
            (
                name.clone(),
                resolve_acl_disk_driver(filesystems, name, &mut visited).to_owned(),
            )
        })
        .collect()
}

fn resolve_acl_disk_driver<'a>(
    filesystems: &'a Filesystems,
    disk_name: &'a str,
    visited: &mut BTreeSet<&'a str>,
) -> &'static str {
    if !visited.insert(disk_name) {
        return "read_through";
    }
    let resolved = match filesystems.disks.get(disk_name) {
        Some(DiskConfig::Local(_)) => "local",
        Some(DiskConfig::S3(_)) => "s3",
        Some(DiskConfig::LaravelCloud(_)) => "laravel_cloud",
        Some(DiskConfig::ReadThrough(rt)) => {
            let primary = resolve_acl_disk_driver(filesystems, &rt.primary, visited);
            let fallback = resolve_acl_disk_driver(filesystems, &rt.fallback, visited);
            if primary == "local" || fallback == "local" {
                "local"
            } else if matches!(primary, "s3" | "laravel_cloud") {
                primary
            } else if matches!(fallback, "s3" | "laravel_cloud") {
                fallback
            } else {
                "read_through"
            }
        }
        None => "unknown",
    };
    visited.remove(disk_name);
    resolved
}

fn collect_disk_backings(
    filesystems: &Filesystems,
    base_path: &Path,
) -> BTreeMap<String, BTreeSet<DiskBackingIdentity>> {
    filesystems
        .disks
        .keys()
        .map(|name| {
            let mut visited = BTreeSet::new();
            let mut identities = BTreeSet::new();
            resolve_backing_identities(filesystems, base_path, name, &mut visited, &mut identities);
            if identities.is_empty() {
                identities.insert(DiskBackingIdentity::Named(name.clone()));
            }
            (name.clone(), identities)
        })
        .collect()
}

fn resolve_backing_identities<'a>(
    filesystems: &'a Filesystems,
    base_path: &Path,
    disk_name: &'a str,
    visited: &mut BTreeSet<&'a str>,
    out: &mut BTreeSet<DiskBackingIdentity>,
) {
    if !visited.insert(disk_name) {
        return;
    }
    match filesystems.disks.get(disk_name) {
        Some(DiskConfig::Local(local)) => {
            let joined = if local.root.is_absolute() {
                local.root.clone()
            } else {
                base_path.join(&local.root)
            };
            let canonical =
                std::fs::canonicalize(&joined).unwrap_or_else(|_| lexical_normalize_path(&joined));
            let mut key = canonical.to_string_lossy().into_owned();
            if cfg!(any(target_os = "windows", target_os = "macos")) {
                key = key.to_lowercase();
            }
            out.insert(DiskBackingIdentity::Local(key));
        }
        Some(DiskConfig::S3(s3)) => {
            out.insert(DiskBackingIdentity::S3 {
                endpoint: s3
                    .endpoint
                    .as_deref()
                    .map(|ep| ep.trim().trim_end_matches('/').to_ascii_lowercase()),
                bucket: s3.bucket.clone(),
            });
        }
        Some(DiskConfig::LaravelCloud(lc)) => {
            out.insert(DiskBackingIdentity::LaravelCloud {
                endpoint: lc
                    .endpoint
                    .trim()
                    .trim_end_matches('/')
                    .to_ascii_lowercase(),
                bucket: lc.bucket.clone(),
            });
        }
        Some(DiskConfig::ReadThrough(rt)) => {
            resolve_backing_identities(filesystems, base_path, &rt.primary, visited, out);
            resolve_backing_identities(filesystems, base_path, &rt.fallback, visited, out);
        }
        None => {
            out.insert(DiskBackingIdentity::Named(disk_name.to_owned()));
        }
    }
    visited.remove(disk_name);
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{collect_acl_disk_drivers, collect_disk_backings};
    use laravel::config::filesystems::{
        Filesystems, LaravelCloudDisk, LocalDisk, ReadThroughDisk, S3Disk,
    };
    use std::path::Path;

    #[test]
    fn collect_acl_disk_drivers_unwraps_read_through_primary_and_fallback_and_breaks_cycles() {
        let mut filesystems = Filesystems::default();
        filesystems.add_disk("local_primary", LocalDisk::new("storage/app/local"));
        filesystems.add_disk(
            "cloud_primary",
            LaravelCloudDisk::new("bucket", "https://r2.invalid", "k", "s"),
        );
        filesystems.add_disk("s3_secondary", S3Disk::new("bucket-s3", "us-east-1"));
        filesystems.add_disk(
            "rt_local",
            ReadThroughDisk::new("local_primary", "cloud_primary"),
        );
        filesystems.add_disk(
            "rt_cloud_local_fallback",
            ReadThroughDisk::new("cloud_primary", "local_primary"),
        );
        filesystems.add_disk(
            "rt_cloud_only",
            ReadThroughDisk::new("cloud_primary", "s3_secondary"),
        );
        filesystems.add_disk(
            "rt_nested_fallback_local",
            ReadThroughDisk::new("rt_cloud_only", "rt_cloud_local_fallback"),
        );
        filesystems.add_disk("cycle_a", ReadThroughDisk::new("cycle_b", "local_primary"));
        filesystems.add_disk("cycle_b", ReadThroughDisk::new("cycle_a", "local_primary"));
        filesystems.add_disk(
            "pure_cycle_a",
            ReadThroughDisk::new("pure_cycle_b", "pure_cycle_b"),
        );
        filesystems.add_disk(
            "pure_cycle_b",
            ReadThroughDisk::new("pure_cycle_a", "pure_cycle_a"),
        );

        let drivers = collect_acl_disk_drivers(&filesystems);
        assert_eq!(
            drivers.get("local_primary").map(String::as_str),
            Some("local")
        );
        assert_eq!(
            drivers.get("cloud_primary").map(String::as_str),
            Some("laravel_cloud")
        );
        assert_eq!(drivers.get("rt_local").map(String::as_str), Some("local"));
        assert_eq!(
            drivers.get("rt_cloud_local_fallback").map(String::as_str),
            Some("local")
        );
        assert_eq!(
            drivers.get("rt_cloud_only").map(String::as_str),
            Some("laravel_cloud")
        );
        assert_eq!(
            drivers.get("rt_nested_fallback_local").map(String::as_str),
            Some("local")
        );
        assert_eq!(drivers.get("cycle_a").map(String::as_str), Some("local"));
        assert_eq!(
            drivers.get("pure_cycle_a").map(String::as_str),
            Some("read_through")
        );
    }

    #[test]
    fn collect_disk_backings_unions_read_through_primary_and_fallback() {
        let mut filesystems = Filesystems::default();
        filesystems.add_disk("local_fb", LocalDisk::new("storage/app/fb"));
        filesystems.add_disk(
            "cloud_p",
            LaravelCloudDisk::new("bucket-rt", "https://r2.invalid", "k", "s"),
        );
        filesystems.add_disk("rt", ReadThroughDisk::new("cloud_p", "local_fb"));

        let backings = collect_disk_backings(&filesystems, Path::new("."));
        let rt_set = backings.get("rt").expect("rt backings");
        let cloud_set = backings.get("cloud_p").expect("cloud backings");
        let local_set = backings.get("local_fb").expect("local backings");
        assert!(!rt_set.is_disjoint(cloud_set));
        assert!(!rt_set.is_disjoint(local_set));
        assert_eq!(rt_set.len(), 2);
    }
}
