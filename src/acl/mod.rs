//! Role-agnostic wildcard ACL service with optional cache TTL and listing filters.

pub mod matcher;
pub mod repository;

use std::collections::BTreeMap;
use std::sync::Arc;

use laravel::cache;
use laravel::time::ToSpan;

use crate::config::ConfigRepository;
use crate::error::{FileManagerError, FmResult};
use crate::types::{
    AccessLevel, AclRule, AclStrategy, DirectoryEntry, FileEntry, TreeDirectoryEntry,
};

use self::matcher::{wildcard_match, wildcard_match_case_insensitive};
#[cfg(feature = "database")]
pub use self::repository::DbAclRepository;
pub use self::repository::{AclRepository, ConfigAclRepository};

/// Per-request snapshot of loaded ACL rules enabling zero-allocation repeated checks without
/// extra repository round-trips.
#[derive(Debug, Clone)]
pub struct AclEvaluator {
    enabled: bool,
    strategy: AclStrategy,
    rules: Vec<AclRule>,
    case_insensitive_override: Option<bool>,
    disk_drivers: BTreeMap<String, String>,
}

impl AclEvaluator {
    /// Returns whether ACL enforcement is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn is_case_insensitive_for_disk(&self, clean_disk: &str) -> bool {
        if let Some(explicit) = self.case_insensitive_override {
            return explicit;
        }
        if !cfg!(any(target_os = "windows", target_os = "macos")) {
            return false;
        }
        let driver = self
            .disk_drivers
            .get(clean_disk)
            .map(String::as_str)
            .unwrap_or("local");
        matches!(driver, "local")
    }

    fn glob_matches(&self, clean_disk: &str, pattern: &str, text: &str) -> bool {
        if self.is_case_insensitive_for_disk(clean_disk) {
            wildcard_match_case_insensitive(pattern, text)
        } else {
            wildcard_match(pattern, text)
        }
    }

    /// Evaluates the [`AccessLevel`] for `(disk, path)` using the preloaded rule list.
    #[must_use]
    pub fn access_level(&self, disk: &str, path: &str) -> AccessLevel {
        if !self.enabled {
            return AccessLevel::ReadWrite;
        }

        let clean_disk = disk.trim();
        let normalized_path = path.trim_matches('/');

        let matched = self
            .rules
            .iter()
            .filter(|rule| {
                let rule_disk = rule.disk.trim();
                rule_disk == clean_disk || rule_disk == "*"
            })
            .rfind(|rule| {
                let pattern = rule.path.trim_matches('/');
                self.glob_matches(clean_disk, pattern, normalized_path)
            });

        matched.map_or_else(|| self.strategy.default_access(), |rule| rule.access)
    }

    fn has_any_level_on_disk(&self, disk: &str, check: impl Fn(AccessLevel) -> bool) -> bool {
        if !self.enabled {
            return true;
        }

        let clean_disk = disk.trim();
        let case_insensitive = self.is_case_insensitive_for_disk(clean_disk);
        let mut denied_patterns: Vec<String> = Vec::new();

        for rule in self.rules.iter().rev() {
            let rule_disk = rule.disk.trim();
            if rule_disk != clean_disk && rule_disk != "*" {
                continue;
            }
            let raw_pattern = rule.path.trim_matches('/');
            let normalized_pat = if case_insensitive {
                raw_pattern.to_lowercase()
            } else {
                raw_pattern.to_owned()
            };

            if check(rule.access) {
                let shadowed = denied_patterns.iter().any(|deny_pat| {
                    deny_pat == &normalized_pat
                        || (!raw_pattern.contains(['*', '?', '['])
                            && self.glob_matches(clean_disk, deny_pat, raw_pattern))
                        || deny_pat.strip_suffix("/*").is_some_and(|prefix| {
                            !prefix.contains(['*', '?', '['])
                                && normalized_pat.starts_with(&format!("{prefix}/"))
                        })
                });
                if shadowed {
                    continue;
                }
                return true;
            }

            if raw_pattern == "*" {
                return false;
            }
            denied_patterns.push(normalized_pat);
        }

        check(self.strategy.default_access())
    }

    /// Returns `true` if the caller has read (`>= 1`) access to disk root or any unshadowed path
    /// rule on `disk`.
    #[must_use]
    pub fn can_access_disk(&self, disk: &str) -> bool {
        self.has_any_level_on_disk(disk, AccessLevel::can_read)
    }

    /// Returns `true` if the caller has write (`== 2`) access to disk root or any unshadowed path
    /// rule on `disk`.
    #[must_use]
    pub fn can_write_any_on_disk(&self, disk: &str) -> bool {
        self.has_any_level_on_disk(disk, AccessLevel::can_write)
    }

    /// Ensures the caller has read (`>= 1`) permission on `(disk, path)`.
    pub fn require_read(&self, disk: &str, path: &str) -> FmResult<()> {
        if !self.access_level(disk, path).can_read() {
            return Err(FileManagerError::Forbidden(format!(
                "read permission denied on `{}:{path}`",
                disk.trim()
            )));
        }
        Ok(())
    }

    /// Ensures the caller has write (`== 2`) permission on `(disk, path)`.
    pub fn require_write(&self, disk: &str, path: &str) -> FmResult<()> {
        if !self.access_level(disk, path).can_write() {
            return Err(FileManagerError::Forbidden(format!(
                "write permission denied on `{}:{path}`",
                disk.trim()
            )));
        }
        Ok(())
    }
}

/// Evaluates path access levels and filters directory/file listings under ACL rules.
#[derive(Clone)]
pub struct AclService {
    config: Arc<dyn ConfigRepository>,
    repository: Arc<dyn AclRepository>,
    disk_drivers: BTreeMap<String, String>,
}

impl AclService {
    /// Creates an [`AclService`] from the active configuration and rule repository.
    #[must_use]
    pub fn new(config: Arc<dyn ConfigRepository>, repository: Arc<dyn AclRepository>) -> Self {
        Self {
            config,
            repository,
            disk_drivers: BTreeMap::new(),
        }
    }

    /// Attaches disk driver metadata (`disk_name -> driver`) so ACL case sensitivity can adapt to
    /// local case-insensitive vs object-store backends.
    #[must_use]
    pub fn with_disk_drivers(mut self, disk_drivers: BTreeMap<String, String>) -> Self {
        self.disk_drivers = disk_drivers;
        self
    }

    /// Returns whether ACL checks are enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.config.acl()
    }

    /// Returns `false` when it is statically provable (without reading request bodies) that
    /// `user_id` holds zero matching unshadowed grant rules across `disk_list`.
    pub async fn has_any_access_for_level(
        &self,
        require_write: bool,
        disk_list: &[String],
        user_id: Option<&str>,
    ) -> FmResult<bool> {
        if !self.config.acl() {
            return Ok(true);
        }
        let evaluator = self.evaluator(user_id).await?;
        Ok(disk_list.iter().any(|disk| {
            if require_write {
                evaluator.can_write_any_on_disk(disk)
            } else {
                evaluator.can_access_disk(disk)
            }
        }))
    }

    /// Loads an [`AclEvaluator`] snapshot for `user_id` once so multi-path operations incur at
    /// most one repository/cache lookup.
    pub async fn evaluator(&self, user_id: Option<&str>) -> FmResult<AclEvaluator> {
        if !self.config.acl() {
            return Ok(AclEvaluator {
                enabled: false,
                strategy: AclStrategy::Blacklist,
                rules: Vec::new(),
                case_insensitive_override: None,
                disk_drivers: self.disk_drivers.clone(),
            });
        }

        let strategy = self.config.acl_strategy()?;
        let rules = self.rules_for_user(user_id).await?;
        Ok(AclEvaluator {
            enabled: true,
            strategy,
            rules,
            case_insensitive_override: self.config.acl_case_insensitive(),
            disk_drivers: self.disk_drivers.clone(),
        })
    }

    /// Builds the collision-free cache key for `user_id` scoped by repository instance/connection.
    fn acl_cache_key(&self, user_id: Option<&str>) -> String {
        let scope = self.repository.cache_scope();
        match user_id {
            None => format!("fm_acl:v2:{}:{scope}:anon", scope.len()),
            Some(uid) => format!("fm_acl:v2:{}:{scope}:uid:{}:{uid}", scope.len(), uid.len()),
        }
    }

    /// Invalidates the cached ACL rule entry for `user_id` (`None` = anonymous/guest).
    pub async fn forget_user_cache(&self, user_id: Option<&str>) -> FmResult<()> {
        if laravel::context::Context::current().is_some() {
            cache::forget(&self.acl_cache_key(user_id))
                .await
                .map_err(FileManagerError::from)?;
        }
        Ok(())
    }

    /// Resolves the [`AccessLevel`] for `(disk, path)` under `user_id`.
    ///
    /// Matches PHP `ACL::getAccessLevel` semantics:
    /// - Returns `AccessLevel::ReadWrite` immediately if ACL is disabled.
    /// - Evaluates rules matching `disk` (or `"*"`) in order; the last matching rule wins.
    /// - Falls back to the configured strategy default (`Blacklist => ReadWrite`, `Whitelist => Deny`).
    pub async fn access_level(
        &self,
        disk: &str,
        path: &str,
        user_id: Option<&str>,
    ) -> FmResult<AccessLevel> {
        Ok(self.evaluator(user_id).await?.access_level(disk, path))
    }

    /// Applies resolved ACL levels to directories and filters denied items if `acl_hide_from_fm` is active.
    pub async fn filter_directories(
        &self,
        disk: &str,
        directories: Vec<DirectoryEntry>,
        user_id: Option<&str>,
    ) -> FmResult<Vec<DirectoryEntry>> {
        if !self.config.acl() {
            return Ok(directories);
        }

        let evaluator = self.evaluator(user_id).await?;
        let hide = self.config.acl_hide_from_fm();
        let mut out = Vec::with_capacity(directories.len());
        for mut dir in directories {
            let level = evaluator.access_level(disk, &dir.path);
            if hide && level == AccessLevel::Deny {
                continue;
            }
            dir.acl = Some(level);
            out.push(dir);
        }
        Ok(out)
    }

    /// Applies resolved ACL levels to directory tree nodes and filters denied items if `acl_hide_from_fm` is active.
    pub async fn filter_tree_directories(
        &self,
        disk: &str,
        directories: Vec<TreeDirectoryEntry>,
        user_id: Option<&str>,
    ) -> FmResult<Vec<TreeDirectoryEntry>> {
        if !self.config.acl() {
            return Ok(directories);
        }

        let evaluator = self.evaluator(user_id).await?;
        let hide = self.config.acl_hide_from_fm();
        let mut out = Vec::with_capacity(directories.len());
        for mut dir in directories {
            let level = evaluator.access_level(disk, &dir.path);
            if hide && level == AccessLevel::Deny {
                continue;
            }
            dir.acl = Some(level);
            out.push(dir);
        }
        Ok(out)
    }

    /// Applies resolved ACL levels to file entries and filters denied items if `acl_hide_from_fm` is active.
    pub async fn filter_files(
        &self,
        disk: &str,
        files: Vec<FileEntry>,
        user_id: Option<&str>,
    ) -> FmResult<Vec<FileEntry>> {
        if !self.config.acl() {
            return Ok(files);
        }

        let evaluator = self.evaluator(user_id).await?;
        let hide = self.config.acl_hide_from_fm();
        let mut out = Vec::with_capacity(files.len());
        for mut file in files {
            let level = evaluator.access_level(disk, &file.path);
            if hide && level == AccessLevel::Deny {
                continue;
            }
            file.acl = Some(level);
            out.push(file);
        }
        Ok(out)
    }

    async fn rules_for_user(&self, user_id: Option<&str>) -> FmResult<Vec<AclRule>> {
        if let Some(minutes) = self.config.acl_rules_cache_minutes().filter(|&m| m > 0)
            && laravel::context::Context::current().is_some()
        {
            let cache_key = self.acl_cache_key(user_id);
            let repo = Arc::clone(&self.repository);
            let uid = user_id.map(str::to_owned);
            let ttl_i64 = i64::try_from(minutes).unwrap_or(60);

            return cache::remember(&cache_key, ttl_i64.minutes(), move || async move {
                repo.rules(uid.as_deref())
                    .await
                    .map_err(laravel::Error::from)
            })
            .await
            .map_err(FileManagerError::from);
        }

        self.repository.rules(user_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DefaultConfigRepository, FileManagerAclRules, FileManagerConfig};
    use crate::types::{EntryType, Visibility};

    fn make_service(strategy: &str, hide: bool, rules: FileManagerAclRules) -> AclService {
        let cfg = FileManagerConfig {
            acl: true,
            acl_strategy: strategy.to_owned(),
            acl_hide_from_fm: hide,
            ..Default::default()
        };

        AclService::new(
            Arc::new(DefaultConfigRepository::new(cfg)),
            Arc::new(ConfigAclRepository::new(rules)),
        )
    }

    #[tokio::test]
    async fn blacklist_and_last_match_precedence() {
        let mut rules = FileManagerAclRules::new();
        rules.add_global_rule(AclRule::deny("public", "secret/*"));
        rules.add_user_rule("42", AclRule::read("public", "secret/shared/*"));

        let acl = make_service("blacklist", true, rules);

        assert_eq!(
            acl.access_level("public", "docs/a.txt", None)
                .await
                .unwrap(),
            AccessLevel::ReadWrite
        );
        assert_eq!(
            acl.access_level("public", "secret/key.txt", None)
                .await
                .unwrap(),
            AccessLevel::Deny
        );
        assert_eq!(
            acl.access_level("public", "secret/shared/doc.txt", Some("42"))
                .await
                .unwrap(),
            AccessLevel::Read
        );
    }

    #[tokio::test]
    async fn whitelist_defaults_to_deny_and_filters_listings() {
        let mut rules = FileManagerAclRules::new();
        rules.add_user_rule("7", AclRule::read("public", "shared/*"));

        let acl = make_service("whitelist", true, rules);
        assert_eq!(
            acl.access_level("public", "other/x.txt", Some("7"))
                .await
                .unwrap(),
            AccessLevel::Deny
        );
        assert_eq!(
            acl.access_level("public", "shared/x.txt", Some("7"))
                .await
                .unwrap(),
            AccessLevel::Read
        );

        let files = vec![
            FileEntry {
                path: "other/x.txt".into(),
                dirname: "other".into(),
                basename: "x.txt".into(),
                filename: "x".into(),
                extension: Some("txt".into()),
                entry_type: EntryType::File,
                size: 10,
                timestamp: None,
                visibility: Visibility::Public,
                mime_type: None,
                acl: None,
            },
            FileEntry {
                path: "shared/x.txt".into(),
                dirname: "shared".into(),
                basename: "x.txt".into(),
                filename: "x".into(),
                extension: Some("txt".into()),
                entry_type: EntryType::File,
                size: 10,
                timestamp: None,
                visibility: Visibility::Public,
                mime_type: None,
                acl: None,
            },
        ];

        let visible = acl.filter_files("public", files, Some("7")).await.unwrap();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].path, "shared/x.txt");
        assert_eq!(visible[0].acl, Some(AccessLevel::Read));
    }

    #[tokio::test]
    async fn cache_keys_isolate_guest_and_repos_and_case_sensitivity_modes() {
        let mut r1 = FileManagerAclRules::new();
        r1.add_global_rule(AclRule::deny("public", "secret/*"));
        let r2 = FileManagerAclRules::new();

        let cfg_ci = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
            acl: true,
            acl_strategy: "blacklist".to_owned(),
            acl_case_insensitive: Some(true),
            ..Default::default()
        }));
        let cfg_cs = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
            acl: true,
            acl_strategy: "blacklist".to_owned(),
            acl_case_insensitive: Some(false),
            ..Default::default()
        }));

        let acl1 = AclService::new(
            Arc::clone(&cfg_ci) as Arc<dyn ConfigRepository>,
            Arc::new(ConfigAclRepository::new(r1)),
        );
        let acl2 = AclService::new(cfg_cs, Arc::new(ConfigAclRepository::new(r2)));

        assert_ne!(acl1.acl_cache_key(None), acl1.acl_cache_key(Some("guest")));
        assert_ne!(
            acl1.acl_cache_key(Some("alice")),
            acl2.acl_cache_key(Some("alice"))
        );

        assert_eq!(
            acl1.access_level("public", "SECRET/key.txt", None)
                .await
                .unwrap(),
            AccessLevel::Deny
        );
        assert!(
            acl1.evaluator(None)
                .await
                .unwrap()
                .can_access_disk("public")
        );

        let mut wildcard_deny = FileManagerAclRules::new();
        wildcard_deny.add_global_rule(AclRule::deny("public", "*"));
        let denied_acl = AclService::new(cfg_ci, Arc::new(ConfigAclRepository::new(wildcard_deny)));
        assert!(
            !denied_acl
                .evaluator(None)
                .await
                .unwrap()
                .can_access_disk("public")
        );

        let wl_cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
            acl: true,
            acl_strategy: "whitelist".to_owned(),
            ..Default::default()
        }));
        let mut shadowed_rules = FileManagerAclRules::new();
        shadowed_rules.add_global_rule(AclRule::read("*", "docs/a.txt"));
        shadowed_rules.add_global_rule(AclRule::read("*", "docs/sub/*"));
        shadowed_rules.add_global_rule(AclRule::deny("*", "docs/*"));
        let shadowed_acl = AclService::new(
            Arc::clone(&wl_cfg) as Arc<dyn ConfigRepository>,
            Arc::new(ConfigAclRepository::new(shadowed_rules)),
        );
        assert!(
            !shadowed_acl
                .evaluator(None)
                .await
                .unwrap()
                .can_access_disk("any")
        );

        let mut partial_deny_rules = FileManagerAclRules::new();
        partial_deny_rules.add_global_rule(AclRule::read("*", "docs/*"));
        partial_deny_rules.add_global_rule(AclRule::deny("*", "docs/secret.txt"));
        let partial_acl = AclService::new(
            wl_cfg,
            Arc::new(ConfigAclRepository::new(partial_deny_rules)),
        );
        assert!(
            partial_acl
                .evaluator(None)
                .await
                .unwrap()
                .can_access_disk("any")
        );
    }
}
