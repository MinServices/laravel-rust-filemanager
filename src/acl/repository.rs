//! ACL rule repository trait and built-in config/database implementations.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;

use crate::config::FileManagerAclRules;
use crate::error::FmResult;
use crate::types::AclRule;

static NEXT_CONFIG_REPO_ID: AtomicU64 = AtomicU64::new(1);

/// Source of ACL rules evaluated by [`crate::acl::AclService`].
#[async_trait]
pub trait AclRepository: Send + Sync {
    /// Stable repository identifier included in ACL cache keys.
    fn repository_id(&self) -> &str;

    /// Scoped cache identifier isolating instances or database connections.
    fn cache_scope(&self) -> String {
        self.repository_id().to_owned()
    }

    /// Returns ordered ACL rules for `user_id` (`None` represents unauthenticated/guest requests).
    async fn rules(&self, user_id: Option<&str>) -> FmResult<Vec<AclRule>>;
}

/// Config-backed ACL repository reading from [`FileManagerAclRules`].
#[derive(Debug, Clone)]
pub struct ConfigAclRepository {
    instance_id: u64,
    rules: Arc<FileManagerAclRules>,
}

impl ConfigAclRepository {
    /// Creates a config-backed ACL repository.
    #[must_use]
    pub fn new(rules: FileManagerAclRules) -> Self {
        Self {
            instance_id: NEXT_CONFIG_REPO_ID.fetch_add(1, Ordering::Relaxed),
            rules: Arc::new(rules),
        }
    }
}

#[async_trait]
impl AclRepository for ConfigAclRepository {
    fn repository_id(&self) -> &str {
        "config"
    }

    fn cache_scope(&self) -> String {
        format!("config:{}", self.instance_id)
    }

    async fn rules(&self, user_id: Option<&str>) -> FmResult<Vec<AclRule>> {
        Ok(self.rules.rules_for(user_id))
    }
}

/// Database-backed ACL repository reading rows from the `acl_rules` table.
#[cfg(feature = "database")]
#[derive(Debug, Clone)]
pub struct DbAclRepository {
    table: String,
    id: String,
}

#[cfg(feature = "database")]
#[derive(Debug, laravel::db::FromRow)]
struct AclRuleRow {
    user_id: Option<String>,
    disk: String,
    path: String,
    access: i16,
}

#[cfg(feature = "database")]
impl DbAclRepository {
    /// Creates a DB repository targeting the default `acl_rules` table.
    #[must_use]
    pub fn new() -> Self {
        Self::with_table("acl_rules")
    }

    /// Creates a DB repository targeting a custom table name.
    #[must_use]
    pub fn with_table(table: impl Into<String>) -> Self {
        let table = table.into();
        let id = format!("db:{table}");
        Self { table, id }
    }
}

#[cfg(feature = "database")]
impl Default for DbAclRepository {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "database")]
#[async_trait]
impl AclRepository for DbAclRepository {
    fn repository_id(&self) -> &str {
        &self.id
    }

    fn cache_scope(&self) -> String {
        let conn = if laravel::context::Context::current().is_some() {
            laravel::db::default_connection()
                .map(|c| c.name().to_owned())
                .unwrap_or_else(|_| "default".to_owned())
        } else {
            "default".to_owned()
        };
        format!("db:{conn}:{}", self.table)
    }

    async fn rules(&self, user_id: Option<&str>) -> FmResult<Vec<AclRule>> {
        use laravel::db::{self, col};

        use crate::error::FileManagerError;
        use crate::types::AccessLevel;

        let filter = match user_id {
            Some(uid) => col("user_id").is_null() | col("user_id").eq(uid.to_owned()),
            None => col("user_id").is_null(),
        };

        let rows: Vec<AclRuleRow> = db::table(self.table.as_str())
            .select(["user_id", "disk", "path", "access"])
            .filter(filter)
            .order_by(col("id").asc())
            .get()
            .await
            .map_err(|err| FileManagerError::Database(err.to_string()))?;

        let mut global_rules = Vec::new();
        let mut user_rules = Vec::new();
        for row in rows {
            let level_u8 = u8::try_from(row.access).map_err(|_| {
                FileManagerError::Database(format!("invalid acl access value `{}`", row.access))
            })?;
            let is_global = row.user_id.is_none();
            let rule = AclRule::new(row.disk, row.path, AccessLevel::from_u8(level_u8)?);
            if is_global {
                global_rules.push(rule);
            } else {
                user_rules.push(rule);
            }
        }
        global_rules.extend(user_rules);
        Ok(global_rules)
    }
}
