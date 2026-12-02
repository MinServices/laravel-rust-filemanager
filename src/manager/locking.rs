//! Process-wide canonical disk & ancestor path locking to serialize concurrent writes cleanly.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, PoisonError, Weak};

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

use super::FileManager;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DiskBackingIdentity {
    Local(String),
    S3 {
        endpoint: Option<String>,
        bucket: String,
    },
    LaravelCloud {
        endpoint: String,
        bucket: String,
    },
    Named(String),
}

impl DiskBackingIdentity {
    pub(crate) fn lock_namespace(&self) -> String {
        match self {
            Self::Local(root) => format!("local:{root}"),
            Self::S3 { endpoint, bucket } => {
                format!("s3:{}:{bucket}", endpoint.as_deref().unwrap_or(""))
            }
            Self::LaravelCloud { endpoint, bucket } => format!("lc:{endpoint}:{bucket}"),
            Self::Named(name) => format!("named:{name}"),
        }
    }
}

#[derive(Default)]
pub(super) struct PathLockRegistry {
    locks: StdMutex<HashMap<String, Weak<AsyncMutex<()>>>>,
}

static GLOBAL_PATH_LOCKS: OnceLock<PathLockRegistry> = OnceLock::new();

pub(super) fn global_path_locks() -> &'static PathLockRegistry {
    GLOBAL_PATH_LOCKS.get_or_init(PathLockRegistry::default)
}

fn get_or_create_lock(
    map: &mut HashMap<String, Weak<AsyncMutex<()>>>,
    key: String,
) -> Arc<AsyncMutex<()>> {
    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(AsyncMutex::new(()));
    map.insert(key, Arc::downgrade(&created));
    created
}

impl PathLockRegistry {
    pub(super) async fn lock_paths(
        &self,
        keys: impl IntoIterator<Item = String>,
    ) -> Vec<OwnedMutexGuard<()>> {
        let unique: BTreeSet<String> = keys.into_iter().collect();
        let mutexes: Vec<Arc<AsyncMutex<()>>> = {
            let mut map = self.locks.lock().unwrap_or_else(PoisonError::into_inner);
            if map.len() > 256 {
                map.retain(|_, weak| weak.strong_count() > 0);
            }
            unique
                .into_iter()
                .map(|key| get_or_create_lock(&mut map, key))
                .collect()
        };

        let mut guards = Vec::with_capacity(mutexes.len());
        for mutex in mutexes {
            guards.push(mutex.lock_owned().await);
        }
        guards
    }
}

impl FileManager {
    fn lock_namespaces(&self, disk: &str) -> Vec<String> {
        let clean_disk = disk.trim();
        match self.disk_backings.get(clean_disk) {
            Some(identities) if !identities.is_empty() => identities
                .iter()
                .map(DiskBackingIdentity::lock_namespace)
                .collect(),
            _ => vec![format!("named:{clean_disk}")],
        }
    }

    pub(super) fn lock_keys_with_ancestors(&self, disk: &str, path: &str) -> Vec<String> {
        let namespaces = self.lock_namespaces(disk);
        let clean = path.trim_matches('/');
        if clean.is_empty() {
            return namespaces.into_iter().map(|ns| format!("{ns}::")).collect();
        }
        let mut prefixes = Vec::new();
        let mut acc = String::new();
        for segment in clean.split('/') {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(&segment.to_lowercase());
            prefixes.push(acc.clone());
        }
        let mut keys = Vec::with_capacity(namespaces.len().saturating_mul(prefixes.len()));
        for ns in namespaces {
            for prefix in &prefixes {
                keys.push(format!("{ns}::{prefix}"));
            }
        }
        keys
    }
}
