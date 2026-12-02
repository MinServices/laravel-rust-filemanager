//! Optional file/directory metadata persistence abstraction and DB implementation.

use async_trait::async_trait;

use crate::error::FmResult;
use crate::types::FileMetadataRecord;

/// Persistence hook synchronized when files or directories are created, updated, copied,
/// renamed, or deleted.
#[async_trait]
pub trait FileMetadataStore: Send + Sync {
    /// Inserts or updates a metadata record keyed by `(disk, path)`.
    async fn upsert(&self, record: &FileMetadataRecord) -> FmResult<()>;

    /// Fetches a metadata record for `(disk, path)` if present.
    async fn get(&self, disk: &str, path: &str) -> FmResult<Option<FileMetadataRecord>>;

    /// Deletes a single metadata record matching `(disk, path)`.
    async fn delete(&self, disk: &str, path: &str) -> FmResult<()>;

    /// Deletes metadata records for a directory and all descendants under `prefix/`.
    async fn delete_prefix(&self, disk: &str, prefix: &str) -> FmResult<()>;

    /// Updates `(disk, path)` and basename after a file or directory rename.
    async fn rename(
        &self,
        disk: &str,
        old_path: &str,
        new_path: &str,
        is_dir: bool,
    ) -> FmResult<()>;
}

/// Default no-op store used when metadata persistence is disabled.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopMetadataStore;

#[async_trait]
impl FileMetadataStore for NoopMetadataStore {
    async fn upsert(&self, _record: &FileMetadataRecord) -> FmResult<()> {
        Ok(())
    }

    async fn get(&self, _disk: &str, _path: &str) -> FmResult<Option<FileMetadataRecord>> {
        Ok(None)
    }

    async fn delete(&self, _disk: &str, _path: &str) -> FmResult<()> {
        Ok(())
    }

    async fn delete_prefix(&self, _disk: &str, _prefix: &str) -> FmResult<()> {
        Ok(())
    }

    async fn rename(
        &self,
        _disk: &str,
        _old_path: &str,
        _new_path: &str,
        _is_dir: bool,
    ) -> FmResult<()> {
        Ok(())
    }
}

/// Database-backed [`FileMetadataStore`] persisting into the `file_systems` table.
#[cfg(feature = "database")]
#[derive(Debug, Clone)]
pub struct DbMetadataStore {
    table: String,
}

#[cfg(feature = "database")]
#[derive(Debug, laravel::db::FromRow)]
struct FileSystemRow {
    disk: String,
    path: String,
    name: String,
    entry_type: String,
    extension: Option<String>,
    mime_type: Option<String>,
    size: i64,
    visibility: String,
}

#[cfg(feature = "database")]
#[derive(Debug, laravel::db::FromRow)]
struct FileSystemIdPathRow {
    id: i64,
    path: String,
}

#[cfg(feature = "database")]
impl DbMetadataStore {
    /// Creates a store targeting the default `file_systems` table.
    #[must_use]
    pub fn new() -> Self {
        Self::with_table("file_systems")
    }

    /// Creates a store targeting a custom table name.
    #[must_use]
    pub fn with_table(table: impl Into<String>) -> Self {
        Self {
            table: table.into(),
        }
    }
}

#[cfg(feature = "database")]
impl Default for DbMetadataStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "database")]
#[async_trait]
impl FileMetadataStore for DbMetadataStore {
    async fn upsert(&self, record: &FileMetadataRecord) -> FmResult<()> {
        use laravel::db::{self, values};

        use crate::error::FileManagerError;

        let now = laravel::now();
        let size = i64::try_from(record.size).unwrap_or(i64::MAX);

        db::table(self.table.as_str())
            .upsert(
                [values! {
                    disk: record.disk.as_str(),
                    path: record.path.as_str(),
                    name: record.name.as_str(),
                    entry_type: record.entry_type.as_str(),
                    extension: record.extension.as_deref(),
                    mime_type: record.mime_type.as_deref(),
                    size: size,
                    visibility: record.visibility.as_str(),
                    created_at: now.clone(),
                    updated_at: now,
                }],
                ["disk", "path"],
                [
                    "name",
                    "entry_type",
                    "extension",
                    "mime_type",
                    "size",
                    "visibility",
                    "updated_at",
                ],
            )
            .await
            .map_err(|err| FileManagerError::Database(err.to_string()))?;

        Ok(())
    }

    async fn get(&self, disk: &str, path: &str) -> FmResult<Option<FileMetadataRecord>> {
        use laravel::db::{self, col};

        use crate::error::FileManagerError;
        use crate::types::{EntryType, Visibility};

        let row: Option<FileSystemRow> = db::table(self.table.as_str())
            .select([
                "disk",
                "path",
                "name",
                "entry_type",
                "extension",
                "mime_type",
                "size",
                "visibility",
            ])
            .filter(col("disk").eq(disk) & col("path").eq(path))
            .first()
            .await
            .map_err(|err| FileManagerError::Database(err.to_string()))?;

        Ok(row.map(|r| {
            let entry_type = if r.entry_type == "dir" {
                EntryType::Dir
            } else {
                EntryType::File
            };
            let visibility = if r.visibility == "private" {
                Visibility::Private
            } else {
                Visibility::Public
            };
            FileMetadataRecord {
                disk: r.disk,
                path: r.path,
                name: r.name,
                entry_type,
                extension: r.extension,
                mime_type: r.mime_type,
                size: u64::try_from(r.size).unwrap_or(0),
                visibility,
            }
        }))
    }

    async fn delete(&self, disk: &str, path: &str) -> FmResult<()> {
        use laravel::db::{self, col};

        use crate::error::FileManagerError;

        db::table(self.table.as_str())
            .filter(col("disk").eq(disk) & col("path").eq(path))
            .delete()
            .await
            .map_err(|err| FileManagerError::Database(err.to_string()))?;
        Ok(())
    }

    async fn delete_prefix(&self, disk: &str, prefix: &str) -> FmResult<()> {
        use laravel::db::{self, col};

        use crate::error::FileManagerError;

        let table = self.table.clone();
        let disk = disk.to_owned();
        let clean = prefix.trim_matches('/').to_owned();
        let child_prefix = format!("{clean}/");

        db::transaction(async move |_tx| {
            let rows: Vec<FileSystemIdPathRow> = db::table(table.as_str())
                .select(["id", "path"])
                .filter(col("disk").eq(disk.as_str()))
                .get()
                .await?;
            let ids: Vec<i64> = rows
                .into_iter()
                .filter(|row| row.path == clean || row.path.starts_with(&child_prefix))
                .map(|row| row.id)
                .collect();
            for chunk in ids.chunks(500) {
                db::table(table.as_str())
                    .filter(col("id").is_in(chunk.to_vec()))
                    .delete()
                    .await?;
            }
            Ok(())
        })
        .await
        .map_err(|err| FileManagerError::Database(err.to_string()))?;

        Ok(())
    }

    async fn rename(
        &self,
        disk: &str,
        old_path: &str,
        new_path: &str,
        is_dir: bool,
    ) -> FmResult<()> {
        use laravel::db::{self, col, values};

        use crate::error::FileManagerError;
        use crate::path::path_parts;

        let table = self.table.clone();
        let disk = disk.to_owned();
        let old_path = old_path.trim_matches('/').to_owned();
        let new_path = new_path.trim_matches('/').to_owned();
        let (_, new_name, _, new_ext) = path_parts(&new_path);
        let old_prefix = format!("{old_path}/");
        let new_prefix = format!("{new_path}/");
        let now = laravel::now();

        db::transaction(async move |_tx| {
            let rows: Vec<FileSystemIdPathRow> = db::table(table.as_str())
                .select(["id", "path"])
                .filter(col("disk").eq(disk.as_str()))
                .get()
                .await?;

            let conflict_ids: Vec<i64> = rows
                .iter()
                .filter(|row| row.path == new_path || (is_dir && row.path.starts_with(&new_prefix)))
                .map(|row| row.id)
                .collect();
            for chunk in conflict_ids.chunks(500) {
                db::table(table.as_str())
                    .filter(col("id").is_in(chunk.to_vec()))
                    .delete()
                    .await?;
            }

            if let Some(exact) = rows.iter().find(|row| row.path == old_path) {
                let renamed_ext = (!is_dir).then_some(new_ext.as_deref()).flatten();
                db::table(table.as_str())
                    .filter(col("id").eq(exact.id))
                    .update(values! {
                        path: new_path.as_str(),
                        name: new_name.as_str(),
                        extension: renamed_ext,
                        updated_at: now.clone(),
                    })
                    .await?;
            }

            if is_dir {
                update_renamed_dir_children(&table, &rows, &old_prefix, &new_prefix, &now).await?;
            }

            Ok(())
        })
        .await
        .map_err(|err| FileManagerError::Database(err.to_string()))?;

        Ok(())
    }
}

#[cfg(feature = "database")]
async fn update_renamed_dir_children(
    table: &str,
    rows: &[FileSystemIdPathRow],
    old_prefix: &str,
    new_prefix: &str,
    now: &laravel::time::ZonedDateTime,
) -> Result<(), laravel::Error> {
    use laravel::db::{self, col, values};

    for row in rows {
        let Some(rest) = row.path.strip_prefix(old_prefix) else {
            continue;
        };
        let target_path = format!("{new_prefix}{rest}");
        db::table(table)
            .filter(col("id").eq(row.id))
            .update(values! {
                path: target_path.as_str(),
                updated_at: now.clone(),
            })
            .await?;
    }
    Ok(())
}
