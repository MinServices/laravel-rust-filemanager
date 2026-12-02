//! Read-only discovery, listing, tree traversal, and metadata queries for [`FileManager`].

use std::time::UNIX_EPOCH;

use futures_util::TryStreamExt;
use laravel::storage::Disk;

use super::FileManager;
use crate::acl::AclEvaluator;
use crate::error::{FileManagerError, FmResult};
use crate::path::{
    is_hidden, normalize_non_empty_path, normalize_optional_path, normalize_path, path_parts,
};
use crate::services::transfer::collect_stream_bounded;
use crate::types::{
    AccessLevel, ContentData, DirectoryEntry, DirectoryExistsData, DiskInfo, EntryType, FileEntry,
    FileInfoData, InitializeData, SelectDiskData, TreeData, TreeDirectoryEntry, TreeProps,
    Visibility,
};

impl FileManager {
    /// Validates disk and returns metadata configuration needed by client applications.
    pub async fn initialize(&self, user_id: Option<&str>) -> FmResult<InitializeData> {
        let cfg = self.config.get_config();
        let evaluator = self.acl.evaluator(user_id).await?;
        let show_hidden = cfg.hidden_files;

        let allowed_disks: Vec<String> = cfg
            .disk_list
            .iter()
            .filter(|name| evaluator.can_access_disk(name))
            .cloned()
            .collect();

        if evaluator.is_enabled() && allowed_disks.is_empty() {
            return Err(FileManagerError::Forbidden(
                "no readable disks permitted for caller".to_owned(),
            ));
        }

        let disks = allowed_disks
            .iter()
            .map(|name| DiskInfo {
                name: name.clone(),
                driver: self
                    .disk_drivers
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| "local".to_owned()),
            })
            .collect();

        let (left_disk, left_path) = filter_pane(
            &allowed_disks,
            &evaluator,
            show_hidden,
            &cfg.left_disk,
            &cfg.left_path,
        );
        let (right_disk, right_path) = filter_pane(
            &allowed_disks,
            &evaluator,
            show_hidden,
            &cfg.right_disk,
            &cfg.right_path,
        );

        Ok(InitializeData {
            acl: cfg.acl,
            acl_hide_from_fm: cfg.acl_hide_from_fm,
            hidden_files: cfg.hidden_files,
            windows_config: cfg.windows_config,
            disks,
            left_disk,
            right_disk,
            left_path,
            right_path,
            allow_file_types: cfg.allow_file_types.clone(),
            max_upload_file_size_kb: cfg.max_upload_file_size_kb,
        })
    }

    /// Lists visible subdirectories and files inside `(disk_name, path)`.
    pub async fn content(
        &self,
        disk_name: &str,
        path: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<ContentData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_optional_path(path)?.unwrap_or_default();
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_path).await?;

        let show_hidden = self.config.hidden_files();
        let hide_acl = evaluator.is_enabled() && self.config.acl_hide_from_fm();
        let max_entries = self.config.max_listing_entries();

        let raw_dirs = collect_stream_bounded(
            disk.directories(&clean_path),
            max_entries,
            "directory listing",
        )
        .await?;
        let raw_dir_count = raw_dirs.len();
        let mut directories: Vec<DirectoryEntry> = raw_dirs
            .into_iter()
            .filter_map(|norm| {
                build_visible_dir_entry(clean_disk, norm, &evaluator, show_hidden, hide_acl)
            })
            .collect();
        directories.sort_by(|a, b| a.basename.cmp(&b.basename));

        let remaining_entries = max_entries.saturating_sub(raw_dir_count);
        let raw_files = collect_stream_bounded(
            disk.files(&clean_path),
            remaining_entries,
            "directory listing",
        )
        .await?;
        let mut files = Vec::new();
        for norm in raw_files {
            if !show_hidden && is_hidden(&norm) {
                continue;
            }
            let level = evaluator.access_level(clean_disk, &norm);
            if hide_acl && level == AccessLevel::Deny {
                continue;
            }
            let mut entry = build_file_entry(&disk, &norm).await?;
            if evaluator.is_enabled() {
                entry.acl = Some(level);
            }
            files.push(entry);
        }
        files.sort_by(|a, b| a.basename.cmp(&b.basename));

        Ok(ContentData {
            disk: clean_disk.to_owned(),
            path: clean_path,
            directories,
            files,
        })
    }

    /// Returns direct child directories of `(disk_name, path)` for lazy tree expansion.
    pub async fn tree(
        &self,
        disk_name: &str,
        path: Option<&str>,
        user_id: Option<&str>,
    ) -> FmResult<TreeData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_optional_path(path)?.unwrap_or_default();
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_path).await?;

        let show_hidden = self.config.hidden_files();
        let hide_acl = evaluator.is_enabled() && self.config.acl_hide_from_fm();
        let max_entries = self.config.max_listing_entries();

        let raw_dirs =
            collect_stream_bounded(disk.directories(&clean_path), max_entries, "tree listing")
                .await?;
        let mut scan_ctx = TreeScanContext {
            disk_name: clean_disk,
            show_hidden,
            hide_acl,
            max_entries,
            scanned_entries: raw_dirs.len(),
        };
        let mut nodes = Vec::new();
        for norm in raw_dirs {
            if !show_hidden && is_hidden(&norm) {
                continue;
            }
            let level = evaluator.access_level(clean_disk, &norm);
            if hide_acl && level == AccessLevel::Deny {
                continue;
            }
            let has_subdirectories =
                has_visible_subdirectories(&disk, &evaluator, &norm, &mut scan_ctx).await?;
            let (dirname, basename, _, _) = path_parts(&norm);
            nodes.push(TreeDirectoryEntry {
                path: norm,
                dirname,
                basename,
                timestamp: None,
                entry_type: EntryType::Dir,
                props: TreeProps { has_subdirectories },
                acl: evaluator.is_enabled().then_some(level),
            });
        }
        nodes.sort_by(|a, b| a.basename.cmp(&b.basename));

        Ok(TreeData {
            disk: clean_disk.to_owned(),
            path: clean_path,
            directories: nodes,
        })
    }

    /// Validates that `disk_name` is configured, permitted under ACL, and reachable.
    pub async fn select_disk(
        &self,
        disk_name: &str,
        user_id: Option<&str>,
    ) -> FmResult<SelectDiskData> {
        let clean = disk_name.trim();
        let evaluator = self.acl.evaluator(user_id).await?;
        if !evaluator.can_access_disk(clean) {
            return Err(FileManagerError::Forbidden(format!(
                "disk access denied on `{clean}`"
            )));
        }
        let _ = self.resolve_disk(clean)?;
        Ok(SelectDiskData {
            disk: clean.to_owned(),
        })
    }

    /// Returns detailed file or directory metadata for `(disk_name, path)`.
    pub async fn info(
        &self,
        disk_name: &str,
        path: &str,
        user_id: Option<&str>,
    ) -> FmResult<FileInfoData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_non_empty_path(path)?;
        let (_, name, _, extension) = path_parts(&clean_path);
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let acl_level = evaluator
            .is_enabled()
            .then(|| evaluator.access_level(clean_disk, &clean_path));

        let disk = self.resolve_disk(clean_disk)?;
        if disk
            .exists(&clean_path)
            .await
            .map_err(FileManagerError::from)?
        {
            let meta = disk
                .metadata(&clean_path)
                .await
                .map_err(FileManagerError::from)?;
            return Ok(FileInfoData {
                disk: clean_disk.to_owned(),
                path: clean_path,
                name,
                entry_type: EntryType::File,
                extension,
                mime_type: meta.content_type,
                size: meta.size,
                timestamp: system_time_to_unix(meta.last_modified),
                visibility: Visibility::Public,
                acl: acl_level,
            });
        }

        if disk
            .directory_exists(&clean_path)
            .await
            .map_err(FileManagerError::from)?
        {
            return Ok(FileInfoData {
                disk: clean_disk.to_owned(),
                path: clean_path,
                name,
                entry_type: EntryType::Dir,
                extension: None,
                mime_type: None,
                size: 0,
                timestamp: None,
                visibility: Visibility::Public,
                acl: acl_level,
            });
        }

        Err(FileManagerError::NotFound(format!(
            "path `{clean_path}` not found on disk `{clean_disk}`"
        )))
    }

    /// Checks whether a directory exists at `(disk_name, path)`.
    pub async fn directory_exists(
        &self,
        disk_name: &str,
        path: &str,
        user_id: Option<&str>,
    ) -> FmResult<DirectoryExistsData> {
        let clean_disk = disk_name.trim();
        let clean_path = normalize_path(path)?;
        self.acl
            .evaluator(user_id)
            .await?
            .require_read(clean_disk, &clean_path)?;
        self.ensure_path_visible(&clean_path)?;

        let disk = self.resolve_disk(clean_disk)?;
        let exists = if clean_path.is_empty() {
            true
        } else {
            disk.directory_exists(&clean_path)
                .await
                .map_err(FileManagerError::from)?
        };

        Ok(DirectoryExistsData {
            disk: clean_disk.to_owned(),
            path: clean_path,
            exists,
        })
    }
}

fn filter_pane(
    allowed_disks: &[String],
    evaluator: &AclEvaluator,
    show_hidden: bool,
    disk: &Option<String>,
    path: &Option<String>,
) -> (Option<String>, Option<String>) {
    let Some(d) = disk
        .as_ref()
        .filter(|d| allowed_disks.iter().any(|a| a == *d))
    else {
        return (None, None);
    };
    let safe_path = path.as_ref().and_then(|raw| {
        let clean = normalize_optional_path(Some(raw)).ok().flatten()?;
        let hidden_ok = show_hidden || !is_hidden(&clean);
        let acl_ok = evaluator.access_level(d, &clean).can_read();
        (hidden_ok && acl_ok).then_some(clean)
    });
    (Some(d.clone()), safe_path)
}

fn build_visible_dir_entry(
    disk_name: &str,
    norm: String,
    evaluator: &AclEvaluator,
    show_hidden: bool,
    hide_acl: bool,
) -> Option<DirectoryEntry> {
    if !show_hidden && is_hidden(&norm) {
        return None;
    }
    let level = evaluator.access_level(disk_name, &norm);
    if hide_acl && level == AccessLevel::Deny {
        return None;
    }
    let (dirname, basename, _, _) = path_parts(&norm);
    Some(DirectoryEntry {
        path: norm,
        dirname,
        basename,
        timestamp: None,
        entry_type: EntryType::Dir,
        visibility: Visibility::Public,
        acl: evaluator.is_enabled().then_some(level),
    })
}

struct TreeScanContext<'a> {
    disk_name: &'a str,
    show_hidden: bool,
    hide_acl: bool,
    max_entries: usize,
    scanned_entries: usize,
}

async fn has_visible_subdirectories(
    disk: &Disk,
    evaluator: &AclEvaluator,
    dir_path: &str,
    ctx: &mut TreeScanContext<'_>,
) -> FmResult<bool> {
    let mut stream = disk.directories(dir_path);
    while let Some(child) = stream.try_next().await.map_err(FileManagerError::from)? {
        ctx.scanned_entries = ctx.scanned_entries.saturating_add(1);
        if ctx.scanned_entries > ctx.max_entries {
            return Err(FileManagerError::InvalidPath(format!(
                "tree subdirectory scan exceeded max_listing_entries limit ({})",
                ctx.max_entries
            )));
        }
        let norm = normalize_non_empty_path(&child)?;
        if !ctx.show_hidden && is_hidden(&norm) {
            continue;
        }
        if ctx.hide_acl && evaluator.access_level(ctx.disk_name, &norm) == AccessLevel::Deny {
            continue;
        }
        return Ok(true);
    }

    Ok(false)
}

pub(super) async fn build_file_entry(disk: &Disk, clean_path: &str) -> FmResult<FileEntry> {
    let meta = disk
        .metadata(clean_path)
        .await
        .map_err(FileManagerError::from)?;
    let (dirname, basename, filename, extension) = path_parts(clean_path);
    Ok(FileEntry {
        path: clean_path.to_owned(),
        dirname,
        basename,
        filename,
        extension,
        entry_type: EntryType::File,
        size: meta.size,
        timestamp: system_time_to_unix(meta.last_modified),
        visibility: Visibility::Public,
        mime_type: meta.content_type,
        acl: None,
    })
}

fn system_time_to_unix(time: Option<std::time::SystemTime>) -> Option<i64> {
    let st = time?;
    let secs = st.duration_since(UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(secs).ok()
}
