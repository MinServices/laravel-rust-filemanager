//! Clipboard paste (copy/cut) and rename operations for [`FileManager`].

use std::sync::Arc;

use laravel::storage::Disk;

use super::{FileManager, global_path_locks};
use crate::acl::AclEvaluator;
use crate::error::{FileManagerError, FmResult};
use crate::path::{
    is_same_or_descendant_ci, normalize_non_empty_path, normalize_optional_path, path_parts,
    validate_extension,
};
use crate::services::transfer::{
    TransferService, collect_directory_tree, join_dest, transfer_directory,
};
use crate::types::{ClipboardPayload, EntryType, PasteData, PasteOperation, RenameData};

impl FileManager {
    pub(crate) async fn authorize_paste_descendants(
        &self,
        dest_disk: &str,
        dest_path: Option<&str>,
        clipboard: &ClipboardPayload,
        user_id: Option<&str>,
    ) -> FmResult<()> {
        let clean_src_disk = clipboard.disk.trim();
        let clean_dst_disk = dest_disk.trim();
        let max_batch = self.config.max_batch_items();
        if clipboard
            .files
            .len()
            .saturating_add(clipboard.directories.len())
            > max_batch
        {
            return Err(FileManagerError::validation_field(
                "clipboard",
                format!("paste batch exceeds max_batch_items ({max_batch})"),
            ));
        }
        let dest_dir = normalize_optional_path(dest_path)?.unwrap_or_default();
        let evaluator = self.acl.evaluator(user_id).await?;
        if clipboard.files.is_empty() && clipboard.directories.is_empty() {
            return self.empty_clipboard_error(
                &evaluator,
                clean_src_disk,
                clean_dst_disk,
                clipboard.operation,
                Some(&dest_dir),
            );
        }

        evaluator.require_write(clean_dst_disk, &dest_dir)?;
        self.ensure_path_visible(&dest_dir)?;

        let all_sources = clipboard.files.iter().chain(clipboard.directories.iter());
        for raw_src in all_sources {
            let src = normalize_non_empty_path(raw_src)?;
            authorize_clipboard_source(&evaluator, clean_src_disk, &src, clipboard.operation)?;
            self.ensure_path_visible(&src)?;
            let (_, basename, _, _) = path_parts(&src);
            let dst = join_dest(&dest_dir, &basename);
            evaluator.require_write(clean_dst_disk, &dst)?;
            self.ensure_path_visible(&dst)?;
        }

        if clipboard.directories.is_empty() || !evaluator.is_enabled() {
            return Ok(());
        }

        let src_disk = self.resolve_disk(clean_src_disk)?;
        let max_listing = self.config.max_listing_entries();
        let ctx = PasteDirAuthContext {
            src_disk: &src_disk,
            evaluator: &evaluator,
            clean_src_disk,
            clean_dst_disk,
            dest_dir: &dest_dir,
            op: clipboard.operation,
            max_listing,
        };
        for raw_dir in &clipboard.directories {
            authorize_paste_dir_descendants(&ctx, raw_dir).await?;
        }
        Ok(())
    }

    /// Pastes (copies or cuts) clipboard files/directories to `(dest_disk, dest_path)`.
    pub async fn paste(
        &self,
        dest_disk: &str,
        dest_path: Option<&str>,
        clipboard: &ClipboardPayload,
        overwrite: bool,
        user_id: Option<&str>,
    ) -> FmResult<PasteData> {
        let clean_src_disk = clipboard.disk.trim();
        let clean_dst_disk = dest_disk.trim();
        let evaluator = self.acl.evaluator(user_id).await?;
        if clipboard.files.is_empty() && clipboard.directories.is_empty() {
            return self.empty_clipboard_error(
                &evaluator,
                clean_src_disk,
                clean_dst_disk,
                clipboard.operation,
                None,
            );
        }

        let clean_dest = normalize_optional_path(dest_path)?.unwrap_or_default();
        evaluator.require_write(clean_dst_disk, &clean_dest)?;
        self.ensure_path_visible(&clean_dest)?;

        let max_batch = self.config.max_batch_items();
        if clipboard
            .files
            .len()
            .saturating_add(clipboard.directories.len())
            > max_batch
        {
            return Err(FileManagerError::validation_field(
                "clipboard",
                format!("paste batch exceeds max_batch_items ({max_batch})"),
            ));
        }

        let mut lock_keys = self.lock_keys_with_ancestors(clean_dst_disk, &clean_dest);
        for raw_src in clipboard.files.iter().chain(clipboard.directories.iter()) {
            let clean_src = normalize_non_empty_path(raw_src)?;
            authorize_clipboard_source(
                &evaluator,
                clean_src_disk,
                &clean_src,
                clipboard.operation,
            )?;
            self.ensure_path_visible(&clean_src)?;
            lock_keys.extend(self.lock_keys_with_ancestors(clean_src_disk, &clean_src));
            let (_, basename, _, _) = path_parts(&clean_src);
            let dst_target = join_dest(&clean_dest, &basename);
            evaluator.require_write(clean_dst_disk, &dst_target)?;
            self.ensure_path_visible(&dst_target)?;
            lock_keys.extend(self.lock_keys_with_ancestors(clean_dst_disk, &dst_target));
        }

        let _locks = global_path_locks().lock_paths(lock_keys).await;
        let _ = self.resolve_disk(clean_src_disk)?;
        let _ = self.resolve_disk(clean_dst_disk)?;

        let transfer = TransferService::new(
            Arc::clone(&self.config),
            Arc::clone(&self.acl),
            Arc::clone(&self.metadata),
        )
        .with_disk_backings(self.disk_backings.clone());
        transfer
            .paste(dest_disk, dest_path, clipboard, overwrite, user_id)
            .await
    }

    pub(crate) async fn authorize_rename_descendants(
        &self,
        disk_name: &str,
        entry_type: EntryType,
        old_path: &str,
        new_name_or_path: &str,
        user_id: Option<&str>,
    ) -> FmResult<()> {
        let clean_disk = disk_name.trim();
        let (clean_old, clean_new) = self.resolve_rename_paths(old_path, new_name_or_path)?;
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_write(clean_disk, &clean_old)?;
        evaluator.require_write(clean_disk, &clean_new)?;
        self.ensure_path_visible(&clean_old)?;
        self.ensure_path_visible(&clean_new)?;

        if !matches!(entry_type, EntryType::Dir)
            || clean_old == clean_new
            || !evaluator.is_enabled()
        {
            return Ok(());
        }

        let disk = self.resolve_disk(clean_disk)?;
        if !disk
            .directory_exists(&clean_old)
            .await
            .map_err(FileManagerError::from)?
        {
            return Ok(());
        }
        let max_listing = self.config.max_listing_entries();
        authorize_rename_dir_descendants(
            &disk,
            &evaluator,
            clean_disk,
            &clean_old,
            &clean_new,
            max_listing,
        )
        .await
    }

    /// Renames a file or directory on `disk_name`.
    pub async fn rename(
        &self,
        disk_name: &str,
        entry_type: EntryType,
        old_path: &str,
        new_name_or_path: &str,
        user_id: Option<&str>,
    ) -> FmResult<RenameData> {
        let clean_disk = disk_name.trim();
        let (clean_old, clean_new) = self.resolve_rename_paths(old_path, new_name_or_path)?;
        let evaluator = self.acl.evaluator(user_id).await?;
        evaluator.require_write(clean_disk, &clean_old)?;
        evaluator.require_write(clean_disk, &clean_new)?;
        self.ensure_path_visible(&clean_old)?;
        self.ensure_path_visible(&clean_new)?;

        if matches!(entry_type, EntryType::File) {
            let (_, new_basename, _, new_ext) = path_parts(&clean_new);
            validate_extension(
                self.config.allow_file_types(),
                new_ext.as_deref(),
                &new_basename,
            )?;
        }

        let mut lock_keys = self.lock_keys_with_ancestors(clean_disk, &clean_old);
        lock_keys.extend(self.lock_keys_with_ancestors(clean_disk, &clean_new));
        let _locks = global_path_locks().lock_paths(lock_keys).await;

        let disk = self.resolve_disk(clean_disk)?;
        let source_exists = match entry_type {
            EntryType::Dir => disk
                .directory_exists(&clean_old)
                .await
                .map_err(FileManagerError::from)?,
            EntryType::File => disk
                .exists(&clean_old)
                .await
                .map_err(FileManagerError::from)?,
        };
        if !source_exists {
            return Err(FileManagerError::NotFound(format!(
                "{entry_type} `{clean_old}` not found on disk `{clean_disk}`"
            )));
        }

        if clean_old == clean_new {
            return Ok(RenameData {
                disk: clean_disk.to_owned(),
                entry_type,
                old_path: clean_old,
                new_path: clean_new,
            });
        }

        if matches!(entry_type, EntryType::Dir) && is_same_or_descendant_ci(&clean_new, &clean_old)
        {
            return Err(FileManagerError::InvalidPath(format!(
                "cannot rename directory `{clean_old}` into descendant `{clean_new}`"
            )));
        }

        let max_listing = self.config.max_listing_entries();
        if matches!(entry_type, EntryType::Dir) && evaluator.is_enabled() {
            authorize_rename_dir_descendants(
                &disk,
                &evaluator,
                clean_disk,
                &clean_old,
                &clean_new,
                max_listing,
            )
            .await?;
        }

        let dest_occupied = disk
            .exists(&clean_new)
            .await
            .map_err(FileManagerError::from)?
            || disk
                .directory_exists(&clean_new)
                .await
                .map_err(FileManagerError::from)?;
        if dest_occupied {
            return Err(FileManagerError::AlreadyExists(format!(
                "target path `{clean_new}` already exists"
            )));
        }

        execute_rename_storage(
            &disk,
            clean_disk,
            entry_type,
            &clean_old,
            &clean_new,
            max_listing,
        )
        .await?;

        if self.config.store_metadata()
            && let Err(err) = self
                .metadata
                .rename(
                    clean_disk,
                    &clean_old,
                    &clean_new,
                    matches!(entry_type, EntryType::Dir),
                )
                .await
        {
            rollback_renamed_storage(
                &disk,
                clean_disk,
                entry_type,
                &clean_old,
                &clean_new,
                max_listing,
            )
            .await;
            return Err(err);
        }

        Ok(RenameData {
            disk: clean_disk.to_owned(),
            entry_type,
            old_path: clean_old,
            new_path: clean_new,
        })
    }

    fn empty_clipboard_error<T>(
        &self,
        evaluator: &AclEvaluator,
        src_disk: &str,
        dst_disk: &str,
        op: PasteOperation,
        dest_dir: Option<&str>,
    ) -> FmResult<T> {
        let src_ok = match op {
            PasteOperation::Copy => evaluator.can_access_disk(src_disk),
            PasteOperation::Cut => evaluator.can_write_any_on_disk(src_disk),
        };
        if !src_ok || !evaluator.can_write_any_on_disk(dst_disk) {
            return Err(FileManagerError::Forbidden(
                "clipboard operation denied on source or destination disk".to_owned(),
            ));
        }
        if let Some(dir) = dest_dir {
            self.ensure_path_visible(dir)?;
        }
        Err(FileManagerError::validation_field(
            "clipboard",
            "Clipboard must include at least one file or directory.",
        ))
    }
}

fn authorize_clipboard_source(
    evaluator: &AclEvaluator,
    src_disk: &str,
    path: &str,
    op: PasteOperation,
) -> FmResult<()> {
    match op {
        PasteOperation::Copy => evaluator.require_read(src_disk, path),
        PasteOperation::Cut => evaluator.require_write(src_disk, path),
    }
}

struct PasteDirAuthContext<'a> {
    src_disk: &'a Disk,
    evaluator: &'a AclEvaluator,
    clean_src_disk: &'a str,
    clean_dst_disk: &'a str,
    dest_dir: &'a str,
    op: PasteOperation,
    max_listing: usize,
}

async fn authorize_paste_dir_descendants(
    ctx: &PasteDirAuthContext<'_>,
    raw_dir: &str,
) -> FmResult<()> {
    let src_dir = normalize_non_empty_path(raw_dir)?;
    if !ctx
        .src_disk
        .directory_exists(&src_dir)
        .await
        .map_err(FileManagerError::from)?
    {
        return Ok(());
    }
    let (_, basename, _, _) = path_parts(&src_dir);
    let dst_dir = join_dest(ctx.dest_dir, &basename);
    let (subdirs, subfiles) =
        collect_directory_tree(ctx.src_disk, &src_dir, ctx.max_listing).await?;
    let prefix = format!("{}/", src_dir.trim_matches('/'));
    for rel in subdirs.into_iter().chain(subfiles) {
        let Some(suffix) = rel.strip_prefix(&prefix) else {
            continue;
        };
        authorize_clipboard_source(ctx.evaluator, ctx.clean_src_disk, &rel, ctx.op)?;
        let target = format!("{dst_dir}/{suffix}");
        ctx.evaluator.require_write(ctx.clean_dst_disk, &target)?;
    }
    Ok(())
}

async fn authorize_rename_dir_descendants(
    disk: &Disk,
    evaluator: &AclEvaluator,
    clean_disk: &str,
    clean_old: &str,
    clean_new: &str,
    max_listing: usize,
) -> FmResult<()> {
    let (subdirs, subfiles) = collect_directory_tree(disk, clean_old, max_listing).await?;
    let prefix = format!("{}/", clean_old.trim_matches('/'));
    for rel in subdirs.into_iter().chain(subfiles) {
        let Some(suffix) = rel.strip_prefix(&prefix) else {
            continue;
        };
        evaluator.require_write(clean_disk, &rel)?;
        let target = format!("{clean_new}/{suffix}");
        evaluator.require_write(clean_disk, &target)?;
    }
    Ok(())
}

async fn execute_rename_storage(
    disk: &Disk,
    clean_disk: &str,
    entry_type: EntryType,
    clean_old: &str,
    clean_new: &str,
    max_listing: usize,
) -> FmResult<()> {
    match entry_type {
        EntryType::File => {
            disk.move_to(clean_old, clean_new)
                .await
                .map_err(FileManagerError::from)?;
        }
        EntryType::Dir => {
            transfer_directory(
                disk,
                disk,
                clean_disk,
                clean_disk,
                clean_old,
                clean_new,
                PasteOperation::Cut,
                None,
                max_listing,
            )
            .await?;
        }
    }
    Ok(())
}

async fn rollback_renamed_storage(
    disk: &Disk,
    clean_disk: &str,
    entry_type: EntryType,
    clean_old: &str,
    clean_new: &str,
    max_listing: usize,
) {
    match entry_type {
        EntryType::File => {
            let _ = disk.move_to(clean_new, clean_old).await;
        }
        EntryType::Dir => {
            let _ = transfer_directory(
                disk,
                disk,
                clean_disk,
                clean_disk,
                clean_new,
                clean_old,
                PasteOperation::Cut,
                None,
                max_listing,
            )
            .await;
        }
    }
}
