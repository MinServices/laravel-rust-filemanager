//! Multipart file upload validation, locking, storage writes, and rollback for [`FileManager`].

use laravel::storage::Disk;

use super::{FileManager, global_path_locks};
use crate::acl::AclEvaluator;
use crate::error::{FileManagerError, FmResult};
use crate::path::{normalize_optional_path, path_parts, validate_extension};
use crate::types::{
    EntryType, FileMetadataRecord, UploadData, UploadPayload, UploadedFileResult, Visibility,
};

struct PreparedUpload {
    stored_name: String,
    stored_path: String,
    extension: Option<String>,
    mime_type: Option<String>,
    bytes: Vec<u8>,
}

impl FileManager {
    /// Validates and writes uploaded files into `(disk_name, path)`.
    pub async fn upload(
        &self,
        disk_name: &str,
        path: Option<&str>,
        files: Vec<UploadPayload>,
        overwrite: bool,
        user_id: Option<&str>,
    ) -> FmResult<UploadData> {
        let clean_disk = disk_name.trim();
        let clean_dir = normalize_optional_path(path)?.unwrap_or_default();
        let evaluator = self.acl.evaluator(user_id).await?;

        if files.is_empty() {
            evaluator.require_write(clean_disk, &clean_dir)?;
            self.ensure_path_visible(&clean_dir)?;
            return Err(FileManagerError::validation_field(
                "files",
                "At least one uploaded file is required.",
            ));
        }

        self.ensure_path_visible(&clean_dir)?;

        let max_batch = self.config.max_batch_items();
        if files.len() > max_batch {
            return Err(FileManagerError::validation_field(
                "files",
                format!("upload batch exceeds max_batch_items ({max_batch})"),
            ));
        }

        let max_kb = self.config.max_upload_file_size_kb();
        let allow_types = self.config.allow_file_types();
        let mut prepared = Vec::with_capacity(files.len());
        for payload in files {
            prepared.push(self.prepare_upload_item(
                clean_disk,
                path,
                payload,
                &evaluator,
                max_kb,
                allow_types,
            )?);
        }

        let mut lock_keys = self.lock_keys_with_ancestors(clean_disk, &clean_dir);
        for item in &prepared {
            lock_keys.extend(self.lock_keys_with_ancestors(clean_disk, &item.stored_path));
        }
        let _locks = global_path_locks().lock_paths(lock_keys).await;

        let disk = self.resolve_disk(clean_disk)?;
        self.ensure_directory_exists(&disk, &clean_dir).await?;

        let mut results = Vec::with_capacity(prepared.len());
        let mut skipped_count = 0usize;
        let mut newly_created = Vec::new();
        let store_metadata = self.config.store_metadata();

        for item in prepared {
            let outcome = self
                .store_prepared_upload(
                    &disk,
                    clean_disk,
                    item,
                    overwrite,
                    store_metadata,
                    &mut newly_created,
                )
                .await;
            let res = match outcome {
                Ok(res) => res,
                Err(err) => {
                    self.rollback_uploaded_paths(&disk, clean_disk, store_metadata, &newly_created)
                        .await;
                    return Err(err);
                }
            };
            if res.skipped {
                skipped_count += 1;
            }
            results.push(res);
        }

        Ok(UploadData {
            disk: clean_disk.to_owned(),
            path: clean_dir,
            uploaded: results,
            skipped_count,
        })
    }

    fn prepare_upload_item(
        &self,
        clean_disk: &str,
        parent_path: Option<&str>,
        payload: UploadPayload,
        evaluator: &AclEvaluator,
        max_kb: Option<u64>,
        allow_types: &[String],
    ) -> FmResult<PreparedUpload> {
        let (final_name, stored_path) =
            self.resolve_upload_target_path(parent_path, &payload.filename)?;
        evaluator.require_write(clean_disk, &stored_path)?;
        self.ensure_path_visible(&stored_path)?;

        if let Some(limit_kb) = max_kb {
            let limit_bytes = limit_kb.saturating_mul(1024);
            if payload.bytes.len() as u64 > limit_bytes {
                return Err(FileManagerError::FileTooLarge(format!(
                    "`{final_name}` exceeds maximum upload size of {limit_kb} KB"
                )));
            }
        }

        let (_, _, _, extension) = path_parts(&stored_path);
        validate_extension(allow_types, extension.as_deref(), &final_name)?;

        Ok(PreparedUpload {
            stored_name: final_name,
            stored_path,
            extension,
            mime_type: payload.content_type,
            bytes: payload.bytes,
        })
    }

    async fn store_prepared_upload(
        &self,
        disk: &Disk,
        clean_disk: &str,
        item: PreparedUpload,
        overwrite: bool,
        store_metadata: bool,
        newly_created: &mut Vec<String>,
    ) -> FmResult<UploadedFileResult> {
        if disk
            .directory_exists(&item.stored_path)
            .await
            .map_err(FileManagerError::from)?
        {
            return Err(FileManagerError::AlreadyExists(format!(
                "directory `{}` already exists on disk `{clean_disk}`",
                item.stored_path
            )));
        }

        let existed_before = disk
            .exists(&item.stored_path)
            .await
            .map_err(FileManagerError::from)?;
        let byte_len = item.bytes.len() as u64;
        if !overwrite && existed_before {
            return Ok(UploadedFileResult {
                name: item.stored_name,
                path: item.stored_path,
                size: byte_len,
                mime_type: item.mime_type,
                extension: item.extension,
                skipped: true,
                reason: Some("File already exists".to_owned()),
            });
        }

        disk.put(&item.stored_path, item.bytes)
            .await
            .map_err(FileManagerError::from)?;
        if !existed_before {
            newly_created.push(item.stored_path.clone());
        }

        let meta = disk
            .metadata(&item.stored_path)
            .await
            .map_err(FileManagerError::from)?;
        let mime = meta.content_type.or(item.mime_type);

        if store_metadata {
            let record = FileMetadataRecord {
                disk: clean_disk.to_owned(),
                path: item.stored_path.clone(),
                name: item.stored_name.clone(),
                entry_type: EntryType::File,
                extension: item.extension.clone(),
                mime_type: mime.clone(),
                size: meta.size,
                visibility: Visibility::Public,
            };
            self.metadata.upsert(&record).await?;
        }

        Ok(UploadedFileResult {
            name: item.stored_name,
            path: item.stored_path,
            size: meta.size,
            mime_type: mime,
            extension: item.extension,
            skipped: false,
            reason: None,
        })
    }

    async fn rollback_uploaded_paths(
        &self,
        disk: &Disk,
        clean_disk: &str,
        store_metadata: bool,
        newly_created: &[String],
    ) {
        for created_path in newly_created.iter().rev() {
            let _ = disk.delete(created_path).await;
            if store_metadata {
                let _ = self.metadata.delete(clean_disk, created_path).await;
            }
        }
    }
}
