//! DoS bounds, multipart pre-body guards, 5xx error redaction, direct FileManager API ACLs, and storage rollback regressions.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::common::{TEST_APP_KEY, header_resolver_app};
use async_trait::async_trait;
use laravel::config::Env;
use laravel::http::StatusCode;
use laravel::http::client::Attachment;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::prelude::*;
use laravel_rust_filemanager::{
    ClipboardPayload, DefaultConfigRepository, DeleteItem, EntryType, FileManagerConfig,
    FileMetadataRecord, PasteOperation, UploadPayload,
};

#[derive(Default)]
struct FailingMetadataStore;

#[async_trait]
impl FileMetadataStore for FailingMetadataStore {
    async fn upsert(&self, _record: &FileMetadataRecord) -> FmResult<()> {
        Err(FileManagerError::Database(
            "simulated constraint failure: UNIQUE failed on secret_table".to_owned(),
        ))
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

struct FailOnNthUpsertStore {
    calls: AtomicUsize,
    fail_on: usize,
}

#[async_trait]
impl FileMetadataStore for FailOnNthUpsertStore {
    async fn upsert(&self, _record: &FileMetadataRecord) -> FmResult<()> {
        let nth = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if nth >= self.fail_on {
            Err(FileManagerError::Database(
                "simulated batch metadata failure".to_owned(),
            ))
        } else {
            Ok(())
        }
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

#[derive(Default)]
struct FailingRenameStore;

#[async_trait]
impl FileMetadataStore for FailingRenameStore {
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
        Err(FileManagerError::Database(
            "simulated rename metadata failure".to_owned(),
        ))
    }
}

#[laravel::test]
async fn dos_bounds_multipart_prebody_error_redaction_direct_api_acl_and_rollback() {
    // Covers #29, #31, #32, #33, #34, #37(rollback), #38, #39, #40, and pre-ACL disk oracle
    let mut rules = FileManagerAclRules::new();
    rules.add_user_rule("alice", AclRule::read_write("public", "*"));
    rules.add_user_rule("alice", AclRule::read("unmounted_backend", "*"));

    let app = header_resolver_app(
        FileManagerServiceProvider::new()
            .disks(["public", "unmounted_backend", "denied_unmounted"])
            .hidden_files(false)
            .acl(true)
            .acl_strategy(AclStrategy::Whitelist)
            .acl_rules(rules)
            .max_upload_file_size_kb(1)
            .max_listing_entries(2)
            .max_batch_items(2),
    );

    app.scope(async || {
        let public = storage::fake("public").unwrap();
        public.make_directory("docs").await.unwrap();
        public.put("docs/1.txt", "1").await.unwrap();
        public.put("docs/2.txt", "2").await.unwrap();
        public.put("docs/3.txt", "3").await.unwrap();
        public.make_directory("tree_root").await.unwrap();
        public.make_directory("tree_root/child").await.unwrap();
        public.make_directory("tree_root/child/.h1").await.unwrap();
        public.make_directory("tree_root/child/.h2").await.unwrap();
        public.make_directory("tree_root/child/.h3").await.unwrap();

        // #29: non-upload endpoint rejects multipart before buffering (413 from LimitUploads(0),
        // or 415 from FileManagerAcl for 0-byte multipart headers); Whitelist zero-grant rejects 403
        app.post("/file-manager/create-file")
            .header("x-user-id", "alice")
            .attach("file", Attachment::from_data(b"x".to_vec(), "a.txt"))
            .form([("disk", "public"), ("name", "a.txt")])
            .await
            .assert_status(StatusCode::PAYLOAD_TOO_LARGE);

        app.post("/file-manager/create-file")
            .header("x-user-id", "alice")
            .header("content-type", "multipart/form-data; boundary=---lrfm")
            .await
            .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);

        app.post("/file-manager/upload")
            .header("x-user-id", "outsider")
            .attach("files[]", Attachment::from_data(b"x".to_vec(), "a.txt"))
            .form([("disk", "public")])
            .await
            .assert_status(StatusCode::FORBIDDEN);

        // #31: create-file rejects JSON content exceeding max_upload_file_size_kb -> 413
        app.post("/file-manager/create-file")
            .header("x-user-id", "alice")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "big.txt",
                "content": "a".repeat(2048)
            }))
            .await
            .assert_status(StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!public.exists("docs/big.txt").await.unwrap());

        // #32: listing AND /tree grandchild scanning exceeding max_listing_entries fail cleanly
        app.get("/file-manager/content?disk=public&path=docs")
            .header("x-user-id", "alice")
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        app.get("/file-manager/tree?disk=public&path=tree_root")
            .header("x-user-id", "alice")
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        // Pre-ACL disk-existence oracle checks on HTTP /unzip (must return 403, not 404/422)
        #[cfg(feature = "zip")]
        {
            for oracle_disk in ["denied_unmounted", "not_configured"] {
                app.post("/file-manager/unzip")
                    .header("x-user-id", "alice")
                    .json(json!({ "disk": oracle_disk, "path": "pack.zip" }))
                    .await
                    .assert_status(StatusCode::FORBIDDEN);
            }
        }

        // #33: batch exceeding max_batch_items (2) fails with 422, duplicates are deduplicated cleanly
        app.post("/file-manager/delete")
            .header("x-user-id", "alice")
            .json(json!({
                "disk": "public",
                "items": [
                    { "path": "docs/1.txt", "type": "file" },
                    { "path": "docs/2.txt", "type": "file" },
                    { "path": "docs/3.txt", "type": "file" }
                ]
            }))
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        let dedup = app
            .post("/file-manager/delete")
            .header("x-user-id", "alice")
            .json(json!({
                "disk": "public",
                "items": [
                    { "path": "docs/1.txt", "type": "file" },
                    { "path": "docs/1.txt", "type": "file" }
                ]
            }))
            .await;
        dedup.assert_ok();
        assert_eq!(dedup.json()["data"]["deleted"].as_array().unwrap().len(), 1);

        // #34: DiskNotFound / backend failure redacted when APP_DEBUG=false
        let disk_err = app
            .get("/file-manager/content?disk=unmounted_backend")
            .header("x-user-id", "alice")
            .await;
        disk_err.assert_status(StatusCode::NOT_FOUND);
        assert_eq!(
            disk_err.json()["message"],
            "The requested storage disk is unavailable."
        );

        // #38-#40: direct FileManager API methods enforce ACL for user_id
        let fm = laravel::resolve::<FileManager>().await.unwrap();
        assert!(matches!(
            fm.initialize(Some("outsider")).await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.select_disk("public", Some("outsider")).await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.content("public", None, Some("outsider")).await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.tree("public", None, Some("outsider")).await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.info("public", "docs/2.txt", Some("outsider")).await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.directory_exists("public", "docs", Some("outsider"))
                .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.download("public", "docs/2.txt", Some("outsider")).await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.stream_file("public", "docs/2.txt", Some("outsider"))
                .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.url("public", "docs/2.txt", Some("outsider")).await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.presigned_url("public", "docs/2.txt", None, Some("outsider"))
                .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.create_directory("public", None, "evil_dir", Some("outsider"))
                .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.create_file(
                "public",
                None,
                "evil.txt",
                Some("x".into()),
                Some("outsider")
            )
            .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.update_file(
                "public",
                Some("docs"),
                UploadPayload {
                    filename: "2.txt".into(),
                    content_type: None,
                    bytes: b"pwn".to_vec(),
                },
                Some("outsider"),
            )
            .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.delete(
                "public",
                vec![DeleteItem {
                    path: "docs/2.txt".into(),
                    entry_type: EntryType::File,
                }],
                Some("outsider"),
            )
            .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.rename(
                "public",
                EntryType::File,
                "docs/2.txt",
                "3.txt",
                Some("outsider")
            )
            .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.paste(
                "public",
                None,
                &ClipboardPayload {
                    disk: "public".into(),
                    operation: PasteOperation::Copy,
                    directories: vec![],
                    files: vec!["docs/2.txt".into()],
                },
                false,
                Some("outsider"),
            )
            .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.upload(
                "public",
                Some("docs"),
                vec![UploadPayload {
                    filename: "up.txt".into(),
                    content_type: None,
                    bytes: b"x".to_vec(),
                }],
                false,
                Some("outsider"),
            )
            .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.thumbnails("public", "docs/2.txt", None, None, Some("outsider"))
                .await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.preview("public", "docs/2.txt", Some("outsider")).await,
            Err(FileManagerError::Forbidden(_))
        ));
        assert!(matches!(
            fm.presigned_upload_url(
                "public",
                Some("docs"),
                "up.txt",
                false,
                None,
                Some("outsider")
            )
            .await,
            Err(FileManagerError::Forbidden(_))
        ));
        for oracle_disk in ["denied_unmounted", "not_configured"] {
            assert!(matches!(
                fm.paste(
                    oracle_disk,
                    None,
                    &ClipboardPayload {
                        disk: "public".into(),
                        operation: PasteOperation::Copy,
                        directories: vec![],
                        files: vec!["docs/2.txt".into()],
                    },
                    false,
                    Some("alice"),
                )
                .await,
                Err(FileManagerError::Forbidden(_))
            ));
        }
        #[cfg(feature = "zip")]
        {
            let elems = laravel_rust_filemanager::ZipElements {
                files: vec!["docs/2.txt".into()],
                directories: vec![],
            };
            assert!(matches!(
                fm.zip("public", None, "evil.zip", &elems, Some("outsider"))
                    .await,
                Err(FileManagerError::Forbidden(_))
            ));
            assert!(matches!(
                fm.unzip("public", "pack.zip", None, Some("outsider")).await,
                Err(FileManagerError::Forbidden(_))
            ));
            for oracle_disk in ["denied_unmounted", "not_configured"] {
                assert!(matches!(
                    fm.zip(oracle_disk, None, "pack.zip", &elems, Some("alice"))
                        .await,
                    Err(FileManagerError::Forbidden(_))
                ));
                assert!(matches!(
                    fm.unzip(oracle_disk, "pack.zip", None, Some("alice")).await,
                    Err(FileManagerError::Forbidden(_))
                ));
            }
        }
        assert!(public.exists("docs/2.txt").await.unwrap());

        // #37 storage rollback: failing metadata store cleans up newly written file/dir on disk,
        // batch partial failure, and file/dir rename failures
        let cfg_repo = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
            disk_list: vec!["public".into()],
            store_metadata: true,
            ..Default::default()
        }));
        let acl_svc = Arc::new(AclService::new(
            Arc::clone(&cfg_repo) as Arc<dyn ConfigRepository>,
            Arc::new(ConfigAclRepository::new(FileManagerAclRules::new())),
        ));
        let rollback_fm = FileManager::new(
            Arc::clone(&cfg_repo) as Arc<dyn ConfigRepository>,
            Arc::clone(&acl_svc),
            Arc::new(FailingMetadataStore),
            BTreeMap::new(),
        );
        assert!(matches!(
            rollback_fm
                .create_file("public", None, "orphan.txt", Some("data".into()), None)
                .await,
            Err(FileManagerError::Database(_))
        ));
        assert!(!public.exists("orphan.txt").await.unwrap());

        assert!(matches!(
            rollback_fm
                .create_directory("public", None, "orphan_dir", None)
                .await,
            Err(FileManagerError::Database(_))
        ));
        assert!(!public.directory_exists("orphan_dir").await.unwrap());

        assert!(matches!(
            rollback_fm
                .upload(
                    "public",
                    None,
                    vec![UploadPayload {
                        filename: "orphan_up.txt".into(),
                        content_type: None,
                        bytes: b"up".to_vec(),
                    }],
                    false,
                    None,
                )
                .await,
            Err(FileManagerError::Database(_))
        ));
        assert!(!public.exists("orphan_up.txt").await.unwrap());

        let batch_fail_fm = FileManager::new(
            Arc::clone(&cfg_repo) as Arc<dyn ConfigRepository>,
            Arc::clone(&acl_svc),
            Arc::new(FailOnNthUpsertStore {
                calls: AtomicUsize::new(0),
                fail_on: 2,
            }),
            BTreeMap::new(),
        );
        assert!(matches!(
            batch_fail_fm
                .upload(
                    "public",
                    None,
                    vec![
                        UploadPayload {
                            filename: "batch1.txt".into(),
                            content_type: None,
                            bytes: b"one".to_vec(),
                        },
                        UploadPayload {
                            filename: "batch2.txt".into(),
                            content_type: None,
                            bytes: b"two".to_vec(),
                        },
                    ],
                    false,
                    None,
                )
                .await,
            Err(FileManagerError::Database(_))
        ));
        assert!(!public.exists("batch1.txt").await.unwrap());
        assert!(!public.exists("batch2.txt").await.unwrap());

        public.put("ren_src.txt", "keep-me").await.unwrap();
        public.make_directory("ren_dir").await.unwrap();
        public.put("ren_dir/sub.txt", "nested-keep").await.unwrap();
        let rename_fail_fm = FileManager::new(
            cfg_repo,
            acl_svc,
            Arc::new(FailingRenameStore),
            BTreeMap::new(),
        );
        assert!(matches!(
            rename_fail_fm
                .rename(
                    "public",
                    EntryType::File,
                    "ren_src.txt",
                    "ren_dst.txt",
                    None
                )
                .await,
            Err(FileManagerError::Database(_))
        ));
        assert!(public.exists("ren_src.txt").await.unwrap());
        assert!(!public.exists("ren_dst.txt").await.unwrap());

        assert!(matches!(
            rename_fail_fm
                .rename("public", EntryType::Dir, "ren_dir", "ren_dir_new", None)
                .await,
            Err(FileManagerError::Database(_))
        ));
        assert!(public.exists("ren_dir/sub.txt").await.unwrap());
        assert!(!public.directory_exists("ren_dir_new").await.unwrap());
    })
    .await;

    // #34: HTTP 5xx Database error detail redacted outside APP_DEBUG=true and preserved in debug mode
    for debug_mode in [false, true] {
        let http_err_app = Application::configure()
            .replace_env(Env::default())
            .with_env("APP_KEY", TEST_APP_KEY)
            .with_env("APP_DEBUG", if debug_mode { "true" } else { "false" })
            .with_providers(|providers| {
                providers.add(
                    FileManagerServiceProvider::new()
                        .disks(["public"])
                        .store_metadata(true)
                        .with_metadata_store(Arc::new(FailingMetadataStore)),
                );
            })
            .create();
        http_err_app
            .scope(async || {
                let public = storage::fake("public").unwrap();
                let res = http_err_app
                    .post("/file-manager/create-file")
                    .json(json!({
                        "disk": "public",
                        "path": null,
                        "name": "http_orphan.txt",
                        "content": "data"
                    }))
                    .await;
                res.assert_status(StatusCode::INTERNAL_SERVER_ERROR);
                let msg = res.json()["message"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                if debug_mode {
                    assert!(
                        msg.contains("secret_table"),
                        "expected debug message, got {msg}"
                    );
                } else {
                    assert_eq!(msg, "An internal database error occurred.");
                    assert!(!msg.contains("secret_table"));
                }
                assert!(!public.exists("http_orphan.txt").await.unwrap());
            })
            .await;
    }
}
