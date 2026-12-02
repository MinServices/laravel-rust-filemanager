//! Security regression test suite covering audit findings #1-#42 across HTTP ACL,
//! identity/cache isolation, XSS/presigned protections, path/transfer hardening, DoS bounds,
//! database metadata lifecycle, and programmatic `FileManager` contracts.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use laravel::config::Env;
use laravel::config::filesystems::{Filesystems, LaravelCloudDisk, LocalDisk, ReadThroughDisk};
use laravel::event;
use laravel::http::StatusCode;
use laravel::http::client::Attachment;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::events::{
    BeforeInitialization, Deleting, DiskSelected, Download, FileCreating, FilesUploading, Paste,
    PresignedUploadUrlGenerated, PresignedUrlGenerated,
};
use laravel_rust_filemanager::prelude::*;
use laravel_rust_filemanager::{
    ClipboardPayload, DefaultConfigRepository, DeleteItem, EntryType, FileManagerConfig,
    FileMetadataRecord, NoopMetadataStore, PasteOperation, UploadPayload,
};

const TEST_APP_KEY: &str = "base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct CountingAclRepo {
    calls: AtomicUsize,
    global_rules: Vec<AclRule>,
    guest_user_rules: Vec<AclRule>,
}

#[async_trait]
impl AclRepository for CountingAclRepo {
    fn repository_id(&self) -> &str {
        "counting-reg"
    }

    async fn rules(&self, user_id: Option<&str>) -> FmResult<Vec<AclRule>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut out = self.global_rules.clone();
        if user_id == Some("guest") {
            out.extend(self.guest_user_rules.clone());
        }
        Ok(out)
    }
}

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

fn header_resolver_app(provider: FileManagerServiceProvider) -> Application {
    Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(|cfg, _| {
            let fs_cfg = cfg.section_mut::<Filesystems>();
            fs_cfg.add_disk("vault", LocalDisk::new("storage/app/vault"));
            fs_cfg.add_disk("archive", LocalDisk::new("storage/app/archive"));
        })
        .with_providers(|providers| {
            providers.add(provider.user_id_resolver(|req: &laravel::http::Request| {
                let uid = req.header("x-user-id").map(str::to_owned);
                Box::pin(async move { Ok(uid) })
            }));
        })
        .create()
}

#[laravel::test]
async fn acl_post_slugify_and_descendant_destination_enforcement() {
    // Covers #1, #2, #3
    let mut rules = FileManagerAclRules::new();
    rules.add_global_rule(AclRule::read_write("public", "*"));
    rules.add_global_rule(AclRule::deny("public", "docs/secret-note.txt"));
    rules.add_global_rule(AclRule::deny("public", "locked_dir/hidden_child.txt"));
    rules.add_global_rule(AclRule::read("public", "cut_dir/read_only.txt"));
    rules.add_global_rule(AclRule::deny("public", "dest_root/copy_src/blocked.txt"));

    let app = header_resolver_app(
        FileManagerServiceProvider::new()
            .disks(["public"])
            .slugify_names(true)
            .acl(true)
            .acl_strategy(AclStrategy::Whitelist)
            .acl_rules(rules),
    );

    app.scope(async || {
        let public = storage::fake("public").unwrap();
        let events = event::fake();

        public.make_directory("docs").await.unwrap();
        public.make_directory("locked_dir").await.unwrap();
        public
            .put("locked_dir/hidden_child.txt", "do-not-delete")
            .await
            .unwrap();
        public.make_directory("cut_dir").await.unwrap();
        public
            .put("cut_dir/read_only.txt", "keep-me")
            .await
            .unwrap();
        public.make_directory("copy_src").await.unwrap();
        public.put("copy_src/blocked.txt", "secret").await.unwrap();
        public.make_directory("dest_root").await.unwrap();

        // #1: upload transforms "Secret Note!.txt" -> "docs/secret-note.txt", which is denied
        app.post("/file-manager/upload")
            .attach(
                "files[]",
                Attachment::from_data(b"pwn".to_vec(), "Secret Note!.txt"),
            )
            .form([("disk", "public"), ("path", "docs")])
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(!public.exists("docs/secret-note.txt").await.unwrap());
        events.assert_not_dispatched::<FilesUploading>();

        // #2: create-file transforms "Secret Note!.txt" -> "docs/secret-note.txt", denied before event
        app.post("/file-manager/create-file")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "Secret Note!.txt",
                "content": "pwn"
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(!public.exists("docs/secret-note.txt").await.unwrap());
        events.assert_not_dispatched::<FileCreating>();

        // #3a: delete directory containing ACL-denied descendant -> 403, child intact
        app.post("/file-manager/delete")
            .json(json!({
                "disk": "public",
                "items": [{ "path": "locked_dir", "type": "dir" }]
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(public.exists("locked_dir/hidden_child.txt").await.unwrap());

        // #3b: paste copy source with denied descendant -> 403
        app.post("/file-manager/paste")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "clipboard": {
                    "disk": "public",
                    "type": "copy",
                    "directories": ["locked_dir"],
                    "files": []
                }
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(!public.directory_exists("docs/locked_dir").await.unwrap());

        // #3c: paste cut source containing read-only child -> 403
        app.post("/file-manager/paste")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "clipboard": {
                    "disk": "public",
                    "type": "cut",
                    "directories": ["cut_dir"],
                    "files": []
                }
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(public.exists("cut_dir/read_only.txt").await.unwrap());

        // #3d: paste copy into dest_root where destination child subpath is denied -> 403
        app.post("/file-manager/paste")
            .json(json!({
                "disk": "public",
                "path": "dest_root",
                "clipboard": {
                    "disk": "public",
                    "type": "copy",
                    "directories": ["copy_src"],
                    "files": []
                }
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(
            !public
                .exists("dest_root/copy_src/blocked.txt")
                .await
                .unwrap()
        );

        // #3e: rename directory containing denied descendant -> 403
        app.post("/file-manager/rename")
            .json(json!({
                "disk": "public",
                "type": "dir",
                "old_path": "locked_dir",
                "new_name": "renamed_locked"
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        assert!(public.exists("locked_dir/hidden_child.txt").await.unwrap());
        assert!(!public.directory_exists("renamed_locked").await.unwrap());
    })
    .await;
}

#[laravel::test]
async fn acl_normalization_initialize_select_disk_empty_batches_and_hidden_files() {
    // Covers #5, #6, #7, #8, #9, #10, #11
    let mut rules = FileManagerAclRules::new();
    rules.add_user_rule("partial", AclRule::read("public", ""));
    rules.add_user_rule("partial", AclRule::read(" public ", "secret/"));
    rules.add_user_rule("partial", AclRule::deny(" public ", "secret/"));
    rules.add_user_rule("partial", AclRule::deny("public", "blocked/*"));
    rules.add_user_rule("partial", AclRule::read_write("public", "work/*"));
    rules.add_user_rule("partial", AclRule::read_write("public", "work"));

    let app = header_resolver_app(
        FileManagerServiceProvider::new()
            .disks(["public", "vault"])
            .left_pane("vault", Some("private".into()))
            .right_pane("public", Some("blocked/sub".into()))
            .hidden_files(false)
            .acl(true)
            .acl_case_insensitive(true)
            .acl_strategy(AclStrategy::Whitelist)
            .acl_rules(rules),
    );

    app.scope(async || {
        let public = storage::fake("public").unwrap();
        let _vault = storage::fake("vault").unwrap();
        let events = event::fake();

        public.make_directory("blocked").await.unwrap();
        public.make_directory("blocked/sub").await.unwrap();
        public.put("blocked/key.txt", "nope").await.unwrap();
        public.make_directory("work").await.unwrap();
        public.put("work/visible.txt", "ok").await.unwrap();
        public.put("work/.env", "SECRET=1").await.unwrap();
        public.make_directory("work/.git").await.unwrap();
        public.put("work/.git/config", "core").await.unwrap();
        public.make_directory("work/out").await.unwrap();
        public.make_directory("work/src_with_hidden").await.unwrap();
        public
            .put("work/src_with_hidden/pub.txt", "pub")
            .await
            .unwrap();
        public
            .put("work/src_with_hidden/.secret", "hid")
            .await
            .unwrap();

        // #5, #6, #7: trailing-slash rule + untrimmed disk + case-insensitive match
        app.get("/file-manager/download?disk=public&path=BLOCKED/KEY.TXT")
            .header("x-user-id", "partial")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.get("/file-manager/directory-exists?disk=%20public%20&path=secret")
            .header("x-user-id", "partial")
            .await
            .assert_status(StatusCode::FORBIDDEN);

        // #8 & #9: zero-grant caller denied on /initialize and /select-disk with no events
        app.get("/file-manager/initialize")
            .header("x-user-id", "outsider")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        events.assert_not_dispatched::<BeforeInitialization>();

        app.get("/file-manager/select-disk?disk=public")
            .header("x-user-id", "outsider")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        events.assert_not_dispatched::<DiskSelected>();

        // #8 partial grant filters disks & strips denied panes
        let init = app
            .get("/file-manager/initialize")
            .header("x-user-id", "partial")
            .await;
        init.assert_ok();
        let init_json = init.json();
        let disks = init_json["data"]["disks"].as_array().unwrap();
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0]["name"], "public");
        assert!(init_json["data"]["left_disk"].is_null());
        assert_eq!(init_json["data"]["right_disk"], "public");
        assert!(init_json["data"]["right_path"].is_null());

        app.get("/file-manager/select-disk?disk=vault")
            .header("x-user-id", "partial")
            .await
            .assert_status(StatusCode::FORBIDDEN);

        // #10: empty delete & empty paste enforce ACL before events or 422
        app.post("/file-manager/delete")
            .header("x-user-id", "outsider")
            .json(json!({ "disk": "public", "items": [] }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        events.assert_not_dispatched::<Deleting>();

        app.post("/file-manager/delete")
            .header("x-user-id", "partial")
            .json(json!({ "disk": "public", "items": [] }))
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        events.assert_not_dispatched::<Deleting>();

        app.post("/file-manager/paste")
            .header("x-user-id", "outsider")
            .json(json!({
                "disk": "public",
                "clipboard": { "disk": "public", "type": "copy", "directories": [], "files": [] }
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        events.assert_not_dispatched::<Paste>();

        // #11: hidden_files=false blocks direct read/meta/presign/mutating access
        for url in [
            "/file-manager/content?disk=public&path=work/.git",
            "/file-manager/tree?disk=public&path=work/.git",
            "/file-manager/download?disk=public&path=work/.env",
            "/file-manager/stream-file?disk=public&path=work/.env",
            "/file-manager/preview?disk=public&path=work/.env",
            "/file-manager/url?disk=public&path=work/.env",
            "/file-manager/presigned-url?disk=public&path=work/.env",
            "/file-manager/info?disk=public&path=work/.env",
            "/file-manager/directory-exists?disk=public&path=work/.git",
        ] {
            app.get(url)
                .header("x-user-id", "partial")
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }

        app.post("/file-manager/create-file")
            .header("x-user-id", "partial")
            .json(json!({ "disk": "public", "path": "work", "name": ".secret", "content": "x" }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.post("/file-manager/create-directory")
            .header("x-user-id", "partial")
            .json(json!({ "disk": "public", "path": "work", "name": ".hidden" }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.post("/file-manager/upload")
            .header("x-user-id", "partial")
            .attach(
                "files[]",
                Attachment::from_data(b"x".to_vec(), ".env.local"),
            )
            .form([("disk", "public"), ("path", "work")])
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.post("/file-manager/presigned-upload-url")
            .header("x-user-id", "partial")
            .json(json!({ "disk": "public", "path": "work", "name": ".npmrc" }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.post("/file-manager/update-file")
            .header("x-user-id", "partial")
            .attach("file", Attachment::from_data(b"x".to_vec(), ".env"))
            .form([("disk", "public"), ("path", "work")])
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.post("/file-manager/delete")
            .header("x-user-id", "partial")
            .json(json!({ "disk": "public", "items": [{ "path": "work/.env", "type": "file" }] }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.post("/file-manager/rename")
            .header("x-user-id", "partial")
            .json(json!({
                "disk": "public",
                "type": "file",
                "old_path": "work/visible.txt",
                "new_name": ".cloaked"
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        events.assert_not_dispatched::<Download>();
        events.assert_not_dispatched::<PresignedUrlGenerated>();
        events.assert_not_dispatched::<PresignedUploadUrlGenerated>();
        assert!(public.exists("work/.env").await.unwrap());

        // Copy visible directory containing hidden descendant omits hidden file
        app.post("/file-manager/paste")
            .header("x-user-id", "partial")
            .json(json!({
                "disk": "public",
                "path": "work/out",
                "clipboard": {
                    "disk": "public",
                    "type": "copy",
                    "directories": ["work/src_with_hidden"],
                    "files": []
                }
            }))
            .await
            .assert_ok();
        assert!(
            public
                .exists("work/out/src_with_hidden/pub.txt")
                .await
                .unwrap()
        );
        assert!(
            !public
                .exists("work/out/src_with_hidden/.secret")
                .await
                .unwrap()
        );
    })
    .await;

    // #5: ReadThrough(LocalDisk) inherits platform-aware case-insensitive matching via both primary & fallback
    let rt_dir = TempDirGuard::new("lrfm-sec-rt-local");
    let rt_root = rt_dir.0.clone();
    let mut rt_rules = FileManagerAclRules::new();
    rt_rules.add_user_rule("reader", AclRule::read("rt_local", "*"));
    rt_rules.add_user_rule("reader", AclRule::deny("rt_local", "secret/*"));
    rt_rules.add_user_rule("reader", AclRule::read_write("rt_cloud_local", "*"));
    rt_rules.add_user_rule("reader", AclRule::deny("rt_cloud_local", "secret/*"));

    let rt_app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(move |cfg, _| {
            let fs_cfg = cfg.section_mut::<Filesystems>();
            fs_cfg.add_disk("local_real", LocalDisk::new(&rt_root));
            fs_cfg.add_disk(
                "cloud_dummy",
                LaravelCloudDisk::new("bucket-rt", "https://example-r2.invalid", "k", "s"),
            );
            fs_cfg.add_disk("rt_local", ReadThroughDisk::new("local_real", "public"));
            fs_cfg.add_disk(
                "rt_cloud_local",
                ReadThroughDisk::new("cloud_dummy", "local_real"),
            );
        })
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["public", "rt_local", "rt_cloud_local"])
                    .acl(true)
                    .acl_strategy(AclStrategy::Whitelist)
                    .acl_rules(rt_rules)
                    .user_id_resolver(|req: &laravel::http::Request| {
                        let uid = req.header("x-user-id").map(str::to_owned);
                        Box::pin(async move { Ok(uid) })
                    }),
            );
        })
        .create();

    rt_app
        .scope(async || {
            let _public = storage::fake("public").unwrap();
            fs::create_dir_all(rt_dir.0.join("secret")).unwrap();
            fs::write(rt_dir.0.join("secret/key.txt"), b"top-secret").unwrap();

            rt_app
                .get("/file-manager/download?disk=rt_local&path=secret/key.txt")
                .header("x-user-id", "reader")
                .await
                .assert_status(StatusCode::FORBIDDEN);
            rt_app
                .get("/file-manager/download?disk=rt_cloud_local&path=secret/key.txt")
                .header("x-user-id", "reader")
                .await
                .assert_status(StatusCode::FORBIDDEN);

            let uppercase_res = rt_app
                .get("/file-manager/download?disk=rt_local&path=SECRET/key.txt")
                .header("x-user-id", "reader")
                .await;
            if cfg!(any(target_os = "windows", target_os = "macos")) {
                uppercase_res.assert_status(StatusCode::FORBIDDEN);
                rt_app
                    .get("/file-manager/download?disk=rt_cloud_local&path=SECRET/key.txt")
                    .header("x-user-id", "reader")
                    .await
                    .assert_status(StatusCode::FORBIDDEN);
            } else {
                uppercase_res.assert_not_found();
            }
        })
        .await;
}

#[laravel::test]
async fn identity_cache_guest_isolation_forget_and_multi_instance_isolation() {
    // Covers #12, #14, #15
    let counting = Arc::new(CountingAclRepo {
        calls: AtomicUsize::new(0),
        global_rules: vec![AclRule::deny("public", "*")],
        guest_user_rules: vec![AclRule::read("public", "*")],
    });

    let mut strict_rules = FileManagerAclRules::new();
    strict_rules.add_global_rule(AclRule::read("public", "shared/*"));

    let mut strict_rules_b = FileManagerAclRules::new();
    strict_rules_b.add_global_rule(AclRule::read("public", "secret.txt"));

    let app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(|cfg, _| {
            cfg.section_mut::<Filesystems>()
                .add_disk("archive", LocalDisk::new("storage/app/archive"));
        })
        .with_providers(|providers| {
            // Provider 1 (strict Whitelist mounted at /fm-strict, cached)
            providers.add(
                FileManagerServiceProvider::new()
                    .prefix("/fm-strict")
                    .disks(["public"])
                    .acl(true)
                    .acl_strategy(AclStrategy::Whitelist)
                    .acl_rules_cache_minutes(5)
                    .acl_rules(strict_rules),
            );
            // Provider 1b (distinct strict Whitelist mounted at /fm-strict-b, cached)
            providers.add(
                FileManagerServiceProvider::new()
                    .prefix("/fm-strict-b")
                    .disks(["public"])
                    .acl(true)
                    .acl_strategy(AclStrategy::Whitelist)
                    .acl_rules_cache_minutes(5)
                    .acl_rules(strict_rules_b),
            );
            // Provider 2 (open on archive disk mounted at /fm-open — overwrites singleton state)
            providers.add(
                FileManagerServiceProvider::new()
                    .prefix("/fm-open")
                    .disks(["archive"])
                    .acl(false),
            );
            // Provider 3 (cache isolation check at /fm-cached)
            providers.add(
                FileManagerServiceProvider::new()
                    .prefix("/fm-cached")
                    .disks(["public"])
                    .acl(true)
                    .acl_rules_cache_minutes(5)
                    .with_acl_repository(Arc::clone(&counting) as Arc<dyn AclRepository>)
                    .user_id_resolver(|req: &laravel::http::Request| {
                        let uid = req.header("x-user-id").map(str::to_owned);
                        Box::pin(async move { Ok(uid) })
                    }),
            );
        })
        .create();

    app.scope(async || {
        let public = storage::fake("public").unwrap();
        let archive = storage::fake("archive").unwrap();
        public.make_directory("shared").await.unwrap();
        public.put("shared/ok.txt", "ok").await.unwrap();
        public.put("secret.txt", "no").await.unwrap();
        archive.put("open.txt", "open").await.unwrap();

        // #15 & #14: Each route mount honors its own FileManagerState & ConfigAclRepository cache scope
        app.get("/fm-strict-b/download?disk=public&path=secret.txt")
            .await
            .assert_ok();
        app.get("/fm-strict/download?disk=public&path=secret.txt")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.get("/fm-strict-b/download?disk=public&path=secret.txt")
            .await
            .assert_ok();
        app.get("/fm-strict/download?disk=public&path=shared/ok.txt")
            .await
            .assert_ok();
        app.get("/fm-open/download?disk=archive&path=open.txt")
            .await
            .assert_ok();

        // #12: None vs Some("guest") cache namespaces never collide
        app.get("/fm-cached/download?disk=public&path=shared/ok.txt")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.get("/fm-cached/download?disk=public&path=shared/ok.txt")
            .header("x-user-id", "guest")
            .await
            .assert_ok();
        assert_eq!(counting.calls.load(Ordering::SeqCst), 2);

        // Second authenticated "guest" request hits cache
        app.get("/fm-cached/download?disk=public&path=shared/ok.txt")
            .header("x-user-id", "guest")
            .await
            .assert_ok();
        assert_eq!(counting.calls.load(Ordering::SeqCst), 2);

        // #14: forget_user_cache forces fresh reload from repository
        let cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
            acl: true,
            acl_rules_cache_minutes: Some(5),
            ..Default::default()
        }));
        let direct_acl = AclService::new(cfg, Arc::clone(&counting) as Arc<dyn AclRepository>);
        let _ = direct_acl.evaluator(Some("guest")).await.unwrap();
        let before = counting.calls.load(Ordering::SeqCst);
        let _ = direct_acl.evaluator(Some("guest")).await.unwrap();
        assert_eq!(counting.calls.load(Ordering::SeqCst), before);
        direct_acl.forget_user_cache(Some("guest")).await.unwrap();
        let _ = direct_acl.evaluator(Some("guest")).await.unwrap();
        assert_eq!(counting.calls.load(Ordering::SeqCst), before + 1);

        // #22: Distinct FileManager instances share process-wide PathLockRegistry on same backing
        let lock_cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig::default()));
        let fm_a = FileManager::new(
            Arc::clone(&lock_cfg) as Arc<dyn ConfigRepository>,
            Arc::new(AclService::new(
                Arc::clone(&lock_cfg) as Arc<dyn ConfigRepository>,
                Arc::new(ConfigAclRepository::new(FileManagerAclRules::new())),
            )),
            Arc::new(NoopMetadataStore),
            BTreeMap::new(),
        );
        let fm_b = FileManager::new(
            Arc::clone(&lock_cfg) as Arc<dyn ConfigRepository>,
            Arc::new(AclService::new(
                Arc::clone(&lock_cfg) as Arc<dyn ConfigRepository>,
                Arc::new(ConfigAclRepository::new(FileManagerAclRules::new())),
            )),
            Arc::new(NoopMetadataStore),
            BTreeMap::new(),
        );
        let (r1, r2) = tokio::join!(
            fm_a.create_file("public", None, "cross_inst.txt", Some("a".into()), None),
            fm_b.create_file("public", None, "cross_inst.txt", Some("b".into()), None),
        );
        let ok = [r1.is_ok(), r2.is_ok()].into_iter().filter(|b| *b).count();
        let conflict = [
            matches!(r1, Err(FileManagerError::AlreadyExists(_))),
            matches!(r2, Err(FileManagerError::AlreadyExists(_))),
        ]
        .into_iter()
        .filter(|b| *b)
        .count();
        assert_eq!(ok, 1);
        assert_eq!(conflict, 1);
    })
    .await;
}

#[laravel::test]
async fn xss_preview_headers_url_ttl_cap_cloud_presign_fail_closed_and_extension_denylist() {
    // Covers #16, #17, #18, #19, #20
    let temp = TempDirGuard::new("lrfm-sec-priv");
    let root_path = temp.0.clone();

    let app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(move |cfg, _| {
            let fs_cfg = cfg.section_mut::<Filesystems>();
            fs_cfg.add_disk(
                "privmounted",
                LocalDisk::new(&root_path).mount("/private-files"),
            );
            fs_cfg.add_disk(
                "cloud",
                LaravelCloudDisk::new(
                    "bucket-sec",
                    "https://example-r2.invalid",
                    "key-id",
                    "secret-key",
                ),
            );
            fs_cfg.add_disk("rt_cloud", ReadThroughDisk::new("cloud", "public"));
        })
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["public", "privmounted", "cloud", "rt_cloud"])
                    .allow_file_types(["txt", "pdf", "html", "svg", "xhtml"])
                    .max_upload_file_size_kb(1024)
                    .temporary_url_minutes(60)
                    .presigned_max_ttl_seconds(120),
            );
        })
        .create();

    app.scope(async || {
        let public = storage::fake("public").unwrap();
        public
            .put("xss.html", "<script>alert(1)</script>")
            .await
            .unwrap();
        public
            .put("vec.svg", "<svg onload=alert(1)></svg>")
            .await
            .unwrap();
        public.put("note.txt", "hello").await.unwrap();
        public.put("page.xhtml", "<html/>").await.unwrap();
        public.put("mail.mhtml", "mhtml").await.unwrap();
        public.put("data.xml", "<root/>").await.unwrap();
        public.put("mod.mjs", "export {}").await.unwrap();
        public.put("bin.wasm", "wasm").await.unwrap();
        public.put("evil.html.txt", "xss").await.unwrap();

        fs::write(temp.0.join("secret.pdf"), b"%PDF-1.7").unwrap();

        // #16: /preview enforces sandbox CSP, nosniff, no-store, and attachment for active web MIME/ext
        let prev_html = app
            .get("/file-manager/preview?disk=public&path=xss.html")
            .await;
        prev_html
            .assert_ok()
            .assert_header_contains("content-security-policy", "sandbox; default-src 'none'")
            .assert_header_contains("x-content-type-options", "nosniff")
            .assert_header_contains("cache-control", "no-store")
            .assert_header_contains("content-disposition", "attachment");

        let prev_svg = app
            .get("/file-manager/preview?disk=public&path=vec.svg")
            .await;
        prev_svg
            .assert_ok()
            .assert_header_contains("content-security-policy", "sandbox; default-src 'none'")
            .assert_header_contains("x-content-type-options", "nosniff")
            .assert_header_contains("content-disposition", "attachment");

        // #17 & #19: GET /url rejects active web extensions and caps fallback TTL to presigned_max_ttl_seconds
        app.get("/file-manager/url?disk=public&path=xss.html")
            .await
            .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);

        for blocked in [
            "page.xhtml",
            "mail.mhtml",
            "data.xml",
            "mod.mjs",
            "bin.wasm",
            "evil.html.txt",
        ] {
            app.get(format!(
                "/file-manager/presigned-url?disk=public&path={blocked}"
            ))
            .await
            .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }

        let url_priv = app
            .get("/file-manager/url?disk=privmounted&path=secret.pdf")
            .await;
        url_priv
            .assert_ok()
            .assert_header_contains("cache-control", "no-store");
        let signed = url_priv.json()["data"]["url"].as_str().unwrap().to_owned();
        let exp_str = signed
            .split("expires=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .expect("expires param in fallback temporary_url");
        let exp_ts: i64 = exp_str.parse().unwrap();
        let now_ts = laravel::now().timestamp().as_second();
        assert!(
            exp_ts - now_ts <= 125,
            "fallback TTL leaked beyond presigned_max_ttl_seconds=120: delta={}",
            exp_ts - now_ts
        );

        // #18: presigned upload fails closed across cloud, ReadThrough(cloud), and mounted LocalDisk
        // when max_upload_file_size_kb is configured
        for constrained_disk in ["cloud", "rt_cloud", "privmounted"] {
            app.post("/file-manager/presigned-upload-url")
                .json(json!({ "disk": constrained_disk, "path": null, "name": "ok.txt" }))
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }
    })
    .await;

    // #18 opt-in: FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS / builder toggle permits presigned upload
    let opt_in_root = temp.0.clone();
    let opt_in_app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(move |cfg, _| {
            cfg.section_mut::<Filesystems>().add_disk(
                "privmounted",
                LocalDisk::new(&opt_in_root).mount("/private-files"),
            );
        })
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["privmounted"])
                    .max_upload_file_size_kb(1024)
                    .presigned_allow_unconstrained_uploads(true),
            );
        })
        .create();
    opt_in_app
        .scope(async || {
            opt_in_app
                .post("/file-manager/presigned-upload-url")
                .json(json!({ "disk": "privmounted", "path": null, "name": "allowed.txt" }))
                .await
                .assert_ok();
        })
        .await;

    // #20: rename and paste enforce allow_file_types
    let strict_types_app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(|cfg, _| {
            cfg.section_mut::<Filesystems>()
                .add_disk("archive", LocalDisk::new("storage/app/archive"));
        })
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["public", "archive"])
                    .allow_file_types(["txt"]),
            );
        })
        .create();

    strict_types_app
        .scope(async || {
            let public = storage::fake("public").unwrap();
            let archive = storage::fake("archive").unwrap();
            public.put("good.txt", "hi").await.unwrap();
            public.put("bad.html", "<b>x</b>").await.unwrap();
            archive.make_directory("inbox").await.unwrap();

            strict_types_app
                .post("/file-manager/rename")
                .json(json!({
                    "disk": "public",
                    "type": "file",
                    "old_path": "good.txt",
                    "new_name": "good.html"
                }))
                .await
                .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            assert!(public.exists("good.txt").await.unwrap());

            strict_types_app
                .post("/file-manager/paste")
                .json(json!({
                    "disk": "archive",
                    "path": "inbox",
                    "clipboard": {
                        "disk": "public",
                        "type": "copy",
                        "directories": [],
                        "files": ["bad.html"]
                    }
                }))
                .await
                .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            assert!(!archive.exists("inbox/bad.html").await.unwrap());
        })
        .await;
}

#[laravel::test]
async fn path_differential_locking_paste_overwrite_alias_overlap_and_atomic_cut() {
    // Covers #21, #22, #23, #24
    let shared_dir = TempDirGuard::new("lrfm-alias-disk");
    let alias_path = shared_dir.0.clone();

    let app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(move |cfg, _| {
            let fs_cfg = cfg.section_mut::<Filesystems>();
            fs_cfg.add_disk("alias_a", LocalDisk::new(&alias_path));
            fs_cfg.add_disk("alias_b", LocalDisk::new(&alias_path));
            fs_cfg.add_disk(
                "cloud_dummy",
                LaravelCloudDisk::new("bucket-alias", "https://example-r2.invalid", "k", "s"),
            );
            fs_cfg.add_disk("rt_alias", ReadThroughDisk::new("cloud_dummy", "alias_a"));
        })
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["public", "alias_a", "alias_b", "rt_alias"]),
            );
        })
        .create();

    app.scope(async || {
        let public = storage::fake("public").unwrap();
        public.put("target.txt", "original").await.unwrap();
        public.put("src_a.txt", "new-content").await.unwrap();
        public.put("src_b.txt", "stay-safe").await.unwrap();
        public.make_directory("out").await.unwrap();
        public
            .put("out/src_a.txt", "existing-blocker")
            .await
            .unwrap();

        fs::create_dir_all(shared_dir.0.join("folder/nested")).unwrap();
        fs::write(shared_dir.0.join("folder/a.txt"), b"hello").unwrap();

        // #21: Windows ADS, trailing dot/space, reserved device names, and control chars rejected (422)
        for bad_name in [
            "file.txt:stream",
            "evil.html.",
            "CON.txt",
            "nul",
            ".LARAVEL-STORAGE-temp",
            "bad\tname.txt",
        ] {
            app.post("/file-manager/create-file")
                .json(json!({
                    "disk": "public",
                    "path": null,
                    "name": bad_name,
                    "content": "x"
                }))
                .await
                .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        }

        // Trailing space on directory segment in HTTP path and on direct filename call
        app.post("/file-manager/create-directory")
            .json(json!({
                "disk": "public",
                "path": "dir /sub",
                "name": "child"
            }))
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        let fm_direct = laravel::resolve::<FileManager>().await.unwrap();
        assert!(matches!(
            fm_direct
                .create_file("public", None, "evil.txt ", Some("x".into()), None)
                .await,
            Err(FileManagerError::InvalidPath(_))
        ));

        // "//" optional path normalizes cleanly to root
        app.get("/file-manager/content?disk=public&path=//")
            .await
            .assert_ok();

        // #23 & #24: paste overwrite=false conflict + atomic Cut preserves ALL sources on preflight failure
        app.post("/file-manager/paste")
            .json(json!({
                "disk": "public",
                "path": "out",
                "clipboard": {
                    "disk": "public",
                    "type": "cut",
                    "directories": [],
                    "files": ["src_b.txt", "src_a.txt"]
                }
            }))
            .await
            .assert_status(StatusCode::CONFLICT);
        assert!(public.exists("src_b.txt").await.unwrap());
        assert!(public.exists("src_a.txt").await.unwrap());
        assert!(!public.exists("out/src_b.txt").await.unwrap());
        assert_eq!(
            public.get("out/src_a.txt").await.unwrap().as_ref(),
            b"existing-blocker"
        );

        // overwrite=true succeeds when explicitly requested
        app.post("/file-manager/paste")
            .json(json!({
                "disk": "public",
                "path": "out",
                "overwrite": true,
                "clipboard": {
                    "disk": "public",
                    "type": "copy",
                    "directories": [],
                    "files": ["src_a.txt"]
                }
            }))
            .await
            .assert_ok();
        assert_eq!(
            public.get("out/src_a.txt").await.unwrap().as_ref(),
            b"new-content"
        );

        // #24: Aliased local disks (and ReadThrough fallback disks) share DiskBackingIdentity and
        // block cutting a directory into itself or a descendant (both exact and case-insensitive)
        app.post("/file-manager/paste")
            .json(json!({
                "disk": "alias_b",
                "path": "folder/nested",
                "clipboard": {
                    "disk": "alias_a",
                    "type": "cut",
                    "directories": ["folder"],
                    "files": []
                }
            }))
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        app.post("/file-manager/paste")
            .json(json!({
                "disk": "alias_b",
                "path": "folder/nested",
                "clipboard": {
                    "disk": "alias_a",
                    "type": "cut",
                    "directories": ["FOLDER"],
                    "files": []
                }
            }))
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        if cfg!(any(target_os = "windows", target_os = "macos")) {
            app.post("/file-manager/paste")
                .json(json!({
                    "disk": "alias_b",
                    "path": "FOLDER/nested",
                    "clipboard": {
                        "disk": "alias_a",
                        "type": "cut",
                        "directories": ["folder"],
                        "files": []
                    }
                }))
                .await
                .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        }
        app.post("/file-manager/paste")
            .json(json!({
                "disk": "alias_a",
                "path": "folder/nested",
                "clipboard": {
                    "disk": "rt_alias",
                    "type": "cut",
                    "directories": ["folder"],
                    "files": []
                }
            }))
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        assert!(shared_dir.0.join("folder/a.txt").exists());

        // #22: Concurrent create_file mutations on same path serialize deterministically
        let fm = laravel::resolve::<FileManager>().await.unwrap();
        let (res1, res2) = tokio::join!(
            fm.create_file("public", None, "race.txt", Some("first".into()), None),
            fm.create_file("public", None, "race.txt", Some("second".into()), None),
        );
        let ok_count = [res1.is_ok(), res2.is_ok()]
            .into_iter()
            .filter(|b| *b)
            .count();
        let conflict_count = [
            matches!(res1, Err(FileManagerError::AlreadyExists(_))),
            matches!(res2, Err(FileManagerError::AlreadyExists(_))),
        ]
        .into_iter()
        .filter(|b| *b)
        .count();
        assert_eq!(ok_count, 1);
        assert_eq!(conflict_count, 1);
    })
    .await;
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

#[cfg(feature = "image")]
mod image_regressions {
    use super::*;

    #[laravel::test]
    async fn thumbnail_invalid_dimensions_and_svg_sandbox_headers() {
        // Covers #16 (thumbnails) & #27/#28 bounds
        let app = Application::configure()
            .replace_env(Env::default())
            .with_providers(|providers| {
                providers.add(FileManagerServiceProvider::new().disks(["public"]));
            })
            .create();

        app.scope(async || {
            let public = storage::fake("public").unwrap();
            public
                .put(
                    "badge.svg",
                    b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"
                        .as_slice(),
                )
                .await
                .unwrap();

            app.get("/file-manager/thumbnails?disk=public&path=badge.svg&width=0&height=80")
                .await
                .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

            app.get("/file-manager/thumbnails?disk=public&path=badge.svg&width=2048&height=80")
                .await
                .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

            let thumb = app
                .get("/file-manager/thumbnails?disk=public&path=badge.svg")
                .await;
            thumb
                .assert_ok()
                .assert_header_contains("content-security-policy", "sandbox; default-src 'none'")
                .assert_header_contains("x-content-type-options", "nosniff")
                .assert_header_contains("cache-control", "no-store");
        })
        .await;
    }
}

#[cfg(feature = "zip")]
mod zip_regressions {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipArchive, ZipWriter};

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut w = ZipWriter::new(&mut cur);
            for (name, body) in entries {
                w.start_file(*name, SimpleFileOptions::default()).unwrap();
                w.write_all(body).unwrap();
            }
            w.finish().unwrap();
        }
        cur.into_inner()
    }

    fn make_overlapping_zip() -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            let mut w = ZipWriter::new(&mut cur);
            w.start_file("a.txt", opts).unwrap();
            w.write_all(b"AAAA").unwrap();
            w.start_file("b.txt", opts).unwrap();
            w.write_all(b"BBBB").unwrap();
            w.finish().unwrap();
        }
        let mut bytes = cur.into_inner();
        let sig = [0x50u8, 0x4b, 0x01, 0x02];
        let mut positions = bytes
            .windows(4)
            .enumerate()
            .filter_map(|(idx, w)| (w == sig).then_some(idx));
        let _first_cd = positions.next().expect("first central dir header");
        let second_cd = positions.next().expect("second central dir header");
        bytes[second_cd + 42..second_cd + 46].copy_from_slice(&0u32.to_le_bytes());
        bytes
    }

    #[laravel::test]
    async fn zip_and_unzip_acl_hidden_allowlist_slugify_and_collision_guards() {
        // Covers #4, #25, #26
        let mut rules = FileManagerAclRules::new();
        rules.add_global_rule(AclRule::read_write("public", "*"));
        rules.add_global_rule(AclRule::deny("public", "docs/secret.txt"));
        rules.add_global_rule(AclRule::deny("public", "out/nested/forbidden.txt"));

        let app = Application::configure()
            .replace_env(Env::default())
            .with_env("APP_KEY", TEST_APP_KEY)
            .with_providers(|providers| {
                providers.add(
                    FileManagerServiceProvider::new()
                        .disks(["public"])
                        .hidden_files(false)
                        .slugify_names(true)
                        .allow_file_types(["txt", "zip"])
                        .max_upload_file_size_kb(1)
                        .acl(true)
                        .acl_strategy(AclStrategy::Whitelist)
                        .acl_rules(rules),
                );
            })
            .create();

        app.scope(async || {
            let public = storage::fake("public").unwrap();
            public.make_directory("docs").await.unwrap();
            public.put("docs/ok.txt", "public-text").await.unwrap();
            public.put("docs/secret.txt", "denied-text").await.unwrap();
            public.put("docs/.env", "hidden-dotfile").await.unwrap();
            public.make_directory("out").await.unwrap();

            // #25: /zip skips ACL-denied and hidden descendants inside authorized parent dir
            app.post("/file-manager/zip")
                .json(json!({
                    "disk": "public",
                    "path": null,
                    "name": "bundle.zip",
                    "elements": { "files": [], "directories": ["docs"] }
                }))
                .await
                .assert_created();
            let raw_zip = public.get("bundle.zip").await.unwrap();
            let archive = ZipArchive::new(Cursor::new(raw_zip.as_ref())).unwrap();
            let names: Vec<String> = (0..archive.len())
                .map(|i| archive.name_for_index(i).unwrap().unwrap().into_owned())
                .collect();
            assert!(names.iter().any(|n| n == "docs/ok.txt"));
            assert!(!names.iter().any(|n| n.contains("secret.txt")));
            assert!(!names.iter().any(|n| n.contains(".env")));

            // #4: /unzip rejects archive when ANY entry hits ACL-denied destination without partial writes
            public
                .put(
                    "acl_mixed.zip",
                    make_zip(&[("allowed.txt", b"ok"), ("nested/forbidden.txt", b"pwn")]),
                )
                .await
                .unwrap();
            app.post("/file-manager/unzip")
                .json(json!({ "disk": "public", "path": "acl_mixed.zip", "folder": "out" }))
                .await
                .assert_status(StatusCode::FORBIDDEN);
            assert!(!public.exists("out/allowed.txt").await.unwrap());

            // #26: missing .zip extension -> 415
            public.put("notzip.txt", b"PK\x03\x04").await.unwrap();
            app.post("/file-manager/unzip")
                .json(json!({ "disk": "public", "path": "notzip.txt", "folder": "out" }))
                .await
                .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);

            // #26: allow_file_types enforced on entries -> 415
            public
                .put(
                    "evil_entry.zip",
                    make_zip(&[("payload.html", b"<script/>")]),
                )
                .await
                .unwrap();
            app.post("/file-manager/unzip")
                .json(json!({ "disk": "public", "path": "evil_entry.zip", "folder": "out" }))
                .await
                .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            assert!(!public.exists("out/payload.html").await.unwrap());

            // #26: max_upload_file_size_kb enforced per entry -> 413
            public
                .put("huge_entry.zip", make_zip(&[("huge.txt", &[b'Z'; 2048])]))
                .await
                .unwrap();
            app.post("/file-manager/unzip")
                .json(json!({ "disk": "public", "path": "huge_entry.zip", "folder": "out" }))
                .await
                .assert_status(StatusCode::PAYLOAD_TOO_LARGE);

            // #26: colliding post-slugify entry names rejected
            public
                .put(
                    "collide.zip",
                    make_zip(&[("My File.txt", b"a"), ("my-file.txt", b"b")]),
                )
                .await
                .unwrap();
            app.post("/file-manager/unzip")
                .json(json!({ "disk": "public", "path": "collide.zip", "folder": "out" }))
                .await
                .assert_status(StatusCode::BAD_REQUEST);

            // #26: slugify_names applied cleanly on valid extraction
            public
                .put("clean.zip", make_zip(&[("My Clean Note!.txt", b"hi")]))
                .await
                .unwrap();
            app.post("/file-manager/unzip")
                .json(json!({ "disk": "public", "path": "clean.zip", "folder": "out" }))
                .await
                .assert_ok();
            assert!(public.exists("out/my-clean-note.txt").await.unwrap());

            // #30: overlapping zip entries rejected with 400 and zero extracted files
            public
                .put("overlap.zip", make_overlapping_zip())
                .await
                .unwrap();
            let overlap_res = app
                .post("/file-manager/unzip")
                .json(json!({ "disk": "public", "path": "overlap.zip", "folder": "out" }))
                .await;
            overlap_res.assert_status(StatusCode::BAD_REQUEST);
            assert!(
                overlap_res.json()["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("overlapping")
            );
            assert!(!public.exists("out/a.txt").await.unwrap());
            assert!(!public.exists("out/b.txt").await.unwrap());
        })
        .await;
    }
}

#[cfg(feature = "database")]
mod database_regressions {
    use super::*;
    use laravel::config::database::{ConnectionConfig, Database};
    use laravel::db::{self, col, values};
    use laravel_rust_filemanager::DbAclRepository;

    #[derive(Debug, laravel::db::FromRow)]
    struct ExtRow {
        extension: Option<String>,
    }

    #[laravel::test]
    async fn db_acl_precedence_metadata_upsert_case_sensitive_delete_prefix_and_dir_rename() {
        // Covers #13, #35, #36, #37
        let app = Application::configure()
            .replace_env(Env::default())
            .with_env("APP_ENV", "testing")
            .with_config(|config, _| {
                let db = config.section_mut::<Database>();
                db.default = "sqlite".into();
                let mut conn = ConnectionConfig::new("sqlite::memory:");
                conn.max_connections = 1;
                db.connections.insert("sqlite".into(), conn);
            })
            .with_providers(|providers| {
                providers.add(
                    FileManagerServiceProvider::new()
                        .disks(["public"])
                        .acl(true)
                        .acl_strategy(AclStrategy::Blacklist)
                        .with_database_acl()
                        .with_database_metadata(),
                );
            })
            .create();

        app.scope(async || {
            app.command("migrate --force").await.assert_successful();
            let public = storage::fake("public").unwrap();
            let now = laravel::now();

            // #13: Insert user rule FIRST (id=1), newer global deny SECOND (id=2)
            db::table("acl_rules")
                .insert(values! {
                    user_id: "alice",
                    disk: "public",
                    path: "docs/*",
                    access: 2i64,
                    created_at: now.clone(),
                    updated_at: now.clone(),
                })
                .await
                .unwrap();
            let null_uid: Option<String> = None;
            db::table("acl_rules")
                .insert(values! {
                    user_id: null_uid.as_deref(),
                    disk: "public",
                    path: "docs/*",
                    access: 0i64,
                    created_at: now.clone(),
                    updated_at: now,
                })
                .await
                .unwrap();

            let repo = DbAclRepository::new();
            let alice_rules = repo.rules(Some("alice")).await.unwrap();
            // Global rule (Deny) comes before User rule (ReadWrite) regardless of id order
            assert_eq!(alice_rules.len(), 2);
            assert_eq!(alice_rules[0].access, AccessLevel::Deny);
            assert_eq!(alice_rules[1].access, AccessLevel::ReadWrite);

            // #35, #36, #37: DbMetadataStore atomic upsert, exact case/wildcard delete_prefix, dir rename extension=None
            let store = DbMetadataStore::new();
            for p in [
                "docs",
                "docs/a.txt",
                "Docs/b.txt",
                "docs_extra/c.txt",
                "docs%test/d.txt",
            ] {
                let is_dir = p == "docs";
                let rec = FileMetadataRecord {
                    disk: "public".into(),
                    path: p.into(),
                    name: p.rsplit('/').next().unwrap().into(),
                    entry_type: if is_dir {
                        EntryType::Dir
                    } else {
                        EntryType::File
                    },
                    extension: if is_dir { None } else { Some("txt".into()) },
                    mime_type: None,
                    size: if is_dir { 0 } else { 10 },
                    visibility: Visibility::Public,
                };
                store.upsert(&rec).await.unwrap();
            }

            // Re-upserting existing path succeeds atomically without deleted_at collision
            store
                .upsert(&FileMetadataRecord {
                    disk: "public".into(),
                    path: "Docs/b.txt".into(),
                    name: "b.txt".into(),
                    entry_type: EntryType::File,
                    extension: Some("txt".into()),
                    mime_type: None,
                    size: 99,
                    visibility: Visibility::Public,
                })
                .await
                .unwrap();
            assert_eq!(
                store
                    .get("public", "Docs/b.txt")
                    .await
                    .unwrap()
                    .unwrap()
                    .size,
                99
            );

            // #36: delete_prefix("docs") must NOT touch "Docs/b.txt", "docs_extra/c.txt", or "docs%test/d.txt"
            store.delete_prefix("public", "docs").await.unwrap();
            assert!(store.get("public", "docs").await.unwrap().is_none());
            assert!(store.get("public", "docs/a.txt").await.unwrap().is_none());
            assert!(store.get("public", "Docs/b.txt").await.unwrap().is_some());
            assert!(
                store
                    .get("public", "docs_extra/c.txt")
                    .await
                    .unwrap()
                    .is_some()
            );
            assert!(
                store
                    .get("public", "docs%test/d.txt")
                    .await
                    .unwrap()
                    .is_some()
            );

            // #37: directory rename to dotted basename "dir.v2" preserves extension = None
            public.make_directory("dir.v1").await.unwrap();
            public.put("dir.v1/file.txt", "abc").await.unwrap();
            store
                .upsert(&FileMetadataRecord::directory("public", "dir.v1"))
                .await
                .unwrap();
            store
                .upsert(&FileMetadataRecord {
                    disk: "public".into(),
                    path: "dir.v1/file.txt".into(),
                    name: "file.txt".into(),
                    entry_type: EntryType::File,
                    extension: Some("txt".into()),
                    mime_type: None,
                    size: 3,
                    visibility: Visibility::Public,
                })
                .await
                .unwrap();

            store
                .rename("public", "dir.v1", "dir.v2", true)
                .await
                .unwrap();
            let dir_row: ExtRow = db::table("file_systems")
                .select(["extension"])
                .filter(col("disk").eq("public") & col("path").eq("dir.v2"))
                .first()
                .await
                .unwrap()
                .unwrap();
            assert!(dir_row.extension.is_none());
            assert!(
                store
                    .get("public", "dir.v2/file.txt")
                    .await
                    .unwrap()
                    .is_some()
            );
        })
        .await;
    }

    #[laravel::test]
    async fn db_acl_cache_isolates_tenant_connections_via_using_connection() {
        // Covers #14: DbAclRepository cache_scope includes active default database connection name
        let app = Application::configure()
            .replace_env(Env::default())
            .with_env("APP_ENV", "testing")
            .with_config(|config, _| {
                let db = config.section_mut::<Database>();
                db.default = "tenant_a".into();
                for conn_name in ["tenant_a", "tenant_b"] {
                    let mut conn = ConnectionConfig::new("sqlite::memory:");
                    conn.max_connections = 1;
                    db.connections.insert(conn_name.into(), conn);
                }
            })
            .create();

        app.scope(async || {
            let db_mgr = db::manager();
            for tenant in ["tenant_a", "tenant_b"] {
                db_mgr
                    .connection(tenant)
                    .unwrap()
                    .schema()
                    .create("acl_rules", |table| {
                        table.increments("id");
                        table.string("user_id").nullable();
                        table.string("disk");
                        table.string("path");
                        table.integer("access");
                        table.timestamps();
                    })
                    .await
                    .unwrap();
            }

            let now = laravel::now();
            db_mgr
                .using_connection("tenant_a", async {
                    db::table("acl_rules")
                        .insert(values! {
                            user_id: "alice",
                            disk: "public",
                            path: "*",
                            access: 2i64,
                            created_at: now.clone(),
                            updated_at: now.clone(),
                        })
                        .await
                        .unwrap();
                })
                .await;
            db_mgr
                .using_connection("tenant_b", async {
                    db::table("acl_rules")
                        .insert(values! {
                            user_id: "alice",
                            disk: "public",
                            path: "*",
                            access: 0i64,
                            created_at: now.clone(),
                            updated_at: now.clone(),
                        })
                        .await
                        .unwrap();
                })
                .await;

            let cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
                acl: true,
                acl_rules_cache_minutes: Some(5),
                ..Default::default()
            }));
            let acl_svc = AclService::new(cfg, Arc::new(DbAclRepository::new()));

            let level_a1 = db_mgr
                .using_connection("tenant_a", async {
                    acl_svc
                        .evaluator(Some("alice"))
                        .await
                        .unwrap()
                        .access_level("public", "file.txt")
                })
                .await;
            assert_eq!(level_a1, AccessLevel::ReadWrite);

            let level_b = db_mgr
                .using_connection("tenant_b", async {
                    acl_svc
                        .evaluator(Some("alice"))
                        .await
                        .unwrap()
                        .access_level("public", "file.txt")
                })
                .await;
            assert_eq!(level_b, AccessLevel::Deny);

            let level_a2 = db_mgr
                .using_connection("tenant_a", async {
                    acl_svc
                        .evaluator(Some("alice"))
                        .await
                        .unwrap()
                        .access_level("public", "file.txt")
                })
                .await;
            assert_eq!(level_a2, AccessLevel::ReadWrite);
        })
        .await;
    }
}
