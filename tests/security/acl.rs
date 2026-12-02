//! ACL enforcement, rule normalization, hidden-file blocking, and ReadThrough case-sensitivity regressions.

use std::fs;

use super::common::{TEST_APP_KEY, TempDirGuard, header_resolver_app};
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
