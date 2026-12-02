//! End-to-end integration tests for presigned download/upload URLs, TTL bounds,
//! active-web-extension XSS protection, local HMAC round-trip, ACL, and events.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use laravel::config::Env;
use laravel::config::filesystems::{DiskConfig, Filesystems, LocalDisk};
use laravel::event;
use laravel::http::StatusCode;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::events::{PresignedUploadUrlGenerated, PresignedUrlGenerated};
use laravel_rust_filemanager::prelude::*;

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

#[laravel::test]
async fn presigned_download_get_post_key_alias_ttl_and_xss_guard() {
    let app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["public"])
                    .presigned_default_ttl_seconds(300)
                    .presigned_max_ttl_seconds(900),
            );
        })
        .create();

    app.scope(async || {
        let public = storage::fake("public").expect("fake public disk");
        let fake_events = event::fake();

        public.make_directory("docs").await.unwrap();
        public.put("docs/report.pdf", "%PDF-1.4").await.unwrap();
        public.put("docs/index.html", "<h1>xss</h1>").await.unwrap();
        public.put("docs/logo.svg", "<svg></svg>").await.unwrap();
        public.put("docs/app.js", "alert(1)").await.unwrap();
        public.put("docs/evil.php.png", "<?php").await.unwrap();
        public.put("docs/.env", "SECRET=1").await.unwrap();

        // 1. GET with default TTL
        let get_default = app
            .get("/file-manager/presigned-url?disk=public&path=docs/report.pdf")
            .await;
        get_default.assert_ok();
        let body = get_default.json();
        assert_eq!(body["status"], "success");
        assert_eq!(body["data"]["disk"], "public");
        assert_eq!(body["data"]["path"], "docs/report.pdf");
        assert_eq!(body["data"]["method"], "GET");
        assert_eq!(body["data"]["expires_in_seconds"], 300);
        assert!(body["data"]["expires_at"].as_i64().unwrap_or_default() > 0);
        let signed_url = body["data"]["url"].as_str().unwrap_or_default();
        assert!(signed_url.contains("operation=download"));
        assert!(signed_url.contains("docs/report.pdf"));

        fake_events.assert_dispatched_where::<PresignedUrlGenerated>(|ev| {
            ev.disk == "public" && ev.path == "docs/report.pdf" && ev.expires_in_seconds == 300
        });

        // 2. GET with `key` alias and custom TTL
        let get_key = app
            .get("/file-manager/presigned-url?disk=public&key=docs/report.pdf&expires_in_seconds=600")
            .await;
        get_key.assert_ok();
        assert_eq!(get_key.json()["data"]["expires_in_seconds"], 600);

        // 3. POST with `key` alias and custom TTL
        let post_key = app
            .post("/file-manager/presigned-url")
            .json(json!({
                "disk": "public",
                "key": "docs/report.pdf",
                "expires_in_seconds": 120
            }))
            .await;
        post_key.assert_ok();
        assert_eq!(post_key.json()["data"]["expires_in_seconds"], 120);
        assert_eq!(post_key.json()["data"]["method"], "GET");

        // 4. Error & validation edge cases
        app.get("/file-manager/presigned-url?disk=public&path=docs/missing.pdf")
            .await
            .assert_not_found();

        app.get("/file-manager/presigned-url?disk=unknown&path=docs/report.pdf")
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        let zero_ttl = app
            .post("/file-manager/presigned-url")
            .json(json!({
                "disk": "public",
                "path": "docs/report.pdf",
                "expires_in_seconds": 0
            }))
            .await;
        zero_ttl.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
        assert!(zero_ttl.json()["errors"]["expires_in_seconds"].is_array());

        let excess_ttl = app
            .post("/file-manager/presigned-url")
            .json(json!({
                "disk": "public",
                "path": "docs/report.pdf",
                "expires_in_seconds": 901
            }))
            .await;
        excess_ttl.assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        app.get("/file-manager/presigned-url?disk=public&path=../etc/passwd")
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        // 5. Stored XSS active web extensions blocked (415)
        for dangerous in [
            "docs/index.html",
            "docs/logo.svg",
            "docs/app.js",
            "docs/evil.php.png",
            "docs/.env",
        ] {
            app.get(format!(
                "/file-manager/presigned-url?disk=public&path={dangerous}"
            ))
            .await
            .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
    })
    .await;

    // 6. Explicitly disabling XSS extension block allows html/svg on presigned URLs
    let permissive_app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["public"])
                    .presigned_block_active_web_extensions(false),
            );
        })
        .create();

    permissive_app
        .scope(async || {
            let public = storage::fake("public").expect("fake public disk");
            public.make_directory("docs").await.unwrap();
            public.put("docs/index.html", "<h1>ok</h1>").await.unwrap();
            public.put("docs/logo.svg", "<svg></svg>").await.unwrap();

            permissive_app
                .get("/file-manager/presigned-url?disk=public&path=docs/index.html")
                .await
                .assert_ok();
            permissive_app
                .get("/file-manager/presigned-url?disk=public&path=docs/logo.svg")
                .await
                .assert_ok();
        })
        .await;
}

#[laravel::test]
async fn presigned_upload_slugify_allowlist_overwrite_and_xss_guard() {
    let app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["public"])
                    .slugify_names(true)
                    .allow_file_types(["pdf", "png", "txt"])
                    .presigned_max_ttl_seconds(600),
            );
        })
        .create();

    app.scope(async || {
        let public = storage::fake("public").expect("fake public disk");
        let fake_events = event::fake();

        public.make_directory("docs").await.unwrap();
        public.make_directory("docs/folder.txt").await.unwrap();
        public.put("docs/existing.txt", "old").await.unwrap();

        // 1. Valid upload presign applies slugify_names and dispatches event
        let res = app
            .post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "My Report Final!.PDF"
            }))
            .await;
        res.assert_ok();
        let body = res.json();
        assert_eq!(body["data"]["disk"], "public");
        assert_eq!(body["data"]["path"], "docs/my-report-final.pdf");
        assert_eq!(body["data"]["method"], "PUT");
        assert!(body["data"]["headers"].is_object());
        assert_eq!(body["data"]["expires_in_seconds"], 300);
        let upload_url = body["data"]["url"].as_str().unwrap_or_default();
        assert!(upload_url.contains("operation=upload"));
        assert!(upload_url.contains("docs/my-report-final.pdf"));

        fake_events.assert_dispatched_where::<PresignedUploadUrlGenerated>(|ev| {
            ev.disk == "public"
                && ev.path == "docs/my-report-final.pdf"
                && ev.expires_in_seconds == 300
        });

        // 2. Disallowed extension via allow_file_types -> 415
        app.post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "notes.csv"
            }))
            .await
            .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // 3. Double active web extension -> 415 even though final extension `.png` is in allow_file_types
        app.post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "shell.php.png"
            }))
            .await
            .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // 4. Existing file with overwrite = false -> 409; overwrite = true -> 200
        app.post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "existing.txt"
            }))
            .await
            .assert_status(StatusCode::CONFLICT);

        app.post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "existing.txt",
                "overwrite": true
            }))
            .await
            .assert_ok();

        // 5. Collision with existing directory fails even when overwrite = true
        app.post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "folder.txt",
                "overwrite": true
            }))
            .await
            .assert_status(StatusCode::CONFLICT);

        // 6. Missing parent directory -> 404
        app.post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "public",
                "path": "does-not-exist",
                "name": "hello.txt"
            }))
            .await
            .assert_not_found();

        // 7. Invalid TTLs -> 422
        app.post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "fresh.txt",
                "expires_in_seconds": 0
            }))
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        app.post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "fresh.txt",
                "expires_in_seconds": 601
            }))
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    })
    .await;
}

#[laravel::test]
async fn presigned_mounted_local_disk_hmac_roundtrip() {
    let temp_dir = TempDirGuard::new("lrfm-presigned-hmac");
    let root = temp_dir.0.clone();

    let app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(move |config, _| {
            config.section_mut::<Filesystems>().disks.insert(
                "signed_local".into(),
                DiskConfig::Local(LocalDisk::new(&root).mount("/fm-signed")),
            );
        })
        .with_providers(|providers| {
            providers.add(FileManagerServiceProvider::new().disks(["signed_local"]));
        })
        .create();

    app.scope(async || {
        app.post("/file-manager/create-directory")
            .json(json!({
                "disk": "signed_local",
                "path": null,
                "name": "docs"
            }))
            .await
            .assert_created();

        let upload_res = app
            .post("/file-manager/presigned-upload-url")
            .json(json!({
                "disk": "signed_local",
                "path": "docs",
                "name": "hello.txt"
            }))
            .await;
        upload_res.assert_ok();
        let upload_url = upload_res.json()["data"]["url"]
            .as_str()
            .expect("signed upload url")
            .to_owned();
        assert!(upload_url.contains("signature="));
        assert!(upload_url.contains("operation=upload"));

        let put_res = app.put(&upload_url).body("hello presigned upload").await;
        put_res.assert_status(StatusCode::NO_CONTENT);

        // Private mounted disk denies unsigned direct GET requests
        app.get("/fm-signed/docs/hello.txt")
            .await
            .assert_not_found();

        // Signed presigned download URL serves the uploaded file
        let dl_res = app
            .get("/file-manager/presigned-url?disk=signed_local&path=docs/hello.txt")
            .await;
        dl_res.assert_ok();
        let download_url = dl_res.json()["data"]["url"]
            .as_str()
            .expect("signed download url")
            .to_owned();
        assert!(download_url.contains("signature="));
        assert!(download_url.contains("operation=download"));

        let fetched = app.get(&download_url).await;
        fetched.assert_ok();
        assert_eq!(fetched.text(), "hello presigned upload");
    })
    .await;
}

#[laravel::test]
async fn presigned_acl_enforcement() {
    let mut rules = FileManagerAclRules::new();
    rules.add_user_rule("reader", AclRule::read("public", "shared/*"));
    rules.add_user_rule("writer", AclRule::read_write("public", "shared/*"));

    let app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["public"])
                    .slugify_names(true)
                    .acl(true)
                    .acl_strategy(AclStrategy::Whitelist)
                    .acl_rules(rules)
                    .user_id_resolver(|req: &laravel::http::Request| {
                        let uid = req.header("x-user-id").map(str::to_owned);
                        Box::pin(async move { Ok(uid) })
                    }),
            );
        })
        .create();

    app.scope(async || {
        let public = storage::fake("public").expect("fake public disk");
        public.make_directory("shared").await.unwrap();
        public.put("shared/doc.pdf", "%PDF").await.unwrap();

        // Reader can generate presigned download URL, denied for presigned upload URL
        app.get("/file-manager/presigned-url?disk=public&path=shared/doc.pdf")
            .header("x-user-id", "reader")
            .await
            .assert_ok();

        app.post("/file-manager/presigned-upload-url")
            .header("x-user-id", "reader")
            .json(json!({
                "disk": "public",
                "path": "shared",
                "name": "new.pdf"
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);

        // Writer can generate presigned upload URL (ACL checks resolved slugified target)
        let writer_res = app
            .post("/file-manager/presigned-upload-url")
            .header("x-user-id", "writer")
            .json(json!({
                "disk": "public",
                "path": "shared",
                "name": "My New Doc!.PDF"
            }))
            .await;
        writer_res.assert_ok();
        assert_eq!(writer_res.json()["data"]["path"], "shared/my-new-doc.pdf");

        // Blocked user (no matching rules under Whitelist) denied for both
        app.get("/file-manager/presigned-url?disk=public&path=shared/doc.pdf")
            .header("x-user-id", "blocked")
            .await
            .assert_status(StatusCode::FORBIDDEN);

        app.post("/file-manager/presigned-upload-url")
            .header("x-user-id", "blocked")
            .json(json!({
                "disk": "public",
                "path": "shared",
                "name": "new.pdf"
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
    })
    .await;
}
