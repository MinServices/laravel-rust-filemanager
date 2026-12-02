//! Active-web-extension XSS protection, preview sandbox headers, TTL caps, and fail-closed presigned upload regressions.

use std::fs;

use super::common::{TEST_APP_KEY, TempDirGuard};
use laravel::config::Env;
use laravel::config::filesystems::{Filesystems, LaravelCloudDisk, LocalDisk, ReadThroughDisk};
use laravel::http::StatusCode;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::prelude::*;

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
