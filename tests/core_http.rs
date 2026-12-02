//! End-to-end HTTP integration tests for core file manager endpoints.

use laravel::config::Env;
use laravel::config::filesystems::{DiskConfig, Filesystems, LocalDisk};
use laravel::http::StatusCode;
use laravel::http::client::Attachment;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::prelude::*;

fn build_app(provider: FileManagerServiceProvider) -> Application {
    Application::configure()
        .replace_env(Env::default())
        .with_config(|config, _| {
            config.section_mut::<Filesystems>().disks.insert(
                "archive".into(),
                DiskConfig::Local(LocalDisk::new("storage/app/archive")),
            );
        })
        .with_providers(|providers| {
            providers.add(provider);
        })
        .create()
}

#[laravel::test]
async fn core_lifecycle_directory_file_upload_stream_rename_paste_delete() {
    let app = build_app(
        FileManagerServiceProvider::new()
            .disks(["public", "archive"])
            .left_pane("public", Some("docs".to_owned()))
            .right_pane("archive", None)
            .windows_config(3),
    );

    app.scope(async || {
        let public = storage::fake("public").expect("fake public disk");
        let archive = storage::fake("archive").expect("fake archive disk");

        // 1. initialize & select-disk
        let init = app.get("/file-manager/initialize").await;
        init.assert_ok();
        let init_json = init.json();
        assert_eq!(init_json["status"], "success");
        assert_eq!(init_json["data"]["windows_config"], 3);
        assert_eq!(init_json["data"]["left_disk"], "public");
        assert_eq!(init_json["data"]["right_disk"], "archive");

        let sel = app.get("/file-manager/select-disk?disk=archive").await;
        sel.assert_ok();
        assert_eq!(sel.json()["data"]["disk"], "archive");

        app.get("/file-manager/select-disk?disk=missing_disk")
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        // 2. create-directory & directory-exists (GET + POST, plus root "")
        let mk = app
            .post("/file-manager/create-directory")
            .json(json!({ "disk": "public", "path": null, "name": "docs" }))
            .await;
        mk.assert_created();
        assert_eq!(mk.json()["code"], "directory_created");
        assert_eq!(mk.json()["data"]["directory"]["path"], "docs");

        app.post("/file-manager/create-directory")
            .json(json!({ "disk": "public", "path": null, "name": "docs" }))
            .await
            .assert_status(StatusCode::CONFLICT);

        app.post("/file-manager/create-directory")
            .json(json!({ "disk": "public", "path": "docs", "name": "nested" }))
            .await
            .assert_created();

        let exists_get = app
            .get("/file-manager/directory-exists?disk=public&path=docs/nested")
            .await;
        exists_get.assert_ok();
        assert_eq!(exists_get.json()["data"]["exists"], true);

        let exists_post = app
            .post("/file-manager/directory-exists")
            .json(json!({ "disk": "public", "path": "" }))
            .await;
        exists_post.assert_ok();
        assert_eq!(exists_post.json()["data"]["exists"], true);

        let missing_dir = app
            .get("/file-manager/directory-exists?disk=public&path=nope")
            .await;
        missing_dir.assert_ok();
        assert_eq!(missing_dir.json()["data"]["exists"], false);

        // 3. create-file, info (GET + POST), update-file, url, download, stream-file (including 206)
        let created_file = app
            .post("/file-manager/create-file")
            .json(json!({
                "disk": "public",
                "path": "docs",
                "name": "readme.txt",
                "content": "0123456789ABCDEF"
            }))
            .await;
        created_file.assert_created();
        assert_eq!(created_file.json()["data"]["path"], "docs/readme.txt");

        let info_get = app
            .get("/file-manager/info?disk=public&path=docs/readme.txt")
            .await;
        info_get.assert_ok();
        assert_eq!(info_get.json()["data"]["entry_type"], "file");
        assert_eq!(info_get.json()["data"]["size"], 16);

        let info_post = app
            .post("/file-manager/info")
            .json(json!({ "disk": "public", "path": "docs/nested" }))
            .await;
        info_post.assert_ok();
        assert_eq!(info_post.json()["data"]["entry_type"], "dir");

        let updated = app
            .post("/file-manager/update-file")
            .attach(
                "file",
                Attachment::from_data(b"hello-world-stream".to_vec(), "readme.txt"),
            )
            .form([("disk", "public"), ("path", "docs")])
            .await;
        updated.assert_ok();
        assert_eq!(updated.json()["code"], "file_updated");

        let url_res = app
            .get("/file-manager/url?disk=public&path=docs/readme.txt")
            .await;
        url_res.assert_ok();
        assert!(
            url_res.json()["data"]["url"]
                .as_str()
                .is_some_and(|u| u.contains("readme.txt"))
        );

        let dl = app
            .get("/file-manager/download?disk=public&path=docs/readme.txt")
            .await;
        dl.assert_ok().assert_download("readme.txt");
        assert_eq!(dl.text(), "hello-world-stream");

        let range = app
            .get("/file-manager/stream-file?disk=public&path=docs/readme.txt")
            .header("range", "bytes=0-4")
            .await;
        range.assert_status(StatusCode::PARTIAL_CONTENT);
        range.assert_header_contains("content-range", "bytes 0-4/");
        assert_eq!(range.text(), "hello");

        // 4. upload multi-file, overwrite=false warning, overwrite=true success
        let up = app
            .post("/file-manager/upload")
            .attach(
                "files[]",
                Attachment::from_data(b"alpha".to_vec(), "alpha.txt"),
            )
            .attach("files[]", Attachment::from_data(b"beta".to_vec(), "beta.txt"))
            .form([("disk", "public"), ("path", "docs"), ("overwrite", "false")])
            .await;
        up.assert_ok();
        assert_eq!(up.json()["status"], "success");
        assert_eq!(up.json()["data"]["skipped_count"], 0);

        let dup = app
            .post("/file-manager/upload")
            .attach("files", Attachment::from_data(b"alpha-new".to_vec(), "alpha.txt"))
            .form([("disk", "public"), ("path", "docs"), ("overwrite", "false")])
            .await;
        dup.assert_ok();
        assert_eq!(dup.json()["status"], "warning");
        assert_eq!(dup.json()["data"]["skipped_count"], 1);
        assert_eq!(public.get("docs/alpha.txt").await.unwrap().as_ref(), b"alpha");

        let ov = app
            .post("/file-manager/upload")
            .attach("files", Attachment::from_data(b"alpha-new".to_vec(), "alpha.txt"))
            .form([("disk", "public"), ("path", "docs"), ("overwrite", "true")])
            .await;
        ov.assert_ok();
        assert_eq!(ov.json()["status"], "success");
        assert_eq!(public.get("docs/alpha.txt").await.unwrap().as_ref(), b"alpha-new");

        // 5. content & tree listings
        let tree = app.get("/file-manager/tree?disk=public").await;
        tree.assert_ok();
        assert_eq!(tree.json()["data"]["directories"][0]["path"], "docs");
        assert_eq!(
            tree.json()["data"]["directories"][0]["props"]["has_subdirectories"],
            true
        );

        let listing = app.get("/file-manager/content?disk=public&path=docs").await;
        listing.assert_ok();
        assert_eq!(listing.json()["data"]["files"].as_array().unwrap().len(), 3);

        // 6. rename file AND directory (recursive!)
        app.post("/file-manager/create-file")
            .json(json!({ "disk": "public", "path": "docs/nested", "name": "inner.txt", "content": "inside" }))
            .await
            .assert_created();

        let ren_file = app
            .post("/file-manager/rename")
            .json(json!({
                "disk": "public",
                "type": "file",
                "old_path": "docs/beta.txt",
                "new_name": "beta_renamed.txt"
            }))
            .await;
        ren_file.assert_ok();
        assert_eq!(ren_file.json()["data"]["new_path"], "docs/beta_renamed.txt");
        assert!(!public.exists("docs/beta.txt").await.unwrap());
        assert!(public.exists("docs/beta_renamed.txt").await.unwrap());

        let ren_dir = app
            .post("/file-manager/rename")
            .json(json!({
                "disk": "public",
                "type": "dir",
                "old_path": "docs/nested",
                "new_name": "nested_renamed"
            }))
            .await;
        ren_dir.assert_ok();
        assert!(!public.directory_exists("docs/nested").await.unwrap());
        assert!(public.exists("docs/nested_renamed/inner.txt").await.unwrap());

        // 7. cross-disk paste (copy & cut for files and directories) + self-descendant guard
        let cp = app
            .post("/file-manager/paste")
            .json(json!({
                "disk": "archive",
                "path": null,
                "clipboard": {
                    "disk": "public",
                    "type": "copy",
                    "directories": ["docs/nested_renamed"],
                    "files": ["docs/alpha.txt"]
                }
            }))
            .await;
        cp.assert_ok();
        assert!(archive.exists("alpha.txt").await.unwrap());
        assert!(archive.exists("nested_renamed/inner.txt").await.unwrap());
        assert!(public.exists("docs/alpha.txt").await.unwrap());

        app.post("/file-manager/paste")
            .json(json!({
                "disk": "public",
                "path": "docs/nested_renamed",
                "clipboard": {
                    "disk": "public",
                    "type": "cut",
                    "directories": ["docs"],
                    "files": []
                }
            }))
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        // 8. delete file + recursive directory
        let del = app
            .post("/file-manager/delete")
            .json(json!({
                "disk": "public",
                "items": [
                    { "path": "docs/alpha.txt", "type": "file" },
                    { "path": "docs/nested_renamed", "type": "dir" }
                ]
            }))
            .await;
        del.assert_ok();
        assert!(!public.exists("docs/alpha.txt").await.unwrap());
        assert!(!public.directory_exists("docs/nested_renamed").await.unwrap());
    })
    .await;
}

#[laravel::test]
async fn upload_constraints_slugify_hidden_files_and_path_traversal() {
    let app = build_app(
        FileManagerServiceProvider::new()
            .disks(["public"])
            .hidden_files(false)
            .slugify_names(true)
            .allow_file_types(["png", "txt"])
            .max_upload_file_size_kb(1),
    );

    app.scope(async || {
        let public = storage::fake("public").expect("fake public disk");
        public.put(".env", "SECRET=1").await.unwrap();
        public.make_directory(".git").await.unwrap();
        public.put("visible.txt", "ok").await.unwrap();

        // Hidden files excluded when hidden_files=false
        let content = app.get("/file-manager/content?disk=public").await;
        content.assert_ok();
        let files = content.json()["data"]["files"].as_array().unwrap().clone();
        let dirs = content.json()["data"]["directories"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["basename"], "visible.txt");
        assert!(dirs.is_empty());

        // Disallowed media type -> 415
        app.post("/file-manager/upload")
            .attach(
                "files[]",
                Attachment::from_data(b"<html>".to_vec(), "evil.html"),
            )
            .form([("disk", "public")])
            .await
            .assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);

        // Oversized file -> 413
        app.post("/file-manager/upload")
            .attach(
                "files[]",
                Attachment::from_data(vec![b'x'; 2048], "large.txt"),
            )
            .form([("disk", "public")])
            .await
            .assert_status(StatusCode::PAYLOAD_TOO_LARGE);

        // Slugified upload
        let up = app
            .post("/file-manager/upload")
            .attach(
                "files[]",
                Attachment::from_data(b"ok".to_vec(), "My Cool Notes!.txt"),
            )
            .form([("disk", "public")])
            .await;
        up.assert_ok();
        assert!(public.exists("my-cool-notes.txt").await.unwrap());

        // Traversal & backslash & internal storage prefix -> 422
        for bad in [
            "../secret.txt",
            "docs/../../etc/passwd",
            r"bad\path",
            ".laravel-storage-tmp",
        ] {
            let res = app
                .post("/file-manager/create-file")
                .json(json!({ "disk": "public", "name": bad }))
                .await;
            res.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(res.json()["status"], "error");
            assert_eq!(res.json()["code"], "invalid_path");
        }
    })
    .await;
}

#[laravel::test]
async fn env_section_configuration_and_api_route_group() {
    let mut env = Env::default();
    env.set(vec![
        ("FM_ROUTE_PREFIX".to_owned(), "/custom-fm".to_owned()),
        ("FM_DISK_LIST".to_owned(), "public,archive".to_owned()),
    ]);

    let app = Application::configure()
        .replace_env(env)
        .with_config(|config, _| {
            config.section_mut::<Filesystems>().disks.insert(
                "archive".into(),
                DiskConfig::Local(LocalDisk::new("storage/app/archive")),
            );
        })
        .with_providers(|providers| {
            providers.add(FileManagerServiceProvider::new().route_group(RouteGroup::Api));
        })
        .create();

    app.scope(async || {
        let _public = storage::fake("public").unwrap();
        let _archive = storage::fake("archive").unwrap();

        // Mounted at /api/custom-fm/* when RouteGroup::Api is active
        let res = app.get("/api/custom-fm/initialize").await;
        res.assert_ok();
        let disks = res.json()["data"]["disks"].as_array().unwrap().clone();
        assert_eq!(disks.len(), 2);
    })
    .await;
}
