//! Path edge cases, aliased backing overlap detection, paste overwrite guards, and atomic cut regressions.

use std::fs;

use super::common::{TEST_APP_KEY, TempDirGuard};
use laravel::config::Env;
use laravel::config::filesystems::{Filesystems, LaravelCloudDisk, LocalDisk, ReadThroughDisk};
use laravel::http::StatusCode;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::prelude::*;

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
