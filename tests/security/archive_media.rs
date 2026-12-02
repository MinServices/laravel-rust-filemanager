//! Feature-gated image thumbnail and zip/unzip security regressions.

#[cfg(feature = "image")]
mod image_regressions {
    use laravel::config::Env;
    use laravel::http::StatusCode;
    use laravel::storage;
    use laravel::testing::prelude::*;
    use laravel_rust_filemanager::prelude::*;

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
    use std::io::{Cursor, Write};

    use super::super::common::TEST_APP_KEY;
    use laravel::config::Env;
    use laravel::http::StatusCode;
    use laravel::storage;
    use laravel::testing::prelude::*;
    use laravel_rust_filemanager::prelude::*;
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
