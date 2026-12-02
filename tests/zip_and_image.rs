//! Feature-gated integration tests for `image` thumbnails/previews and `zip` create/extract.

#[cfg(feature = "image")]
mod image_tests {
    use std::io::Cursor;

    use image::{ImageBuffer, ImageFormat, Rgba};
    use laravel::config::Env;
    use laravel::http::StatusCode;
    use laravel::storage;
    use laravel::testing::prelude::*;
    use laravel_rust_filemanager::prelude::*;

    fn png_bytes(w: u32, h: u32) -> Vec<u8> {
        let img = ImageBuffer::from_pixel(w, h, Rgba([10u8, 180u8, 90u8, 255u8]));
        let mut out = Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut out, ImageFormat::Png)
            .unwrap();
        out.into_inner()
    }

    #[laravel::test]
    async fn thumbnails_cover_down_no_upscale_svg_fallback_and_preview() {
        let app = Application::configure()
            .replace_env(Env::default())
            .with_providers(|providers| {
                providers.add(
                    FileManagerServiceProvider::new()
                        .disks(["public"])
                        .max_image_bytes(1024 * 1024),
                );
            })
            .create();

        app.scope(async || {
            let public = storage::fake("public").unwrap();
            public.put("large.png", png_bytes(200, 100)).await.unwrap();
            public.put("small.png", png_bytes(40, 30)).await.unwrap();
            public
                .put(
                    "icon.svg",
                    b"<svg xmlns='http://www.w3.org/2000/svg'></svg>".as_slice(),
                )
                .await
                .unwrap();

            let thumb_large = app
                .get("/file-manager/thumbnails?disk=public&path=large.png")
                .await;
            thumb_large.assert_ok();
            thumb_large.assert_header("content-type", "image/png");
            thumb_large.assert_header("x-content-type-options", "nosniff");

            let svg = app
                .get("/file-manager/thumbnails?disk=public&path=icon.svg")
                .await;
            svg.assert_ok();
            svg.assert_header("content-type", "image/svg+xml");
            assert!(svg.text().contains("<svg"));

            let prev = app
                .get("/file-manager/preview?disk=public&path=large.png")
                .await;
            prev.assert_ok();
            prev.assert_header("content-type", "image/png");

            // Verify exact decoded pixel dimensions through the resolved FileManager service
            let manager = app.resolve::<FileManager>().await;

            let large_bin = manager
                .thumbnails("public", "large.png", None, None, None)
                .await
                .unwrap();
            let large_img = image::load_from_memory(&large_bin.bytes).unwrap();
            assert_eq!((large_img.width(), large_img.height()), (80, 80));

            let small_bin = manager
                .thumbnails("public", "small.png", None, None, None)
                .await
                .unwrap();
            let small_img = image::load_from_memory(&small_bin.bytes).unwrap();
            assert_eq!((small_img.width(), small_img.height()), (40, 30));

            // Exceeding max_image_bytes -> 413
            let oversized = vec![b'P'; 1024 * 1024 + 10];
            public.put("huge.png", oversized).await.unwrap();
            app.get("/file-manager/thumbnails?disk=public&path=huge.png")
                .await
                .assert_status(StatusCode::PAYLOAD_TOO_LARGE);
        })
        .await;
    }
}

#[cfg(feature = "zip")]
mod zip_tests {
    use std::io::{Cursor, Write};

    use laravel::config::Env;
    use laravel::http::StatusCode;
    use laravel::storage;
    use laravel::testing::prelude::*;
    use laravel_rust_filemanager::prelude::*;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    #[laravel::test]
    async fn zip_unzip_roundtrip_and_security_guards() {
        let app = Application::configure()
            .replace_env(Env::default())
            .with_providers(|providers| {
                providers.add(
                    FileManagerServiceProvider::new()
                        .disks(["public"])
                        .max_zip_bytes(2048),
                );
            })
            .create();

        app.scope(async || {
            let public = storage::fake("public").unwrap();
            public.make_directory("docs").await.unwrap();
            public.put("docs/a.txt", "alpha").await.unwrap();
            public.put("root.txt", "root").await.unwrap();

            let created = app
                .post("/file-manager/zip")
                .json(json!({
                    "disk": "public",
                    "path": null,
                    "name": "pack",
                    "elements": {
                        "directories": ["docs"],
                        "files": ["root.txt"]
                    }
                }))
                .await;
            created.assert_created();
            assert_eq!(created.json()["data"]["archive_path"], "pack.zip");
            assert!(public.exists("pack.zip").await.unwrap());

            let extracted = app
                .post("/file-manager/unzip")
                .json(json!({
                    "disk": "public",
                    "path": "pack.zip",
                    "folder": "restored"
                }))
                .await;
            extracted.assert_ok();
            assert_eq!(extracted.json()["data"]["extracted_files"], 2);
            assert_eq!(
                public.get("restored/docs/a.txt").await.unwrap().as_ref(),
                b"alpha"
            );
            assert_eq!(
                public.get("restored/root.txt").await.unwrap().as_ref(),
                b"root"
            );

            // Zip Slip archive rejected with 422
            let mut evil = Cursor::new(Vec::new());
            {
                let mut w = ZipWriter::new(&mut evil);
                w.start_file("../pwned.txt", SimpleFileOptions::default())
                    .unwrap();
                w.write_all(b"evil").unwrap();
                w.finish().unwrap();
            }
            public.put("evil.zip", evil.into_inner()).await.unwrap();
            app.post("/file-manager/unzip")
                .json(json!({
                    "disk": "public",
                    "path": "evil.zip",
                    "folder": "safe_out"
                }))
                .await
                .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

            // Bomb archive exceeding max_zip_bytes rejected with 400
            let mut bomb = Cursor::new(Vec::new());
            {
                let mut w = ZipWriter::new(&mut bomb);
                w.start_file("big.txt", SimpleFileOptions::default())
                    .unwrap();
                w.write_all(&vec![b'Z'; 4096]).unwrap();
                w.finish().unwrap();
            }
            public.put("bomb.zip", bomb.into_inner()).await.unwrap();
            app.post("/file-manager/unzip")
                .json(json!({
                    "disk": "public",
                    "path": "bomb.zip",
                    "folder": "bomb_out"
                }))
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        })
        .await;
    }
}
