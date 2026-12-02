//! Domain event dispatch verification tests using `laravel::event::fake()`.

use laravel::config::Env;
use laravel::event;
use laravel::http::client::Attachment;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::events::*;
use laravel_rust_filemanager::prelude::*;

#[laravel::test]
async fn dispatches_core_and_archive_domain_events() {
    let app = Application::configure()
        .replace_env(Env::default())
        .with_providers(|providers| {
            providers.add(FileManagerServiceProvider::new().disks(["public"]));
        })
        .create();

    app.scope(async || {
        let _public = storage::fake("public").unwrap();
        let fake_guard = event::fake();

        app.get("/file-manager/initialize").await.assert_ok();
        fake_guard.assert_dispatched::<BeforeInitialization>();

        app.get("/file-manager/select-disk?disk=public")
            .await
            .assert_ok();
        fake_guard.assert_dispatched_where::<DiskSelected>(|e| e.disk == "public");

        app.post("/file-manager/create-directory")
            .json(json!({ "disk": "public", "path": null, "name": "work" }))
            .await
            .assert_created();
        fake_guard.assert_dispatched_where::<DirectoryCreating>(|e| e.name == "work");
        fake_guard.assert_dispatched_where::<DirectoryCreated>(|e| e.name == "work");

        app.post("/file-manager/create-file")
            .json(json!({ "disk": "public", "path": "work", "name": "notes.txt", "content": "hi" }))
            .await
            .assert_created();
        fake_guard.assert_dispatched_where::<FileCreating>(|e| e.name == "notes.txt");
        fake_guard.assert_dispatched_where::<FileCreated>(|e| e.name == "notes.txt");

        app.post("/file-manager/update-file")
            .attach(
                "file",
                Attachment::from_data(b"updated".to_vec(), "notes.txt"),
            )
            .form([("disk", "public"), ("path", "work")])
            .await
            .assert_ok();
        fake_guard.assert_dispatched_where::<FileUpdate>(|e| e.file == "notes.txt");

        app.post("/file-manager/upload")
            .attach("files[]", Attachment::from_data(b"u1".to_vec(), "u1.txt"))
            .form([("disk", "public"), ("path", "work"), ("overwrite", "true")])
            .await
            .assert_ok();
        fake_guard.assert_dispatched_where::<FilesUploading>(|e| e.files == vec!["u1.txt"]);
        fake_guard.assert_dispatched_where::<FilesUploaded>(|e| e.files == vec!["work/u1.txt"]);

        app.get("/file-manager/download?disk=public&path=work/notes.txt")
            .await
            .assert_ok();
        fake_guard.assert_dispatched_where::<Download>(|e| e.path == "work/notes.txt");

        app.post("/file-manager/paste")
            .json(json!({
                "disk": "public",
                "path": null,
                "clipboard": {
                    "disk": "public",
                    "type": "copy",
                    "directories": [],
                    "files": ["work/u1.txt"]
                }
            }))
            .await
            .assert_ok();
        fake_guard.assert_dispatched_where::<Paste>(|e| e.disk == "public");

        app.post("/file-manager/rename")
            .json(json!({
                "disk": "public",
                "type": "file",
                "old_path": "u1.txt",
                "new_name": "u1_renamed.txt"
            }))
            .await
            .assert_ok();
        fake_guard.assert_dispatched_where::<Rename>(|e| e.new_name == "u1_renamed.txt");

        #[cfg(feature = "zip")]
        {
            app.post("/file-manager/zip")
                .json(json!({
                    "disk": "public",
                    "path": null,
                    "name": "bundle.zip",
                    "elements": { "directories": ["work"], "files": ["u1_renamed.txt"] }
                }))
                .await
                .assert_created();
            fake_guard.assert_dispatched_where::<Zip>(|e| e.name == "bundle.zip");
            fake_guard.assert_dispatched_where::<ZipCreated>(|e| e.name == "bundle.zip");

            app.post("/file-manager/unzip")
                .json(json!({
                    "disk": "public",
                    "path": "bundle.zip",
                    "folder": "extracted"
                }))
                .await
                .assert_ok();
            fake_guard.assert_dispatched_where::<Unzip>(|e| e.path == "bundle.zip");
            fake_guard.assert_dispatched_where::<UnzipCreated>(|e| e.folder == "extracted");

            app.post("/file-manager/zip")
                .json(json!({
                    "disk": "public",
                    "path": null,
                    "name": "broken.zip",
                    "elements": { "directories": [], "files": ["does-not-exist.txt"] }
                }))
                .await
                .assert_not_found();
            fake_guard.assert_dispatched_where::<ZipFailed>(|e| e.name == "broken.zip");

            app.post("/file-manager/unzip")
                .json(json!({
                    "disk": "public",
                    "path": "missing.zip",
                    "folder": "out"
                }))
                .await
                .assert_not_found();
            fake_guard.assert_dispatched_where::<UnzipFailed>(|e| e.path == "missing.zip");
        }

        app.post("/file-manager/delete")
            .json(json!({
                "disk": "public",
                "items": [{ "path": "u1_renamed.txt", "type": "file" }]
            }))
            .await
            .assert_ok();
        fake_guard.assert_dispatched_where::<Deleting>(|e| e.items.len() == 1);
        fake_guard.assert_dispatched_where::<Deleted>(|e| e.items.len() == 1);
    })
    .await;
}
