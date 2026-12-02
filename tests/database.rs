//! Database migration, `DbAclRepository`, and `DbMetadataStore` integration tests.
#![cfg(feature = "database")]

use laravel::config::Env;
use laravel::config::database::{ConnectionConfig, Database};
use laravel::db::{self, col, values};
use laravel::http::StatusCode;
use laravel::http::client::Attachment;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::prelude::*;

fn build_db_app() -> Application {
    Application::configure()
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
                    .acl_strategy(AclStrategy::Whitelist)
                    .acl_hide_from_fm(true)
                    .with_database_acl()
                    .with_database_metadata()
                    .user_id_resolver(|req: &laravel::http::Request| {
                        let uid = req.header("x-user-id").map(str::to_owned);
                        Box::pin(async move { Ok(uid) })
                    }),
            );
        })
        .create()
}

#[laravel::test]
async fn database_migrations_acl_repository_and_metadata_store_lifecycle() {
    let app = build_db_app();

    app.scope(async || {
        app.command("migrate --force").await.assert_successful();
        let _public = storage::fake("public").unwrap();

        // Seed acl_rules rows through parameterized query builder
        let now = laravel::now().to_string();
        let null_uid: Option<String> = None;
        db::table("acl_rules")
            .insert(values! {
                user_id: null_uid.as_deref(),
                disk: "public",
                path: "",
                access: 1i64,
                created_at: now.as_str(),
                updated_at: now.as_str(),
            })
            .await
            .unwrap();

        db::table("acl_rules")
            .insert(values! {
                user_id: "alice",
                disk: "public",
                path: "workspace*",
                access: 2i64,
                created_at: now.as_str(),
                updated_at: now.as_str(),
            })
            .await
            .unwrap();

        // Guest has only root read; cannot create directory
        app.post("/file-manager/create-directory")
            .json(json!({ "disk": "public", "path": null, "name": "workspace" }))
            .await
            .assert_status(StatusCode::FORBIDDEN);

        // Alice can create workspace directory, upload file, rename file, and delete it
        app.post("/file-manager/create-directory")
            .header("x-user-id", "alice")
            .json(json!({ "disk": "public", "path": null, "name": "workspace" }))
            .await
            .assert_created();

        app.post("/file-manager/upload")
            .header("x-user-id", "alice")
            .attach(
                "files[]",
                Attachment::from_data(b"hello db".to_vec(), "doc.txt"),
            )
            .form([("disk", "public"), ("path", "workspace")])
            .await
            .assert_ok();

        let count = db::table("file_systems")
            .filter(col("disk").eq("public") & col("path").eq("workspace/doc.txt"))
            .count()
            .await
            .unwrap();
        assert_eq!(count, 1);

        app.post("/file-manager/rename")
            .header("x-user-id", "alice")
            .json(json!({
                "disk": "public",
                "type": "file",
                "old_path": "workspace/doc.txt",
                "new_name": "renamed.txt"
            }))
            .await
            .assert_ok();

        let old_count = db::table("file_systems")
            .filter(col("disk").eq("public") & col("path").eq("workspace/doc.txt"))
            .count()
            .await
            .unwrap();
        let new_count = db::table("file_systems")
            .filter(col("disk").eq("public") & col("path").eq("workspace/renamed.txt"))
            .count()
            .await
            .unwrap();
        assert_eq!(old_count, 0);
        assert_eq!(new_count, 1);

        app.post("/file-manager/delete")
            .header("x-user-id", "alice")
            .json(json!({
                "disk": "public",
                "items": [{ "path": "workspace", "type": "dir" }]
            }))
            .await
            .assert_ok();

        let remaining = db::table("file_systems")
            .filter(col("disk").eq("public"))
            .count()
            .await
            .unwrap();
        assert_eq!(remaining, 0);
    })
    .await;
}
