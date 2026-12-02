//! Feature-gated SQL ACL precedence, tenant connection isolation, and metadata store lifecycle regressions.

use std::sync::Arc;

use laravel::config::Env;
use laravel::config::database::{ConnectionConfig, Database};
use laravel::db::{self, col, values};
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::prelude::*;
use laravel_rust_filemanager::{DbAclRepository, DefaultConfigRepository, FileMetadataRecord};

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
