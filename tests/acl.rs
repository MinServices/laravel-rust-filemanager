//! ACL middleware, strategy precedence, user identity resolvers, hide-from-FM, and cache tests.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use laravel::auth::{Authenticatable, UserProvider};
use laravel::config::Env;
use laravel::hash::PasswordHash;
use laravel::http::StatusCode;
use laravel::http::client::Attachment;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::prelude::*;

#[derive(Debug, Clone)]
struct TestUser {
    id: u64,
}

impl Authenticatable for TestUser {
    type Id = u64;

    fn auth_id(&self) -> Self::Id {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

#[derive(Default, Clone)]
struct TestUsers;

impl UserProvider for TestUsers {
    type User = TestUser;

    async fn find(&self, id: &u64) -> laravel::Result<Option<Self::User>> {
        Ok(Some(TestUser { id: *id }))
    }

    async fn find_for_login(&self, _login: &str) -> laravel::Result<Option<Self::User>> {
        Ok(None)
    }

    async fn update_password(
        &self,
        _user: &Self::User,
        _password: &PasswordHash,
    ) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _user: &Self::User, _token: &str) -> laravel::Result<()> {
        Ok(())
    }
}

struct CountingAclRepo {
    calls: AtomicUsize,
    rules: Vec<AclRule>,
}

#[async_trait]
impl AclRepository for CountingAclRepo {
    fn repository_id(&self) -> &str {
        "counting"
    }

    async fn rules(&self, _user_id: Option<&str>) -> FmResult<Vec<AclRule>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.rules.clone())
    }
}

#[laravel::test]
async fn whitelist_acl_with_authenticatable_user_and_hide_from_fm() {
    let mut rules = FileManagerAclRules::new();
    rules.add_global_rule(AclRule::read("public", ""));
    rules.add_global_rule(AclRule::read("public", "shared"));
    rules.add_global_rule(AclRule::read("public", "shared/*"));
    rules.add_user_rule("1", AclRule::read_write("public", "workspace/*"));
    rules.add_user_rule("1", AclRule::read_write("public", "workspace"));

    let app = Application::configure()
        .replace_env(Env::default())
        .with_env(
            "APP_KEY",
            "base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
        )
        .with_services(|app| {
            app.instance(TestUsers);
        })
        .with_auth(|auth, _| {
            auth.session::<TestUsers>();
        })
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .route_group(RouteGroup::Web)
                    .disks(["public"])
                    .acl(true)
                    .acl_strategy(AclStrategy::Whitelist)
                    .acl_hide_from_fm(true)
                    .acl_rules(rules)
                    .user_id_from::<TestUser>(),
            );
        })
        .create();

    app.scope(async || {
        let public = storage::fake("public").unwrap();
        public.make_directory("shared").await.unwrap();
        public.make_directory("workspace").await.unwrap();
        public.make_directory("workspace/sub").await.unwrap();
        public.make_directory("secret").await.unwrap();
        public.put("shared/guide.txt", "read-only").await.unwrap();
        public.put("secret/keys.txt", "hidden").await.unwrap();

        // Guest sees only "shared"; "secret" and "workspace" are hidden
        let guest_list = app.get("/file-manager/content?disk=public").await;
        guest_list.assert_ok();
        let guest_dirs = guest_list.json()["data"]["directories"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(guest_dirs.len(), 1);
        assert_eq!(guest_dirs[0]["basename"], "shared");

        // Guest cannot read secret or upload to shared/workspace
        let denied = app
            .get("/file-manager/download?disk=public&path=secret/keys.txt")
            .await;
        denied.assert_status(StatusCode::FORBIDDEN);
        assert_eq!(denied.json()["code"], "forbidden");

        app.post("/file-manager/create-file")
            .json(json!({ "disk": "public", "path": "shared", "name": "hack.txt" }))
            .await
            .assert_status(StatusCode::FORBIDDEN);

        // User 1 sees "shared" (acl=1) and "workspace" (acl=2), not "secret"
        let user1 = TestUser { id: 1 };
        let u1_list = app
            .get("/file-manager/content?disk=public")
            .acting_as(&user1)
            .await;
        u1_list.assert_ok();
        let u1_dirs = u1_list.json()["data"]["directories"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(u1_dirs.len(), 2);

        // User 1 can upload into workspace (through FileManagerAcl loading multipart!)
        let up = app
            .post("/file-manager/upload")
            .acting_as(&user1)
            .attach(
                "files[]",
                Attachment::from_data(b"note".to_vec(), "note.txt"),
            )
            .form([("disk", "public"), ("path", "workspace")])
            .await;
        up.assert_ok();
        assert!(public.exists("workspace/note.txt").await.unwrap());

        // User 2 cannot access workspace
        let user2 = TestUser { id: 2 };
        app.get("/file-manager/content?disk=public&path=workspace")
            .acting_as(&user2)
            .await
            .assert_status(StatusCode::FORBIDDEN);

        // Copy from read-only shared -> writable workspace succeeds for User 1; cut fails (requires write on src)
        app.post("/file-manager/paste")
            .acting_as(&user1)
            .json(json!({
                "disk": "public",
                "path": "workspace",
                "clipboard": {
                    "disk": "public",
                    "type": "copy",
                    "directories": [],
                    "files": ["shared/guide.txt"]
                }
            }))
            .await
            .assert_ok();
        assert!(public.exists("workspace/guide.txt").await.unwrap());

        app.post("/file-manager/paste")
            .acting_as(&user1)
            .json(json!({
                "disk": "public",
                "path": "workspace",
                "clipboard": {
                    "disk": "public",
                    "type": "cut",
                    "directories": [],
                    "files": ["shared/guide.txt"]
                }
            }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
    })
    .await;
}

#[laravel::test]
async fn custom_header_resolver_and_acl_rules_cache() {
    let repo = Arc::new(CountingAclRepo {
        calls: AtomicUsize::new(0),
        rules: vec![
            AclRule::deny("public", "locked/*"),
            AclRule::read("public", "locked/public_doc.txt"),
        ],
    });

    let app = Application::configure()
        .replace_env(Env::default())
        .with_providers(|providers| {
            providers.add(
                FileManagerServiceProvider::new()
                    .disks(["public"])
                    .acl(true)
                    .acl_strategy(AclStrategy::Blacklist)
                    .acl_rules_cache_minutes(5)
                    .with_acl_repository(Arc::clone(&repo) as Arc<dyn AclRepository>)
                    .user_id_resolver(|req: &laravel::http::Request| {
                        let header = req.header("x-user-id").map(str::to_owned);
                        Box::pin(async move { Ok(header) })
                    }),
            );
        })
        .create();

    app.scope(async || {
        let public = storage::fake("public").unwrap();
        public.make_directory("locked").await.unwrap();
        public.put("locked/secret.txt", "no").await.unwrap();
        public.put("locked/public_doc.txt", "yes").await.unwrap();

        // First and second requests for same user hit cache after first repo load
        app.get("/file-manager/download?disk=public&path=locked/public_doc.txt")
            .header("x-user-id", "alice")
            .await
            .assert_ok();

        app.get("/file-manager/download?disk=public&path=locked/secret.txt")
            .header("x-user-id", "alice")
            .await
            .assert_status(StatusCode::FORBIDDEN);

        app.get("/file-manager/download?disk=public&path=locked/public_doc.txt")
            .header("x-user-id", "alice")
            .await
            .assert_ok();

        assert_eq!(repo.calls.load(Ordering::SeqCst), 1);
    })
    .await;
}
