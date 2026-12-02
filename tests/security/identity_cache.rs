//! Identity/guest ACL cache isolation, multi-provider state scoping, and cross-instance locking regressions.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::common::TEST_APP_KEY;
use async_trait::async_trait;
use laravel::config::Env;
use laravel::config::filesystems::{Filesystems, LocalDisk};
use laravel::http::StatusCode;
use laravel::storage;
use laravel::testing::prelude::*;
use laravel_rust_filemanager::prelude::*;
use laravel_rust_filemanager::{DefaultConfigRepository, NoopMetadataStore};

struct CountingAclRepo {
    calls: AtomicUsize,
    global_rules: Vec<AclRule>,
    guest_user_rules: Vec<AclRule>,
}

#[async_trait]
impl AclRepository for CountingAclRepo {
    fn repository_id(&self) -> &str {
        "counting-reg"
    }

    async fn rules(&self, user_id: Option<&str>) -> FmResult<Vec<AclRule>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut out = self.global_rules.clone();
        if user_id == Some("guest") {
            out.extend(self.guest_user_rules.clone());
        }
        Ok(out)
    }
}

#[laravel::test]
async fn identity_cache_guest_isolation_forget_and_multi_instance_isolation() {
    // Covers #12, #14, #15
    let counting = Arc::new(CountingAclRepo {
        calls: AtomicUsize::new(0),
        global_rules: vec![AclRule::deny("public", "*")],
        guest_user_rules: vec![AclRule::read("public", "*")],
    });

    let mut strict_rules = FileManagerAclRules::new();
    strict_rules.add_global_rule(AclRule::read("public", "shared/*"));

    let mut strict_rules_b = FileManagerAclRules::new();
    strict_rules_b.add_global_rule(AclRule::read("public", "secret.txt"));

    let app = Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(|cfg, _| {
            cfg.section_mut::<Filesystems>()
                .add_disk("archive", LocalDisk::new("storage/app/archive"));
        })
        .with_providers(|providers| {
            // Provider 1 (strict Whitelist mounted at /fm-strict, cached)
            providers.add(
                FileManagerServiceProvider::new()
                    .prefix("/fm-strict")
                    .disks(["public"])
                    .acl(true)
                    .acl_strategy(AclStrategy::Whitelist)
                    .acl_rules_cache_minutes(5)
                    .acl_rules(strict_rules),
            );
            // Provider 1b (distinct strict Whitelist mounted at /fm-strict-b, cached)
            providers.add(
                FileManagerServiceProvider::new()
                    .prefix("/fm-strict-b")
                    .disks(["public"])
                    .acl(true)
                    .acl_strategy(AclStrategy::Whitelist)
                    .acl_rules_cache_minutes(5)
                    .acl_rules(strict_rules_b),
            );
            // Provider 2 (open on archive disk mounted at /fm-open — overwrites singleton state)
            providers.add(
                FileManagerServiceProvider::new()
                    .prefix("/fm-open")
                    .disks(["archive"])
                    .acl(false),
            );
            // Provider 3 (cache isolation check at /fm-cached)
            providers.add(
                FileManagerServiceProvider::new()
                    .prefix("/fm-cached")
                    .disks(["public"])
                    .acl(true)
                    .acl_rules_cache_minutes(5)
                    .with_acl_repository(Arc::clone(&counting) as Arc<dyn AclRepository>)
                    .user_id_resolver(|req: &laravel::http::Request| {
                        let uid = req.header("x-user-id").map(str::to_owned);
                        Box::pin(async move { Ok(uid) })
                    }),
            );
        })
        .create();

    app.scope(async || {
        let public = storage::fake("public").unwrap();
        let archive = storage::fake("archive").unwrap();
        public.make_directory("shared").await.unwrap();
        public.put("shared/ok.txt", "ok").await.unwrap();
        public.put("secret.txt", "no").await.unwrap();
        archive.put("open.txt", "open").await.unwrap();

        // #15 & #14: Each route mount honors its own FileManagerState & ConfigAclRepository cache scope
        app.get("/fm-strict-b/download?disk=public&path=secret.txt")
            .await
            .assert_ok();
        app.get("/fm-strict/download?disk=public&path=secret.txt")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.get("/fm-strict-b/download?disk=public&path=secret.txt")
            .await
            .assert_ok();
        app.get("/fm-strict/download?disk=public&path=shared/ok.txt")
            .await
            .assert_ok();
        app.get("/fm-open/download?disk=archive&path=open.txt")
            .await
            .assert_ok();

        // #12: None vs Some("guest") cache namespaces never collide
        app.get("/fm-cached/download?disk=public&path=shared/ok.txt")
            .await
            .assert_status(StatusCode::FORBIDDEN);
        app.get("/fm-cached/download?disk=public&path=shared/ok.txt")
            .header("x-user-id", "guest")
            .await
            .assert_ok();
        assert_eq!(counting.calls.load(Ordering::SeqCst), 2);

        // Second authenticated "guest" request hits cache
        app.get("/fm-cached/download?disk=public&path=shared/ok.txt")
            .header("x-user-id", "guest")
            .await
            .assert_ok();
        assert_eq!(counting.calls.load(Ordering::SeqCst), 2);

        // #14: forget_user_cache forces fresh reload from repository
        let cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
            acl: true,
            acl_rules_cache_minutes: Some(5),
            ..Default::default()
        }));
        let direct_acl = AclService::new(cfg, Arc::clone(&counting) as Arc<dyn AclRepository>);
        let _ = direct_acl.evaluator(Some("guest")).await.unwrap();
        let before = counting.calls.load(Ordering::SeqCst);
        let _ = direct_acl.evaluator(Some("guest")).await.unwrap();
        assert_eq!(counting.calls.load(Ordering::SeqCst), before);
        direct_acl.forget_user_cache(Some("guest")).await.unwrap();
        let _ = direct_acl.evaluator(Some("guest")).await.unwrap();
        assert_eq!(counting.calls.load(Ordering::SeqCst), before + 1);

        // #22: Distinct FileManager instances share process-wide PathLockRegistry on same backing
        let lock_cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig::default()));
        let fm_a = FileManager::new(
            Arc::clone(&lock_cfg) as Arc<dyn ConfigRepository>,
            Arc::new(AclService::new(
                Arc::clone(&lock_cfg) as Arc<dyn ConfigRepository>,
                Arc::new(ConfigAclRepository::new(FileManagerAclRules::new())),
            )),
            Arc::new(NoopMetadataStore),
            BTreeMap::new(),
        );
        let fm_b = FileManager::new(
            Arc::clone(&lock_cfg) as Arc<dyn ConfigRepository>,
            Arc::new(AclService::new(
                Arc::clone(&lock_cfg) as Arc<dyn ConfigRepository>,
                Arc::new(ConfigAclRepository::new(FileManagerAclRules::new())),
            )),
            Arc::new(NoopMetadataStore),
            BTreeMap::new(),
        );
        let (r1, r2) = tokio::join!(
            fm_a.create_file("public", None, "cross_inst.txt", Some("a".into()), None),
            fm_b.create_file("public", None, "cross_inst.txt", Some("b".into()), None),
        );
        let ok = [r1.is_ok(), r2.is_ok()].into_iter().filter(|b| *b).count();
        let conflict = [
            matches!(r1, Err(FileManagerError::AlreadyExists(_))),
            matches!(r2, Err(FileManagerError::AlreadyExists(_))),
        ]
        .into_iter()
        .filter(|b| *b)
        .count();
        assert_eq!(ok, 1);
        assert_eq!(conflict, 1);
    })
    .await;
}
