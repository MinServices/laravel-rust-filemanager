use super::*;
use crate::config::{DefaultConfigRepository, FileManagerAclRules, FileManagerConfig};
use crate::types::{EntryType, Visibility};

fn make_service(strategy: &str, hide: bool, rules: FileManagerAclRules) -> AclService {
    let cfg = FileManagerConfig {
        acl: true,
        acl_strategy: strategy.to_owned(),
        acl_hide_from_fm: hide,
        ..Default::default()
    };

    AclService::new(
        Arc::new(DefaultConfigRepository::new(cfg)),
        Arc::new(ConfigAclRepository::new(rules)),
    )
}

#[tokio::test]
async fn blacklist_and_last_match_precedence() {
    let mut rules = FileManagerAclRules::new();
    rules.add_global_rule(AclRule::deny("public", "secret/*"));
    rules.add_user_rule("42", AclRule::read("public", "secret/shared/*"));

    let acl = make_service("blacklist", true, rules);

    assert_eq!(
        acl.access_level("public", "docs/a.txt", None)
            .await
            .unwrap(),
        AccessLevel::ReadWrite
    );
    assert_eq!(
        acl.access_level("public", "secret/key.txt", None)
            .await
            .unwrap(),
        AccessLevel::Deny
    );
    assert_eq!(
        acl.access_level("public", "secret/shared/doc.txt", Some("42"))
            .await
            .unwrap(),
        AccessLevel::Read
    );
}

#[tokio::test]
async fn whitelist_defaults_to_deny_and_filters_listings() {
    let mut rules = FileManagerAclRules::new();
    rules.add_user_rule("7", AclRule::read("public", "shared/*"));

    let acl = make_service("whitelist", true, rules);
    assert_eq!(
        acl.access_level("public", "other/x.txt", Some("7"))
            .await
            .unwrap(),
        AccessLevel::Deny
    );
    assert_eq!(
        acl.access_level("public", "shared/x.txt", Some("7"))
            .await
            .unwrap(),
        AccessLevel::Read
    );

    let files = vec![
        FileEntry {
            path: "other/x.txt".into(),
            dirname: "other".into(),
            basename: "x.txt".into(),
            filename: "x".into(),
            extension: Some("txt".into()),
            entry_type: EntryType::File,
            size: 10,
            timestamp: None,
            visibility: Visibility::Public,
            mime_type: None,
            acl: None,
        },
        FileEntry {
            path: "shared/x.txt".into(),
            dirname: "shared".into(),
            basename: "x.txt".into(),
            filename: "x".into(),
            extension: Some("txt".into()),
            entry_type: EntryType::File,
            size: 10,
            timestamp: None,
            visibility: Visibility::Public,
            mime_type: None,
            acl: None,
        },
    ];

    let visible = acl.filter_files("public", files, Some("7")).await.unwrap();
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].path, "shared/x.txt");
    assert_eq!(visible[0].acl, Some(AccessLevel::Read));
}

#[tokio::test]
async fn cache_keys_isolate_guest_and_repos_and_case_sensitivity_modes() {
    let mut r1 = FileManagerAclRules::new();
    r1.add_global_rule(AclRule::deny("public", "secret/*"));
    let r2 = FileManagerAclRules::new();

    let cfg_ci = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
        acl: true,
        acl_strategy: "blacklist".to_owned(),
        acl_case_insensitive: Some(true),
        ..Default::default()
    }));
    let cfg_cs = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
        acl: true,
        acl_strategy: "blacklist".to_owned(),
        acl_case_insensitive: Some(false),
        ..Default::default()
    }));

    let acl1 = AclService::new(
        Arc::clone(&cfg_ci) as Arc<dyn ConfigRepository>,
        Arc::new(ConfigAclRepository::new(r1)),
    );
    let acl2 = AclService::new(cfg_cs, Arc::new(ConfigAclRepository::new(r2)));

    assert_ne!(acl1.acl_cache_key(None), acl1.acl_cache_key(Some("guest")));
    assert_ne!(
        acl1.acl_cache_key(Some("alice")),
        acl2.acl_cache_key(Some("alice"))
    );

    assert_eq!(
        acl1.access_level("public", "SECRET/key.txt", None)
            .await
            .unwrap(),
        AccessLevel::Deny
    );
    assert!(
        acl1.evaluator(None)
            .await
            .unwrap()
            .can_access_disk("public")
    );

    let mut wildcard_deny = FileManagerAclRules::new();
    wildcard_deny.add_global_rule(AclRule::deny("public", "*"));
    let denied_acl = AclService::new(cfg_ci, Arc::new(ConfigAclRepository::new(wildcard_deny)));
    assert!(
        !denied_acl
            .evaluator(None)
            .await
            .unwrap()
            .can_access_disk("public")
    );

    let wl_cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
        acl: true,
        acl_strategy: "whitelist".to_owned(),
        ..Default::default()
    }));
    let mut shadowed_rules = FileManagerAclRules::new();
    shadowed_rules.add_global_rule(AclRule::read("*", "docs/a.txt"));
    shadowed_rules.add_global_rule(AclRule::read("*", "docs/sub/*"));
    shadowed_rules.add_global_rule(AclRule::deny("*", "docs/*"));
    let shadowed_acl = AclService::new(
        Arc::clone(&wl_cfg) as Arc<dyn ConfigRepository>,
        Arc::new(ConfigAclRepository::new(shadowed_rules)),
    );
    assert!(
        !shadowed_acl
            .evaluator(None)
            .await
            .unwrap()
            .can_access_disk("any")
    );

    let mut partial_deny_rules = FileManagerAclRules::new();
    partial_deny_rules.add_global_rule(AclRule::read("*", "docs/*"));
    partial_deny_rules.add_global_rule(AclRule::deny("*", "docs/secret.txt"));
    let partial_acl = AclService::new(
        wl_cfg,
        Arc::new(ConfigAclRepository::new(partial_deny_rules)),
    );
    assert!(
        partial_acl
            .evaluator(None)
            .await
            .unwrap()
            .can_access_disk("any")
    );
}
