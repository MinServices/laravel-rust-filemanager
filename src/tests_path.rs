use super::*;

#[test]
fn normalizes_and_rejects_traversal() {
    assert_eq!(normalize_path("").unwrap(), "");
    assert_eq!(normalize_path("/docs/sub/").unwrap(), "docs/sub");
    assert!(normalize_path("../secret.txt").is_err());
    assert!(normalize_path("docs/../../secret").is_err());
    assert!(normalize_path("docs\\secret").is_err());
    assert!(normalize_path("docs/\0bad").is_err());
    assert!(normalize_path("docs/.laravel-storage-tmp").is_err());
    assert!(normalize_path("docs/.LARAVEL-STORAGE-TMP").is_err());
    assert!(normalize_path("docs//file").is_err());
    assert!(normalize_path("docs/file.txt:zone").is_err());
    assert!(normalize_path("docs/file.").is_err());
    assert!(normalize_path("docs/file ").is_err());
    assert!(normalize_path("docs/CON.txt").is_err());
    assert!(normalize_path("docs/nul").is_err());
    assert!(normalize_path("docs/LPT1.html").is_err());
    assert!(normalize_optional_path(Some("//")).unwrap().is_none());
    assert!(normalize_optional_path(Some("\t\n")).is_err());
    assert!(is_same_or_descendant_ci("DOCS/Sub", "docs"));
    assert_eq!(slugify_filename("CON!.txt").unwrap(), "file.txt");
}

#[test]
fn path_helpers_work_as_expected() {
    assert_eq!(
        new_path(Some("docs"), "readme.md").unwrap(),
        "docs/readme.md"
    );
    assert_eq!(new_path(None, "readme.md").unwrap(), "readme.md");
    assert_eq!(rename_path("docs/a.txt", "b.txt").unwrap(), "docs/b.txt");
    assert_eq!(rename_path("root_dir", "renamed").unwrap(), "renamed");
    assert_eq!(
        transform_path("src/sub/file.txt", Some("src"), Some("dst")).unwrap(),
        "dst/sub/file.txt"
    );
    assert!(is_hidden(".env"));
    assert!(is_hidden("a/.git/config"));
    assert!(!is_hidden("docs/readme.md"));
    assert!(is_same_or_descendant("docs/a/b", "docs"));
    assert!(is_same_or_descendant("docs", "docs"));
    assert!(!is_same_or_descendant("docs2/a", "docs"));
    assert_eq!(
        slugify_filename("My Report Final!.PDF").unwrap(),
        "my-report-final.pdf"
    );
}

#[test]
fn blocks_active_web_extensions_for_presigned_urls() {
    let blocked = [
        "index.html",
        "docs/PAGE.HTM",
        "images/logo.svg",
        "nested/app.JS",
        "evil.html.txt",
        "shell.php.png",
        "docs/.env",
        ".env.local",
        ".htaccess",
        "scripts/run.ps1",
        ".hidden.html",
        "legacy/view.hxt",
        "legacy/doc.xht",
        "schema/rules.dtd",
        "web.config",
        "scripts/mod.ecma",
        "app/launcher.hta",
        "pkg/module.wasm",
        "feed.rss",
        "ui/dialog.xaml",
        "evil.hxt.txt",
        "payload.dtd.png",
    ];
    for candidate in blocked {
        assert!(
            is_active_web_extension(candidate),
            "expected `{candidate}` to be flagged as active web/executable extension"
        );
        assert!(
            matches!(
                ensure_safe_presign_extension(candidate),
                Err(FileManagerError::UnsupportedMediaType(_))
            ),
            "expected `{candidate}` to fail with UnsupportedMediaType"
        );
    }

    let allowed = [
        "report.pdf",
        "photos/avatar.png",
        "archive.tar.gz",
        "report.final.v2.docx",
        "README",
        "html",
        ".gitignore",
        "xml_export.csv",
    ];
    for candidate in allowed {
        assert!(
            !is_active_web_extension(candidate),
            "expected `{candidate}` to be allowed"
        );
        assert!(
            ensure_safe_presign_extension(candidate).is_ok(),
            "expected `{candidate}` to pass presign extension check"
        );
    }
}
