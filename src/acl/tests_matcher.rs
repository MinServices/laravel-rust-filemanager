use super::{wildcard_match, wildcard_match_case_insensitive};

#[test]
fn matches_posix_fnmatch_semantics() {
    assert!(wildcard_match("*", ""));
    assert!(wildcard_match("*", "docs/nested/report.pdf"));
    assert!(wildcard_match("docs/*", "docs/nested/report.pdf"));
    assert!(!wildcard_match("docs/*", "other/report.pdf"));
    assert!(wildcard_match("file-?.txt", "file-a.txt"));
    assert!(!wildcard_match("file-?.txt", "file-ab.txt"));
    assert!(wildcard_match("img-[0-9][0-9].png", "img-42.png"));
    assert!(!wildcard_match("img-[0-9][0-9].png", "img-a2.png"));
    assert!(wildcard_match("doc-[!0-9].txt", "doc-x.txt"));
    assert!(!wildcard_match("doc-[!0-9].txt", "doc-5.txt"));
    assert!(wildcard_match(r"literal-\*.txt", "literal-*.txt"));
    assert!(!wildcard_match(r"literal-\*.txt", "literal-abc.txt"));
}

#[test]
fn matches_case_insensitively() {
    assert!(wildcard_match_case_insensitive(
        "secret/*",
        "SECRET/Key.TXT"
    ));
    assert!(wildcard_match_case_insensitive(
        "docs/Report-[A-Z].pdf",
        "DOCS/report-x.PDF"
    ));
    assert!(wildcard_match_case_insensitive("café/*", "CAFÉ/Résumé.txt"));
    assert!(!wildcard_match_case_insensitive("secret/*", "public/a.txt"));
}

#[test]
fn worst_case_stars_finish_fast() {
    let pattern = "a*b*c*d*e*f*g*h*i*j*k*";
    let input = "a".repeat(256) + "x";
    assert!(!wildcard_match(pattern, &input));
}
