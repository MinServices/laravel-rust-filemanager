//! Strict relative path normalization and safety checks (ADR-008).

use laravel::str::Str;

use crate::error::{FileManagerError, FmResult};

const RESERVED_PREFIX: &str = ".laravel-storage-";

/// Normalizes an optional relative path (`None` or empty/whitespace/slash-only returns `Ok(None)`).
pub fn normalize_optional_path(input: Option<&str>) -> FmResult<Option<String>> {
    match input {
        None => Ok(None),
        Some(raw) => {
            if raw.contains('\0') || raw.chars().any(char::is_control) {
                return Err(FileManagerError::InvalidPath(
                    "path contains control or NUL characters".to_owned(),
                ));
            }
            if raw.trim().is_empty() {
                return Ok(None);
            }
            let normalized = normalize_path(raw)?;
            if normalized.is_empty() {
                Ok(None)
            } else {
                Ok(Some(normalized))
            }
        }
    }
}

/// Normalizes a relative storage path, rejecting traversal, backslashes, control characters,
/// empty segments, and `laravel-rust` internal sidecar names.
pub fn normalize_path(raw: &str) -> FmResult<String> {
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(FileManagerError::InvalidPath(
            "path contains control or NUL characters".to_owned(),
        ));
    }

    if raw.contains('\\') {
        return Err(FileManagerError::InvalidPath(
            "backslashes are not permitted in paths".to_owned(),
        ));
    }

    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }

    let mut normalized = Vec::new();
    for segment in trimmed.split('/') {
        validate_segment(segment)?;
        normalized.push(segment);
    }

    Ok(normalized.join("/"))
}

/// Validates and normalizes a non-empty relative path (rejects disk root `""`).
pub fn normalize_non_empty_path(raw: &str) -> FmResult<String> {
    let normalized = normalize_path(raw)?;
    if normalized.is_empty() {
        return Err(FileManagerError::InvalidPath(
            "path must not point to disk root".to_owned(),
        ));
    }
    Ok(normalized)
}

/// Validates a single filename or directory name without path separators.
pub fn sanitize_filename(raw: &str) -> FmResult<String> {
    if raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(FileManagerError::InvalidPath(
            "filename contains control or NUL characters".to_owned(),
        ));
    }

    if raw.is_empty() || raw.contains('/') || raw.contains('\\') {
        return Err(FileManagerError::InvalidPath(format!(
            "invalid filename `{raw}`"
        )));
    }

    validate_segment(raw)?;
    Ok(raw.to_owned())
}

const RESERVED_WINDOWS_DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_reserved_windows_name(segment: &str) -> bool {
    let base = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end()
        .to_ascii_lowercase();
    RESERVED_WINDOWS_DEVICE_NAMES.contains(&base.as_str())
}

fn validate_segment(segment: &str) -> FmResult<()> {
    if segment.is_empty() || segment == "." || segment == ".." {
        return Err(FileManagerError::InvalidPath(format!(
            "invalid path segment `{segment}`"
        )));
    }
    if segment.contains(':') {
        return Err(FileManagerError::InvalidPath(format!(
            "colons are not permitted in path segment `{segment}`"
        )));
    }
    if segment.ends_with('.') || segment.ends_with(' ') {
        return Err(FileManagerError::InvalidPath(format!(
            "trailing dots and spaces are not permitted in `{segment}`"
        )));
    }
    if segment.to_ascii_lowercase().starts_with(RESERVED_PREFIX) {
        return Err(FileManagerError::InvalidPath(format!(
            "reserved prefix `{RESERVED_PREFIX}` in `{segment}`"
        )));
    }
    if is_reserved_windows_name(segment) {
        return Err(FileManagerError::InvalidPath(format!(
            "reserved device name in `{segment}`"
        )));
    }
    Ok(())
}

/// Joins an optional parent directory path and validated filename/child name.
pub fn new_path(parent: Option<&str>, name: &str) -> FmResult<String> {
    let parent = normalize_optional_path(parent)?.unwrap_or_default();
    let name = sanitize_filename(name)?;
    if parent.is_empty() {
        Ok(name)
    } else {
        Ok(format!("{parent}/{name}"))
    }
}

/// Replaces the final path segment of `old_path` with `new_name`.
pub fn rename_path(old_path: &str, new_name: &str) -> FmResult<String> {
    let normalized = normalize_non_empty_path(old_path)?;
    let new_name = sanitize_filename(new_name)?;
    match normalized.rsplit_once('/') {
        Some((parent, _)) => Ok(format!("{parent}/{new_name}")),
        None => Ok(new_name),
    }
}

/// Rebases `old_item_path` under `new_parent` preserving relative subpath under `from_root`.
pub fn transform_path(
    old_item_path: &str,
    from_root: Option<&str>,
    to_parent: Option<&str>,
) -> FmResult<String> {
    let item = normalize_non_empty_path(old_item_path)?;
    let root = normalize_optional_path(from_root)?.unwrap_or_default();
    let suffix = if root.is_empty() {
        item
    } else if item == root {
        item.rsplit('/').next().unwrap_or(&item).to_owned()
    } else if let Some(rest) = item.strip_prefix(&format!("{root}/")) {
        rest.to_owned()
    } else {
        item
    };

    let dest = normalize_optional_path(to_parent)?.unwrap_or_default();
    if dest.is_empty() {
        Ok(suffix)
    } else if suffix.is_empty() {
        Ok(dest)
    } else {
        Ok(format!("{dest}/{suffix}"))
    }
}

/// Splits a normalized path into `(dirname, basename, filename_stem, extension_lowercase)`.
#[must_use]
pub fn path_parts(path: &str) -> (String, String, String, Option<String>) {
    let clean = path.trim_matches('/');
    let (dirname, basename) = match clean.rsplit_once('/') {
        Some((parent, name)) => (parent.to_owned(), name.to_owned()),
        None => (String::new(), clean.to_owned()),
    };

    let (stem, extension) = match basename.rsplit_once('.') {
        Some((s, ext)) if !s.is_empty() && !ext.is_empty() => {
            (s.to_owned(), Some(ext.to_ascii_lowercase()))
        }
        _ => (basename.clone(), None),
    };

    (dirname, basename, stem, extension)
}

/// Returns `true` when any segment in `path` starts with `.`.
#[must_use]
pub fn is_hidden(path: &str) -> bool {
    path.trim_matches('/')
        .split('/')
        .any(|segment| segment.starts_with('.'))
}

/// Slugifies only the stem of a filename while keeping the extension intact.
pub fn slugify_filename(name: &str) -> FmResult<String> {
    let clean = sanitize_filename(name)?;
    let (_, basename, stem, extension) = path_parts(&clean);
    let slug = stem.slug();
    let safe_stem = if slug.is_empty() || is_reserved_windows_name(&slug) {
        "file".to_owned()
    } else {
        slug
    };
    let result = match extension {
        Some(ext) => format!("{safe_stem}.{ext}"),
        None => {
            if basename.starts_with('.') {
                format!(".{safe_stem}")
            } else {
                safe_stem
            }
        }
    };
    validate_segment(&result)?;
    Ok(result)
}

/// Transliterates non-ASCII characters in a filename using `laravel::str::Str::ascii`.
pub fn ascii_filename(name: &str) -> FmResult<String> {
    let clean = sanitize_filename(name)?;
    let transliterated = clean.ascii();
    let trimmed = transliterated.trim().trim_end_matches(['.', ' ']);
    let (_, _, stem, extension) = path_parts(trimmed);
    let safe_stem = stem
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\' && *c != ':')
        .collect::<String>()
        .trim_end_matches(['.', ' '])
        .to_owned();
    let final_stem = if safe_stem.is_empty() || is_reserved_windows_name(&safe_stem) {
        "file".to_owned()
    } else {
        safe_stem
    };
    let candidate = if trimmed.starts_with('.') {
        format!(".{}", final_stem.trim_start_matches('.'))
    } else {
        match extension {
            Some(ext) => format!("{final_stem}.{ext}"),
            None => final_stem,
        }
    };
    let safe = if candidate.is_empty() || validate_segment(&candidate).is_err() {
        "file".to_owned()
    } else {
        candidate
    };
    Ok(safe)
}

/// Returns `true` when `candidate` equals `parent` or resides inside `parent/`.
#[must_use]
pub fn is_same_or_descendant(candidate: &str, parent: &str) -> bool {
    let cand = candidate.trim_matches('/');
    let par = parent.trim_matches('/');
    if par.is_empty() {
        return true;
    }
    cand == par || cand.starts_with(&format!("{par}/"))
}

/// Case-insensitive variant of [`is_same_or_descendant`] for aliased or case-insensitive disks.
#[must_use]
pub(crate) fn is_same_or_descendant_ci(candidate: &str, parent: &str) -> bool {
    let cand = candidate.trim_matches('/').to_lowercase();
    let par = parent.trim_matches('/').to_lowercase();
    if par.is_empty() {
        return true;
    }
    cand == par || cand.starts_with(&format!("{par}/"))
}

/// Computes the destination folder for extracting `archive_path` given optional `folder`.
///
/// Used identically by both `ZipService` and `FileManagerAcl` middleware so permission checks
/// match actual extraction targets.
pub fn resolve_unzip_target_folder(archive_path: &str, folder: Option<&str>) -> FmResult<String> {
    let clean_archive = normalize_non_empty_path(archive_path)?;
    let (parent_dir, _, stem, _) = path_parts(&clean_archive);

    match normalize_optional_path(folder)? {
        Some(explicit) => {
            if !explicit.contains('/') && !parent_dir.is_empty() {
                Ok(format!("{parent_dir}/{explicit}"))
            } else {
                Ok(explicit)
            }
        }
        None => {
            if parent_dir.is_empty() {
                Ok(stem)
            } else {
                Ok(format!("{parent_dir}/{stem}"))
            }
        }
    }
}

const BLOCKED_ACTIVE_WEB_EXTENSIONS: &[&str] = &[
    // Active browser markup, SVG, XML, Flash, WebAssembly & HTML-in-XML formats
    "html",
    "htm",
    "xhtml",
    "xht",
    "shtml",
    "hxt",
    "htt",
    "qht",
    "qhtm",
    "mhtml",
    "mht",
    "svg",
    "svgz",
    "xml",
    "xsl",
    "xslt",
    "dtd",
    "xsd",
    "config",
    "rss",
    "atom",
    "rdf",
    "xul",
    "xaml",
    "mathml",
    "mml",
    "vml",
    "wsdl",
    "vxml",
    "smil",
    "xspf",
    "xpl",
    "swf",
    "mfp",
    "wasm",
    "hta",
    "htc",
    "webarchive",
    "chm",
    "eml", // Client-side scripts & modules
    "js",
    "mjs",
    "cjs",
    "jsx",
    "ts",
    "tsx",
    "ecma",
    "es",
    "jsm",
    // Server-side web scripts & ASP/JSP/PHP handlers
    "php",
    "phtml",
    "phar",
    "jsp",
    "asp",
    "aspx",
    "asa",
    "asax",
    "ascx",
    "ashx",
    "asmx",
    "master",
    "svc",
    "disco",
    "skin",
    "sitemap",
    "cgi",
    // Shell, OS scripts & executables
    "sh",
    "bash",
    "zsh",
    "bat",
    "cmd",
    "ps1",
    "exe",
    "dll",
    "so",
    "dylib",
    "msi",
    "vbs",
    "scr",
    "py",
    "rb",
    "pl", // Web server & secret config dotfiles
    "htaccess",
    "htpasswd",
    "env",
];

/// Returns `true` when a MIME type represents active browser-executable markup, XML/SVG,
/// client/server scripting, or HTML-container media that can execute scripts if rendered inline.
#[must_use]
pub fn is_active_web_mime(mime: &str) -> bool {
    let media_type = mime
        .split(';')
        .next()
        .unwrap_or(mime)
        .trim()
        .to_ascii_lowercase();
    if media_type.is_empty() {
        return false;
    }

    if let Some((_, subtype)) = media_type.split_once('/')
        && (subtype.ends_with("+xml")
            || subtype.contains("html")
            || subtype == "xml"
            || subtype.contains("javascript")
            || subtype.contains("ecmascript"))
    {
        return true;
    }

    matches!(
        media_type.as_str(),
        "text/html"
            | "text/webviewhtml"
            | "text/x-html-insertion"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "text/xml"
            | "application/xml"
            | "text/xsl"
            | "text/vbscript"
            | "text/x-component"
            | "application/hta"
            | "application/x-shockwave-flash"
            | "application/x-httpd-php"
            | "application/wasm"
            | "application/x-safari-webarchive"
            | "application/vnd.ms-htmlhelp"
            | "message/rfc822"
    )
}

/// Returns `true` when `path_or_name` carries an active web, script, executable, or sensitive
/// config extension (including double extensions like `evil.html.txt` / `shell.php.png` and
/// dotfiles like `.env`, `.env.local`, or `.htaccess`).
#[must_use]
pub fn is_active_web_extension(path_or_name: &str) -> bool {
    let basename = path_or_name
        .trim_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path_or_name);

    if basename.is_empty() {
        return false;
    }

    let is_blocked = |segment: &str| {
        if segment.is_empty() {
            return false;
        }
        BLOCKED_ACTIVE_WEB_EXTENSIONS
            .iter()
            .any(|ext| ext.eq_ignore_ascii_case(segment))
            || mime_guess::from_ext(segment)
                .iter_raw()
                .any(is_active_web_mime)
    };

    if let Some(dotfile_rest) = basename.strip_prefix('.') {
        return dotfile_rest.split('.').any(is_blocked);
    }

    basename.split('.').skip(1).any(is_blocked)
}

/// Rejects active web/script/executable/config extensions with HTTP `415 Unsupported Media Type`
/// to prevent Stored XSS when serving presigned URLs directly from object storage origins.
pub fn ensure_safe_presign_extension(path_or_name: &str) -> FmResult<()> {
    if is_active_web_extension(path_or_name) {
        return Err(FileManagerError::UnsupportedMediaType(format!(
            "presigned URLs are blocked for active web or executable file `{path_or_name}`; use `/download` instead"
        )));
    }
    Ok(())
}

/// Validates `extension` against `allow_file_types` (empty list allows all extensions).
pub(crate) fn validate_extension(
    allowed: &[String],
    extension: Option<&str>,
    filename: &str,
) -> FmResult<()> {
    if allowed.is_empty() {
        return Ok(());
    }

    let Some(ext) = extension else {
        return Err(FileManagerError::UnsupportedMediaType(format!(
            "file `{filename}` has no extension; allowed: {}",
            allowed.join(", ")
        )));
    };

    let matched = allowed.iter().any(|candidate| {
        candidate
            .trim()
            .trim_start_matches('.')
            .eq_ignore_ascii_case(ext)
    });

    if !matched {
        return Err(FileManagerError::UnsupportedMediaType(format!(
            "extension `.{ext}` on `{filename}` is not in allow_file_types"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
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
}
