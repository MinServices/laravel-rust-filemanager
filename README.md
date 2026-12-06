# laravel-rust-filemanager

[![Crates.io](https://img.shields.io/crates/v/laravel-rust-filemanager.svg)](https://crates.io/crates/laravel-rust-filemanager)
[![Docs.rs](https://docs.rs/laravel-rust-filemanager/badge.svg)](https://docs.rs/laravel-rust-filemanager)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

Backend file manager package for **Laravel for Rust (`laravel-rust`)** with multi-disk file/directory management, role-agnostic ACL enforcement, presigned download/upload URLs with active-web-extension XSS protection, 22 typed domain events, optional pure-Rust image thumbnails/previews, optional pure-Rust zip create/extract, and optional database migrations & persistence.

> **Community Package:** `laravel-rust-filemanager` is an independent community package authored and maintained by **MinServices**. It is not officially affiliated with or endorsed by Laravel LLC.

---

## Requirements

- **Rust toolchain:** `>= 1.99` (Rust Edition `2024`)
- **Host framework:** [`laravel-rust`](https://crates.io/crates/laravel-rust) `0.2.0`

---

## Features

- Standardized `snake_case` REST endpoints with uniform `ApiResponse<T>` and `ApiErrorResponse` JSON envelopes and semantic HTTP status codes (`200`, `201`, `206`, `400`, `403`, `404`, `409`, `413`, `415`, `422`, `500`)
- Dual configuration: automatic `FM_*` environment discovery via `FileManagerConfig` (`Section`) plus fluent `FileManagerServiceProvider` builder (`Bare`, `Api`, or `Web` route groups)
- Multi-disk operations over `laravel::storage::Disk` (`initialize`, `content`, `tree`, `select-disk`, `upload`, `delete`, `paste`, `rename`, `download`, `stream-file` with HTTP `Range` `206`, `url`, `presigned-url`, `presigned-upload-url`, `info`, `directory-exists`, `create-directory`, `create-file`, `update-file`)
- Native presigned download (`GET|POST /presigned-url`) and direct upload (`POST /presigned-upload-url`) URLs with configurable TTL bounds and default-on Stored XSS active-web-extension protection
- Same-disk and cross-disk transfers including recursive directory copy, cut, and rename
- Role-agnostic wildcard ACL (`AclService`, `FileManagerAcl` middleware, ReDoS-safe `O(n * m)` POSIX `fnmatch`-compatible wildcards, `blacklist`/`whitelist` strategies, `acl_hide_from_fm`, optional Laravel cache TTL)
- All 22 `#[derive(Event)]` lifecycle domain events (20 core/archive events + `PresignedUrlGenerated` / `PresignedUploadUrlGenerated`)
- Optional `image` feature (enabled by default): center-cropped `80x80` thumbnails (`cover_down` without upscaling), SVG passthrough, and inline previews
- Optional `zip` feature (enabled by default): zip archive creation and extraction directly over `laravel::storage::Disk` (`local`, `s3`, or fake disks) with Zip Slip and decompression bomb safeguards
- Optional `database` feature (`sqlite`, `postgres`, `mysql`): embedded migrations for `acl_rules` and `file_systems`, `DbAclRepository`, and `DbMetadataStore`
- Optional `s3` feature: forwards `laravel-rust/s3`
- `#![forbid(unsafe_code)]` with `#![warn(missing_docs)]`

---

## Frontend

Official React frontend package available on npm: [**`@min98/filemanager-react`**](https://www.npmjs.com/package/@min98/filemanager-react) (`>= 0.0.30`).

```bash
npm install @min98/filemanager-react
```

`@min98/filemanager-react` (`>= 0.0.30`) is natively compatible out of the box with `laravel-rust-filemanager`'s standardized `snake_case` REST routes (`initialize`, `content`, `tree`, `select-disk`, `upload`, `delete`, `paste`, `rename`, `download`, `thumbnails`, `preview`, `url`, `presigned-url`, `presigned-upload-url`, `stream-file`, `info`, `directory-exists`, `create-directory`, `create-file`, `update-file`, `zip`, `unzip`) and `ApiResponse<T>` / `ApiErrorResponse` JSON envelopes (`status`, `code`, `data`).

```tsx
import { useState } from "react";
import { FileManagerProvider, type InfoFile } from "@min98/filemanager-react";

export function AppFileManager({ token }: { token?: string }) {
  const [open, setOpen] = useState(false);

  return (
    <FileManagerProvider
      baseUrl="http://127.0.0.1:8000/api/file-manager"
      authenticate={token ? `Bearer ${token}` : undefined}
      lang="en"
      open={open}
      onClose={() => setOpen(false)}
      multiple
      onSelect={(files?: InfoFile[]) => {
        console.log("Selected files:", files);
      }}
    />
  );
}
```

---

## Installation

### From crates.io

```bash
cargo add laravel-rust-filemanager
```

Or add directly to `Cargo.toml`:

```toml
[dependencies]
laravel-rust = "0.2.0"
laravel-rust-filemanager = "0.2.0"
```

### From GitHub

```toml
[dependencies]
laravel-rust = "0.2.0"
laravel-rust-filemanager = { git = "https://github.com/MinServices/laravel-rust-filemanager", tag = "v0.2.0" }
```

### Cargo Feature Flags

| Feature | Default | Description |
| --- | --- | --- |
| `image` | Yes | Enables `GET /thumbnails` (80x80 `cover_down` without upscaling) and image format detection via `image` |
| `zip` | Yes | Enables `POST /zip` and `POST /unzip` endpoints with Zip Slip and bomb guards via `zip` |
| `database` | No | Enables embedded SQL migrations (`acl_rules`, `file_systems`), `DbAclRepository`, and `DbMetadataStore` (requires a `laravel-rust` DB driver feature) |
| `sqlite` | No | Enables `database` + `laravel-rust/database-sqlite` |
| `postgres` | No | Enables `database` + `laravel-rust/database-postgres` |
| `mysql` | No | Enables `database` + `laravel-rust/database-mysql` |
| `s3` | No | Forwards `laravel-rust/s3` for S3-compatible disks |

Example minimal core build (no image/zip codecs):

```toml
laravel-rust-filemanager = { version = "0.2.0", default-features = false }
```

Example with SQLite persistence and S3 support:

```toml
laravel-rust-filemanager = { version = "0.2.0", features = ["sqlite", "s3"] }
```

> **Note:** `laravel-rust` raises a compile error if `database` is enabled without selecting a database driver (`database-sqlite`, `database-postgres`, or `database-mysql`). If your application already enables `database-*` on `laravel-rust`, enabling `features = ["database"]` is sufficient; otherwise use `sqlite`, `postgres`, or `mysql`.

---

## Quick Start

### 1. Fluent ServiceProvider Builder

```rust,no_run
use laravel::Application;
use laravel_rust_filemanager::prelude::*;

pub fn build_app() -> Application {
    let fm = FileManagerServiceProvider::new()
        .prefix("/file-manager")
        .route_group(RouteGroup::Api) // mounts at /api/file-manager/*
        .disks(["public"])
        .hidden_files(false)
        .max_upload_file_size_kb(10_240)
        .allow_file_types(["png", "jpg", "jpeg", "webp", "pdf", "txt"])
        .slugify_names(true)
        .acl(true)
        .acl_strategy(AclStrategy::Whitelist)
        .acl_hide_from_fm(true)
        .add_global_acl_rule(AclRule::read("public", ""))
        .add_global_acl_rule(AclRule::read("public", "shared/*"));

    Application::configure()
        .with_providers(|providers| {
            providers.add(fm);
        })
        .create()
}
```

### 2. Environment-Driven Configuration (`FileManagerConfig`)

You can configure defaults cleanly through `.env` variables discovered by `FileManagerServiceProvider::config(...)` and register just `.add(FileManagerServiceProvider::new())`:

```rust,no_run
use laravel::Application;
use laravel_rust_filemanager::FileManagerServiceProvider;

pub fn build_app() -> Application {
    Application::configure()
        .with_providers(|providers| {
            providers.add(FileManagerServiceProvider::new());
        })
        .create()
}
```

Explicit builder setters on `FileManagerServiceProvider` take precedence over `FM_*` / `FileManagerConfig` values when both are provided.

---

## Environment Variables (`FM_*`)

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `FM_ROUTE_PREFIX` | `String` | `"file-manager"` | Route prefix under the chosen `RouteGroup` |
| `FM_DISK_LIST` | CSV `Vec<String>` | `["public"]` | Allowed disk names exposed by the file manager |
| `FM_LEFT_DISK` | `Option<String>` | `None` | Initial left-pane disk returned by `/initialize` |
| `FM_RIGHT_DISK` | `Option<String>` | `None` | Initial right-pane disk returned by `/initialize` |
| `FM_LEFT_PATH` | `Option<String>` | `None` | Initial left-pane path |
| `FM_RIGHT_PATH` | `Option<String>` | `None` | Initial right-pane path |
| `FM_WINDOWS_CONFIG` | `u8` | `2` | Layout mode hint (`1`, `2`, or `3`) |
| `FM_HIDDEN_FILES` | `bool` | `true` | Allow dotfiles and dot-directories in listings (`false` omits them from listings and blocks direct access) |
| `FM_MAX_UPLOAD_FILE_SIZE_KB` | `Option<u64>` | `None` | Max upload size per file in KB (`LimitUploads` + `413` guard) |
| `FM_ALLOW_FILE_TYPES` | CSV `Vec<String>` | `[]` | Allowed upload/create extensions (empty = allow all) |
| `FM_SLUGIFY_NAMES` | `bool` | `false` | Slugify uploaded/created filenames while keeping extension |
| `FM_CACHE_MINUTES` | `Option<u64>` | `None` | Optional configuration hint in minutes (ACL rule caching is controlled by `FM_ACL_RULES_CACHE_MINUTES`) |
| `FM_ACL` | `bool` | `false` | Enable `FileManagerAcl` middleware and listing filtering |
| `FM_ACL_HIDE_FROM_FM` | `bool` | `true` | Omit `AccessLevel::Deny` (`0`) entries from `content` and `tree` |
| `FM_ACL_STRATEGY` | `String` | `"blacklist"` | Fallback ACL strategy (`"blacklist"` or `"whitelist"`) |
| `FM_ACL_RULES_CACHE_MINUTES` | `Option<u64>` | `None` | TTL in minutes to cache user ACL rules in `laravel::cache` |
| `FM_MAX_IMAGE_BYTES` | `u64` | `20971520` (20 MiB) | Max raw image bytes read for thumbnails and previews |
| `FM_MAX_ZIP_BYTES` | `u64` | `104857600` (100 MiB) | Max cumulative uncompressed bytes allowed during zip/unzip |
| `FM_TEMPORARY_URL_MINUTES` | `u64` | `60` | Expiration window for signed temporary fallback URLs |
| `FM_STORE_METADATA` | `bool` | `false` | Sync file/directory changes to `FileMetadataStore` |
| `FM_PRESIGNED_DEFAULT_TTL_SECONDS` | `u64` | `300` | Default TTL in seconds for `/presigned-url` and `/presigned-upload-url` |
| `FM_PRESIGNED_MAX_TTL_SECONDS` | `u64` | `3600` | Maximum allowed TTL in seconds for presigned download/upload URLs |
| `FM_PRESIGNED_BLOCK_ACTIVE_WEB_EXTENSIONS` | `bool` | `true` | Block active web/script/executable/config extensions on presigned URLs and `/url` (Stored XSS guard) |
| `FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS` | `bool` | `false` | Allow `POST /presigned-upload-url` across all disk drivers even when `max_upload_file_size_kb` is set |
| `FM_MAX_ZIP_ENTRIES` | `usize` | `10000` | Maximum cumulative entries allowed when creating or extracting a `.zip` archive |
| `FM_MAX_LISTING_ENTRIES` | `usize` | `10000` | Maximum directory or file entries returned per listing or recursive scan |
| `FM_MAX_BATCH_ITEMS` | `usize` | `500` | Maximum batch items accepted by `upload`, `delete`, `paste`, and `zip` |
| `FM_ACL_CASE_INSENSITIVE` | `Option<bool>` | `None` | Override ACL wildcard case sensitivity (`None` auto-enables case-insensitive matching on Windows/macOS local disks) |

---

## Route Groups, Disks & Custom Middleware

### Route Groups (`RouteGroup`)

- `RouteGroup::Bare` *(default)*: mounts on `routing.routes(...)` at `/{prefix}/*`.
- `RouteGroup::Api`: mounts on `routing.api(...)` (typically `/api/{prefix}/*`).
- `RouteGroup::Web`: mounts on `routing.web(...)` with session & cookie middleware (requires a valid `APP_KEY` in `.env` when using session cookies).

Attach any Laravel middleware before `FileManagerAcl`:

```rust,ignore
FileManagerServiceProvider::new()
    .route_group(RouteGroup::Api)
    .middleware(Authenticate::via::<ApiGuard>())
```

### Storage Disks

Configure disks in Laravel's `Filesystems` config (`config.section_mut::<Filesystems>()`) or via `.env`, then list exposed disk names in `.disks(["public", "archive"])`. Private disks without a public mount automatically fall back to signed temporary URLs on `GET /url`.

---

## ACL System

`FileManagerAcl` evaluates per-path permissions (`0` = Deny, `1` = Read, `2` = ReadWrite) across all affected paths of every request (including multi-item `delete`, `paste` source read/cut-write + destination write, `rename` old + new paths, `zip` elements + archive path, and `unzip` archive + extracted destination):

- **Strategies:**
  - `AclStrategy::Blacklist`: defaults to `ReadWrite (2)` unless denied/restricted by a rule.
  - `AclStrategy::Whitelist`: defaults to `Deny (0)` unless granted by a rule.
- **Matching Rules:** Filtered per `disk` (or `"*"` wildcard disk) and matched in order via POSIX `fnmatch`-compatible patterns (`*`, `?`, `[a-z]`, `[!...]`) where `*` spans `/`. The **last** matching rule wins.
- **User Identity Resolution & Cache Scope:**
  - From Laravel auth (`Authenticatable`): `.user_id_from::<User>()`
  - Custom request hook (e.g., JWT claim / tenant header): `.user_id_resolver(|req| Box::pin(async move { Ok(req.header("x-user-id").map(str::to_owned)) }))`
  - Custom async rule source: `.with_acl_repository(Arc::new(MyAclRepo))`
  - Explicit cache invalidation: `acl_service.forget_user_cache(user_id).await` (ACL cache keys separate `None` anonymous callers from `"guest"` and include repository/connection scopes)
- **Direct Rust Calls (`FileManager`):** every public `FileManager` method accepts `user_id: Option<&str>` and enforces the same ACL, `disk_list`, and `hidden_files` policies as HTTP routes; internal `transfer` and `zip` modules remain `pub(crate)`.

---

## Database Persistence & Migrations

Enable `sqlite`, `postgres`, `mysql`, or `database` and attach `.with_database_acl()` and/or `.with_database_metadata()`:

```rust,ignore
FileManagerServiceProvider::new()
    .disks(["public"])
    .acl(true)
    .acl_strategy(AclStrategy::Whitelist)
    .with_database_acl()
    .with_database_metadata()
    .user_id_from::<User>()
```

`FileManagerServiceProvider` automatically registers embedded migrations via `laravel::db::migrations!(fn package_migrations = "database/migrations")`. Run migrations from your host application:

```bash
cargo run -- migrate
```

Tables created:
- `acl_rules`: `id`, `user_id` (nullable string, indexed), `disk`, `path`, `access` (`0`/`1`/`2`), `timestamps` (evaluated global-before-user, ordered by `id ASC` within each tier)
- `file_systems`: `id`, `disk` (length 64), `path` (length 700), `name`, `entry_type`, `extension`, `mime_type`, `size`, `visibility`, `timestamps`, unique index on `["disk", "path"]` (atomic `upsert`, transactional case-sensitive `delete_prefix` and `rename`, plus best-effort storage rollback of newly created/moved paths on metadata failure — see constraints below)

---

## Domain Events

All 22 lifecycle events derive `laravel::event::Event` under `laravel_rust_filemanager::events`:

- `BeforeInitialization`, `DiskSelected`
- `FilesUploading`, `FilesUploaded`
- `Deleting`, `Deleted`
- `DirectoryCreating`, `DirectoryCreated`
- `FileCreating`, `FileCreated`, `FileUpdate`
- `Download`, `Paste`, `Rename`
- `PresignedUrlGenerated`, `PresignedUploadUrlGenerated`
- `Zip`, `ZipCreated`, `ZipFailed` *(always compiled; dispatched by `zip` feature endpoints)*
- `Unzip`, `UnzipCreated`, `UnzipFailed`

Listen in your app:

```rust,no_run
use laravel::Application;
use laravel::event::Event;
use laravel_rust_filemanager::events::FilesUploaded;

async fn on_uploaded(ev: Event<FilesUploaded>) {
    println!("Uploaded {} file(s) to {}:{}", ev.files.len(), ev.disk, ev.path);
}

let _app = Application::configure()
    .with_events(|events, _| {
        events.listen(on_uploaded);
    })
    .create();
```

---

## REST API & Response Schema

### Endpoints (mounted under `{route_prefix}`)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/initialize` | Active config hints, ACL flags, and disk list |
| `GET` | `/content` | Directory and file listing (`disk`, optional `path`) |
| `GET` | `/tree` | Direct child directory tree (`disk`, optional `path`) |
| `GET` | `/select-disk` | Validate disk and dispatch `DiskSelected` |
| `POST` | `/upload` | Multipart upload supporting `files[]`, `files`, or `file` |
| `POST` | `/delete` | Delete files and/or directories recursively (rejects empty `items`) |
| `POST` | `/paste` | Copy or cut files and directories (`overwrite` defaults to `false` -> `409 Conflict`) |
| `POST` | `/rename` | Rename file or directory (recursive for directories) |
| `GET` | `/download` | Attachment download (`Content-Disposition: attachment`) |
| `GET` | `/thumbnails` | `80x80` cover-down thumbnail (`width`, `height` optional; `image` feature) |
| `GET` | `/preview` | Inline image preview (`image` feature formats / raw fallback) |
| `GET` | `/url` | Public URL or temporary signed fallback URL |
| `GET\|POST` | `/presigned-url` | Signed temporary download URL (`path` or `key` alias, bounded TTL, active-web-extension XSS guard) |
| `POST` | `/presigned-upload-url` | Signed temporary direct-upload URL (`PUT`) and required headers (`name`, `overwrite`, bounded TTL) |
| `GET` | `/stream-file` | Inline byte streaming with HTTP `Range` (`206`) support |
| `GET\|POST` | `/info` | Metadata for a file or directory |
| `GET\|POST` | `/directory-exists` | Check if a directory exists (`""`/`null` checks disk root) |
| `POST` | `/create-directory` | Create directory (`201 Created`) |
| `POST` | `/create-file` | Create file with optional content (`201 Created`) |
| `POST` | `/update-file` | Replace existing file bytes via multipart upload (`file`, optional `name`) |
| `POST` | `/zip` | Create `.zip` archive (`zip` feature, `201 Created`) |
| `POST` | `/unzip` | Extract `.zip` archive (`zip` feature) |

### Response Envelopes

Success (`200 OK` / `201 Created`):

```json
{
  "status": "success",
  "code": "directory_created",
  "data": {
    "disk": "public",
    "path": "",
    "directory": {
      "path": "docs",
      "dirname": "",
      "basename": "docs",
      "entry_type": "dir",
      "visibility": "public"
    },
    "tree": []
  }
}
```

Warning (e.g. skipped existing files when `overwrite = false`):

```json
{
  "status": "warning",
  "code": "partial_upload_skipped",
  "data": {
    "disk": "public",
    "path": "docs",
    "uploaded": [],
    "skipped_count": 1
  }
}
```

Error (`400` / `403` / `404` / `409` / `413` / `415` / `422` / `500`):

```json
{
  "status": "error",
  "code": "forbidden",
  "message": "Forbidden: write permission denied on `public:secret/key.txt`"
}
```

Validation error (`422 Unprocessable Entity`):

```json
{
  "status": "error",
  "code": "validation_failed",
  "message": "The path field is required.",
  "errors": {
    "path": ["The path field is required."]
  }
}
```

### Presigned URLs & XSS Protection

Both presigned endpoints delegate cryptographic signing to `laravel::storage::Disk` (`Disk::temporary_url` and `Disk::temporary_upload_url`), working across private mounted local disks (HMAC-signed with `APP_KEY`), S3-compatible buckets (`s3` feature), Laravel Cloud, and `storage::fake(...)`.

- **Download (`GET|POST /presigned-url`):** accepts `disk`, `path` (or `key` alias), and optional `expires_in_seconds` (`1..=FM_PRESIGNED_MAX_TTL_SECONDS`).

```json
{
  "status": "success",
  "data": {
    "disk": "s3",
    "path": "docs/report.pdf",
    "url": "https://bucket.example.com/docs/report.pdf?...",
    "method": "GET",
    "expires_in_seconds": 300,
    "expires_at": 1764660300
  }
}
```

- **Direct Upload (`POST /presigned-upload-url`):** accepts `disk`, optional `path`, `name`, optional `overwrite` (default `false`), and optional `expires_in_seconds`. The client must send the returned `headers` unchanged with the `PUT` request to `url`.

```json
{
  "status": "success",
  "data": {
    "disk": "s3",
    "path": "docs/report.pdf",
    "url": "https://bucket.example.com/docs/report.pdf?...",
    "method": "PUT",
    "headers": {},
    "expires_in_seconds": 300,
    "expires_at": 1764660300
  }
}
```

- **Active Web Extension XSS Guard (`FM_PRESIGNED_BLOCK_ACTIVE_WEB_EXTENSIONS`, default `true`):** because direct object-storage URLs may render browser-active files inline on the bucket origin, `/presigned-url`, `/presigned-upload-url`, and `/url` reject active markup, scripts, executables, config dotfiles (`.env`, `.htaccess`), and double extensions (`evil.html.txt`, `shell.php.png`) with HTTP `415 Unsupported Media Type`, and `GET /url` caps temporary fallback URLs to `FM_PRESIGNED_MAX_TTL_SECONDS`. Inline `/preview` and `/thumbnails` send `Content-Security-Policy: sandbox; default-src 'none'`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-store`, and `/preview` forces `Content-Disposition: attachment` for active web extensions/MIMEs.

### Upstream `laravel-rust 0.2.0` Storage Constraints

- **Presigned Upload Size/Type/Overwrite Enforcement (all drivers):** `laravel::storage::Disk::temporary_upload_url` in `laravel-rust 0.2.0` cannot enforce `FM_MAX_UPLOAD_FILE_SIZE_KB` across any backend (`s3` and `laravel_cloud` sign only `host` without `Content-Length`, `Content-Type`, or `If-None-Match`; mounted `LocalDisk` handlers read only `LimitUploads::DEFAULT` = 16 MiB and overwrite on replay until TTL expiry; `ReadThrough` delegates writes to its primary). Accordingly, `presigned_upload_url` fails closed (`400 FeatureDisabled`) across **all** disk drivers whenever `max_upload_file_size_kb` is configured unless `FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS=true` is explicitly set (use `POST /upload` for server-enforced byte limits and upload policies).
- **Presigned Download `Content-Disposition` (`s3` / `laravel_cloud`):** `Disk::temporary_url` in `laravel-rust 0.2.0` does not expose `response-content-disposition=attachment` or response header overrides. Serve object-storage buckets from an isolated origin alongside `FM_PRESIGNED_BLOCK_ACTIVE_WEB_EXTENSIONS=true`, or proxy downloads through `GET /download` or `GET /preview` when forced attachment headers are required.
- **Process Locking & Storage/DB Compensation Scope:** `Disk::put` and `Disk::move_to` in `laravel-rust 0.2.0` do not provide a cross-node atomic `O_EXCL` / `If-None-Match: *` primitive; within a single process, all `FileManager` instances share a process-wide `PathLockRegistry` keyed by canonical backing path. Newly created or moved storage artifacts (`create_directory`, `create_file`, non-overwrite `upload`, `rename`, `zip`, `unzip`, and `paste` Phase B) perform best-effort rollback on metadata/post-storage failure, whereas destructive overwrites or deletions (`update_file`, `overwrite=true` uploads, `delete`, and `cut` Phase C) cannot be rolled back across independent storage and SQL backends without distributed two-phase commit.

---

## Security Controls

- `#![forbid(unsafe_code)]` across the entire crate
- Strict relative path normalization rejecting `..`, `\`, `:`, trailing `.`/` `, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), NUL/control characters, empty segments, and case-insensitive `.laravel-storage-` sidecar names
- Filename sanitization and optional transliterated slugification keeping file extensions while neutralizing reserved device stems
- Active-web-extension Stored XSS protection on `/presigned-url`, `/presigned-upload-url`, and `/url`, plus sandbox CSP, `nosniff`, `private, no-store` cache headers, and strict `1..=FM_PRESIGNED_MAX_TTL_SECONDS` TTL bounds
- Aliased-disk and case-insensitive descendant guards preventing directory cycles, default non-overwriting `paste` (`overwrite = false`), and atomic copy-before-delete `cut` transfers serialized by deadlock-free sorted process-wide `PathLockRegistry` mutexes
- Zip Slip rejection (`enclosed_name()`, `has_overlapping_entries()`, path normalization), `FM_MAX_ZIP_ENTRIES` / `max_zip_bytes` / `max_upload_file_size_kb` / `allow_file_types` / `slugify_names` / ACL / `hidden_files` enforcement, and `spawn_blocking` offload for zip and image workers (with bounded decode dimensions and allocation limits)
- Per-route `LimitUploads` (0-byte multipart block on non-upload routes), `FM_MAX_LISTING_ENTRIES` / `FM_MAX_BATCH_ITEMS` caps (including `/tree` subdirectory scans), pre-body ACL `Whitelist` short-circuiting, and internal 5xx/storage/database error redaction outside `APP_DEBUG=true`
- Fail-closed `FileManagerAcl` middleware (`403`, state-isolated per mounted provider via request extensions, ACL checks before disk resolution) and parameterized `laravel::db` query builder queries only

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

Copyright (c) 2026 MinServices.
