# laravel-rust-filemanager

[![Crates.io](https://img.shields.io/crates/v/laravel-rust-filemanager.svg)](https://crates.io/crates/laravel-rust-filemanager)
[![Docs.rs](https://docs.rs/laravel-rust-filemanager/badge.svg)](https://docs.rs/laravel-rust-filemanager)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

A backend file manager package for **Laravel for Rust (`laravel-rust`)** providing multi-disk file and folder management, uploads/downloads/streaming, presigned URLs, wildcard ACL, image thumbnails & previews, zip archives, domain events, and optional SQL persistence.

> Maintained by **MinServices** (independent community package, not affiliated with Laravel LLC). Requires **Rust `>= 1.99`** and **`laravel-rust 0.4.0`**.

---

## Features

- **Multi-disk file & folder management:** Browse directories and trees, upload, create, update, rename, copy/cut (same-disk or cross-disk), delete, download, and stream files with HTTP `Range` (`206`) over `laravel::storage::Disk` (`local`, `s3`, etc.).
- **Presigned URLs:** Temporary signed download and direct `PUT` upload URLs with configurable TTL bounds and active-web-extension protection.
- **Access Control (ACL):** Per-user and global wildcard path rules (`Blacklist` / `Whitelist`), automatic hiding of denied entries, optional rule caching, and pluggable repositories.
- **Media & Archives *(default features)*:** On-the-fly image thumbnails & previews (`image`) and `.zip` creation/extraction (`zip`).
- **Database Persistence *(optional)*:** Embedded migrations and stores for ACL rules (`acl_rules`) and file metadata (`file_systems`) on SQLite, PostgreSQL, or MySQL.
- **Domain Events:** 22 typed `laravel::event::Event` hooks covering file, folder, transfer, archive, and presigned URL lifecycles.
- **React Frontend Ready:** Works out of the box with [`@min98/filemanager-react`](https://www.npmjs.com/package/@min98/filemanager-react).

---

## Installation

```bash
cargo add laravel-rust-filemanager
```

Or add to `Cargo.toml`:

```toml
[dependencies]
laravel-rust = "0.4.0"
laravel-rust-filemanager = "0.3.0"
```

### Feature Flags

| Feature | Default | Description |
| --- | --- | --- |
| `image` | Yes | Image thumbnails (`GET /thumbnails`) and image format detection for previews |
| `zip` | Yes | Archive creation (`POST /zip`) and extraction (`POST /unzip`) |
| `database` | No | Embedded SQL migrations, `DbAclRepository`, and `DbMetadataStore` |
| `sqlite` / `postgres` / `mysql` | No | Enables `database` with the corresponding `laravel-rust` DB driver |
| `s3` | No | Enables S3-compatible disk support (`laravel-rust/s3`) |

```toml
# Minimal build (no image/zip codecs)
laravel-rust-filemanager = { version = "0.3.0", default-features = false }

# With SQLite persistence and S3 support
laravel-rust-filemanager = { version = "0.3.0", features = ["sqlite", "s3"] }
```

---

## Quick Start

Register `FileManagerServiceProvider` on your `laravel::Application`:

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
        .allow_file_types(["png", "jpg", "jpeg", "webp", "pdf"])
        .slugify_names(true);

    Application::configure()
        .with_providers(|providers| {
            providers.add(fm);
        })
        .create()
}
```

You can also register `FileManagerServiceProvider::new()` with no builder calls and configure everything through `FM_*` environment variables. Explicit builder methods override `.env` values.

---

## Frontend

Compatible out of the box with [`@min98/filemanager-react`](https://www.npmjs.com/package/@min98/filemanager-react) (`>= 0.0.30`):

```bash
npm install @min98/filemanager-react
```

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
      onSelect={(files?: InfoFile[]) => console.log("Selected files:", files)}
    />
  );
}
```

---

## Configuration

### Route Groups & Middleware

- `RouteGroup::Bare` *(default)* — mounts at `/{prefix}/*`
- `RouteGroup::Api` — mounts under `routing.api(...)` (`/api/{prefix}/*`)
- `RouteGroup::Web` — mounts under `routing.web(...)` (session & cookie middleware)

Attach authentication or custom middleware before ACL enforcement:

```rust,ignore
FileManagerServiceProvider::new()
    .route_group(RouteGroup::Api)
    .middleware(Authenticate::via::<ApiGuard>())
```

### Environment Variables (`FM_*`)

```dotenv
FM_ROUTE_PREFIX=file-manager
FM_DISK_LIST=public
FM_HIDDEN_FILES=true
FM_MAX_UPLOAD_FILE_SIZE_KB=10240
FM_ALLOW_FILE_TYPES=png,jpg,webp,pdf
FM_SLUGIFY_NAMES=false

# ACL
FM_ACL=false
FM_ACL_STRATEGY=blacklist           # blacklist | whitelist
FM_ACL_HIDE_FROM_FM=true
FM_ACL_RULES_CACHE_MINUTES=15

# Presigned URLs & Metadata
FM_PRESIGNED_DEFAULT_TTL_SECONDS=300
FM_PRESIGNED_MAX_TTL_SECONDS=3600
FM_STORE_METADATA=false
```

See [`FileManagerConfig`](https://docs.rs/laravel-rust-filemanager) on docs.rs for all `FM_*` options (initial pane settings, image/zip/listing/batch limits, temporary URL TTL, and presigned security toggles).

---

## Access Control (ACL)

Each path evaluates to an `AccessLevel`: `0` (`Deny`), `1` (`Read`), or `2` (`ReadWrite`). Rules filter by `disk` (or `"*"`) and match paths using glob wildcards (`*`, `?`, `[a-z]`); the **last matching rule wins**.

- `AclStrategy::Blacklist` *(default)* — allows `ReadWrite` unless restricted by a matching rule.
- `AclStrategy::Whitelist` — denies access unless explicitly granted by a matching rule.

```rust,ignore
let fm = FileManagerServiceProvider::new()
    .disks(["public"])
    .acl(true)
    .acl_strategy(AclStrategy::Whitelist)
    .acl_hide_from_fm(true)
    .user_id_from::<User>() // or .user_id_resolver(|req| ...)
    .add_global_acl_rule(AclRule::read("public", ""))
    .add_global_acl_rule(AclRule::read("public", "shared/*"))
    .add_user_acl_rule("42", AclRule::read_write("public", "users/42/*"));
```

For dynamic rule sources, supply a custom `AclRepository` via `.with_acl_repository(...)` or enable database-backed ACL below.

---

## Database Persistence

Enable `sqlite`, `postgres`, or `mysql` (or `database` if your host app already selects a driver), wire the stores, and run migrations:

```rust,ignore
FileManagerServiceProvider::new()
    .disks(["public"])
    .acl(true)
    .with_database_acl()
    .with_database_metadata()
    .user_id_from::<User>()
```

```bash
cargo run -- migrate
```

Embedded migrations create two tables:
- `acl_rules` — per-user and global ACL rules (`DbAclRepository`)
- `file_systems` — synced file and directory metadata (`DbMetadataStore`)

---

## Domain Events

All 22 lifecycle events are defined under `laravel_rust_filemanager::events`:

- **Navigation:** `BeforeInitialization`, `DiskSelected`
- **Files & Folders:** `FilesUploading`, `FilesUploaded`, `DirectoryCreating`, `DirectoryCreated`, `FileCreating`, `FileCreated`, `FileUpdate`, `Deleting`, `Deleted`
- **Transfers & Downloads:** `Download`, `Paste`, `Rename`
- **Presigned URLs:** `PresignedUrlGenerated`, `PresignedUploadUrlGenerated`
- **Archives (`zip`):** `Zip`, `ZipCreated`, `ZipFailed`, `Unzip`, `UnzipCreated`, `UnzipFailed`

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

## REST API

All endpoints mount under `{route_prefix}` and return uniform JSON envelopes (`ApiResponse<T>`: `{ status, code, data }`; `ApiErrorResponse`: `{ status, code, message, errors? }`) except binary download, preview, thumbnail, and streaming routes.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/initialize` | Active config, ACL flags, and available disks |
| `GET` | `/content` | List files and subdirectories (`disk`, optional `path`) |
| `GET` | `/tree` | Direct child directory tree (`disk`, optional `path`) |
| `GET` | `/select-disk` | Validate disk and dispatch `DiskSelected` |
| `GET\|POST` | `/info` | File or directory metadata |
| `GET\|POST` | `/directory-exists` | Check if a directory exists |
| `POST` | `/create-directory` | Create a directory |
| `POST` | `/create-file` | Create a file with optional content |
| `POST` | `/upload` | Multipart file upload (`files[]`, `files`, or `file`) |
| `POST` | `/update-file` | Replace an existing file via multipart upload |
| `POST` | `/rename` | Rename a file or directory |
| `POST` | `/paste` | Copy or cut files and directories (`overwrite` defaults to `false`) |
| `POST` | `/delete` | Delete files and/or directories recursively |
| `GET` | `/download` | Download a file as an attachment |
| `GET` | `/stream-file` | Inline byte streaming with HTTP `Range` (`206`) |
| `GET` | `/url` | Public URL or temporary signed fallback URL |
| `GET\|POST` | `/presigned-url` | Temporary signed download URL |
| `POST` | `/presigned-upload-url` | Temporary signed `PUT` upload URL and required headers |
| `GET` | `/thumbnails` | Resized image thumbnail (`image` feature) |
| `GET` | `/preview` | Inline image/file preview |
| `POST` | `/zip` | Create a `.zip` archive (`zip` feature) |
| `POST` | `/unzip` | Extract a `.zip` archive (`zip` feature) |

> **Presigned uploads:** Send a `PUT` request to the returned `url` with the returned `headers`. Because signed upload URLs cannot enforce byte limits server-side, `/presigned-upload-url` is disabled when `FM_MAX_UPLOAD_FILE_SIZE_KB` is configured (use `POST /upload` for server-enforced upload limits, or opt in via `FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS=true`).

---

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

Copyright (c) 2026 MinServices.
