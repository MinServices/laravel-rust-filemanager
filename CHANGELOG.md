# Changelog

All notable changes to `laravel-rust-filemanager` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-27

### Changed
- Upgrade `laravel-rust` dependency from `0.4.0` to `0.7` for both library and test builds.

## [0.3.2] - 2026-12-21

### Maintenance
- Fix `publish.yml` crates.io version existence check to query the crates.io HTTP API instead of `cargo info` (which resolved the local workspace manifest) and bump release to `0.3.2`.

## [0.3.1] - 2026-12-21

### Maintenance
- Bump crate release to `0.3.1` with CI duplicate-publish guard and updated documentation snippets.

## [0.3.0] - 2026-12-20

### Changed
- Require `laravel-rust` 0.4.0 for both application and test builds. Applications using Laravel for Rust 0.2 should stay on the 0.2 series of this package.

- Adapt migration transactions and provider registration to the unified database API. Table schemas are unchanged.

## [0.2.1] - 2026-12-16

### Documentation
- Rewrote `README.md` to be concise and focused on core functionality, installation/feature flags, Quick Start, React frontend pairing, essential configuration, ACL, database persistence, domain events, and REST API endpoints.

## [0.2.0] - 2026-12-06

### Changed
- Upgraded minimum host framework dependency from `laravel-rust 0.1.4` to `laravel-rust 0.2.0`, migrating `src/provider.rs` to the module-level `laravel::db::migrations!(fn package_migrations = "database/migrations");` macro syntax.
- Refactored `src/manager.rs` (2,169 lines) into 9 domain-focused submodules under `src/manager/` (`mod.rs`, `locking.rs`, `listing.rs`, `upload.rs`, `mutations.rs`, `transfer_ops.rs`, `media.rs`, `presigned.rs`, and feature-gated `archive.rs`) while keeping all public/crate APIs and security invariants unchanged.
- Extracted all 7 inline `#[cfg(test)]` unit test blocks into dedicated 1:1 `tests_<module>.rs` files (`src/tests_{error,path,provider}.rs`, `src/acl/tests_{acl,matcher}.rs`, `src/services/tests_{image,zip}.rs`).
- Flattened control-flow nesting across `src/` (`Max Nesting <= 3`) with guard clauses and single-responsibility helpers (`src/services/transfer.rs`, `src/services/zip.rs`, `src/services/image.rs`, `src/http/request.rs`, `src/http/middleware.rs`, `src/acl/matcher.rs`, `src/provider.rs`, `src/store.rs`, and `src/manager/*`).
- Split `tests/security_regressions.rs` (2,236 lines) into `tests/security.rs` backed by 8 dedicated files under `tests/security/` (`common.rs`, `acl.rs`, `identity_cache.rs`, `xss_presign.rs`, `path_transfer.rs`, `dos_rollback.rs`, plus feature-gated `archive_media.rs` and `database.rs`).
- Tightened `FileManager` internals and helper visibility inside `src/manager/` (`mod.rs`, `listing.rs`, `locking.rs`), eliminated all `#[allow(clippy::too_many_arguments)]` suppressions via private context structs (`0` `#[allow(...)]` crate-wide), reused a single timestamp across renamed directory and descendant rows in `DbMetadataStore::rename`, and added `AGENTS.md` to `Cargo.toml` `exclude`.

### Documentation
- Updated the `Frontend` section in `README.md` for [`@min98/filemanager-react`](https://www.npmjs.com/package/@min98/filemanager-react) (`>= 0.0.30`), which now natively supports `laravel-rust-filemanager`'s standardized `snake_case` REST endpoints, `ApiResponse<T>` envelopes, `presigned-url` / `presigned-upload-url`, and `stream-file` out of the box via `FileManagerProvider`.

## [0.1.0] - 2026-12-02

### Added
- Initial public release of `laravel-rust-filemanager` for `laravel-rust` (`0.1.4`), Edition `2024`, MSRV `1.99`.
- Standardized `snake_case` REST backend (`initialize`, `content`, `tree`, `select-disk`, `upload`, `delete`, `paste`, `rename`, `download`, `thumbnails`, `preview`, `url`, `presigned-url`, `presigned-upload-url`, `stream-file`, `info`, `directory-exists`, `create-directory`, `create-file`, `update-file`, plus feature-gated `zip` and `unzip`) with uniform `ApiResponse<T>` / `ApiErrorResponse` envelopes.
- Native presigned download (`GET|POST /presigned-url`, supporting `path`/`key` alias and configurable TTL bounds) and presigned upload (`POST /presigned-upload-url`, returning signed `PUT` URL and headers) backed by `laravel::storage::Disk::temporary_url` and `Disk::temporary_upload_url`, plus default-on active-web-extension & MIME XSS protection (catching `.html`, `.xhtml`, `.mhtml`, `.xml`, `.js`, `.mjs`, `.swf`, `.wasm`, double extensions like `evil.html.txt`/`shell.php.png`, and dotfiles like `.env`/`.htaccess`), HTTP isolation headers (`CSP: sandbox; default-src 'none'`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-store`, forced attachment on `/preview` active web files), and fail-closed presigned uploads across all drivers when `max_upload_file_size_kb` is configured unless `FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS=true`.
- Dual configuration supporting `FM_*` environment discovery via `FileManagerConfig` (`Section`) and fluent `FileManagerServiceProvider` builder (`Bare`, `Api`, and `Web` route groups), including `FM_PRESIGNED_DEFAULT_TTL_SECONDS`, `FM_PRESIGNED_MAX_TTL_SECONDS`, `FM_PRESIGNED_BLOCK_ACTIVE_WEB_EXTENSIONS`, `FM_PRESIGNED_ALLOW_UNCONSTRAINED_UPLOADS`, `FM_MAX_ZIP_ENTRIES`, `FM_MAX_LISTING_ENTRIES`, `FM_MAX_BATCH_ITEMS`, and `FM_ACL_CASE_INSENSITIVE`.
- Role-agnostic wildcard ACL system (`AclService`, `FileManagerAcl` middleware with request-extension state binding for multi-instance apps, pre-disk-resolution ACL checks, `O(n * m)` POSIX `fnmatch`-compatible matcher with platform- and `ReadThrough`-aware case sensitivity, `blacklist`/`whitelist` strategies, `acl_hide_from_fm`, collision-free connection/repository-scoped caching + `forget_user_cache`, `user_id_from::<U>()`, and `user_id_resolver`).
- Full security hardening across public `FileManager` Rust APIs (`user_id` parameter + ACL + `hidden_files` + `allow_file_types` + process-wide `PathLockRegistry` per-path serialization), `paste` (`overwrite` parameter defaulting to `false`, cross-disk alias & case-insensitive self-nesting checks, atomic copy-before-delete `cut`), internal `pub(crate)` `services::{transfer, zip}` modules, hardened path validation (blocking `:`, trailing `.`/` `, Windows device names), bounded listing & `/tree` grandchild scans, bounded image/zip workers offloaded via `spawn_blocking`, 5xx/storage/DB error redaction outside `APP_DEBUG`, and pinned CI GitHub Actions with `contents: read` permissions.
- All 22 `#[derive(Event)]` domain lifecycle events (20 ported core/archive events + `PresignedUrlGenerated` & `PresignedUploadUrlGenerated`).
- Feature-gated database persistence (`database`, `sqlite`, `postgres`, `mysql`) with embedded migrations (`acl_rules`, `file_systems` without `soft_deletes` and bounded `disk(64)`/`path(700)`), deterministic global-before-user `DbAclRepository`, transactional `DbMetadataStore` (`upsert`, case-sensitive `delete_prefix`, directory `rename` keeping `extension = NULL`), and best-effort storage rollback of newly created/moved paths on metadata or batch failure (documenting upstream `laravel-rust 0.1.4` non-2PC overwrite/delete and `temporary_url` header bounds).

### Hardening & Breaking Design Notes (`0.1.0`)
- All `FileManager` service methods take an explicit `user_id: Option<&str>` and enforce the same ACL, `disk_list`, and `hidden_files` rules as HTTP routes.
- `TransferService` (`services::transfer`) and `ZipService` (`services::zip`) are crate-internal (`pub(crate)`), keeping validated entrypoints behind `FileManager` and HTTP routes.
- `FileManager::paste` and `POST /paste` require explicit `overwrite: true` (defaulting to `false` / `409 Conflict`).
- `file_systems` migration omits `soft_deletes` (`deleted_at`) so the `(disk, path)` unique index supports idempotent atomic upserts.
