## Type

- [ ] Bug fix
- [ ] Feature / enhancement
- [ ] Documentation / CI

## Linked issue

Closes #

## What and why

<!-- Briefly describe the problem, root cause, and how this change addresses it. -->

## Verification

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --lib --no-default-features -- -D warnings`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] `cargo test --no-default-features`
- [ ] `cargo test --all-features`

## Security & Backward Compatibility

<!-- Note any impact on ACL/existence-oracle checks, path filtering, presigned URLs, migrations, or feature flags. -->

## Checklist

- [ ] `#![forbid(unsafe_code)]` and `#![warn(missing_docs)]` respected (0 warnings).
- [ ] No `unwrap()` / `expect()` introduced outside tests.
- [ ] All modified `.rs` files remain modular (< 1,500 lines).
- [ ] No `.env*`, `*.db`, `*.sqlite*`, keys, or `Cargo.lock` staged.
