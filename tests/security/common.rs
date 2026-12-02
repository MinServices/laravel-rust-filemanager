//! Shared fixtures for `tests/security.rs` integration test submodules.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use laravel::config::Env;
use laravel::config::filesystems::{Filesystems, LocalDisk};
use laravel::testing::prelude::*;
use laravel_rust_filemanager::FileManagerServiceProvider;

pub const TEST_APP_KEY: &str = "base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

pub struct TempDirGuard(pub PathBuf);

impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn header_resolver_app(provider: FileManagerServiceProvider) -> Application {
    Application::configure()
        .replace_env(Env::default())
        .with_env("APP_KEY", TEST_APP_KEY)
        .with_config(|cfg, _| {
            let fs_cfg = cfg.section_mut::<Filesystems>();
            fs_cfg.add_disk("vault", LocalDisk::new("storage/app/vault"));
            fs_cfg.add_disk("archive", LocalDisk::new("storage/app/archive"));
        })
        .with_providers(|providers| {
            providers.add(provider.user_id_resolver(|req: &laravel::http::Request| {
                let uid = req.header("x-user-id").map(str::to_owned);
                Box::pin(async move { Ok(uid) })
            }));
        })
        .create()
}
