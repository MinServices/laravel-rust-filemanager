use super::*;
use crate::acl::ConfigAclRepository;
use crate::config::{DefaultConfigRepository, FileManagerAclRules, FileManagerConfig};
use crate::store::NoopMetadataStore;
use laravel::storage;

fn make_zip_service(max_zip_bytes: u64) -> ZipService {
    let cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
        max_zip_bytes,
        ..Default::default()
    }));
    let acl = Arc::new(AclService::new(
        Arc::clone(&cfg) as Arc<dyn ConfigRepository>,
        Arc::new(ConfigAclRepository::new(FileManagerAclRules::new())),
    ));
    ZipService::new(cfg, acl, Arc::new(NoopMetadataStore))
}

#[test]
fn rejects_zip_slip_and_bomb_limits() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let app = laravel::Application::configure()
            .replace_env(laravel::config::Env::default())
            .create();

        app.scope(async || {
            let disk = storage::fake("public").unwrap();
            let mut bad_zip = Cursor::new(Vec::new());
            {
                let mut w = ZipWriter::new(&mut bad_zip);
                w.start_file("../escape.txt", SimpleFileOptions::default())
                    .unwrap();
                w.write_all(b"boom").unwrap();
                w.finish().unwrap();
            }
            disk.put("bad.zip", bad_zip.into_inner()).await.unwrap();

            let svc = make_zip_service(1024 * 1024);
            let err = svc
                .extract_archive("public", &disk, "bad.zip", Some("out"), None)
                .await
                .unwrap_err();
            assert!(matches!(err, FileManagerError::InvalidPath(_)));

            let mut big_zip = Cursor::new(Vec::new());
            {
                let mut w = ZipWriter::new(&mut big_zip);
                w.start_file("big.bin", SimpleFileOptions::default())
                    .unwrap();
                w.write_all(&vec![b'A'; 4096]).unwrap();
                w.finish().unwrap();
            }
            disk.put("big.zip", big_zip.into_inner()).await.unwrap();
            let strict = make_zip_service(512);
            let bomb_err = strict
                .extract_archive("public", &disk, "big.zip", Some("out"), None)
                .await
                .unwrap_err();
            assert!(matches!(bomb_err, FileManagerError::ZipError(_)));

            let tiny = make_zip_service(32);
            let raw_err = tiny
                .extract_archive("public", &disk, "big.zip", Some("out"), None)
                .await
                .unwrap_err();
            assert!(matches!(raw_err, FileManagerError::FileTooLarge(_)));

            // Excess entry cardinality rejected cleanly via max_zip_entries
            disk.put("many.zip", make_many_entries_zip(3))
                .await
                .unwrap();
            let capped_cfg = Arc::new(DefaultConfigRepository::new(FileManagerConfig {
                max_zip_entries: 2,
                ..Default::default()
            }));
            let capped_acl = Arc::new(AclService::new(
                Arc::clone(&capped_cfg) as Arc<dyn ConfigRepository>,
                Arc::new(ConfigAclRepository::new(FileManagerAclRules::new())),
            ));
            let capped_svc = ZipService::new(capped_cfg, capped_acl, Arc::new(NoopMetadataStore));
            let count_err = capped_svc
                .extract_archive("public", &disk, "many.zip", Some("out2"), None)
                .await
                .unwrap_err();
            assert!(matches!(count_err, FileManagerError::ZipError(_)));
        })
        .await;
    });
}

fn make_many_entries_zip(count: usize) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut cur);
        for i in 0..count {
            w.start_file(format!("f{i}.txt"), SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"x").unwrap();
        }
        w.finish().unwrap();
    }
    cur.into_inner()
}

fn make_overlapping_zip() -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let mut w = ZipWriter::new(&mut cur);
        w.start_file("a.txt", opts).unwrap();
        w.write_all(b"AAAA").unwrap();
        w.start_file("b.txt", opts).unwrap();
        w.write_all(b"BBBB").unwrap();
        w.finish().unwrap();
    }
    let mut bytes = cur.into_inner();
    let sig = [0x50u8, 0x4b, 0x01, 0x02];
    let mut positions = bytes
        .windows(4)
        .enumerate()
        .filter_map(|(idx, w)| (w == sig).then_some(idx));
    let first_cd = positions.next().expect("first central dir header");
    let second_cd = positions.next().expect("second central dir header");
    assert!(second_cd > first_cd);
    // Point the second entry's relative local header offset at offset 0 so spans overlap.
    bytes[second_cd + 42..second_cd + 46].copy_from_slice(&0u32.to_le_bytes());
    bytes
}

#[test]
fn rejects_overlapping_zip_entries() {
    let overlap_bytes = make_overlapping_zip();
    assert!(
        ZipArchive::new(Cursor::new(&overlap_bytes))
            .unwrap()
            .has_overlapping_entries()
            .unwrap()
    );

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let app = laravel::Application::configure()
            .replace_env(laravel::config::Env::default())
            .create();

        app.scope(async || {
            let disk = storage::fake("public").unwrap();
            disk.put("overlap.zip", overlap_bytes).await.unwrap();
            let svc = make_zip_service(1024 * 1024);
            let err = svc
                .extract_archive("public", &disk, "overlap.zip", Some("out"), None)
                .await
                .unwrap_err();
            assert!(
                matches!(err, FileManagerError::ZipError(ref msg) if msg.contains("overlapping")),
                "expected ZipError mentioning overlapping entries, got {err:?}"
            );
        })
        .await;
    });
}
