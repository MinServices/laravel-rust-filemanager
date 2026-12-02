use super::{collect_acl_disk_drivers, collect_disk_backings};
use laravel::config::filesystems::{
    Filesystems, LaravelCloudDisk, LocalDisk, ReadThroughDisk, S3Disk,
};
use std::path::Path;

#[test]
fn collect_acl_disk_drivers_unwraps_read_through_primary_and_fallback_and_breaks_cycles() {
    let mut filesystems = Filesystems::default();
    filesystems.add_disk("local_primary", LocalDisk::new("storage/app/local"));
    filesystems.add_disk(
        "cloud_primary",
        LaravelCloudDisk::new("bucket", "https://r2.invalid", "k", "s"),
    );
    filesystems.add_disk("s3_secondary", S3Disk::new("bucket-s3", "us-east-1"));
    filesystems.add_disk(
        "rt_local",
        ReadThroughDisk::new("local_primary", "cloud_primary"),
    );
    filesystems.add_disk(
        "rt_cloud_local_fallback",
        ReadThroughDisk::new("cloud_primary", "local_primary"),
    );
    filesystems.add_disk(
        "rt_cloud_only",
        ReadThroughDisk::new("cloud_primary", "s3_secondary"),
    );
    filesystems.add_disk(
        "rt_nested_fallback_local",
        ReadThroughDisk::new("rt_cloud_only", "rt_cloud_local_fallback"),
    );
    filesystems.add_disk("cycle_a", ReadThroughDisk::new("cycle_b", "local_primary"));
    filesystems.add_disk("cycle_b", ReadThroughDisk::new("cycle_a", "local_primary"));
    filesystems.add_disk(
        "pure_cycle_a",
        ReadThroughDisk::new("pure_cycle_b", "pure_cycle_b"),
    );
    filesystems.add_disk(
        "pure_cycle_b",
        ReadThroughDisk::new("pure_cycle_a", "pure_cycle_a"),
    );

    let drivers = collect_acl_disk_drivers(&filesystems);
    assert_eq!(
        drivers.get("local_primary").map(String::as_str),
        Some("local")
    );
    assert_eq!(
        drivers.get("cloud_primary").map(String::as_str),
        Some("laravel_cloud")
    );
    assert_eq!(drivers.get("rt_local").map(String::as_str), Some("local"));
    assert_eq!(
        drivers.get("rt_cloud_local_fallback").map(String::as_str),
        Some("local")
    );
    assert_eq!(
        drivers.get("rt_cloud_only").map(String::as_str),
        Some("laravel_cloud")
    );
    assert_eq!(
        drivers.get("rt_nested_fallback_local").map(String::as_str),
        Some("local")
    );
    assert_eq!(drivers.get("cycle_a").map(String::as_str), Some("local"));
    assert_eq!(
        drivers.get("pure_cycle_a").map(String::as_str),
        Some("read_through")
    );
}

#[test]
fn collect_disk_backings_unions_read_through_primary_and_fallback() {
    let mut filesystems = Filesystems::default();
    filesystems.add_disk("local_fb", LocalDisk::new("storage/app/fb"));
    filesystems.add_disk(
        "cloud_p",
        LaravelCloudDisk::new("bucket-rt", "https://r2.invalid", "k", "s"),
    );
    filesystems.add_disk("rt", ReadThroughDisk::new("cloud_p", "local_fb"));

    let backings = collect_disk_backings(&filesystems, Path::new("."));
    let rt_set = backings.get("rt").expect("rt backings");
    let cloud_set = backings.get("cloud_p").expect("cloud backings");
    let local_set = backings.get("local_fb").expect("local backings");
    assert!(!rt_set.is_disjoint(cloud_set));
    assert!(!rt_set.is_disjoint(local_set));
    assert_eq!(rt_set.len(), 2);
}
