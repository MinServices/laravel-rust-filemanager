use super::FileManagerError;

#[test]
fn redacts_internal_details_outside_debug_mode() {
    let db = FileManagerError::Database("SELECT secret_token FROM users failed".to_owned());
    let storage = FileManagerError::Storage("EACCES /srv/private/key".to_owned());
    let internal = FileManagerError::Internal("panic backtrace secret".to_owned());
    let disk = FileManagerError::DiskNotFound("missing driver details".to_owned());

    assert!(!db.public_message().contains("SELECT"));
    assert!(!storage.public_message().contains("EACCES"));
    assert!(!internal.public_message().contains("backtrace"));
    assert!(!disk.public_message().contains("driver"));

    let validation = FileManagerError::InvalidPath("unsafe segment".to_owned());
    assert!(validation.public_message().contains("unsafe segment"));
}
