use super::*;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn asymmetric_parent_does_not_grant_its_group_write_access() {
    let (directory, file, group_access) = desired_modes(0o713);
    assert!(!group_access);
    assert_eq!(directory.as_raw_mode() as u64, 0o3703);
    assert_eq!(directory.as_raw_mode() as u64 & 0o070, 0);
    assert_eq!(file.as_raw_mode() as u64 & 0o060, 0);
}

#[test]
fn asymmetric_access_needs_parent_group_membership() {
    let parent_group = getegid();
    assert_eq!(
        required_lock_group(0o2770, false, parent_group)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        required_lock_group(0o2770, true, parent_group).unwrap(),
        Some(parent_group)
    );
    assert_eq!(
        required_lock_group(0o2713, false, parent_group)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(
        required_lock_group(0o1777, false, parent_group)
            .unwrap()
            .is_none()
    );
    assert!(
        required_lock_group(0o1777, true, parent_group)
            .unwrap()
            .is_none()
    );
    let (directory, file, _) = desired_modes(0o1777);
    assert_eq!(directory.as_raw_mode() as u64, 0o1777);
    assert_eq!(file.as_raw_mode() as u64, 0o666);
    assert_eq!(
        required_lock_group(0o713, false, parent_group)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn readless_shared_parent_does_not_expose_lock_basenames() {
    let (directory, file, group_access) = desired_modes(0o733);
    assert!(group_access);
    assert_eq!(directory.as_raw_mode() as u64, 0o1733);
    assert_eq!(file.as_raw_mode() as u64, 0o666);

    let output = tempfile::tempdir().unwrap();
    std::fs::set_permissions(output.path(), std::fs::Permissions::from_mode(0o733)).unwrap();
    let public = output.path().join("recipient.pub");
    drop(lock_keygen_basename(&public).unwrap());
    let lock_dir = output.path().join(LOCK_DIRECTORY);
    assert_eq!(
        std::fs::metadata(&lock_dir).unwrap().permissions().mode() & 0o7777,
        0o1733
    );
    assert_eq!(
        std::fs::metadata(lock_dir.join("recipient.pub"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o666
    );
}

#[test]
fn mixed_read_classes_do_not_expose_lock_basenames() {
    for parent_mode in [0o773, 0o737] {
        let (directory, file, group_access) = desired_modes(parent_mode);
        assert!(group_access);
        assert_eq!(directory.as_raw_mode() as u64, 0o1733);
        assert_eq!(file.as_raw_mode() as u64, 0o666);

        let output = tempfile::tempdir().unwrap();
        std::fs::set_permissions(output.path(), std::fs::Permissions::from_mode(parent_mode))
            .unwrap();
        drop(lock_keygen_basename(&output.path().join("recipient.pub")).unwrap());
        let lock_dir = output.path().join(LOCK_DIRECTORY);
        assert_eq!(
            std::fs::metadata(lock_dir).unwrap().permissions().mode() & 0o7777,
            0o1733
        );
    }
}

#[test]
fn owner_recovers_zero_mode_lock_directory_without_changing_umask() {
    let output = tempfile::tempdir().unwrap();
    let lock_dir = output.path().join(LOCK_DIRECTORY);
    std::fs::create_dir(&lock_dir).unwrap();
    std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

    drop(lock_keygen_basename(&output.path().join("recipient.pub")).unwrap());
    assert_eq!(
        std::fs::metadata(&lock_dir).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert!(lock_dir.join("recipient.pub").is_file());
}

#[test]
fn new_lock_objects_recover_from_umask_0777() {
    let output = tempfile::tempdir().unwrap();
    let public = output.path().join("recipient.pub");
    // Re-executes this test binary with a fixed test name, not external input.
    let child = Command::new("/bin/sh")
        .arg("-c")
        .arg("umask 0777; exec \"$0\" --exact \"$1\" --nocapture")
        .arg(std::env::current_exe().unwrap())
        .arg("commands::keygen::v2_publication::unix::tests::lock_under_inherited_umask")
        .env("FLUXENCRYPT_KEYGEN_UMASK_PUBLIC", &public)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    let lock_dir = output.path().join(LOCK_DIRECTORY);
    assert_eq!(
        std::fs::metadata(&lock_dir).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(lock_dir.join("recipient.pub"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
}

#[test]
fn lock_under_inherited_umask() {
    if let Some(public) = std::env::var_os("FLUXENCRYPT_KEYGEN_UMASK_PUBLIC") {
        let lock = lock_keygen_basename(Path::new(&public));
        // The parent launches this isolated test process with umask 0777.
        // Restore a private but readable mask before the coverage runtime
        // writes its profile on process exit.
        let inherited = rustix::process::umask(Mode::from_raw_mode(0o077));
        assert_eq!(inherited.as_raw_mode() as u32 & 0o777, 0o777);
        drop(lock.unwrap());
    }
}

#[test]
fn owner_repairs_overpermissive_lock_objects() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let public = directory.path().join("recipient.pub");
    drop(lock_keygen_basename(&public).unwrap());
    let lock_dir = directory.path().join(LOCK_DIRECTORY);
    let lock_file = lock_dir.join("recipient.pub");
    std::fs::set_permissions(&lock_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(&lock_file, std::fs::Permissions::from_mode(0o666)).unwrap();

    drop(lock_keygen_basename(&public).unwrap());
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&lock_dir), 0o700);
    assert_eq!(mode(&lock_file), 0o600);
}

#[test]
fn obsolete_lock_directory_is_left_untouched() {
    let directory = tempfile::tempdir().unwrap();
    let old = directory.path().join(".fluxencrypt-keygen-locks");
    std::fs::create_dir(&old).unwrap();
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o2755)).unwrap();
    let public = directory.path().join("recipient.pub");
    drop(lock_keygen_basename(&public).unwrap());
    assert_eq!(
        std::fs::metadata(&old).unwrap().permissions().mode() & 0o7777,
        0o2755
    );
    assert!(directory.path().join(LOCK_DIRECTORY).is_dir());
}
