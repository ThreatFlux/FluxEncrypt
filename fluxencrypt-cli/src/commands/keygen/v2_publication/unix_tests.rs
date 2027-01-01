use super::*;

#[cfg(unix)]
fn run_lock_test_in_child(test_name: &str, marker: &str, directory: &Path) {
    use std::process::Command;
    use std::time::{Duration, Instant};

    // Re-executes this test binary with a fixed test name, not external input.
    let test_binary = std::fs::canonicalize(std::env::args_os().next().unwrap()).unwrap();
    let mut child = Command::new(test_binary)
        .arg("--exact")
        .arg(test_name)
        .arg("--nocapture")
        .env(marker, "1")
        .current_dir(directory)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "lock test child failed: {status}");
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().unwrap();
            panic!("lock test child timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn bare_relative_public_basename_uses_current_directory() {
    const MARKER: &str = "FLUXENCRYPT_TEST_BARE_RELATIVE_LOCK";
    if std::env::var_os(MARKER).is_some() {
        let _lock = lock_keygen_basename(Path::new("bare-relative.pub")).unwrap();
        assert!(Path::new(".fluxencrypt-keygen-locks-v2/bare-relative.pub").is_file());
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    run_lock_test_in_child(
        &format!(
            "{}::bare_relative_public_basename_uses_current_directory",
            module_path!().split_once("::").unwrap().1
        ),
        MARKER,
        directory.path(),
    );
    assert!(
        directory
            .path()
            .join(".fluxencrypt-keygen-locks-v2/bare-relative.pub")
            .is_file()
    );
}

#[cfg(unix)]
#[test]
fn group_writable_parent_keeps_shared_lock_access() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o2775)).unwrap();
    let public = directory.path().join("recipient.pub");
    let _lock = lock_keygen_basename(&public).unwrap();
    let parent = fs::metadata(directory.path()).unwrap();
    let lock_directory =
        fs::metadata(directory.path().join(".fluxencrypt-keygen-locks-v2")).unwrap();
    let lock_file = fs::metadata(keygen_lock_path(&public).unwrap()).unwrap();
    assert_eq!(lock_directory.gid(), parent.gid());
    assert_eq!(lock_directory.mode() & 0o3770, 0o3770);
    assert_eq!(lock_file.gid(), parent.gid());
    assert_eq!(lock_file.mode() & 0o660, 0o660);
}

#[cfg(target_os = "linux")]
#[test]
fn near_path_limit_public_name_can_be_locked() {
    use std::os::unix::ffi::OsStrExt;

    let directory = tempfile::tempdir().unwrap();
    let mut parent = directory.path().to_path_buf();
    let target_len = libc::PATH_MAX as usize - 24;
    while parent.as_os_str().as_bytes().len() + 2 <= target_len {
        let remaining = target_len - parent.as_os_str().as_bytes().len() - 1;
        parent.push("p".repeat(remaining.min(200)));
        fs::create_dir(&parent).unwrap();
    }
    let public = parent.join("recipient.pub");
    assert!(public.as_os_str().as_bytes().len() < libc::PATH_MAX as usize);
    assert!(
        parent
            .join(".fluxencrypt-keygen-locks-v2/recipient.pub")
            .as_os_str()
            .as_bytes()
            .len()
            >= libc::PATH_MAX as usize
    );
    let _lock = lock_keygen_basename(&public).unwrap();
}

#[cfg(unix)]
#[test]
fn fifo_lock_path_is_rejected_without_blocking() {
    const MARKER: &str = "FLUXENCRYPT_TEST_FIFO_LOCK";
    if std::env::var_os(MARKER).is_some() {
        let _lock = lock_keygen_basename(Path::new("ordinary.pub")).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(".fluxencrypt-keygen-locks-v2/fifo.pub")
                .status()
                .unwrap()
                .success()
        );
        assert!(lock_keygen_basename(Path::new("fifo.pub")).is_err());
        fs::write("fifo-test-ran", b"ok").unwrap();
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    run_lock_test_in_child(
        &format!(
            "{}::fifo_lock_path_is_rejected_without_blocking",
            module_path!().split_once("::").unwrap().1
        ),
        MARKER,
        directory.path(),
    );
    assert!(directory.path().join("fifo-test-ran").is_file());
}

#[cfg(unix)]
#[test]
fn hard_linked_lock_file_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    drop(lock_keygen_basename(&public).unwrap());
    fs::hard_link(
        keygen_lock_path(&public).unwrap(),
        directory.path().join("other-file"),
    )
    .unwrap();
    assert!(lock_keygen_basename(&public).is_err());
}
