use super::*;
use fluxencrypt::RecipientSuite;

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(windows)]
fn acl(path: &Path) -> Vec<String> {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let listing = String::from_utf8(output.stdout).unwrap();
    listing
        .strip_prefix(path.to_str().unwrap())
        .unwrap()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("Successfully processed"))
        .map(str::to_owned)
        .collect()
}

#[cfg(windows)]
fn grant_users_read(path: &Path) {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(["/grant", "*S-1-5-32-545:R"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[cfg(windows)]
fn protect_acl(path: &Path) {
    let output = std::process::Command::new("icacls")
        .arg(path)
        .arg("/inheritance:d")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn new_public_key_has_normal_file_permissions() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    #[cfg(unix)]
    let expected_mode = {
        let reference = directory.path().join("reference.pub");
        fs::write(&reference, b"reference public key").unwrap();
        mode(&reference)
    };
    #[cfg(windows)]
    let expected_acl = {
        let reference = directory.path().join("reference.pub");
        fs::write(&reference, b"reference public key").unwrap();
        acl(&reference)
    };

    write_v2_keypair(
        &pair,
        &public,
        &private,
        ExistingTargets::inspect(&public, &private).unwrap(),
        false,
    )
    .unwrap();
    #[cfg(unix)]
    assert_eq!(mode(&public), expected_mode);
    #[cfg(windows)]
    {
        // Windows may mark the same effective ACEs as inherited or explicit
        // depending on how the temporary directory was created.
        let effective_acl = |entries: Vec<String>| {
            entries
                .into_iter()
                .map(|entry| entry.replace("(I)", ""))
                .collect::<Vec<_>>()
        };
        assert_eq!(effective_acl(acl(&public)), effective_acl(expected_acl));
    }
    assert_eq!(fs::read(&public).unwrap(), pair.public_key().to_bytes());
}

#[test]
fn forced_rotation_preserves_public_permissions() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    fs::write(&public, b"previous public key").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&public, fs::Permissions::from_mode(0o640)).unwrap();
    }
    #[cfg(windows)]
    grant_users_read(&public);
    #[cfg(windows)]
    let old_acl = acl(&public);
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();

    write_v2_keypair(
        &pair,
        &public,
        &private,
        ExistingTargets::inspect(&public, &private).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(fs::read(&public).unwrap(), pair.public_key().to_bytes());
    #[cfg(unix)]
    assert_eq!(mode(&public), 0o640);
    #[cfg(windows)]
    assert_eq!(acl(&public), old_acl);
}

#[test]
fn existing_public_path_must_be_regular_and_bounded() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    fs::create_dir(&public).unwrap();
    assert_eq!(
        ExistingTargets::inspect(&public, &private)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    fs::remove_dir(&public).unwrap();
    File::create(&public)
        .unwrap()
        .set_len(MAX_EXISTING_PUBLIC_BYTES + 1)
        .unwrap();
    assert_eq!(
        ExistingTargets::inspect(&public, &private)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn same_basename_is_locked_across_distinct_handles() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let first = lock_keygen_basename(&public).unwrap();
    let second = OpenOptions::new()
        .read(true)
        .write(true)
        .open(keygen_lock_path(&public).unwrap())
        .unwrap();
    assert!(matches!(
        second.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(first);
    second.try_lock().unwrap();
}

#[test]
fn long_public_basename_has_a_bounded_lock_filename() {
    let directory = tempfile::tempdir().unwrap();
    let name = "x".repeat(246);
    let public =
        fluxencrypt::publication_path(&directory.path().join(format!("{name}.pub"))).unwrap();
    let private =
        fluxencrypt::publication_path(&directory.path().join(format!("{name}.fek"))).unwrap();
    fs::write(&public, b"existing public").unwrap();
    fs::write(&private, b"existing private").unwrap();
    assert_eq!(
        keygen_lock_path(&public).unwrap().file_name(),
        public.file_name()
    );
    let lock = lock_keygen_basename(&public).unwrap();
    drop(lock);
}

#[cfg(windows)]
#[test]
fn windows_case_aliases_share_keygen_lock() {
    let directory = tempfile::tempdir().unwrap();
    let first_path = directory.path().join("Recipient.pub");
    let first = lock_keygen_basename(&first_path).unwrap();
    let second_path = directory.path().join("recipient.pub");
    let second = OpenOptions::new()
        .read(true)
        .write(true)
        .open(keygen_lock_path(&second_path).unwrap())
        .unwrap();
    assert!(matches!(
        second.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(first);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_normalization_aliases_share_keygen_lock() {
    let directory = tempfile::tempdir().unwrap();
    let first_path = directory.path().join("recipient-\u{e9}.pub");
    let first = lock_keygen_basename(&first_path).unwrap();
    let second_path = directory.path().join("recipient-e\u{301}.pub");
    let second = OpenOptions::new()
        .read(true)
        .write(true)
        .open(keygen_lock_path(&second_path).unwrap())
        .unwrap();
    assert!(matches!(
        second.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(first);
}

#[test]
fn failed_private_publication_restores_previous_public_key() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    std::fs::write(&public, b"previous public key").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&public, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    grant_users_read(&public);
    #[cfg(windows)]
    protect_acl(&public);
    #[cfg(windows)]
    let old_acl = acl(&public);
    std::fs::create_dir(&private).unwrap();
    let existing = ExistingTargets::inspect(&public, &private).unwrap();
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();

    assert!(write_v2_keypair(&pair, &public, &private, existing, false).is_err());
    assert_eq!(std::fs::read(&public).unwrap(), b"previous public key");
    #[cfg(unix)]
    assert_eq!(mode(&public), 0o644);
    #[cfg(windows)]
    assert_eq!(acl(&public), old_acl);
    assert!(private.is_dir());
}

#[test]
fn forced_rotation_failure_keeps_previous_pair() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    let previous = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    std::fs::write(&public, previous.public_key().to_bytes()).unwrap();
    std::fs::write(&private, previous.private_key().to_bytes()).unwrap();
    let prior_public = std::fs::read(&public).unwrap();
    let prior_private = std::fs::read(&private).unwrap();
    let next = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let source = File::open(&public).unwrap();
    let staged_public =
        stage_public(&public, &next.public_key().to_bytes(), Some(&source)).unwrap();
    let staged_private = stage_private(&private, &next.private_key().to_bytes()).unwrap();
    let existing = ExistingTargets::inspect(&public, &private).unwrap();
    let backup = backup_public(&public, &source).unwrap();
    drop(source);

    let result = publish_staged(
        staged_public,
        staged_private,
        Some(backup),
        PublicationTargets {
            public: &public,
            private: &private,
            existing,
        },
        |_, _, _| {
            assert_eq!(
                std::fs::read(&public).unwrap(),
                next.public_key().to_bytes()
            );
            Err(io::Error::other("injected private publication failure"))
        },
    );
    assert_eq!(
        result.unwrap_err().to_string(),
        "injected private publication failure"
    );
    assert_eq!(std::fs::read(&public).unwrap(), prior_public);
    assert_eq!(std::fs::read(&private).unwrap(), prior_private);
}

#[cfg(target_os = "linux")]
fn set_linux_mask_acl(path: &Path) {
    use rustix::fs::{self as rustix_fs, XattrFlags};
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
    let mut entries = 2u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in [
        (1u16, 6u16, u32::MAX),
        (2, 6, 65_534),
        (4, 4, u32::MAX),
        (16, 6, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        entries.extend_from_slice(&tag.to_le_bytes());
        entries.extend_from_slice(&permissions.to_le_bytes());
        entries.extend_from_slice(&id.to_le_bytes());
    }
    rustix_fs::setxattr(
        path,
        "system.posix_acl_access",
        &entries,
        XattrFlags::empty(),
    )
    .unwrap();
}

#[cfg(target_os = "linux")]
fn linux_acl(file: &File) -> Vec<u8> {
    use rustix::fs;

    let size = fs::fgetxattr_query(file, "system.posix_acl_access").unwrap();
    let mut bytes = vec![0u8; size];
    let written = fs::fgetxattr(file, "system.posix_acl_access", &mut bytes).unwrap();
    bytes.truncate(written);
    bytes
}

#[cfg(target_os = "linux")]
#[test]
fn extended_posix_acl_survives_public_rotation_and_rollback() {
    use std::os::unix::fs::MetadataExt;

    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    let previous = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    fs::write(&public, previous.public_key().to_bytes()).unwrap();
    // ACL_MASK is rw while ACL_GROUP_OBJ is read-only. The visible group
    // mode is therefore rw even though the owning group cannot write.
    set_linux_mask_acl(&public);
    let original_acl = linux_acl(&File::open(&public).unwrap());
    let original = fs::metadata(&public).unwrap();
    assert_eq!(original.mode() & 0o770, 0o660);

    let next = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let source = File::open(&public).unwrap();
    let staged = stage_public(&public, &next.public_key().to_bytes(), Some(&source)).unwrap();
    let backup = backup_public(&public, &source).unwrap();
    for file in [staged.as_file(), backup.as_file()] {
        let metadata = file.metadata().unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
            (original.uid(), original.gid(), original.mode() & 0o7777)
        );
        assert_eq!(linux_acl(file), original_acl);
    }

    let staged_private = stage_private(&private, &next.private_key().to_bytes()).unwrap();
    let result = publish_staged(
        staged,
        staged_private,
        Some(backup),
        PublicationTargets {
            public: &public,
            private: &private,
            existing: ExistingTargets {
                public: true,
                private: false,
            },
        },
        |_, _, _| Err(io::Error::other("injected private publication failure")),
    );
    assert!(result.is_err());
    assert_eq!(fs::read(&public).unwrap(), previous.public_key().to_bytes());
    assert_eq!(linux_acl(&File::open(&public).unwrap()), original_acl);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_acl_survives_public_rotation_and_rollback() {
    use std::process::Command;

    fn acl(path: &Path) -> String {
        let output = Command::new("ls").arg("-le").arg(path).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    let previous = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    fs::write(&public, previous.public_key().to_bytes()).unwrap();
    let changed = Command::new("chmod")
        .arg("+a")
        .arg("everyone deny write")
        .arg(&public)
        .status()
        .unwrap();
    assert!(changed.success());
    assert!(acl(&public).contains("everyone deny write"));

    let next = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let source = File::open(&public).unwrap();
    let staged = stage_public(&public, &next.public_key().to_bytes(), Some(&source)).unwrap();
    let backup = backup_public(&public, &source).unwrap();
    for file in [&staged, &backup] {
        assert!(acl(file.path()).contains("everyone deny write"));
    }

    let staged_private = stage_private(&private, &next.private_key().to_bytes()).unwrap();
    let result = publish_staged(
        staged,
        staged_private,
        Some(backup),
        PublicationTargets {
            public: &public,
            private: &private,
            existing: ExistingTargets {
                public: true,
                private: false,
            },
        },
        |_, _, _| Err(io::Error::other("injected private publication failure")),
    );
    assert!(result.is_err());
    assert_eq!(fs::read(&public).unwrap(), previous.public_key().to_bytes());
    assert!(acl(&public).contains("everyone deny write"));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_rotation_rejects_newly_inherited_write_ace_before_publication() {
    use std::process::Command;

    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    let previous = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let old_public = previous.public_key().to_bytes();
    let old_private = previous.private_key().to_bytes();
    fs::write(&public, &old_public).unwrap();
    fs::write(&private, &old_private).unwrap();

    // The old key predates this directory's inheritable ACE. fcopyfile
    // merges it into new tempfiles, so rotation must fail before publication.
    let changed = Command::new("chmod")
        .arg("+a")
        .arg("everyone allow write,file_inherit,only_inherit")
        .arg(directory.path())
        .status()
        .unwrap();
    assert!(changed.success());
    let probe = NamedTempFile::new_in(directory.path()).unwrap();
    let listing = Command::new("ls")
        .arg("-le")
        .arg(probe.path())
        .output()
        .unwrap();
    assert!(listing.status.success());
    assert!(
        String::from_utf8(listing.stdout)
            .unwrap()
            .contains("inherited")
    );

    let next = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let error = write_v2_keypair(
        &next,
        &public,
        &private,
        ExistingTargets::inspect(&public, &private).unwrap(),
        false,
    )
    .unwrap_err();
    assert!(error.to_string().contains("public key access policy"));
    assert_eq!(fs::read(&public).unwrap(), old_public);
    assert_eq!(fs::read(&private).unwrap(), old_private);
}

#[test]
fn rollback_failure_retains_public_backup_for_recovery() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    fs::write(&public, b"previous public key").unwrap();
    let source = File::open(&public).unwrap();
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let staged_public =
        stage_public(&public, &pair.public_key().to_bytes(), Some(&source)).unwrap();
    let staged_private = stage_private(&private, &pair.private_key().to_bytes()).unwrap();
    let backup = backup_public(&public, &source).unwrap();
    drop(source);
    let existing = ExistingTargets::inspect(&public, &private).unwrap();

    let error = publish_staged(
        staged_public,
        staged_private,
        Some(backup),
        PublicationTargets {
            public: &public,
            private: &private,
            existing,
        },
        |_, _, _| {
            fs::remove_file(&public).unwrap();
            fs::create_dir(&public).unwrap();
            Err(io::Error::other("injected private publication failure"))
        },
    )
    .err()
    .unwrap()
    .to_string();
    let recovery = error
        .split("previous public key retained at ")
        .nth(1)
        .unwrap();
    assert_eq!(fs::read(recovery).unwrap(), b"previous public key");
    assert!(public.is_dir());
    assert!(!private.exists());
}

#[test]
fn absent_public_path_cannot_be_clobbered_after_check() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("recipient.pub");
    let private = directory.path().join("recipient.fek");
    let existing = ExistingTargets::inspect(&public, &private).unwrap();
    std::fs::write(&public, b"other writer's public key").unwrap();
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();

    assert!(write_v2_keypair(&pair, &public, &private, existing, false).is_err());
    assert_eq!(
        std::fs::read(&public).unwrap(),
        b"other writer's public key"
    );
    assert!(!private.exists());
}
