use super::*;
use fluxencrypt::RecipientSuite;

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
