//! POSIX ACL inheritance can give a named user or group more access to a lock
//! than to its output directory. Reject ACL-bearing namespaces until the full
//! parent and inherited ACL policies can be compared safely.

use std::io;
use std::os::fd::AsFd;

#[cfg(target_os = "linux")]
use rustix::fs;
#[cfg(target_os = "linux")]
use rustix::io::Errno;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

#[cfg(target_os = "linux")]
const ACL_NAMES: [&str; 2] = ["system.posix_acl_access", "system.posix_acl_default"];

#[cfg(target_os = "linux")]
pub(super) fn reject_extended_acl(fd: &impl AsFd, kind: &'static str) -> io::Result<()> {
    // Parent and lock directories use O_PATH so they need no directory read
    // permission. Linux fgetxattr rejects O_PATH with EBADF, so procfs is
    // needed to inspect the pinned inode without re-traversing a replaceable
    // output directory entry.
    let pinned = format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd());
    for name in ACL_NAMES {
        match fs::getxattr_query(pinned.as_str(), name) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("keygen lock {kind} has an unsupported extended POSIX ACL"),
                ));
            }
            Err(Errno::NODATA | Errno::OPNOTSUPP) => {}
            Err(Errno::NOENT | Errno::NOTDIR) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Linux keygen needs procfs at /proc/self/fd to inspect pinned ACLs",
                ));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn reject_extended_acl(_fd: &impl AsFd, _kind: &'static str) -> io::Result<()> {
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use rustix::fs::XattrFlags;

    fn extended_acl() -> Vec<u8> {
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in [
            (0x01u16, 0o7u16, u32::MAX),
            (0x02, 0o7, 1003),
            (0x04, 0o5, u32::MAX),
            (0x10, 0o7, u32::MAX),
            (0x20, 0o0, u32::MAX),
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&permissions.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        acl
    }

    #[test]
    fn access_acl_is_rejected_before_creating_locks() {
        let output = tempfile::tempdir().unwrap();
        fs::setxattr(
            output.path(),
            ACL_NAMES[0],
            &extended_acl(),
            XattrFlags::empty(),
        )
        .unwrap();
        let err =
            super::super::lock_keygen_basename(&output.path().join("recipient.pub")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!output.path().join(super::super::LOCK_DIRECTORY).exists());
    }

    #[test]
    fn default_acl_is_rejected_before_creating_locks() {
        let output = tempfile::tempdir().unwrap();
        fs::setxattr(
            output.path(),
            ACL_NAMES[1],
            &extended_acl(),
            XattrFlags::empty(),
        )
        .unwrap();
        let err =
            super::super::lock_keygen_basename(&output.path().join("recipient.pub")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!output.path().join(super::super::LOCK_DIRECTORY).exists());
    }

    #[test]
    fn existing_lock_directory_acl_is_rejected() {
        let output = tempfile::tempdir().unwrap();
        let public = output.path().join("recipient.pub");
        drop(super::super::lock_keygen_basename(&public).unwrap());
        let lock_dir = output.path().join(super::super::LOCK_DIRECTORY);
        fs::setxattr(
            &lock_dir,
            ACL_NAMES[1],
            &extended_acl(),
            XattrFlags::empty(),
        )
        .unwrap();

        let err = super::super::lock_keygen_basename(&public).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(lock_dir.join("recipient.pub").is_file());
    }

    #[test]
    fn existing_lock_file_acl_is_rejected() {
        let output = tempfile::tempdir().unwrap();
        let public = output.path().join("recipient.pub");
        drop(super::super::lock_keygen_basename(&public).unwrap());
        let lock_file = output
            .path()
            .join(super::super::LOCK_DIRECTORY)
            .join("recipient.pub");
        fs::setxattr(
            &lock_file,
            ACL_NAMES[0],
            &extended_acl(),
            XattrFlags::empty(),
        )
        .unwrap();

        let err = super::super::lock_keygen_basename(&public).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(lock_file.is_file());
    }
}
