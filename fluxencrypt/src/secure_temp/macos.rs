//! Reject ACL-bearing parents before creating a named secret staging inode.

use rustix::fs::{self, Mode, OFlags};
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

const ACL_TYPE_EXTENDED: libc::c_int = 0x100;

unsafe extern "C" {
    fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut libc::c_void;
    fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
}

pub(super) fn reject_parent_acl(parent: &Path) -> io::Result<()> {
    // O_EXEC permits search-only output directories without requiring read
    // access, matching the keygen lock path's macOS directory handle. The
    // parent owner and path components must be trusted not to mutate the ACL
    // or redirect the subsequent tempfile creation; they control publication.
    let flags = OFlags::from_bits_retain(libc::O_EXEC as _) | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let directory = fs::openat(fs::CWD, parent, flags, Mode::empty())?;
    reject_extended_acl(&directory, "parent directory")
}

pub(super) fn reject_extended_acl(fd: &impl AsRawFd, kind: &'static str) -> io::Result<()> {
    if has_extended_acl(fd)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{kind} has an extended ACL; private staging is unsafe"),
        ));
    }
    Ok(())
}

fn has_extended_acl(fd: &impl AsRawFd) -> io::Result<bool> {
    // SAFETY: `fd` remains open for the call and ACL_TYPE_EXTENDED is the
    // documented macOS access ACL type. A non-null result is owned until freed.
    let acl = unsafe { acl_get_fd_np(fd.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        return if matches!(
            error.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ENOATTR)
        ) {
            Ok(false)
        } else {
            Err(error)
        };
    }
    // SAFETY: acl_get_fd_np returned this owned, non-null pointer. Free it
    // once and do not access it afterward.
    if unsafe { acl_free(acl) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    #[test]
    fn private_temp_remains_acl_free_after_persistence() {
        let directory = tempfile::tempdir().unwrap();
        let mut temporary = crate::secure_tempfile_in(directory.path()).unwrap();
        assert!(!has_extended_acl(temporary.as_file()).unwrap());
        assert_eq!(
            temporary.as_file().metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        temporary.write_all(b"private staging data").unwrap();
        let published = directory.path().join("published.key");
        let file = temporary.persist(&published).unwrap();
        assert!(!has_extended_acl(&file).unwrap());
        assert_eq!(fs::read(&published).unwrap(), b"private staging data");
    }

    #[test]
    fn rejects_inherited_read_acl_before_creating_private_temp() {
        let directory = tempfile::tempdir().unwrap();
        let changed = Command::new("chmod")
            .arg("+a")
            .arg("everyone allow read,file_inherit,only_inherit")
            .arg(directory.path())
            .status()
            .unwrap();
        assert!(changed.success());

        let probe = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        let listing = Command::new("ls")
            .arg("-le")
            .arg(probe.path())
            .output()
            .unwrap();
        assert!(listing.status.success());
        let inherited = String::from_utf8(listing.stdout).unwrap();
        assert!(inherited.contains("everyone"));
        assert!(inherited.contains("allow read"));
        assert!(inherited.contains("inherited"));
        assert!(has_extended_acl(probe.as_file()).unwrap());
        drop(probe);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);

        let error = crate::secure_tempfile_in(directory.path()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("parent directory"));
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn readless_parent_without_acl_supports_private_temp() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o300)).unwrap();
        let temporary = crate::secure_tempfile_in(directory.path()).unwrap();
        assert!(!has_extended_acl(temporary.as_file()).unwrap());
        drop(temporary);
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
}
