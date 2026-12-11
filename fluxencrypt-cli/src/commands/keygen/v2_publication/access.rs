//! Preserve the access policy of an existing public key on staged and backup
//! inodes before either is published.

use std::fs::File;
use std::io;

#[cfg(target_os = "linux")]
const LINUX_ACCESS_ACL: &str = "system.posix_acl_access";

#[cfg(target_os = "linux")]
#[derive(PartialEq, Eq)]
enum LinuxAclPolicy {
    Enabled(Option<Vec<u8>>),
    Disabled,
}

#[cfg(target_os = "linux")]
fn linux_acl_bytes(file: &File) -> io::Result<Option<Vec<u8>>> {
    use rustix::fs;
    use rustix::io::Errno;

    const MAX_ACL_BYTES: usize = 64 * 1024;
    let size = match fs::fgetxattr_query(file, LINUX_ACCESS_ACL) {
        Ok(size) if size <= MAX_ACL_BYTES && size > 0 => size,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid public key ACL",
            ));
        }
        Err(Errno::NODATA) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = vec![0u8; size];
    let written = fs::fgetxattr(file, LINUX_ACCESS_ACL, &mut bytes)?;
    bytes.truncate(written);
    Ok(Some(bytes))
}

#[cfg(target_os = "linux")]
pub(super) fn linux_acl_supported(file: &File) -> io::Result<bool> {
    Ok(matches!(
        linux_acl_policy(file)?,
        LinuxAclPolicy::Enabled(_)
    ))
}

#[cfg(target_os = "linux")]
fn linux_acl_policy(file: &File) -> io::Result<LinuxAclPolicy> {
    match linux_acl_bytes(file) {
        Ok(acl) => Ok(LinuxAclPolicy::Enabled(acl)),
        Err(error) if error.raw_os_error() == Some(libc::EOPNOTSUPP) => {
            Ok(LinuxAclPolicy::Disabled)
        }
        Err(error) => Err(error),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn same_unix_access_metadata(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;

    (left.uid(), left.gid(), left.mode() & 0o7777)
        == (right.uid(), right.gid(), right.mode() & 0o7777)
}

#[cfg(target_os = "linux")]
fn copy_linux_owner_group(original: &std::fs::Metadata, destination: &File) -> io::Result<()> {
    use rustix::fs::{self, Gid, Uid};
    use std::os::unix::fs::MetadataExt;

    let staged = destination.metadata()?;
    let owner = (original.uid() != staged.uid()).then(|| Uid::from_raw(original.uid()));
    let group = (original.gid() != staged.gid()).then(|| Gid::from_raw(original.gid()));
    if owner.is_some() || group.is_some() {
        fs::fchown(destination, owner, group)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn copy_linux_acl(destination: &File, original_acl: Option<&[u8]>) -> io::Result<()> {
    use rustix::fs::{self, XattrFlags};

    // NamedTempFile may inherit a default ACL from its directory. Remove it
    // before applying the source policy so its named entries cannot survive a
    // mode-only copy. Reapply the source ACL before chmod; the source mode's
    // group bits are the ACL mask, not the owning group's effective access.
    if linux_acl_bytes(destination)?.is_some() {
        fs::fremovexattr(destination, LINUX_ACCESS_ACL)?;
    }
    if let Some(bytes) = original_acl {
        fs::fsetxattr(destination, LINUX_ACCESS_ACL, bytes, XattrFlags::empty())?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn copy_unix_access(source: &File, destination: &File) -> io::Result<()> {
    copy_linux_access_with_policy(source, destination, linux_acl_policy)
}

#[cfg(target_os = "linux")]
fn copy_linux_access_with_policy(
    source: &File,
    destination: &File,
    acl_policy: impl Fn(&File) -> io::Result<LinuxAclPolicy>,
) -> io::Result<()> {
    let original = source.metadata()?;
    let original_acl = acl_policy(source)?;
    let destination_acl = acl_policy(destination)?;
    apply_linux_access_policy(&original, &original_acl, &destination_acl, destination)?;
    destination.set_permissions(original.permissions())?;

    if !linux_access_matches(destination, &original, &original_acl, &acl_policy)?
        || !linux_access_matches(source, &original, &original_acl, &acl_policy)?
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "public key access policy changed during staging",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_linux_access_policy(
    original: &std::fs::Metadata,
    original_acl: &LinuxAclPolicy,
    destination_acl: &LinuxAclPolicy,
    destination: &File,
) -> io::Result<()> {
    match (original_acl, destination_acl) {
        (LinuxAclPolicy::Enabled(acl), LinuxAclPolicy::Enabled(_)) => {
            copy_linux_owner_group(original, destination)?;
            copy_linux_acl(destination, acl.as_deref())?;
        }
        (LinuxAclPolicy::Disabled, LinuxAclPolicy::Disabled) => {
            copy_linux_owner_group(original, destination)?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "public key ACL support differs between source and staged files",
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_access_matches(
    file: &File,
    original: &std::fs::Metadata,
    expected_acl: &LinuxAclPolicy,
    acl_policy: &impl Fn(&File) -> io::Result<LinuxAclPolicy>,
) -> io::Result<bool> {
    Ok(
        same_unix_access_metadata(&file.metadata()?, original)
            && &acl_policy(file)? == expected_acl,
    )
}

#[cfg(all(test, target_os = "linux"))]
mod linux_policy_tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn acl_disabled_staged_and_backup_files_copy_owner_group_and_mode() {
        let directory = tempfile::tempdir().unwrap();
        let source_path = directory.path().join("source.pub");
        std::fs::write(&source_path, b"public key").unwrap();
        std::fs::set_permissions(&source_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let source = File::open(&source_path).unwrap();
        let expected = source.metadata().unwrap();

        // Simulate a noacl mount's query result while exercising real fchown,
        // fchmod, and metadata checks for both replacement and rollback files.
        for name in ["staged.pub", "backup.pub"] {
            let path = directory.path().join(name);
            std::fs::write(&path, b"public key").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let destination = File::open(&path).unwrap();
            copy_linux_access_with_policy(&source, &destination, |_| Ok(LinuxAclPolicy::Disabled))
                .unwrap();
            let actual = destination.metadata().unwrap();
            assert_eq!(
                (actual.uid(), actual.gid(), actual.mode() & 0o7777),
                (expected.uid(), expected.gid(), expected.mode() & 0o7777)
            );
        }
    }

    #[test]
    fn acl_disabled_source_rejects_acl_enabled_destination() {
        let directory = tempfile::tempdir().unwrap();
        let source_path = directory.path().join("source.pub");
        let destination_path = directory.path().join("staged.pub");
        std::fs::write(&source_path, b"public key").unwrap();
        std::fs::write(&destination_path, b"public key").unwrap();
        let source = File::open(&source_path).unwrap();
        let destination = File::open(&destination_path).unwrap();
        let source_fd = source.as_raw_fd();
        let error = copy_linux_access_with_policy(&source, &destination, |file| {
            if file.as_raw_fd() == source_fd {
                Ok(LinuxAclPolicy::Disabled)
            } else {
                Ok(LinuxAclPolicy::Enabled(None))
            }
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[cfg(target_os = "macos")]
pub(super) fn copy_unix_access(source: &File, destination: &File) -> io::Result<()> {
    use rustix::fs::{self, CopyfileFlags};
    let original = source.metadata()?;
    let original_acl = macos_acl_bytes(source)?;
    let state = fs::copyfile_state_alloc()?;
    // SAFETY: `state` was allocated by copyfile_state_alloc and is freed once
    // after fcopyfile returns. SECURITY copies stat ownership/mode and ACL,
    // but not the public key's data, into the already-written staged inode.
    let copied = unsafe { fs::fcopyfile(source, destination, state, CopyfileFlags::SECURITY) };
    let freed = unsafe { fs::copyfile_state_free(state) };
    copied?;
    freed?;

    // fcopyfile combines the source's explicit ACEs with ACEs inherited by
    // the destination tempfile. Reject any change in effective access before
    // publishing either the staged file or the rollback backup.
    if !same_unix_access_metadata(&destination.metadata()?, &original)
        || macos_acl_bytes(destination)? != original_acl
        || !same_unix_access_metadata(&source.metadata()?, &original)
        || macos_acl_bytes(source)? != original_acl
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "public key access policy changed during staging",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_acl_bytes(file: &File) -> io::Result<Option<Vec<u8>>> {
    use std::os::fd::AsRawFd;

    const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
    const MAX_ACL_BYTES: usize = 64 * 1024;

    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut libc::c_void;
        fn acl_size(acl: *mut libc::c_void) -> libc::ssize_t;
        fn acl_copy_ext(
            buffer: *mut libc::c_void,
            acl: *mut libc::c_void,
            size: libc::ssize_t,
        ) -> libc::ssize_t;
        fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
    }

    struct Acl(*mut libc::c_void);
    impl Drop for Acl {
        fn drop(&mut self) {
            // SAFETY: acl_get_fd_np allocated this non-null ACL; this is its
            // sole owner and acl_free is called exactly once on every path.
            unsafe { acl_free(self.0) };
        }
    }

    // SAFETY: the file handle remains open for this call, and the documented
    // ACL type requests the file's extended access ACL.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = io::Error::last_os_error();
        return if matches!(
            error.raw_os_error(),
            Some(libc::ENOENT) | Some(libc::ENOATTR)
        ) {
            Ok(None)
        } else {
            Err(error)
        };
    }
    let acl = Acl(acl);
    // SAFETY: `acl` remains live through both serialization calls.
    let size = unsafe { acl_size(acl.0) };
    if size < 0 {
        return Err(io::Error::last_os_error());
    }
    if size as usize > MAX_ACL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "public key ACL too large",
        ));
    }
    let mut bytes = vec![0u8; size as usize];
    // SAFETY: bytes has exactly `size` writable bytes, and `acl` is live.
    let written = unsafe { acl_copy_ext(bytes.as_mut_ptr().cast(), acl.0, size) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    if written != size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete public key ACL",
        ));
    }
    Ok(Some(bytes))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn copy_unix_access(_source: &File, _destination: &File) -> io::Result<()> {
    // An ACL cannot be verified by mode bits alone on these platforms.
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "public key access preservation is unsupported on this Unix platform",
    ))
}
