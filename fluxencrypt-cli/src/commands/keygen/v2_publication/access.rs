//! Preserve the access policy of an existing public key on staged and backup
//! inodes before either is published.

use std::fs::File;
use std::io;

#[cfg(target_os = "linux")]
const LINUX_ACCESS_ACL: &str = "system.posix_acl_access";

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
    match linux_acl_bytes(file) {
        Ok(_) => Ok(true),
        Err(error) if error.raw_os_error() == Some(libc::EOPNOTSUPP) => Ok(false),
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
    let original = source.metadata()?;
    let original_acl = linux_acl_bytes(source)?;
    copy_linux_owner_group(&original, destination)?;
    copy_linux_acl(destination, original_acl.as_deref())?;
    destination.set_permissions(original.permissions())?;

    if !same_unix_access_metadata(&destination.metadata()?, &original)
        || linux_acl_bytes(destination)? != original_acl
        || !same_unix_access_metadata(&source.metadata()?, &original)
        || linux_acl_bytes(source)? != original_acl
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "public key access policy changed during staging",
        ));
    }
    Ok(())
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
