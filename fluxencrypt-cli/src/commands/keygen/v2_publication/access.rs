//! Preserve the access policy of an existing public key on staged and backup
//! inodes before either is published.

use std::fs::File;
use std::io;

#[cfg(target_os = "linux")]
pub(super) fn copy_unix_access(source: &File, destination: &File) -> io::Result<()> {
    use rustix::fs::{self, Gid, Uid, XattrFlags};
    use rustix::io::Errno;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const ACCESS_ACL: &str = "system.posix_acl_access";
    const MAX_ACL_BYTES: usize = 64 * 1024;

    fn acl(file: &File) -> io::Result<Option<Vec<u8>>> {
        let size = match fs::fgetxattr_query(file, ACCESS_ACL) {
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
        let bytes = fs::fgetxattr(file, ACCESS_ACL, vec![0u8; size])?;
        Ok(Some(bytes))
    }

    let original = source.metadata()?;
    let original_acl = acl(source)?;
    let staged = destination.metadata()?;
    let owner = (original.uid() != staged.uid()).then(|| Uid::from_raw(original.uid()));
    let group = (original.gid() != staged.gid()).then(|| Gid::from_raw(original.gid()));
    if owner.is_some() || group.is_some() {
        fs::fchown(destination, owner, group)?;
    }

    // NamedTempFile may inherit a default ACL from its directory. Remove it
    // before applying the source policy so its named entries cannot survive a
    // mode-only copy. Reapply the source ACL before chmod; the source mode's
    // group bits are the ACL mask, not the owning group's effective access.
    if acl(destination)?.is_some() {
        fs::fremovexattr(destination, ACCESS_ACL)?;
    }
    if let Some(bytes) = original_acl.as_ref() {
        fs::fsetxattr(destination, ACCESS_ACL, bytes, XattrFlags::empty())?;
    }
    destination.set_permissions(original.permissions())?;

    let final_metadata = destination.metadata()?;
    if (
        final_metadata.uid(),
        final_metadata.gid(),
        final_metadata.mode() & 0o7777,
    ) != (original.uid(), original.gid(), original.mode() & 0o7777)
        || acl(destination)? != original_acl
        || {
            let current = source.metadata()?;
            (current.uid(), current.gid(), current.mode() & 0o7777)
                != (original.uid(), original.gid(), original.mode() & 0o7777)
        }
        || acl(source)? != original_acl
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
    use std::os::unix::fs::MetadataExt;

    let original = source.metadata()?;
    let state = fs::copyfile_state_alloc()?;
    // SAFETY: `state` was allocated by copyfile_state_alloc and is freed once
    // after fcopyfile returns. SECURITY copies stat ownership/mode and ACL,
    // but not the public key's data, into the already-written staged inode.
    let copied = unsafe { fs::fcopyfile(source, destination, state, CopyfileFlags::SECURITY) };
    let freed = unsafe { fs::copyfile_state_free(state) };
    copied?;
    freed?;

    let staged = destination.metadata()?;
    if (staged.uid(), staged.gid(), staged.mode() & 0o7777)
        != (original.uid(), original.gid(), original.mode() & 0o7777)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "public key ownership or mode changed during staging",
        ));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn copy_unix_access(_source: &File, _destination: &File) -> io::Result<()> {
    // An ACL cannot be verified by mode bits alone on these platforms.
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "public key access preservation is unsupported on this Unix platform",
    ))
}
