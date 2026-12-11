//! Private temporary files shared by core staging and CLI key export.

use std::path::Path;
use std::path::PathBuf;

/// Resolve an existing parent once before creating a sibling staging file and
/// publishing it. On Windows, canonicalization also supplies the verbatim path
/// prefix needed by the final rename when the destination exceeds MAX_PATH.
pub fn publication_path(destination: &Path) -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    {
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = destination.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Missing destination filename",
            )
        })?;
        Ok(std::fs::canonicalize(parent)?.join(name))
    }
    #[cfg(not(windows))]
    {
        Ok(destination.to_path_buf())
    }
}

#[cfg(any(windows, test))]
struct AccessAllowedAce<'a> {
    flags: u8,
    mask: u32,
    sid: &'a [u8],
}

/// Parse a complete access-allowed ACE and exactly one structurally valid SID
/// without reading outside the copied ACL bytes.
#[cfg(any(windows, test))]
fn checked_access_allowed_ace(acl: &[u8], ace_offset: usize) -> Option<AccessAllowedAce<'_>> {
    const ACE_PREFIX_LEN: usize = 8; // ACE_HEADER and access mask.
    const SID_PREFIX_LEN: usize = 8; // Revision, count, and identifier authority.
    let header = acl.get(ace_offset..ace_offset.checked_add(4)?)?;
    let ace_size = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let ace = acl.get(ace_offset..ace_offset.checked_add(ace_size)?)?;
    if ace.len() < ACE_PREFIX_LEN + SID_PREFIX_LEN || ace[0] != 0 {
        return None;
    }
    let sid = &ace[ACE_PREFIX_LEN..];
    let subauthorities = usize::from(sid[1]);
    if sid[0] != 1 // SID revision.
        || subauthorities > 15
        || sid.len() != SID_PREFIX_LEN + 4 * subauthorities
    {
        return None;
    }
    Some(AccessAllowedAce {
        flags: ace[1],
        mask: u32::from_le_bytes(ace[4..8].try_into().ok()?),
        sid,
    })
}

/// Return the SID only when the ACE grants exactly the requested access and
/// carries no inherited or other unexpected flags.
#[cfg(any(windows, test))]
fn checked_access_allowed_ace_sid(
    acl: &[u8],
    ace_offset: usize,
    expected_mask: u32,
) -> Option<&[u8]> {
    let ace = checked_access_allowed_ace(acl, ace_offset)?;
    (ace.flags == 0 && ace.mask == expected_mask).then_some(ace.sid)
}

/// Create a private temporary file in `parent`, removed on drop unless persisted.
///
/// Verifies tempfile's private Unix permissions before callers can write secret
/// data. On macOS, rejects parents with extended ACLs before a staging inode
/// exists and verifies the new inode's ACL as well.
#[cfg(not(windows))]
pub fn secure_tempfile_in(parent: &Path) -> std::io::Result<tempfile::NamedTempFile> {
    #[cfg(target_os = "macos")]
    macos::reject_parent_acl(parent)?;
    let temporary = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    reject_non_private_unix_mode(temporary.as_file())?;
    #[cfg(target_os = "macos")]
    macos::reject_extended_acl(temporary.as_file(), "staging file")?;
    Ok(temporary)
}

#[cfg(unix)]
fn reject_non_private_unix_mode(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    // Read the opened inode, not its path. Some filesystems derive effective
    // modes from mount options and do not honor tempfile's requested 0600.
    let mode = file.metadata()?.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("private temporary file mode must be 0600, got {mode:03o}"),
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod unix_mode_tests {
    use super::reject_non_private_unix_mode;
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rejects_broadened_read_permissions_on_open_inode() {
        let temporary = tempfile::NamedTempFile::new().unwrap();
        assert!(reject_non_private_unix_mode(temporary.as_file()).is_ok());
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            reject_non_private_unix_mode(temporary.as_file())
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}

#[cfg(target_os = "macos")]
// macOS ACL inspection needs audited Libc calls before any secret is written.
#[allow(unsafe_code)]
mod macos;

/// Number of distinct principals to grant access to a private temporary file.
///
/// # Safety
/// Both pointers must refer to valid SIDs that remain live for this call.
#[cfg(windows)]
unsafe fn private_acl_ace_count(
    user_sid: windows_sys::Win32::Security::PSID,
    system_sid: windows_sys::Win32::Security::PSID,
) -> u32 {
    // SAFETY: The caller guarantees both SIDs are valid for this comparison.
    if unsafe { windows_sys::Win32::Security::EqualSid(user_sid, system_sid) } != 0 {
        1
    } else {
        2
    }
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::secure_tempfile_in;

#[cfg(all(test, windows))]
pub(crate) mod tests;

#[cfg(test)]
mod ace_validation_tests {
    use super::{checked_access_allowed_ace, checked_access_allowed_ace_sid};

    #[test]
    fn rejects_truncated_ace_and_sid_outside_acl() {
        const MASK: u32 = 0x0012_3456;
        // An ACL header followed by an access-allowed ACE for LocalSystem.
        let mut acl = vec![0u8; 8];
        let mut ace = [0u8; 20];
        let ace_size = ace.len() as u16;
        ace[2..4].copy_from_slice(&ace_size.to_le_bytes());
        ace[4..8].copy_from_slice(&MASK.to_le_bytes());
        ace[8..].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        acl.extend_from_slice(&ace);
        assert_eq!(
            checked_access_allowed_ace_sid(&acl, 8, MASK),
            Some(&ace[8..])
        );

        assert_eq!(checked_access_allowed_ace_sid(&acl[..27], 8, MASK), None);
        assert_eq!(checked_access_allowed_ace_sid(&acl, usize::MAX, MASK), None);
        assert_eq!(checked_access_allowed_ace_sid(&acl, 8, MASK ^ 1), None);

        let mut malformed = acl.clone();
        malformed[10..12].copy_from_slice(&24u16.to_le_bytes());
        assert_eq!(checked_access_allowed_ace_sid(&malformed, 8, MASK), None);
        malformed[10..12].copy_from_slice(&12u16.to_le_bytes());
        assert_eq!(checked_access_allowed_ace_sid(&malformed, 8, MASK), None);

        let mut malformed = acl.clone();
        malformed[8] = 1; // Deny ACE, which has a different contract.
        assert_eq!(checked_access_allowed_ace_sid(&malformed, 8, MASK), None);
        malformed[8] = 0;
        malformed[9] = 0x10; // Inherited ACE; allowed only by the test parser.
        assert_eq!(checked_access_allowed_ace_sid(&malformed, 8, MASK), None);
        let inherited = checked_access_allowed_ace(&malformed, 8).unwrap();
        assert_eq!(inherited.flags, 0x10);
        assert_eq!(inherited.mask, MASK);
        assert_eq!(inherited.sid, &ace[8..]);

        let mut malformed = acl.clone();
        malformed[16] = 2; // Unknown SID revision.
        assert_eq!(checked_access_allowed_ace_sid(&malformed, 8, MASK), None);
        malformed[16] = 1;
        malformed[17] = 16; // More than the permitted 15 subauthorities.
        assert_eq!(checked_access_allowed_ace_sid(&malformed, 8, MASK), None);
        malformed[17] = 2; // Claimed SID length exceeds the ACE.
        assert_eq!(checked_access_allowed_ace_sid(&malformed, 8, MASK), None);
    }
}
