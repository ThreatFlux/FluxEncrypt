//! Private temporary files shared by core staging and CLI key export.

use std::path::Path;

/// Return the SID only when an access-allowed ACE fits within the copied ACL
/// and contains exactly one structurally valid SID.
#[cfg(any(windows, test))]
fn checked_access_allowed_ace_sid(
    acl: &[u8],
    ace_offset: usize,
    expected_mask: u32,
) -> Option<&[u8]> {
    const ACE_PREFIX_LEN: usize = 8; // ACE_HEADER and access mask.
    const SID_PREFIX_LEN: usize = 8; // Revision, count, and identifier authority.
    let header = acl.get(ace_offset..ace_offset.checked_add(4)?)?;
    let ace_size = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let ace = acl.get(ace_offset..ace_offset.checked_add(ace_size)?)?;
    if ace.len() < ACE_PREFIX_LEN + SID_PREFIX_LEN
        || ace[0] != 0 // ACCESS_ALLOWED_ACE_TYPE
        || ace[1] != 0 // No inherited or other ACE flags.
        || u32::from_le_bytes(ace[4..8].try_into().ok()?) != expected_mask
    {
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
    Some(sid)
}

#[cfg(test)]
mod ace_validation_tests {
    use super::checked_access_allowed_ace_sid;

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
        malformed[9] = 1; // Unexpected inheritance flag.
        assert_eq!(checked_access_allowed_ace_sid(&malformed, 8, MASK), None);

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

/// Create a private temporary file in `parent`, removed on drop unless persisted.
///
/// Uses tempfile's private default permissions on non-Windows platforms.
#[cfg(not(windows))]
pub fn secure_tempfile_in(parent: &Path) -> std::io::Result<tempfile::NamedTempFile> {
    tempfile::NamedTempFile::new_in(parent)
}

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

/// Create a private temporary file with a protected DACL at the same instant that
/// the file is opened. Tightening a broadly readable temporary file afterward
/// would leave a window for another user to retain an already-open read handle.
/// Only the process token user and LocalSystem receive access. The stored DACL
/// is verified before returning; unsupported filesystems fail closed.
/// The empty name probe never receives secret data. The file is removed on drop
/// unless persisted by the caller.
#[cfg(windows)]
pub fn secure_tempfile_in(parent: &Path) -> std::io::Result<tempfile::NamedTempFile> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
    };
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS,
        SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, GetSecurityDescriptorLength, GetTokenInformation,
        InitializeSecurityDescriptor, IsValidAcl, IsValidSecurityDescriptor, NO_INHERITANCE, PSID,
        SE_DACL_PROTECTED, SE_SELF_RELATIVE, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SECURITY_MAX_SID_SIZE, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
        TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: OpenProcessToken returned this owned handle.
            unsafe { CloseHandle(self.0) };
        }
    }
    struct LocalAcl(*mut ACL);
    impl Drop for LocalAcl {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: SetEntriesInAclW allocates the ACL with LocalAlloc.
                unsafe { LocalFree(self.0.cast()) };
            }
        }
    }

    let mut token_handle = null_mut();
    // SAFETY: The process pseudo-handle is valid and token_handle is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let token = Token(token_handle);
    let mut token_bytes = 0u32;
    // SAFETY: This first call asks Windows for the required TOKEN_USER size.
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut token_bytes) };
    if (token_bytes as usize) < size_of::<TOKEN_USER>() {
        return Err(std::io::Error::last_os_error());
    }
    // A usize buffer has the alignment required by TOKEN_USER and its SID.
    let words = (token_bytes as usize).div_ceil(size_of::<usize>());
    let mut user_buffer = vec![0usize; words];
    // SAFETY: The aligned buffer is at least token_bytes long and lives until
    // after SetEntriesInAclW has consumed the SID pointer inside it.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            user_buffer.as_mut_ptr().cast::<c_void>(),
            token_bytes,
            &mut token_bytes,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: The successful call populated a TOKEN_USER at this aligned start.
    let user_sid = unsafe { (*(user_buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    if user_sid.is_null() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "No token user SID",
        ));
    }

    let mut system_sid = [0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
    let mut system_sid_len = SECURITY_MAX_SID_SIZE;
    // SAFETY: The aligned fixed buffer is SECURITY_MAX_SID_SIZE bytes long.
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            null_mut(),
            system_sid.as_mut_ptr().cast::<c_void>(),
            &mut system_sid_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }

    let system_sid_ptr = system_sid.as_mut_ptr().cast();
    // SAFETY: Both SID buffers remain live through ACL creation and validation.
    let expected_ace_count = unsafe { private_acl_ace_count(user_sid, system_sid_ptr) };
    let user_is_system = expected_ace_count == 1;

    fn full_access(sid: PSID) -> EXPLICIT_ACCESS_W {
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: sid.cast(),
            },
        }
    }
    let entries = [full_access(user_sid), full_access(system_sid_ptr)];
    let mut acl_ptr = null_mut();
    // SAFETY: Both SID buffers outlive this call; old ACL is deliberately null
    // so inherited parent grants are not copied into the replacement ACL.
    let status =
        unsafe { SetEntriesInAclW(expected_ace_count, entries.as_ptr(), null(), &mut acl_ptr) };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    let acl = LocalAcl(acl_ptr);
    let mut security_descriptor = SECURITY_DESCRIPTOR::default();
    // SAFETY: The descriptor is writable and remains live through CreateFileW.
    if unsafe {
        InitializeSecurityDescriptor(
            (&mut security_descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            1,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: The ACL remains live until after CreateFileW has copied the SD.
    if unsafe {
        SetSecurityDescriptorDacl(
            (&mut security_descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            1,
            acl.0,
            0,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: Disable inherited ACEs as part of the initial file descriptor.
    if unsafe {
        SetSecurityDescriptorControl(
            (&mut security_descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (&mut security_descriptor as *mut SECURITY_DESCRIPTOR).cast(),
        bInheritHandle: 0,
    };

    // Use tempfile's unpredictable name, remove its empty probe, then create
    // the real file atomically with the protected descriptor. CREATE_NEW fails
    // closed if another process wins the name between these two operations.
    // Windows canonicalize returns a verbatim absolute directory path. Use it
    // for the probe and protected create so relative and long paths refer to
    // the same directory without resolving the candidate name after creation.
    let parent = std::fs::canonicalize(parent)?;
    let probe = tempfile::NamedTempFile::new_in(&parent)?;
    let candidate = probe.path().to_path_buf();
    probe.close()?;
    let wide: Vec<u16> = candidate.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: All pointers remain live for the call; CREATE_NEW never opens an
    // existing file, and the DACL is installed at file creation.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_ALL_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a new owned file handle.
    let file = unsafe { std::fs::File::from_raw_handle(handle.cast()) };
    let temp_path = match tempfile::TempPath::try_from_path(&candidate) {
        Ok(path) => path,
        Err(error) => {
            drop(file);
            let _ = std::fs::remove_file(candidate);
            return Err(error);
        }
    };
    let temp = tempfile::NamedTempFile::from_parts(file, temp_path);

    // Confirm that this filesystem actually stored the intended DACL before
    // any secret is written; failure drops and removes the empty temp file.
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: *mut c_void = null_mut();
    // SAFETY: The newly created file handle is valid and out-pointers writable.
    let status = unsafe {
        GetSecurityInfo(
            temp.as_file().as_raw_handle().cast(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    struct Descriptor(*mut c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
            unsafe { LocalFree(self.0) };
        }
    }
    let _descriptor = Descriptor(descriptor);
    let invalid_acl = || {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Temporary file ACL is not restricted",
        )
    };
    if dacl.is_null() || descriptor.is_null() {
        return Err(invalid_acl());
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: descriptor is live and was populated by GetSecurityInfo.
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if control & (SE_DACL_PROTECTED | SE_SELF_RELATIVE) != (SE_DACL_PROTECTED | SE_SELF_RELATIVE) {
        return Err(invalid_acl());
    }
    // SAFETY: GetSecurityInfo returned live pointers into its own allocation.
    // These APIs check descriptor/ACL structure, not individual ACE contents.
    if unsafe { IsValidSecurityDescriptor(descriptor) } == 0 || unsafe { IsValidAcl(dacl) } == 0 {
        return Err(invalid_acl());
    }
    let mut acl_info = ACL_SIZE_INFORMATION::default();
    // SAFETY: dacl points into the live descriptor and acl_info is writable.
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if acl_info.AceCount != expected_ace_count {
        return Err(invalid_acl());
    }
    // GetSecurityInfo owns the self-relative descriptor allocation. The Win32
    // length API is our allocation-size trust boundary; keep every ACE read
    // within that reported descriptor and ACL range.
    // SAFETY: GetSecurityInfo returned a live, structurally valid descriptor.
    let descriptor_len = unsafe { GetSecurityDescriptorLength(descriptor) } as usize;
    let descriptor_start = descriptor as usize;
    let acl_start = dacl as usize;
    let descriptor_end = descriptor_start
        .checked_add(descriptor_len)
        .ok_or_else(invalid_acl)?;
    let acl_len = acl_info.AclBytesInUse as usize;
    let acl_end = acl_start.checked_add(acl_len).ok_or_else(invalid_acl)?;
    if acl_len < size_of::<ACL>() || acl_start < descriptor_start || acl_end > descriptor_end {
        return Err(invalid_acl());
    }
    // SAFETY: The complete ACL header lies in the descriptor range above.
    if acl_len > unsafe { (*dacl).AclSize as usize } {
        return Err(invalid_acl());
    }
    // SAFETY: The ACL and its reported used bytes lie within the live
    // self-relative security descriptor, as checked immediately above.
    let acl_bytes = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), acl_len) };
    let mut saw_user = false;
    let mut saw_system = false;
    for index in 0..acl_info.AceCount {
        let mut ace = null_mut();
        // SAFETY: index is below the ACL's reported ACE count.
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ace_start = ace as usize;
        let ace_offset = ace_start.checked_sub(acl_start).ok_or_else(invalid_acl)?;
        if !ace_start.is_multiple_of(std::mem::align_of::<u32>()) {
            return Err(invalid_acl());
        }
        let sid_bytes = checked_access_allowed_ace_sid(acl_bytes, ace_offset, FILE_ALL_ACCESS)
            .ok_or_else(invalid_acl)?;
        let sid = sid_bytes.as_ptr().cast_mut().cast::<c_void>();
        // SAFETY: The parsed SID and both expected SIDs are valid and live for
        // this comparison. The parsed SID fits entirely within the copied ACL.
        if unsafe { EqualSid(sid, user_sid) } != 0 {
            saw_user = true;
            if user_is_system {
                saw_system = true;
            }
        } else if unsafe { EqualSid(sid, system_sid_ptr) } != 0 {
            saw_system = true;
        } else {
            return Err(invalid_acl());
        }
    }
    if !saw_user || !saw_system {
        return Err(invalid_acl());
    }
    Ok(temp)
}

#[cfg(all(test, windows))]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn private_acl_coalesces_equal_sids() {
        use std::mem::size_of;
        use std::ptr::null_mut;
        use windows_sys::Win32::Security::{
            CreateWellKnownSid, SECURITY_MAX_SID_SIZE, WELL_KNOWN_SID_TYPE, WinBuiltinUsersSid,
            WinLocalSystemSid,
        };

        fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> Vec<usize> {
            let mut sid =
                vec![0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
            let mut bytes = SECURITY_MAX_SID_SIZE;
            // SAFETY: The aligned buffer has SECURITY_MAX_SID_SIZE writable bytes.
            assert_ne!(
                unsafe {
                    CreateWellKnownSid(kind, null_mut(), sid.as_mut_ptr().cast(), &mut bytes)
                },
                0
            );
            sid
        }

        let system = well_known_sid(WinLocalSystemSid);
        let equivalent_system = well_known_sid(WinLocalSystemSid);
        let users = well_known_sid(WinBuiltinUsersSid);
        // SAFETY: These buffers hold valid SIDs and remain live for both calls.
        assert_eq!(
            unsafe {
                private_acl_ace_count(
                    system.as_ptr().cast_mut().cast(),
                    equivalent_system.as_ptr().cast_mut().cast(),
                )
            },
            1
        );
        // SAFETY: These buffers hold valid SIDs and remain live for both calls.
        assert_eq!(
            unsafe {
                private_acl_ace_count(
                    users.as_ptr().cast_mut().cast(),
                    system.as_ptr().cast_mut().cast(),
                )
            },
            2
        );
    }

    #[test]
    fn protected_temp_handles_long_absolute_and_relative_paths() {
        use std::io::Write as _;
        use std::os::windows::ffi::OsStrExt;

        let cwd = std::env::current_dir().unwrap();
        let root = tempfile::tempdir_in(&cwd).unwrap();
        let mut absolute_parent = root.path().to_path_buf();
        for _ in 0..4 {
            absolute_parent.push("long-path-segment".repeat(5));
        }
        std::fs::create_dir_all(&absolute_parent).unwrap();
        assert!(absolute_parent.as_os_str().encode_wide().count() > 260);
        let relative_parent = absolute_parent.strip_prefix(&cwd).unwrap();

        for parent in [absolute_parent.as_path(), relative_parent] {
            let mut temp = secure_tempfile_in(parent).unwrap();
            assert_file_acl(temp.as_file(), true);
            temp.write_all(b"private").unwrap();
            let path = temp.path().to_path_buf();
            assert!(path.exists());
            drop(temp);
            assert!(!path.exists());
        }
    }

    pub(crate) fn assert_file_acl(file: &std::fs::File, private: bool) {
        use std::ffi::c_void;
        use std::mem::size_of;
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid,
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
            GetSecurityDescriptorControl, SE_DACL_PROTECTED, SECURITY_MAX_SID_SIZE,
            WinBuiltinUsersSid,
        };

        let mut dacl: *mut ACL = null_mut();
        let mut descriptor: *mut c_void = null_mut();
        // SAFETY: The file handle is valid; Windows allocates descriptor and
        // points dacl into it. Both remain live through the assertions below.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(status, 0);
        struct Descriptor(*mut c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                // SAFETY: GetSecurityInfo allocated this with LocalAlloc.
                unsafe { LocalFree(self.0) };
            }
        }
        let _descriptor = Descriptor(descriptor);
        assert!(!descriptor.is_null());
        assert!(!dacl.is_null());

        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: descriptor is a valid security descriptor returned above.
        assert_ne!(
            unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) },
            0
        );
        assert_eq!(control & SE_DACL_PROTECTED != 0, private);

        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: dacl points inside the live descriptor and info is writable.
        assert_ne!(
            unsafe {
                GetAclInformation(
                    dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                    size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            },
            0
        );
        if private {
            assert!((1..=2).contains(&info.AceCount));
        }

        let mut users_sid = [0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
        let mut users_sid_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: This aligned buffer has SECURITY_MAX_SID_SIZE bytes.
        assert_ne!(
            unsafe {
                CreateWellKnownSid(
                    WinBuiltinUsersSid,
                    null_mut(),
                    users_sid.as_mut_ptr().cast(),
                    &mut users_sid_len,
                )
            },
            0
        );
        let mut saw_users_read = false;
        for index in 0..info.AceCount {
            let mut ace = null_mut();
            // SAFETY: index is within the live ACL's reported ACE count.
            assert_ne!(unsafe { GetAce(dacl, index, &mut ace) }, 0);
            // SAFETY: Every ACE starts with an ACE_HEADER.
            let header = unsafe { &*(ace as *const windows_sys::Win32::Security::ACE_HEADER) };
            if private {
                assert_eq!(header.AceType, 0); // ACCESS_ALLOWED_ACE_TYPE
                assert_eq!(header.AceFlags, 0);
            } else if header.AceType != 0 {
                continue;
            }
            // SAFETY: This is an ACCESS_ALLOWED_ACE as checked above.
            let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
            let sid = (&allowed.SidStart as *const u32)
                .cast_mut()
                .cast::<c_void>();
            // SAFETY: Both SID buffers remain live through this comparison.
            let is_users = unsafe { EqualSid(sid, users_sid.as_mut_ptr().cast()) } != 0;
            if private {
                assert!(!is_users, "private file grants BUILTIN Users access");
                assert_eq!(
                    allowed.Mask,
                    windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS
                );
            } else if is_users {
                assert_ne!(
                    u32::from(header.AceFlags) & windows_sys::Win32::Security::INHERITED_ACE,
                    0
                );
                assert_ne!(
                    allowed.Mask & windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA,
                    0
                );
                saw_users_read = true;
            }
        }
        if !private {
            assert!(
                saw_users_read,
                "parent Users read grant did not reach the probe"
            );
        }
    }
}
