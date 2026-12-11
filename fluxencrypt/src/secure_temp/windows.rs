//! Windows-only atomic private temporary file creation and ACL readback.

use super::{checked_access_allowed_ace_sid, private_acl_ace_count};
use std::ffi::c_void;
use std::io::{Error, ErrorKind, Result};
use std::mem::size_of;
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle},
};
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS,
    SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
    EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorControl, GetSecurityDescriptorLength,
    GetTokenInformation, InitializeSecurityDescriptor, IsValidAcl, IsValidSecurityDescriptor,
    NO_INHERITANCE, PSID, SE_DACL_PROTECTED, SE_SELF_RELATIVE, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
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

struct TokenUserSid {
    // Owns the aligned buffer containing the SID used by the ACL APIs.
    _buffer: Vec<usize>,
    sid: PSID,
}

struct LocalAcl(*mut ACL);
impl Drop for LocalAcl {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: SetEntriesInAclW allocates this ACL with LocalAlloc.
            unsafe { LocalFree(self.0.cast()) };
        }
    }
}

struct Descriptor(*mut c_void);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

struct FileAcl {
    descriptor: Descriptor,
    dacl: *mut ACL,
    info: ACL_SIZE_INFORMATION,
}

fn invalid_acl() -> Error {
    Error::new(
        ErrorKind::PermissionDenied,
        "Temporary file ACL is not restricted",
    )
}

fn token_user_sid() -> Result<TokenUserSid> {
    let mut handle = null_mut();
    // SAFETY: The process pseudo-handle is valid and handle is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(Error::last_os_error());
    }
    let token = Token(handle);
    let mut bytes = 0u32;
    // SAFETY: This first call asks Windows for the required TOKEN_USER size.
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut bytes) };
    if (bytes as usize) < size_of::<TOKEN_USER>() {
        return Err(Error::last_os_error());
    }
    let words = (bytes as usize).div_ceil(size_of::<usize>());
    let mut buffer = vec![0usize; words];
    // SAFETY: The aligned buffer is at least bytes long and remains live with
    // the returned SID pointer until ACL creation and readback are complete.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast::<c_void>(),
            bytes,
            &mut bytes,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    if (bytes as usize) < size_of::<TOKEN_USER>()
        || (bytes as usize) > buffer.len() * size_of::<usize>()
    {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "Invalid token user size",
        ));
    }
    // SAFETY: A successful call populated a TOKEN_USER at the aligned start.
    let sid = unsafe { (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    if sid.is_null() {
        return Err(Error::new(ErrorKind::InvalidData, "No token user SID"));
    }
    Ok(TokenUserSid {
        _buffer: buffer,
        sid,
    })
}

fn local_system_sid() -> Result<Vec<usize>> {
    let mut sid = vec![0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
    let mut bytes = SECURITY_MAX_SID_SIZE;
    // SAFETY: The aligned fixed buffer has SECURITY_MAX_SID_SIZE bytes.
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            null_mut(),
            sid.as_mut_ptr().cast::<c_void>(),
            &mut bytes,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    Ok(sid)
}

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

fn initial_descriptor(
    user_sid: PSID,
    system_sid: PSID,
    ace_count: u32,
) -> Result<(LocalAcl, SECURITY_DESCRIPTOR)> {
    let entries = [full_access(user_sid), full_access(system_sid)];
    let mut acl_ptr = null_mut();
    // SAFETY: Both caller-owned SID buffers outlive this ACL and CreateFileW.
    // A null old ACL excludes inherited parent grants.
    let status = unsafe { SetEntriesInAclW(ace_count, entries.as_ptr(), null(), &mut acl_ptr) };
    if status != 0 {
        return Err(Error::from_raw_os_error(status as i32));
    }
    let acl = LocalAcl(acl_ptr);
    if acl.0.is_null() {
        return Err(invalid_acl());
    }
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    // SAFETY: descriptor is writable and remains live through CreateFileW.
    if unsafe {
        InitializeSecurityDescriptor((&mut descriptor as *mut SECURITY_DESCRIPTOR).cast(), 1)
    } == 0
    {
        return Err(Error::last_os_error());
    }
    // SAFETY: The ACL remains live until CreateFileW copies the descriptor.
    if unsafe {
        SetSecurityDescriptorDacl(
            (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            1,
            acl.0,
            0,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    // SAFETY: Protect the DACL before the file handle is opened.
    if unsafe {
        SetSecurityDescriptorControl(
            (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    Ok((acl, descriptor))
}

fn create_empty_protected_file(
    parent: &Path,
    descriptor: &mut SECURITY_DESCRIPTOR,
) -> Result<tempfile::NamedTempFile> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (descriptor as *mut SECURITY_DESCRIPTOR).cast(),
        bInheritHandle: 0,
    };
    // The probe has no secret data. Use the same canonical directory for
    // the probe and the protected CREATE_NEW call, including long paths.
    let parent = std::fs::canonicalize(parent)?;
    let probe = tempfile::NamedTempFile::new_in(&parent)?;
    let candidate = probe.path().to_path_buf();
    probe.close()?;
    let wide: Vec<u16> = candidate.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: All pointers remain live; CREATE_NEW never opens an existing
    // file, and the protected DACL is installed at creation.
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
    if handle == INVALID_HANDLE_VALUE {
        return Err(Error::last_os_error());
    }
    // SAFETY: CreateFileW returned an owned file handle.
    let file = unsafe { std::fs::File::from_raw_handle(handle.cast()) };
    let temp_path = match tempfile::TempPath::try_from_path(&candidate) {
        Ok(path) => path,
        Err(error) => {
            drop(file);
            let _ = std::fs::remove_file(candidate);
            return Err(error);
        }
    };
    Ok(tempfile::NamedTempFile::from_parts(file, temp_path))
}

impl FileAcl {
    fn read(file: &std::fs::File, expected_count: u32) -> Result<Self> {
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: The file handle is valid and out-pointers are writable.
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
        if status != 0 {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let descriptor = Descriptor(descriptor);
        if dacl.is_null() || descriptor.0.is_null() {
            return Err(invalid_acl());
        }
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: GetSecurityInfo returned a live descriptor.
        if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0 {
            return Err(Error::last_os_error());
        }
        if control & (SE_DACL_PROTECTED | SE_SELF_RELATIVE)
            != (SE_DACL_PROTECTED | SE_SELF_RELATIVE)
        {
            return Err(invalid_acl());
        }
        // SAFETY: These APIs validate the live descriptor and ACL structure.
        if unsafe { IsValidSecurityDescriptor(descriptor.0) } == 0
            || unsafe { IsValidAcl(dacl) } == 0
        {
            return Err(invalid_acl());
        }
        let info = acl_size_info(dacl)?;
        if info.AceCount != expected_count {
            return Err(invalid_acl());
        }
        Ok(Self {
            descriptor,
            dacl,
            info,
        })
    }

    fn checked_bytes(&self) -> Result<&[u8]> {
        // SAFETY: GetSecurityInfo returned a live, validated descriptor.
        let descriptor_len = unsafe { GetSecurityDescriptorLength(self.descriptor.0) } as usize;
        let descriptor_start = self.descriptor.0 as usize;
        let acl_start = self.dacl as usize;
        let descriptor_end = descriptor_start
            .checked_add(descriptor_len)
            .ok_or_else(invalid_acl)?;
        let acl_len = self.info.AclBytesInUse as usize;
        // GetAclInformation reports used and free bytes for the validated ACL.
        // Bound the entire allocation before exposing its used portion.
        let allocated_len = acl_len
            .checked_add(self.info.AclBytesFree as usize)
            .ok_or_else(invalid_acl)?;
        let acl_end = acl_start
            .checked_add(allocated_len)
            .ok_or_else(invalid_acl)?;
        if acl_len < size_of::<ACL>() || acl_start < descriptor_start || acl_end > descriptor_end {
            return Err(invalid_acl());
        }
        // SAFETY: The ACL used bytes are within the live self-relative
        // descriptor, checked immediately above. IsValidAcl validates the
        // header's size and ACE layout before GetAclInformation reports these
        // lengths.
        Ok(unsafe { std::slice::from_raw_parts(self.dacl.cast::<u8>(), acl_len) })
    }
}

fn acl_size_info(dacl: *mut ACL) -> Result<ACL_SIZE_INFORMATION> {
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: dacl is part of the live descriptor and info is writable.
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    Ok(info)
}

fn verify_aces(
    file_acl: &FileAcl,
    acl_bytes: &[u8],
    user_sid: PSID,
    system_sid: PSID,
    user_is_system: bool,
) -> Result<()> {
    let acl_start = file_acl.dacl as usize;
    let mut saw_user = false;
    let mut saw_system = false;
    for index in 0..file_acl.info.AceCount {
        let mut ace = null_mut();
        // SAFETY: index is below the validated ACL's reported ACE count.
        if unsafe { GetAce(file_acl.dacl, index, &mut ace) } == 0 {
            return Err(Error::last_os_error());
        }
        let ace_start = ace as usize;
        let ace_offset = ace_start.checked_sub(acl_start).ok_or_else(invalid_acl)?;
        if !ace_start.is_multiple_of(std::mem::align_of::<u32>()) {
            return Err(invalid_acl());
        }
        let sid_bytes = checked_access_allowed_ace_sid(acl_bytes, ace_offset, FILE_ALL_ACCESS)
            .ok_or_else(invalid_acl)?;
        let sid = sid_bytes.as_ptr().cast_mut().cast::<c_void>();
        // SAFETY: The parsed SID and expected SIDs are valid, live, and the
        // parsed SID fits entirely within the checked ACL allocation.
        if unsafe { EqualSid(sid, user_sid) } != 0 {
            saw_user = true;
            if user_is_system {
                saw_system = true;
            }
        } else if unsafe { EqualSid(sid, system_sid) } != 0 {
            saw_system = true;
        } else {
            return Err(invalid_acl());
        }
    }
    if !saw_user || !saw_system {
        return Err(invalid_acl());
    }
    Ok(())
}

/// Create a private temporary file with a protected DACL at the same instant
/// that the file is opened. Only the token user and LocalSystem receive access.
/// Verify the stored ACL before returning the empty file to callers.
pub fn secure_tempfile_in(parent: &Path) -> Result<tempfile::NamedTempFile> {
    let user = token_user_sid()?;
    let mut system = local_system_sid()?;
    let system_sid = system.as_mut_ptr().cast();
    // SAFETY: Both SID buffers remain live through ACL creation and readback.
    let ace_count = unsafe { private_acl_ace_count(user.sid, system_sid) };
    let (_acl, mut descriptor) = initial_descriptor(user.sid, system_sid, ace_count)?;
    let temp = create_empty_protected_file(parent, &mut descriptor)?;
    let file_acl = FileAcl::read(temp.as_file(), ace_count)?;
    verify_aces(
        &file_acl,
        file_acl.checked_bytes()?,
        user.sid,
        system_sid,
        ace_count == 1,
    )?;
    Ok(temp)
}
