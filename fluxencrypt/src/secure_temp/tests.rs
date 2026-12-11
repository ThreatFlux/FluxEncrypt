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
        let mut sid = vec![0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
        let mut bytes = SECURITY_MAX_SID_SIZE;
        // SAFETY: The aligned buffer has SECURITY_MAX_SID_SIZE writable bytes.
        assert_ne!(
            unsafe { CreateWellKnownSid(kind, null_mut(), sid.as_mut_ptr().cast(), &mut bytes) },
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

        let destination = parent.join("published-private.bin");
        let publication = publication_path(&destination).unwrap();
        let mut temp = secure_tempfile_in(publication.parent().unwrap()).unwrap();
        temp.write_all(b"published private").unwrap();
        temp.as_file_mut().sync_all().unwrap();
        temp.persist_noclobber(&publication).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"published private");
        assert_file_acl(&std::fs::File::open(&destination).unwrap(), true);
        std::fs::remove_file(destination).unwrap();
    }
}

use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
    EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorControl, GetSecurityDescriptorLength,
    IsValidAcl, IsValidSecurityDescriptor, SE_DACL_PROTECTED, SE_SELF_RELATIVE,
    SECURITY_MAX_SID_SIZE, WinBuiltinUsersSid,
};

struct FileAcl {
    descriptor: *mut c_void,
    dacl: *mut ACL,
    info: ACL_SIZE_INFORMATION,
}

impl Drop for FileAcl {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
        unsafe { LocalFree(self.descriptor) };
    }
}

impl FileAcl {
    fn checked_bytes(&self) -> &[u8] {
        // SAFETY: GetSecurityInfo returned a live, validated descriptor.
        let descriptor_len = unsafe { GetSecurityDescriptorLength(self.descriptor) } as usize;
        let descriptor_start = self.descriptor as usize;
        let acl_start = self.dacl as usize;
        let descriptor_end = descriptor_start.checked_add(descriptor_len).unwrap();
        let acl_len = self.info.AclBytesInUse as usize;
        let acl_end = acl_start.checked_add(acl_len).unwrap();
        assert!(acl_len >= size_of::<ACL>());
        assert!(acl_start >= descriptor_start);
        assert!(acl_end <= descriptor_end);
        // SAFETY: The complete ACL header lies within the checked descriptor.
        assert!(acl_len <= unsafe { (*self.dacl).AclSize as usize });
        // SAFETY: The used ACL bytes lie inside the live self-relative
        // descriptor, as checked immediately above.
        unsafe { std::slice::from_raw_parts(self.dacl.cast::<u8>(), acl_len) }
    }
}

fn read_file_acl(file: &std::fs::File, private: bool) -> FileAcl {
    let mut dacl = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The file handle is valid; Windows allocates the descriptor and
    // points dacl into it. The FileAcl retains both through all assertions.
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
    let mut acl = FileAcl {
        descriptor,
        dacl,
        info: ACL_SIZE_INFORMATION::default(),
    };
    assert!(!acl.descriptor.is_null());
    assert!(!acl.dacl.is_null());
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: GetSecurityInfo returned a live security descriptor.
    assert_ne!(
        unsafe { GetSecurityDescriptorControl(acl.descriptor, &mut control, &mut revision) },
        0
    );
    assert_ne!(control & SE_SELF_RELATIVE, 0);
    assert_eq!(control & SE_DACL_PROTECTED != 0, private);
    // SAFETY: The descriptor and DACL are live; these APIs validate their
    // structure before any ACE bytes are examined.
    assert_ne!(unsafe { IsValidSecurityDescriptor(acl.descriptor) }, 0);
    assert_ne!(unsafe { IsValidAcl(acl.dacl) }, 0);
    // SAFETY: dacl points into the live descriptor and info is writable.
    assert_ne!(
        unsafe {
            GetAclInformation(
                acl.dacl,
                (&mut acl.info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        },
        0
    );
    if private {
        assert!((1..=2).contains(&acl.info.AceCount));
    }
    acl
}

fn builtin_users_sid() -> Vec<usize> {
    let mut sid = vec![0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
    let mut bytes = SECURITY_MAX_SID_SIZE;
    // SAFETY: The aligned buffer has SECURITY_MAX_SID_SIZE writable bytes.
    assert_ne!(
        unsafe {
            CreateWellKnownSid(
                WinBuiltinUsersSid,
                null_mut(),
                sid.as_mut_ptr().cast(),
                &mut bytes,
            )
        },
        0
    );
    sid
}

fn ace_grants_users_read(
    ace: AccessAllowedAce<'_>,
    users_sid: &mut [usize],
    private: bool,
) -> bool {
    if private {
        assert_eq!(ace.flags, 0);
    }
    let sid = ace.sid.as_ptr().cast_mut().cast::<c_void>();
    // SAFETY: The bounded parser validated this SID's exact length and
    // structure; both SID buffers remain live through the comparison.
    let is_users = unsafe { EqualSid(sid, users_sid.as_mut_ptr().cast()) } != 0;
    if private {
        assert!(!is_users, "private file grants BUILTIN Users access");
        assert_eq!(
            ace.mask,
            windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS
        );
        false
    } else if is_users {
        assert_ne!(
            u32::from(ace.flags) & windows_sys::Win32::Security::INHERITED_ACE,
            0
        );
        assert_ne!(
            ace.mask & windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA,
            0
        );
        true
    } else {
        false
    }
}

pub(crate) fn assert_file_acl(file: &std::fs::File, private: bool) {
    let acl = read_file_acl(file, private);
    let acl_bytes = acl.checked_bytes();
    let mut users_sid = builtin_users_sid();
    let mut saw_users_read = false;
    for index in 0..acl.info.AceCount {
        let mut ace = null_mut();
        // SAFETY: index is within the live ACL's reported ACE count.
        assert_ne!(unsafe { GetAce(acl.dacl, index, &mut ace) }, 0);
        let ace_start = ace as usize;
        let ace_offset = ace_start.checked_sub(acl.dacl as usize).unwrap();
        assert!(ace_start.is_multiple_of(std::mem::align_of::<u32>()));
        let checked = checked_access_allowed_ace(acl_bytes, ace_offset);
        if private {
            saw_users_read |= ace_grants_users_read(checked.unwrap(), &mut users_sid, true);
        } else if let Some(checked) = checked {
            saw_users_read |= ace_grants_users_read(checked, &mut users_sid, false);
        }
    }
    if !private {
        assert!(
            saw_users_read,
            "parent Users read grant did not reach the probe"
        );
    }
}
