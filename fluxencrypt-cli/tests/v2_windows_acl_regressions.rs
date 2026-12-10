//! Windows plaintext ACL regressions.

#![cfg(windows)]

use assert_cmd::Command;
use std::fs;
use std::path::Path;
use tempfile::tempdir;

fn cli() -> Command {
    assert_cmd::cargo::cargo_bin_cmd!("fluxencrypt-cli")
}

fn v2_keys(directory: &Path) {
    cli()
        .args(["keygen", "--output-dir"])
        .arg(directory)
        .args(["--name", "recipient"])
        .assert()
        .success();
}

#[cfg(windows)]
fn grant_inherited_users_read(directory: &Path) {
    let grant = std::process::Command::new("icacls")
        .arg(directory)
        .args(["/grant", "*S-1-5-32-545:(OI)(CI)R"])
        .output()
        .unwrap();
    assert!(
        grant.status.success(),
        "icacls failed: {}",
        String::from_utf8_lossy(&grant.stderr)
    );
    let probe = directory.join("inherited-acl-probe");
    fs::write(&probe, b"no secret").unwrap();
    assert_file_users_acl(&probe, false);
}

#[cfg(windows)]
fn assert_file_users_acl(path: &Path, private: bool) {
    use std::ffi::c_void;
    use std::mem::{align_of, size_of};
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, GetSecurityDescriptorLength, INHERITED_ACE, IsValidAcl,
        IsValidSecurityDescriptor, SE_DACL_PROTECTED, SE_SELF_RELATIVE, SECURITY_MAX_SID_SIZE,
        WinBuiltinUsersSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_ALL_ACCESS, FILE_READ_DATA};

    let file = fs::File::open(path).unwrap();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: *mut c_void = null_mut();
    // SAFETY: The open handle is valid and the output pointers are writable.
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
            // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
            unsafe { LocalFree(self.0) };
        }
    }
    let _descriptor = Descriptor(descriptor);
    assert!(!descriptor.is_null());
    assert!(!dacl.is_null());
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: GetSecurityInfo returned a live descriptor.
    assert_ne!(
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) },
        0
    );
    assert_eq!(control & SE_DACL_PROTECTED != 0, private);
    assert_ne!(control & SE_SELF_RELATIVE, 0);
    // SAFETY: Both pointers came from the live GetSecurityInfo descriptor.
    assert_ne!(unsafe { IsValidSecurityDescriptor(descriptor) }, 0);
    assert_ne!(unsafe { IsValidAcl(dacl) }, 0);

    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: dacl points into the live descriptor.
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
    // SAFETY: The aligned buffer has SECURITY_MAX_SID_SIZE writable bytes.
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
    // SAFETY: The self-relative descriptor is live and validated above.
    let descriptor_len = unsafe { GetSecurityDescriptorLength(descriptor) } as usize;
    let descriptor_start = descriptor as usize;
    let acl_start = dacl as usize;
    let descriptor_end = descriptor_start.checked_add(descriptor_len).unwrap();
    let acl_len = info.AclBytesInUse as usize;
    let acl_end = acl_start.checked_add(acl_len).unwrap();
    assert!(acl_len >= size_of::<ACL>());
    assert!(acl_start >= descriptor_start && acl_end <= descriptor_end);
    // SAFETY: The ACL header is inside the descriptor range just checked.
    assert!(acl_len <= unsafe { (*dacl).AclSize as usize });
    // SAFETY: The used ACL bytes lie inside the live descriptor allocation.
    let acl_bytes = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), acl_len) };
    let mut saw_inherited_users_read = false;
    for index in 0..info.AceCount {
        let mut ace = null_mut();
        // SAFETY: The index is within the ACL's reported ACE count.
        assert_ne!(unsafe { GetAce(dacl, index, &mut ace) }, 0);
        let ace_start = ace as usize;
        assert!(ace_start.is_multiple_of(align_of::<u32>()));
        let ace_offset = ace_start.checked_sub(acl_start).unwrap();
        assert!(ace_offset >= size_of::<ACL>());
        let ace_bytes = checked_ace_bytes(acl_bytes, ace_offset).expect("ACE exceeds ACL bounds");
        if ace_bytes[0] != 0 {
            assert!(!private, "private ACL contains a non-access-allowed ACE");
            continue;
        }
        let (flags, mask, sid_bytes) =
            checked_access_allowed_ace(ace_bytes).expect("access-allowed ACE has invalid SID");
        let sid = sid_bytes.as_ptr().cast_mut().cast::<c_void>();
        // SAFETY: The SID was checked to fit in the live ACL and has a valid
        // revision and subauthority count; users_sid is a well-known SID.
        if unsafe { EqualSid(sid, users_sid.as_mut_ptr().cast()) } != 0 {
            assert!(!private, "plaintext file grants BUILTIN Users access");
            if u32::from(flags) & INHERITED_ACE != 0 && mask & FILE_READ_DATA != 0 {
                saw_inherited_users_read = true;
            }
        }
        if private {
            assert_eq!(flags, 0, "private ACL contains inherited ACE");
            assert_eq!(mask, FILE_ALL_ACCESS, "private ACL has unexpected mask");
        }
    }
    if !private {
        assert!(
            saw_inherited_users_read,
            "the parent Users read grant did not reach the probe"
        );
    }
}

fn checked_ace_bytes(acl: &[u8], offset: usize) -> Option<&[u8]> {
    let header = acl.get(offset..offset.checked_add(4)?)?;
    let ace_len = usize::from(u16::from_le_bytes([header[2], header[3]]));
    if ace_len < 4 {
        return None;
    }
    acl.get(offset..offset.checked_add(ace_len)?)
}

fn checked_access_allowed_ace(ace: &[u8]) -> Option<(u8, u32, &[u8])> {
    if ace.len() < 16 || ace[0] != 0 {
        return None;
    }
    let sid = &ace[8..];
    let subauthorities = usize::from(sid[1]);
    if sid[0] != 1 || subauthorities > 15 || sid.len() != 8 + 4 * subauthorities {
        return None;
    }
    let mask = u32::from_le_bytes(ace[4..8].try_into().ok()?);
    Some((ace[1], mask, sid))
}

#[test]
fn ace_parser_rejects_truncated_and_malformed_sids() {
    let mut acl = vec![0u8; 8];
    let mut ace = [0u8; 20];
    ace[2..4].copy_from_slice(&20u16.to_le_bytes());
    ace[8..].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
    acl.extend_from_slice(&ace);
    assert_eq!(
        checked_access_allowed_ace(checked_ace_bytes(&acl, 8).unwrap()),
        Some((0, 0, &ace[8..][..]))
    );
    assert_eq!(checked_ace_bytes(&acl[..27], 8), None);
    acl[10..12].copy_from_slice(&24u16.to_le_bytes());
    assert_eq!(checked_ace_bytes(&acl, 8), None);
    acl[10..12].copy_from_slice(&20u16.to_le_bytes());
    acl[17] = 2;
    assert_eq!(
        checked_access_allowed_ace(checked_ace_bytes(&acl, 8).unwrap()),
        None
    );
}

#[cfg(windows)]
#[test]
fn test_v2_feedback_base64_plaintext_output_has_private_acl() {
    let dir = tempdir().unwrap();
    grant_inherited_users_read(dir.path());
    v2_keys(dir.path());
    let encrypted = dir.path().join("ciphertext.b64");
    cli()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--data", "private plaintext", "--output"])
        .arg(&encrypted)
        .assert()
        .success();
    let output = dir.path().join("plaintext.txt");
    cli()
        .args(["decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input"])
        .arg(&encrypted)
        .args(["--output"])
        .arg(&output)
        .assert()
        .success();
    assert_eq!(fs::read_to_string(&output).unwrap(), "private plaintext");
    assert_file_users_acl(&output, true);
}

#[cfg(windows)]
#[test]
fn test_v2_feedback_binary_plaintext_output_has_private_acl() {
    let dir = tempdir().unwrap();
    grant_inherited_users_read(dir.path());
    v2_keys(dir.path());
    let source = dir.path().join("source.txt");
    fs::write(&source, "private plaintext").unwrap();
    let encrypted = dir.path().join("ciphertext.enc");
    cli()
        .args(["stream-encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input"])
        .arg(&source)
        .args(["--output"])
        .arg(&encrypted)
        .assert()
        .success();
    let output = dir.path().join("plaintext.txt");
    cli()
        .args(["decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input"])
        .arg(&encrypted)
        .args(["--output"])
        .arg(&output)
        .assert()
        .success();
    assert_eq!(fs::read_to_string(&output).unwrap(), "private plaintext");
    assert_file_users_acl(&output, true);
}
