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
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, INHERITED_ACE, SE_DACL_PROTECTED, SECURITY_MAX_SID_SIZE,
        WinBuiltinUsersSid,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;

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
    let mut saw_inherited_users_read = false;
    for index in 0..info.AceCount {
        let mut ace = null_mut();
        // SAFETY: The index is within the ACL's reported ACE count.
        assert_ne!(unsafe { GetAce(dacl, index, &mut ace) }, 0);
        // SAFETY: Every ACE begins with a standard header.
        let header = unsafe { &*(ace as *const windows_sys::Win32::Security::ACE_HEADER) };
        if header.AceType != 0 {
            continue;
        }
        // SAFETY: The type check above identifies an ACCESS_ALLOWED_ACE.
        let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
        let sid = (&allowed.SidStart as *const u32)
            .cast_mut()
            .cast::<c_void>();
        // SAFETY: Both SID buffers stay live during comparison.
        if unsafe { EqualSid(sid, users_sid.as_mut_ptr().cast()) } != 0 {
            assert!(!private, "plaintext file grants BUILTIN Users access");
            if u32::from(header.AceFlags) & INHERITED_ACE != 0 && allowed.Mask & FILE_READ_DATA != 0
            {
                saw_inherited_users_read = true;
            }
        }
    }
    if !private {
        assert!(
            saw_inherited_users_read,
            "the parent Users read grant did not reach the probe"
        );
    }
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
