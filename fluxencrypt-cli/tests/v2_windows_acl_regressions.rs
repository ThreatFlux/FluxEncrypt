//! Windows plaintext ACL regressions.

#![cfg(windows)]

use assert_cmd::Command;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

// S-1-5-32-545 (BUILTIN\Users), encoded as a Windows SID.
const BUILTIN_USERS_SID: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0];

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

fn long_destination(parent: &Path, name: &str) -> PathBuf {
    let mut directory = parent.to_path_buf();
    for _ in 0..4 {
        directory.push("long-path-segment".repeat(5));
    }
    fs::create_dir_all(&directory).unwrap();
    let destination = directory.join(name);
    assert!(destination.as_os_str().encode_wide().count() > 260);
    destination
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

struct Descriptor(*mut std::ffi::c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.0) };
    }
}

struct AclSnapshot {
    control: u16,
    ace_count: u32,
    bytes: Vec<u8>,
}

fn read_file_descriptor(file: &fs::File) -> (Descriptor, *mut windows_sys::Win32::Security::ACL) {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{ACL, DACL_SECURITY_INFORMATION};
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The file handle is valid and output pointers are writable.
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
    let owner = Descriptor(descriptor);
    assert_eq!(status, 0);
    assert!(!owner.0.is_null() && !dacl.is_null());
    (owner, dacl)
}

fn descriptor_control(descriptor: &Descriptor) -> u16 {
    use windows_sys::Win32::Security::{GetSecurityDescriptorControl, SE_SELF_RELATIVE};
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: GetSecurityInfo returned this live descriptor.
    assert_ne!(
        unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) },
        0
    );
    assert_ne!(control & SE_SELF_RELATIVE, 0);
    control
}

fn acl_information(
    dacl: *mut windows_sys::Win32::Security::ACL,
) -> windows_sys::Win32::Security::ACL_SIZE_INFORMATION {
    use std::mem::size_of;
    use windows_sys::Win32::Security::{
        ACL_SIZE_INFORMATION, AclSizeInformation, GetAclInformation,
    };
    let mut info = ACL_SIZE_INFORMATION::default();
    // SAFETY: dacl points into the live descriptor and info is writable.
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
    info
}

fn copy_acl_bytes(
    descriptor: &Descriptor,
    dacl: *mut windows_sys::Win32::Security::ACL,
    info: &windows_sys::Win32::Security::ACL_SIZE_INFORMATION,
) -> Vec<u8> {
    use std::mem::size_of;
    use windows_sys::Win32::Security::{ACL, GetSecurityDescriptorLength};
    // SAFETY: The self-relative descriptor is live and validated by read_acl_snapshot.
    let descriptor_len = unsafe { GetSecurityDescriptorLength(descriptor.0) } as usize;
    let descriptor_start = descriptor.0 as usize;
    let acl_start = dacl as usize;
    let descriptor_end = descriptor_start.checked_add(descriptor_len).unwrap();
    let acl_len = info.AclBytesInUse as usize;
    let acl_end = acl_start.checked_add(acl_len).unwrap();
    assert!(acl_len >= size_of::<ACL>());
    assert!(acl_start >= descriptor_start && acl_end <= descriptor_end);
    // SAFETY: The complete ACL header is in the validated descriptor range.
    assert!(acl_len <= unsafe { (*dacl).AclSize as usize });
    // SAFETY: The used ACL bytes lie inside the live descriptor allocation.
    unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), acl_len).to_vec() }
}

fn read_acl_snapshot(file: &fs::File) -> AclSnapshot {
    use windows_sys::Win32::Security::{IsValidAcl, IsValidSecurityDescriptor};
    let (descriptor, dacl) = read_file_descriptor(file);
    let control = descriptor_control(&descriptor);
    // SAFETY: Both pointers came from the live GetSecurityInfo descriptor.
    assert_ne!(unsafe { IsValidSecurityDescriptor(descriptor.0) }, 0);
    assert_ne!(unsafe { IsValidAcl(dacl) }, 0);
    let info = acl_information(dacl);
    let bytes = copy_acl_bytes(&descriptor, dacl, &info);
    AclSnapshot {
        control,
        ace_count: info.AceCount,
        bytes,
    }
}

fn acl_aces(snapshot: &AclSnapshot) -> Vec<&[u8]> {
    use std::mem::size_of;
    use windows_sys::Win32::Security::ACL;
    let mut offset = size_of::<ACL>();
    let mut aces = Vec::new();
    for _ in 0..snapshot.ace_count {
        let ace = checked_ace_bytes(&snapshot.bytes, offset).expect("ACE exceeds ACL bounds");
        offset = offset.checked_add(ace.len()).unwrap();
        aces.push(ace);
    }
    assert_eq!(offset, snapshot.bytes.len());
    aces
}

fn assert_file_users_acl(path: &Path, private: bool) {
    use windows_sys::Win32::Security::{INHERITED_ACE, SE_DACL_PROTECTED};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ALL_ACCESS, FILE_READ_DATA};
    let file = fs::File::open(path).unwrap();
    let snapshot = read_acl_snapshot(&file);
    assert_eq!(snapshot.control & SE_DACL_PROTECTED != 0, private);
    if private {
        assert!((1..=2).contains(&snapshot.ace_count));
    }
    let mut saw_inherited_users_read = false;
    for ace in acl_aces(&snapshot) {
        if ace[0] != 0 {
            assert!(!private, "private ACL contains a non-access-allowed ACE");
            continue;
        }
        let (flags, mask, sid_bytes) =
            checked_access_allowed_ace(ace).expect("access-allowed ACE has invalid SID");
        let is_users = sid_bytes == BUILTIN_USERS_SID;
        assert!(
            !(private && is_users),
            "plaintext file grants BUILTIN Users access"
        );
        if private {
            assert_eq!(flags, 0, "private ACL contains inherited ACE");
            assert_eq!(mask, FILE_ALL_ACCESS, "private ACL has unexpected mask");
        } else if is_users && u32::from(flags) & INHERITED_ACE != 0 && mask & FILE_READ_DATA != 0 {
            saw_inherited_users_read = true;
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
    let output = long_destination(dir.path(), "plaintext.txt");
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
    let output = long_destination(dir.path(), "plaintext.txt");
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
