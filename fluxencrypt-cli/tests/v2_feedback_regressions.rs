//! Regression tests for reviewed v2 CLI behavior.

use assert_cmd::Command;
use predicates::prelude::*;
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

fn legacy_keys(directory: &Path) {
    cli()
        .args([
            "keygen",
            "--legacy-rsa",
            "--key-size",
            "2048",
            "--output-dir",
        ])
        .arg(directory)
        .args(["--name", "legacy"])
        .assert()
        .success();
}

#[test]
fn test_v2_feedback_batch_continues_after_output_parent_error() {
    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    let input = dir.path().join("input");
    fs::create_dir_all(input.join("bad")).unwrap();
    fs::create_dir_all(input.join("good")).unwrap();
    fs::write(input.join("bad/a.txt"), "A").unwrap();
    fs::write(input.join("good/b.txt"), "B").unwrap();
    let output = dir.path().join("output");
    fs::create_dir(&output).unwrap();
    fs::write(output.join("bad"), "blocks directory creation").unwrap();

    cli()
        .args(["batch-encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input-dir"])
        .arg(&input)
        .args(["--output-dir"])
        .arg(&output)
        .args(["--continue-on-error", "--max-parallel", "1", "--recursive"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("1 v2 batch files failed"));
    assert!(output.join("good/b.txt.enc").exists());
}

#[test]
fn test_v2_feedback_stream_nested_output_and_verbose() {
    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    let source = dir.path().join("source.txt");
    fs::write(&source, "stream content").unwrap();
    let encrypted = dir.path().join("new/encrypted/data.enc");
    cli()
        .args(["stream-encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input"])
        .arg(&source)
        .args(["--output"])
        .arg(&encrypted)
        .arg("--verbose")
        .assert()
        .success()
        .stdout(predicate::str::contains("Bytes processed:"));
    assert!(encrypted.exists());

    let decrypted = dir.path().join("new/decrypted/data.txt");
    cli()
        .args(["stream-decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input"])
        .arg(&encrypted)
        .args(["--output"])
        .arg(&decrypted)
        .arg("--verbose")
        .assert()
        .success()
        .stdout(predicate::str::contains("Bytes processed:"))
        .stdout(predicate::str::contains("Chunk size:").not());
    assert_eq!(fs::read_to_string(decrypted).unwrap(), "stream content");
}

#[test]
fn test_v2_feedback_base64_decrypt_does_not_clobber() {
    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    let encoded = dir.path().join("ciphertext.b64");
    cli()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--data", "secret", "--output"])
        .arg(&encoded)
        .assert()
        .success();

    let destination = dir.path().join("existing.txt");
    fs::write(&destination, "keep me").unwrap();
    cli()
        .args(["decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input"])
        .arg(&encoded)
        .args(["--output"])
        .arg(&destination)
        .assert()
        .failure();
    assert_eq!(fs::read_to_string(destination).unwrap(), "keep me");
}

#[test]
fn test_v2_feedback_legacy_batch_continues_after_v2_rejection() {
    let dir = tempdir().unwrap();
    cli()
        .args(["keygen", "--key-size", "2048", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "legacy"])
        .assert()
        .success();
    v2_keys(dir.path());
    let source = dir.path().join("source.txt");
    fs::write(&source, "legacy plaintext").unwrap();
    let mixed = dir.path().join("mixed");
    fs::create_dir(&mixed).unwrap();
    cli()
        .args(["stream-encrypt", "--key"])
        .arg(dir.path().join("legacy.pub"))
        .args(["--input"])
        .arg(&source)
        .args(["--output"])
        .arg(mixed.join("legacy.enc"))
        .assert()
        .success();
    cli()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input"])
        .arg(&source)
        .args(["--output"])
        .arg(mixed.join("v2.enc"))
        .assert()
        .success();

    let output = dir.path().join("output");
    cli()
        .args(["batch-decrypt", "--key"])
        .arg(dir.path().join("legacy.pem"))
        .args(["--input-dir"])
        .arg(&mixed)
        .args(["--output-dir"])
        .arg(&output)
        .args(["--continue-on-error", "--flatten"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Failed files"));
    assert_eq!(
        fs::read_to_string(output.join("legacy.enc.enc")).unwrap(),
        "legacy plaintext"
    );
}

#[test]
fn test_v2_feedback_empty_legacy_stream_roundtrips() {
    let dir = tempdir().unwrap();
    legacy_keys(dir.path());
    let input = dir.path().join("empty.txt");
    let ciphertext = dir.path().join("empty.enc");
    let output = dir.path().join("empty.out");
    fs::write(&input, b"").unwrap();
    cli()
        .args(["stream-encrypt", "--key"])
        .arg(dir.path().join("legacy.pub"))
        .args(["--input"])
        .arg(&input)
        .args(["--output"])
        .arg(&ciphertext)
        .assert()
        .success();
    assert!(fs::read(&ciphertext).unwrap().is_empty());
    cli()
        .args(["stream-decrypt", "--key"])
        .arg(dir.path().join("legacy.pem"))
        .args(["--input"])
        .arg(&ciphertext)
        .args(["--output"])
        .arg(&output)
        .assert()
        .success();
    assert!(fs::read(&output).unwrap().is_empty());
}

#[test]
fn test_v2_feedback_legacy_stream_prefix_rejects_partial_and_v2() {
    let dir = tempdir().unwrap();
    legacy_keys(dir.path());
    let ciphertext = dir.path().join("malformed.enc");
    let output = dir.path().join("malformed.out");
    for malformed in [b"F".as_slice(), b"FXE".as_slice()] {
        fs::write(&ciphertext, malformed).unwrap();
        cli()
            .args(["stream-decrypt", "--key"])
            .arg(dir.path().join("legacy.pem"))
            .args(["--input"])
            .arg(&ciphertext)
            .args(["--output"])
            .arg(&output)
            .assert()
            .failure();
        assert!(!output.exists());
    }
    fs::write(&ciphertext, b"FXE2").unwrap();
    cli()
        .args(["stream-decrypt", "--key"])
        .arg(dir.path().join("legacy.pem"))
        .args(["--input"])
        .arg(&ciphertext)
        .args(["--output"])
        .arg(&output)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "V2 envelope requires a matching v2 private recipient key",
        ));
    assert!(!output.exists());
}

#[test]
fn test_v2_feedback_blob_inputs_are_bounded() {
    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    let too_large_plaintext = vec![b'x'; fluxencrypt::v2::MAX_BLOB_BYTES + 1];
    let env = dir.path().join("oversize.env");
    fs::write(&env, &too_large_plaintext).unwrap();
    cli()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--env"])
        .arg(&env)
        .assert()
        .failure()
        .stderr(predicate::str::contains("V2 blob plaintext exceeds"));

    cli()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .write_stdin(too_large_plaintext)
        .assert()
        .failure()
        .stderr(predicate::str::contains("V2 blob plaintext exceeds"));

    let encoded_limit = fluxencrypt::v2::MAX_BLOB_CIPHERTEXT_BYTES.div_ceil(3) * 4;
    let oversized_encoded = vec![b'A'; encoded_limit + 1];
    let input = dir.path().join("oversize.b64");
    fs::write(&input, &oversized_encoded).unwrap();
    cli()
        .args(["decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input"])
        .arg(&input)
        .assert()
        .failure()
        .stderr(predicate::str::contains("V2 base64 input exceeds"));

    cli()
        .args(["decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .write_stdin(oversized_encoded)
        .assert()
        .failure()
        .stderr(predicate::str::contains("V2 base64 input exceeds"));
}

#[cfg(unix)]
fn run_fifo_decrypt(output_to_file: bool) {
    use std::io::Write;
    use std::process::{Command as StdCommand, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    let source = dir.path().join("source.txt");
    fs::write(&source, "one writer").unwrap();
    let ciphertext = dir.path().join("ciphertext.enc");
    cli()
        .args(["stream-encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input"])
        .arg(&source)
        .args(["--output"])
        .arg(&ciphertext)
        .assert()
        .success();
    let bytes = fs::read(ciphertext).unwrap();
    let fifo = dir.path().join("ciphertext.fifo");
    assert!(
        StdCommand::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let writer = thread::spawn({
        let fifo = fifo.clone();
        move || {
            let mut pipe = fs::OpenOptions::new().write(true).open(fifo).unwrap();
            pipe.write_all(&bytes).unwrap();
        }
    });

    let destination = dir.path().join("plaintext.txt");
    let mut command = StdCommand::new(assert_cmd::cargo::cargo_bin!("fluxencrypt-cli"));
    command
        .args(["decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input"])
        .arg(&fifo)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if output_to_file {
        command.args(["--output"]).arg(&destination);
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("single-writer v2 FIFO decrypt timed out");
        }
        thread::sleep(Duration::from_millis(20));
    }
    let result = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    if output_to_file {
        assert_eq!(fs::read_to_string(destination).unwrap(), "one writer");
    } else {
        assert!(result.stdout.ends_with(b"one writer"));
    }
}

#[cfg(unix)]
#[test]
fn test_v2_feedback_single_writer_fifo_decrypt_to_file() {
    run_fifo_decrypt(true);
}

#[cfg(unix)]
#[test]
fn test_v2_feedback_single_writer_fifo_decrypt_to_stdout() {
    run_fifo_decrypt(false);
}

#[cfg(unix)]
fn run_one_writer_fifo(
    command: std::process::Command,
    fifo: &Path,
    payload: Vec<u8>,
) -> std::process::Output {
    run_one_writer_fifo_with_timeout(command, fifo, payload, std::time::Duration::from_secs(5))
}

#[cfg(unix)]
fn run_one_writer_fifo_with_timeout(
    mut command: std::process::Command,
    fifo: &Path,
    payload: Vec<u8>,
    timeout: std::time::Duration,
) -> std::process::Output {
    use std::io::{self, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::{Command as StdCommand, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    assert!(
        StdCommand::new("mkfifo")
            .arg(fifo)
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + timeout;
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let fifo_path = fifo.to_path_buf();
    // A nonblocking writer can stop at the deadline even if the child exits
    // before ever opening its FIFO reader.
    let writer = thread::spawn(move || -> io::Result<()> {
        loop {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "FIFO reader did not open",
                ));
            }
            match fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo_path)
            {
                Ok(mut pipe) => {
                    let mut remaining = payload.as_slice();
                    while !remaining.is_empty() {
                        if Instant::now() >= deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "FIFO write timed out",
                            ));
                        }
                        match pipe.write(remaining) {
                            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                            Ok(count) => remaining = &remaining[count..],
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(10));
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    return Ok(());
                }
                Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
    });

    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            let _ = writer.join().unwrap();
            panic!("single-writer FIFO command timed out");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let writer_result = writer.join().unwrap();
    if output.status.success() {
        writer_result.unwrap();
    }
    output
}

#[cfg(unix)]
#[test]
fn test_v2_feedback_legacy_key_fifo_is_read_once() {
    use std::process::Command as StdCommand;

    let dir = tempdir().unwrap();
    cli()
        .args(["keygen", "--key-size", "2048", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "legacy"])
        .assert()
        .success();
    let binary = assert_cmd::cargo::cargo_bin!("fluxencrypt-cli");
    let public_fifo = dir.path().join("public.fifo");
    let ciphertext = dir.path().join("ciphertext.b64");
    let mut encrypt = StdCommand::new(binary);
    encrypt
        .args(["encrypt", "--key"])
        .arg(&public_fifo)
        .args(["--data", "single key read", "--output"])
        .arg(&ciphertext);
    let result = run_one_writer_fifo(
        encrypt,
        &public_fifo,
        fs::read(dir.path().join("legacy.pub")).unwrap(),
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    let private_fifo = dir.path().join("private.fifo");
    let plaintext = dir.path().join("plaintext.txt");
    let mut decrypt = StdCommand::new(binary);
    decrypt
        .args(["decrypt", "--key"])
        .arg(&private_fifo)
        .args(["--input"])
        .arg(&ciphertext)
        .args(["--output"])
        .arg(&plaintext);
    let result = run_one_writer_fifo(
        decrypt,
        &private_fifo,
        fs::read(dir.path().join("legacy.pem")).unwrap(),
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read_to_string(plaintext).unwrap(), "single key read");
}

#[cfg(unix)]
#[test]
fn test_v2_feedback_legacy_ciphertext_fifo_is_read_once() {
    use std::process::Command as StdCommand;

    let dir = tempdir().unwrap();
    cli()
        .args(["keygen", "--key-size", "2048", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "legacy"])
        .assert()
        .success();
    let binary = assert_cmd::cargo::cargo_bin!("fluxencrypt-cli");
    let ciphertext = dir.path().join("ciphertext.raw");
    cli()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("legacy.pub"))
        .args(["--data", "one writer", "--output"])
        .arg(&ciphertext)
        .arg("--raw")
        .assert()
        .success();
    let fifo = dir.path().join("ciphertext.fifo");
    let mut decrypt = StdCommand::new(binary);
    decrypt
        .args(["decrypt", "--key"])
        .arg(dir.path().join("legacy.pem"))
        .args(["--input"])
        .arg(&fifo)
        .arg("--raw");
    let result = run_one_writer_fifo(decrypt, &fifo, fs::read(ciphertext).unwrap());
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stdout.ends_with(b"one writer"));
}

#[test]
fn test_v2_feedback_leading_dot_glob_encrypt_preserves_structure() {
    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    for team in ["team-a", "team-b"] {
        let path = dir.path().join("inputs").join(team).join("report.txt");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, team).unwrap();
    }
    let output = dir.path().join("encrypted");
    cli()
        .current_dir(dir.path())
        .args(["batch-encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input-dir", "./inputs/**/*.txt", "--output-dir"])
        .arg(&output)
        .assert()
        .success();
    assert!(output.join("team-a/report.txt.enc").exists());
    assert!(output.join("team-b/report.txt.enc").exists());
}

#[test]
fn test_v2_feedback_leading_dot_glob_decrypt_preserves_structure() {
    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    for team in ["team-a", "team-b"] {
        let path = dir.path().join("inputs").join(team).join("report.txt");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, team).unwrap();
    }
    let encrypted = dir.path().join("encrypted");
    cli()
        .current_dir(dir.path())
        .args(["batch-encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input-dir", "inputs/**/*.txt", "--output-dir"])
        .arg(&encrypted)
        .assert()
        .success();
    let decrypted = dir.path().join("decrypted");
    cli()
        .current_dir(dir.path())
        .args(["batch-decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input-dir", "./encrypted/**/*.enc", "--output-dir"])
        .arg(&decrypted)
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(decrypted.join("team-a/report.txt")).unwrap(),
        "team-a"
    );
    assert_eq!(
        fs::read_to_string(decrypted.join("team-b/report.txt")).unwrap(),
        "team-b"
    );
}

#[test]
fn test_v2_feedback_stream_verbose_omits_inaccurate_chunk_estimate() {
    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    let source = dir.path().join("source.bin");
    fs::write(&source, vec![b'z'; 1024 * 1024]).unwrap();
    let encrypted = dir.path().join("encrypted.bin");
    cli()
        .args(["stream-encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input"])
        .arg(&source)
        .args(["--output"])
        .arg(&encrypted)
        .args(["--chunk-size", "32768", "--verbose"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Bytes processed:"))
        .stdout(predicate::str::contains("Duration:"))
        .stdout(predicate::str::contains("Chunks processed:").not());
    let decrypted = dir.path().join("decrypted.bin");
    cli()
        .args(["stream-decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input"])
        .arg(&encrypted)
        .args(["--output"])
        .arg(&decrypted)
        .arg("--verbose")
        .assert()
        .success()
        .stdout(predicate::str::contains("Bytes processed:"))
        .stdout(predicate::str::contains("Duration:"))
        .stdout(predicate::str::contains("Chunks processed:").not());
    assert_eq!(fs::read(decrypted).unwrap(), fs::read(source).unwrap());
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

#[cfg(unix)]
#[test]
fn test_v2_feedback_legacy_stream_ciphertext_fifo_is_read_once() {
    use std::process::Command as StdCommand;

    let dir = tempdir().unwrap();
    cli()
        .args(["keygen", "--key-size", "2048", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "legacy"])
        .assert()
        .success();
    let source = dir.path().join("source.txt");
    fs::write(&source, "single writer stream").unwrap();
    let encrypted = dir.path().join("ciphertext.enc");
    cli()
        .args(["stream-encrypt", "--key"])
        .arg(dir.path().join("legacy.pub"))
        .args(["--input"])
        .arg(&source)
        .args(["--output"])
        .arg(&encrypted)
        .assert()
        .success();

    let fifo = dir.path().join("ciphertext.fifo");
    let output = dir.path().join("plaintext.txt");
    let mut decrypt = StdCommand::new(assert_cmd::cargo::cargo_bin!("fluxencrypt-cli"));
    decrypt
        .args(["stream-decrypt", "--key"])
        .arg(dir.path().join("legacy.pem"))
        .args(["--input"])
        .arg(&fifo)
        .args(["--output"])
        .arg(&output);
    let result = run_one_writer_fifo(decrypt, &fifo, fs::read(encrypted).unwrap());
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read_to_string(output).unwrap(), "single writer stream");
}

#[cfg(unix)]
#[test]
fn test_v2_feedback_fifo_writer_cleanup_when_child_exits_before_open() {
    use std::process::Command as StdCommand;
    use std::time::{Duration, Instant};

    let dir = tempdir().unwrap();
    let fifo = dir.path().join("unopened.fifo");
    // The process exits without ever opening the FIFO reader.
    let child = StdCommand::new("false");
    let start = Instant::now();
    let output = run_one_writer_fifo_with_timeout(
        child,
        &fifo,
        b"unused ciphertext".to_vec(),
        Duration::from_millis(250),
    );
    assert!(!output.status.success());
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "FIFO writer cleanup exceeded its deadline"
    );
}
