//! FIFO and one-writer CLI regressions.

#![cfg(unix)]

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

#[cfg(unix)]
fn run_fifo_decrypt(output_to_file: bool) {
    use std::process::Command as StdCommand;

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
    let destination = dir.path().join("plaintext.txt");
    let mut command = StdCommand::new(assert_cmd::cargo::cargo_bin!("fluxencrypt-cli"));
    command
        .args(["decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input"])
        .arg(&fifo);
    if output_to_file {
        command.args(["--output"]).arg(&destination);
    }
    let result = run_one_writer_fifo(command, &fifo, bytes);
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

#[test]
fn test_v2_feedback_fifo_verify_and_info_keep_first_handle() {
    use std::process::Command as StdCommand;

    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    let source = dir.path().join("source.txt");
    fs::write(&source, "one writer verification").unwrap();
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
    let bytes = fs::read(&ciphertext).unwrap();
    let header_len = fluxencrypt::V2Header::inspect(&bytes).unwrap().header_len;

    let verify_fifo = dir.path().join("verify.fifo");
    let mut verify = StdCommand::new(assert_cmd::cargo::cargo_bin!("fluxencrypt-cli"));
    verify
        .args(["verify", "--file"])
        .arg(&verify_fifo)
        .args(["--key"])
        .arg(dir.path().join("recipient.fek"));
    let result = run_one_writer_fifo(verify, &verify_fifo, bytes.clone());
    assert!(result.status.success(), "{:?}", result);
    assert!(String::from_utf8_lossy(&result.stdout).contains("Authenticated complete v2 file"));

    let structure_fifo = dir.path().join("structure.fifo");
    let mut structure = StdCommand::new(assert_cmd::cargo::cargo_bin!("fluxencrypt-cli"));
    structure
        .args(["verify", "--file"])
        .arg(&structure_fifo)
        .arg("--structure-only");
    let result = run_one_writer_fifo(structure, &structure_fifo, bytes[..header_len].to_vec());
    assert!(result.status.success(), "{:?}", result);

    let info_fifo = dir.path().join("info.fifo");
    let mut info = StdCommand::new(assert_cmd::cargo::cargo_bin!("fluxencrypt-cli"));
    info.args(["info", "--file"]).arg(&info_fifo);
    let result = run_one_writer_fifo_unlinked(info, &info_fifo, bytes[..header_len].to_vec());
    assert!(result.status.success(), "{:?}", result);
    assert!(String::from_utf8_lossy(&result.stdout).contains("V2 envelope header"));
}

#[cfg(unix)]
fn run_one_writer_fifo(
    command: std::process::Command,
    fifo: &Path,
    payload: Vec<u8>,
) -> std::process::Output {
    run_one_writer_fifo_with_timeout(
        command,
        fifo,
        payload,
        std::time::Duration::from_secs(5),
        false,
    )
}

#[cfg(unix)]
fn run_one_writer_fifo_unlinked(
    command: std::process::Command,
    fifo: &Path,
    payload: Vec<u8>,
) -> std::process::Output {
    run_one_writer_fifo_with_timeout(
        command,
        fifo,
        payload,
        std::time::Duration::from_secs(5),
        true,
    )
}

#[cfg(unix)]
fn run_one_writer_fifo_with_timeout(
    mut command: std::process::Command,
    fifo: &Path,
    payload: Vec<u8>,
    timeout: std::time::Duration,
    unlink_after_open: bool,
) -> std::process::Output {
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
    let writer =
        thread::spawn(move || write_fifo_payload(fifo_path, payload, deadline, unlink_after_open));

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
fn write_fifo_payload(
    fifo_path: std::path::PathBuf,
    payload: Vec<u8>,
    deadline: std::time::Instant,
    unlink_after_open: bool,
) -> std::io::Result<()> {
    use std::io;
    use std::os::unix::fs::OpenOptionsExt;
    use std::thread;
    use std::time::{Duration, Instant};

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
                if unlink_after_open {
                    fs::remove_file(&fifo_path)?;
                }
                return write_pipe_payload(&mut pipe, &payload, deadline);
            }
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(unix)]
fn write_pipe_payload(
    pipe: &mut fs::File,
    payload: &[u8],
    deadline: std::time::Instant,
) -> std::io::Result<()> {
    use std::io::{self, Write};
    use std::thread;
    use std::time::{Duration, Instant};

    let mut remaining = payload;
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
    Ok(())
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

#[cfg(unix)]
fn run_legacy_stream_ciphertext_fifo_decrypt(unlink_after_open: bool) {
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
    let payload = fs::read(encrypted).unwrap();
    let result = if unlink_after_open {
        run_one_writer_fifo_unlinked(decrypt, &fifo, payload)
    } else {
        run_one_writer_fifo(decrypt, &fifo, payload)
    };
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read_to_string(output).unwrap(), "single writer stream");
}

#[cfg(unix)]
#[test]
fn test_v2_feedback_legacy_stream_ciphertext_fifo_is_read_once() {
    run_legacy_stream_ciphertext_fifo_decrypt(false);
}

#[cfg(unix)]
#[test]
fn test_v2_feedback_legacy_stream_fifo_unlinked_after_open() {
    run_legacy_stream_ciphertext_fifo_decrypt(true);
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
        false,
    );
    assert!(!output.status.success());
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "FIFO writer cleanup exceeded its deadline"
    );
}
