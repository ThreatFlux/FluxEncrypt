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
    mut command: std::process::Command,
    fifo: &Path,
    payload: Vec<u8>,
) -> std::process::Output {
    use std::io::Write;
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
    let fifo_path = fifo.to_path_buf();
    let writer = thread::spawn(move || {
        let mut pipe = fs::OpenOptions::new().write(true).open(fifo_path).unwrap();
        pipe.write_all(&payload).unwrap();
    });
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            writer.join().unwrap();
            panic!("single-writer FIFO command timed out");
        }
        thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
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
