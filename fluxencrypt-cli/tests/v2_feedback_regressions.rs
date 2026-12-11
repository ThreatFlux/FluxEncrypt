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
fn test_v2_feedback_verify_accepts_default_base64_output() {
    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    let encoded = dir.path().join("ciphertext.b64");
    cli()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--data", "authenticated content", "--output"])
        .arg(&encoded)
        .assert()
        .success();

    let prefixed = dir.path().join("ciphertext-prefixed.b64");
    fs::write(
        &prefixed,
        format!("\n \t\u{a0}{}\n", fs::read_to_string(&encoded).unwrap()),
    )
    .unwrap();

    for input in [&encoded, &prefixed] {
        cli()
            .args(["verify", "--file"])
            .arg(input)
            .args(["--key"])
            .arg(dir.path().join("recipient.fek"))
            .assert()
            .success()
            .stdout(predicate::str::contains("Authenticated complete v2 file"));
        cli()
            .args(["verify", "--file"])
            .arg(input)
            .arg("--structure-only")
            .assert()
            .success()
            .stdout(predicate::str::contains("V2 header structure is valid"));
    }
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
    let mut oversized_encoded = vec![b'A'; encoded_limit + 1];
    oversized_encoded[..5].copy_from_slice(b"RlhFM");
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
        .args(["verify", "--file"])
        .arg(&input)
        .arg("--structure-only")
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

#[test]
fn test_v2_feedback_empty_env_file_roundtrips_but_empty_stdin_is_rejected() {
    let dir = tempdir().unwrap();
    v2_keys(dir.path());
    let env = dir.path().join("empty.env");
    let ciphertext = dir.path().join("empty.b64");
    let plaintext = dir.path().join("empty.out");
    fs::write(&env, b"").unwrap();
    cli()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--env"])
        .arg(&env)
        .args(["--output"])
        .arg(&ciphertext)
        .assert()
        .success();
    cli()
        .args(["decrypt", "--key"])
        .arg(dir.path().join("recipient.fek"))
        .args(["--input"])
        .arg(&ciphertext)
        .args(["--output"])
        .arg(&plaintext)
        .assert()
        .success();
    assert!(fs::read(plaintext).unwrap().is_empty());

    cli()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .write_stdin("")
        .assert()
        .failure()
        .stderr(predicate::str::contains("No input data provided"));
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
