//! Integration tests for FluxEncrypt CLI commands.

use assert_cmd::Command;
use fluxencrypt::{RecipientPublicKey, RecipientSuite};
use predicates::prelude::*;
use std::fs;
use std::path::Path;
use tempfile::tempdir;

fn get_cli_command() -> Command {
    assert_cmd::cargo::cargo_bin_cmd!("fluxencrypt-cli")
}

#[test]
fn test_keygen_default_v2_hybrid() {
    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    let mut cmd = get_cli_command();
    cmd.arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("test_key");

    cmd.assert()
        .success()
        .stdout(predicate::str::contains("P-256+ML-KEM-768 recipient keys"));

    // Verify files were created
    assert!(output_dir.join("test_key.pub").exists());
    assert!(output_dir.join("test_key.fek").exists());
    assert!(
        fs::read(output_dir.join("test_key.pub"))
            .unwrap()
            .starts_with(b"FXK2")
    );
}

#[test]
fn test_v2_keygen_rejects_password_without_writing_key_files() {
    let dir = tempdir().unwrap();
    get_cli_command()
        .args(["keygen", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "blocked", "--password", "fixture-password"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Password-protected v2 private key export is not available",
        ));
    assert!(!dir.path().join("blocked.pub").exists());
    assert!(!dir.path().join("blocked.fek").exists());
}

#[test]
fn test_v2_feedback_interactive_suite_not_ignored() {
    let dir = tempdir().unwrap();
    get_cli_command()
        .args([
            "keygen",
            "--interactive",
            "--suite",
            "pq-only",
            "--output-dir",
        ])
        .arg(dir.path())
        .args(["--name", "recipient"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--interactive cannot be combined with --suite",
        ));
    assert!(!dir.path().join("recipient.pub").exists());
}

#[test]
fn test_keygen_explicit_legacy_rsa() {
    let dir = tempdir().unwrap();
    get_cli_command()
        .args(["keygen", "--legacy-rsa", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "legacy"])
        .assert()
        .success()
        .stdout(predicate::str::contains("4096-bit RSA key pair"));
    assert!(dir.path().join("legacy.pem").exists());
}

#[test]
fn test_v2_suite_selection_and_blob_roundtrip() {
    let suites = [
        ("hybrid-p256-mlkem768", RecipientSuite::HybridP256MlKem768),
        ("hybrid-p384-mlkem1024", RecipientSuite::HybridP384MlKem1024),
        ("p256", RecipientSuite::P256),
        ("p384", RecipientSuite::P384),
        ("mlkem512", RecipientSuite::MlKem512),
        ("mlkem768", RecipientSuite::MlKem768),
        ("mlkem1024", RecipientSuite::MlKem1024),
        ("pq-only", RecipientSuite::MlKem768),
    ];
    for (index, (suite, expected)) in suites.iter().enumerate() {
        let dir = tempdir().unwrap();
        let name = format!("suite{index}");
        get_cli_command()
            .args(["keygen", "--suite", *suite, "--output-dir"])
            .arg(dir.path())
            .args(["--name", &name])
            .assert()
            .success();
        let public = dir.path().join(format!("{name}.pub"));
        let private = dir.path().join(format!("{name}.fek"));
        let public_bundle = fs::read(&public).unwrap();
        assert_eq!(
            RecipientPublicKey::from_bytes(&public_bundle)
                .unwrap()
                .suite(),
            *expected
        );
        let ciphertext = dir.path().join("ciphertext.bin");
        get_cli_command()
            .args(["encrypt", "--key"])
            .arg(public)
            .args(["--data", "suite roundtrip", "--raw", "--output"])
            .arg(&ciphertext)
            .assert()
            .success();
        get_cli_command()
            .args(["decrypt", "--key"])
            .arg(private)
            .arg("--input")
            .arg(ciphertext)
            .arg("--raw")
            .assert()
            .success()
            .stdout(predicate::str::contains("suite roundtrip"));
    }
}

#[test]
fn test_v2_multi_recipient_file_roundtrip_and_wrong_key() {
    let dir = tempdir().unwrap();
    for name in ["alice", "bob", "mallory"] {
        get_cli_command()
            .args(["keygen", "--output-dir"])
            .arg(dir.path())
            .args(["--name", name])
            .assert()
            .success();
    }
    let input = dir.path().join("input.txt");
    let encrypted = dir.path().join("input.enc");
    fs::write(&input, "shared secret").unwrap();
    get_cli_command()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("alice.pub"))
        .args(["--recipient"])
        .arg(dir.path().join("bob.pub"))
        .args(["--input"])
        .arg(&input)
        .args(["--output"])
        .arg(&encrypted)
        .assert()
        .success();
    for name in ["alice", "bob"] {
        let output = dir.path().join(format!("{name}.txt"));
        get_cli_command()
            .args(["decrypt", "--key"])
            .arg(dir.path().join(format!("{name}.fek")))
            .args(["--input"])
            .arg(&encrypted)
            .args(["--output"])
            .arg(&output)
            .assert()
            .success();
        assert_eq!(fs::read_to_string(output).unwrap(), "shared secret");
    }
    let rejected = dir.path().join("mallory.txt");
    get_cli_command()
        .args(["decrypt", "--key"])
        .arg(dir.path().join("mallory.fek"))
        .args(["--input"])
        .arg(encrypted)
        .args(["--output"])
        .arg(&rejected)
        .assert()
        .failure();
    assert!(!rejected.exists());
    assert_legacy_key_rejects_v2_envelope(dir.path());
}

fn assert_legacy_key_rejects_v2_envelope(dir: &Path) {
    // A v2 envelope is never routed through the legacy RSA parser.
    get_cli_command()
        .args(["keygen", "--key-size", "2048", "--output-dir"])
        .arg(dir)
        .args(["--name", "old"])
        .assert()
        .success();
    get_cli_command()
        .args(["decrypt", "--key"])
        .arg(dir.join("old.pem"))
        .args(["--input"])
        .arg(dir.join("input.enc"))
        .args(["--output"])
        .arg(dir.join("wrong-format.txt"))
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "V2 envelope requires a matching v2 private recipient key",
        ));
    assert!(!dir.join("wrong-format.txt").exists());
}

#[test]
fn test_v2_batch_rejects_unsafe_output_patterns_before_writing() {
    let dir = tempdir().unwrap();
    let input = dir.path().join("source.txt");
    fs::write(&input, b"source").unwrap();
    get_cli_command()
        .args(["keygen", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "recipient"])
        .assert()
        .success();

    let output = dir.path().join("output");
    for pattern in ["../escaped.enc", "nested/escaped.enc"] {
        get_cli_command()
            .args(["batch-encrypt", "--key"])
            .arg(dir.path().join("recipient.pub"))
            .args(["--input-dir"])
            .arg(&input)
            .args(["--output-dir"])
            .arg(&output)
            .args(["--output-pattern", pattern])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Output pattern must produce a single filename",
            ));
        assert!(!output.exists());
        assert!(!dir.path().join("escaped.enc").exists());
    }
}

#[test]
fn test_v2_batch_glob_preserves_nested_paths() {
    let dir = tempdir().unwrap();
    let inputs = dir.path().join("inputs");
    fs::create_dir_all(inputs.join("a")).unwrap();
    fs::create_dir_all(inputs.join("b")).unwrap();
    fs::write(inputs.join("a/report.txt"), "A").unwrap();
    fs::write(inputs.join("b/report.txt"), "B").unwrap();
    get_cli_command()
        .args(["keygen", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "recipient"])
        .assert()
        .success();

    let public = dir.path().join("recipient.pub");
    let private = dir.path().join("recipient.fek");
    let encrypted = dir.path().join("encrypted");
    let input_glob = inputs.join("**").join("*.txt");
    get_cli_command()
        .args(["batch-encrypt", "--key"])
        .arg(&public)
        .args(["--input-dir"])
        .arg(&input_glob)
        .args(["--output-dir"])
        .arg(&encrypted)
        .assert()
        .success();
    assert!(encrypted.join("a/report.txt.enc").exists());
    assert!(encrypted.join("b/report.txt.enc").exists());

    let decrypted = dir.path().join("decrypted");
    let encrypted_glob = encrypted.join("**").join("*.enc");
    get_cli_command()
        .args(["batch-decrypt", "--key"])
        .arg(&private)
        .args(["--input-dir"])
        .arg(&encrypted_glob)
        .args(["--output-dir"])
        .arg(&decrypted)
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(decrypted.join("a/report.txt")).unwrap(),
        "A"
    );
    assert_eq!(
        fs::read_to_string(decrypted.join("b/report.txt")).unwrap(),
        "B"
    );
}

#[test]
fn test_v2_batch_relative_glob_preserves_nested_paths() {
    let dir = tempdir().unwrap();
    let inputs = dir.path().join("inputs");
    fs::create_dir_all(inputs.join("a")).unwrap();
    fs::create_dir_all(inputs.join("b")).unwrap();
    fs::write(inputs.join("a/report.txt"), "A").unwrap();
    fs::write(inputs.join("b/report.txt"), "B").unwrap();
    get_cli_command()
        .args(["keygen", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "recipient"])
        .assert()
        .success();

    let encrypted = dir.path().join("encrypted");
    get_cli_command()
        .current_dir(dir.path())
        .args(["batch-encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input-dir", "inputs/**/*.txt", "--output-dir"])
        .arg(&encrypted)
        .assert()
        .success();
    assert!(encrypted.join("a/report.txt.enc").exists());
    assert!(encrypted.join("b/report.txt.enc").exists());
}

#[test]
fn test_v2_batch_glob_flatten_rejects_collisions() {
    let dir = tempdir().unwrap();
    let inputs = dir.path().join("inputs");
    fs::create_dir_all(inputs.join("a")).unwrap();
    fs::create_dir_all(inputs.join("b")).unwrap();
    fs::write(inputs.join("a/report.txt"), "A").unwrap();
    fs::write(inputs.join("b/report.txt"), "B").unwrap();
    get_cli_command()
        .args(["keygen", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "recipient"])
        .assert()
        .success();

    let flattened = dir.path().join("flattened");
    get_cli_command()
        .args(["batch-encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input-dir"])
        .arg(inputs.join("**").join("*.txt"))
        .args(["--output-dir"])
        .arg(&flattened)
        .arg("--flatten")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Output path overlaps"));
    assert!(!flattened.exists());
}

#[test]
fn test_v2_stream_batch_verify_and_info() {
    let dir = tempdir().unwrap();
    get_cli_command()
        .args(["keygen", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "recipient"])
        .assert()
        .success();
    get_cli_command()
        .args(["keygen", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "second"])
        .assert()
        .success();
    assert_v2_stream_verify_and_info(&dir);
    assert_v2_batch_roundtrip(&dir);
}

fn assert_v2_stream_verify_and_info(dir: &tempfile::TempDir) {
    let public = dir.path().join("recipient.pub");
    let private = dir.path().join("recipient.fek");
    let second_public = dir.path().join("second.pub");
    let second_private = dir.path().join("second.fek");
    let source = dir.path().join("large.bin");
    let encrypted = dir.path().join("large.enc");
    let decrypted = dir.path().join("large.out");
    let content = vec![0x5au8; 200_000];
    fs::write(&source, &content).unwrap();
    get_cli_command()
        .args(["stream-encrypt", "--key"])
        .arg(&public)
        .args(["--recipient"])
        .arg(&second_public)
        .args(["--input"])
        .arg(&source)
        .args(["--output"])
        .arg(&encrypted)
        .args(["--chunk-size", "32768"])
        .assert()
        .success();
    get_cli_command()
        .args(["verify", "--file"])
        .arg(&encrypted)
        .args(["--key"])
        .arg(&private)
        .assert()
        .success()
        .stdout(predicate::str::contains("Authenticated complete v2 file"));
    get_cli_command()
        .args(["info", "--file"])
        .arg(&encrypted)
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "V2 envelope header (unauthenticated)",
        ));
    get_cli_command()
        .args(["stream-decrypt", "--key"])
        .arg(&second_private)
        .args(["--input"])
        .arg(&encrypted)
        .args(["--output"])
        .arg(&decrypted)
        .assert()
        .success();
    assert_eq!(fs::read(&decrypted).unwrap(), content);
}

fn assert_v2_batch_roundtrip(dir: &tempfile::TempDir) {
    let public = dir.path().join("recipient.pub");
    let second_public = dir.path().join("second.pub");
    let second_private = dir.path().join("second.fek");
    let inputs = dir.path().join("batch-input");
    let ciphertexts = dir.path().join("batch-encrypted");
    let outputs = dir.path().join("batch-decrypted");
    fs::create_dir(&inputs).unwrap();
    fs::write(inputs.join("a.txt"), "A").unwrap();
    fs::write(inputs.join("b.txt"), "B").unwrap();
    get_cli_command()
        .args(["batch-encrypt", "--key"])
        .arg(&public)
        .args(["--recipient"])
        .arg(&second_public)
        .args(["--input-dir"])
        .arg(&inputs)
        .args(["--output-dir"])
        .arg(&ciphertexts)
        .assert()
        .success();
    get_cli_command()
        .args(["batch-decrypt", "--key"])
        .arg(&second_private)
        .args(["--input-dir"])
        .arg(&ciphertexts)
        .args(["--output-dir"])
        .arg(&outputs)
        .assert()
        .success();
    assert_eq!(fs::read_to_string(outputs.join("a.txt")).unwrap(), "A");
    assert_eq!(fs::read_to_string(outputs.join("b.txt")).unwrap(), "B");
}

#[test]
fn test_v2_verify_structure_only_with_key_skips_content_authentication() {
    let dir = tempdir().unwrap();
    get_cli_command()
        .args(["keygen", "--output-dir"])
        .arg(dir.path())
        .args(["--name", "recipient"])
        .assert()
        .success();
    let source = dir.path().join("source.txt");
    let encrypted = dir.path().join("encrypted.fxe");
    fs::write(&source, b"verify content").unwrap();
    get_cli_command()
        .args(["encrypt", "--key"])
        .arg(dir.path().join("recipient.pub"))
        .args(["--input"])
        .arg(&source)
        .args(["--output"])
        .arg(&encrypted)
        .assert()
        .success();
    let mut truncated = fs::read(&encrypted).unwrap();
    truncated.pop().unwrap();
    fs::write(&encrypted, truncated).unwrap();

    get_cli_command()
        .args(["verify", "--file"])
        .arg(&encrypted)
        .args(["--key"])
        .arg(dir.path().join("recipient.fek"))
        .arg("--structure-only")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "content authentication was not checked",
        ));
    get_cli_command()
        .args(["verify", "--file"])
        .arg(&encrypted)
        .args(["--key"])
        .arg(dir.path().join("recipient.fek"))
        .assert()
        .failure();
}

#[test]
fn test_keygen_base64_encoding() {
    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    let mut cmd = get_cli_command();
    cmd.arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("test_b64")
        .arg("--base64")
        .arg("--key-size")
        .arg("2048");

    cmd.assert()
        .success()
        .stdout(predicate::str::contains("Saving keys in base64 format"));

    // Verify the public key is base64 encoded
    let pub_key = fs::read_to_string(output_dir.join("test_b64.pub")).unwrap();
    // Base64 encoded PEM should not start with "-----BEGIN"
    assert!(!pub_key.starts_with("-----BEGIN"));
    // Should be valid base64
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    assert!(STANDARD.decode(&pub_key).is_ok());
}

#[test]
fn test_v2_base64_key_bundles_work_across_cli_commands() {
    let dir = tempdir().unwrap();
    get_cli_command()
        .args(["keygen", "--base64", "--output-dir"])
        .arg(dir.path())
        .assert()
        .success();
    let public = dir.path().join("fluxencrypt_key.pub");
    let private = dir.path().join("fluxencrypt_key.fek");
    get_cli_command()
        .args(["info", "--file"])
        .arg(&private)
        .assert()
        .success()
        .stdout(predicate::str::contains("V2 private recipient key"))
        .stdout(predicate::str::contains("never displayed"));
    let ciphertext = dir.path().join("data.bin");
    get_cli_command()
        .args(["encrypt", "--key"])
        .arg(public)
        .args(["--data", "base64 key bundle", "--raw", "--output"])
        .arg(&ciphertext)
        .assert()
        .success();
    get_cli_command()
        .args(["decrypt", "--key"])
        .arg(private)
        .args(["--input"])
        .arg(ciphertext)
        .arg("--raw")
        .assert()
        .success()
        .stdout(predicate::str::contains("base64 key bundle"));
}

#[cfg(unix)]
#[test]
fn test_keygen_base64_private_key_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    let mut cmd = get_cli_command();
    cmd.arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("test_b64_perm")
        .arg("--base64")
        .arg("--key-size")
        .arg("2048");

    cmd.assert().success();

    let metadata = fs::metadata(output_dir.join("test_b64_perm.pem")).unwrap();
    let mode = metadata.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn test_encrypt_string_with_data_flag() {
    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    // First generate a key pair
    let mut keygen = get_cli_command();
    keygen
        .arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("test");
    keygen.assert().success();

    // Test string encryption with --data flag
    let mut encrypt = get_cli_command();
    encrypt
        .arg("encrypt")
        .arg("--key")
        .arg(output_dir.join("test.pub"))
        .arg("--data")
        .arg("Hello, World!");

    let output = encrypt.assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();

    // Output should be base64 encoded by default
    let lines: Vec<&str> = stdout.lines().collect();
    let encrypted_line = lines.last().unwrap();

    // Should be valid base64
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    assert!(STANDARD.decode(encrypted_line).is_ok());
}

#[test]
fn test_encrypt_decrypt_roundtrip_base64() {
    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    // Generate key pair
    let mut keygen = get_cli_command();
    keygen
        .arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("roundtrip");
    keygen.assert().success();

    let test_message = "Test message for base64 roundtrip";
    let encrypted_file = output_dir.join("encrypted.txt");

    // Encrypt to file (should be base64 by default)
    let mut encrypt = get_cli_command();
    encrypt
        .arg("encrypt")
        .arg("--key")
        .arg(output_dir.join("roundtrip.pub"))
        .arg("--data")
        .arg(test_message)
        .arg("--output")
        .arg(&encrypted_file);

    encrypt
        .assert()
        .success()
        .stdout(predicate::str::contains("(base64 encoded)"));

    // Verify encrypted file contains base64
    let encrypted_content = fs::read_to_string(&encrypted_file).unwrap();
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    assert!(STANDARD.decode(&encrypted_content).is_ok());

    // Decrypt from file
    let mut decrypt = get_cli_command();
    decrypt
        .arg("decrypt")
        .arg("--key")
        .arg(output_dir.join("roundtrip.fek"))
        .arg("--input")
        .arg(&encrypted_file);

    let output = decrypt.assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();

    // Verify decrypted message matches
    assert!(stdout.contains(test_message));
}

#[test]
fn test_encrypt_raw_binary_mode() {
    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    // Generate key pair
    let mut keygen = get_cli_command();
    keygen
        .arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("raw_test");
    keygen.assert().success();

    let raw_file = output_dir.join("raw.bin");

    // Encrypt with --raw flag
    let mut encrypt = get_cli_command();
    encrypt
        .arg("encrypt")
        .arg("--key")
        .arg(output_dir.join("raw_test.pub"))
        .arg("--data")
        .arg("Raw binary test")
        .arg("--output")
        .arg(&raw_file)
        .arg("--raw");

    encrypt
        .assert()
        .success()
        .stdout(predicate::str::contains("(raw binary)"));

    // Verify file is NOT base64
    let raw_content = fs::read(&raw_file).unwrap();
    let raw_str = String::from_utf8(raw_content.clone());
    // Raw binary should not be valid UTF-8 string (most likely)
    // or if it is, it shouldn't be valid base64
    if let Ok(s) = raw_str {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        assert!(STANDARD.decode(&s).is_err() || s.contains('\0'));
    }

    // Decrypt with --raw flag
    let mut decrypt = get_cli_command();
    decrypt
        .arg("decrypt")
        .arg("--key")
        .arg(output_dir.join("raw_test.fek"))
        .arg("--input")
        .arg(&raw_file)
        .arg("--raw");

    let output = decrypt.assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();

    assert!(stdout.contains("Raw binary test"));
}

#[test]
fn test_decrypt_base64_string_with_data_flag() {
    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    // Generate key pair
    let mut keygen = get_cli_command();
    keygen
        .arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("data_test");
    keygen.assert().success();

    let test_message = "Decrypt via --data flag";

    // First encrypt to get base64
    let mut encrypt = get_cli_command();
    encrypt
        .arg("encrypt")
        .arg("--key")
        .arg(output_dir.join("data_test.pub"))
        .arg("--data")
        .arg(test_message);

    let output = encrypt.assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    let encrypted_b64 = lines.last().unwrap();

    // Decrypt using --data flag with base64 string
    let mut decrypt = get_cli_command();
    decrypt
        .arg("decrypt")
        .arg("--key")
        .arg(output_dir.join("data_test.fek"))
        .arg("--data")
        .arg(encrypted_b64);

    let output = decrypt.assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();

    assert!(stdout.contains(test_message));
}

#[test]
fn test_base64_key_usage() {
    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    // Generate base64 encoded keys
    let mut keygen = get_cli_command();
    keygen
        .arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("b64_keys")
        .arg("--base64");
    keygen.assert().success();

    // Use base64 encoded key for encryption
    let mut encrypt = get_cli_command();
    encrypt
        .arg("encrypt")
        .arg("--key")
        .arg(output_dir.join("b64_keys.pub"))
        .arg("--data")
        .arg("Test with base64 keys");

    let output = encrypt.assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    let encrypted = lines.last().unwrap();

    // Decrypt with base64 encoded private key
    let mut decrypt = get_cli_command();
    decrypt
        .arg("decrypt")
        .arg("--key")
        .arg(output_dir.join("b64_keys.fek"))
        .arg("--data")
        .arg(encrypted);

    let output = decrypt.assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();

    assert!(stdout.contains("Test with base64 keys"));
}

#[test]
fn test_v2_file_encryption_binary_default() {
    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    // Generate keys
    let mut keygen = get_cli_command();
    keygen
        .arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("file_test");
    keygen.assert().success();

    // Create test file
    let input_file = output_dir.join("input.txt");
    let encrypted_file = output_dir.join("encrypted.txt");
    fs::write(&input_file, "File content for encryption").unwrap();

    // V2 files use the authenticated binary envelope.
    let mut encrypt = get_cli_command();
    encrypt
        .arg("encrypt")
        .arg("--key")
        .arg(output_dir.join("file_test.pub"))
        .arg("--input")
        .arg(&input_file)
        .arg("--output")
        .arg(&encrypted_file);

    encrypt
        .assert()
        .success()
        .stdout(predicate::str::contains("v2 authenticated file format"));

    let encrypted_content = fs::read(&encrypted_file).unwrap();
    assert!(fluxencrypt::V2Header::inspect(&encrypted_content).is_ok());

    // Decrypt file
    let decrypted_file = output_dir.join("decrypted.txt");
    let mut decrypt = get_cli_command();
    decrypt
        .arg("decrypt")
        .arg("--key")
        .arg(output_dir.join("file_test.fek"))
        .arg("--input")
        .arg(&encrypted_file)
        .arg("--output")
        .arg(&decrypted_file);

    decrypt.assert().success();

    // Verify content matches
    let decrypted_content = fs::read_to_string(&decrypted_file).unwrap();
    assert_eq!(decrypted_content, "File content for encryption");
}

#[test]
fn test_stdin_stdout_encryption() {
    let temp_dir = tempdir().unwrap();
    let output_dir = temp_dir.path();

    // Generate keys
    let mut keygen = get_cli_command();
    keygen
        .arg("keygen")
        .arg("-o")
        .arg(output_dir)
        .arg("-n")
        .arg("stdio_test");
    keygen.assert().success();

    // Test stdin encryption (should output base64 to stdout)
    let mut encrypt = get_cli_command();
    encrypt
        .arg("encrypt")
        .arg("--key")
        .arg(output_dir.join("stdio_test.pub"))
        .write_stdin("Data from stdin");

    let output = encrypt.assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    let encrypted = lines.last().unwrap();

    // Should be valid base64
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    assert!(STANDARD.decode(encrypted).is_ok());

    // Decrypt from stdin
    let mut decrypt = get_cli_command();
    decrypt
        .arg("decrypt")
        .arg("--key")
        .arg(output_dir.join("stdio_test.fek"))
        .write_stdin(encrypted.to_string());

    let output = decrypt.assert().success();
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();

    assert!(stdout.contains("Data from stdin"));
}
