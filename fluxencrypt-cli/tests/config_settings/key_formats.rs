//! Every command that takes a legacy RSA key reads each form of its file.

use crate::sandbox::Sandbox;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use predicates::prelude::*;
use std::fs;

/// A sandbox with a file in `in`, and names for the same key pair in PEM, in the
/// form that `keygen --base64` writes, in that form with a line end, in DER, and in
/// base64 of DER.
fn key_forms(sandbox: &Sandbox) -> [&'static str; 5] {
    fs::create_dir(sandbox.path("in")).unwrap();
    fs::write(sandbox.path("in/report"), "message").unwrap();
    sandbox
        .unconfigured()
        .args(["keygen", "--legacy-rsa", "--key-size", "2048", "--base64"])
        .args(["--output-dir", ".", "--name", "base64"])
        .assert()
        .success();
    for extension in ["pub", "pem"] {
        let encoded = sandbox.read(&format!("base64.{extension}"));
        let pem = String::from_utf8(STANDARD.decode(&encoded).unwrap()).unwrap();
        let body: String = pem.lines().filter(|line| !line.contains("---")).collect();
        let write = |form: &str, content: &[u8]| {
            fs::write(sandbox.path(&format!("{form}.{extension}")), content).unwrap();
        };
        write("plain", pem.as_bytes());
        write("line", format!("{encoded}\r\n").as_bytes());
        write("der", &STANDARD.decode(&body).unwrap());
        write("base64-der", body.as_bytes());
    }
    ["plain", "base64", "line", "der", "base64-der"]
}

/// Assert that a file from a stream or batch command opens with the PEM form of the key.
fn assert_plain_key_opens(sandbox: &Sandbox, input: &str) {
    sandbox
        .unconfigured()
        .args(["stream-decrypt", "--key", "plain.pem"])
        .args(["--input", input, "--output", "checked"])
        .assert()
        .success();
    assert_eq!(sandbox.read("checked"), "message", "{input}");
}

#[test]
fn stream_commands_read_every_form_of_a_legacy_key() {
    let sandbox = Sandbox::new();
    for form in key_forms(&sandbox) {
        let [encrypted, opened] = ["enc", "opened"].map(|suffix| format!("{form}.{suffix}"));
        sandbox
            .unconfigured()
            .args(["stream-encrypt", "--key", &format!("{form}.pub")])
            .args(["--input", "in/report", "--output", &encrypted])
            .assert()
            .success();
        assert_plain_key_opens(&sandbox, &encrypted);
        sandbox
            .unconfigured()
            .args(["stream-decrypt", "--key", &format!("{form}.pem")])
            .args(["--input", &encrypted, "--output", &opened])
            .assert()
            .success();
        assert_eq!(sandbox.read(&opened), "message", "{form}");
    }
}

#[test]
fn batch_commands_read_every_form_of_a_stored_legacy_key() {
    let sandbox = Sandbox::new();
    for form in key_forms(&sandbox) {
        sandbox.write_settings(&format!(
            r#"{{"default_public_key": "{form}.pub", "default_private_key": "{form}.pem"}}"#
        ));
        let [encrypted, opened] = ["enc", "opened"].map(|suffix| format!("{form}-{suffix}"));
        for (command, input, output) in [
            ("batch-encrypt", "in", &encrypted),
            ("batch-decrypt", encrypted.as_str(), &opened),
        ] {
            sandbox
                .configured()
                .args([command, "--flatten", "--input-dir", input])
                .args(["--output-dir", output])
                .assert()
                .success();
        }
        assert_plain_key_opens(&sandbox, &format!("{encrypted}/report.enc"));
        let opened = format!("{opened}/report.enc.enc");
        assert_eq!(sandbox.read(&opened), "message", "{form}");
    }
}

#[test]
fn single_file_commands_read_every_form_of_a_legacy_key() {
    let sandbox = Sandbox::new();
    for form in key_forms(&sandbox) {
        let encrypted = format!("{form}.enc");
        sandbox
            .unconfigured()
            .args(["encrypt", "--key", &format!("{form}.pub"), "--raw"])
            .args(["--input", "in/report", "--output", &encrypted])
            .assert()
            .success();
        let private = format!("{form}.pem");
        sandbox
            .unconfigured()
            .args(["decrypt", "--key", &private, "--raw"])
            .args(["--input", &encrypted, "--output", "opened"])
            .assert()
            .success();
        assert_eq!(sandbox.read("opened"), "message", "{form}");
        sandbox
            .unconfigured()
            .args(["verify", "--file", &encrypted, "--key", &private])
            .assert()
            .success();
    }
}

#[test]
fn info_recognises_every_form_of_a_legacy_key() {
    let sandbox = Sandbox::new();
    for form in key_forms(&sandbox) {
        let output = sandbox
            .unconfigured()
            .args(["info", "--file", &format!("{form}.pub"), "--show-raw"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Public Key"));
        let output = String::from_utf8_lossy(&output.get_output().stdout).replace('\n', "");
        assert!(output.contains(&sandbox.read("base64-der.pub")), "{form}");
        // A part of the key as it stands in the file, and the lines of its PEM form
        let private = format!("{form}.pem");
        let file = fs::read(sandbox.path(&private)).unwrap();
        let pem = sandbox.read("plain.pem");
        let secrets = [
            String::from_utf8_lossy(&file[file.len() / 2..][..24]).into_owned(),
            pem.lines().nth(3).unwrap().to_string(),
        ];
        let output = sandbox
            .unconfigured()
            .args(["info", "--file", &private, "--show-raw", "--verbose"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Private Key"));
        let output = String::from_utf8_lossy(&output.get_output().stdout).into_owned();
        for secret in secrets {
            assert!(!output.contains(&secret), "{form}");
        }
    }
}

#[test]
fn commands_without_a_password_option_name_an_encrypted_key() {
    let sandbox = Sandbox::new();
    key_forms(&sandbox);
    sandbox
        .unconfigured()
        .args(["keygen", "--legacy-rsa", "--key-size", "2048", "--base64"])
        .args([
            "--output-dir",
            ".",
            "--name",
            "locked",
            "--password",
            "secret",
        ])
        .assert()
        .success();
    for command in [
        &[
            "stream-decrypt",
            "--input",
            "in/report",
            "--output",
            "opened",
        ][..],
        &[
            "batch-decrypt",
            "--input-dir",
            "in",
            "--output-dir",
            "opened",
        ],
    ] {
        sandbox
            .unconfigured()
            .args(command)
            .args(["--key", "locked.pem"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Private key is encrypted"));
        assert!(!sandbox.path("opened").exists());
    }
}
