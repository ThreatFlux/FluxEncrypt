//! Outputs that would replace a key, the settings or an input are refused.

use crate::sandbox::Sandbox;
use predicates::prelude::*;
use std::fs;

/// A sandbox with one legacy file for each of the names in `in`, a private key at
/// `keys/report.enc` and other names for the folder and the files in it.
fn key_in_reach() -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.legacy_keygen("legacy");
    for folder in ["in", "keys", "hard"] {
        fs::create_dir(sandbox.path(folder)).unwrap();
    }
    fs::write(sandbox.path("message"), b"message").unwrap();
    for name in ["report.enc", "settings.json"] {
        sandbox
            .unconfigured()
            .args(["stream-encrypt", "--key", "legacy.pub"])
            .args(["--input", "message", "--output", &format!("in/{name}")])
            .assert()
            .success();
    }
    fs::rename(sandbox.path("legacy.pem"), sandbox.path("keys/report.enc")).unwrap();
    fs::write(
        sandbox.path("keys/settings.json"),
        r#"{"default_private_key": "report.enc", "preserve_structure": false}"#,
    )
    .unwrap();
    for name in ["report.enc", "settings.json"] {
        let file = sandbox.path(&format!("keys/{name}"));
        fs::hard_link(file, sandbox.path(&format!("hard/{name}"))).unwrap();
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("keys", sandbox.path("link")).unwrap();
    sandbox
}

/// One diagnosis for an output that would replace a key or the settings
fn names_a_key() -> impl Predicate<str> {
    predicate::str::contains("Error: Output path would replace a key or configuration file: ")
        .and(predicate::str::contains("overlaps").not())
}

const ALIASES: &[&str] = if cfg!(unix) {
    &["keys", "hard", "link", "new/../keys"]
} else {
    &["keys", "hard"]
};

#[test]
fn a_legacy_batch_does_not_replace_its_key_or_settings() {
    let sandbox = key_in_reach();
    let files = ["report.enc", "settings.json"].map(|name| sandbox.path(&format!("keys/{name}")));
    let before = files.each_ref().map(|file| fs::read(file).unwrap());
    let run = |arguments: [&str; 3], input: &str, output: &str| {
        sandbox
            .cli()
            .args(["--config", "keys/settings.json"])
            .args(arguments)
            .args(["--input-dir", input, "--output-dir", output])
            .args(["--output-pattern", "{name}"])
            .assert()
    };

    for output in ALIASES {
        for input in ["in/report.enc", "in/settings.json"] {
            for arguments in [
                // The key from the settings, and from the flag
                ["batch-decrypt", "--flatten", "--continue-on-error"],
                ["batch-decrypt", "--flatten", "--key=keys/report.enc"],
                // Also the stored private key that this command does not use
                ["batch-encrypt", "--flatten", "--key=legacy.pub"],
            ] {
                run(arguments, input, output)
                    .failure()
                    .stderr(names_a_key());
            }
        }
    }
    assert!(!sandbox.path("new").exists());
    assert_eq!(files.each_ref().map(|file| fs::read(file).unwrap()), before);

    run(["batch-decrypt", "--flatten", "--recursive"], "in", "out").success();
    assert_eq!(
        fs::read(sandbox.path("out/report.enc")).unwrap(),
        b"message"
    );
}

#[test]
fn a_batch_does_not_replace_a_key_from_the_environment() {
    let sandbox = key_in_reach();
    let key = fs::read(sandbox.path("keys/report.enc")).unwrap();
    sandbox
        .unconfigured()
        .env("FLUXENCRYPT_PRIVATE_KEY", "keys/report.enc")
        .args(["batch-decrypt", "--input-dir", "in/report.enc"])
        .args(["--output-dir", "keys", "--output-pattern", "{name}"])
        .arg("--flatten")
        .assert()
        .failure()
        .stderr(names_a_key());
    assert_eq!(fs::read(sandbox.path("keys/report.enc")).unwrap(), key);
}

#[test]
fn single_file_commands_do_not_replace_a_key_or_settings() {
    let sandbox = key_in_reach();
    sandbox.keygen("v2");
    let files = ["report.enc", "settings.json"].map(|name| sandbox.path(&format!("keys/{name}")));
    let before = files.each_ref().map(|file| fs::read(file).unwrap());
    // The last path is valid only once a command has created `new`
    for folder in ["keys", "hard", "new/../keys"] {
        for name in ["report.enc", "settings.json"] {
            for arguments in [
                ["encrypt", "--key=legacy.pub", "--input=message"],
                ["encrypt", "--key=legacy.pub", "--data=message"],
                ["encrypt", "--key=v2.pub", "--data=message"],
                ["decrypt", "--raw", "--input=in/report.enc"],
                ["stream-encrypt", "--key=legacy.pub", "--input=message"],
                ["stream-decrypt", "--verbose", "--input=in/report.enc"],
            ] {
                sandbox
                    .cli()
                    .args(["--config", "keys/settings.json"])
                    .args(arguments)
                    .args(["--output", &format!("{folder}/{name}")])
                    .assert()
                    .failure()
                    .stderr(names_a_key());
            }
        }
    }
    assert_eq!(files.each_ref().map(|file| fs::read(file).unwrap()), before);
}

#[test]
fn encrypt_does_not_replace_the_key_of_a_recipient() {
    let sandbox = Sandbox::new();
    sandbox.keygen("v2");
    sandbox.keygen("other");
    let other = fs::read(sandbox.path("other.pub")).unwrap();
    sandbox
        .unconfigured()
        .args(["encrypt", "--key", "v2.pub", "--recipient", "other.pub"])
        .args(["--data", "message", "--output", "other.pub"])
        .assert()
        .failure();
    assert_eq!(fs::read(sandbox.path("other.pub")).unwrap(), other);
}

#[test]
fn a_key_that_is_stored_with_a_missing_folder_in_its_path_is_not_replaced() {
    let sandbox = key_in_reach();
    let detour = "new/../keys/report.enc";
    let key = fs::read(sandbox.path("keys/report.enc")).unwrap();
    sandbox.write_settings(r#"{"default_private_key": "new/../keys/report.enc"}"#);
    let batch = [
        "--input-dir=in/report.enc",
        "--output-dir=new/../keys",
        "--output-pattern={name}",
        "--flatten",
    ];
    let commands: [(&str, &[&str]); 4] = [
        (
            "encrypt",
            &["--input=message", "--output=new/../keys/report.enc"],
        ),
        ("encrypt", &["--input=message", "--output=hard/report.enc"]),
        (
            "stream-encrypt",
            &["--input=message", "--output=new/../keys/report.enc"],
        ),
        ("batch-encrypt", &batch),
    ];
    for (command, arguments) in commands {
        let run = |mut cli: assert_cmd::Command| {
            cli.args([command, "--key", "legacy.pub"])
                .args(arguments)
                .assert()
                .failure()
                .stderr(names_a_key());
        };
        run(sandbox.configured());
        let mut from_environment = sandbox.unconfigured();
        from_environment.env("FLUXENCRYPT_PRIVATE_KEY", detour);
        run(from_environment);
    }
    assert!(!sandbox.path("new").exists());
    assert_eq!(fs::read(sandbox.path("keys/report.enc")).unwrap(), key);
}

#[test]
fn an_unused_key_does_not_stop_other_outputs() {
    let sandbox = key_in_reach();
    // The variable can hold the key itself, and a stored key can be missing
    let key = fs::read_to_string(sandbox.path("keys/report.enc")).unwrap();
    sandbox.write_settings(r#"{"default_private_key": "missing.pem"}"#);
    fs::write(sandbox.path("output"), "old").unwrap();
    for (value, output) in [
        (key.replace('\n', ""), "output"),
        (key, "output"),
        ("x".into(), "missing.pem"),
    ] {
        sandbox
            .configured()
            .env("FLUXENCRYPT_PRIVATE_KEY", value)
            .args(["encrypt", "--key", "legacy.pub"])
            .args(["--input", "message", "--output", output])
            .assert()
            .success();
    }
}

#[test]
fn an_empty_variable_names_no_key() {
    let sandbox = key_in_reach();
    sandbox.write_settings(r#"{"default_public_key": "legacy.pub"}"#);
    let commands: [&[&str]; 3] = [
        &["encrypt", "--input=message", "--output=one"],
        &["stream-encrypt", "--input=message", "--output=two"],
        &[
            "batch-encrypt",
            "--input-dir=in/report.enc",
            "--output-dir=three",
        ],
    ];
    for arguments in commands {
        // With the key from the command line, and with the stored one
        for key in [&["--key", "legacy.pub"][..], &[]] {
            sandbox
                .configured()
                .env("FLUXENCRYPT_PUBLIC_KEY", "")
                .env("FLUXENCRYPT_PRIVATE_KEY", "")
                .args(arguments)
                .args(key)
                .assert()
                .success();
        }
    }
}

// A file can be writable although nobody may read it.
#[cfg(unix)]
#[test]
fn an_unreadable_key_is_not_replaced() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = key_in_reach();
    let key = sandbox.path("keys/report.enc");
    let set_mode = |mode| fs::set_permissions(&key, fs::Permissions::from_mode(mode)).unwrap();
    let before = fs::read(&key).unwrap();
    set_mode(0o200);
    for (command, input) in [
        ("encrypt", "--input"),
        ("stream-encrypt", "--input"),
        ("batch-encrypt", "--input-dir"),
    ] {
        let output = match command {
            "batch-encrypt" => vec!["--output-dir=hard", "--output-pattern={name}", "--flatten"],
            _ => vec!["--output=hard/report.enc"],
        };
        sandbox
            .cli()
            .args([
                "--config",
                "keys/settings.json",
                command,
                "--key",
                "legacy.pub",
            ])
            .args([input, "in/report.enc"])
            .args(output)
            .assert()
            .failure()
            .stderr(names_a_key());
    }
    set_mode(0o600);
    assert_eq!(fs::read(&key).unwrap(), before);
}

// A link that leads to itself exists, but the system cannot tell which file it is.
#[cfg(unix)]
#[test]
fn a_key_that_cannot_be_examined_is_not_reported_as_replaced() {
    let sandbox = key_in_reach();
    std::os::unix::fs::symlink("loop", sandbox.path("loop")).unwrap();
    fs::create_dir(sandbox.path("out")).unwrap();
    fs::write(sandbox.path("out/report.enc"), "old").unwrap();
    let batch = ["--output-dir=out", "--output-pattern={name}", "--flatten"];
    let commands: [(&str, &str, &[&str]); 3] = [
        ("encrypt", "--input", &["--output=out/report.enc"]),
        ("stream-encrypt", "--input", &["--output=out/report.enc"]),
        ("batch-encrypt", "--input-dir", &batch),
    ];
    for (command, input, output) in commands {
        let run = |settings: &str| {
            sandbox.write_settings(settings);
            sandbox
                .configured()
                .args([command, "--key", "legacy.pub", input, "in/report.enc"])
                .args(output)
                .assert()
                .failure()
        };
        run(r#"{"default_private_key": "loop"}"#).stderr(
            predicate::str::contains("Error: Cannot tell whether out/report.enc would replace")
                .and(predicate::str::contains("key or configuration file"))
                .and(predicate::str::contains("Output path").not()),
        );
        // A key that would certainly be replaced is named first
        run(r#"{"default_private_key": "loop", "default_public_key": "out/report.enc"}"#)
            .stderr(names_a_key());
        assert_eq!(
            fs::read(sandbox.path("out/report.enc")).unwrap(),
            b"old",
            "{command}"
        );
    }
}

#[test]
fn streaming_does_not_replace_its_own_input() {
    let sandbox = key_in_reach();
    fs::hard_link(sandbox.path("in/report.enc"), sandbox.path("again")).unwrap();
    let before = fs::read(sandbox.path("again")).unwrap();
    for (command, key) in [
        ("stream-encrypt", "legacy.pub"),
        ("stream-decrypt", "keys/report.enc"),
    ] {
        for output in ["in/report.enc", "again", "new/../again"] {
            sandbox
                .unconfigured()
                .args([command, "--key", key, "--input", "in/report.enc"])
                .args(["--output", output])
                .assert()
                .failure()
                .stderr(predicate::str::contains("would replace the input"));
            assert_eq!(fs::read(sandbox.path("again")).unwrap(), before);
        }
    }
}
