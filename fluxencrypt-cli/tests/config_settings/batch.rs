//! Stored settings and key variables in the batch and stream commands.

use crate::sandbox::Sandbox;
use predicates::prelude::*;
use std::fs;
use std::path::Path;

fn write_tree(root: &Path) {
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::write(root.join("one.txt"), b"one").unwrap();
    fs::write(root.join("two.log"), b"two").unwrap();
    fs::write(root.join("nested/three.txt"), b"three").unwrap();
}

#[test]
fn stored_batch_settings_are_defaults_that_flags_override() {
    let sandbox = Sandbox::new();
    sandbox.keygen("stored");
    write_tree(&sandbox.path("in"));
    sandbox.set("public_key", "stored.pub");
    sandbox.set("output_dir", "out");
    sandbox.set("pattern", ".txt");
    sandbox.set("preserve_structure", "false");
    sandbox.set("use_parallel", "false");

    let batch = ["batch-encrypt", "--input-dir", "in", "--recursive"];
    sandbox.configured().args(batch).assert().success();
    assert!(sandbox.path("out/one.txt.enc").exists());
    assert!(sandbox.path("out/three.txt.enc").exists());
    assert!(!sandbox.path("out/two.log.enc").exists());

    sandbox
        .configured()
        .args(batch)
        .args(["--output-dir", "flags", "--pattern", ".log"])
        .assert()
        .success();
    assert!(sandbox.path("flags/two.log.enc").exists());
    assert!(!sandbox.path("flags/one.txt.enc").exists());

    sandbox
        .configured()
        .args(batch)
        .args(["--output-dir", "tree", "--flatten=false"])
        .assert()
        .success();
    assert!(sandbox.path("tree/nested/three.txt.enc").exists());
}

#[test]
fn stored_flattening_refuses_legacy_batches_with_colliding_outputs() {
    let sandbox = Sandbox::new();
    sandbox.legacy_keygen("stored");
    sandbox.set("public_key", "stored.pub");
    sandbox.set("private_key", "stored.pem");
    sandbox.set("preserve_structure", "false");
    for (parent, content) in [("a", "first"), ("b", "second")] {
        fs::create_dir_all(sandbox.path("in").join(parent)).unwrap();
        fs::write(sandbox.path("in").join(parent).join("report"), content).unwrap();
    }

    sandbox
        .configured()
        .args(["batch-encrypt", "--input-dir", "in"])
        .args(["--output-dir", "sealed", "--recursive", "--flatten=false"])
        .assert()
        .success();
    assert!(sandbox.path("sealed/in/a/report.enc").exists());
    assert!(sandbox.path("sealed/in/b/report.enc").exists());

    for (command, input) in [("batch-encrypt", "in"), ("batch-decrypt", "sealed")] {
        for parallel in ["true", "false"] {
            sandbox.set("use_parallel", parallel);
            sandbox
                .configured()
                .args([command, "--input-dir", input, "--output-dir", "out"])
                .arg("--recursive")
                .assert()
                .failure()
                .stderr(predicate::str::contains("another output"));
            assert!(!sandbox.path("out").exists(), "{command} {parallel}");
        }
    }
}

#[test]
fn stored_output_dir_does_not_let_a_legacy_batch_replace_its_input() {
    let sandbox = Sandbox::new();
    sandbox.legacy_keygen("stored");
    fs::create_dir(sandbox.path("in")).unwrap();
    fs::write(sandbox.path("in/report"), b"message").unwrap();
    sandbox.set("public_key", "stored.pub");
    // Stored as an absolute path, while the inputs below stay relative.
    sandbox.set("output_dir", "in");
    sandbox.set("preserve_structure", "false");

    sandbox
        .configured()
        .args(["batch-encrypt", "--input-dir", "in"])
        .args(["--output-pattern", "{name}"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("report"));
    assert_eq!(fs::read(sandbox.path("in/report")).unwrap(), b"message");
}

#[test]
fn a_legacy_batch_does_not_replace_a_v2_file_that_it_skips() {
    let sandbox = Sandbox::new();
    sandbox.legacy_keygen("legacy");
    sandbox.keygen("modern");
    fs::write(sandbox.path("message"), b"message").unwrap();
    fs::create_dir_all(sandbox.path("in/sub")).unwrap();
    for (key, output) in [("modern.pub", "in/a"), ("legacy.pub", "in/sub/a")] {
        sandbox
            .unconfigured()
            .args(["stream-encrypt", "--key", key])
            .args(["--input", "message", "--output", output])
            .assert()
            .success();
    }
    let v2_file = fs::read(sandbox.path("in/a")).unwrap();

    let decrypt_into = |output: &str| {
        sandbox
            .unconfigured()
            .args(["batch-decrypt", "--key", "legacy.pem", "--input-dir", "in"])
            .args(["--output-dir", output, "--output-pattern", "{name}"])
            .args(["--recursive", "--flatten", "--continue-on-error"])
            .assert()
    };
    decrypt_into("in")
        .failure()
        .stderr(predicate::str::contains("overlaps an input"));
    // Elsewhere the skipped file's name is free, because it gets no output.
    decrypt_into("out")
        .success()
        .stdout(predicate::str::contains("Failed files"))
        .stdout(predicate::str::contains("completed successfully").not());
    assert_eq!(fs::read(sandbox.path("out/a")).unwrap(), b"message");
    assert_eq!(fs::read(sandbox.path("in/a")).unwrap(), v2_file);
}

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
                    .stderr(predicate::str::contains("key or configuration file"));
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
        .stderr(predicate::str::contains("key or configuration file"));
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
                    .stderr(predicate::str::contains("key or configuration file"));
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
                .stderr(predicate::str::contains("key or configuration file"));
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
            .stderr(predicate::str::contains("key or configuration file"));
    }
    set_mode(0o600);
    assert_eq!(fs::read(&key).unwrap(), before);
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

/// The key that must win, and the ones named by the variable and the flag.
const KEY_CHOICES: [(&str, Option<&str>, Option<&str>); 3] = [
    ("stored", None, None),
    ("variable", Some("variable"), None),
    ("flag", Some("variable"), Some("flag")),
];

/// Three key pairs, of which `stored` is the default, and an input file.
fn key_choices() -> Sandbox {
    let sandbox = Sandbox::new();
    for name in ["stored", "flag", "variable"] {
        sandbox.keygen(name);
    }
    sandbox.set("public_key", "stored.pub");
    sandbox.set("private_key", "stored.fek");
    fs::create_dir(sandbox.path("in")).unwrap();
    fs::write(sandbox.path("in/file"), b"message").unwrap();
    sandbox
}

impl Sandbox {
    /// Run a command with the keys that the variable and the flag name.
    fn run_with_keys(&self, arguments: [&str; 5], variable: Option<&str>, flag: Option<&str>) {
        let (name, suffix) = if arguments[0].ends_with("encrypt") {
            ("FLUXENCRYPT_PUBLIC_KEY", "pub")
        } else {
            ("FLUXENCRYPT_PRIVATE_KEY", "fek")
        };
        let mut command = self.configured();
        command.args(arguments);
        if let Some(variable) = variable {
            command.env(name, self.text(&format!("{variable}.{suffix}")));
        }
        if let Some(flag) = flag {
            command.args(["--key", &format!("{flag}.{suffix}")]);
        }
        command.assert().success();
    }
}

#[test]
fn environment_keys_win_over_stored_keys_for_batch_commands() {
    let sandbox = key_choices();
    for (key, variable, flag) in KEY_CHOICES {
        let (sealed, opened) = (format!("{key}-sealed"), format!("{key}-opened"));
        let encrypt = [
            "batch-encrypt",
            "--input-dir",
            "in",
            "--output-dir",
            &sealed,
        ];
        sandbox.run_with_keys(encrypt, variable, flag);
        let decrypt = [
            "batch-decrypt",
            "--input-dir",
            &sealed,
            "--output-dir",
            &opened,
        ];
        sandbox.run_with_keys(decrypt, variable, flag);
        assert_eq!(
            fs::read(sandbox.path(&opened).join("file")).unwrap(),
            b"message"
        );
        // Both directions could agree on the wrong key.
        sandbox.assert_opens(
            &format!("{sealed}/file.enc"),
            &format!("{key}.fek"),
            b"message",
        );
    }
}

#[test]
fn environment_keys_win_over_stored_keys_for_stream_commands() {
    let sandbox = key_choices();
    for (key, variable, flag) in KEY_CHOICES {
        let (sealed, opened) = (format!("{key}.fxe"), format!("{key}.txt"));
        let encrypt = ["stream-encrypt", "--input", "in/file", "--output", &sealed];
        sandbox.run_with_keys(encrypt, variable, flag);
        let decrypt = ["stream-decrypt", "--input", &sealed, "--output", &opened];
        sandbox.run_with_keys(decrypt, variable, flag);
        assert_eq!(fs::read(sandbox.path(&opened)).unwrap(), b"message");
        sandbox.assert_opens(&sealed, &format!("{key}.fek"), b"message");
    }
}

/// One readable and two corrupt ciphertexts. A batch that stops early misses one of
/// the corrupt ones, whatever the order of the files.
fn mixed_batch(sandbox: &Sandbox, public_key: &str) {
    fs::create_dir(sandbox.path("in")).unwrap();
    fs::write(sandbox.path("input"), b"message").unwrap();
    sandbox
        .unconfigured()
        .args(["stream-encrypt", "--key", public_key])
        .args(["--input", "input", "--output", "in/good.enc"])
        .assert()
        .success();
    let mut corrupt = fs::read(sandbox.path("in/good.enc")).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    fs::write(sandbox.path("in/bad.enc"), &corrupt).unwrap();
    fs::write(sandbox.path("in/worse.enc"), &corrupt).unwrap();
}

/// Decrypt the folder with the stored settings, which has to fail.
fn failed_batch(sandbox: &Sandbox, output: &str, flags: &[&str]) -> assert_cmd::assert::Assert {
    sandbox
        .configured()
        .args(["batch-decrypt", "--input-dir", "in"])
        .args(["--output-dir", output])
        .args(flags)
        .assert()
        .failure()
}

#[test]
fn stored_continue_on_error_applies_to_both_key_formats_and_modes() {
    for (legacy, private) in [(false, "stored.fek"), (true, "stored.pem")] {
        let sandbox = Sandbox::new();
        if legacy {
            sandbox.legacy_keygen("stored");
        } else {
            sandbox.keygen("stored");
        }
        mixed_batch(&sandbox, "stored.pub");
        sandbox.set("private_key", private);

        for parallel in ["true", "false"] {
            sandbox.set("use_parallel", parallel);
            // A new file keeps the commands' behaviour of stopping on an error.
            sandbox
                .configured()
                .args(["config", "get", "continue_on_error"])
                .assert()
                .stdout(predicate::str::ends_with("false\n"));
            failed_batch(&sandbox, &format!("stop-{parallel}"), &[])
                .stdout(predicate::str::contains("Results").not());

            sandbox.set("continue_on_error", "true");
            let output = format!("continue-{parallel}");
            failed_batch(&sandbox, &output, &[])
                .stdout(predicate::str::contains("bad.enc"))
                .stdout(predicate::str::contains("worse.enc"));
            let opened = if legacy { "in/good.enc.enc" } else { "good" };
            assert_eq!(
                fs::read(sandbox.path(&output).join(opened)).unwrap(),
                b"message"
            );
            let flags = ["--continue-on-error=false"];
            failed_batch(&sandbox, &format!("{output}-flag"), &flags)
                .stdout(predicate::str::contains("Results").not());
            sandbox.set("continue_on_error", "false");
        }
    }
}

#[test]
fn legacy_batch_flag_keeps_its_exit_status() {
    let sandbox = Sandbox::new();
    sandbox.legacy_keygen("stored");
    mixed_batch(&sandbox, "stored.pub");
    sandbox
        .unconfigured()
        .args(["batch-decrypt", "--key", "stored.pem", "--input-dir", "in"])
        .args(["--output-dir", "out", "--continue-on-error"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Failed files"));
}
