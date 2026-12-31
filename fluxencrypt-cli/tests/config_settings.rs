//! `--config` selects the settings file, and stored settings become defaults
//! that flags override.

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let sandbox = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        fs::write(sandbox.path("empty.json"), "{}").unwrap();
        sandbox
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn text(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().to_string()
    }

    /// The CLI with its working and home directories inside the sandbox.
    fn cli(&self) -> Command {
        let mut command = Command::cargo_bin("fluxencrypt-cli").unwrap();
        command
            .current_dir(self.dir.path())
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("home"))
            .env("APPDATA", self.path("home"))
            .env_remove("FLUXENCRYPT_PUBLIC_KEY")
            .env_remove("FLUXENCRYPT_PRIVATE_KEY")
            .env_remove("RUST_LOG");
        command
    }

    /// The CLI with a file that stores nothing. Windows takes the default location
    /// from the system, so the sandbox cannot hide the developer's own settings.
    fn unconfigured(&self) -> Command {
        let mut command = self.cli();
        command.args(["--config", "empty.json"]);
        command
    }

    /// The CLI with `--config settings.json`.
    fn configured(&self) -> Command {
        let mut command = self.cli();
        command.args(["--config", "settings.json"]);
        command
    }

    fn set(&self, key: &str, value: &str) {
        self.configured()
            .args(["config", "set", key, value])
            .assert()
            .success();
    }

    fn write_settings(&self, json: &str) {
        fs::write(self.path("settings.json"), json).unwrap();
    }

    fn keygen(&self, name: &str) {
        self.unconfigured()
            .args(["keygen", "--output-dir", ".", "--name", name])
            .assert()
            .success();
    }

    fn legacy_keygen(&self, name: &str) {
        self.unconfigured()
            .args(["keygen", "--key-size", "2048", "--output-dir", "."])
            .args(["--name", name])
            .assert()
            .success();
    }

    /// Assert that the file opens with `key` and holds `plaintext`.
    fn assert_opens(&self, input: &str, key: &str, plaintext: &[u8]) {
        let output = format!("{input}.{key}.opened");
        self.unconfigured()
            .args(["decrypt", "--key", key, "--input", input])
            .args(["--output", &output])
            .assert()
            .success();
        assert_eq!(fs::read(self.path(&output)).unwrap(), plaintext);
    }
}

#[test]
fn config_flag_selects_the_file_for_the_config_command() {
    let sandbox = Sandbox::new();
    sandbox.set("chunk_size", "4096");
    assert!(sandbox.path("settings.json").exists());
    assert!(!sandbox.path("home").exists());

    sandbox
        .configured()
        .args(["config", "get", "chunk_size"])
        .assert()
        .success()
        .stdout(predicate::str::contains("4096"));
    sandbox
        .configured()
        .args(["config", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("settings.json"));
    #[cfg(not(windows))]
    sandbox
        .cli()
        .args(["config", "get", "chunk_size"])
        .assert()
        .success()
        .stdout(predicate::str::contains("1048576"));

    sandbox
        .configured()
        .args(["config", "reset"])
        .assert()
        .success();
    assert!(!sandbox.path("settings.json").exists());

    sandbox
        .configured()
        .args(["config", "init"])
        .assert()
        .success();
    assert!(sandbox.path("settings.json").exists());
}

#[test]
fn config_reset_leaves_other_files_alone() {
    let sandbox = Sandbox::new();
    fs::write(sandbox.path("notes.json"), r#"{"title": "keep"}"#).unwrap();
    for action in [&["reset"][..], &["set", "verbose", "true"][..]] {
        sandbox
            .cli()
            .args(["--config", "notes.json", "config"])
            .args(action)
            .assert()
            .failure();
        assert_eq!(
            fs::read_to_string(sandbox.path("notes.json")).unwrap(),
            r#"{"title": "keep"}"#
        );
    }
}

#[test]
fn stored_keys_are_defaults_below_flags_and_environment() {
    let sandbox = Sandbox::new();
    for name in ["stored", "flag", "variable"] {
        sandbox.keygen(name);
    }
    sandbox.set("public_key", "stored.pub");
    sandbox.set("private_key", "stored.fek");
    fs::write(sandbox.path("input"), b"message").unwrap();

    // A relative path given to `config set` keeps its meaning elsewhere.
    fs::create_dir(sandbox.path("elsewhere")).unwrap();
    sandbox
        .cli()
        .current_dir(sandbox.path("elsewhere"))
        .args(["--config", "../settings.json", "encrypt"])
        .args(["--input", "../input", "--output", "../stored.fxe"])
        .assert()
        .success()
        .stderr(predicate::str::contains("default_public_key"));
    sandbox.assert_opens("stored.fxe", "stored.fek", b"message");
    sandbox
        .configured()
        .args(["decrypt", "--input", "stored.fxe", "--output", "stored.txt"])
        .assert()
        .success();
    assert_eq!(fs::read(sandbox.path("stored.txt")).unwrap(), b"message");
    sandbox
        .configured()
        .args(["verify", "--file", "stored.fxe"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Authenticated complete v2 file"));

    sandbox
        .configured()
        .env("FLUXENCRYPT_PUBLIC_KEY", sandbox.text("variable.pub"))
        .args(["encrypt", "--input", "input", "--output", "variable.fxe"])
        .assert()
        .success();
    sandbox.assert_opens("variable.fxe", "variable.fek", b"message");

    sandbox
        .configured()
        .env("FLUXENCRYPT_PUBLIC_KEY", sandbox.text("variable.pub"))
        .args(["encrypt", "--key", "flag.pub"])
        .args(["--input", "input", "--output", "flag.fxe"])
        .assert()
        .success();
    sandbox.assert_opens("flag.fxe", "flag.fek", b"message");
}

// Windows takes the location from the system, not from the environment.
#[cfg(not(windows))]
#[test]
fn settings_are_read_from_the_default_location() {
    let sandbox = Sandbox::new();
    sandbox.keygen("stored");
    sandbox
        .cli()
        .args(["config", "set", "public_key", "stored.pub"])
        .assert()
        .success();
    sandbox
        .cli()
        .args(["encrypt", "--data", "message", "--output", "out.b64"])
        .assert()
        .success();
    sandbox.assert_opens("out.b64", "stored.fek", b"message");
}

#[test]
fn stored_chunk_size_applies_to_v2_stream_encryption() {
    let sandbox = Sandbox::new();
    sandbox.keygen("stored");
    sandbox.set("public_key", "stored.pub");
    sandbox.set("private_key", "stored.fek");
    sandbox.set("chunk_size", "4096");
    fs::write(sandbox.path("input"), vec![7u8; 20_000]).unwrap();

    for (flag, expected) in [(None, 4096), (Some("2048"), 2048)] {
        let output = format!("{expected}.fxe");
        let mut command = sandbox.configured();
        command.args(["stream-encrypt", "--input", "input", "--output", &output]);
        if let Some(size) = flag {
            command.args(["--chunk-size", size]);
        }
        command.assert().success();
        sandbox
            .unconfigured()
            .args(["info", "--file", &output])
            .assert()
            .success()
            .stdout(predicate::str::contains(format!("chunk_size: {expected}")));
        sandbox
            .configured()
            .args(["stream-decrypt", "--input", &output])
            .args(["--output", &format!("{expected}.txt")])
            .assert()
            .success();
    }
}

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

/// One readable and one corrupt ciphertext, for each key format.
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
    fs::write(sandbox.path("in/bad.enc"), corrupt).unwrap();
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
            let output = format!("stop-{parallel}");
            sandbox
                .configured()
                .args(["batch-decrypt", "--input-dir", "in"])
                .args(["--output-dir", &output])
                .assert()
                .failure()
                .stdout(predicate::str::contains("Results").not());

            sandbox.set("continue_on_error", "true");
            let output = format!("continue-{parallel}");
            sandbox
                .configured()
                .args(["batch-decrypt", "--input-dir", "in"])
                .args(["--output-dir", &output])
                .assert()
                .failure()
                .stdout(predicate::str::contains("Failed files"));
            sandbox
                .configured()
                .args(["batch-decrypt", "--input-dir", "in"])
                .args(["--output-dir", &format!("{output}-flag")])
                .arg("--continue-on-error=false")
                .assert()
                .failure()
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

#[test]
fn stored_verbose_applies_unless_quiet() {
    let sandbox = Sandbox::new();
    sandbox.keygen("stored");
    sandbox.set("verbose", "true");
    let info = ["info", "--file", "stored.pub"];
    sandbox
        .unconfigured()
        .args(info)
        .assert()
        .success()
        .stdout(predicate::str::contains("Modified").not());
    sandbox
        .configured()
        .args(info)
        .assert()
        .success()
        .stdout(predicate::str::contains("Modified"));
    sandbox
        .configured()
        .arg("--quiet")
        .args(info)
        .assert()
        .success()
        .stdout(predicate::str::contains("Modified").not());
}

#[test]
fn invalid_settings_stop_the_command_before_it_writes() {
    let sandbox = Sandbox::new();
    sandbox.keygen("stored");
    fs::write(sandbox.path("input"), b"message").unwrap();
    for (json, reason) in [
        ("not json", "settings.json"),
        (
            r#"{"default_publik_key": "stored.pub"}"#,
            "default_publik_key",
        ),
        (r#"{"use_parallel": "maybe"}"#, "expected a boolean"),
        (r#"{"default_public_key": ""}"#, "default_public_key"),
        (r#"{"default_chunk_size": 0}"#, "default_chunk_size"),
        (r#"{"default_chunk_size": 1048577}"#, "default_chunk_size"),
        (r#"{"default_public_key": "missing.pub"}"#, "missing.pub"),
    ] {
        sandbox.write_settings(json);
        sandbox
            .configured()
            .args(["stream-encrypt", "--input", "input", "--output", "out.fxe"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(reason));
        assert!(!sandbox.path("out.fxe").exists(), "{json}");
    }

    // `config set` repairs one value and refuses to replace an unreadable file.
    sandbox.write_settings(r#"{"default_pattern": ".txt", "default_chunk_size": 0}"#);
    sandbox.set("chunk_size", "4096");
    sandbox
        .configured()
        .args(["config", "get", "pattern"])
        .assert()
        .stdout(predicate::str::contains(".txt"));
    sandbox.write_settings("not json");
    sandbox
        .configured()
        .args(["config", "set", "chunk_size", "4096"])
        .assert()
        .failure();
    assert_eq!(
        fs::read_to_string(sandbox.path("settings.json")).unwrap(),
        "not json"
    );
    for value in ["0", "1048577"] {
        sandbox
            .cli()
            .args(["config", "set", "chunk_size", value])
            .assert()
            .failure();
    }
}

#[test]
fn missing_config_file_and_missing_keys_are_errors() {
    let sandbox = Sandbox::new();
    sandbox.keygen("stored");
    sandbox
        .cli()
        .args(["--config", "absent.json", "info", "--file", "stored.pub"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("absent.json"));

    for (command, variable, setting) in [
        ("encrypt", "FLUXENCRYPT_PUBLIC_KEY", "default_public_key"),
        ("decrypt", "FLUXENCRYPT_PRIVATE_KEY", "default_private_key"),
    ] {
        for arguments in [
            [
                &format!("batch-{command}"),
                "--input-dir",
                ".",
                "--output-dir",
                "out",
            ],
            [
                &format!("stream-{command}"),
                "--input",
                "stored.pub",
                "--output",
                "out",
            ],
        ] {
            sandbox
                .unconfigured()
                .args(arguments)
                .assert()
                .failure()
                .stderr(
                    predicate::str::contains("--key")
                        .and(predicate::str::contains(variable))
                        .and(predicate::str::contains(setting)),
                );
        }
    }
    sandbox
        .unconfigured()
        .args(["batch-encrypt", "--key", "stored.pub", "--input-dir", "."])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--output-dir"));
}
