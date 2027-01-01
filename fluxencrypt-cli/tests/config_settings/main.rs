//! `--config` selects the settings file, and stored settings become defaults
//! that flags override.

mod batch;
mod key_formats;
mod protected_files;
mod sandbox;

use predicates::prelude::*;
use sandbox::Sandbox;
use std::fs;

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
fn config_reads_a_file_whose_folder_it_has_to_create_first() {
    let sandbox = Sandbox::new();
    let run = |arguments: &[&str]| {
        let mut command = sandbox.cli();
        command.args(["--config", "new/../notes.json", "config"]);
        command.args(arguments).assert()
    };

    // Some other file stays as it is
    fs::write(sandbox.path("notes.json"), "my notes").unwrap();
    for arguments in [&["set", "verbose", "true"][..], &["init"]] {
        let _ = fs::remove_dir(sandbox.path("new"));
        run(arguments);
        assert_eq!(sandbox.read("notes.json"), "my notes");
    }

    // Stored settings stay in the file
    fs::write(sandbox.path("notes.json"), r#"{"default_pattern": ".txt"}"#).unwrap();
    fs::remove_dir(sandbox.path("new")).unwrap();
    run(&["set", "verbose", "true"]).success();
    let content = sandbox.read("notes.json");
    assert!(content.contains(".txt") && content.contains("\"verbose\": true"));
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
fn config_show_and_reset_accept_a_missing_file() {
    let sandbox = Sandbox::new();
    for (action, message) in [
        ("show", "No configuration file found at missing.json"),
        ("reset", "No configuration file to reset"),
    ] {
        sandbox
            .cli()
            .args(["--config", "missing.json", "config", action])
            .assert()
            .success()
            .stdout(predicate::str::contains(message));
    }
}

/// The standard output. PowerShell can change the symbols in it.
fn printed(output: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&output.get_output().stdout).into_owned()
}

/// The command that the output suggests with "Run `...` to".
fn suggested(output: &assert_cmd::assert::Assert) -> String {
    let text = printed(output);
    let hint = text.split_once("Run `").expect(&text).1;
    hint.split_once("` to ").expect(&text).0.to_string()
}

#[test]
fn config_hints_name_the_file_of_the_config_flag() {
    let sandbox = Sandbox::new();
    for (path, is_quoted) in [
        ("missing.json", false),
        ("-settings.json", false),
        ("my settings.json", true),
        ("settings $PID.json", true),
        ("it's $HOME `x`.json", true),
    ] {
        let apostrophe = if cfg!(windows) { "''" } else { r"'\''" };
        let quoted = if is_quoted {
            format!("'{}'", path.replace('\'', apostrophe))
        } else {
            path.to_string()
        };
        let command = |action| format!("fluxencrypt-cli --config={quoted} config {action}");

        let show = sandbox
            .cli()
            .args([&format!("--config={path}"), "config", "show"])
            .assert()
            .success();
        assert_eq!(suggested(&show), command("init"));
        assert!(!sandbox.path(path).exists());

        // Each suggestion runs in the shell it is meant for
        let init = sandbox.shell(&suggested(&show)).assert().success();
        assert_eq!(suggested(&init), command("show"));
        assert!(sandbox.path(path).exists());
        let show = sandbox.shell(&suggested(&init)).assert().success();
        let text = printed(&show);
        assert!(text.contains(&format!("file: {path}")), "{text}");
    }
    assert!(!sandbox.path("home/fluxencrypt").exists());
}

#[test]
fn config_hints_for_a_missing_value_name_the_file_of_the_config_flag() {
    let sandbox = Sandbox::new();
    sandbox.keygen("key");
    fs::create_dir(sandbox.path("in")).unwrap();
    fs::write(sandbox.path("in/message"), b"message").unwrap();
    fs::write(sandbox.path("my project.json"), "{}").unwrap();
    for (command, missing, value) in [
        (
            "batch-encrypt --input-dir in --output-dir sealed",
            "public_key",
            "key.pub",
        ),
        ("batch-encrypt --input-dir in", "output_dir", "out"),
        (
            "batch-decrypt --input-dir out --output-dir opened",
            "private_key",
            "key.fek",
        ),
    ] {
        let run = || {
            let mut cli = sandbox.cli();
            cli.args(["--config", "my project.json"])
                .args(command.split(' '));
            cli.assert()
        };
        let output = run().failure();
        let text = String::from_utf8_lossy(&output.get_output().stderr).into_owned();
        let hint = text.split_once("default with `").expect(&text).1;
        let (hint, rest) = hint.split_once('`').unwrap();
        let expected = format!("'my project.json' config set default_{missing} <PATH>");
        assert!(
            hint.ends_with(&expected) && rest.trim().is_empty(),
            "{text}"
        );

        let line = hint.replace("<PATH>", value);
        sandbox.shell(&line).assert().success();
        assert!(sandbox.read("my project.json").contains(value));
        run().success();
    }
    assert_eq!(sandbox.read("opened/message"), "message");
    assert!(!sandbox.path("home/fluxencrypt").exists());
}

/// Windows takes the default location from the system.
#[cfg(not(windows))]
#[test]
fn config_hints_are_short_for_the_default_file() {
    let sandbox = Sandbox::new();
    let run = |action| sandbox.cli().args(["config", action]).assert().success();
    assert_eq!(suggested(&run("show")), "fluxencrypt-cli config init");
    assert_eq!(suggested(&run("init")), "fluxencrypt-cli config show");
}

#[cfg(unix)]
#[test]
fn config_reports_a_file_that_the_system_cannot_look_up() {
    let sandbox = Sandbox::new();
    std::os::unix::fs::symlink("loop.json", sandbox.path("loop.json")).unwrap();
    for action in ["show", "reset", "init"] {
        sandbox
            .cli()
            .args(["--config", "loop.json", "config", action])
            .assert()
            .code(1)
            .stdout(predicate::str::contains("No configuration file").not())
            .stderr(predicate::str::contains("config file loop.json: "));
        assert!(sandbox.path("loop.json").is_symlink());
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

/// The settings that an encrypted batch attributes to a configuration file.
#[cfg(not(windows))]
fn attributed_settings(mut command: assert_cmd::Command, output: &str) -> Vec<String> {
    let result = command
        .args(["--verbose", "batch-encrypt", "--key", "stored.pub"])
        .args(["--input-dir", "in", "--output-dir", output])
        .assert()
        .success();
    let result = result.get_output();
    let text = [&result.stdout[..], &result.stderr[..]].concat();
    String::from_utf8(text)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once("Configuration file setting: "))
        .map(|(_, setting)| setting.to_string())
        .collect()
}

// Windows takes the location from the system, not from the environment.
#[cfg(not(windows))]
#[test]
fn only_stored_values_are_attributed_to_the_file() {
    let sandbox = Sandbox::new();
    sandbox.keygen("stored");
    fs::create_dir(sandbox.path("in")).unwrap();
    fs::write(sandbox.path("in/a.txt"), "message").unwrap();

    // Neither a missing file nor one that leaves a setting out has a value
    assert!(attributed_settings(sandbox.cli(), "out0").is_empty());
    assert!(attributed_settings(sandbox.unconfigured(), "out1").is_empty());

    // A stored value counts even where it is the same as the built-in one
    sandbox.write_settings(r#"{"use_parallel": true}"#);
    let settings = attributed_settings(sandbox.configured(), "out2");
    assert_eq!(settings, ["use_parallel = true"]);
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
