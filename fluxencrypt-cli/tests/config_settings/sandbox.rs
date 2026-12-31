//! A directory of its own for each test, and the CLI running inside it.

use assert_cmd::Command;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

pub struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    pub fn new() -> Self {
        let sandbox = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        fs::write(sandbox.path("empty.json"), "{}").unwrap();
        sandbox
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn text(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().to_string()
    }

    pub fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap()
    }

    /// The CLI with its working and home directories inside the sandbox.
    pub fn cli(&self) -> Command {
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
    pub fn unconfigured(&self) -> Command {
        let mut command = self.cli();
        command.args(["--config", "empty.json"]);
        command
    }

    /// The CLI with `--config settings.json`.
    pub fn configured(&self) -> Command {
        let mut command = self.cli();
        command.args(["--config", "settings.json"]);
        command
    }

    pub fn set(&self, key: &str, value: &str) {
        self.configured()
            .args(["config", "set", key, value])
            .assert()
            .success();
    }

    pub fn write_settings(&self, json: &str) {
        fs::write(self.path("settings.json"), json).unwrap();
    }

    pub fn keygen(&self, name: &str) {
        self.unconfigured()
            .args(["keygen", "--output-dir", ".", "--name", name])
            .assert()
            .success();
    }

    pub fn legacy_keygen(&self, name: &str) {
        self.unconfigured()
            .args(["keygen", "--key-size", "2048", "--output-dir", "."])
            .args(["--name", name])
            .assert()
            .success();
    }

    /// Assert that the file opens with `key` and holds `plaintext`.
    pub fn assert_opens(&self, input: &str, key: &str, plaintext: &[u8]) {
        let output = format!("{input}.{key}.opened");
        self.unconfigured()
            .args(["decrypt", "--key", key, "--input", input])
            .args(["--output", &output])
            .assert()
            .success();
        assert_eq!(fs::read(self.path(&output)).unwrap(), plaintext);
    }
}
