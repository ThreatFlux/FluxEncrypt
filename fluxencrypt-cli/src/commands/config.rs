//! Config command implementation.

use crate::commands::{
    CommandResult,
    v2::{self, PrivateKeyInput, PublicKeyInput},
};
use clap::{Args, Subcommand};
use colored::*;
use fluxencrypt::stream::would_replace;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct ConfigCommand {
    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Show current configuration
    Show,
    /// Set a configuration value
    Set {
        /// Configuration key to set
        key: String,
        /// Configuration value
        value: String,
    },
    /// Get a configuration value
    Get {
        /// Configuration key to get
        key: String,
    },
    /// Reset configuration to defaults
    Reset,
    /// Initialize configuration file
    Init,
}

/// Chunk sizes that v2 streams accept, with the lower bound `config set` uses.
const CHUNK_SIZES: std::ops::RangeInclusive<usize> = 1024..=1_048_576;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FluxEncryptConfig {
    /// Default public key path
    pub default_public_key: Option<String>,
    /// Default private key path
    pub default_private_key: Option<String>,
    /// Default output directory for batch operations
    pub default_output_dir: Option<String>,
    /// Default chunk size for streaming operations
    pub default_chunk_size: Option<usize>,
    /// Whether to use parallel processing by default
    pub use_parallel: Option<bool>,
    /// Whether to continue on error in batch operations
    pub continue_on_error: Option<bool>,
    /// Default file pattern for batch operations
    pub default_pattern: Option<String>,
    /// Whether to preserve directory structure
    pub preserve_structure: Option<bool>,
    /// Whether to show verbose output by default
    pub verbose: Option<bool>,
}

impl Default for FluxEncryptConfig {
    fn default() -> Self {
        Self {
            default_public_key: None,
            default_private_key: None,
            default_output_dir: None,
            default_chunk_size: Some(1_048_576), // 1MB
            use_parallel: Some(true),
            continue_on_error: Some(false),
            default_pattern: None,
            preserve_structure: Some(true),
            verbose: Some(false),
        }
    }
}

impl FluxEncryptConfig {
    /// No stored values, as opposed to the values that a new file starts with.
    const EMPTY: Self = Self {
        default_public_key: None,
        default_private_key: None,
        default_output_dir: None,
        default_chunk_size: None,
        use_parallel: None,
        continue_on_error: None,
        default_pattern: None,
        preserve_structure: None,
        verbose: None,
    };
}

/// Stored settings that apply where the command line gives no value. A setting that
/// no file holds is `None`, and its accessor returns the built-in value.
pub struct Settings {
    config: FluxEncryptConfig,
    /// The file that the settings were read from
    file: Option<PathBuf>,
    /// The file that `--config` names, or has to name so that `config set` and the other
    /// commands use the same one
    selected: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            config: FluxEncryptConfig::EMPTY,
            file: None,
            selected: None,
        }
    }
}

/// Refuse an output that would replace one of the `files`, which are keys or the
/// configuration file, or where it is not possible to tell.
pub fn check_protected_files(output: &Path, files: &[PathBuf]) -> CommandResult {
    let mut unknown = None;
    for file in files {
        match would_replace(output, file) {
            Ok(false) => {}
            Ok(true) => anyhow::bail!(
                "Output path would replace a key or configuration file: {}",
                output.display()
            ),
            Err(error) => unknown = Some((file, error)),
        }
    }
    if let Some((file, error)) = unknown {
        anyhow::bail!(
            "Cannot tell whether {} would replace the key or configuration file {}: {error}",
            output.display(),
            file.display()
        );
    }
    Ok(())
}

impl Settings {
    /// Read and validate the file named by `--config`, or the one in the user's
    /// configuration directory if there is one.
    pub fn load(explicit: Option<&str>, quiet: bool) -> anyhow::Result<Self> {
        let path = get_config_path(explicit);
        if explicit.is_none() && dirs::config_dir().is_none() {
            // The fallback file lies in the working directory, where someone
            // else may have placed it. It must not choose a recipient key.
            warn_ignored(&path, quiet);
            return Ok(Self {
                selected: path.to_str().map(str::to_string),
                ..Self::default()
            });
        }
        let mut config = match read_config(&path)? {
            Some(config) => config,
            None if explicit.is_none() => return Ok(Self::default()),
            None => {
                return Err(anyhow::anyhow!(
                    "Configuration file '{}' does not exist",
                    path.display()
                ));
            }
        };
        let directory = std::path::absolute(&path)?;
        let directory = directory.parent().unwrap_or(Path::new("/"));
        resolve_settings(&mut config, directory)
            .map_err(|e| anyhow::anyhow!("Invalid config file {}: {}", path.display(), e))?;
        Ok(Self {
            config,
            file: Some(path),
            selected: explicit.map(str::to_string),
        })
    }

    /// The stored key path, unless a flag or the environment variable names one.
    pub fn public_key_or_env(&self, flag: Option<String>) -> Option<String> {
        key_or_env(flag, "FLUXENCRYPT_PUBLIC_KEY", || self.public_key())
    }

    /// The stored key path, unless a flag or the environment variable names one.
    pub fn private_key_or_env(&self, flag: Option<String>) -> Option<String> {
        key_or_env(flag, "FLUXENCRYPT_PRIVATE_KEY", || self.private_key())
    }

    /// Load the public key that the flag, the environment or the file selects.
    pub fn required_public_key(&self, flag: Option<String>) -> anyhow::Result<PublicKeyInput> {
        let path = self.public_key_or_env(flag);
        let key = v2::selected_public_key(path.as_deref())?;
        self.required(key, "--key or set FLUXENCRYPT_PUBLIC_KEY", "public_key")
    }

    /// Load the private key that the flag, the environment or the file selects.
    pub fn required_private_key(&self, flag: Option<String>) -> anyhow::Result<PrivateKeyInput> {
        let path = self.private_key_or_env(flag);
        let key = v2::selected_private_key(path.as_deref())?;
        self.required(key, "--key or set FLUXENCRYPT_PRIVATE_KEY", "private_key")
    }

    /// The files that no output may replace: the configuration file, the keys that it
    /// stores, those in the environment, and the `keys` named on the command line.
    pub fn files_in_use<'a>(&self, keys: impl IntoIterator<Item = &'a String>) -> Vec<PathBuf> {
        let stored = [
            &self.config.default_public_key,
            &self.config.default_private_key,
        ];
        let variables = ["FLUXENCRYPT_PUBLIC_KEY", "FLUXENCRYPT_PRIVATE_KEY"];
        let mut files: Vec<_> = self.file.iter().cloned().collect();
        files.extend(stored.into_iter().flatten().map(PathBuf::from));
        let values = variables.iter().filter_map(std::env::var_os);
        files.extend(values.map(PathBuf::from).filter(|value| {
            // A variable can also hold the key itself, which is no file name
            let error = value.try_exists().err();
            error.is_none_or(|error| error.kind() != ErrorKind::InvalidFilename)
        }));
        files.extend(keys.into_iter().map(PathBuf::from));
        // An empty variable or argument names no file
        files.retain(|file| !file.as_os_str().is_empty());
        // They stay on the list even if they do not seem to exist: creating a folder can
        // make a path such as `new/../key.pem` lead to a file.
        files
    }

    /// Refuse an output that would replace one of the files in use.
    pub fn check_output<'a>(
        &self,
        output: Option<&String>,
        keys: impl IntoIterator<Item = &'a String>,
    ) -> CommandResult {
        let Some(output) = output else {
            return Ok(());
        };
        check_protected_files(Path::new(output), &self.files_in_use(keys))
    }

    pub fn required_output_dir(&self, flag: Option<String>) -> anyhow::Result<String> {
        let stored = || applied("default_output_dir", self.config.default_output_dir.clone());
        self.required(flag.or_else(stored), "--output-dir", "output_dir")
    }

    /// Return the value, or an error that says how to give or store one.
    fn required<T>(&self, value: Option<T>, source: &str, key: &str) -> anyhow::Result<T> {
        value.ok_or_else(|| {
            let action = format!("set default_{key} <PATH>");
            let command = config_command(self.selected.as_deref(), &action);
            // Without a configuration directory, the other commands ignore the file
            let reuse = if self.file.is_none() && self.selected.is_some() {
                " and use the same --config here"
            } else {
                ""
            };
            anyhow::anyhow!(
                "Missing value: pass {source}, or store a default with `{command}`{reuse}"
            )
        })
    }

    pub fn private_key(&self) -> Option<String> {
        applied(
            "default_private_key",
            self.config.default_private_key.clone(),
        )
    }

    fn public_key(&self) -> Option<String> {
        applied("default_public_key", self.config.default_public_key.clone())
    }

    pub fn pattern(&self) -> Option<String> {
        applied("default_pattern", self.config.default_pattern.clone())
    }

    pub fn chunk_size(&self) -> usize {
        applied("default_chunk_size", self.config.default_chunk_size).unwrap_or(*CHUNK_SIZES.end())
    }

    pub fn use_parallel(&self) -> bool {
        applied("use_parallel", self.config.use_parallel).unwrap_or(true)
    }

    pub fn continue_on_error(&self) -> bool {
        applied("continue_on_error", self.config.continue_on_error).unwrap_or(false)
    }

    pub fn preserve_structure(&self) -> bool {
        applied("preserve_structure", self.config.preserve_structure).unwrap_or(true)
    }

    pub fn verbose(&self) -> bool {
        self.config.verbose.unwrap_or(false)
    }

    /// Let `--quiet` override the stored verbose setting.
    pub fn quieted(mut self, quiet: bool) -> Self {
        if quiet {
            self.config.verbose = None;
        }
        self
    }
}

fn warn_ignored(path: &Path, quiet: bool) {
    if path.exists() && !quiet {
        eprintln!(
            "{} Ignoring {}; pass --config to use it",
            "⚠".yellow(),
            path.display()
        );
    }
}

/// Name each stored value in the log, because it can choose a key or skip files.
fn applied<T: std::fmt::Display>(key: &str, value: Option<T>) -> Option<T> {
    if let Some(value) = &value {
        log::info!("Configuration file setting: {key} = {value}");
    }
    value
}

fn key_or_env(
    flag: Option<String>,
    variable: &str,
    stored: impl Fn() -> Option<String>,
) -> Option<String> {
    if flag.is_some() || std::env::var_os(variable).is_some_and(|value| !value.is_empty()) {
        return flag;
    }
    stored()
}

/// Reject out-of-range values and make paths independent of the working directory.
fn resolve_settings(config: &mut FluxEncryptConfig, directory: &Path) -> CommandResult {
    if let Some(size) = config.default_chunk_size {
        check_chunk_size(size).map_err(|e| anyhow::anyhow!("default_chunk_size: {e}"))?;
    }
    for (key, value) in [
        ("default_public_key", &mut config.default_public_key),
        ("default_private_key", &mut config.default_private_key),
        ("default_output_dir", &mut config.default_output_dir),
    ] {
        if let Some(path) = value {
            *path = resolve_path(directory, path).map_err(|e| anyhow::anyhow!("{key}: {e}"))?;
        }
    }
    Ok(())
}

fn resolve_path(directory: &Path, value: &str) -> anyhow::Result<String> {
    if value.is_empty() {
        return Err(anyhow::anyhow!("Path cannot be empty"));
    }
    directory
        .join(value)
        .into_os_string()
        .into_string()
        .map_err(|path| anyhow::anyhow!("Path is not valid UTF-8: {}", path.display()))
}

/// Execute the config command on the file named by `--config`, if given.
pub fn execute(cmd: ConfigCommand, explicit: Option<&str>) -> CommandResult {
    let config_path = get_config_path(explicit);
    match cmd.action {
        ConfigAction::Show => show_config(&config_path, explicit),
        ConfigAction::Set { key, value } => set_config(&config_path, &key, &value),
        ConfigAction::Get { key } => get_config(&config_path, &key),
        ConfigAction::Reset => reset_config(&config_path, explicit.is_some()),
        ConfigAction::Init => init_config(&config_path, explicit),
    }
}

fn show_config(config_path: &Path, explicit: Option<&str>) -> CommandResult {
    println!("{} FluxEncrypt Configuration:", "⚙️".blue().bold());

    let Some(config) = read_config(config_path)? else {
        display_no_config_message(config_path, explicit);
        return Ok(());
    };
    display_config_file_path(config_path);
    display_all_config_sections(&config);

    Ok(())
}

/// The command that runs `action` on the same file as this one, to copy into a shell.
fn config_command(explicit: Option<&str>, action: &str) -> String {
    match explicit {
        Some(path) => format!(
            "fluxencrypt-cli --config={} config {action}",
            shell_quoted(path, cfg!(windows))
        ),
        None => format!("fluxencrypt-cli config {action}"),
    }
}

/// Quote a path if the shell could split or change it: PowerShell on Windows, or else a
/// POSIX shell.
fn shell_quoted(path: &str, is_powershell: bool) -> String {
    let is_plain = |c: char| c.is_alphanumeric() || "/._-+:".contains(c);
    if !path.is_empty() && path.chars().all(is_plain) {
        return path.to_string();
    }
    let mut quoted = String::from("'");
    for c in path.chars() {
        match c {
            '\'' if !is_powershell => quoted.push_str(r"'\'"),
            // PowerShell ends the string at a curly quote too, and reads two as one
            '\'' | '\u{2018}'..='\u{201b}' if is_powershell => quoted.push(c),
            _ => {}
        }
        quoted.push(c);
    }
    quoted + "'"
}

fn display_no_config_message(config_path: &Path, explicit: Option<&str>) {
    println!(
        "{} No configuration file found at {}",
        "⚠".yellow(),
        config_path.display().to_string().dimmed()
    );
    println!(
        "{} Run `{}` to create one",
        "💡".cyan(),
        config_command(explicit, "init")
    );
}

fn display_config_file_path(config_path: &Path) {
    println!(
        "{} Configuration file: {}",
        "📁".blue(),
        config_path.display().to_string().cyan()
    );
    println!();
}

fn display_all_config_sections(config: &FluxEncryptConfig) {
    display_key_paths_section(config);
    display_directories_section(config);
    display_processing_options_section(config);
}

fn display_key_paths_section(config: &FluxEncryptConfig) {
    display_config_section(
        "Key Paths",
        &[
            ("Default public key", &config.default_public_key),
            ("Default private key", &config.default_private_key),
        ],
    );
}

fn display_directories_section(config: &FluxEncryptConfig) {
    display_config_section(
        "Directories",
        &[
            ("Default output directory", &config.default_output_dir),
            ("Default file pattern", &config.default_pattern),
        ],
    );
}

fn display_processing_options_section(config: &FluxEncryptConfig) {
    display_config_section("Processing Options", &[]);

    display_chunk_size_option(config.default_chunk_size);
    display_boolean_option(
        "🚀",
        "Use parallel processing",
        config.use_parallel,
        "purple",
    );
    display_boolean_option(
        "🔄",
        "Continue on error",
        config.continue_on_error,
        "yellow",
    );
    display_boolean_option(
        "📂",
        "Preserve directory structure",
        config.preserve_structure,
        "blue",
    );
    display_boolean_option("📝", "Verbose output", config.verbose, "cyan");
}

fn display_chunk_size_option(chunk_size: Option<usize>) {
    if let Some(size) = chunk_size {
        println!(
            "  {} Default chunk size: {}",
            "🔢".blue(),
            format_bytes(size as u64).cyan()
        );
    }
}

fn display_boolean_option(icon: &str, label: &str, value: Option<bool>, color: &str) {
    if let Some(val) = value {
        let formatted_value = format_bool(val);
        let colored_icon = match color {
            "purple" => icon.purple(),
            "yellow" => icon.yellow(),
            "blue" => icon.blue(),
            "cyan" => icon.cyan(),
            _ => icon.normal(),
        };
        println!("  {} {}: {}", colored_icon, label, formatted_value);
    }
}

fn set_config(config_path: &Path, key: &str, value: &str) -> CommandResult {
    // A path such as `new/../config.json` leads to a file only once `new` exists
    create_config_directory(config_path)?;
    let stored = read_config(config_path)?;
    let is_new = stored.is_none();
    let mut config = stored.unwrap_or_default();

    update_config_value(&mut config, key, value)?;
    save_config(config_path, &config, is_new)?;
    display_config_set_success(key, value);

    Ok(())
}

fn update_config_value(config: &mut FluxEncryptConfig, key: &str, value: &str) -> CommandResult {
    match key {
        "default_public_key" | "public_key" => {
            validate_key_file_path(value, "Public");
            config.default_public_key = Some(absolute_path(value)?);
        }
        "default_private_key" | "private_key" => {
            validate_key_file_path(value, "Private");
            config.default_private_key = Some(absolute_path(value)?);
        }
        "default_output_dir" | "output_dir" => {
            config.default_output_dir = Some(absolute_path(value)?);
        }
        "default_chunk_size" | "chunk_size" => {
            config.default_chunk_size = Some(parse_and_validate_chunk_size(value)?);
        }
        "use_parallel" | "parallel" => {
            config.use_parallel = Some(parse_bool(value)?);
        }
        "continue_on_error" => {
            config.continue_on_error = Some(parse_bool(value)?);
        }
        "default_pattern" | "pattern" => {
            config.default_pattern = Some(value.to_string());
        }
        "preserve_structure" => {
            config.preserve_structure = Some(parse_bool(value)?);
        }
        "verbose" => {
            config.verbose = Some(parse_bool(value)?);
        }
        _ => {
            return Err(anyhow::anyhow!("Unknown configuration key: {}", key));
        }
    }
    Ok(())
}

/// Resolve a path against the working directory, where the user typed it.
fn absolute_path(value: &str) -> anyhow::Result<String> {
    resolve_path(&std::env::current_dir()?, value)
}

fn validate_key_file_path(path_str: &str, key_type: &str) {
    let path = Path::new(path_str);
    if !path.exists() {
        println!(
            "{} Warning: {} key file does not exist: {}",
            "⚠".yellow(),
            key_type,
            path_str.red()
        );
    }
}

fn parse_and_validate_chunk_size(value: &str) -> anyhow::Result<usize> {
    let chunk_size: usize = value
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid chunk size: {}", value))?;

    check_chunk_size(chunk_size)?;
    Ok(chunk_size)
}

fn check_chunk_size(chunk_size: usize) -> CommandResult {
    if !CHUNK_SIZES.contains(&chunk_size) {
        return Err(anyhow::anyhow!(
            "Chunk size must be from {} to {} bytes",
            CHUNK_SIZES.start(),
            CHUNK_SIZES.end()
        ));
    }
    Ok(())
}

fn display_config_set_success(key: &str, value: &str) {
    println!(
        "{} Set {} = {}",
        "✓".green().bold(),
        key.cyan(),
        value.yellow()
    );
}

fn get_config(config_path: &Path, key: &str) -> CommandResult {
    let config = load_config(config_path)?;

    match key {
        "default_public_key" | "public_key" => {
            print_string_config_value(&config.default_public_key, key)
        }
        "default_private_key" | "private_key" => {
            print_string_config_value(&config.default_private_key, key)
        }
        "default_output_dir" | "output_dir" => {
            print_string_config_value(&config.default_output_dir, key)
        }
        "default_pattern" | "pattern" => print_string_config_value(&config.default_pattern, key),
        "default_chunk_size" | "chunk_size" => {
            print_numeric_config_value(config.default_chunk_size, key)
        }
        "use_parallel" | "parallel" => print_bool_config_value(config.use_parallel, key),
        "continue_on_error" => print_bool_config_value(config.continue_on_error, key),
        "preserve_structure" => print_bool_config_value(config.preserve_structure, key),
        "verbose" => print_bool_config_value(config.verbose, key),
        _ => Err(anyhow::anyhow!("Unknown configuration key: {}", key)),
    }
}

fn print_string_config_value(value: &Option<String>, key: &str) -> CommandResult {
    match value {
        Some(val) => println!("{}", val),
        None => print_config_not_set_message(key),
    }
    Ok(())
}

fn print_numeric_config_value<T: std::fmt::Display>(value: Option<T>, key: &str) -> CommandResult {
    match value {
        Some(val) => println!("{}", val),
        None => print_config_not_set_message(key),
    }
    Ok(())
}

fn print_bool_config_value(value: Option<bool>, key: &str) -> CommandResult {
    match value {
        Some(val) => println!("{}", val),
        None => print_config_not_set_message(key),
    }
    Ok(())
}

fn print_config_not_set_message(key: &str) {
    println!(
        "{} Configuration key '{}' is not set",
        "⚠".yellow(),
        key.red()
    );
}

fn reset_config(config_path: &Path, explicit: bool) -> CommandResult {
    if config_exists(config_path)? {
        if explicit {
            // Do not delete some other file named by mistake.
            load_config(config_path)?;
        }
        fs::remove_file(config_path)
            .map_err(|e| anyhow::anyhow!("Failed to remove config file: {}", e))?;
        println!("{} Configuration reset to defaults", "✓".green().bold());
    } else {
        println!("{} No configuration file to reset", "⚠".yellow());
    }

    Ok(())
}

fn init_config(config_path: &Path, explicit: Option<&str>) -> CommandResult {
    create_config_directory(config_path)?;

    if config_exists(config_path)? {
        println!(
            "{} Configuration file already exists at {}",
            "⚠".yellow(),
            config_path.display().to_string().cyan()
        );
        return Ok(());
    }

    let config = FluxEncryptConfig::default();
    save_config(config_path, &config, true)?;

    println!(
        "{} Initialized configuration file at {}",
        "✓".green().bold(),
        config_path.display().to_string().cyan()
    );
    println!(
        "{} Run `{}` to view settings",
        "💡".cyan(),
        config_command(explicit, "show")
    );

    Ok(())
}

fn load_config(config_path: &Path) -> anyhow::Result<FluxEncryptConfig> {
    Ok(read_config(config_path)?.unwrap_or_default())
}

/// Whether the config file exists. It is an error if the system cannot tell.
fn config_exists(config_path: &Path) -> anyhow::Result<bool> {
    let name = config_path.display();
    config_path
        .try_exists()
        .map_err(|e| anyhow::anyhow!("Failed to look up config file {name}: {e}"))
}

/// Read a config file, or `None` if it does not exist.
fn read_config(config_path: &Path) -> anyhow::Result<Option<FluxEncryptConfig>> {
    let name = config_path.display();
    let content = match fs::read_to_string(config_path) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow::anyhow!("Failed to read config file {name}: {e}")),
    };

    serde_json::from_str(&content)
        .map(Some)
        .map_err(|e| anyhow::anyhow!("Failed to parse config file {name}: {e}"))
}

/// Create the folder of the config file if it doesn't exist
fn create_config_directory(config_path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("Failed to create config directory: {}", e))?;
    }
    Ok(())
}

/// Write the config file. A new one never replaces a file, whose content nobody has read.
fn save_config(config_path: &Path, config: &FluxEncryptConfig, is_new: bool) -> anyhow::Result<()> {
    let content = serde_json::to_string_pretty(config)
        .map_err(|e| anyhow::anyhow!("Failed to serialize config: {}", e))?;

    let mut options = fs::OpenOptions::new();
    if is_new {
        options.write(true).create_new(true);
    } else {
        options.write(true).truncate(true);
    }
    options
        .open(config_path)
        .and_then(|mut file| file.write_all(content.as_bytes()))
        .map_err(|e| anyhow::anyhow!("Failed to write config file: {}", e))?;

    Ok(())
}

fn get_config_path(explicit: Option<&str>) -> PathBuf {
    if let Some(path) = explicit {
        PathBuf::from(path)
    } else if let Some(config_dir) = dirs::config_dir() {
        config_dir.join("fluxencrypt").join("config.json")
    } else {
        PathBuf::from(".fluxencrypt-config.json")
    }
}

fn display_config_section(title: &str, items: &[(&str, &Option<String>)]) {
    if !items.is_empty() || title != "Processing Options" {
        println!("{} {}:", "📋".blue(), title.bold());
        for (name, value) in items {
            match value {
                Some(val) => println!("  {} {}: {}", "•".blue(), name, val.cyan()),
                None => println!(
                    "  {} {}: {}",
                    "•".dimmed(),
                    name.dimmed(),
                    "not set".dimmed()
                ),
            }
        }
        println!();
    }
}

fn format_bool(value: bool) -> colored::ColoredString {
    if value { "true".green() } else { "false".red() }
}

fn parse_bool(value: &str) -> anyhow::Result<bool> {
    match value.to_lowercase().as_str() {
        "true" | "yes" | "1" | "on" | "enable" | "enabled" => Ok(true),
        "false" | "no" | "0" | "off" | "disable" | "disabled" => Ok(false),
        _ => Err(anyhow::anyhow!("Invalid boolean value: {}", value)),
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_index = 0;

    while size >= 1024.0 && unit_index < UNITS.len() - 1 {
        size /= 1024.0;
        unit_index += 1;
    }

    if unit_index == 0 {
        format!("{} {}", bytes, UNITS[unit_index])
    } else {
        format!("{:.1} {}", size, UNITS[unit_index])
    }
}

#[cfg(test)]
mod tests {
    use super::shell_quoted;

    #[test]
    fn paths_are_quoted_for_the_shell() {
        for (path, posix, powershell) in [
            (
                "dir/my-file_1.json",
                "dir/my-file_1.json",
                "dir/my-file_1.json",
            ),
            ("", "''", "''"),
            (r"C:\a b", r"'C:\a b'", r"'C:\a b'"),
            ("$PID.json", "'$PID.json'", "'$PID.json'"),
            ("it's", r"'it'\''s'", "'it''s'"),
            ("it\u{2019}s", "'it\u{2019}s'", "'it\u{2019}\u{2019}s'"),
        ] {
            assert_eq!(shell_quoted(path, false), posix);
            assert_eq!(shell_quoted(path, true), powershell);
        }
    }
}
