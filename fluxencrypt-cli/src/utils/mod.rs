//! Utility functions for CLI operations.

use crate::commands::CommandResult;
use dialoguer::Confirm;
use fluxencrypt::keys::parsing::{KeyFormat, KeyParser, parse_encrypted_private_key_from_str};
use fluxencrypt::keys::{PrivateKey, PublicKey};
use fluxencrypt::stream::would_replace;
use std::env;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

/// Confirm overwriting an existing file
pub fn confirm_overwrite(path: &Path) -> anyhow::Result<bool> {
    let result = Confirm::new()
        .with_prompt(format!(
            "File '{}' already exists. Overwrite?",
            path.display()
        ))
        .default(false)
        .interact()?;
    Ok(result)
}

/// Create the output of a stream, and its folder, unless it would replace the input.
pub fn create_output(output: &str, input: &str) -> anyhow::Result<fs::File> {
    let path = Path::new(output);
    if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    // Compare them now that every folder exists
    if would_replace(path, Path::new(input))? {
        anyhow::bail!("Output path would replace the input: {output}");
    }
    Ok(fs::File::create(path)?)
}

/// Create output directory if it doesn't exist
pub fn create_output_directory(path: &Path) -> CommandResult {
    if !path.exists() {
        std::fs::create_dir_all(path)?;
    }
    Ok(())
}

/// Load a public key from file path or environment variable
///
/// # Arguments
/// * `key_path` - Optional path to the public key file. If None, tries FLUXENCRYPT_PUBLIC_KEY env var
///
/// # Returns
/// The loaded public key
pub fn load_public_key(key_path: Option<&str>) -> anyhow::Result<PublicKey> {
    let key_data = load_key_data(key_path, "FLUXENCRYPT_PUBLIC_KEY", "public key")?;
    parse_public_key_data(&key_data)
}

/// Parse a legacy public key in PEM or DER, or in base64 of either
pub fn parse_public_key_data(key_data: &[u8]) -> anyhow::Result<PublicKey> {
    let key_data = decode_key_data(key_data);
    let (parser, format) = detect_key_format(&key_data)?;
    parser
        .parse_public_key(&key_data, format)
        .map_err(|e| anyhow::anyhow!("Failed to parse public key: {}", e))
}

fn load_key_data(key_path: Option<&str>, env_var: &str, key_type: &str) -> anyhow::Result<Vec<u8>> {
    match key_path {
        Some(path) => read_key_from_file(path),
        None => load_key_from_env(env_var, key_type),
    }
}

fn read_key_from_file(path: &str) -> anyhow::Result<Vec<u8>> {
    fs::read(path).map_err(|e| anyhow::anyhow!("Failed to read key file '{}': {}", path, e))
}

fn load_key_from_env(env_var: &str, key_type: &str) -> anyhow::Result<Vec<u8>> {
    let env_key = env::var(env_var).map_err(|_| {
        anyhow::anyhow!(
            "No {} file specified and {} environment variable not set",
            key_type,
            env_var
        )
    })?;

    if is_direct_key_data(&env_key) {
        Ok(env_key.into_bytes())
    } else {
        read_key_from_env_file(&env_key)
    }
}

fn is_direct_key_data(data: &str) -> bool {
    data.starts_with("-----BEGIN") || data.contains('\n')
}

fn read_key_from_env_file(env_key: &str) -> anyhow::Result<Vec<u8>> {
    fs::read(env_key)
        .map_err(|e| anyhow::anyhow!("Failed to read key file from env var '{}': {}", env_key, e))
}

/// The contents of a key file without the base64 that `keygen --base64` adds
pub fn decode_key_data(key_data: &[u8]) -> Zeroizing<Vec<u8>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    // PEM text is not valid base64 as a whole
    let decoded = STANDARD.decode(key_data.trim_ascii());
    Zeroizing::new(decoded.unwrap_or_else(|_| key_data.to_vec()))
}

fn detect_key_format(key_data: &[u8]) -> anyhow::Result<(KeyParser, KeyFormat)> {
    let parser = KeyParser::new();
    let format = parser
        .detect_format(key_data)
        .ok_or_else(|| anyhow::anyhow!("Could not detect key format"))?;
    Ok((parser, format))
}

/// Load a private key from file path or environment variable
///
/// # Arguments
/// * `key_path` - Optional path to the private key file. If None, tries FLUXENCRYPT_PRIVATE_KEY env var
/// * `password` - Optional password for encrypted keys
///
/// # Returns
/// The loaded private key
pub fn load_private_key(
    key_path: Option<&str>,
    password: Option<&str>,
) -> anyhow::Result<PrivateKey> {
    let key_data = load_key_data(key_path, "FLUXENCRYPT_PRIVATE_KEY", "private key")?;
    parse_private_key_data(&key_data, password)
}

/// Parse a legacy private key in PEM or DER, or in base64 of either
pub fn parse_private_key_data(
    key_data: &[u8],
    password: Option<&str>,
) -> anyhow::Result<PrivateKey> {
    let key_data = decode_key_data(key_data);
    if let Some(password) = password {
        let pem = std::str::from_utf8(&key_data)
            .map_err(|e| anyhow::anyhow!("Private key data is not valid UTF-8: {}", e))?;
        return parse_encrypted_private_key_from_str(pem, password)
            .map_err(|e| anyhow::anyhow!("Failed to parse encrypted private key: {}", e));
    }
    if std::str::from_utf8(&key_data).is_ok_and(|pem| pem.contains("ENCRYPTED")) {
        return Err(anyhow::anyhow!(
            "Private key is encrypted but no password provided"
        ));
    }
    let (parser, format) = detect_key_format(&key_data)?;
    parser
        .parse_private_key(&key_data, format)
        .map_err(|e| anyhow::anyhow!("Failed to parse private key: {}", e))
}
