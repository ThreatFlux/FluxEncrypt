//! Shared v2 CLI dispatch and typed key loading.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use fluxencrypt::{RecipientPrivateKey, RecipientPublicKey, V2Cipher};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

const KEY_MAGIC: &[u8; 4] = fluxencrypt::v2::KEY_BUNDLE_MAGIC;

/// Reject an envelope that cannot be opened by an explicitly selected RSA key.
pub fn reject_v2_bytes(bytes: &[u8]) -> anyhow::Result<()> {
    if bytes.starts_with(fluxencrypt::v2::ENVELOPE_MAGIC) {
        anyhow::bail!("V2 envelope requires a matching v2 private recipient key");
    }
    Ok(())
}

/// Check a file prefix without loading a potentially large ciphertext into memory.
pub fn reject_v2_file(path: &Path) -> anyhow::Result<()> {
    let mut prefix = [0u8; 4];
    let mut file = fs::File::open(path)?;
    match file.read_exact(&mut prefix) {
        Ok(()) => reject_v2_bytes(&prefix),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn key_data(path: Option<&str>, variable: &str) -> anyhow::Result<Option<Vec<u8>>> {
    let value = match path {
        Some(path) => return Ok(Some(fs::read(path)?)),
        None => match std::env::var(variable) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(error) => return Err(error.into()),
        },
    };
    if Path::new(&value).exists() {
        Ok(Some(fs::read(value)?))
    } else {
        Ok(Some(value.into_bytes()))
    }
}

fn decoded_v2_bundle(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.starts_with(KEY_MAGIC) {
        return Some(bytes.to_vec());
    }
    let encoded = std::str::from_utf8(bytes).ok()?.trim();
    let decoded = STANDARD.decode(encoded).ok()?;
    decoded.starts_with(KEY_MAGIC).then_some(decoded)
}

/// A single read of an explicitly supplied public key, retaining legacy bytes.
pub enum PublicKeyInput {
    V2(RecipientPublicKey),
    Legacy(Vec<u8>),
}

/// A single read of an explicitly supplied private key, zeroizing legacy bytes.
pub enum PrivateKeyInput {
    V2(RecipientPrivateKey),
    Legacy(Zeroizing<Vec<u8>>),
}

pub fn selected_public_key(path: Option<&str>) -> anyhow::Result<Option<PublicKeyInput>> {
    let Some(bytes) = key_data(path, "FLUXENCRYPT_PUBLIC_KEY")? else {
        return Ok(None);
    };
    match decoded_v2_bundle(&bytes) {
        Some(bundle) => Ok(Some(PublicKeyInput::V2(RecipientPublicKey::from_bytes(
            &bundle,
        )?))),
        None => Ok(Some(PublicKeyInput::Legacy(bytes))),
    }
}

/// Load a typed v2 public key when the supplied key is a v2 bundle.
pub fn public_key(path: Option<&str>) -> anyhow::Result<Option<RecipientPublicKey>> {
    match selected_public_key(path)? {
        Some(PublicKeyInput::V2(key)) => Ok(Some(key)),
        _ => Ok(None),
    }
}

fn v2_private_key(bytes: &[u8]) -> anyhow::Result<Option<RecipientPrivateKey>> {
    if bytes.starts_with(KEY_MAGIC) {
        return Ok(Some(RecipientPrivateKey::from_bytes(bytes)?));
    }
    let encoded = match std::str::from_utf8(bytes) {
        Ok(value) => value.trim(),
        Err(_) => return Ok(None),
    };
    let decoded = match STANDARD.decode(encoded) {
        Ok(value) => Zeroizing::new(value),
        Err(_) => return Ok(None),
    };
    if !decoded.starts_with(KEY_MAGIC) {
        return Ok(None);
    }
    Ok(Some(RecipientPrivateKey::from_bytes(&decoded)?))
}

pub fn selected_private_key(path: Option<&str>) -> anyhow::Result<Option<PrivateKeyInput>> {
    let Some(bytes) = key_data(path, "FLUXENCRYPT_PRIVATE_KEY")? else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(bytes);
    match v2_private_key(&bytes)? {
        Some(key) => Ok(Some(PrivateKeyInput::V2(key))),
        None => Ok(Some(PrivateKeyInput::Legacy(bytes))),
    }
}

/// Load a typed v2 private key when the supplied key is a v2 bundle.
pub fn private_key(path: Option<&str>) -> anyhow::Result<Option<RecipientPrivateKey>> {
    match selected_private_key(path)? {
        Some(PrivateKeyInput::V2(key)) => Ok(Some(key)),
        _ => Ok(None),
    }
}

fn ensure_output_parent(output: &str) -> anyhow::Result<()> {
    if let Some(parent) = Path::new(output).parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Encrypt an entire file as one authenticated v2 segment.
pub fn encrypt_file(
    cipher: &V2Cipher,
    public_keys: &[RecipientPublicKey],
    input: &str,
    output: &str,
) -> anyhow::Result<u64> {
    ensure_output_parent(output)?;
    Ok(cipher.encrypt_file(public_keys, Path::new(input), Path::new(output))?)
}

/// Publish a decrypted file only after the v2 terminal record authenticates.
pub fn decrypt_file(
    cipher: &V2Cipher,
    private_key: &RecipientPrivateKey,
    input: &str,
    output: &str,
) -> anyhow::Result<u64> {
    ensure_output_parent(output)?;
    Ok(cipher.decrypt_file(private_key, Path::new(input), Path::new(output))?)
}

/// Authenticate from a single opened input and publish only after terminal validation.
pub fn decrypt_reader_to_file<R: Read>(
    cipher: &V2Cipher,
    private_key: &RecipientPrivateKey,
    reader: R,
    output: &str,
) -> anyhow::Result<u64> {
    ensure_output_parent(output)?;
    let destination = fluxencrypt::publication_path(Path::new(output))?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = fluxencrypt::secure_tempfile_in(parent)?;
    let bytes = cipher.decrypt_stream(private_key, reader, temp.as_file_mut())?;
    temp.as_file_mut().sync_all()?;
    temp.persist_noclobber(&destination)
        .map_err(|error| error.error)?;
    Ok(bytes)
}

/// Publish authenticated blob plaintext without replacing an existing file.
pub fn write_plaintext_noclobber(data: &[u8], output: &str) -> anyhow::Result<()> {
    ensure_output_parent(output)?;
    let destination = fluxencrypt::publication_path(Path::new(output))?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = fluxencrypt::secure_tempfile_in(parent)?;
    temp.write_all(data)?;
    temp.as_file_mut().sync_all()?;
    temp.persist_noclobber(&destination)
        .map_err(|error| error.error)?;
    Ok(())
}

/// Parse a user-facing fixed suite name without allowing arbitrary pairings.
pub fn parse_suite(input: &str) -> Result<fluxencrypt::RecipientSuite, String> {
    use fluxencrypt::RecipientSuite;
    match input.to_ascii_lowercase().as_str() {
        "hybrid-p256-mlkem768" | "p256+mlkem768" => Ok(RecipientSuite::HybridP256MlKem768),
        "hybrid-p384-mlkem1024" | "p384+mlkem1024" => Ok(RecipientSuite::HybridP384MlKem1024),
        "p256" => Ok(RecipientSuite::P256),
        "p384" => Ok(RecipientSuite::P384),
        "mlkem512" => Ok(RecipientSuite::MlKem512),
        "mlkem768" => Ok(RecipientSuite::MlKem768),
        "pq-only" => Ok(RecipientSuite::pq_only_default()),
        "mlkem1024" => Ok(RecipientSuite::MlKem1024),
        _ => Err(format!("Unknown recipient suite: {input}")),
    }
}
