//! Encrypt and decrypt a file through staged v2 output.

use fluxencrypt::{RecipientKeyPair, RecipientSuite, V2Cipher};
use std::fs;
use tempfile::tempdir;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let source = directory.path().join("sample.txt");
    let encrypted = directory.path().join("sample.txt.fxe2");
    let decrypted = directory.path().join("sample.decrypted.txt");
    let plaintext = "FluxEncrypt file encryption example.\n".repeat(100);
    fs::write(&source, &plaintext)?;

    let recipient = RecipientKeyPair::generate(RecipientSuite::default())?;
    let cipher = V2Cipher::default();
    let recipients = [recipient.public_key().clone()];
    cipher.encrypt_file(&recipients, &source, &encrypted)?;
    // decrypt_file publishes the destination only after authenticating the
    // terminal record and checking for trailing bytes.
    cipher.decrypt_file(recipient.private_key(), &encrypted, &decrypted)?;

    assert_eq!(fs::read(&decrypted)?, plaintext.as_bytes());
    println!("File decrypted and authenticated: {}", decrypted.display());
    Ok(())
}
