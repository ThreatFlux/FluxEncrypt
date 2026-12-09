//! Encrypt a v2 blob for two recipients with the default hybrid suite.

use fluxencrypt::{RecipientKeyPair, RecipientSuite, V2Cipher, V2Header};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alice = RecipientKeyPair::generate(RecipientSuite::default())?;
    let bob = RecipientKeyPair::generate(RecipientSuite::default())?;
    let recipients = [alice.public_key().clone(), bob.public_key().clone()];
    let cipher = V2Cipher::default();
    let plaintext = b"Hello, FluxEncrypt!";

    let ciphertext = cipher.encrypt_blob(&recipients, plaintext)?;
    let header = V2Header::inspect(&ciphertext)?;
    assert_eq!(header.recipient_ids.len(), 2);
    // Header inspection alone does not authenticate its metadata.

    assert_eq!(
        cipher.decrypt_blob(alice.private_key(), &ciphertext)?,
        plaintext
    );
    assert_eq!(
        cipher.decrypt_blob(bob.private_key(), &ciphertext)?,
        plaintext
    );
    println!("Both recipients authenticated and decrypted a v2 blob.");
    Ok(())
}
