//! Explicit legacy RSA example for existing key and ciphertext compatibility.
//! New encryption should use the v2 examples.

use fluxencrypt::{Config, HybridCipher, keys::KeyPair};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pair = KeyPair::generate(4096)?;
    let cipher = HybridCipher::new(Config::default());
    let plaintext = b"Legacy RSA ciphertext";
    let ciphertext = cipher.encrypt(pair.public_key(), plaintext)?;
    assert_eq!(cipher.decrypt(pair.private_key(), &ciphertext)?, plaintext);
    println!("Legacy RSA ciphertext decrypted.");
    Ok(())
}
