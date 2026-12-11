//! Generate, export, and validate versioned v2 recipient key bundles.
//!
//! Private bundle bytes are unencrypted secrets. This example keeps them in a
//! zeroizing buffer; production storage needs restricted permissions or a
//! secret manager.

use fluxencrypt::{RecipientKeyPair, RecipientPrivateKey, RecipientPublicKey, RecipientSuite};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pair = RecipientKeyPair::generate(RecipientSuite::default())?;
    let public_bundle = pair.public_key().to_bytes();
    let private_bundle = pair.private_key().to_bytes_zeroizing();

    let public = RecipientPublicKey::from_bytes(&public_bundle)?;
    let private = RecipientPrivateKey::from_bytes(&private_bundle)?;
    assert_eq!(public.key_id(), private.public_key().key_id());
    println!("Validated matching v2 key bundles.");
    Ok(())
}
