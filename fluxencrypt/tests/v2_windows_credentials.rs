//! Opt-in recovery check against the current Windows logon session.
#![cfg(windows)]

use std::{collections::HashMap, sync::Arc};

use fluxencrypt::{RecipientKeyPair, RecipientPrivateKey, RecipientSuite, V2Cipher};
use keyring_core::{CredentialStore, Entry, Error};
use windows_native_keyring_store::Store;
use zeroize::Zeroizing;

#[test]
#[ignore = "requires a Windows logon session with Credential Manager access"]
fn hybrid_p384_binary_credential_recovery() -> Result<(), Box<dyn std::error::Error>> {
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP384MlKem1024)?;
    let cipher = V2Cipher::default();
    let payload = b"disposable recovery check";
    let ciphertext = cipher.encrypt_blob(std::slice::from_ref(pair.public_key()), payload)?;
    let id = hex::encode(pair.public_key().key_id());

    let store: Arc<CredentialStore> = Store::new()?;
    let open = || {
        Entry::new_in_store_with_modifiers(
            &store,
            "FluxEncrypt-v2-test",
            &id,
            &HashMap::from([("persistence", "session")]),
        )
    };

    let writer = open()?;
    assert!(matches!(writer.get_attributes(), Err(Error::NoEntry)));
    writer.set_secret(&pair.private_key().to_bytes_zeroizing())?;
    drop(pair);

    // Delete even if reopening or reading fails. Never print the bundle.
    let read = open()
        .and_then(|entry| entry.get_secret())
        .map(Zeroizing::new);
    writer.delete_credential()?;
    assert!(matches!(writer.get_attributes(), Err(Error::NoEntry)));

    let restored = RecipientPrivateKey::from_bytes(&read?)?;
    assert_eq!(hex::encode(restored.public_key().key_id()), id);
    assert_eq!(cipher.decrypt_blob(&restored, &ciphertext)?, payload);
    Ok(())
}
