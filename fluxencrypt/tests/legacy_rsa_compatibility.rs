//! Frozen RSA ciphertext from the published v0.8.5 release.

use fluxencrypt::keys::storage::KeyStorage;
use fluxencrypt::{Cryptum, HybridCipher};
use std::path::Path;

const PLAINTEXT: &[u8] = b"FluxEncrypt v0.8.5 legacy RSA-4096 fixture";
const FIXTURE_PASSWORD: &str = "fixture-only-password";

fn fixture_dir() -> &'static Path {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/legacy_v085"
    ))
}

fn ciphertext_fixture() -> Vec<u8> {
    std::fs::read(fixture_dir().join("ciphertext.bin")).expect("read frozen v0.8.5 ciphertext")
}

#[test]
fn published_v085_rsa_ciphertext_remains_decryptable() {
    let storage = KeyStorage::with_encryption();
    let private = storage
        .load_private_key(
            &fixture_dir().join("private-encrypted.pem"),
            Some(FIXTURE_PASSWORD),
        )
        .expect("load synthetic legacy private key");
    assert_eq!(private.key_size_bits(), 4096);

    let ciphertext = ciphertext_fixture();
    let plaintext = HybridCipher::default()
        .decrypt(&private, &ciphertext)
        .expect("decrypt frozen v0.8.5 ciphertext");
    assert_eq!(plaintext, PLAINTEXT);

    let plaintext = Cryptum::with_defaults()
        .expect("create compatibility API")
        .decrypt(&private, &ciphertext)
        .expect("unified API decrypts frozen v0.8.5 ciphertext");
    assert_eq!(plaintext, PLAINTEXT);
}

#[test]
fn frozen_rsa_fixture_rejects_wrong_password_and_tampering() {
    let storage = KeyStorage::with_encryption();
    assert!(
        storage
            .load_private_key(&fixture_dir().join("private-encrypted.pem"), Some("wrong"))
            .is_err()
    );

    let private = storage
        .load_private_key(
            &fixture_dir().join("private-encrypted.pem"),
            Some(FIXTURE_PASSWORD),
        )
        .expect("load synthetic legacy private key");
    let mut tampered = ciphertext_fixture();
    *tampered.last_mut().expect("nonempty fixture") ^= 1;
    assert!(
        HybridCipher::default()
            .decrypt(&private, &tampered)
            .is_err()
    );
}
