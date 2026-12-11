//! Machine-readable format size comparison for CI benchmark artifacts.

use fluxencrypt::HybridCipher;
use fluxencrypt::keys::KeyPair;
use fluxencrypt::stream::StreamCipher;
use fluxencrypt::v2::{RecipientKeyPair, RecipientSuite, V2Cipher};
use std::io::Cursor;

fn report(format: &str, profile: &str, plaintext: usize, ciphertext: usize) {
    assert!(
        ciphertext > plaintext,
        "authenticated format has nonzero overhead"
    );
    println!(
        "size,{format},{profile},{plaintext},{ciphertext},{}",
        ciphertext - plaintext
    );
}

#[test]
fn compare_v2_default_and_high_assurance_with_legacy_rsa4096() {
    let rsa = KeyPair::generate(4096).expect("legacy default key");
    let default = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let high = RecipientKeyPair::generate(RecipientSuite::HybridP384MlKem1024).unwrap();
    let v2 = V2Cipher::default();

    println!("size,format,profile,plaintext_bytes,ciphertext_bytes,overhead_bytes");
    report_blob_sizes(&rsa, &default, &high, &v2);
    report_stream_sizes(&rsa, &default, &high, &v2);
}

fn report_blob_sizes(
    rsa: &KeyPair,
    default: &RecipientKeyPair,
    high: &RecipientKeyPair,
    v2: &V2Cipher,
) {
    let legacy_blob = HybridCipher::default();
    for size in [0, 1, 64 * 1024, 512 * 1024] {
        let plaintext = vec![0x5au8; size];
        let v1_bytes = legacy_blob.encrypt(rsa.public_key(), &plaintext).unwrap();
        let v2_default = v2
            .encrypt_blob(&[default.public_key().clone()], &plaintext)
            .unwrap();
        let v2_high = v2
            .encrypt_blob(&[high.public_key().clone()], &plaintext)
            .unwrap();
        report("blob", "rsa4096_v1", size, v1_bytes.len());
        report("blob", "p256_mlkem768_v2", size, v2_default.len());
        report("blob", "p384_mlkem1024_v2", size, v2_high.len());
    }
}

fn report_stream_sizes(
    rsa: &KeyPair,
    default: &RecipientKeyPair,
    high: &RecipientKeyPair,
    v2: &V2Cipher,
) {
    let legacy_stream = StreamCipher::default();
    let plaintext = vec![0x5au8; 1024 * 1024];
    let mut v1_bytes = Vec::new();
    legacy_stream
        .encrypt_stream(
            rsa.public_key(),
            Cursor::new(&plaintext),
            &mut v1_bytes,
            None,
        )
        .unwrap();
    let mut v2_default = Vec::new();
    v2.encrypt_stream(
        &[default.public_key().clone()],
        Cursor::new(&plaintext),
        &mut v2_default,
    )
    .unwrap();
    let mut v2_high = Vec::new();
    v2.encrypt_stream(
        &[high.public_key().clone()],
        Cursor::new(&plaintext),
        &mut v2_high,
    )
    .unwrap();
    report("stream", "rsa4096_v1", plaintext.len(), v1_bytes.len());
    report(
        "stream",
        "p256_mlkem768_v2",
        plaintext.len(),
        v2_default.len(),
    );
    report(
        "stream",
        "p384_mlkem1024_v2",
        plaintext.len(),
        v2_high.len(),
    );
}
