//! Receiver interoperability against pinned HPKE working-group, RFC, and independent vectors.
#![cfg(feature = "serde")]

use hpke::{
    Deserializable, OpModeR, Serializable,
    aead::{Aead, AesGcm128, AesGcm256},
    kdf::{HkdfSha256, HkdfSha384, Kdf, KdfShake128},
    kem::{
        DhP256HkdfSha256, DhP384HkdfSha384, Kem, MlKem768, MlKem768P256, MlKem1024, MlKem1024P384,
    },
    setup_receiver,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vector<'a> {
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    #[serde(rename = "ikmR")]
    recipient_seed: &'a str,
    #[serde(rename = "pkRm")]
    recipient_public: &'a str,
    enc: &'a str,
    info: &'a str,
    #[serde(borrow)]
    encryptions: Vec<Record<'a>>,
}

#[derive(Deserialize)]
struct Record<'a> {
    aad: &'a str,
    ct: &'a str,
    pt: &'a str,
}

fn check_receiver<K: Kem, D: Kdf, A: Aead>(fixture: &str) {
    let vector: Vector<'_> = serde_json::from_str(fixture).expect("pinned external HPKE vector");
    assert_eq!(vector.kem_id, K::KEM_ID);
    assert_eq!(vector.kdf_id, D::KDF_ID);
    assert_eq!(vector.aead_id, A::AEAD_ID);

    let (private, public) = K::derive_keypair(&hex::decode(vector.recipient_seed).unwrap());
    assert_eq!(
        public.to_bytes().as_slice(),
        hex::decode(vector.recipient_public).unwrap()
    );
    let encapsulation = K::EncappedKey::from_bytes(&hex::decode(vector.enc).unwrap()).unwrap();
    let info = hex::decode(vector.info).unwrap();
    let mut receiver =
        setup_receiver::<A, D, K>(&OpModeR::Base, &private, &encapsulation, &info).unwrap();

    assert_eq!(vector.encryptions.len(), 2);
    for record in &vector.encryptions {
        let plaintext = receiver
            .open(
                &hex::decode(record.ct).unwrap(),
                &hex::decode(record.aad).unwrap(),
            )
            .unwrap();
        assert_eq!(plaintext, hex::decode(record.pt).unwrap());
    }

    let mut wrong_context = setup_receiver::<A, D, K>(
        &OpModeR::Base,
        &private,
        &encapsulation,
        b"different context",
    )
    .unwrap();
    let first = &vector.encryptions[0];
    assert!(
        wrong_context
            .open(
                &hex::decode(first.ct).unwrap(),
                &hex::decode(first.aad).unwrap()
            )
            .is_err()
    );
}

#[test]
fn mlkem768_p256_opens_the_published_aes256_gcm_vector() {
    check_receiver::<MlKem768P256, KdfShake128, AesGcm256>(include_str!(
        "fixtures/hpke-mlkem768-p256.json"
    ));
}

#[test]
fn mlkem1024_p384_opens_the_published_aes256_gcm_vector() {
    check_receiver::<MlKem1024P384, HkdfSha384, AesGcm256>(include_str!(
        "fixtures/hpke-mlkem1024-p384.json"
    ));
}

#[test]
fn mlkem1024_opens_the_published_aes256_gcm_vector() {
    check_receiver::<MlKem1024, HkdfSha384, AesGcm256>(include_str!(
        "fixtures/hpke-mlkem1024.json"
    ));
}

#[test]
fn p256_opens_the_rfc9180_aes256_gcm_vector() {
    // https://github.com/cfrg/draft-irtf-cfrg-hpke/blob/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json
    check_receiver::<DhP256HkdfSha256, HkdfSha256, AesGcm256>(include_str!(
        "fixtures/hpke-p256.json"
    ));
}

#[test]
fn p384_opens_the_independent_aes256_gcm_vector() {
    // https://github.com/nervosys/IronCrypto/blob/4c031c34e814ec2a834b3b471a191438c75b8985/testvectors/hpke-p384.json
    check_receiver::<DhP384HkdfSha384, HkdfSha384, AesGcm256>(include_str!(
        "fixtures/hpke-p384.json"
    ));
}

#[test]
fn mlkem768_opens_the_published_aes128_gcm_vector() {
    // https://github.com/hpkewg/hpke-pq/blob/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json
    check_receiver::<MlKem768, HkdfSha256, AesGcm128>(include_str!("fixtures/hpke-mlkem768.json"));
}
