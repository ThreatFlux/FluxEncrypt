//! ML-KEM-512 adapter for the HPKE KEM interface in draft-ietf-hpke-pq-05.
//!
//! The pinned `hpke` provider supplies the other six selected KEMs. This
//! adapter uses the same provider's HPKE key schedule and RustCrypto's ML-KEM
//! primitive for the one parameter set that provider omits. Its key derivation
//! and KEM wire sizes follow the working-group draft and are checked against
//! published vectors in the integration tests.

use hpke::{
    Deserializable, HpkeError, Serializable,
    kem::{Kem, SharedSecret},
};
use hybrid_array::typenum::{U32, U64};
use ml_kem::{
    Ciphertext, DecapsulationKey, EncapsulationKey, FromSeed, KeyExport, KeySizeUser,
    MlKem512 as MlKem512Params,
    kem::{Decapsulate, Encapsulate, Kem as KemCore},
};
use rand_core::CryptoRng;
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// HPKE KEM ID 0x0040, backed by FIPS 203 ML-KEM-512.
pub struct MlKem512Kem;

pub(crate) type MlKem512 = MlKem512Kem;

#[derive(Clone)]
pub struct PrivateKey(DecapsulationKey<MlKem512Params>);

impl ZeroizeOnDrop for PrivateKey {}

impl ConstantTimeEq for PrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        let a = Zeroizing::new(<[u8; 64]>::from(
            self.0.to_seed().expect("seed-format private key"),
        ));
        let b = Zeroizing::new(<[u8; 64]>::from(
            other.0.to_seed().expect("seed-format private key"),
        ));
        a[..].ct_eq(&b[..])
    }
}

impl Serializable for PrivateKey {
    type OutputSize = U64;

    fn write_exact(&self, buf: &mut [u8]) {
        assert_eq!(buf.len(), 64);
        let seed = Zeroizing::new(self.0.to_seed().expect("seed-format private key"));
        buf.copy_from_slice(&seed);
    }
}

impl Deserializable for PrivateKey {
    fn from_bytes(encoded: &[u8]) -> std::result::Result<Self, HpkeError> {
        let mut seed: [u8; 64] = encoded
            .try_into()
            .map_err(|_| HpkeError::IncorrectInputLength(64, encoded.len()))?;
        let mut seed_arr = seed.into();
        let (key, _) = <MlKem512Params as FromSeed>::from_seed(&seed_arr);
        seed_arr[..].zeroize();
        seed.zeroize();
        Ok(Self(key))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey(EncapsulationKey<MlKem512Params>);

impl Serializable for PublicKey {
    type OutputSize = <EncapsulationKey<MlKem512Params> as KeySizeUser>::KeySize;

    fn write_exact(&self, buf: &mut [u8]) {
        assert_eq!(buf.len(), Self::size());
        buf.copy_from_slice(&self.0.to_bytes());
    }
}

impl Deserializable for PublicKey {
    fn from_bytes(encoded: &[u8]) -> std::result::Result<Self, HpkeError> {
        if encoded.len() != Self::size() {
            return Err(HpkeError::IncorrectInputLength(Self::size(), encoded.len()));
        }
        EncapsulationKey::<MlKem512Params>::new(encoded.try_into().expect("length checked"))
            .map(Self)
            .map_err(|_| HpkeError::ValidationError)
    }
}

#[derive(Clone)]
pub struct EncappedKey(Ciphertext<MlKem512Params>);

impl Serializable for EncappedKey {
    type OutputSize = <MlKem512Params as KemCore>::CiphertextSize;

    fn write_exact(&self, buf: &mut [u8]) {
        assert_eq!(buf.len(), Self::size());
        buf.copy_from_slice(&self.0);
    }
}

impl Deserializable for EncappedKey {
    fn from_bytes(encoded: &[u8]) -> std::result::Result<Self, HpkeError> {
        if encoded.len() != Self::size() {
            return Err(HpkeError::IncorrectInputLength(Self::size(), encoded.len()));
        }
        Ok(Self(
            Ciphertext::<MlKem512Params>::try_from(encoded).expect("length checked"),
        ))
    }
}

impl Kem for MlKem512Kem {
    type NSecret = U32;
    const KEM_ID: u16 = 0x0040;
    type PublicKey = PublicKey;
    type PrivateKey = PrivateKey;
    type EncappedKey = EncappedKey;

    fn sk_to_pk(sk: &Self::PrivateKey) -> Self::PublicKey {
        PublicKey(sk.0.encapsulation_key().clone())
    }

    fn derive_keypair(ikm: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        // draft-ietf-hpke-pq-05 §3: SHAKE256.LabeledDerive(ikm,
        // "DeriveKeyPair", "", 64) with KEM suite ID 0x0040.
        let mut h = Shake256::default();
        h.update(ikm);
        h.update(b"HPKE-v1");
        h.update(b"KEM\x00\x40");
        h.update(&(b"DeriveKeyPair".len() as u16).to_be_bytes());
        h.update(b"DeriveKeyPair");
        h.update(&64u16.to_be_bytes());
        let mut seed = [0u8; 64];
        h.finalize_xof().read(&mut seed);
        let mut seed_arr = seed.into();
        let (private, public) = <MlKem512Params as FromSeed>::from_seed(&seed_arr);
        seed_arr[..].zeroize();
        seed.zeroize();
        (PrivateKey(private), PublicKey(public))
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> std::result::Result<SharedSecret<Self>, HpkeError> {
        if pk_sender_id.is_some() {
            return Err(HpkeError::DecapError);
        }
        Ok(SharedSecret(sk_recip.0.decapsulate(&encapped_key.0)))
    }

    fn encap_with_rng(
        pk_recip: &Self::PublicKey,
        sender_id_keypair: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        csprng: &mut impl CryptoRng,
    ) -> std::result::Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        if sender_id_keypair.is_some() {
            return Err(HpkeError::EncapError);
        }
        let (ct, ss) = pk_recip.0.encapsulate_with_rng(csprng);
        Ok((SharedSecret(ss), EncappedKey(ct)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::digest::{SHA256, digest};

    #[cfg(feature = "serde")]
    use hpke::{OpModeR, aead::AesGcm128, kdf::HkdfSha256, setup_receiver};

    #[cfg(feature = "serde")]
    #[derive(serde::Deserialize)]
    struct Record {
        aad: String,
        ct: String,
        pt: String,
    }

    #[cfg(feature = "serde")]
    #[derive(serde::Deserialize)]
    struct Vector {
        kem_id: u16,
        kdf_id: u16,
        aead_id: u16,
        #[serde(rename = "ikmR")]
        recipient_seed: String,
        #[serde(rename = "pkRm")]
        recipient_public: String,
        enc: String,
        info: String,
        encryptions: Vec<Record>,
    }

    // hpkewg/hpke-pq/test-vectors.json at
    // 6433c8fce0b8b749dfc86c1095081a88698ccfab, KEM 0x0040,
    // KDF 0x0001, AEAD 0x0001. Compare a digest to keep the fixture compact.
    #[test]
    fn published_512_recipient_public_key() {
        let ikm = hex::decode("53c72362cd4c0d3c04fb963bb2d8fa3b61be2a83befb53883892f68d1e6af3ee2ab07a445a87cd505fe27f3434e35c8ad26e6452b51f24e5c9d3d174b326fb0e").unwrap();
        let (private, public) = MlKem512::derive_keypair(&ikm);
        assert_eq!(
            hex::encode(digest(&SHA256, &public.to_bytes()).as_ref()),
            "1e5a48e25b645d484d8ecce622337df371307153b4ca79953e49e5bdb81e6c0a"
        );
        assert_eq!(MlKem512::sk_to_pk(&private).to_bytes(), public.to_bytes());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn published_512_receiver_opens_ordered_records() {
        let vector: Vector =
            serde_json::from_str(include_str!("../../tests/fixtures/hpke-mlkem512.json")).unwrap();
        assert_eq!(
            (vector.kem_id, vector.kdf_id, vector.aead_id),
            (0x0040, 0x0001, 0x0001)
        );
        let (private, public) =
            MlKem512::derive_keypair(&hex::decode(&vector.recipient_seed).unwrap());
        assert_eq!(
            public.to_bytes().as_slice(),
            hex::decode(&vector.recipient_public).unwrap()
        );
        let enc = EncappedKey::from_bytes(&hex::decode(&vector.enc).unwrap()).unwrap();
        let info = hex::decode(&vector.info).unwrap();
        let mut receiver = setup_receiver::<AesGcm128, HkdfSha256, MlKem512>(
            &OpModeR::Base,
            &private,
            &enc,
            &info,
        )
        .unwrap();
        assert_eq!(vector.encryptions.len(), 2);
        for record in &vector.encryptions {
            let plaintext = receiver
                .open(
                    &hex::decode(&record.ct).unwrap(),
                    &hex::decode(&record.aad).unwrap(),
                )
                .unwrap();
            assert_eq!(plaintext, hex::decode(&record.pt).unwrap());
        }
        assert_wrong_context_rejected(&private, &enc, &vector.encryptions[0]);
    }

    #[cfg(feature = "serde")]
    fn assert_wrong_context_rejected(private: &PrivateKey, enc: &EncappedKey, first: &Record) {
        let mut wrong_context = setup_receiver::<AesGcm128, HkdfSha256, MlKem512>(
            &OpModeR::Base,
            private,
            enc,
            b"wrong context",
        )
        .unwrap();
        assert!(
            wrong_context
                .open(
                    &hex::decode(&first.ct).unwrap(),
                    &hex::decode(&first.aad).unwrap()
                )
                .is_err()
        );
    }
}
