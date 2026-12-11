use super::*;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn info(preheader_hash: &[u8; 32], public: &RecipientPublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(INFO_DOMAIN.len() + 32 + 32 + public.material.len());
    out.extend_from_slice(INFO_DOMAIN);
    out.extend_from_slice(preheader_hash);
    out.extend_from_slice(public.key_id());
    out.extend_from_slice(&public.material);
    out
}

fn wrap_aad(preheader_hash: &[u8; 32], public: &RecipientPublicKey, enc: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(WRAP_AAD_DOMAIN.len() + 64 + public.material.len() + enc.len());
    out.extend_from_slice(WRAP_AAD_DOMAIN);
    out.extend_from_slice(preheader_hash);
    out.extend_from_slice(public.key_id());
    out.extend_from_slice(&public.material);
    out.extend_from_slice(enc);
    out
}

fn sender_rng_with(fill: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<ChaCha20Rng> {
    let mut seed = Zeroizing::new([0u8; 32]);
    fill(seed.as_mut())?;
    Ok(ChaCha20Rng::from_seed(*seed))
}

pub(super) fn wrap_dek(
    public: &RecipientPublicKey,
    preheader_hash: &[u8; 32],
    dek: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>)> {
    match public.suite() {
        RecipientSuite::HybridP256MlKem768 => {
            wrap_for::<MlKem768P256, KdfShake128>(public, preheader_hash, dek)
        }
        RecipientSuite::HybridP384MlKem1024 => {
            wrap_for::<MlKem1024P384, HkdfSha384>(public, preheader_hash, dek)
        }
        RecipientSuite::P256 => {
            wrap_for::<DhP256HkdfSha256, HkdfSha256>(public, preheader_hash, dek)
        }
        RecipientSuite::P384 => {
            wrap_for::<DhP384HkdfSha384, HkdfSha384>(public, preheader_hash, dek)
        }
        RecipientSuite::MlKem512 => {
            wrap_for::<kem512::MlKem512, HkdfSha256>(public, preheader_hash, dek)
        }
        RecipientSuite::MlKem768 => wrap_for::<MlKem768, KdfShake128>(public, preheader_hash, dek),
        RecipientSuite::MlKem1024 => wrap_for::<MlKem1024, HkdfSha384>(public, preheader_hash, dek),
    }
}

fn wrap_for<K: Kem, D: Kdf>(
    public: &RecipientPublicKey,
    preheader_hash: &[u8; 32],
    dek: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let pk = K::PublicKey::from_bytes(&public.material)
        .map_err(|_| FluxError::key("Invalid V2 public key"))?;
    // hpke::setup_sender uses an infallible RNG adapter and panics if OS
    // entropy fails. Seed a CSPRNG through the fallible API instead.
    let mut rng = sender_rng_with(|seed| {
        getrandom::fill(seed)
            .map_err(|_| FluxError::crypto("Secure random HPKE sender setup failed"))
    })?;
    let (enc, mut sender) = setup_sender_with_rng::<AesGcm256, D, K>(
        &OpModeS::Base,
        &pk,
        &info(preheader_hash, public),
        &mut rng,
    )
    .map_err(|_| FluxError::crypto("V2 HPKE sender setup failed"))?;
    let enc_bytes = enc.to_bytes().to_vec();
    let wrapped = sender
        .seal(dek, &wrap_aad(preheader_hash, public, &enc_bytes))
        .map_err(|_| FluxError::crypto("V2 HPKE DEK wrap failed"))?;
    Ok((enc_bytes, wrapped))
}

pub(super) fn unwrap_dek(
    private: &RecipientPrivateKey,
    wrap: &RecipientWrap,
    preheader_hash: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = match private.suite() {
        RecipientSuite::HybridP256MlKem768 => {
            unwrap_for::<MlKem768P256, KdfShake128>(private, wrap, preheader_hash)
        }
        RecipientSuite::HybridP384MlKem1024 => {
            unwrap_for::<MlKem1024P384, HkdfSha384>(private, wrap, preheader_hash)
        }
        RecipientSuite::P256 => {
            unwrap_for::<DhP256HkdfSha256, HkdfSha256>(private, wrap, preheader_hash)
        }
        RecipientSuite::P384 => {
            unwrap_for::<DhP384HkdfSha384, HkdfSha384>(private, wrap, preheader_hash)
        }
        RecipientSuite::MlKem512 => {
            unwrap_for::<kem512::MlKem512, HkdfSha256>(private, wrap, preheader_hash)
        }
        RecipientSuite::MlKem768 => {
            unwrap_for::<MlKem768, KdfShake128>(private, wrap, preheader_hash)
        }
        RecipientSuite::MlKem1024 => {
            unwrap_for::<MlKem1024, HkdfSha384>(private, wrap, preheader_hash)
        }
    }?;
    let dek: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| FluxError::crypto("V2 wrapped key length mismatch"))?;
    Ok(Zeroizing::new(dek))
}

fn unwrap_for<K: Kem, D: Kdf>(
    private: &RecipientPrivateKey,
    wrap: &RecipientWrap,
    preheader_hash: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    let sk = K::PrivateKey::from_bytes(&private.secret)
        .map_err(|_| FluxError::key("Invalid V2 private key"))?;
    let enc = K::EncappedKey::from_bytes(&wrap.enc)
        .map_err(|_| FluxError::invalid_input("Invalid V2 encapsulation"))?;
    let mut receiver = setup_receiver::<AesGcm256, D, K>(
        &OpModeR::Base,
        &sk,
        &enc,
        &info(preheader_hash, &wrap.public),
    )
    .map_err(|_| FluxError::crypto("V2 HPKE receiver setup failed"))?;
    receiver
        .open(
            &wrap.wrapped_dek,
            &wrap_aad(preheader_hash, &wrap.public, &wrap.enc),
        )
        .map(Zeroizing::new)
        .map_err(|_| FluxError::crypto("V2 recipient authentication failed"))
}

pub(super) fn expected_enc_len(suite: RecipientSuite) -> usize {
    match suite {
        RecipientSuite::HybridP256MlKem768 => enc_size::<MlKem768P256>(),
        RecipientSuite::HybridP384MlKem1024 => enc_size::<MlKem1024P384>(),
        RecipientSuite::P256 => enc_size::<DhP256HkdfSha256>(),
        RecipientSuite::P384 => enc_size::<DhP384HkdfSha384>(),
        RecipientSuite::MlKem512 => enc_size::<kem512::MlKem512>(),
        RecipientSuite::MlKem768 => enc_size::<MlKem768>(),
        RecipientSuite::MlKem1024 => enc_size::<MlKem1024>(),
    }
}

pub(super) fn validate_enc(suite: RecipientSuite, enc: &[u8]) -> Result<()> {
    match suite {
        RecipientSuite::HybridP256MlKem768 => validate_enc_for::<MlKem768P256>(enc),
        RecipientSuite::HybridP384MlKem1024 => validate_enc_for::<MlKem1024P384>(enc),
        RecipientSuite::P256 => validate_enc_for::<DhP256HkdfSha256>(enc),
        RecipientSuite::P384 => validate_enc_for::<DhP384HkdfSha384>(enc),
        RecipientSuite::MlKem512 => validate_enc_for::<kem512::MlKem512>(enc),
        RecipientSuite::MlKem768 => validate_enc_for::<MlKem768>(enc),
        RecipientSuite::MlKem1024 => validate_enc_for::<MlKem1024>(enc),
    }
}

fn validate_enc_for<K: Kem>(enc: &[u8]) -> Result<()> {
    K::EncappedKey::from_bytes(enc)
        .map_err(|_| FluxError::invalid_input("Invalid V2 recipient encapsulation"))?;
    Ok(())
}

fn enc_size<K: Kem>() -> usize {
    <K::EncappedKey as Serializable>::size()
}

#[cfg(test)]
mod sender_rng_tests {
    use super::*;

    #[test]
    fn entropy_failure_returns_an_error_before_sender_setup() {
        let error = sender_rng_with(|_| Err(FluxError::crypto("injected entropy failure")))
            .expect_err("entropy failure must not panic");
        assert!(error.to_string().contains("injected entropy failure"));
    }
}
