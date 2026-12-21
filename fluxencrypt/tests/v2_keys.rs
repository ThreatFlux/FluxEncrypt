//! Versioned recipient key bundles and explicit suite policy.

use fluxencrypt::v2::{RecipientKeyPair, RecipientPrivateKey, RecipientPublicKey, RecipientSuite};

const ASSIGNED_SUITE_IDS: [(RecipientSuite, u16); 7] = [
    (RecipientSuite::HybridP256MlKem768, 0x0050),
    (RecipientSuite::HybridP384MlKem1024, 0x0051),
    (RecipientSuite::P256, 0x0010),
    (RecipientSuite::P384, 0x0011),
    (RecipientSuite::MlKem512, 0x0040),
    (RecipientSuite::MlKem768, 0x0041),
    (RecipientSuite::MlKem1024, 0x0042),
];

const ALL_SUITES: [RecipientSuite; 7] = [
    RecipientSuite::HybridP256MlKem768,
    RecipientSuite::HybridP384MlKem1024,
    RecipientSuite::P256,
    RecipientSuite::P384,
    RecipientSuite::MlKem512,
    RecipientSuite::MlKem768,
    RecipientSuite::MlKem1024,
];

#[test]
fn default_and_suite_registry_are_explicit() {
    assert_eq!(
        RecipientSuite::default(),
        RecipientSuite::HybridP256MlKem768
    );
    for (suite, wire_id) in ASSIGNED_SUITE_IDS {
        assert_eq!(suite.id(), wire_id);
        assert_eq!(RecipientSuite::from_id(wire_id).unwrap(), suite);
        assert!(!suite.name().is_empty());
    }
    assert!(RecipientSuite::from_id(0xffff).is_err());
}

#[test]
fn every_suite_roundtrips_versioned_public_and_private_bundles() {
    for suite in ALL_SUITES {
        let pair = RecipientKeyPair::generate(suite).expect("generate selected recipient suite");
        let public = RecipientPublicKey::from_bytes(&pair.public_key().to_bytes())
            .expect("import exact public bundle");
        let bundle = pair.private_key().to_bytes_zeroizing();
        assert_eq!(pair.private_key().encoded_len(), bundle.len());
        let private =
            RecipientPrivateKey::from_bytes(&bundle).expect("import exact private bundle");

        assert_eq!(public.suite(), suite);
        assert_eq!(private.suite(), suite);
        assert_eq!(public.key_id(), pair.public_key().key_id());
        assert_eq!(private.public_key().to_bytes(), public.to_bytes());
        assert_eq!(public.to_bytes()[..4], *b"FXK2");
        assert!(format!("{private:?}").contains("[REDACTED]"));
    }
}

#[test]
fn hybrid_p384_fits_a_windows_credential_as_binary() {
    // CRED_MAX_CREDENTIAL_BLOB_SIZE, in bytes. Model the text expansion
    // without producing another copy of the secret.
    const LIMIT: usize = 5 * 512;
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP384MlKem1024).unwrap();
    let bytes = pair.private_key().encoded_len();
    let base64_chars = base64::encoded_len(bytes, true).unwrap();
    assert_eq!(bytes, 1740);
    assert!(bytes <= LIMIT);
    assert!(base64_chars * size_of::<u16>() > LIMIT);
}

#[test]
fn malformed_bundle_fields_and_cross_kind_imports_fail_closed() {
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let public = pair.public_key().to_bytes();
    let private = pair.private_key().to_bytes();

    assert!(RecipientPublicKey::from_bytes(&private).is_err());
    assert!(RecipientPrivateKey::from_bytes(&public).is_err());
    for cut in [0, 1, 4, 5, 7, 39, 40, 41, public.len() - 1] {
        assert!(
            RecipientPublicKey::from_bytes(&public[..cut]).is_err(),
            "cut={cut}"
        );
    }
    assert!(RecipientPrivateKey::from_bytes(&private[..private.len() - 1]).is_err());

    let mut changed = public.clone();
    changed[0] ^= 1;
    assert!(RecipientPublicKey::from_bytes(&changed).is_err());
    changed = public.clone();
    changed[5..7].copy_from_slice(&0xffffu16.to_be_bytes());
    assert!(RecipientPublicKey::from_bytes(&changed).is_err());
    changed = public.clone();
    changed[7] ^= 1;
    assert!(RecipientPublicKey::from_bytes(&changed).is_err());
    changed = public.clone();
    changed[39..41].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(RecipientPublicKey::from_bytes(&changed).is_err());
    changed = public.clone();
    changed.push(0);
    assert!(RecipientPublicKey::from_bytes(&changed).is_err());

    let mut changed = private.clone();
    changed[7] ^= 1;
    assert!(RecipientPrivateKey::from_bytes(&changed).is_err());
    changed = private.clone();
    changed.push(0);
    assert!(RecipientPrivateKey::from_bytes(&changed).is_err());
}

#[test]
fn private_bundle_rejects_a_secret_for_a_different_public_key() {
    let a = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let b = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let mut a_bundle = a.private_key().to_bytes();
    let b_bundle = b.private_key().to_bytes();
    let public_len = u16::from_be_bytes(a_bundle[39..41].try_into().unwrap()) as usize;
    let secret_offset = 41 + public_len + 2;
    assert_eq!(a_bundle.len(), b_bundle.len());
    a_bundle[secret_offset..].copy_from_slice(&b_bundle[secret_offset..]);

    assert!(RecipientPrivateKey::from_bytes(&a_bundle).is_err());
}
