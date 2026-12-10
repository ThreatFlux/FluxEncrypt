//! End-to-end v2 envelope, recipient, record, and file-publication checks.

use fluxencrypt::v2::{ENVELOPE_MAGIC, RecipientKeyPair, RecipientSuite, V2Cipher, V2Header};
use fluxencrypt::{Config, Cryptum};
use std::fs;
use std::io::{Cursor, Read, Write};
use tempfile::tempdir;

const SUITES: [RecipientSuite; 7] = [
    RecipientSuite::HybridP256MlKem768,
    RecipientSuite::HybridP384MlKem1024,
    RecipientSuite::P256,
    RecipientSuite::P384,
    RecipientSuite::MlKem512,
    RecipientSuite::MlKem768,
    RecipientSuite::MlKem1024,
];

#[derive(Clone, Copy)]
struct Frame {
    start: usize,
    end: usize,
    kind: u8,
    index: u64,
    plain_len: usize,
}

fn frames(ciphertext: &[u8]) -> Vec<Frame> {
    let mut offset = V2Header::inspect(ciphertext).unwrap().header_len;
    let mut result = Vec::new();
    while offset < ciphertext.len() {
        assert!(
            ciphertext.len() - offset >= 13,
            "complete generated record frame"
        );
        let plain_len =
            u32::from_be_bytes(ciphertext[offset + 9..offset + 13].try_into().unwrap()) as usize;
        let end = offset + 13 + plain_len + 16;
        assert!(
            end <= ciphertext.len(),
            "complete generated record ciphertext"
        );
        result.push(Frame {
            start: offset,
            end,
            kind: ciphertext[offset],
            index: u64::from_be_bytes(ciphertext[offset + 1..offset + 9].try_into().unwrap()),
            plain_len,
        });
        offset = end;
    }
    result
}

fn decrypt_stream(
    cipher: &V2Cipher,
    key: &RecipientKeyPair,
    bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    cipher
        .decrypt_stream(key.private_key(), Cursor::new(bytes), &mut output)
        .map_err(|e| e.to_string())?;
    Ok(output)
}

#[test]
fn every_selectable_profile_encrypts_and_decrypts_a_blob_and_stream() {
    let cipher = V2Cipher::default();
    for suite in SUITES {
        let pair = RecipientKeyPair::generate(suite).expect("selected suite key generation");
        let recipients = [pair.public_key().clone()];
        for plaintext in [b"".as_slice(), b"one byte and more".as_slice()] {
            let encoded = cipher.encrypt_blob(&recipients, plaintext).unwrap();
            let header = V2Header::inspect(&encoded).unwrap();
            assert_eq!(&encoded[..4], ENVELOPE_MAGIC);
            assert_eq!(header.suite, suite);
            assert_eq!(header.recipient_ids, vec![*pair.public_key().key_id()]);
            assert_eq!(
                cipher.decrypt_blob(pair.private_key(), &encoded).unwrap(),
                plaintext
            );
        }

        let plaintext = vec![0xa5u8; 70 * 1024];
        let mut encoded = Vec::new();
        assert_eq!(
            cipher
                .encrypt_stream(&recipients, Cursor::new(&plaintext), &mut encoded)
                .unwrap(),
            plaintext.len() as u64
        );
        assert_eq!(decrypt_stream(&cipher, &pair, &encoded).unwrap(), plaintext);
    }
}

#[test]
fn v2_encrypt_stream_rejects_record_buffer_budget_before_output() {
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    // 700 KiB reproduces the finding; 512 KiB fits twice only without the tag.
    for chunk_size in [700 * 1024, 512 * 1024] {
        let config = Config::builder()
            .memory_limit_mb(1)
            .stream_chunk_size(chunk_size)
            .build()
            .expect("legacy Config validation still accepts one chunk within 1 MiB");
        let cipher = V2Cipher::new(config);
        let mut output = Vec::new();
        let result = cipher.encrypt_stream(
            &[pair.public_key().clone()],
            Cursor::new(b"record budget"),
            &mut output,
        );

        assert!(
            result.is_err(),
            "two {chunk_size}-byte buffers plus a 16-byte tag exceed 1 MiB"
        );
        assert!(
            output.is_empty(),
            "budget rejection must precede the header"
        );
    }
}

#[test]
fn v2_decrypt_stream_rejects_advertised_record_buffer_budget_before_output() {
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    // The decryptor's local chunk fits; admission must use the wire chunk size.
    let decryptor = V2Cipher::new(Config::builder().memory_limit_mb(1).build().unwrap());
    let plaintext = b"record budget";
    for chunk_size in [700 * 1024, 512 * 1024] {
        let encryptor = V2Cipher::new(
            Config::builder()
                .memory_limit_mb(2)
                .stream_chunk_size(chunk_size)
                .build()
                .unwrap(),
        );
        let mut encoded = Vec::new();
        encryptor
            .encrypt_stream(
                &[pair.public_key().clone()],
                Cursor::new(plaintext),
                &mut encoded,
            )
            .unwrap();
        assert_eq!(
            V2Header::inspect(&encoded).unwrap().chunk_size as usize,
            chunk_size
        );
        assert_eq!(
            decrypt_stream(&encryptor, &pair, &encoded).unwrap(),
            plaintext,
            "the envelope is valid with a sufficient budget"
        );

        let mut output = Vec::new();
        let result =
            decryptor.decrypt_stream(pair.private_key(), Cursor::new(&encoded), &mut output);
        assert!(
            result.is_err(),
            "advertised chunk {chunk_size} exceeds the 1 MiB record-buffer budget"
        );
        assert!(output.is_empty(), "budget rejection must precede plaintext");
    }
}

#[test]
fn v2_streams_accept_a_maximum_configured_memory_limit() {
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let cipher = V2Cipher::new(Config {
        memory_limit_mb: usize::MAX,
        ..Config::default()
    });
    let plaintext = b"valid default chunk";
    let mut ciphertext = Vec::new();
    assert_eq!(
        cipher
            .encrypt_stream(
                &[pair.public_key().clone()],
                Cursor::new(plaintext),
                &mut ciphertext,
            )
            .unwrap(),
        plaintext.len() as u64
    );
    let mut output = Vec::new();
    assert_eq!(
        cipher
            .decrypt_stream(pair.private_key(), Cursor::new(&ciphertext), &mut output)
            .unwrap(),
        plaintext.len() as u64
    );
    assert_eq!(output, plaintext);
}

#[test]
fn v2_streams_roundtrip_when_record_buffers_and_tag_fit_memory_budget() {
    // Two buffers plus the 16-byte tag exactly fill the 1 MiB budget.
    let chunk_size = (1024 * 1024 - 16) / 2;
    let cipher = V2Cipher::new(
        Config::builder()
            .memory_limit_mb(1)
            .stream_chunk_size(chunk_size)
            .build()
            .unwrap(),
    );
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let plaintext = vec![0xa5u8; chunk_size + 1];
    let mut encoded = Vec::new();
    assert_eq!(
        cipher
            .encrypt_stream(
                &[pair.public_key().clone()],
                Cursor::new(&plaintext),
                &mut encoded,
            )
            .unwrap(),
        plaintext.len() as u64
    );
    assert_eq!(
        V2Header::inspect(&encoded).unwrap().chunk_size as usize,
        chunk_size
    );
    let records = frames(&encoded);
    assert_eq!(records[0].plain_len, chunk_size);
    assert_eq!(records[1].plain_len, 1);
    let mut output = Vec::new();
    assert_eq!(
        cipher
            .decrypt_stream(pair.private_key(), Cursor::new(&encoded), &mut output)
            .unwrap(),
        plaintext.len() as u64
    );
    assert_eq!(output, plaintext);
}

#[test]
fn one_segment_wraps_once_for_each_recipient_and_canonicalizes_order() {
    let a = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let b = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let c = RecipientKeyPair::generate(RecipientSuite::HybridP384MlKem1024).unwrap();
    let cipher = V2Cipher::default();
    let plaintext = vec![0x42u8; 80 * 1024];

    let encoded = cipher
        .encrypt_blob(
            &[b.public_key().clone(), a.public_key().clone()],
            &plaintext,
        )
        .unwrap();
    let header = V2Header::inspect(&encoded).unwrap();
    assert_eq!(header.recipient_ids.len(), 2);
    assert!(header.recipient_ids[0] < header.recipient_ids[1]);
    assert_eq!(
        cipher.decrypt_blob(a.private_key(), &encoded).unwrap(),
        plaintext
    );
    assert_eq!(
        cipher.decrypt_blob(b.private_key(), &encoded).unwrap(),
        plaintext
    );
    assert_eq!(frames(&encoded).iter().filter(|r| r.kind == 1).count(), 1);

    assert_invalid_recipient_sets(&cipher, &a, &c);
    assert!(cipher.decrypt_blob(c.private_key(), &encoded).is_err());

    // A recipient must authenticate even another recipient's wrap, so header
    // entries cannot be removed, substituted, or corrupted unnoticed.
    let mut other_wrap_tampered = encoded.clone();
    other_wrap_tampered[header.header_len - 1] ^= 1;
    let first = if header.recipient_ids[0] == *a.public_key().key_id() {
        &a
    } else {
        &b
    };
    assert!(
        cipher
            .decrypt_blob(first.private_key(), &other_wrap_tampered)
            .is_err()
    );
}

fn assert_invalid_recipient_sets(cipher: &V2Cipher, a: &RecipientKeyPair, c: &RecipientKeyPair) {
    assert!(cipher.encrypt_blob(&[], b"x").is_err());
    assert!(
        cipher
            .encrypt_blob(&[a.public_key().clone(), a.public_key().clone()], b"x")
            .is_err()
    );
    assert!(
        cipher
            .encrypt_blob(&[a.public_key().clone(), c.public_key().clone()], b"x")
            .is_err()
    );
    assert!(
        cipher
            .encrypt_blob(&vec![a.public_key().clone(); 33], b"x")
            .is_err()
    );
}

#[path = "v2_security/records.rs"]
mod records;
