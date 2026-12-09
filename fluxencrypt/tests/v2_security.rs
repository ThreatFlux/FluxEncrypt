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

struct Fragmented<R>(R);

impl<R: Read> Read for Fragmented<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let limit = buffer.len().min(3);
        self.0.read(&mut buffer[..limit])
    }
}

impl<W: Write> Write for Fragmented<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.write(&buffer[..buffer.len().min(3)])
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[test]
fn fragmented_readers_and_writers_preserve_the_stream() {
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let plaintext = (0..1024).map(|x| (x % 251) as u8).collect::<Vec<_>>();
    let cipher = V2Cipher::default();
    let mut encoded = Vec::new();
    cipher
        .encrypt_stream(
            &[pair.public_key().clone()],
            Fragmented(Cursor::new(&plaintext)),
            Fragmented(&mut encoded),
        )
        .unwrap();
    let mut decoded = Vec::new();
    cipher
        .decrypt_stream(
            pair.private_key(),
            Fragmented(Cursor::new(&encoded)),
            Fragmented(&mut decoded),
        )
        .unwrap();
    assert_eq!(decoded, plaintext);
}

#[test]
fn new_segments_have_fresh_ids_and_ordered_authenticated_records() {
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let plaintext = vec![0x63u8; 150 * 1024];
    let mut first = Vec::new();
    let mut second = Vec::new();
    V2Cipher::default()
        .encrypt_stream(
            &[pair.public_key().clone()],
            Cursor::new(&plaintext),
            &mut first,
        )
        .unwrap();
    V2Cipher::default()
        .encrypt_stream(
            &[pair.public_key().clone()],
            Cursor::new(&plaintext),
            &mut second,
        )
        .unwrap();
    let first_header = V2Header::inspect(&first).unwrap();
    let second_header = V2Header::inspect(&second).unwrap();
    assert_ne!(first_header.file_id, second_header.file_id);
    assert_ne!(first, second);

    let records = frames(&first);
    assert_eq!(records.len(), 4);
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record.index, index as u64);
        assert_eq!(record.kind, u8::from(index == records.len() - 1));
        if record.kind == 0 {
            assert!(record.plain_len > 0);
            assert!(record.plain_len <= first_header.chunk_size as usize);
        } else {
            assert_eq!(record.plain_len, 16);
        }
    }
    assert_eq!(
        decrypt_stream(&V2Cipher::default(), &pair, &first).unwrap(),
        plaintext
    );
}

#[test]
fn header_and_record_tampering_cannot_be_decrypted() {
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let cipher = V2Cipher::default();
    let plaintext = vec![0x55u8; 150 * 1024];
    let encoded = cipher
        .encrypt_blob(&[pair.public_key().clone()], &plaintext)
        .unwrap();
    let records = frames(&encoded);
    assert_eq!(records.len(), 4);
    let mut changes = Vec::new();

    for offset in [0, 8, 9, 11, 27, 32, 64] {
        let mut changed = encoded.clone();
        changed[offset] ^= 1;
        changes.push(changed);
    }
    let mut changed = encoded.clone();
    changed[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
    changes.push(changed);
    let mut changed = encoded.clone();
    changed[records[0].start + 1] ^= 1; // record index
    changes.push(changed);
    let mut changed = encoded.clone();
    changed[records[0].start + 9..records[0].start + 13].copy_from_slice(&u32::MAX.to_be_bytes()); // oversized record before allocation
    changes.push(changed);
    let mut changed = encoded.clone();
    changed[records[0].start + 13] ^= 1; // body ciphertext
    changes.push(changed);
    let mut changed = encoded.clone();
    changed[records[0].end - 1] ^= 1; // body tag
    changes.push(changed);
    let mut changed = encoded.clone();
    changed[records[3].end - 1] ^= 1; // terminal tag
    changes.push(changed);
    let mut changed = encoded.clone();
    changed.extend_from_slice(b"appended bytes");
    changes.push(changed);

    for changed in changes {
        assert!(decrypt_stream(&cipher, &pair, &changed).is_err());
    }
}

#[test]
fn record_reorder_duplicate_omission_and_truncation_are_errors() {
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let cipher = V2Cipher::default();
    let plaintext = vec![0x55u8; 150 * 1024];
    let encoded = cipher
        .encrypt_blob(&[pair.public_key().clone()], &plaintext)
        .unwrap();
    let records = frames(&encoded);
    let header = &encoded[..records[0].start];
    let first = &encoded[records[0].start..records[0].end];
    let second = &encoded[records[1].start..records[1].end];
    let rest = &encoded[records[2].start..];

    let reordered = [header, second, first, rest].concat();
    let duplicated = [header, first, first, second, rest].concat();
    let omitted = [header, second, rest].concat();
    for malformed in [reordered, duplicated, omitted] {
        assert!(decrypt_stream(&cipher, &pair, &malformed).is_err());
    }

    for cut in [
        0,
        1,
        4,
        7,
        records[0].start - 1,
        records[0].start,
        records[1].start,
        records[3].start,
        encoded.len() - 1,
    ] {
        assert!(
            decrypt_stream(&cipher, &pair, &encoded[..cut]).is_err(),
            "cut={cut}"
        );
    }
    let mut partial_trailing_frame = encoded[..records[3].start].to_vec();
    partial_trailing_frame.extend_from_slice(&encoded[records[3].start..records[3].start + 3]);
    assert!(decrypt_stream(&cipher, &pair, &partial_trailing_frame).is_err());
}

#[test]
fn wrong_key_wrong_format_and_blob_limit_fail_closed() {
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let other = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let cipher = V2Cipher::default();
    let encoded = cipher
        .encrypt_blob(&[pair.public_key().clone()], b"recipient mismatch")
        .unwrap();
    assert!(cipher.decrypt_blob(other.private_key(), &encoded).is_err());
    assert!(
        cipher
            .decrypt_blob(
                pair.private_key(),
                include_bytes!("fixtures/legacy_v085/ciphertext.bin"),
            )
            .is_err()
    );
    assert!(
        cipher
            .encrypt_blob(&[pair.public_key().clone()], &vec![0u8; 512 * 1024 + 1])
            .is_err()
    );

    let oversized = vec![0x42u8; 512 * 1024 + 1];
    let mut stream_ciphertext = Vec::new();
    cipher
        .encrypt_stream(
            &[pair.public_key().clone()],
            Cursor::new(&oversized),
            &mut stream_ciphertext,
        )
        .unwrap();
    assert!(
        cipher
            .decrypt_blob(pair.private_key(), &stream_ciphertext)
            .is_err()
    );
}

#[test]
fn one_byte_records_can_roundtrip_a_bounded_blob() {
    let config = Config {
        stream_chunk_size: 1,
        ..Config::default()
    };
    let cipher = V2Cipher::new(config);
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let plaintext = vec![0x5au8; 32 * 1024];
    let encoded = cipher
        .encrypt_blob(&[pair.public_key().clone()], &plaintext)
        .unwrap();
    assert!(encoded.len() > 512 * 1024 + 256 * 1024 + 256);
    assert_eq!(
        cipher.decrypt_blob(pair.private_key(), &encoded).unwrap(),
        plaintext
    );
}

#[test]
fn unified_v2_api_rejects_authentication_failure_without_legacy_retry() {
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let api = Cryptum::with_defaults().unwrap();
    let mut encoded = api
        .encrypt_v2(&[pair.public_key().clone()], b"v2 no downgrade")
        .unwrap();
    assert_eq!(
        api.decrypt_v2(pair.private_key(), &encoded).unwrap(),
        b"v2 no downgrade"
    );
    *encoded.last_mut().unwrap() ^= 1; // authenticated terminal tag
    assert!(api.decrypt_v2(pair.private_key(), &encoded).is_err());
}

#[test]
fn failed_file_authentication_never_publishes_partial_plaintext() {
    let dir = tempdir().unwrap();
    let pair = RecipientKeyPair::generate(RecipientSuite::HybridP256MlKem768).unwrap();
    let cipher = V2Cipher::default();
    let plaintext = vec![0x7bu8; 150 * 1024];
    let input = dir.path().join("plain.bin");
    let encrypted = dir.path().join("encrypted.fxe");
    let malformed = dir.path().join("truncated.fxe");
    let output = dir.path().join("published.bin");
    fs::write(&input, &plaintext).unwrap();
    assert_eq!(
        cipher
            .encrypt_file(&[pair.public_key().clone()], &input, &encrypted)
            .unwrap(),
        plaintext.len() as u64
    );
    let encoded = fs::read(&encrypted).unwrap();
    let terminal_start = frames(&encoded).last().unwrap().start;
    fs::write(&malformed, &encoded[..terminal_start]).unwrap();

    assert!(
        cipher
            .decrypt_file(pair.private_key(), &malformed, &output)
            .is_err()
    );
    assert!(!output.exists());
    let names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 3, "failed staging must clean up its temp file");

    fs::write(&output, b"preexisting destination").unwrap();
    assert!(
        cipher
            .decrypt_file(pair.private_key(), &malformed, &output)
            .is_err()
    );
    assert_eq!(fs::read(&output).unwrap(), b"preexisting destination");
    let verified = dir.path().join("verified.bin");
    assert_eq!(
        cipher
            .decrypt_file(pair.private_key(), &encrypted, &verified)
            .unwrap(),
        plaintext.len() as u64
    );
    assert_eq!(fs::read(&verified).unwrap(), plaintext);
}
