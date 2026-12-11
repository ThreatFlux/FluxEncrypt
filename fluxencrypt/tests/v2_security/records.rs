use super::*;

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
                include_bytes!("../fixtures/legacy_v085/ciphertext.bin"),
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

#[cfg(windows)]
#[test]
fn long_windows_destinations_publish_encrypted_and_authenticated_files() {
    use std::os::windows::ffi::OsStrExt;

    let dir = tempdir().unwrap();
    let mut parent = dir.path().to_path_buf();
    for _ in 0..4 {
        parent.push("long-path-segment".repeat(5));
    }
    fs::create_dir_all(&parent).unwrap();
    let input = dir.path().join("plain.txt");
    let encrypted = parent.join("encrypted.fxe");
    let decrypted = parent.join("decrypted.txt");
    assert!(encrypted.as_os_str().encode_wide().count() > 260);
    fs::write(&input, b"long-path plaintext").unwrap();

    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let cipher = V2Cipher::default();
    cipher
        .encrypt_file(&[pair.public_key().clone()], &input, &encrypted)
        .unwrap();
    cipher
        .decrypt_file(pair.private_key(), &encrypted, &decrypted)
        .unwrap();
    assert_eq!(fs::read(&decrypted).unwrap(), b"long-path plaintext");
    let encrypted_before = fs::read(&encrypted).unwrap();
    assert!(
        cipher
            .encrypt_file(&[pair.public_key().clone()], &input, &encrypted)
            .is_err()
    );
    assert_eq!(fs::read(&encrypted).unwrap(), encrypted_before);
}
