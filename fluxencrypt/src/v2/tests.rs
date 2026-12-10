use super::*;

mod record_budget_regressions {
    use super::*;

    #[test]
    fn exact_boundary_record_seal_uses_reserved_capacity() {
        let chunk_size = ((1024 * 1024) - RECORD_TAG_BYTES) / 2;
        let plaintext = vec![0xa5; chunk_size];
        assert_eq!(plaintext.len() * 2 + RECORD_TAG_BYTES, 1024 * 1024);
        let mut ciphertext = record_ciphertext_buffer(&plaintext).unwrap();
        let capacity_before_seal = ciphertext.capacity();
        assert!(capacity_before_seal >= chunk_size + RECORD_TAG_BYTES);

        let key = body_key(&[0u8; 32]).unwrap();
        key.seal_in_place_append_tag(
            record_nonce(&[0u8; 16], 0),
            Aad::from(record_aad(
                &[0u8; 16],
                &[0u8; 32],
                DATA_RECORD,
                0,
                chunk_size as u32,
            )),
            &mut *ciphertext,
        )
        .unwrap();
        assert_eq!(ciphertext.len(), chunk_size + RECORD_TAG_BYTES);
        assert_eq!(
            ciphertext.capacity(),
            capacity_before_seal,
            "sealing must not reallocate while the input chunk remains live"
        );
    }
}

mod terminal_regressions {
    use super::*;

    fn malformed_terminal_ciphertext(
        pair: &RecipientKeyPair,
        index: usize,
        reported_count: u64,
        reported_total: u64,
    ) -> Vec<u8> {
        let file_id = [7u8 + index as u8; 16];
        let dek = [9u8 + index as u8; 32];
        let (mut ciphertext, header_hash) =
            build_header(&[pair.public_key().clone()], file_id, 64, &dek).unwrap();
        let key = body_key(&dek).unwrap();
        write_record(
            &key,
            &mut ciphertext,
            &file_id,
            &header_hash,
            DATA_RECORD,
            0,
            b"payload",
        )
        .unwrap();
        let mut terminal = [0u8; 16];
        terminal[..8].copy_from_slice(&reported_count.to_be_bytes());
        terminal[8..].copy_from_slice(&reported_total.to_be_bytes());
        write_record(
            &key,
            &mut ciphertext,
            &file_id,
            &header_hash,
            TERMINAL_RECORD,
            1,
            &terminal,
        )
        .unwrap();
        ciphertext
    }

    #[test]
    fn authenticated_terminal_rejects_inconsistent_count_or_total() {
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        let dir = tempfile::tempdir().unwrap();
        for (index, (reported_count, reported_total)) in
            [(0u64, 7u64), (1u64, 8u64)].into_iter().enumerate()
        {
            let ciphertext =
                malformed_terminal_ciphertext(&pair, index, reported_count, reported_total);
            let error = V2Cipher::default()
                .decrypt_stream(pair.private_key(), &ciphertext[..], Vec::new())
                .unwrap_err();
            assert!(matches!(
                error,
                FluxError::InvalidInput { message }
                    if message == "V2 terminal count or length mismatch"
            ));

            let source = dir.path().join(format!("source-{index}.fxe"));
            let destination = dir.path().join(format!("output-{index}"));
            std::fs::write(&source, &ciphertext).unwrap();
            assert!(
                V2Cipher::default()
                    .decrypt_file(pair.private_key(), &source, &destination)
                    .is_err()
            );
            assert!(!destination.exists());
        }
    }
}

mod staging_regressions {
    use super::*;

    #[cfg(windows)]
    use crate::secure_temp::tests::assert_file_acl;

    #[test]
    fn stage_file_preserves_existing_destination_and_cleans_up() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("output");
        std::fs::write(&destination, b"existing").unwrap();
        let cipher = V2Cipher::default();
        let mut ran = false;
        let result = cipher.stage_file(&destination, StagingKind::Ciphertext, |file| {
            ran = true;
            assert_eq!(file.metadata()?.len(), 0);
            file.write_all(b"replacement")?;
            Ok(11)
        });
        assert!(ran);
        assert!(matches!(result, Err(FluxError::IoError { .. })));
        assert_eq!(std::fs::read(&destination).unwrap(), b"existing");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);

        std::fs::remove_file(&destination).unwrap();
        assert_eq!(
            cipher
                .stage_file(&destination, StagingKind::Plaintext, |file| {
                    file.write_all(b"verified")?;
                    Ok(8)
                })
                .unwrap(),
            8
        );
        assert_eq!(std::fs::read(&destination).unwrap(), b"verified");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn decrypt_file_cleans_up_plaintext_when_terminal_validation_fails() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input");
        let destination = directory.path().join("output");
        let cipher = V2Cipher::default();
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        let encoded = cipher
            .encrypt_blob(&[pair.public_key().clone()], b"payload")
            .unwrap();
        let mut bad_tag = encoded.clone();
        *bad_tag.last_mut().unwrap() ^= 1;
        let mut trailing = encoded.clone();
        trailing.push(0);
        for invalid in [&encoded[..encoded.len() - 1], &bad_tag[..], &trailing[..]] {
            std::fs::write(&input, invalid).unwrap();
            assert!(
                cipher
                    .decrypt_file(pair.private_key(), &input, &destination)
                    .is_err()
            );
            assert!(!destination.exists());
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        }
    }

    #[cfg(windows)]
    #[test]
    fn stage_file_acl_excludes_inherited_users_read_before_plaintext() {
        let directory = inherited_users_directory();
        let destination = directory.path().join("output");
        let cipher = V2Cipher::default();
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        let encoded = cipher
            .encrypt_blob(&[pair.public_key().clone()], b"payload")
            .unwrap();
        assert_failed_plaintext_stage(&cipher, &pair, &encoded, &destination);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        assert_successful_plaintext_stage(&cipher, &pair, &encoded, &destination);
        assert_ciphertext_stage_public_acl(&cipher, &pair, directory.path());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 3);
    }

    #[cfg(windows)]
    fn inherited_users_directory() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(directory.path())
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)R"])
            .output()
            .unwrap();
        assert!(
            grant.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&grant.stderr)
        );
        // Prove the directory would expose an ordinary temp file to Users.
        let probe = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        assert_file_acl(probe.as_file(), false);
        probe.close().unwrap();
        directory
    }

    #[cfg(windows)]
    fn assert_failed_plaintext_stage(
        cipher: &V2Cipher,
        pair: &RecipientKeyPair,
        encoded: &[u8],
        destination: &Path,
    ) {
        let mut inspected = false;
        let result = cipher.stage_file(destination, StagingKind::Plaintext, |file| {
            assert_eq!(file.metadata()?.len(), 0);
            // This inspection runs before decrypt_stream can write a byte.
            assert_file_acl(file, true);
            inspected = true;
            let result = cipher.decrypt_stream(
                pair.private_key(),
                &encoded[..encoded.len() - 1],
                &mut *file,
            );
            assert!(result.is_err());
            assert_eq!(
                file.metadata()?.len(),
                7,
                "exercise cleanup after plaintext write"
            );
            result
        });
        assert!(inspected, "staging never reached the ACL inspection");
        assert!(result.is_err());
        assert!(!destination.exists());
    }

    #[cfg(windows)]
    fn assert_successful_plaintext_stage(
        cipher: &V2Cipher,
        pair: &RecipientKeyPair,
        encoded: &[u8],
        destination: &Path,
    ) {
        assert_eq!(
            cipher
                .stage_file(destination, StagingKind::Plaintext, |file| {
                    assert_eq!(file.metadata()?.len(), 0);
                    assert_file_acl(file, true);
                    cipher.decrypt_stream(pair.private_key(), encoded, file)
                })
                .unwrap(),
            7
        );
        assert_eq!(std::fs::read(destination).unwrap(), b"payload");
        assert_file_acl(&File::open(destination).unwrap(), true);
    }

    #[cfg(windows)]
    fn assert_ciphertext_stage_public_acl(
        cipher: &V2Cipher,
        pair: &RecipientKeyPair,
        directory: &Path,
    ) {
        let ciphertext_input = directory.join("source");
        let ciphertext_destination = directory.join("ciphertext");
        std::fs::write(&ciphertext_input, b"public ciphertext").unwrap();
        assert_eq!(
            cipher
                .encrypt_file(
                    &[pair.public_key().clone()],
                    &ciphertext_input,
                    &ciphertext_destination,
                )
                .unwrap(),
            17
        );
        assert_file_acl(&File::open(&ciphertext_destination).unwrap(), false);
    }
}

mod io_regressions {
    use std::io::BufWriter;

    use super::*;

    struct RejectingWriter;

    impl Write for RejectingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "rejected output"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FaultReader<'a> {
        bytes: &'a [u8],
        position: usize,
        fail_at: usize,
        kind: io::ErrorKind,
        failed: bool,
    }

    impl<'a> FaultReader<'a> {
        fn new(bytes: &'a [u8], fail_at: usize, kind: io::ErrorKind) -> Self {
            Self {
                bytes,
                position: 0,
                fail_at,
                kind,
                failed: false,
            }
        }
    }

    impl Read for FaultReader<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.failed && self.position == self.fail_at {
                self.failed = true;
                return Err(io::Error::new(self.kind, "injected read failure"));
            }
            let end = if self.failed {
                self.bytes.len()
            } else {
                self.fail_at
            };
            let n = buffer.len().min(end - self.position);
            buffer[..n].copy_from_slice(&self.bytes[self.position..self.position + n]);
            self.position += n;
            Ok(n)
        }
    }

    fn fixture() -> (V2Cipher, RecipientKeyPair, Vec<u8>) {
        let cipher = V2Cipher::default();
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        let encoded = cipher
            .encrypt_blob(&[pair.public_key().clone()], b"payload")
            .unwrap();
        (cipher, pair, encoded)
    }

    fn read_exact_sites(encoded: &[u8]) -> [(usize, &'static str); 6] {
        let header = V2Header::inspect(encoded).unwrap().header_len;
        let terminal = header + 13 + b"payload".len() + RECORD_TAG_BYTES;
        [
            (0, "Truncated V2 header prefix"),
            (8, "Truncated V2 header"),
            (header, "V2 terminal record missing or truncated"),
            (header + 13, "Truncated V2 record"),
            (terminal, "V2 terminal record missing or truncated"),
            (terminal + 13, "Truncated V2 record"),
        ]
    }

    #[test]
    fn encrypt_stream_reports_buffered_sink_failure() {
        let (_, pair, _) = fixture();
        let mut output = BufWriter::with_capacity(4096, RejectingWriter);
        let error = V2Cipher::default()
            .encrypt_stream(&[pair.public_key().clone()], &b"payload"[..], &mut output)
            .unwrap_err();
        assert!(
            matches!(error, FluxError::IoError { source } if source.kind() == io::ErrorKind::BrokenPipe)
        );
    }

    #[test]
    fn decrypt_stream_reports_buffered_sink_failure() {
        let (cipher, pair, encoded) = fixture();
        let mut output = BufWriter::with_capacity(4096, RejectingWriter);
        let error = cipher
            .decrypt_stream(pair.private_key(), &encoded[..], &mut output)
            .unwrap_err();
        assert!(
            matches!(error, FluxError::IoError { source } if source.kind() == io::ErrorKind::BrokenPipe)
        );
    }

    #[test]
    fn encrypt_stream_retries_interrupted_reads() {
        let (cipher, pair, _) = fixture();
        for offset in [0, 3, b"payload".len()] {
            let mut input = FaultReader::new(b"payload", offset, io::ErrorKind::Interrupted);
            let mut output = Vec::new();
            assert_eq!(
                cipher
                    .encrypt_stream(&[pair.public_key().clone()], &mut input, &mut output)
                    .unwrap(),
                7
            );
            assert!(input.failed);
            assert_eq!(
                cipher.decrypt_blob(pair.private_key(), &output).unwrap(),
                b"payload"
            );
        }
    }

    #[test]
    fn decrypt_stream_retries_interrupted_reads_including_terminal_eof() {
        let (cipher, pair, encoded) = fixture();
        for offset in read_exact_sites(&encoded)
            .map(|(offset, _)| offset)
            .into_iter()
            .chain([encoded.len()])
        {
            let mut input = FaultReader::new(&encoded, offset, io::ErrorKind::Interrupted);
            let mut output = Vec::new();
            assert_eq!(
                cipher
                    .decrypt_stream(pair.private_key(), &mut input, &mut output)
                    .unwrap(),
                7
            );
            assert!(input.failed);
            assert_eq!(output, b"payload");
        }
    }

    #[test]
    fn decrypt_stream_preserves_non_eof_read_errors() {
        let (cipher, pair, encoded) = fixture();
        let mut failures = Vec::new();
        for (start, diagnostic) in read_exact_sites(&encoded)
            .into_iter()
            .chain([(encoded.len(), "terminal EOF")])
        {
            for offset in start..=start + usize::from(start < encoded.len()) {
                let mut input = FaultReader::new(&encoded, offset, io::ErrorKind::PermissionDenied);
                let error = cipher
                    .decrypt_stream(pair.private_key(), &mut input, Vec::new())
                    .unwrap_err();
                if !matches!(&error, FluxError::IoError { source } if source.kind() == io::ErrorKind::PermissionDenied && source.to_string() == "injected read failure")
                {
                    failures.push(format!("{diagnostic} at {offset}: {error:?}"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn decrypt_stream_keeps_truncation_diagnostics() {
        let (cipher, pair, encoded) = fixture();
        for (start, diagnostic) in read_exact_sites(&encoded) {
            for offset in [start, start + 1] {
                let error = cipher
                    .decrypt_stream(pair.private_key(), &encoded[..offset], Vec::new())
                    .unwrap_err();
                assert!(
                    matches!(error, FluxError::InvalidInput { message } if message == diagnostic)
                );
            }
        }
    }

    #[test]
    fn streams_validate_input_before_flushing() {
        let (cipher, pair, encoded) = fixture();
        let input = FaultReader::new(b"payload", 3, io::ErrorKind::PermissionDenied);
        let mut output = BufWriter::with_capacity(4096, RejectingWriter);
        let error = cipher
            .encrypt_stream(&[pair.public_key().clone()], input, &mut output)
            .unwrap_err();
        assert!(
            matches!(error, FluxError::IoError { source } if source.kind() == io::ErrorKind::PermissionDenied)
        );
        let mut bad_tag = encoded.clone();
        *bad_tag.last_mut().unwrap() ^= 1;
        let mut trailing = encoded.clone();
        trailing.push(0);
        for input in [&encoded[..encoded.len() - 1], &bad_tag[..], &trailing[..]] {
            let mut output = BufWriter::with_capacity(4096, RejectingWriter);
            let error = cipher
                .decrypt_stream(pair.private_key(), input, &mut output)
                .unwrap_err();
            assert!(matches!(
                error,
                FluxError::InvalidInput { .. } | FluxError::CryptoError { .. }
            ));
            assert_eq!(output.buffer(), b"payload");
        }
    }
}

#[test]
fn all_registered_suites_encrypt_and_authenticate_a_complete_blob() {
    for suite in [
        RecipientSuite::HybridP256MlKem768,
        RecipientSuite::HybridP384MlKem1024,
        RecipientSuite::P256,
        RecipientSuite::P384,
        RecipientSuite::MlKem512,
        RecipientSuite::MlKem768,
        RecipientSuite::MlKem1024,
    ] {
        let pair = RecipientKeyPair::generate(suite).unwrap();
        let plaintext = b"all suites need a complete authenticated terminal record";
        let ciphertext = V2Cipher::default()
            .encrypt_blob(&[pair.public_key().clone()], plaintext)
            .unwrap();
        assert_eq!(V2Header::inspect(&ciphertext).unwrap().suite, suite);
        assert_eq!(
            V2Cipher::default()
                .decrypt_blob(pair.private_key(), &ciphertext)
                .unwrap(),
            plaintext
        );
        assert!(
            V2Cipher::default()
                .decrypt_blob(pair.private_key(), &ciphertext[..ciphertext.len() - 1])
                .is_err()
        );
    }
}
