use super::*;

#[tokio::test]
async fn async_v2_blob_roundtrip_and_tamper_rejection() {
    let keypair = AsyncV2Cipher::generate_keypair_async(RecipientSuite::default())
        .await
        .unwrap();
    let cipher = AsyncV2Cipher::default();
    let ciphertext = cipher
        .encrypt_blob_async(&[keypair.public_key().clone()], b"async v2 blob")
        .await
        .unwrap();
    assert_eq!(
        cipher
            .decrypt_blob_async(keypair.private_key(), &ciphertext)
            .await
            .unwrap(),
        b"async v2 blob"
    );
    let mut tampered = ciphertext;
    *tampered.last_mut().unwrap() ^= 1;
    assert!(
        cipher
            .decrypt_blob_async(keypair.private_key(), &tampered)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn async_v2_blob_rejects_oversized_input() {
    let cipher = AsyncV2Cipher::default();
    let plaintext = vec![0u8; MAX_BLOB_BYTES + 1];
    assert!(cipher.encrypt_blob_async(&[], &plaintext).await.is_err());
    let ciphertext = vec![0u8; MAX_BLOB_CIPHERTEXT_BYTES + 1];
    let pair = AsyncV2Cipher::generate_keypair_async(RecipientSuite::default())
        .await
        .unwrap();
    assert!(
        cipher
            .decrypt_blob_async(pair.private_key(), &ciphertext)
            .await
            .is_err()
    );
}

struct InterruptedReader {
    bytes: Vec<u8>,
    offset: usize,
    split_at: usize,
    interrupted: bool,
}

impl InterruptedReader {
    fn new(bytes: Vec<u8>, split_at: usize) -> Self {
        assert!(split_at > 0 && split_at < bytes.len());
        Self {
            bytes,
            offset: 0,
            split_at,
            interrupted: false,
        }
    }
}

impl AsyncRead for InterruptedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.interrupted && this.offset == this.split_at {
            this.interrupted = true;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        let end = if this.interrupted {
            this.bytes.len()
        } else {
            this.split_at
        };
        let length = (end - this.offset).min(buf.remaining());
        buf.put_slice(&this.bytes[this.offset..this.offset + length]);
        this.offset += length;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn async_v2_encrypt_retries_interrupted_read_without_truncating() {
    let keypair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let cipher = AsyncV2Cipher::default();
    let plaintext = b"prefix and suffix after an interrupted read".to_vec();
    let (encrypted_writer, mut encrypted_reader) = tokio::io::duplex(1_000_000);
    let count = tokio::time::timeout(
        Duration::from_secs(5),
        cipher.encrypt_stream_async(
            &[keypair.public_key().clone()],
            InterruptedReader::new(plaintext.clone(), 6),
            encrypted_writer,
        ),
    )
    .await
    .expect("interrupted read must not stall the input pump")
    .unwrap();
    assert_eq!(count, plaintext.len() as u64);

    let mut encrypted = Vec::new();
    encrypted_reader.read_to_end(&mut encrypted).await.unwrap();
    assert_eq!(
        V2Cipher::default()
            .decrypt_blob(keypair.private_key(), &encrypted)
            .unwrap(),
        plaintext
    );

    let (plaintext_writer, mut plaintext_reader) = tokio::io::duplex(1_000_000);
    let decrypted_count = tokio::time::timeout(
        Duration::from_secs(5),
        cipher.decrypt_stream_async(
            keypair.private_key(),
            InterruptedReader::new(encrypted, 7),
            plaintext_writer,
        ),
    )
    .await
    .expect("interrupted read must not stall decryption")
    .unwrap();
    assert_eq!(decrypted_count, plaintext.len() as u64);
    let mut recovered = Vec::new();
    plaintext_reader.read_to_end(&mut recovered).await.unwrap();
    assert_eq!(recovered, plaintext);
}

#[tokio::test]
async fn async_v2_stream_is_independent_of_read_boundaries() {
    let keypair = AsyncV2Cipher::generate_keypair_async(RecipientSuite::default())
        .await
        .unwrap();
    let cipher = AsyncV2Cipher::default();
    let plaintext = vec![0x5a; 70_000];
    let (encrypted_writer, mut encrypted_reader) = tokio::io::duplex(1_000_000);
    assert_eq!(
        cipher
            .encrypt_stream_async(
                &[keypair.public_key().clone()],
                FragmentedReader::new(plaintext.clone(), 8_191),
                encrypted_writer,
            )
            .await
            .unwrap(),
        plaintext.len() as u64
    );
    let mut encrypted = Vec::new();
    encrypted_reader.read_to_end(&mut encrypted).await.unwrap();

    let (plaintext_writer, mut plaintext_reader) = tokio::io::duplex(1_000_000);
    cipher
        .decrypt_stream_async(
            keypair.private_key(),
            FragmentedReader::new(encrypted, 7),
            plaintext_writer,
        )
        .await
        .unwrap();
    let mut recovered = Vec::new();
    plaintext_reader.read_to_end(&mut recovered).await.unwrap();
    assert_eq!(recovered, plaintext);
}

#[tokio::test]
async fn async_v2_stream_handles_backpressure_and_fragmented_transport() {
    let keypair = AsyncV2Cipher::generate_keypair_async(RecipientSuite::default())
        .await
        .unwrap();
    let config = Config::builder().stream_chunk_size(1_024).build().unwrap();
    let cipher = AsyncV2Cipher::new(config);
    let recipients = vec![keypair.public_key().clone()];
    let plaintext = vec![0xa5; 3_073];

    let (plain_writer, plain_reader) = tokio::io::duplex(17);
    let (encrypted_writer, encrypted_reader) = tokio::io::duplex(23);
    let (produced, encrypted_count, drained) =
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                pump_fragments(plain_writer, plaintext.clone(), 19),
                cipher.encrypt_stream_async(&recipients, plain_reader, encrypted_writer),
                collect(encrypted_reader),
            )
        })
        .await
        .expect("async encryption must drain under backpressure");
    produced.unwrap();
    assert_eq!(encrypted_count.unwrap(), plaintext.len() as u64);
    let encrypted = drained.unwrap();

    let (encrypted_writer, encrypted_reader) = tokio::io::duplex(11);
    let (plain_writer, plain_reader) = tokio::io::duplex(13);
    let (produced, decrypted_count, drained) =
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                pump_fragments(encrypted_writer, encrypted, 7),
                cipher.decrypt_stream_async(keypair.private_key(), encrypted_reader, plain_writer,),
                collect(plain_reader),
            )
        })
        .await
        .expect("async decryption must drain under backpressure");
    produced.unwrap();
    assert_eq!(decrypted_count.unwrap(), plaintext.len() as u64);
    assert_eq!(drained.unwrap(), plaintext);
}

#[tokio::test]
async fn async_v2_file_rejects_truncation_without_publishing_plaintext() {
    let keypair = AsyncV2Cipher::generate_keypair_async(RecipientSuite::default())
        .await
        .unwrap();
    let cipher = AsyncV2Cipher::default();
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("plain.txt");
    let encrypted = directory.path().join("sealed.bin");
    let output = directory.path().join("output.txt");
    tokio::fs::write(&input, vec![0x43; 70_000]).await.unwrap();
    cipher
        .encrypt_file_async(&[keypair.public_key().clone()], &input, &encrypted)
        .await
        .unwrap();
    let mut data = tokio::fs::read(&encrypted).await.unwrap();
    data.truncate(data.len() - 8);
    tokio::fs::write(&encrypted, data).await.unwrap();
    tokio::fs::write(&output, b"existing output").await.unwrap();
    assert!(
        cipher
            .decrypt_file_async(keypair.private_key(), &encrypted, &output)
            .await
            .is_err()
    );
    assert_eq!(tokio::fs::read(&output).await.unwrap(), b"existing output");
}

#[test]
fn stream_file_input_does_not_starve_blocking_pool() {
    let pair = RecipientKeyPair::generate(RecipientSuite::default()).unwrap();
    let plain = vec![0x51; 4096];
    let mut sealed = Vec::new();
    V2Cipher::default()
        .encrypt_stream(&[pair.public_key().clone()], &plain[..], &mut sealed)
        .unwrap();
    for decrypt in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("input");
        std::fs::write(&path, if decrypt { &sealed } else { &plain }).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            let file = tokio::fs::File::open(path).await.unwrap();
            let cipher = AsyncV2Cipher::default();
            tokio::time::timeout(Duration::from_secs(5), async {
                if decrypt {
                    cipher
                        .decrypt_stream_async(pair.private_key(), file, tokio::io::sink())
                        .await
                } else {
                    cipher
                        .encrypt_stream_async(&[pair.public_key().clone()], file, tokio::io::sink())
                        .await
                }
            })
            .await
        });
        runtime.shutdown_timeout(Duration::from_millis(100));
        assert!(
            result.is_ok(),
            "{} timed out with one blocking thread",
            if decrypt { "decrypt" } else { "encrypt" }
        );
        result.unwrap().unwrap();
    }
}
