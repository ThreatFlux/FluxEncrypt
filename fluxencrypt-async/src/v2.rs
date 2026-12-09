//! Async entry points for the versioned recipient envelope.
//!
//! These methods reuse the synchronous v2 implementation for cryptography and
//! framing. CPU work runs on Tokio's blocking pool. Stream I/O is bridged to
//! the same bounded parser so transport read boundaries cannot change records.

use fluxencrypt::Config;
use fluxencrypt::error::{FluxError, Result};
use fluxencrypt::v2::{
    MAX_BLOB_BYTES, MAX_BLOB_CIPHERTEXT_BYTES, RecipientKeyPair, RecipientPrivateKey,
    RecipientPublicKey, RecipientSuite, V2Cipher,
};
use std::io::Write;
use std::path::Path;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::io::SyncIoBridge;

/// Async facade for v2 blob, stream, and file encryption.
#[derive(Debug, Clone)]
pub struct AsyncV2Cipher {
    config: Config,
}

impl AsyncV2Cipher {
    /// Construct the facade with the same configuration used by [`V2Cipher`].
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    /// Return the configuration used for each v2 operation.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Generate a typed recipient key pair without blocking the async runtime.
    pub async fn generate_keypair_async(suite: RecipientSuite) -> Result<RecipientKeyPair> {
        tokio::task::spawn_blocking(move || RecipientKeyPair::generate(suite))
            .await
            .map_err(|error| FluxError::other(error.into()))?
    }

    /// Encrypt one bounded blob for one or more recipients.
    pub async fn encrypt_blob_async(
        &self,
        recipients: &[RecipientPublicKey],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_BLOB_BYTES {
            return Err(FluxError::invalid_input("V2 blob exceeds 512 KiB"));
        }
        let recipients = recipients.to_vec();
        let plaintext = plaintext.to_vec();
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || {
            V2Cipher::new(config).encrypt_blob(&recipients, &plaintext)
        })
        .await
        .map_err(|error| FluxError::other(error.into()))?
    }

    /// Decrypt and authenticate a complete v2 blob before returning plaintext.
    pub async fn decrypt_blob_async(
        &self,
        recipient: &RecipientPrivateKey,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        if ciphertext.len() > MAX_BLOB_CIPHERTEXT_BYTES {
            return Err(FluxError::invalid_input("V2 blob ciphertext exceeds limit"));
        }
        let recipient = recipient.clone();
        let ciphertext = ciphertext.to_vec();
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || {
            V2Cipher::new(config).decrypt_blob(&recipient, &ciphertext)
        })
        .await
        .map_err(|error| FluxError::other(error.into()))?
    }

    /// Encrypt an async stream with one v2 envelope and authenticated records.
    ///
    /// The reader and writer are owned by the operation. They must be `Send`
    /// because the shared framing implementation runs on a blocking thread.
    pub async fn encrypt_stream_async<R, W>(
        &self,
        recipients: &[RecipientPublicKey],
        reader: R,
        writer: W,
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let recipients = recipients.to_vec();
        let config = self.config.clone();
        let reader = SyncIoBridge::new(reader);
        let mut writer = SyncIoBridge::new(writer);
        tokio::task::spawn_blocking(move || -> Result<u64> {
            let count = V2Cipher::new(config).encrypt_stream(&recipients, reader, &mut writer)?;
            writer.flush()?;
            writer.shutdown()?;
            Ok(count)
        })
        .await
        .map_err(|error| FluxError::other(error.into()))?
    }

    /// Decrypt an async v2 stream using the shared authenticated record parser.
    ///
    /// Authenticated records may be delivered before the terminal record is
    /// reached. A successful return proves that the complete stream was
    /// authenticated; an error means consumers must discard provisional output.
    pub async fn decrypt_stream_async<R, W>(
        &self,
        recipient: &RecipientPrivateKey,
        reader: R,
        writer: W,
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let recipient = recipient.clone();
        let config = self.config.clone();
        let reader = SyncIoBridge::new(reader);
        let mut writer = SyncIoBridge::new(writer);
        tokio::task::spawn_blocking(move || -> Result<u64> {
            let count = V2Cipher::new(config).decrypt_stream(&recipient, reader, &mut writer)?;
            writer.flush()?;
            writer.shutdown()?;
            Ok(count)
        })
        .await
        .map_err(|error| FluxError::other(error.into()))?
    }

    /// Encrypt a file with the v2 format on the blocking pool.
    pub async fn encrypt_file_async<P: AsRef<Path>>(
        &self,
        recipients: &[RecipientPublicKey],
        input_path: P,
        output_path: P,
    ) -> Result<u64> {
        let recipients = recipients.to_vec();
        let input_path = input_path.as_ref().to_path_buf();
        let output_path = output_path.as_ref().to_path_buf();
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || {
            V2Cipher::new(config).encrypt_file(&recipients, input_path, output_path)
        })
        .await
        .map_err(|error| FluxError::other(error.into()))?
    }

    /// Decrypt a file and publish it only after whole-file authentication.
    ///
    /// The shared v2 file implementation stages plaintext and preserves an
    /// existing destination when authentication fails.
    pub async fn decrypt_file_async<P: AsRef<Path>>(
        &self,
        recipient: &RecipientPrivateKey,
        input_path: P,
        output_path: P,
    ) -> Result<u64> {
        let recipient = recipient.clone();
        let input_path = input_path.as_ref().to_path_buf();
        let output_path = output_path.as_ref().to_path_buf();
        let config = self.config.clone();
        tokio::task::spawn_blocking(move || {
            V2Cipher::new(config).decrypt_file(&recipient, input_path, output_path)
        })
        .await
        .map_err(|error| FluxError::other(error.into()))?
    }
}

impl Default for AsyncV2Cipher {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};

    async fn pump_fragments(
        mut writer: DuplexStream,
        input: Vec<u8>,
        fragment_size: usize,
    ) -> std::io::Result<()> {
        for fragment in input.chunks(fragment_size) {
            writer.write_all(fragment).await?;
        }
        writer.shutdown().await
    }

    async fn collect(mut reader: DuplexStream) -> std::io::Result<Vec<u8>> {
        let mut output = Vec::new();
        reader.read_to_end(&mut output).await?;
        Ok(output)
    }

    struct FragmentedReader {
        bytes: Vec<u8>,
        offset: usize,
        maximum_read: usize,
    }

    impl FragmentedReader {
        fn new(bytes: Vec<u8>, maximum_read: usize) -> Self {
            assert!(maximum_read > 0);
            Self {
                bytes,
                offset: 0,
                maximum_read,
            }
        }
    }

    impl AsyncRead for FragmentedReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let length = (this.bytes.len() - this.offset)
                .min(this.maximum_read)
                .min(buf.remaining());
            buf.put_slice(&this.bytes[this.offset..this.offset + length]);
            this.offset += length;
            Poll::Ready(Ok(()))
        }
    }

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
                    cipher.decrypt_stream_async(
                        keypair.private_key(),
                        encrypted_reader,
                        plain_writer,
                    ),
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
}
