//! Tokio-based async implementations for FluxEncrypt operations.

use fluxencrypt::error::{FluxError, Result};
use fluxencrypt::keys::{PrivateKey, PublicKey};
use fluxencrypt::{Config, HybridCipher};
use std::path::Path;
use tokio::io::{AsyncRead, AsyncWrite};

/// Async version of the HybridCipher for non-blocking operations
#[derive(Debug)]
pub struct AsyncHybridCipher {
    cipher: HybridCipher,
}

/// Async file stream cipher for processing large files
#[derive(Debug)]
pub struct AsyncFileStreamCipher {
    cipher: AsyncHybridCipher,
}

/// Progress callback for async operations
pub type AsyncProgressCallback = Box<
    dyn Fn(u64, u64) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

impl AsyncHybridCipher {
    /// Create a new async hybrid cipher
    pub fn new(config: Config) -> Self {
        Self {
            cipher: HybridCipher::new(config),
        }
    }

    /// Encrypt data asynchronously
    ///
    /// This method uses `tokio::task::spawn_blocking` to run the CPU-intensive
    /// encryption operation on a thread pool, preventing blocking of the async runtime.
    ///
    /// # Arguments
    /// * `public_key` - The RSA public key to encrypt with
    /// * `plaintext` - The data to encrypt
    ///
    /// # Returns
    /// The encrypted data as a byte vector
    pub async fn encrypt_async(&self, public_key: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>> {
        let public_key = public_key.clone();
        let plaintext = plaintext.to_vec();
        let cipher = self.cipher.clone();

        tokio::task::spawn_blocking(move || cipher.encrypt(&public_key, &plaintext))
            .await
            .map_err(|e| FluxError::other(e.into()))?
    }

    /// Decrypt data asynchronously
    ///
    /// This method uses `tokio::task::spawn_blocking` to run the CPU-intensive
    /// decryption operation on a thread pool, preventing blocking of the async runtime.
    ///
    /// # Arguments
    /// * `private_key` - The RSA private key to decrypt with
    /// * `ciphertext` - The encrypted data
    ///
    /// # Returns
    /// The decrypted data as a byte vector
    pub async fn decrypt_async(
        &self,
        private_key: &PrivateKey,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let private_key = private_key.clone();
        let ciphertext = ciphertext.to_vec();
        let cipher = self.cipher.clone();

        tokio::task::spawn_blocking(move || cipher.decrypt(&private_key, &ciphertext))
            .await
            .map_err(|e| FluxError::other(e.into()))?
    }

    /// Encrypt data from an async reader and write to an async writer
    ///
    /// # Arguments
    /// * `public_key` - The RSA public key to encrypt with
    /// * `reader` - The async reader to read plaintext from
    /// * `writer` - The async writer to write ciphertext to
    /// * `progress` - Optional progress callback
    ///
    /// # Returns
    /// The number of bytes processed
    pub async fn encrypt_stream_async<R, W>(
        &self,
        public_key: &PublicKey,
        mut reader: R,
        mut writer: W,
        progress: Option<AsyncProgressCallback>,
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        use tokio::io::AsyncWriteExt;

        let mut stream_state = StreamState::new(self.cipher.config().stream_chunk_size);

        while let Some(chunk) = read_next_chunk(&mut reader, &mut stream_state).await? {
            let encrypted_chunk = encrypt_chunk_blocking(public_key, &chunk, self).await?;
            let encrypted_length = u32::try_from(encrypted_chunk.len()).map_err(|_| {
                FluxError::invalid_input("Encrypted legacy chunk exceeds the framing limit")
            })?;
            writer.write_all(&encrypted_length.to_be_bytes()).await?;
            writer.write_all(&encrypted_chunk).await?;
            stream_state.add_processed(chunk.len() as u64);

            if let Some(ref callback) = progress {
                callback(stream_state.total_processed, stream_state.total_processed).await;
            }
        }

        writer.flush().await?;
        Ok(stream_state.total_processed)
    }

    /// Decrypt a current length-framed RSA stream from an async reader.
    ///
    /// For one-chunk ciphertext from the pre-framing async writer, use
    /// decrypt_legacy_unframed_stream_async explicitly.
    ///
    /// # Arguments
    /// * `private_key` - The RSA private key to decrypt with
    /// * `reader` - The async reader to read ciphertext from
    /// * `writer` - The async writer to write plaintext to
    /// * `progress` - Optional progress callback
    ///
    /// # Returns
    /// The number of bytes processed
    pub async fn decrypt_stream_async<R, W>(
        &self,
        private_key: &PrivateKey,
        mut reader: R,
        mut writer: W,
        progress: Option<AsyncProgressCallback>,
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut stream_state = StreamState::new(self.cipher.config().stream_chunk_size);
        let max_chunk_size = legacy_framed_limit(
            self.cipher.config().memory_limit_mb,
            private_key.key_size_bits(),
        )?;

        loop {
            let mut length_bytes = [0u8; 4];
            if reader.read(&mut length_bytes[..1]).await? == 0 {
                break;
            }
            reader.read_exact(&mut length_bytes[1..]).await?;
            let encrypted_length = u32::from_be_bytes(length_bytes) as usize;
            if encrypted_length == 0 || encrypted_length > max_chunk_size {
                return Err(FluxError::invalid_input(format!(
                    "Invalid encrypted chunk size: {encrypted_length} bytes (allowed range: 1..={max_chunk_size})"
                )));
            }
            let mut encrypted_chunk = Vec::with_capacity(encrypted_length);
            let bytes_read = (&mut reader)
                .take(encrypted_length as u64)
                .read_to_end(&mut encrypted_chunk)
                .await?;
            if bytes_read != encrypted_length {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            let decrypted_chunk =
                decrypt_chunk_blocking(private_key, encrypted_chunk, self).await?;

            writer.write_all(&decrypted_chunk).await?;
            stream_state.add_processed(encrypted_length as u64);

            if let Some(ref callback) = progress {
                callback(stream_state.total_processed, stream_state.total_processed).await;
            }
        }

        writer.flush().await?;
        Ok(stream_state.total_processed)
    }

    /// Decrypt one unframed RSA ciphertext written by the pre-framing async writer.
    ///
    /// The published v0.8.5 async writer emitted each encrypted
    /// chunk without a length prefix. Only single-chunk streams were reliably
    /// decryptable by the old reader. This explicit migration path buffers at
    /// most one configured chunk plus RSA/GCM overhead, authenticates it, and
    /// writes plaintext only after decryption succeeds. The reader must reach
    /// EOF. Restore the original writer's `stream_chunk_size` in `Config`
    /// when migrating a chunk larger than the 64 KiB default. The read remains
    /// bounded to at most 512 KiB of plaintext plus RSA/GCM overhead. Use
    /// decrypt_stream_async for current framed streams.
    pub async fn decrypt_legacy_unframed_stream_async<R, W>(
        &self,
        private_key: &PrivateKey,
        reader: R,
        mut writer: W,
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;

        let (plaintext, encrypted_len) = self
            .decrypt_legacy_unframed_chunk(private_key, reader)
            .await?;
        writer.write_all(&plaintext).await?;
        writer.flush().await?;
        Ok(encrypted_len)
    }

    async fn decrypt_legacy_unframed_chunk<R>(
        &self,
        private_key: &PrivateKey,
        reader: R,
    ) -> Result<(Vec<u8>, u64)>
    where
        R: AsyncRead + Unpin,
    {
        use tokio::io::AsyncReadExt;

        const MAX_LEGACY_CHUNK: usize = 512 * 1024;
        let maximum_plaintext = self.cipher.config().stream_chunk_size.min(MAX_LEGACY_CHUNK);
        let maximum_ciphertext = maximum_plaintext
            .checked_add(private_key.key_size_bits() / 8)
            .and_then(|size| size.checked_add(12 + 16))
            .ok_or_else(|| FluxError::config("Legacy async chunk size is too large"))?;
        let mut ciphertext = Vec::new();
        reader
            .take((maximum_ciphertext + 1) as u64)
            .read_to_end(&mut ciphertext)
            .await?;
        if ciphertext.len() > maximum_ciphertext {
            return Err(FluxError::invalid_input(
                "Legacy unframed async ciphertext exceeds one chunk",
            ));
        }
        let encrypted_len = ciphertext.len() as u64;
        let plaintext = self.decrypt_async(private_key, &ciphertext).await?;
        Ok((plaintext, encrypted_len))
    }

    /// Get the underlying sync cipher
    pub fn inner(&self) -> &HybridCipher {
        &self.cipher
    }
}

impl Default for AsyncHybridCipher {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl AsyncFileStreamCipher {
    /// Create a new async file stream cipher
    pub fn new(config: Config) -> Self {
        Self {
            cipher: AsyncHybridCipher::new(config),
        }
    }

    /// Encrypt a file asynchronously
    ///
    /// # Arguments
    /// * `input_path` - Path to the input file
    /// * `output_path` - Path to the output encrypted file
    /// * `public_key` - The public key to encrypt with
    /// * `progress` - Optional progress callback
    ///
    /// # Returns
    /// The number of bytes processed
    pub async fn encrypt_file_async<P: AsRef<Path>>(
        &self,
        input_path: P,
        output_path: P,
        public_key: &PublicKey,
        progress: Option<AsyncProgressCallback>,
    ) -> Result<u64> {
        let input_path = input_path.as_ref();
        let output_path = output_path.as_ref();

        // Open files asynchronously
        let input_file = tokio::fs::File::open(input_path).await.map_err(|e| {
            FluxError::invalid_input(format!(
                "Cannot open input file {}: {}",
                input_path.display(),
                e
            ))
        })?;

        // Create parent directory for output if needed
        if let Some(parent) = output_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let output_file = tokio::fs::File::create(output_path).await.map_err(|e| {
            FluxError::invalid_input(format!(
                "Cannot create output file {}: {}",
                output_path.display(),
                e
            ))
        })?;

        log::info!(
            "Async encrypting file: {} -> {}",
            input_path.display(),
            output_path.display()
        );

        // Encrypt the file
        let bytes_processed = self
            .cipher
            .encrypt_stream_async(public_key, input_file, output_file, progress)
            .await?;

        log::info!("Async file encryption completed: {} bytes", bytes_processed);
        Ok(bytes_processed)
    }

    /// Decrypt a file asynchronously
    ///
    /// # Arguments
    /// * `input_path` - Path to the encrypted input file
    /// * `output_path` - Path to the output decrypted file
    /// * `private_key` - The private key to decrypt with
    /// * `progress` - Optional progress callback
    ///
    /// # Returns
    /// The number of bytes processed
    pub async fn decrypt_file_async<P: AsRef<Path>>(
        &self,
        input_path: P,
        output_path: P,
        private_key: &PrivateKey,
        progress: Option<AsyncProgressCallback>,
    ) -> Result<u64> {
        let input_path = input_path.as_ref();
        let output_path = output_path.as_ref();

        // Open files asynchronously
        let input_file = tokio::fs::File::open(input_path).await.map_err(|e| {
            FluxError::invalid_input(format!(
                "Cannot open input file {}: {}",
                input_path.display(),
                e
            ))
        })?;

        // Create parent directory for output if needed
        if let Some(parent) = output_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }

        let output_file = tokio::fs::File::create(output_path).await.map_err(|e| {
            FluxError::invalid_input(format!(
                "Cannot create output file {}: {}",
                output_path.display(),
                e
            ))
        })?;

        log::info!(
            "Async decrypting file: {} -> {}",
            input_path.display(),
            output_path.display()
        );

        // Decrypt the file
        let bytes_processed = self
            .cipher
            .decrypt_stream_async(private_key, input_file, output_file, progress)
            .await?;

        log::info!("Async file decryption completed: {} bytes", bytes_processed);
        Ok(bytes_processed)
    }

    /// Migrate a one-chunk unframed async RSA file from the previous writer.
    ///
    /// The complete bounded ciphertext is authenticated before this method
    /// stages plaintext in a private sibling file. A successful write and sync
    /// replaces an existing destination or creates a new one with private
    /// permissions. Authentication and staging errors leave an existing
    /// destination unchanged. Restore the original writer's
    /// `stream_chunk_size` in `Config` for a chunk larger than the 64 KiB default;
    /// the one-chunk read remains bounded at 512 KiB plus RSA/GCM overhead.
    /// Current framed files use decrypt_file_async instead.
    pub async fn decrypt_legacy_unframed_file_async<P: AsRef<Path>>(
        &self,
        input_path: P,
        output_path: P,
        private_key: &PrivateKey,
    ) -> Result<u64> {
        use tokio::io::AsyncWriteExt;

        let source = tokio::fs::File::open(input_path.as_ref()).await?;
        let (plaintext, encrypted_len) = self
            .cipher
            .decrypt_legacy_unframed_chunk(private_key, source)
            .await?;
        let parent = output_path
            .as_ref()
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        tokio::fs::create_dir_all(parent).await?;
        let destination_path = fluxencrypt::publication_path(output_path.as_ref())?;
        let staging_parent = destination_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let temporary = fluxencrypt::secure_tempfile_in(staging_parent)?;
        let mut staged_file = tokio::fs::File::from_std(temporary.as_file().try_clone()?);
        staged_file.write_all(&plaintext).await?;
        staged_file.flush().await?;
        staged_file.sync_all().await?;
        drop(staged_file);
        temporary
            .persist(destination_path)
            .map_err(|error| FluxError::from(error.error))?;
        Ok(encrypted_len)
    }

    /// Get the underlying async cipher
    pub fn cipher(&self) -> &AsyncHybridCipher {
        &self.cipher
    }
}

impl Default for AsyncFileStreamCipher {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

/// Process multiple encryption operations concurrently
pub async fn encrypt_multiple_async(
    cipher: &AsyncHybridCipher,
    public_key: &PublicKey,
    data_chunks: Vec<Vec<u8>>,
    max_concurrent: Option<usize>,
) -> Result<Vec<Result<Vec<u8>>>> {
    use futures::stream::{FuturesUnordered, StreamExt};

    let max_concurrent = max_concurrent.unwrap_or(10);
    let mut futures = FuturesUnordered::new();
    let mut results = Vec::new();

    for chunk in data_chunks {
        if futures.len() >= max_concurrent
            && let Some(result) = futures.next().await
        {
            results.push(result);
        }

        // Clone chunk to avoid lifetime issues
        let chunk_owned = chunk.clone();
        let future = async move { cipher.encrypt_async(public_key, &chunk_owned).await };
        futures.push(future);
    }

    // Collect remaining results
    while let Some(result) = futures.next().await {
        results.push(result);
    }

    Ok(results)
}

/// Process multiple decryption operations concurrently
pub async fn decrypt_multiple_async(
    cipher: &AsyncHybridCipher,
    private_key: &PrivateKey,
    ciphertext_chunks: Vec<Vec<u8>>,
    max_concurrent: Option<usize>,
) -> Result<Vec<Result<Vec<u8>>>> {
    use futures::stream::{FuturesUnordered, StreamExt};

    let max_concurrent = max_concurrent.unwrap_or(10);
    let mut futures = FuturesUnordered::new();
    let mut results = Vec::new();

    for chunk in ciphertext_chunks {
        if futures.len() >= max_concurrent
            && let Some(result) = futures.next().await
        {
            results.push(result);
        }

        // Clone chunk to avoid lifetime issues
        let chunk_owned = chunk.clone();
        let future = async move { cipher.decrypt_async(private_key, &chunk_owned).await };
        futures.push(future);
    }

    // Collect remaining results
    while let Some(result) = futures.next().await {
        results.push(result);
    }

    Ok(results)
}

fn legacy_framed_limit(memory_limit_mb: usize, key_size_bits: usize) -> Result<usize> {
    const MAX_RSA_BLOB_PLAINTEXT: usize = 512 * 1024;
    const NONCE_AND_TAG_BYTES: usize = 12 + 16;
    let configured_limit = memory_limit_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| FluxError::config("Memory limit is too large"))?;
    let format_limit = MAX_RSA_BLOB_PLAINTEXT
        .checked_add(key_size_bits / 8)
        .and_then(|size| size.checked_add(NONCE_AND_TAG_BYTES))
        .ok_or_else(|| FluxError::config("Legacy RSA frame limit is too large"))?;
    Ok(configured_limit.min(format_limit))
}

/// State tracking for streaming operations
#[derive(Debug)]
struct StreamState {
    pub total_processed: u64,
    pub buffer: Vec<u8>,
}

impl StreamState {
    fn new(chunk_size: usize) -> Self {
        Self {
            total_processed: 0,
            buffer: vec![0u8; chunk_size],
        }
    }

    fn add_processed(&mut self, bytes: u64) {
        self.total_processed += bytes;
    }
}

/// Read the next chunk from an async reader
async fn read_next_chunk<R>(reader: &mut R, state: &mut StreamState) -> Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let bytes_read = reader.read(&mut state.buffer).await?;

    if bytes_read == 0 {
        return Ok(None);
    }

    Ok(Some(state.buffer[..bytes_read].to_vec()))
}

/// Encrypt a chunk using blocking task
async fn encrypt_chunk_blocking(
    public_key: &PublicKey,
    chunk: &[u8],
    cipher: &AsyncHybridCipher,
) -> Result<Vec<u8>> {
    let public_key_clone = public_key.clone();
    let chunk_clone = chunk.to_vec();
    let cipher_clone = cipher.cipher.clone();

    tokio::task::spawn_blocking(move || cipher_clone.encrypt(&public_key_clone, &chunk_clone))
        .await
        .map_err(|e| FluxError::other(e.into()))?
}

/// Decrypt a chunk using blocking task
async fn decrypt_chunk_blocking(
    private_key: &PrivateKey,
    chunk: Vec<u8>,
    cipher: &AsyncHybridCipher,
) -> Result<Vec<u8>> {
    let private_key_clone = private_key.clone();
    let cipher_clone = cipher.cipher.clone();

    tokio::task::spawn_blocking(move || cipher_clone.decrypt(&private_key_clone, &chunk))
        .await
        .map_err(|e| FluxError::other(e.into()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxencrypt::keys::KeyPair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_async_cipher_creation() {
        let cipher = AsyncHybridCipher::default();
        assert!(cipher.inner().config().validate().is_ok());
    }

    #[tokio::test]
    async fn test_async_file_cipher_creation() {
        let cipher = AsyncFileStreamCipher::default();
        assert!(cipher.cipher().inner().config().validate().is_ok());
    }

    #[test]
    fn framed_rsa_limit_uses_actual_modulus_size() {
        const MAX_PLAINTEXT: usize = 512 * 1024;
        assert_eq!(
            legacy_framed_limit(256, 2048).unwrap(),
            MAX_PLAINTEXT + 256 + 28
        );
        assert_eq!(
            legacy_framed_limit(256, 8192).unwrap(),
            MAX_PLAINTEXT + 1024 + 28
        );
    }

    #[tokio::test]
    async fn test_encrypt_decrypt_async_basic() {
        let keypair = KeyPair::generate(2048).unwrap();
        let cipher = AsyncHybridCipher::default();
        let plaintext = b"Hello, async world!";

        let ciphertext = cipher
            .encrypt_async(keypair.public_key(), plaintext)
            .await
            .unwrap();
        assert!(!ciphertext.is_empty());

        let decrypted = cipher
            .decrypt_async(keypair.private_key(), &ciphertext)
            .await
            .unwrap();
        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[tokio::test]
    async fn legacy_async_stream_interoperates_with_sync_framing() {
        let keypair = KeyPair::generate(2048).unwrap();
        let async_cipher = AsyncHybridCipher::default();
        let sync_cipher = fluxencrypt::stream::StreamCipher::default();
        let plaintext = b"A legacy RSA stream can cross read boundaries.";

        let mut sync_ciphertext = Vec::new();
        sync_cipher
            .encrypt_stream(
                keypair.public_key(),
                std::io::Cursor::new(plaintext),
                &mut sync_ciphertext,
                None,
            )
            .unwrap();
        let (mut input_writer, input_reader) = tokio::io::duplex(1024);
        input_writer.write_all(&sync_ciphertext).await.unwrap();
        drop(input_writer);
        let (output_writer, mut output_reader) = tokio::io::duplex(1024);
        async_cipher
            .decrypt_stream_async(keypair.private_key(), input_reader, output_writer, None)
            .await
            .unwrap();
        let mut recovered = Vec::new();
        output_reader.read_to_end(&mut recovered).await.unwrap();
        assert_eq!(recovered, plaintext);

        let (mut input_writer, input_reader) = tokio::io::duplex(1024);
        input_writer.write_all(plaintext).await.unwrap();
        drop(input_writer);
        let (output_writer, mut output_reader) = tokio::io::duplex(1024);
        async_cipher
            .encrypt_stream_async(keypair.public_key(), input_reader, output_writer, None)
            .await
            .unwrap();
        let mut async_ciphertext = Vec::new();
        output_reader
            .read_to_end(&mut async_ciphertext)
            .await
            .unwrap();
        let mut recovered = Vec::new();
        sync_cipher
            .decrypt_stream(
                keypair.private_key(),
                std::io::Cursor::new(async_ciphertext),
                &mut recovered,
                None,
            )
            .unwrap();
        assert_eq!(recovered, plaintext);
    }

    async fn published_unframed_fixture() -> (std::path::PathBuf, Vec<u8>, PrivateKey) {
        use fluxencrypt::keys::storage::KeyStorage;

        // A one-chunk async stream from v0.8.5 was exactly a HybridCipher blob.
        let fixture =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy_v085");
        let ciphertext = tokio::fs::read(fixture.join("ciphertext.bin"))
            .await
            .unwrap();
        let private = KeyStorage::with_encryption()
            .load_private_key(
                &fixture.join("private-encrypted.pem"),
                Some("fixture-only-password"),
            )
            .unwrap();
        (fixture, ciphertext, private)
    }

    #[tokio::test]
    async fn published_unframed_async_rsa_fixture_has_explicit_migration() {
        let (fixture, ciphertext, private) = published_unframed_fixture().await;
        let expected = b"FluxEncrypt v0.8.5 legacy RSA-4096 fixture";

        let (mut source, reader) = tokio::io::duplex(1024);
        source.write_all(&ciphertext).await.unwrap();
        drop(source);
        let (writer, mut output) = tokio::io::duplex(1024);
        let count = AsyncHybridCipher::default()
            .decrypt_legacy_unframed_stream_async(&private, reader, writer)
            .await
            .unwrap();
        let mut recovered = Vec::new();
        output.read_to_end(&mut recovered).await.unwrap();
        assert_eq!(count, ciphertext.len() as u64);
        assert_eq!(recovered, expected);

        let directory = tempfile::tempdir().unwrap();
        let output_path = directory.path().join("recovered.txt");
        let file_count = AsyncFileStreamCipher::default()
            .decrypt_legacy_unframed_file_async(
                &fixture.join("ciphertext.bin"),
                &output_path,
                &private,
            )
            .await
            .unwrap();
        assert_eq!(file_count, ciphertext.len() as u64);
        assert_eq!(tokio::fs::read(&output_path).await.unwrap(), expected);

        #[cfg(unix)]
        assert_legacy_file_replacement_stays_private(&fixture, &output_path, &private, expected)
            .await;

        let mut tampered = ciphertext.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let tampered_path = directory.path().join("tampered.bin");
        tokio::fs::write(&tampered_path, tampered).await.unwrap();
        tokio::fs::write(&output_path, b"existing").await.unwrap();
        assert!(
            AsyncFileStreamCipher::default()
                .decrypt_legacy_unframed_file_async(&tampered_path, &output_path, &private)
                .await
                .is_err()
        );
        assert_eq!(tokio::fs::read(&output_path).await.unwrap(), b"existing");
    }

    #[cfg(unix)]
    async fn assert_legacy_file_replacement_stays_private(
        fixture: &Path,
        output_path: &Path,
        private: &PrivateKey,
        expected: &[u8],
    ) {
        use std::os::unix::fs::PermissionsExt;

        let mode = tokio::fs::metadata(output_path)
            .await
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        // Replacing a formerly readable destination must not retain its
        // permissions after the authenticated plaintext is published.
        tokio::fs::set_permissions(output_path, std::fs::Permissions::from_mode(0o644))
            .await
            .unwrap();
        let ciphertext_path = fixture.join("ciphertext.bin");
        AsyncFileStreamCipher::default()
            .decrypt_legacy_unframed_file_async(ciphertext_path.as_path(), output_path, private)
            .await
            .unwrap();
        let mode = tokio::fs::metadata(output_path)
            .await
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(tokio::fs::read(output_path).await.unwrap(), expected);
    }

    #[tokio::test]
    async fn legacy_unframed_migration_stops_at_one_chunk() {
        let pair = KeyPair::generate(2048).unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            AsyncHybridCipher::default().decrypt_legacy_unframed_stream_async(
                pair.private_key(),
                tokio::io::repeat(0),
                tokio::io::sink(),
            ),
        )
        .await
        .expect("unbounded reader must stop at the one-chunk limit");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("exceeds one chunk")
        );
    }

    #[tokio::test]
    async fn framed_rsa_rejects_oversized_length_before_reading_body() {
        let pair = KeyPair::generate(2048).unwrap();
        let maximum = legacy_framed_limit(256, pair.private_key().key_size_bits()).unwrap();
        let length = u32::try_from(maximum + 1).unwrap().to_be_bytes();
        let error = AsyncHybridCipher::default()
            .decrypt_stream_async(pair.private_key(), &length[..], tokio::io::sink(), None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Invalid encrypted chunk size"));
    }

    #[tokio::test]
    async fn legacy_async_stream_rejects_partial_length_prefix() {
        let keypair = KeyPair::generate(2048).unwrap();
        let cipher = AsyncHybridCipher::default();
        let (mut input_writer, input_reader) = tokio::io::duplex(16);
        input_writer.write_all(&[0, 0]).await.unwrap();
        drop(input_writer);
        let (output_writer, _) = tokio::io::duplex(16);
        assert!(
            cipher
                .decrypt_stream_async(keypair.private_key(), input_reader, output_writer, None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn legacy_async_stream_rejects_partial_frame_body() {
        let keypair = KeyPair::generate(2048).unwrap();
        let mut input = Vec::from(8u32.to_be_bytes());
        input.extend_from_slice(&[1, 2, 3]);
        let result = AsyncHybridCipher::default()
            .decrypt_stream_async(
                keypair.private_key(),
                input.as_slice(),
                tokio::io::sink(),
                None,
            )
            .await;
        assert!(result.is_err());
    }
}
