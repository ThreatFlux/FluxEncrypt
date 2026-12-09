//! Async entry points for the versioned recipient envelope.
//!
//! These methods reuse the synchronous v2 implementation for cryptography and
//! framing. Stream I/O is pumped on the runtime while a bounded dedicated
//! worker runs the shared parser, independent of transport read boundaries.

use fluxencrypt::Config;
use fluxencrypt::error::{FluxError, Result};
use fluxencrypt::v2::{
    MAX_BLOB_BYTES, MAX_BLOB_CIPHERTEXT_BYTES, RecipientKeyPair, RecipientPrivateKey,
    RecipientPublicKey, RecipientSuite, V2Cipher,
};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, oneshot};

const STREAM_CHUNK: usize = 64 * 1024;
const STREAM_WORKERS: usize = 16;

fn stream_slots() -> &'static Arc<Semaphore> {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SLOTS.get_or_init(|| Arc::new(Semaphore::new(STREAM_WORKERS)))
}

struct ChannelReader {
    receiver: mpsc::Receiver<io::Result<Vec<u8>>>,
    current: std::io::Cursor<Vec<u8>>,
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let count = Read::read(&mut self.current, buf)?;
            if count != 0 {
                return Ok(count);
            }
            match self.receiver.blocking_recv() {
                Some(Ok(chunk)) => self.current = std::io::Cursor::new(chunk),
                Some(Err(error)) => return Err(error),
                None => return Ok(0),
            }
        }
    }
}

enum Output {
    Data(Vec<u8>),
    Flush(std::sync::mpsc::SyncSender<io::Result<()>>),
    Shutdown(std::sync::mpsc::SyncSender<io::Result<()>>),
}

struct ChannelWriter(mpsc::Sender<Output>);

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "stream pump closed")
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let count = buf.len().min(STREAM_CHUNK);
        if count == 0 {
            return Ok(0);
        }
        self.0
            .blocking_send(Output::Data(buf[..count].to_vec()))
            .map_err(|_| closed())?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.0
            .blocking_send(Output::Flush(tx))
            .map_err(|_| closed())?;
        rx.recv().map_err(|_| closed())?
    }
}

async fn run_stream<R, W, F>(reader: R, writer: W, operation: F) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnOnce(ChannelReader, &mut ChannelWriter) -> Result<u64> + Send + 'static,
{
    run_stream_with_slots(reader, writer, operation, stream_slots().clone()).await
}

async fn run_stream_with_slots<R, W, F>(
    mut reader: R,
    mut writer: W,
    operation: F,
    slots: Arc<Semaphore>,
) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnOnce(ChannelReader, &mut ChannelWriter) -> Result<u64> + Send + 'static,
{
    let permit = slots.try_acquire_owned().map_err(|error| {
        if matches!(error, tokio::sync::TryAcquireError::NoPermits) {
            FluxError::from(io::Error::new(
                io::ErrorKind::WouldBlock,
                "V2 async stream worker capacity exhausted; retry after an active stream completes",
            ))
        } else {
            FluxError::stream("V2 async stream worker admission closed")
        }
    })?;
    let (input_tx, input_rx) = mpsc::channel(2);
    let (output_tx, mut output_rx) = mpsc::channel(2);
    let (result_tx, result_rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("flux-v2-stream".into())
        .spawn(move || {
            let _permit = permit;
            let input = ChannelReader {
                receiver: input_rx,
                current: std::io::Cursor::new(Vec::new()),
            };
            let mut output = ChannelWriter(output_tx);
            let result = operation(input, &mut output).and_then(|count| {
                // The core stream already flushed; only shutdown needs an ack.
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                output
                    .0
                    .blocking_send(Output::Shutdown(tx))
                    .map_err(|_| closed())?;
                rx.recv().map_err(|_| closed())??;
                Ok(count)
            });
            drop(output);
            let _ = result_tx.send(result);
        })
        .map_err(|error| FluxError::other(error.into()))?;

    let input = async move {
        let mut scratch = vec![0; STREAM_CHUNK];
        loop {
            let count = tokio::select! {
                _ = input_tx.closed() => return Ok::<(), io::Error>(()),
                result = reader.read(&mut scratch) => match result {
                    Ok(count) => count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                    Err(error) => {
                        let _ = input_tx.send(Err(error)).await;
                        return Ok(());
                    }
                },
            };
            if count == 0 {
                return Ok(());
            }
            if input_tx.send(Ok(scratch[..count].to_vec())).await.is_err() {
                return Ok(());
            }
        }
    };
    let output = async move {
        while let Some(message) = output_rx.recv().await {
            match message {
                Output::Data(chunk) => writer.write_all(&chunk).await?,
                message @ (Output::Flush(_) | Output::Shutdown(_)) => {
                    let (ack, shutdown) = match message {
                        Output::Flush(ack) => (ack, false),
                        Output::Shutdown(ack) => (ack, true),
                        Output::Data(_) => unreachable!(),
                    };
                    let result = if shutdown {
                        writer.shutdown().await
                    } else {
                        writer.flush().await
                    };
                    match result {
                        Ok(()) => {
                            let _ = ack.send(Ok(()));
                        }
                        Err(error) => {
                            let copy = io::Error::new(error.kind(), error.to_string());
                            let _ = ack.send(Err(copy));
                            return Err(error);
                        }
                    }
                }
            }
        }
        Ok::<(), io::Error>(())
    };
    tokio::pin!(input, output);
    let worker = async {
        result_rx
            .await
            .map_err(|error| FluxError::other(error.into()))?
    };
    tokio::pin!(worker);
    let mut input_done = false;
    let mut output_done = false;
    let mut count = None;
    loop {
        if let (Some(value), true) = (count, output_done) {
            return Ok(value);
        }
        tokio::select! {
            result = &mut input, if !input_done => { result?; input_done = true; }
            result = &mut output, if !output_done => { result?; output_done = true; }
            result = &mut worker, if count.is_none() => { count = Some(result?); }
        }
    }
}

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
    /// for compatibility with the stream API. If all stream workers are busy,
    /// admission returns an I/O `WouldBlock` error so callers can retry.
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
        run_stream(reader, writer, move |reader, writer| {
            V2Cipher::new(config).encrypt_stream(&recipients, reader, writer)
        })
        .await
    }

    /// Decrypt an async v2 stream using the shared authenticated record parser.
    ///
    /// Authenticated records may be delivered before the terminal record is
    /// reached. A successful return proves that the complete stream was
    /// authenticated; an error means consumers must discard provisional output.
    /// If all stream workers are busy, admission returns an I/O `WouldBlock`
    /// error so callers can retry.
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
        run_stream(reader, writer, move |reader, writer| {
            V2Cipher::new(config).decrypt_stream(&recipient, reader, writer)
        })
        .await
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
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
                            .encrypt_stream_async(
                                &[pair.public_key().clone()],
                                file,
                                tokio::io::sink(),
                            )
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

    struct IdleReader {
        polled: Option<tokio::sync::oneshot::Sender<()>>,
        dropped: Option<tokio::sync::oneshot::Sender<()>>,
    }

    impl AsyncRead for IdleReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if let Some(signal) = self.polled.take() {
                let _ = signal.send(());
            }
            Poll::Pending
        }
    }

    impl Drop for IdleReader {
        fn drop(&mut self) {
            if let Some(signal) = self.dropped.take() {
                let _ = signal.send(());
            }
        }
    }

    #[test]
    fn cancelled_idle_stream_releases_reader_and_blocking_capacity() {
        let pair = RecipientKeyPair::generate(RecipientSuite::default()).unwrap();
        for decrypt in [false, true] {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(1)
                .build()
                .unwrap();
            let result = runtime.block_on(async {
                let (polled_tx, polled_rx) = tokio::sync::oneshot::channel();
                let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
                let reader = IdleReader {
                    polled: Some(polled_tx),
                    dropped: Some(dropped_tx),
                };
                let slots = Arc::new(Semaphore::new(1));
                let probe_slots = slots.clone();
                let future = async {
                    let config = Config::default();
                    if decrypt {
                        let private = pair.private_key().clone();
                        run_stream_with_slots(
                            reader,
                            tokio::io::sink(),
                            move |reader, writer| {
                                V2Cipher::new(config).decrypt_stream(&private, reader, writer)
                            },
                            slots,
                        )
                        .await
                    } else {
                        let recipients = [pair.public_key().clone()];
                        run_stream_with_slots(
                            reader,
                            tokio::io::sink(),
                            move |reader, writer| {
                                V2Cipher::new(config).encrypt_stream(&recipients, reader, writer)
                            },
                            slots,
                        )
                        .await
                    }
                };
                tokio::pin!(future);
                tokio::select! {
                    _ = &mut future => panic!("idle stream completed"),
                    result = tokio::time::timeout(Duration::from_secs(2), polled_rx) => result.unwrap().unwrap(),
                }
                (dropped_rx, probe_slots)
            });
            let released = runtime.block_on(async {
                let released = tokio::time::timeout(Duration::from_secs(5), result.0).await;
                let capacity = tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::task::spawn_blocking(|| ()),
                )
                .await;
                let permit =
                    tokio::time::timeout(Duration::from_secs(5), result.1.acquire_owned()).await;
                (released, capacity, permit)
            });
            runtime.shutdown_timeout(Duration::from_millis(100));
            assert!(
                matches!(released, (Ok(Ok(())), Ok(Ok(())), Ok(Ok(_)))),
                "{} retained idle reader after cancellation",
                if decrypt { "decrypt" } else { "encrypt" }
            );
        }
    }

    #[tokio::test]
    async fn connected_stream_rejects_full_worker_capacity_without_deadlock() {
        // One slot is the minimal equivalent of sixteen producers occupying all
        // sixteen global slots before their connected consumers can start.
        let slots = Arc::new(Semaphore::new(1));
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        let public = pair.public_key().clone();
        let (ciphertext_writer, ciphertext_reader) = tokio::io::duplex(1);
        let producer_slots = slots.clone();
        let producer = tokio::spawn(async move {
            run_stream_with_slots(
                tokio::io::empty(),
                ciphertext_writer,
                move |input, output| V2Cipher::default().encrypt_stream(&[public], input, output),
                producer_slots,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while slots.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("producer must acquire the only worker slot");

        let private = pair.private_key().clone();
        let consumer = tokio::time::timeout(
            Duration::from_secs(2),
            run_stream_with_slots(
                ciphertext_reader,
                tokio::io::sink(),
                move |input, output| V2Cipher::default().decrypt_stream(&private, input, output),
                slots,
            ),
        )
        .await;
        producer.abort();
        let _ = producer.await;
        let error = consumer
            .expect("connected consumer must not wait for a producer-held slot")
            .unwrap_err();
        assert!(
            matches!(error, FluxError::IoError { source } if source.kind() == io::ErrorKind::WouldBlock),
            "full worker capacity must return a retryable WouldBlock error"
        );
    }

    #[tokio::test]
    async fn short_transport_reads_enqueue_sized_chunks() {
        let input = vec![0xa5; 21];
        let count = run_stream_with_slots(
            FragmentedReader::new(input, 7),
            tokio::io::sink(),
            |mut reader, _output| {
                let mut buffer = [0u8; 7];
                let mut total = 0u64;
                loop {
                    let read = Read::read(&mut reader, &mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    let capacity = reader.current.get_ref().capacity();
                    if capacity > 64 {
                        return Err(FluxError::stream(format!(
                            "transport retained {capacity} bytes for a {read}-byte chunk"
                        )));
                    }
                    total += read as u64;
                }
                Ok(total)
            },
            Arc::new(Semaphore::new(1)),
        )
        .await
        .unwrap();
        assert_eq!(count, 21);
    }

    struct InterruptedStormReader {
        remaining: usize,
        started: Option<oneshot::Sender<()>>,
        peer_ran: Arc<AtomicBool>,
        observed_peer: Arc<AtomicBool>,
    }

    impl AsyncRead for InterruptedStormReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if let Some(started) = this.started.take() {
                let _ = started.send(());
            }
            if this.remaining > 0 {
                this.remaining -= 1;
                if this.peer_ran.load(Ordering::SeqCst) {
                    this.observed_peer.store(true, Ordering::SeqCst);
                }
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn repeated_interrupted_reads_yield_to_peer_task() {
        let (started_tx, started_rx) = oneshot::channel();
        let peer_ran = Arc::new(AtomicBool::new(false));
        let observed_peer = Arc::new(AtomicBool::new(false));
        let peer_marker = peer_ran.clone();
        let peer = tokio::spawn(async move {
            started_rx.await.unwrap();
            peer_marker.store(true, Ordering::SeqCst);
        });
        let reader = InterruptedStormReader {
            remaining: 10_000,
            started: Some(started_tx),
            peer_ran,
            observed_peer: observed_peer.clone(),
        };
        let count = tokio::time::timeout(
            Duration::from_secs(5),
            run_stream_with_slots(
                reader,
                tokio::io::sink(),
                |mut reader, _output| {
                    let mut drained = Vec::new();
                    Read::read_to_end(&mut reader, &mut drained)?;
                    Ok(drained.len() as u64)
                },
                Arc::new(Semaphore::new(1)),
            ),
        )
        .await
        .expect("interrupted reads must not stall the runtime")
        .unwrap();
        peer.await.unwrap();
        assert_eq!(count, 0);
        assert!(
            observed_peer.load(Ordering::SeqCst),
            "an always-ready Interrupted reader must yield to other tasks"
        );
    }

    struct FailSecondFlushWriter {
        flushes: Arc<AtomicUsize>,
        shutdowns: Arc<AtomicUsize>,
    }

    impl AsyncWrite for FailSecondFlushWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let count = self.flushes.fetch_add(1, Ordering::SeqCst) + 1;
            if count > 1 {
                Poll::Ready(Err(io::Error::other("second flush failed")))
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdowns.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn v2_stream_flushes_transport_once_then_shuts_down() {
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        let cipher = AsyncV2Cipher::default();
        let mut sealed = Vec::new();
        V2Cipher::default()
            .encrypt_stream(&[pair.public_key().clone()], &b"payload"[..], &mut sealed)
            .unwrap();
        for decrypt in [false, true] {
            let flushes = Arc::new(AtomicUsize::new(0));
            let shutdowns = Arc::new(AtomicUsize::new(0));
            let writer = FailSecondFlushWriter {
                flushes: flushes.clone(),
                shutdowns: shutdowns.clone(),
            };
            let count = if decrypt {
                cipher
                    .decrypt_stream_async(
                        pair.private_key(),
                        FragmentedReader::new(sealed.clone(), 31),
                        writer,
                    )
                    .await
            } else {
                cipher
                    .encrypt_stream_async(
                        &[pair.public_key().clone()],
                        FragmentedReader::new(b"payload".to_vec(), 7),
                        writer,
                    )
                    .await
            }
            .unwrap();
            assert_eq!(count, 7);
            assert_eq!(flushes.load(Ordering::SeqCst), 1);
            assert_eq!(shutdowns.load(Ordering::SeqCst), 1);
        }
    }

    struct FailingWriter {
        stage: &'static str,
    }
    impl AsyncWrite for FailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.stage == "write" {
                Poll::Ready(Err(io::Error::other("write failed")))
            } else {
                Poll::Ready(Ok(buf.len()))
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.stage == "flush" {
                Poll::Ready(Err(io::Error::other("flush failed")))
            } else {
                Poll::Ready(Ok(()))
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.stage == "shutdown" {
                Poll::Ready(Err(io::Error::other("shutdown failed")))
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    #[tokio::test]
    async fn stream_propagates_writer_errors() {
        let pair = RecipientKeyPair::generate(RecipientSuite::default()).unwrap();
        let cipher = AsyncV2Cipher::default();
        let mut sealed = Vec::new();
        V2Cipher::default()
            .encrypt_stream(&[pair.public_key().clone()], &b"test"[..], &mut sealed)
            .unwrap();
        for stage in ["write", "flush", "shutdown"] {
            for decrypt in [false, true] {
                let bytes = if decrypt {
                    sealed.clone()
                } else {
                    b"test".to_vec()
                };
                let result = tokio::time::timeout(Duration::from_secs(2), async {
                    if decrypt {
                        cipher
                            .decrypt_stream_async(
                                pair.private_key(),
                                FragmentedReader::new(bytes, 128),
                                FailingWriter { stage },
                            )
                            .await
                    } else {
                        cipher
                            .encrypt_stream_async(
                                &[pair.public_key().clone()],
                                FragmentedReader::new(bytes, 128),
                                FailingWriter { stage },
                            )
                            .await
                    }
                })
                .await
                .expect("writer error must not deadlock");
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains(&format!("{stage} failed"))
                );
            }
        }
    }

    struct FailingReader;
    impl AsyncRead for FailingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("read failed")))
        }
    }

    impl Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("read failed"))
        }
    }

    #[tokio::test]
    async fn stream_propagates_reader_errors() {
        let pair = RecipientKeyPair::generate(RecipientSuite::default()).unwrap();
        let cipher = AsyncV2Cipher::default();
        for decrypt in [false, true] {
            let result = tokio::time::timeout(Duration::from_secs(2), async {
                if decrypt {
                    cipher
                        .decrypt_stream_async(pair.private_key(), FailingReader, tokio::io::sink())
                        .await
                } else {
                    cipher
                        .encrypt_stream_async(
                            &[pair.public_key().clone()],
                            FailingReader,
                            tokio::io::sink(),
                        )
                        .await
                }
            })
            .await
            .expect("reader error must not deadlock");
            let expected = if decrypt {
                V2Cipher::default().decrypt_stream(pair.private_key(), FailingReader, io::sink())
            } else {
                V2Cipher::default().encrypt_stream(
                    &[pair.public_key().clone()],
                    FailingReader,
                    io::sink(),
                )
            };
            assert_eq!(
                result.unwrap_err().to_string(),
                expected.unwrap_err().to_string()
            );
        }
    }
}
