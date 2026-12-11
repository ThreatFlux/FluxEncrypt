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
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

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
    reader: R,
    writer: W,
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
    let (output_tx, output_rx) = mpsc::channel(2);
    let result_rx = spawn_stream_worker(permit, input_rx, output_tx, operation)?;
    let input = pump_input(reader, input_tx);
    let output = pump_output(writer, output_rx);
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

fn spawn_stream_worker<F>(
    permit: OwnedSemaphorePermit,
    input_rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    output_tx: mpsc::Sender<Output>,
    operation: F,
) -> Result<oneshot::Receiver<Result<u64>>>
where
    F: FnOnce(ChannelReader, &mut ChannelWriter) -> Result<u64> + Send + 'static,
{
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
    Ok(result_rx)
}

async fn pump_input<R>(mut reader: R, input_tx: mpsc::Sender<io::Result<Vec<u8>>>) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut scratch = vec![0; STREAM_CHUNK];
    loop {
        let count = tokio::select! {
            _ = input_tx.closed() => return Ok(()),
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
}

async fn pump_output<W>(mut writer: W, mut output_rx: mpsc::Receiver<Output>) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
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
    Ok(())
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
    /// Pass borrowed reader and writer handles to retain a live transport when
    /// worker capacity is exhausted. Admission returns an I/O `WouldBlock`
    /// error before either handle is polled, so the same handles can be retried.
    pub async fn encrypt_stream_async<R, W>(
        &self,
        recipients: &[RecipientPublicKey],
        reader: R,
        writer: W,
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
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
    /// Pass borrowed reader and writer handles to retain a live transport when
    /// worker capacity is exhausted. Admission returns an I/O `WouldBlock`
    /// before either handle is polled, so the same handles can be retried.
    pub async fn decrypt_stream_async<R, W>(
        &self,
        recipient: &RecipientPrivateKey,
        reader: R,
        writer: W,
    ) -> Result<u64>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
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
mod tests;
