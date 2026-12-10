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

mod basics;
mod cancellation;
mod errors;
