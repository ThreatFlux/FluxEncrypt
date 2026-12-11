use super::*;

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
