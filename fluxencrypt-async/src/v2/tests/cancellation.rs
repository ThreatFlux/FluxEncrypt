use super::*;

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
        let result = runtime.block_on(cancel_idle_stream(decrypt, &pair));
        let released = runtime.block_on(async {
            let released = tokio::time::timeout(Duration::from_secs(5), result.0).await;
            let capacity =
                tokio::time::timeout(Duration::from_secs(5), tokio::task::spawn_blocking(|| ()))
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

async fn cancel_idle_stream(
    decrypt: bool,
    pair: &RecipientKeyPair,
) -> (oneshot::Receiver<()>, Arc<Semaphore>) {
    let (polled_tx, polled_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let reader = IdleReader {
        polled: Some(polled_tx),
        dropped: Some(dropped_tx),
    };
    let slots = Arc::new(Semaphore::new(1));
    let future = idle_stream(decrypt, pair, reader, slots.clone());
    tokio::pin!(future);
    tokio::select! {
        _ = &mut future => panic!("idle stream completed"),
        result = tokio::time::timeout(Duration::from_secs(2), polled_rx) => result.unwrap().unwrap(),
    }
    (dropped_rx, slots)
}

async fn idle_stream(
    decrypt: bool,
    pair: &RecipientKeyPair,
    reader: IdleReader,
    slots: Arc<Semaphore>,
) -> Result<u64> {
    let config = Config::default();
    if decrypt {
        let private = pair.private_key().clone();
        run_stream_with_slots(
            reader,
            tokio::io::sink(),
            move |reader, writer| V2Cipher::new(config).decrypt_stream(&private, reader, writer),
            slots,
        )
        .await
    } else {
        let recipients = [pair.public_key().clone()];
        run_stream_with_slots(
            reader,
            tokio::io::sink(),
            move |reader, writer| V2Cipher::new(config).encrypt_stream(&recipients, reader, writer),
            slots,
        )
        .await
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
async fn borrowed_transport_can_retry_after_worker_capacity_frees() {
    let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
    let plaintext = b"retry the same live connection";
    let mut ciphertext = Vec::new();
    V2Cipher::default()
        .encrypt_stream(
            &[pair.public_key().clone()],
            &plaintext[..],
            &mut ciphertext,
        )
        .unwrap();
    let (mut source_writer, mut source_reader) = tokio::io::duplex(ciphertext.len() + 1);
    source_writer.write_all(&ciphertext).await.unwrap();
    source_writer.shutdown().await.unwrap();
    let (mut output_writer, mut output_reader) = tokio::io::duplex(1024);
    let slots = Arc::new(Semaphore::new(1));
    let held = slots.clone().acquire_owned().await.unwrap();
    let private = pair.private_key().clone();
    let error = run_stream_with_slots(
        &mut source_reader,
        &mut output_writer,
        move |reader, writer| V2Cipher::default().decrypt_stream(&private, reader, writer),
        slots.clone(),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(error, FluxError::IoError { source } if source.kind() == io::ErrorKind::WouldBlock)
    );

    drop(held);
    let private = pair.private_key().clone();
    let count = tokio::time::timeout(
        Duration::from_secs(5),
        run_stream_with_slots(
            &mut source_reader,
            &mut output_writer,
            move |reader, writer| V2Cipher::default().decrypt_stream(&private, reader, writer),
            slots,
        ),
    )
    .await
    .expect("retry must complete using the original connection")
    .unwrap();
    assert_eq!(count, plaintext.len() as u64);
    let mut recovered = Vec::new();
    output_reader.read_to_end(&mut recovered).await.unwrap();
    assert_eq!(recovered, plaintext);

    assert_public_stream_methods_accept_borrowed(&pair, &ciphertext, plaintext).await;
}

async fn assert_public_stream_methods_accept_borrowed(
    pair: &RecipientKeyPair,
    ciphertext: &[u8],
    plaintext: &[u8],
) {
    // The public stream methods also accept borrowed transports, without a
    // 'static lifetime requirement on the caller's connection handles.
    let cipher = AsyncV2Cipher::default();
    let mut empty_reader = tokio::io::empty();
    let mut sink = tokio::io::sink();
    assert_eq!(
        cipher
            .encrypt_stream_async(&[pair.public_key().clone()], &mut empty_reader, &mut sink)
            .await
            .unwrap(),
        0
    );
    let mut source = ciphertext;
    assert_eq!(
        cipher
            .decrypt_stream_async(pair.private_key(), &mut source, &mut sink)
            .await
            .unwrap(),
        plaintext.len() as u64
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
