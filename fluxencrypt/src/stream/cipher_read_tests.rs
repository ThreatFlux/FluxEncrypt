use super::StreamCipher;
use crate::error::FluxError;
use std::io::{self, Cursor, Read};

struct ErrorOnce<R> {
    kind: Option<io::ErrorKind>,
    inner: R,
}

impl<R: Read> Read for ErrorOnce<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(kind) = self.kind.take() {
            return Err(io::Error::from(kind));
        }
        self.inner.read(buffer)
    }
}

#[test]
fn first_prefix_read_retries_interrupt_and_propagates_error() {
    let cipher = StreamCipher::default();
    let mut interrupted = ErrorOnce {
        kind: Some(io::ErrorKind::Interrupted),
        inner: Cursor::new(1u32.to_be_bytes()),
    };
    assert_eq!(cipher.read_chunk_size(&mut interrupted).unwrap(), Some(1));

    let mut denied = ErrorOnce {
        kind: Some(io::ErrorKind::PermissionDenied),
        inner: io::empty(),
    };
    assert!(matches!(
        cipher.read_chunk_size(&mut denied),
        Err(FluxError::IoError { source }) if source.kind() == io::ErrorKind::PermissionDenied
    ));
}
