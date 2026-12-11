//! Versioned, bounded file and stream encryption with typed HPKE recipients.
//!
//! V2 never guesses an algorithm from ciphertext bytes. Its suite registry is
//! closed, and a v2 authentication failure is never retried as legacy RSA.

mod header;
mod kem512;
mod keys;
mod record;
mod stream;
mod wrapping;

use header::*;
use record::*;
use wrapping::*;

pub use keys::{
    KEY_BUNDLE_MAGIC, RecipientKeyPair, RecipientPrivateKey, RecipientPublicKey, RecipientSuite,
};

use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable,
    aead::AesGcm256,
    kdf::{HkdfSha256, HkdfSha384, Kdf, KdfShake128},
    kem::{
        DhP256HkdfSha256, DhP384HkdfSha384, Kem, MlKem768, MlKem768P256, MlKem1024, MlKem1024P384,
    },
    setup_receiver, setup_sender_with_rng,
};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    digest::{SHA256, digest},
};
use zeroize::Zeroizing;

use crate::{
    config::Config,
    error::{FluxError, Result},
};

/// Prefix of every v2 encrypted blob, file, or stream.
pub const ENVELOPE_MAGIC: &[u8; 4] = b"FXE2";

const VERSION: u8 = 2;
const MAX_RECIPIENTS: usize = 32;
const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_SEGMENT_RECORDS: u64 = 1 << 24;
const MAX_SEGMENT_BYTES: u64 = 1 << 40;
/// Maximum plaintext size accepted by the v2 blob API.
pub const MAX_BLOB_BYTES: usize = 512 * 1024;
/// Largest wire input the v2 blob decryptor accepts. This includes the
/// worst-case framing overhead when a segment uses one-byte data records.
pub const MAX_BLOB_CIPHERTEXT_BYTES: usize = MAX_BLOB_BYTES * (1 + 13 + RECORD_TAG_BYTES)
    + 8
    + MAX_HEADER_BYTES
    + 13
    + 16
    + RECORD_TAG_BYTES;
const DATA_RECORD: u8 = 0;
const TERMINAL_RECORD: u8 = 1;
const RECORD_TAG_BYTES: usize = 16;
const WRAPPED_DEK_BYTES: usize = 32 + RECORD_TAG_BYTES;
const INFO_DOMAIN: &[u8] = b"FluxEncrypt-v2-HPKE-wrap\0";
const WRAP_AAD_DOMAIN: &[u8] = b"FluxEncrypt-v2-HPKE-AAD\0";
const RECORD_AAD_DOMAIN: &[u8] = b"FluxEncrypt-v2-record\0";

/// The authenticated header metadata. `inspect` parses it but does not
/// authenticate it; authenticate by completing decryption before trusting it.
#[derive(Clone, Debug)]
pub struct V2Header {
    /// Fixed recipient suite for this segment.
    pub suite: RecipientSuite,
    /// Fresh random segment identifier.
    pub file_id: [u8; 16],
    /// The maximum plaintext size of each data record.
    pub chunk_size: u32,
    /// Recipient key IDs in canonical order.
    pub recipient_ids: Vec<[u8; 32]>,
    /// Total encoded header length, including the 8-byte prefix.
    pub header_len: usize,
}

impl V2Header {
    /// Parse header metadata from a complete blob or a buffer holding its full
    /// prefix. This does not decrypt or authenticate the header.
    pub fn inspect(bytes: &[u8]) -> Result<Self> {
        let parsed = parse_header(bytes)?;
        Ok(parsed.metadata)
    }

    /// Read only the declared, bounded header and inspect its unauthenticated metadata.
    /// The reader remains positioned at the first encrypted record.
    pub fn inspect_reader<R: Read>(reader: &mut R) -> Result<Self> {
        Self::inspect(&read_header(reader)?)
    }
}

#[derive(Clone, Debug)]
struct RecipientWrap {
    public: RecipientPublicKey,
    enc: Vec<u8>,
    wrapped_dek: Vec<u8>,
}

struct ParsedHeader {
    metadata: V2Header,
    recipients: Vec<RecipientWrap>,
    preheader_hash: [u8; 32],
    full_hash: [u8; 32],
}

/// V2 encryption over one independently keyed bounded segment.
///
/// The `Config::memory_limit_mb` contract budgets requested payload
/// record buffer capacities in MiB (1,048,576 bytes): conservatively reserve
/// two chunk-sized buffers plus one 16-byte GCM tag, so `2 * chunk_size + 16 <= memory_limit_mb * 1024 * 1024`.
/// Encryption uses the configured chunk size; decryption uses the envelope's
/// advertised chunk size, even if its actual records are smaller. An over-budget
/// chunk must be rejected before encryption emits a header or decryption emits
/// plaintext. It does not bound actual allocator overhead or total-process RSS:
/// caller-owned buffers, HPKE/provider allocations, and bounded header
/// structures are excluded.
///
#[derive(Debug, Clone)]
pub struct V2Cipher {
    config: Config,
}

enum StagingKind {
    Ciphertext,
    Plaintext,
}

impl Default for V2Cipher {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl V2Cipher {
    /// Construct a v2 cipher using the stream chunk size and scoped record-buffer
    /// budget in `config`. See [`Self`] for the budget contract.
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    /// Inspect the configuration used for new segments.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Encrypt a bounded blob under one fresh DEK for all recipients.
    pub fn encrypt_blob(
        &self,
        recipients: &[RecipientPublicKey],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_BLOB_BYTES {
            return Err(FluxError::invalid_input("V2 blob exceeds 512 KiB"));
        }
        let mut output = Vec::new();
        self.encrypt_stream(recipients, plaintext, &mut output)?;
        Ok(output)
    }

    /// Decrypt a v2 blob. No legacy RSA fallback is attempted.
    pub fn decrypt_blob(
        &self,
        private: &RecipientPrivateKey,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        // A one-byte configured chunk is valid. It adds the largest possible
        // per-record overhead (13 framing bytes + 16 tag bytes) for any blob.
        if ciphertext.len() > MAX_BLOB_CIPHERTEXT_BYTES {
            return Err(FluxError::invalid_input("V2 blob ciphertext exceeds limit"));
        }
        let mut output = BoundedVec::new(MAX_BLOB_BYTES);
        self.decrypt_stream(private, ciphertext, &mut output)?;
        Ok(output.into_inner())
    }

    /// Encrypt a file through an adjacent temporary file. Failed operations
    /// leave no apparently complete destination file.
    pub fn encrypt_file<P: AsRef<Path>>(
        &self,
        recipients: &[RecipientPublicKey],
        input: P,
        output: P,
    ) -> Result<u64> {
        let source = File::open(input)?;
        self.stage_file(output.as_ref(), StagingKind::Ciphertext, |temp| {
            self.encrypt_stream(recipients, source, temp)
        })
    }

    /// Decrypt a file and publish it only after the authenticated terminal
    /// record and EOF have been checked.
    pub fn decrypt_file<P: AsRef<Path>>(
        &self,
        private: &RecipientPrivateKey,
        input: P,
        output: P,
    ) -> Result<u64> {
        let source = File::open(input)?;
        self.stage_file(output.as_ref(), StagingKind::Plaintext, |temp| {
            self.decrypt_stream(private, source, temp)
        })
    }

    fn stage_file(
        &self,
        destination: &Path,
        kind: StagingKind,
        run: impl FnOnce(&mut File) -> Result<u64>,
    ) -> Result<u64> {
        let destination = crate::publication_path(destination)?;
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temp = match kind {
            StagingKind::Ciphertext => tempfile::NamedTempFile::new_in(parent)?,
            StagingKind::Plaintext => crate::secure_tempfile_in(parent)?,
        };
        let count = run(temp.as_file_mut())?;
        temp.as_file_mut().sync_all()?;
        temp.persist_noclobber(&destination)
            .map_err(|e| FluxError::from(e.error))?;
        Ok(count)
    }
}

struct BoundedVec {
    bytes: Vec<u8>,
    limit: usize,
}

impl BoundedVec {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.bytes
    }
}

impl Write for BoundedVec {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(bytes.len())
            .is_none_or(|total| total > self.limit)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "V2 blob exceeds 512 KiB",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
