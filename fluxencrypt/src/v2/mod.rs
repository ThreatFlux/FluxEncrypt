//! Versioned, bounded file and stream encryption with typed HPKE recipients.
//!
//! V2 never guesses an algorithm from ciphertext bytes. Its suite registry is
//! closed, and a v2 authentication failure is never retried as legacy RSA.

mod kem512;
mod keys;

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
    setup_receiver, setup_sender,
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

    fn ensure_record_buffer_budget(&self, chunk_size: usize) -> Result<()> {
        const MIB: usize = 1024 * 1024;
        let required = chunk_size
            .checked_mul(2)
            .and_then(|size| size.checked_add(RECORD_TAG_BYTES))
            .ok_or_else(|| FluxError::config("V2 record-buffer reservation overflows"))?;
        if required.div_ceil(MIB) > self.config.memory_limit_mb {
            return Err(FluxError::config(
                "V2 record buffers exceed configured memory limit",
            ));
        }
        Ok(())
    }

    /// Encrypt one bounded stream segment. A new invocation always uses a new
    /// random DEK and file ID, including after process restart.
    ///
    /// The record-buffer budget contract uses `config.stream_chunk_size` and
    /// requires rejection before any output if two chunks plus a 16-byte tag
    /// exceed the budget.
    pub fn encrypt_stream<R: Read, W: Write>(
        &self,
        recipients: &[RecipientPublicKey],
        mut input: R,
        mut output: W,
    ) -> Result<u64> {
        let chunk_size = self.config.stream_chunk_size;
        if chunk_size == 0 || chunk_size > MAX_RECORD_BYTES {
            return Err(FluxError::config("V2 chunk size must be 1..=1 MiB"));
        }
        self.ensure_record_buffer_budget(chunk_size)?;
        let mut file_id = [0u8; 16];
        getrandom::fill(&mut file_id)
            .map_err(|_| FluxError::crypto("Secure segment ID generation failed"))?;
        let mut dek = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *dek)
            .map_err(|_| FluxError::crypto("Secure data-key generation failed"))?;
        let (encoded_header, header_hash) =
            build_header(recipients, file_id, chunk_size as u32, &dek)?;
        output.write_all(&encoded_header)?;
        let key = body_key(&dek)?;
        let mut buffer = Zeroizing::new(vec![0u8; chunk_size]);
        let mut count = 0u64;
        let mut total = 0u64;
        loop {
            let n = read_retry(&mut input, &mut buffer[..])?;
            if n == 0 {
                break;
            }
            if count >= MAX_SEGMENT_RECORDS
                || total
                    .checked_add(n as u64)
                    .is_none_or(|v| v > MAX_SEGMENT_BYTES)
            {
                return Err(FluxError::invalid_input("V2 segment size limit exceeded"));
            }
            write_record(
                &key,
                &mut output,
                &file_id,
                &header_hash,
                DATA_RECORD,
                count,
                &buffer[..n],
            )?;
            count += 1;
            total += n as u64;
        }
        let mut terminal = [0u8; 16];
        terminal[..8].copy_from_slice(&count.to_be_bytes());
        terminal[8..].copy_from_slice(&total.to_be_bytes());
        write_record(
            &key,
            &mut output,
            &file_id,
            &header_hash,
            TERMINAL_RECORD,
            count,
            &terminal,
        )?;
        output.flush()?;
        Ok(total)
    }

    /// Decrypt a v2 stream. Each emitted data record is authenticated, while
    /// complete-stream authentication is established only on successful return.
    ///
    /// The record-buffer budget contract uses the envelope's advertised chunk
    /// size, not the locally configured chunk size, and requires rejection before
    /// any plaintext output if two chunks plus a 16-byte tag exceed the budget.
    pub fn decrypt_stream<R: Read, W: Write>(
        &self,
        private: &RecipientPrivateKey,
        mut input: R,
        mut output: W,
    ) -> Result<u64> {
        let encoded_header = read_header(&mut input)?;
        let header = parse_header(&encoded_header)?;
        self.ensure_record_buffer_budget(header.metadata.chunk_size as usize)?;
        if header.metadata.suite != private.suite() {
            return Err(FluxError::key("V2 recipient suite mismatch"));
        }
        let recipient = header
            .recipients
            .iter()
            .find(|r| r.public.key_id() == private.public_key().key_id())
            .ok_or_else(|| FluxError::key("V2 recipient not present"))?;
        let dek = unwrap_dek(private, recipient, &header.preheader_hash)?;
        let key = body_key(&dek)?;
        let mut count = 0u64;
        let mut total = 0u64;
        loop {
            let mut frame = [0u8; 13];
            read_exact_or_truncated(
                &mut input,
                &mut frame,
                "V2 terminal record missing or truncated",
            )?;
            let record_type = frame[0];
            let index = u64::from_be_bytes(frame[1..9].try_into().unwrap());
            let plain_len = u32::from_be_bytes(frame[9..13].try_into().unwrap()) as usize;
            if index != count
                || count > MAX_SEGMENT_RECORDS
                || (record_type == DATA_RECORD && count >= MAX_SEGMENT_RECORDS)
            {
                return Err(FluxError::invalid_input("V2 record index out of order"));
            }
            if (record_type == DATA_RECORD
                && (plain_len == 0 || plain_len > header.metadata.chunk_size as usize))
                || (record_type == TERMINAL_RECORD && plain_len != 16)
                || (record_type != DATA_RECORD && record_type != TERMINAL_RECORD)
            {
                return Err(FluxError::invalid_input("Invalid V2 record type or length"));
            }
            let mut ciphertext = Zeroizing::new(vec![0u8; plain_len + RECORD_TAG_BYTES]);
            read_exact_or_truncated(&mut input, &mut ciphertext, "Truncated V2 record")?;
            let plaintext = open_record(
                &key,
                &header.metadata.file_id,
                &header.full_hash,
                record_type,
                index,
                plain_len as u32,
                &mut ciphertext,
            )?;
            if record_type == TERMINAL_RECORD {
                let expected_count = u64::from_be_bytes(plaintext[..8].try_into().unwrap());
                let expected_total = u64::from_be_bytes(plaintext[8..16].try_into().unwrap());
                if expected_count != count || expected_total != total {
                    return Err(FluxError::invalid_input(
                        "V2 terminal count or length mismatch",
                    ));
                }
                let mut extra = [0u8; 1];
                if read_retry(&mut input, &mut extra)? != 0 {
                    return Err(FluxError::invalid_input(
                        "Trailing bytes after V2 terminal record",
                    ));
                }
                output.flush()?;
                return Ok(total);
            }
            if total
                .checked_add(plain_len as u64)
                .is_none_or(|v| v > MAX_SEGMENT_BYTES)
            {
                return Err(FluxError::invalid_input("V2 segment size limit exceeded"));
            }
            output.write_all(plaintext)?;
            total += plain_len as u64;
            count += 1;
        }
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
        temp.persist_noclobber(destination)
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

fn build_header(
    recipients: &[RecipientPublicKey],
    file_id: [u8; 16],
    chunk_size: u32,
    dek: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32])> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(FluxError::invalid_input("V2 requires 1..=32 recipients"));
    }
    let suite = recipients[0].suite();
    let mut ordered = recipients.to_vec();
    ordered.sort_by_key(|r| *r.key_id());
    for (i, recipient) in ordered.iter().enumerate() {
        if recipient.suite() != suite || (i > 0 && recipient.key_id() == ordered[i - 1].key_id()) {
            return Err(FluxError::invalid_input(
                "V2 recipients must have one suite and unique IDs",
            ));
        }
        keys::validate_public(suite, &recipient.material)?;
    }
    let preheader = serialize_preheader(suite, file_id, chunk_size, &ordered);
    let preheader_hash = sha256(&preheader);
    let mut wraps = Vec::with_capacity(ordered.len());
    for recipient in ordered {
        let (enc, wrapped_dek) = wrap_dek(&recipient, &preheader_hash, dek)?;
        wraps.push(RecipientWrap {
            public: recipient,
            enc,
            wrapped_dek,
        });
    }
    let content = serialize_header_content(suite, file_id, chunk_size, &wraps)?;
    if content.len() > MAX_HEADER_BYTES {
        return Err(FluxError::invalid_input("V2 header exceeds limit"));
    }
    let mut encoded = Vec::with_capacity(8 + content.len());
    encoded.extend_from_slice(ENVELOPE_MAGIC);
    encoded.extend_from_slice(&(content.len() as u32).to_be_bytes());
    encoded.extend_from_slice(&content);
    let full_hash = sha256(&encoded);
    Ok((encoded, full_hash))
}

fn serialize_preheader(
    suite: RecipientSuite,
    file_id: [u8; 16],
    chunk_size: u32,
    recipients: &[RecipientPublicKey],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&suite.id().to_be_bytes());
    out.extend_from_slice(&file_id);
    out.extend_from_slice(&chunk_size.to_be_bytes());
    out.push(recipients.len() as u8);
    for recipient in recipients {
        out.extend_from_slice(recipient.key_id());
        out.extend_from_slice(&(recipient.material.len() as u16).to_be_bytes());
        out.extend_from_slice(&recipient.material);
    }
    out
}

fn serialize_header_content(
    suite: RecipientSuite,
    file_id: [u8; 16],
    chunk_size: u32,
    wraps: &[RecipientWrap],
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.push(VERSION);
    out.extend_from_slice(&suite.id().to_be_bytes());
    out.extend_from_slice(&file_id);
    out.extend_from_slice(&chunk_size.to_be_bytes());
    out.push(wraps.len() as u8);
    for wrap in wraps {
        out.extend_from_slice(wrap.public.key_id());
        append_len_bytes(&mut out, &wrap.public.material)?;
        append_len_bytes(&mut out, &wrap.enc)?;
        append_len_bytes(&mut out, &wrap.wrapped_dek)?;
    }
    Ok(out)
}

fn append_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u16::try_from(bytes.len())
        .map_err(|_| FluxError::invalid_input("V2 field exceeds u16 length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_retry<R: Read>(input: &mut R, bytes: &mut [u8]) -> io::Result<usize> {
    loop {
        match input.read(bytes) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn read_exact_or_truncated<R: Read>(
    input: &mut R,
    bytes: &mut [u8],
    diagnostic: &str,
) -> Result<()> {
    input.read_exact(bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            FluxError::invalid_input(diagnostic)
        } else {
            error.into()
        }
    })
}

fn read_header<R: Read>(input: &mut R) -> Result<Vec<u8>> {
    let mut prefix = [0u8; 8];
    read_exact_or_truncated(input, &mut prefix, "Truncated V2 header prefix")?;
    if &prefix[..4] != ENVELOPE_MAGIC {
        return Err(FluxError::invalid_input("Not a V2 envelope"));
    }
    let len = u32::from_be_bytes(prefix[4..8].try_into().unwrap()) as usize;
    if !(24..=MAX_HEADER_BYTES).contains(&len) {
        return Err(FluxError::invalid_input("Invalid V2 header length"));
    }
    let mut bytes = vec![0u8; 8 + len];
    bytes[..8].copy_from_slice(&prefix);
    read_exact_or_truncated(input, &mut bytes[8..], "Truncated V2 header")?;
    Ok(bytes)
}

fn parse_header(encoded: &[u8]) -> Result<ParsedHeader> {
    if encoded.len() < 8 || &encoded[..4] != ENVELOPE_MAGIC {
        return Err(FluxError::invalid_input("Not a V2 envelope"));
    }
    let header_len = u32::from_be_bytes(encoded[4..8].try_into().unwrap()) as usize;
    if !(24..=MAX_HEADER_BYTES).contains(&header_len) || encoded.len() < 8 + header_len {
        return Err(FluxError::invalid_input("Invalid or truncated V2 header"));
    }
    let full_hash = sha256(&encoded[..8 + header_len]);
    let mut cursor = Cursor::new(&encoded[8..8 + header_len]);
    if cursor.take(1)?[0] != VERSION {
        return Err(FluxError::invalid_input("Unknown V2 envelope version"));
    }
    let suite = RecipientSuite::from_id(u16::from_be_bytes(cursor.take(2)?.try_into().unwrap()))?;
    let file_id: [u8; 16] = cursor.take(16)?.try_into().unwrap();
    let chunk_size = u32::from_be_bytes(cursor.take(4)?.try_into().unwrap());
    if chunk_size == 0 || chunk_size as usize > MAX_RECORD_BYTES {
        return Err(FluxError::invalid_input("Invalid V2 chunk size"));
    }
    let recipient_count = cursor.take(1)?[0] as usize;
    if recipient_count == 0 || recipient_count > MAX_RECIPIENTS {
        return Err(FluxError::invalid_input("Invalid V2 recipient count"));
    }
    let mut recipients = Vec::with_capacity(recipient_count);
    for _ in 0..recipient_count {
        let id: [u8; 32] = cursor.take(32)?.try_into().unwrap();
        let material = cursor.take_len_bytes()?.to_vec();
        let public = keys::public_from_material(suite, material, id)?;
        let enc = cursor.take_len_bytes()?.to_vec();
        let wrapped_dek = cursor.take_len_bytes()?.to_vec();
        if wrapped_dek.len() != WRAPPED_DEK_BYTES || enc.len() != expected_enc_len(suite) {
            return Err(FluxError::invalid_input("Invalid V2 recipient wrap length"));
        }
        validate_enc(suite, &enc)?;
        if recipients
            .last()
            .is_some_and(|r: &RecipientWrap| r.public.key_id() >= public.key_id())
        {
            return Err(FluxError::invalid_input("Noncanonical V2 recipient order"));
        }
        recipients.push(RecipientWrap {
            public,
            enc,
            wrapped_dek,
        });
    }
    if !cursor.remaining().is_empty() {
        return Err(FluxError::invalid_input("Trailing bytes in V2 header"));
    }
    let public: Vec<_> = recipients.iter().map(|r| r.public.clone()).collect();
    let preheader_hash = sha256(&serialize_preheader(suite, file_id, chunk_size, &public));
    Ok(ParsedHeader {
        metadata: V2Header {
            suite,
            file_id,
            chunk_size,
            recipient_ids: public.iter().map(|r| *r.key_id()).collect(),
            header_len: 8 + header_len,
        },
        recipients,
        preheader_hash,
        full_hash,
    })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| FluxError::invalid_input("V2 length overflow"))?;
        if end > self.bytes.len() {
            return Err(FluxError::invalid_input("Truncated V2 header field"));
        }
        let part = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(part)
    }
    fn take_len_bytes(&mut self) -> Result<&'a [u8]> {
        let len = u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as usize;
        self.take(len)
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest(&SHA256, bytes).as_ref().try_into().unwrap()
}

fn info(preheader_hash: &[u8; 32], public: &RecipientPublicKey) -> Vec<u8> {
    let mut out = Vec::with_capacity(INFO_DOMAIN.len() + 32 + 32 + public.material.len());
    out.extend_from_slice(INFO_DOMAIN);
    out.extend_from_slice(preheader_hash);
    out.extend_from_slice(public.key_id());
    out.extend_from_slice(&public.material);
    out
}

fn wrap_aad(preheader_hash: &[u8; 32], public: &RecipientPublicKey, enc: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(WRAP_AAD_DOMAIN.len() + 64 + public.material.len() + enc.len());
    out.extend_from_slice(WRAP_AAD_DOMAIN);
    out.extend_from_slice(preheader_hash);
    out.extend_from_slice(public.key_id());
    out.extend_from_slice(&public.material);
    out.extend_from_slice(enc);
    out
}

fn wrap_dek(
    public: &RecipientPublicKey,
    preheader_hash: &[u8; 32],
    dek: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>)> {
    match public.suite() {
        RecipientSuite::HybridP256MlKem768 => {
            wrap_for::<MlKem768P256, KdfShake128>(public, preheader_hash, dek)
        }
        RecipientSuite::HybridP384MlKem1024 => {
            wrap_for::<MlKem1024P384, HkdfSha384>(public, preheader_hash, dek)
        }
        RecipientSuite::P256 => {
            wrap_for::<DhP256HkdfSha256, HkdfSha256>(public, preheader_hash, dek)
        }
        RecipientSuite::P384 => {
            wrap_for::<DhP384HkdfSha384, HkdfSha384>(public, preheader_hash, dek)
        }
        RecipientSuite::MlKem512 => {
            wrap_for::<kem512::MlKem512, HkdfSha256>(public, preheader_hash, dek)
        }
        RecipientSuite::MlKem768 => wrap_for::<MlKem768, KdfShake128>(public, preheader_hash, dek),
        RecipientSuite::MlKem1024 => wrap_for::<MlKem1024, HkdfSha384>(public, preheader_hash, dek),
    }
}

fn wrap_for<K: Kem, D: Kdf>(
    public: &RecipientPublicKey,
    preheader_hash: &[u8; 32],
    dek: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let pk = K::PublicKey::from_bytes(&public.material)
        .map_err(|_| FluxError::key("Invalid V2 public key"))?;
    let (enc, mut sender) =
        setup_sender::<AesGcm256, D, K>(&OpModeS::Base, &pk, &info(preheader_hash, public))
            .map_err(|_| FluxError::crypto("V2 HPKE sender setup failed"))?;
    let enc_bytes = enc.to_bytes().to_vec();
    let wrapped = sender
        .seal(dek, &wrap_aad(preheader_hash, public, &enc_bytes))
        .map_err(|_| FluxError::crypto("V2 HPKE DEK wrap failed"))?;
    Ok((enc_bytes, wrapped))
}

fn unwrap_dek(
    private: &RecipientPrivateKey,
    wrap: &RecipientWrap,
    preheader_hash: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = match private.suite() {
        RecipientSuite::HybridP256MlKem768 => {
            unwrap_for::<MlKem768P256, KdfShake128>(private, wrap, preheader_hash)
        }
        RecipientSuite::HybridP384MlKem1024 => {
            unwrap_for::<MlKem1024P384, HkdfSha384>(private, wrap, preheader_hash)
        }
        RecipientSuite::P256 => {
            unwrap_for::<DhP256HkdfSha256, HkdfSha256>(private, wrap, preheader_hash)
        }
        RecipientSuite::P384 => {
            unwrap_for::<DhP384HkdfSha384, HkdfSha384>(private, wrap, preheader_hash)
        }
        RecipientSuite::MlKem512 => {
            unwrap_for::<kem512::MlKem512, HkdfSha256>(private, wrap, preheader_hash)
        }
        RecipientSuite::MlKem768 => {
            unwrap_for::<MlKem768, KdfShake128>(private, wrap, preheader_hash)
        }
        RecipientSuite::MlKem1024 => {
            unwrap_for::<MlKem1024, HkdfSha384>(private, wrap, preheader_hash)
        }
    }?;
    let dek: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| FluxError::crypto("V2 wrapped key length mismatch"))?;
    Ok(Zeroizing::new(dek))
}

fn unwrap_for<K: Kem, D: Kdf>(
    private: &RecipientPrivateKey,
    wrap: &RecipientWrap,
    preheader_hash: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    let sk = K::PrivateKey::from_bytes(&private.secret)
        .map_err(|_| FluxError::key("Invalid V2 private key"))?;
    let enc = K::EncappedKey::from_bytes(&wrap.enc)
        .map_err(|_| FluxError::invalid_input("Invalid V2 encapsulation"))?;
    let mut receiver = setup_receiver::<AesGcm256, D, K>(
        &OpModeR::Base,
        &sk,
        &enc,
        &info(preheader_hash, &wrap.public),
    )
    .map_err(|_| FluxError::crypto("V2 HPKE receiver setup failed"))?;
    receiver
        .open(
            &wrap.wrapped_dek,
            &wrap_aad(preheader_hash, &wrap.public, &wrap.enc),
        )
        .map(Zeroizing::new)
        .map_err(|_| FluxError::crypto("V2 recipient authentication failed"))
}

fn expected_enc_len(suite: RecipientSuite) -> usize {
    match suite {
        RecipientSuite::HybridP256MlKem768 => enc_size::<MlKem768P256>(),
        RecipientSuite::HybridP384MlKem1024 => enc_size::<MlKem1024P384>(),
        RecipientSuite::P256 => enc_size::<DhP256HkdfSha256>(),
        RecipientSuite::P384 => enc_size::<DhP384HkdfSha384>(),
        RecipientSuite::MlKem512 => enc_size::<kem512::MlKem512>(),
        RecipientSuite::MlKem768 => enc_size::<MlKem768>(),
        RecipientSuite::MlKem1024 => enc_size::<MlKem1024>(),
    }
}

fn validate_enc(suite: RecipientSuite, enc: &[u8]) -> Result<()> {
    match suite {
        RecipientSuite::HybridP256MlKem768 => validate_enc_for::<MlKem768P256>(enc),
        RecipientSuite::HybridP384MlKem1024 => validate_enc_for::<MlKem1024P384>(enc),
        RecipientSuite::P256 => validate_enc_for::<DhP256HkdfSha256>(enc),
        RecipientSuite::P384 => validate_enc_for::<DhP384HkdfSha384>(enc),
        RecipientSuite::MlKem512 => validate_enc_for::<kem512::MlKem512>(enc),
        RecipientSuite::MlKem768 => validate_enc_for::<MlKem768>(enc),
        RecipientSuite::MlKem1024 => validate_enc_for::<MlKem1024>(enc),
    }
}

fn validate_enc_for<K: Kem>(enc: &[u8]) -> Result<()> {
    K::EncappedKey::from_bytes(enc)
        .map_err(|_| FluxError::invalid_input("Invalid V2 recipient encapsulation"))?;
    Ok(())
}

fn enc_size<K: Kem>() -> usize {
    <K::EncappedKey as Serializable>::size()
}

fn body_key(dek: &[u8; 32]) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, dek)
        .map(LessSafeKey::new)
        .map_err(|_| FluxError::crypto("Invalid V2 data key"))
}

fn record_nonce(file_id: &[u8; 16], index: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[..4].copy_from_slice(&file_id[..4]);
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn record_aad(
    file_id: &[u8; 16],
    header_hash: &[u8; 32],
    record_type: u8,
    index: u64,
    plain_len: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(RECORD_AAD_DOMAIN.len() + 16 + 32 + 13);
    aad.extend_from_slice(RECORD_AAD_DOMAIN);
    aad.extend_from_slice(header_hash);
    aad.extend_from_slice(file_id);
    aad.push(record_type);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&plain_len.to_be_bytes());
    aad
}

fn record_ciphertext_buffer(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let capacity = plaintext
        .len()
        .checked_add(RECORD_TAG_BYTES)
        .ok_or_else(|| FluxError::invalid_input("V2 record too large"))?;
    // Reserve room for the tag before copying plaintext so sealing cannot grow
    // the vector while the separate input chunk is still live.
    let mut ciphertext = Zeroizing::new(Vec::with_capacity(capacity));
    ciphertext.extend_from_slice(plaintext);
    Ok(ciphertext)
}

fn write_record<W: Write>(
    key: &LessSafeKey,
    output: &mut W,
    file_id: &[u8; 16],
    header_hash: &[u8; 32],
    record_type: u8,
    index: u64,
    plaintext: &[u8],
) -> Result<()> {
    let len = u32::try_from(plaintext.len())
        .map_err(|_| FluxError::invalid_input("V2 record too large"))?;
    let mut ciphertext = record_ciphertext_buffer(plaintext)?;
    key.seal_in_place_append_tag(
        record_nonce(file_id, index),
        Aad::from(record_aad(file_id, header_hash, record_type, index, len)),
        &mut *ciphertext,
    )
    .map_err(|_| FluxError::crypto("V2 record encryption failed"))?;
    output.write_all(&[record_type])?;
    output.write_all(&index.to_be_bytes())?;
    output.write_all(&len.to_be_bytes())?;
    output.write_all(&ciphertext)?;
    Ok(())
}

fn open_record<'a>(
    key: &LessSafeKey,
    file_id: &[u8; 16],
    header_hash: &[u8; 32],
    record_type: u8,
    index: u64,
    plain_len: u32,
    ciphertext: &'a mut [u8],
) -> Result<&'a [u8]> {
    key.open_in_place(
        record_nonce(file_id, index),
        Aad::from(record_aad(
            file_id,
            header_hash,
            record_type,
            index,
            plain_len,
        )),
        ciphertext,
    )
    .map(|plaintext| &*plaintext)
    .map_err(|_| FluxError::crypto("V2 record authentication failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    mod record_budget_regressions {
        use super::*;

        #[test]
        fn exact_boundary_record_seal_uses_reserved_capacity() {
            let chunk_size = ((1024 * 1024) - RECORD_TAG_BYTES) / 2;
            let plaintext = vec![0xa5; chunk_size];
            assert_eq!(plaintext.len() * 2 + RECORD_TAG_BYTES, 1024 * 1024);
            let mut ciphertext = record_ciphertext_buffer(&plaintext).unwrap();
            let capacity_before_seal = ciphertext.capacity();
            assert!(capacity_before_seal >= chunk_size + RECORD_TAG_BYTES);

            let key = body_key(&[0u8; 32]).unwrap();
            key.seal_in_place_append_tag(
                record_nonce(&[0u8; 16], 0),
                Aad::from(record_aad(
                    &[0u8; 16],
                    &[0u8; 32],
                    DATA_RECORD,
                    0,
                    chunk_size as u32,
                )),
                &mut *ciphertext,
            )
            .unwrap();
            assert_eq!(ciphertext.len(), chunk_size + RECORD_TAG_BYTES);
            assert_eq!(
                ciphertext.capacity(),
                capacity_before_seal,
                "sealing must not reallocate while the input chunk remains live"
            );
        }
    }

    mod terminal_regressions {
        use super::*;

        #[test]
        fn authenticated_terminal_rejects_inconsistent_count_or_total() {
            let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
            let dir = tempfile::tempdir().unwrap();

            for (index, (reported_count, reported_total)) in
                [(0u64, 7u64), (1u64, 8u64)].into_iter().enumerate()
            {
                let file_id = [7u8 + index as u8; 16];
                let dek = [9u8 + index as u8; 32];
                let (mut ciphertext, header_hash) =
                    build_header(&[pair.public_key().clone()], file_id, 64, &dek).unwrap();
                let key = body_key(&dek).unwrap();
                write_record(
                    &key,
                    &mut ciphertext,
                    &file_id,
                    &header_hash,
                    DATA_RECORD,
                    0,
                    b"payload",
                )
                .unwrap();
                let mut terminal = [0u8; 16];
                terminal[..8].copy_from_slice(&reported_count.to_be_bytes());
                terminal[8..].copy_from_slice(&reported_total.to_be_bytes());
                write_record(
                    &key,
                    &mut ciphertext,
                    &file_id,
                    &header_hash,
                    TERMINAL_RECORD,
                    1,
                    &terminal,
                )
                .unwrap();

                let error = V2Cipher::default()
                    .decrypt_stream(pair.private_key(), &ciphertext[..], Vec::new())
                    .unwrap_err();
                assert!(matches!(
                    error,
                    FluxError::InvalidInput { message }
                        if message == "V2 terminal count or length mismatch"
                ));

                let source = dir.path().join(format!("source-{index}.fxe"));
                let destination = dir.path().join(format!("output-{index}"));
                std::fs::write(&source, &ciphertext).unwrap();
                assert!(
                    V2Cipher::default()
                        .decrypt_file(pair.private_key(), &source, &destination)
                        .is_err()
                );
                assert!(!destination.exists());
            }
        }
    }

    mod staging_regressions {
        use super::*;

        #[test]
        fn stage_file_preserves_existing_destination_and_cleans_up() {
            let directory = tempfile::tempdir().unwrap();
            let destination = directory.path().join("output");
            std::fs::write(&destination, b"existing").unwrap();
            let cipher = V2Cipher::default();
            let mut ran = false;
            let result = cipher.stage_file(&destination, StagingKind::Ciphertext, |file| {
                ran = true;
                assert_eq!(file.metadata()?.len(), 0);
                file.write_all(b"replacement")?;
                Ok(11)
            });
            assert!(ran);
            assert!(matches!(result, Err(FluxError::IoError { .. })));
            assert_eq!(std::fs::read(&destination).unwrap(), b"existing");
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);

            std::fs::remove_file(&destination).unwrap();
            assert_eq!(
                cipher
                    .stage_file(&destination, StagingKind::Plaintext, |file| {
                        file.write_all(b"verified")?;
                        Ok(8)
                    })
                    .unwrap(),
                8
            );
            assert_eq!(std::fs::read(&destination).unwrap(), b"verified");
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        }

        #[test]
        fn decrypt_file_cleans_up_plaintext_when_terminal_validation_fails() {
            let directory = tempfile::tempdir().unwrap();
            let input = directory.path().join("input");
            let destination = directory.path().join("output");
            let cipher = V2Cipher::default();
            let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
            let encoded = cipher
                .encrypt_blob(&[pair.public_key().clone()], b"payload")
                .unwrap();
            let mut bad_tag = encoded.clone();
            *bad_tag.last_mut().unwrap() ^= 1;
            let mut trailing = encoded.clone();
            trailing.push(0);
            for invalid in [&encoded[..encoded.len() - 1], &bad_tag[..], &trailing[..]] {
                std::fs::write(&input, invalid).unwrap();
                assert!(
                    cipher
                        .decrypt_file(pair.private_key(), &input, &destination)
                        .is_err()
                );
                assert!(!destination.exists());
                assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
            }
        }

        #[cfg(windows)]
        #[test]
        fn stage_file_acl_excludes_inherited_users_read_before_plaintext() {
            use crate::secure_temp::tests::assert_file_acl;

            let directory = tempfile::tempdir().unwrap();
            let grant = std::process::Command::new("icacls")
                .arg(directory.path())
                .args(["/grant", "*S-1-5-32-545:(OI)(CI)R"])
                .output()
                .unwrap();
            assert!(
                grant.status.success(),
                "icacls failed: {}",
                String::from_utf8_lossy(&grant.stderr)
            );
            // Prove the directory would expose an ordinary temp file to Users.
            let probe = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
            assert_file_acl(probe.as_file(), false);
            probe.close().unwrap();

            let destination = directory.path().join("output");
            let cipher = V2Cipher::default();
            let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
            let encoded = cipher
                .encrypt_blob(&[pair.public_key().clone()], b"payload")
                .unwrap();
            let mut inspected = false;
            let result = cipher.stage_file(&destination, StagingKind::Plaintext, |file| {
                assert_eq!(file.metadata()?.len(), 0);
                // This inspection runs before decrypt_stream can write a byte.
                assert_file_acl(file, true);
                inspected = true;
                let result = cipher.decrypt_stream(
                    pair.private_key(),
                    &encoded[..encoded.len() - 1],
                    &mut *file,
                );
                assert!(result.is_err());
                assert_eq!(
                    file.metadata()?.len(),
                    7,
                    "exercise cleanup after plaintext write"
                );
                result
            });
            assert!(inspected, "staging never reached the ACL inspection");
            assert!(result.is_err());
            assert!(!destination.exists());
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);

            assert_eq!(
                cipher
                    .stage_file(&destination, StagingKind::Plaintext, |file| {
                        assert_eq!(file.metadata()?.len(), 0);
                        assert_file_acl(file, true);
                        cipher.decrypt_stream(pair.private_key(), &encoded[..], file)
                    })
                    .unwrap(),
                7
            );
            assert_eq!(std::fs::read(&destination).unwrap(), b"payload");
            assert_file_acl(&File::open(&destination).unwrap(), true);
            let ciphertext_input = directory.path().join("source");
            let ciphertext_destination = directory.path().join("ciphertext");
            std::fs::write(&ciphertext_input, b"public ciphertext").unwrap();
            assert_eq!(
                cipher
                    .encrypt_file(
                        &[pair.public_key().clone()],
                        &ciphertext_input,
                        &ciphertext_destination,
                    )
                    .unwrap(),
                17
            );
            assert_file_acl(&File::open(&ciphertext_destination).unwrap(), false);
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 3);
        }
    }

    mod io_regressions {
        use std::io::BufWriter;

        use super::*;

        struct RejectingWriter;

        impl Write for RejectingWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "rejected output"))
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        struct FaultReader<'a> {
            bytes: &'a [u8],
            position: usize,
            fail_at: usize,
            kind: io::ErrorKind,
            failed: bool,
        }

        impl<'a> FaultReader<'a> {
            fn new(bytes: &'a [u8], fail_at: usize, kind: io::ErrorKind) -> Self {
                Self {
                    bytes,
                    position: 0,
                    fail_at,
                    kind,
                    failed: false,
                }
            }
        }

        impl Read for FaultReader<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if !self.failed && self.position == self.fail_at {
                    self.failed = true;
                    return Err(io::Error::new(self.kind, "injected read failure"));
                }
                let end = if self.failed {
                    self.bytes.len()
                } else {
                    self.fail_at
                };
                let n = buffer.len().min(end - self.position);
                buffer[..n].copy_from_slice(&self.bytes[self.position..self.position + n]);
                self.position += n;
                Ok(n)
            }
        }

        fn fixture() -> (V2Cipher, RecipientKeyPair, Vec<u8>) {
            let cipher = V2Cipher::default();
            let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
            let encoded = cipher
                .encrypt_blob(&[pair.public_key().clone()], b"payload")
                .unwrap();
            (cipher, pair, encoded)
        }

        fn read_exact_sites(encoded: &[u8]) -> [(usize, &'static str); 6] {
            let header = V2Header::inspect(encoded).unwrap().header_len;
            let terminal = header + 13 + b"payload".len() + RECORD_TAG_BYTES;
            [
                (0, "Truncated V2 header prefix"),
                (8, "Truncated V2 header"),
                (header, "V2 terminal record missing or truncated"),
                (header + 13, "Truncated V2 record"),
                (terminal, "V2 terminal record missing or truncated"),
                (terminal + 13, "Truncated V2 record"),
            ]
        }

        #[test]
        fn encrypt_stream_reports_buffered_sink_failure() {
            let (_, pair, _) = fixture();
            let mut output = BufWriter::with_capacity(4096, RejectingWriter);
            let error = V2Cipher::default()
                .encrypt_stream(&[pair.public_key().clone()], &b"payload"[..], &mut output)
                .unwrap_err();
            assert!(
                matches!(error, FluxError::IoError { source } if source.kind() == io::ErrorKind::BrokenPipe)
            );
        }

        #[test]
        fn decrypt_stream_reports_buffered_sink_failure() {
            let (cipher, pair, encoded) = fixture();
            let mut output = BufWriter::with_capacity(4096, RejectingWriter);
            let error = cipher
                .decrypt_stream(pair.private_key(), &encoded[..], &mut output)
                .unwrap_err();
            assert!(
                matches!(error, FluxError::IoError { source } if source.kind() == io::ErrorKind::BrokenPipe)
            );
        }

        #[test]
        fn encrypt_stream_retries_interrupted_reads() {
            let (cipher, pair, _) = fixture();
            for offset in [0, 3, b"payload".len()] {
                let mut input = FaultReader::new(b"payload", offset, io::ErrorKind::Interrupted);
                let mut output = Vec::new();
                assert_eq!(
                    cipher
                        .encrypt_stream(&[pair.public_key().clone()], &mut input, &mut output)
                        .unwrap(),
                    7
                );
                assert!(input.failed);
                assert_eq!(
                    cipher.decrypt_blob(pair.private_key(), &output).unwrap(),
                    b"payload"
                );
            }
        }

        #[test]
        fn decrypt_stream_retries_interrupted_reads_including_terminal_eof() {
            let (cipher, pair, encoded) = fixture();
            for offset in read_exact_sites(&encoded)
                .map(|(offset, _)| offset)
                .into_iter()
                .chain([encoded.len()])
            {
                let mut input = FaultReader::new(&encoded, offset, io::ErrorKind::Interrupted);
                let mut output = Vec::new();
                assert_eq!(
                    cipher
                        .decrypt_stream(pair.private_key(), &mut input, &mut output)
                        .unwrap(),
                    7
                );
                assert!(input.failed);
                assert_eq!(output, b"payload");
            }
        }

        #[test]
        fn decrypt_stream_preserves_non_eof_read_errors() {
            let (cipher, pair, encoded) = fixture();
            let mut failures = Vec::new();
            for (start, diagnostic) in read_exact_sites(&encoded)
                .into_iter()
                .chain([(encoded.len(), "terminal EOF")])
            {
                for offset in start..=start + usize::from(start < encoded.len()) {
                    let mut input =
                        FaultReader::new(&encoded, offset, io::ErrorKind::PermissionDenied);
                    let error = cipher
                        .decrypt_stream(pair.private_key(), &mut input, Vec::new())
                        .unwrap_err();
                    if !matches!(&error, FluxError::IoError { source } if source.kind() == io::ErrorKind::PermissionDenied && source.to_string() == "injected read failure")
                    {
                        failures.push(format!("{diagnostic} at {offset}: {error:?}"));
                    }
                }
            }
            assert!(failures.is_empty(), "{}", failures.join("\n"));
        }

        #[test]
        fn decrypt_stream_keeps_truncation_diagnostics() {
            let (cipher, pair, encoded) = fixture();
            for (start, diagnostic) in read_exact_sites(&encoded) {
                for offset in [start, start + 1] {
                    let error = cipher
                        .decrypt_stream(pair.private_key(), &encoded[..offset], Vec::new())
                        .unwrap_err();
                    assert!(
                        matches!(error, FluxError::InvalidInput { message } if message == diagnostic)
                    );
                }
            }
        }

        #[test]
        fn streams_validate_input_before_flushing() {
            let (cipher, pair, encoded) = fixture();
            let input = FaultReader::new(b"payload", 3, io::ErrorKind::PermissionDenied);
            let mut output = BufWriter::with_capacity(4096, RejectingWriter);
            let error = cipher
                .encrypt_stream(&[pair.public_key().clone()], input, &mut output)
                .unwrap_err();
            assert!(
                matches!(error, FluxError::IoError { source } if source.kind() == io::ErrorKind::PermissionDenied)
            );
            let mut bad_tag = encoded.clone();
            *bad_tag.last_mut().unwrap() ^= 1;
            let mut trailing = encoded.clone();
            trailing.push(0);
            for input in [&encoded[..encoded.len() - 1], &bad_tag[..], &trailing[..]] {
                let mut output = BufWriter::with_capacity(4096, RejectingWriter);
                let error = cipher
                    .decrypt_stream(pair.private_key(), input, &mut output)
                    .unwrap_err();
                assert!(matches!(
                    error,
                    FluxError::InvalidInput { .. } | FluxError::CryptoError { .. }
                ));
                assert_eq!(output.buffer(), b"payload");
            }
        }
    }

    #[test]
    fn all_registered_suites_encrypt_and_authenticate_a_complete_blob() {
        for suite in [
            RecipientSuite::HybridP256MlKem768,
            RecipientSuite::HybridP384MlKem1024,
            RecipientSuite::P256,
            RecipientSuite::P384,
            RecipientSuite::MlKem512,
            RecipientSuite::MlKem768,
            RecipientSuite::MlKem1024,
        ] {
            let pair = RecipientKeyPair::generate(suite).unwrap();
            let plaintext = b"all suites need a complete authenticated terminal record";
            let ciphertext = V2Cipher::default()
                .encrypt_blob(&[pair.public_key().clone()], plaintext)
                .unwrap();
            assert_eq!(V2Header::inspect(&ciphertext).unwrap().suite, suite);
            assert_eq!(
                V2Cipher::default()
                    .decrypt_blob(pair.private_key(), &ciphertext)
                    .unwrap(),
                plaintext
            );
            assert!(
                V2Cipher::default()
                    .decrypt_blob(pair.private_key(), &ciphertext[..ciphertext.len() - 1])
                    .is_err()
            );
        }
    }
}
