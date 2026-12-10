use super::*;

pub(super) fn build_header(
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

pub(super) fn read_retry<R: Read>(input: &mut R, bytes: &mut [u8]) -> io::Result<usize> {
    loop {
        match input.read(bytes) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

pub(super) fn read_exact_or_truncated<R: Read>(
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

pub(super) fn read_header<R: Read>(input: &mut R) -> Result<Vec<u8>> {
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

pub(super) fn parse_header(encoded: &[u8]) -> Result<ParsedHeader> {
    let content = parse_header_content(encoded)?;
    let header_len = content.len();
    let full_hash = sha256(&encoded[..8 + header_len]);
    let mut cursor = Cursor::new(content);
    let (suite, file_id, chunk_size, recipient_count) = parse_header_fields(&mut cursor)?;
    let recipients = parse_recipient_wraps(&mut cursor, suite, recipient_count)?;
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

fn parse_header_content(encoded: &[u8]) -> Result<&[u8]> {
    if encoded.len() < 8 || &encoded[..4] != ENVELOPE_MAGIC {
        return Err(FluxError::invalid_input("Not a V2 envelope"));
    }
    let header_len = u32::from_be_bytes(encoded[4..8].try_into().unwrap()) as usize;
    if !(24..=MAX_HEADER_BYTES).contains(&header_len) || encoded.len() < 8 + header_len {
        return Err(FluxError::invalid_input("Invalid or truncated V2 header"));
    }
    Ok(&encoded[8..8 + header_len])
}

fn parse_header_fields(cursor: &mut Cursor<'_>) -> Result<(RecipientSuite, [u8; 16], u32, usize)> {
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
    Ok((suite, file_id, chunk_size, recipient_count))
}

fn parse_recipient_wraps(
    cursor: &mut Cursor<'_>,
    suite: RecipientSuite,
    recipient_count: usize,
) -> Result<Vec<RecipientWrap>> {
    let mut recipients = Vec::with_capacity(recipient_count);
    for _ in 0..recipient_count {
        recipients.push(parse_recipient_wrap(cursor, suite, recipients.last())?);
    }
    Ok(recipients)
}

fn parse_recipient_wrap(
    cursor: &mut Cursor<'_>,
    suite: RecipientSuite,
    previous: Option<&RecipientWrap>,
) -> Result<RecipientWrap> {
    let id: [u8; 32] = cursor.take(32)?.try_into().unwrap();
    let material = cursor.take_len_bytes()?.to_vec();
    let public = keys::public_from_material(suite, material, id)?;
    let enc = cursor.take_len_bytes()?.to_vec();
    let wrapped_dek = cursor.take_len_bytes()?.to_vec();
    if wrapped_dek.len() != WRAPPED_DEK_BYTES || enc.len() != expected_enc_len(suite) {
        return Err(FluxError::invalid_input("Invalid V2 recipient wrap length"));
    }
    validate_enc(suite, &enc)?;
    if previous.is_some_and(|r| r.public.key_id() >= public.key_id()) {
        return Err(FluxError::invalid_input("Noncanonical V2 recipient order"));
    }
    Ok(RecipientWrap {
        public,
        enc,
        wrapped_dek,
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
