use super::*;

impl V2Cipher {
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
        let (count, total) = seal_data_records(
            &key,
            &mut input,
            &mut output,
            &file_id,
            &header_hash,
            chunk_size,
        )?;
        seal_terminal_record(&key, &mut output, &file_id, &header_hash, count, total)?;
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
        let dek = recipient_data_key(private, &header)?;
        let key = body_key(&dek)?;
        let mut count = 0u64;
        let mut total = 0u64;
        loop {
            let frame = read_frame(&mut input, count, header.metadata.chunk_size as usize)?;
            let mut ciphertext = Zeroizing::new(vec![0u8; frame.plain_len + RECORD_TAG_BYTES]);
            read_exact_or_truncated(&mut input, &mut ciphertext, "Truncated V2 record")?;
            let plaintext = open_record(
                &key,
                &header.metadata.file_id,
                &header.full_hash,
                frame.record_type,
                count,
                frame.plain_len as u32,
                &mut ciphertext,
            )?;
            if frame.record_type == TERMINAL_RECORD {
                validate_terminal(&mut input, plaintext, count, total)?;
                output.flush()?;
                return Ok(total);
            }
            let next_total = checked_segment_total(total, frame.plain_len)?;
            output.write_all(plaintext)?;
            total = next_total;
            count += 1;
        }
    }
}

fn seal_data_records<R: Read, W: Write>(
    key: &LessSafeKey,
    input: &mut R,
    output: &mut W,
    file_id: &[u8; 16],
    header_hash: &[u8; 32],
    chunk_size: usize,
) -> Result<(u64, u64)> {
    let mut buffer = Zeroizing::new(vec![0u8; chunk_size]);
    let mut count = 0u64;
    let mut total = 0u64;
    loop {
        let n = read_retry(input, &mut buffer[..])?;
        if n == 0 {
            break;
        }
        if count >= MAX_SEGMENT_RECORDS {
            return Err(FluxError::invalid_input("V2 segment size limit exceeded"));
        }
        let next_total = checked_segment_total(total, n)?;
        write_record(
            key,
            output,
            file_id,
            header_hash,
            DATA_RECORD,
            count,
            &buffer[..n],
        )?;
        count += 1;
        total = next_total;
    }
    Ok((count, total))
}

fn seal_terminal_record<W: Write>(
    key: &LessSafeKey,
    output: &mut W,
    file_id: &[u8; 16],
    header_hash: &[u8; 32],
    count: u64,
    total: u64,
) -> Result<()> {
    let mut terminal = [0u8; 16];
    terminal[..8].copy_from_slice(&count.to_be_bytes());
    terminal[8..].copy_from_slice(&total.to_be_bytes());
    write_record(
        key,
        output,
        file_id,
        header_hash,
        TERMINAL_RECORD,
        count,
        &terminal,
    )
}

fn recipient_data_key(
    private: &RecipientPrivateKey,
    header: &ParsedHeader,
) -> Result<Zeroizing<[u8; 32]>> {
    if header.metadata.suite != private.suite() {
        return Err(FluxError::key("V2 recipient suite mismatch"));
    }
    let recipient = header
        .recipients
        .iter()
        .find(|r| r.public.key_id() == private.public_key().key_id())
        .ok_or_else(|| FluxError::key("V2 recipient not present"))?;
    unwrap_dek(private, recipient, &header.preheader_hash)
}

struct RecordFrame {
    record_type: u8,
    plain_len: usize,
}

fn read_frame<R: Read>(input: &mut R, count: u64, chunk_size: usize) -> Result<RecordFrame> {
    let mut frame = [0u8; 13];
    read_exact_or_truncated(input, &mut frame, "V2 terminal record missing or truncated")?;
    let record_type = frame[0];
    let index = u64::from_be_bytes(frame[1..9].try_into().unwrap());
    let plain_len = u32::from_be_bytes(frame[9..13].try_into().unwrap()) as usize;
    if index != count
        || count > MAX_SEGMENT_RECORDS
        || (record_type == DATA_RECORD && count >= MAX_SEGMENT_RECORDS)
    {
        return Err(FluxError::invalid_input("V2 record index out of order"));
    }
    if (record_type == DATA_RECORD && (plain_len == 0 || plain_len > chunk_size))
        || (record_type == TERMINAL_RECORD && plain_len != 16)
        || (record_type != DATA_RECORD && record_type != TERMINAL_RECORD)
    {
        return Err(FluxError::invalid_input("Invalid V2 record type or length"));
    }
    Ok(RecordFrame {
        record_type,
        plain_len,
    })
}

fn validate_terminal<R: Read>(
    input: &mut R,
    plaintext: &[u8],
    count: u64,
    total: u64,
) -> Result<()> {
    let expected_count = u64::from_be_bytes(plaintext[..8].try_into().unwrap());
    let expected_total = u64::from_be_bytes(plaintext[8..16].try_into().unwrap());
    if expected_count != count || expected_total != total {
        return Err(FluxError::invalid_input(
            "V2 terminal count or length mismatch",
        ));
    }
    let mut extra = [0u8; 1];
    if read_retry(input, &mut extra)? != 0 {
        return Err(FluxError::invalid_input(
            "Trailing bytes after V2 terminal record",
        ));
    }
    Ok(())
}

fn checked_segment_total(total: u64, amount: usize) -> Result<u64> {
    total
        .checked_add(amount as u64)
        .filter(|&value| value <= MAX_SEGMENT_BYTES)
        .ok_or_else(|| FluxError::invalid_input("V2 segment size limit exceeded"))
}
