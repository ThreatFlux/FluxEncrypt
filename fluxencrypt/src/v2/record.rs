use super::*;

pub(super) fn body_key(dek: &[u8; 32]) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, dek)
        .map(LessSafeKey::new)
        .map_err(|_| FluxError::crypto("Invalid V2 data key"))
}

pub(super) fn record_nonce(file_id: &[u8; 16], index: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[..4].copy_from_slice(&file_id[..4]);
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

pub(super) fn record_aad(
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

pub(super) fn record_ciphertext_buffer(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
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

pub(super) fn write_record<W: Write>(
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

pub(super) fn open_record<'a>(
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
