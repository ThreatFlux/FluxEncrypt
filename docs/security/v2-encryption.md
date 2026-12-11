# FluxEncrypt v2 recipient encryption

This document fixes the v2 key and envelope bytes. All integers are unsigned
big-endian. Parsers reject unknown versions, suites, duplicate or unsorted
recipients, noncanonical lengths, missing terminal records, and trailing bytes.
There is no fallback to RSA after a v2 prefix or authentication failure.

## Suite registry

| Suite ID / HPKE KEM | Mode | HPKE KDF | HPKE AEAD | Body AEAD |
| --- | --- | --- | --- | --- |
| `0x0050` MLKEM768-P256 | default hybrid | SHAKE128 `0x0010` | AES-256-GCM `0x0002` | AES-256-GCM |
| `0x0051` MLKEM1024-P384 | explicit high assurance hybrid | HKDF-SHA384 `0x0002` | AES-256-GCM | AES-256-GCM |
| `0x0010` P-256 | explicit classical only | HKDF-SHA256 `0x0001` | AES-256-GCM | AES-256-GCM |
| `0x0011` P-384 | explicit classical only | HKDF-SHA384 `0x0002` | AES-256-GCM | AES-256-GCM |
| `0x0040` ML-KEM-512 | explicit PQ only | HKDF-SHA256 `0x0001` | AES-256-GCM | AES-256-GCM |
| `0x0041` ML-KEM-768 | explicit PQ only; PQ-only family default | SHAKE128 `0x0010` | AES-256-GCM | AES-256-GCM |
| `0x0042` ML-KEM-1024 | explicit PQ only | HKDF-SHA384 `0x0002` | AES-256-GCM | AES-256-GCM |

Only these exact tuples are valid. In particular, ML-KEM-512 is never implicit.
The Rust API exposes `RecipientSuite::pq_only_default()` as ML-KEM-768 for
callers who explicitly choose the PQ-only family; the overall default remains
the P-256 + ML-KEM-768 hybrid suite.
The two hybrid KEMs are the concrete pairings in
[draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05).
No arbitrary curve × ML-KEM combination is accepted. The wire IDs and this
provider revision are draft-dependent; a later draft change needs a new v2
suite ID or envelope version and separate migration review.

The pinned `hpke` provider supplies all suites except ML-KEM-512. That suite
uses the same HPKE key schedule through a KEM adapter backed by RustCrypto
`ml-kem` 0.3.7. Its key derivation uses the draft's SHAKE256
`LabeledDerive(ikm, "DeriveKeyPair", "", 64)` with KEM ID `0x0040`; the 64-byte
private-key seed, 800-byte public key, and 768-byte encapsulation are the draft
wire sizes. Published receiver vectors and end-to-end tests qualify the
implementation, but these tests are not an independent side-channel or protocol
audit. The PQ/hybrid provider and full envelope need independent security review
before a production security claim is made.

## Typed key bundles

Public bundle bytes are:

```
"FXK2" | kind=1:u8 | suite:u16 | key_id:[u8;32] |
public_len:u16 | public_key:[u8;public_len]
```

Private bundle bytes are the same prefix with `kind=2`, followed by
`private_len:u16 | private_key:[u8;private_len]`. The private key is a seed for
the ML-KEM and hybrid KEMs, or an HPKE serialized scalar for classical curves.
The public key is rederived from the private key on import; a mismatch or
noncanonical length fails. `key_id` is SHA-256 of
`"FluxEncrypt-v2-recipient-key-id\0" | suite:u16 | public_key`.

These private bundle bytes are **unencrypted secrets**. Store them with
restricted filesystem permissions or a secret manager. A CLI password option
must reject v2 rather than silently write an unprotected key. Public bundles
must be authenticated by the application before encryption; a substituted
recipient bundle redirects future ciphertexts to the substitute key.

The CLI serializes v2 key generation for one basename and stages both bundles
before publication. An ordinary second-file publication error triggers an
attempt to restore the previous public bundle. A forced rotation still changes
two separate filenames:
a reader during publication, or a crash between the two renames, can observe a
mismatched pair. Stop readers during rotation, back up the old pair, and verify
that the new public bundle matches the private bundle before distribution. The
hidden `.fluxencrypt-keygen-locks-v2` directory on Unix (or
`.fluxencrypt-keygen-locks` on Windows) retains one lock file per public
basename so later CLI processes lock the same file, including filesystem name
aliases. Use a trusted output directory: publishers with directory write access
can affect its lock namespace as well as the key files.
On Linux, keygen rejects an output directory with a POSIX access or default
ACL before creating lock artifacts. ACL inheritance can grant named users or
groups more access to a lock than to the output directory. Existing lock
directories and files with POSIX ACLs are also rejected. Use a setgid output
directory with ordinary group permissions for shared publishing. Linux keygen
needs procfs mounted at `/proc/self/fd` to inspect ACLs through pinned `O_PATH`
handles and to repair an owned mode-000 lock directory. It fails explicitly
before creating lock artifacts if that prerequisite is missing.
On macOS, private key and plaintext staging rejects output directories with
extended ACLs before creating a named staging inode. The new inode's ACL is
checked before writing secrets. Staging fails if the access policy cannot be
verified. This covers private key export and decrypted plaintext output. Use
an output directory whose owner and path components are trusted: they must not
change its ACL or swap the checked path during staging.
On every Unix target, staging also verifies the opened temporary file is mode
0600 before writing; filesystems that broaden that mode are rejected.

If an output directory changes from private to shared, its existing Unix lock
directory and lock files can still have private permissions. Before allowing
the newly authorized publishers to generate keys, stop every keygen process
using that output directory and confirm none still holds a lock. As a trusted
operator, verify that `.fluxencrypt-keygen-locks-v2` is the expected directory
under the intended output directory, then move that entire directory into a
private backup outside the output directory. Keep all publishers stopped during
the move: a process using the old lock files and one using newly created files
would otherwise have different locks for the same basename. Run one keygen
operation under a fresh basename as an authorized publisher to create the new
lock directory without rotating an existing key pair. Verify that each intended
publisher can access it before resuming concurrent key generation. Retain the
backup until the new lock namespace and key pair have been checked. Do not
change a live lock file's
permissions or remove an active lock directory.

## Envelope header

An encrypted segment starts with:

```
"FXE2" | header_len:u32 | header[header_len]
header = version=2:u8 | suite:u16 | file_id:[u8;16] |
         chunk_size:u32 | recipient_count:u8 | recipient[recipient_count]
recipient = key_id:[u8;32] | public_len:u16 | public_key |
            enc_len:u16 | HPKE_enc | wrap_len:u16 | HPKE_wrapped_DEK
```

`header_len` is at most 256 KiB. There are 1–32 recipients in ascending key-ID
order, all with one suite. Each public bundle, key ID, encapsulation length,
and wrapped-key length is validated. `chunk_size` is 1–1,048,576 bytes. A
fresh random 16-byte `file_id` and a fresh random 32-byte data-encryption key
(DEK) are generated for every invocation/segment, including after restart.
The selected HPKE KEM runs once per recipient. Every recipient independently
wraps the **same** DEK; the body is encrypted once. There is no extra classical
or PQ recovery wrap in hybrid mode.

The canonical *preheader* is the v2 magic, version, suite, file ID, chunk size,
count, and ordered `(key_id, public_len, public_key)` tuples, without wraps.
For each recipient, HPKE Base-mode `info` is the domain string
`"FluxEncrypt-v2-HPKE-wrap\0"`, the SHA-256 preheader hash, that recipient's
key ID, and its full public key. The HPKE wrap AAD is the domain
`"FluxEncrypt-v2-HPKE-AAD\0"`, the same preheader hash, key ID, public key,
and full HPKE encapsulation. The wrap plaintext is the 32-byte DEK; with
AES-256-GCM the wrapped value is 48 bytes. This avoids a circular hash while
binding recipient set, suite, both hybrid public components, file ID, and
the complete encapsulation. The body commits the complete encoded header,
including every recipient's encapsulation and wrap, through its SHA-256 hash.

## Body records and completion

```
record = type:u8 | index:u64 | plaintext_len:u32 |
         ciphertext:[u8;plaintext_len+16]
type 0 = data; type 1 = terminal
```

Indices start at zero and are strictly sequential. The terminal index equals
the data-record count and its 16-byte plaintext is
`data_record_count:u64 | total_plaintext_bytes:u64`. The terminal is mandatory,
and any bytes after it are an error. Every data record is 1–`chunk_size` bytes.
Segments allow at most 2²⁴ data records and 2⁴⁰ plaintext bytes, including
those exact limits. Callers must start a new segment with a new DEK and file ID
rather than resume an old one.
The record cap stays below the 2²⁴·⁵ AES-GCM messages-per-key guidance in
[RFC 9053 §4.1.1](https://www.rfc-editor.org/rfc/rfc9053.html#section-4.1.1);
the 1 TiB aggregate plaintext cap is a separate product limit.
The AES-GCM nonce is `file_id[0..4] | index:u64`, unique under this DEK because
indices cannot repeat. The record AAD is the domain
`"FluxEncrypt-v2-record\0" | SHA256(complete_encoded_header) | file_id |
type | index | plaintext_len`.

The streaming decryptor may release each individually authenticated record,
but only successful return proves a complete stream. Callers must buffer or
stage stream output when they need all-or-nothing delivery. File decryption
writes to an adjacent temporary file and publishes it only after the terminal
record, totals, and EOF have passed. File encryption also stages its output.
The blob API is limited to 512 KiB plaintext; streams and files use bounded
records.

## Payload record-buffer budget

The v2 `Config::memory_limit_mb` contract bounds requested payload record
buffer capacities in MiB (1,048,576 bytes). It conservatively reserves two chunk-sized buffers plus
one 16-byte GCM tag, requiring
`2 * chunk_size + 16 <= memory_limit_mb * 1024 * 1024`. Encryption uses
`Config::stream_chunk_size` and must reject an over-budget reservation before
writing any output, including the header. Decryption uses the envelope's
advertised `chunk_size`, independently of the decryptor's configured chunk size
or actual record lengths, and must reject an over-budget reservation before
writing plaintext. With a 1 MiB budget, 700 KiB and 512 KiB chunks are too large;
524,280-byte chunks exactly fit the reservation.

This does not bound actual allocator overhead or total-process RSS.
Caller-owned input/output buffers, HPKE/provider allocations, and bounded
header structures are excluded. The reservation is conservative even when an implementation reuses record storage.
It does not change the wire format or its existing chunk-size and header bounds.

Legacy `Config::validate` is unchanged; accepting a chunk no larger than the
memory setting does not establish the two-buffer-plus-tag v2 reservation.

## Authenticated log integration contract

An application that records a sequence of encrypted segments needs a signed
manifest and durable sequence state outside this envelope. One concrete
integration profile is one Ed25519 signer per authorized writer and an
append-only entry for each completed segment. Encode an entry exactly as:

```
"FluxEncrypt-v2-log-entry\0" |
log_id_len:u8 | log_id:[u8;log_id_len] |
writer_key_id:[u8;32] | sequence:u64 | file_id:[u8;16] |
envelope_len:u64 | envelope_sha256:[u8;32] |
previous_entry_sha256:[u8;32]
```

`log_id` is a nonempty, application-assigned stable identifier of at most 255
bytes. `writer_key_id` is SHA-256 of the signer's exact 32-byte Ed25519 public
key. `sequence` starts at zero and increases by one without gaps for each
`log_id`. `file_id` is the v2 header's segment identifier. `envelope_len` and
`envelope_sha256` cover **all bytes** of the finalized v2 file or blob,
including its header, terminal record, and any trailing bytes. Sign the exact
entry bytes with Ed25519. `previous_entry_sha256` is 32 zero bytes for the
first entry and SHA-256 of the previous canonical entry bytes afterward.
Store the signature alongside the entry; never serialize fields from a
language-dependent structure or ambiguous JSON representation for signing.

An authorized-writer registry must bind `writer_key_id` to a pinned public
key and permission for `log_id`, independently of the encrypted data and
manifest. A single serialized append transaction (or an equivalent
compare-and-swap with a unique `(log_id, sequence)` constraint) must commit
the entry, signature, and new trusted head `(sequence, entry_sha256)` together.
Keep that head in durable storage that an attacker who can replace the log
cannot also roll back. For multiple writers, use one sequencer for a shared
`log_id` or give each writer a distinct log and authenticated aggregation
policy. Reject a repeated `file_id` within a log.

Before trusting playback, verify the authorized signer, each entry's
signature, consecutive sequence and previous-entry hash, and the expected
trusted head. Copy the complete envelope into a private, immutable snapshot
that untrusted writers cannot modify. Check the exact envelope length and
SHA-256 of that snapshot, then decrypt that same snapshot to a staged
destination. Require successful terminal and EOF validation, and compare the
authenticated v2 `file_id` with the signed entry. Release or process plaintext
only after these checks pass. When reading only a suffix,
start from a separately trusted checkpoint with its sequence and entry hash.

The envelope alone cannot detect a deleted final segment or replay of a
previously valid segment. A manifest without a protected head cannot detect a
rolled-back whole log. A signed manifest proves an authorized signing key was
used; it cannot prevent an authorized or compromised writer from signing
false, reordered, or omitted events. The application must define writer-key
rotation and revocation in its authenticated registry.

## Threat model, migration, and rotation

Hybrid recipient encryption protects a DEK if either KEM component remains
secure. It does not authenticate the writer, prove no entire segment was
deleted, or stop replay of a previously valid whole segment. The signed
manifest profile above supplies one integration path for those properties.
The cleartext header reveals the suite, recipient key IDs and public keys,
record size, and approximate plaintext length to anyone who can read the
envelope.
Multi-recipient members can decrypt and then re-encrypt or reorder whole
segments; only writer authentication and trusted sequence state address this.

Legacy RSA key and ciphertext readers remain available explicitly. A v2
ciphertext is recognized by `FXE2`, parsed as v2, and never retried as RSA
after any v2 error. Re-encrypt legacy data into v2 with a new recipient key
bundle and fresh DEK. A legacy RSA stream truncated at a record boundary may
decrypt successfully to only an authenticated prefix. Before retiring the old
ciphertext or keys, establish completeness against an independent trusted
original or a previously recorded expected plaintext length and digest; a
legacy-to-v2 round trip alone cannot establish it. Rotate recipients by
decrypting and writing a new v2 segment with fresh key material and updated
trusted manifest. Retain old private keys as long as historical ciphertext
access requires them.
