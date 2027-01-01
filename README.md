# FluxEncrypt

[![CI](https://github.com/ThreatFlux/FluxEncrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/ThreatFlux/FluxEncrypt/actions/workflows/ci.yml)
[![Security Audit](https://github.com/ThreatFlux/FluxEncrypt/actions/workflows/security.yml/badge.svg)](https://github.com/ThreatFlux/FluxEncrypt/actions/workflows/security.yml)
[![Crates.io](https://img.shields.io/crates/v/fluxencrypt.svg)](https://crates.io/crates/fluxencrypt)
[![Codacy Badge](https://app.codacy.com/project/badge/Grade/f7735393ff1e4afab40895af059ad36b)](https://app.codacy.com/gh/ThreatFlux/FluxEncrypt/dashboard?utm_source=gh&utm_medium=referral&utm_content=&utm_campaign=Badge_grade)
[![codecov](https://codecov.io/gh/ThreatFlux/FluxEncrypt/graph/badge.svg?token=4xESkaVrry)](https://codecov.io/gh/ThreatFlux/FluxEncrypt)
[![Documentation](https://docs.rs/fluxencrypt/badge.svg)](https://docs.rs/fluxencrypt)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.97.1%2B-orange.svg)](https://www.rust-lang.org)

A Rust SDK and CLI for recipient encryption of blobs, files, and streams. New v2 keys use P-256 + ML-KEM-768 hybrid HPKE to wrap one AES-256-GCM data key per file or segment. Existing RSA ciphertext remains readable through the legacy APIs.

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Library Usage](#library-usage)
- [Command Line Interface](#command-line-interface)
- [Container Image](#container-image)
- [Configuration](#configuration)
- [Benchmarks](#benchmarks)
- [Security Considerations](#security-considerations)
- [Project Structure](#project-structure)
- [Examples](#examples)
- [Contributing](#contributing)
- [Support](#support)
- [License](#license)

## Features

### Encryption
- **Versioned recipient envelope**: P-256 + ML-KEM-768 by default; P-384 + ML-KEM-1024, P-256, P-384, and ML-KEM-512/768/1024 are explicit choices
- **AES-256-GCM records**: One fresh data key per file or bounded segment, with an authenticated header and terminal record
- **Multiple recipients**: One independent HPKE wrap per recipient (up to 32) around the same data key
- **Legacy RSA-OAEP**: Explicit key selection retains access to existing data
- **Symmetric cipher**: AES-256-GCM for secret storage (API tokens, MFA secrets, etc.)

### Files, streams and async
- **Bounded memory**: Files and streams are processed in bounded records
- **Batch operations**: Process multiple files, in parallel with the default `parallel` feature
- **Tokio support**: `fluxencrypt-async` runs the same operations on Tokio

### Interfaces
- **Unified API**: `Cryptum` exposes v2 methods alongside its source-compatible RSA methods
- **CLI**: Encrypts files, stdin or string data; files are binary v2 envelopes and direct data is base64
- **Environment keys**: Load legacy RSA keys from environment variables

## Installation

```bash
cargo add fluxencrypt

# Async support (Tokio)
cargo add fluxencrypt-async

# Command line tool, installed as fluxencrypt-cli
cargo install fluxencrypt-cli --locked
```

The minimum supported Rust version is 1.97.1. The build compiles AWS-LC, so it
needs a C compiler; some targets also need CMake.

| `fluxencrypt` feature | Default | Effect |
|---------|---------|--------|
| `serde` | yes | Adds the `serde` and `serde_json` dependencies and `FluxError::SerializationError` |
| `parallel` | yes | Processes batches in parallel with Rayon |

`--no-default-features` drops both. The CLI and async crates enable `serde`
themselves.

## Library Usage

The snippets below omit the enclosing function. Each runs inside a function that
returns `Result<(), Box<dyn std::error::Error>>`.

### Basic Usage

```rust
use fluxencrypt::{RecipientKeyPair, RecipientSuite, V2Cipher};

let keypair = RecipientKeyPair::generate(RecipientSuite::default())?;

let cipher = V2Cipher::default();

let plaintext = b"Hello, FluxEncrypt!";
let ciphertext = cipher.encrypt_blob(&[keypair.public_key().clone()], plaintext)?;

let decrypted = cipher.decrypt_blob(keypair.private_key(), &ciphertext)?;
assert_eq!(plaintext, &decrypted[..]);
```

### Storing v2 private keys

Check `private_key.encoded_len()` against your secret store's binary byte limit.
Use `to_bytes_zeroizing()` to export the unencrypted bundle and
`RecipientPrivateKey::from_bytes` to import it. Protect the bytes as a secret.

On Windows, use the keyring's binary `set_secret` and `get_secret` methods.
A P-384 + ML-KEM-1024 bundle takes 1,740 bytes. Encoding it as Base64 and
then UTF-16 takes 4,640 bytes, exceeding the
[2,560-byte credential limit](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw).
See the [Windows recovery test](fluxencrypt/tests/v2_windows_credentials.rs)
for a session-only example.

### File Encryption

```rust
use fluxencrypt::{RecipientKeyPair, RecipientSuite, V2Cipher};

let pair = RecipientKeyPair::generate(RecipientSuite::default())?;
let cipher = V2Cipher::default();

// Output is staged until the encrypted file is complete.
cipher.encrypt_file(&[pair.public_key().clone()], "document.pdf", "document.fxe")?;

// Plaintext is published only after the terminal record and EOF authenticate.
cipher.decrypt_file(pair.private_key(), "document.fxe", "document_restored.pdf")?;
```

### Async Operations

```rust
use fluxencrypt::RecipientSuite;
use fluxencrypt_async::AsyncV2Cipher;

let pair = AsyncV2Cipher::generate_keypair_async(RecipientSuite::default()).await?;
let cipher = AsyncV2Cipher::default();

let ciphertext = cipher.encrypt_blob_async(&[pair.public_key().clone()], b"hello").await?;

let plaintext = cipher.decrypt_blob_async(pair.private_key(), &ciphertext).await?;
assert_eq!(plaintext, b"hello");
```

V2 async streams use at most 16 dedicated workers. When all are occupied,
another stream call returns a retryable I/O `WouldBlock` error.

Published v0.8.5 async RSA streams containing one unframed chunk can be
recovered with `AsyncHybridCipher::decrypt_legacy_unframed_stream_async` or
`AsyncFileStreamCipher::decrypt_legacy_unframed_file_async`. Current
length-framed streams use `decrypt_stream_async` or `decrypt_file_async`.
For migration, construct the async cipher with the original writer's
`Config::stream_chunk_size` when it exceeded the 64 KiB default. For example,
an 80 KiB single chunk written with a 128 KiB setting needs that larger
migration setting. The ciphertext read stays bounded to one configured
plaintext chunk (at most 512 KiB) plus RSA/GCM overhead; larger input is
rejected. Older multi-chunk streams were not reliably decodable by the previous
reader.

### Legacy RSA Key Management

The `EnvSecretProvider`, `HybridCipher`, and `KeyPair` APIs retain the original RSA format for compatibility. V2 key bundles use `RecipientPublicKey::from_bytes` and `RecipientPrivateKey::from_bytes`; authenticate public bundles before encryption and keep private bundles in protected storage.

```rust
use fluxencrypt::env::EnvSecretProvider;

// Load keys from environment variables. The names are yours to choose. Each
// value must be PEM text or a path to a PEM file. A path must contain a slash,
// such as ./key.pem or /etc/keys/key.pem; a bare key.pem is read as key text.
// DER keys are not accepted, in any encoding.
let provider = EnvSecretProvider::new();
let private_key = provider.get_private_key("FLUX_PRIVATE_KEY")?;
let public_key = provider.get_public_key("FLUX_PUBLIC_KEY")?;
```

### Symmetric Encryption for Secrets

For simple secret storage (API tokens, MFA secrets, database credentials):

```rust
use fluxencrypt::SymmetricCipher;

// Create cipher from a 32-byte hex-encoded key
let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
let cipher = SymmetricCipher::new(key)?;

// Encrypt a secret - output is base64 encoded
let encrypted = cipher.encrypt("my-api-token-secret")?;

// Decrypt it back
let decrypted = cipher.decrypt(&encrypted)?;

// Generate a new random key
let new_key = SymmetricCipher::generate_key();
```

### Unified Cryptum Interface

`Cryptum` exposes v2 methods while preserving its existing RSA method signatures:

```rust
use fluxencrypt::{Cryptum, RecipientSuite, cryptum};
use fluxencrypt::config::CipherSuite;

// Create with defaults
let crypto = cryptum()?;

// Or use the builder for custom configuration
let crypto = Cryptum::builder()
    .cipher_suite(CipherSuite::Aes256Gcm)
    .memory_limit_mb(256)
    .build()?;

// New recipient keys and encryption use the v2 profile.
let keypair = crypto.generate_recipient_keypair(RecipientSuite::default())?;
let ciphertext = crypto.encrypt_v2(&[keypair.public_key().clone()], b"secret data")?;
let plaintext = crypto.decrypt_v2(keypair.private_key(), &ciphertext)?;
assert_eq!(plaintext, b"secret data");

// Existing generate_keypair/encrypt/decrypt/encrypt_file methods accept RSA
// keys and retain their legacy wire format for source compatibility.
let rsa_keypair = crypto.generate_keypair(4096)?;

// Encrypt/decrypt data
let ciphertext = crypto.encrypt(rsa_keypair.public_key(), b"secret data")?;
let plaintext = crypto.decrypt(rsa_keypair.private_key(), &ciphertext)?;

// File operations; the `_with_progress` variants take a callback
crypto.encrypt_file("input.pdf", "output.enc", rsa_keypair.public_key())?;
crypto.decrypt_file("output.enc", "restored.pdf", rsa_keypair.private_key())?;
```

## Command Line Interface

The CLI chooses v2 for new keys. Supplying an existing RSA key explicitly selects legacy encryption or decryption:

```bash
# Generate a P-256 + ML-KEM-768 recipient key pair by default.
fluxencrypt-cli keygen --output-dir ./keys

# Generate a P-384 + ML-KEM-1024 key or base64-encoded bundles.
fluxencrypt-cli keygen --output-dir ./archive-keys --suite hybrid-p384-mlkem1024
fluxencrypt-cli keygen --output-dir ./base64-keys --base64

# Generate an independent recipient with the default suite for multi-recipient examples.
fluxencrypt-cli keygen --output-dir ./share-keys

# Select the PQ-only family (ML-KEM-768 is its default).
fluxencrypt-cli keygen --output-dir ./pq-keys --suite pq-only

# Encrypt a file for one or more recipients.
fluxencrypt-cli encrypt --key ./keys/fluxencrypt_key.pub --recipient ./share-keys/fluxencrypt_key.pub --input document.pdf --output document.fxe

# Encrypt string data directly (outputs base64 by default)
fluxencrypt-cli encrypt --key ./keys/fluxencrypt_key.pub --data "Hello, World!"

# Decrypt a file
fluxencrypt-cli decrypt --key ./keys/fluxencrypt_key.fek --input document.fxe --output document_restored.pdf

# Decrypt base64 string data directly
fluxencrypt-cli decrypt --key ./keys/fluxencrypt_key.fek --data "base64encodeddata..."

# Explicit legacy RSA generation and use
fluxencrypt-cli keygen --legacy-rsa --output-dir ./legacy-keys
fluxencrypt-cli decrypt --key ./legacy-keys/fluxencrypt_key.pem --input old.enc --output old.data

# Batch encrypt multiple files for the same recipient set
fluxencrypt-cli batch-encrypt --key ./keys/fluxencrypt_key.pub --recipient ./share-keys/fluxencrypt_key.pub --input-dir ./documents --output-dir ./encrypted

# Stream encrypt large files
fluxencrypt-cli stream-encrypt --key ./keys/fluxencrypt_key.pub --recipient ./share-keys/fluxencrypt_key.pub --input large-file.bin --output large-file.bin.fxe
```

`encrypt`, `batch-encrypt` and `stream-encrypt` read `FLUXENCRYPT_PUBLIC_KEY` when `--key` is not given; `decrypt`, `batch-decrypt` and `stream-decrypt` read `FLUXENCRYPT_PRIVATE_KEY`. Each may hold the key itself or a path to it. The commands not shown above are `batch-decrypt`, `stream-decrypt`, `info`, `verify`, `benchmark` and `config`; run `fluxencrypt-cli <command> --help` for their flags.

`config set` stores defaults for the other commands in a JSON file in your configuration directory (`~/.config/fluxencrypt/config.json` on Linux). `--config <FILE>` selects another file, for the `config` command and for all others:

```bash
fluxencrypt-cli config set default_public_key ./keys/fluxencrypt_key.pub
fluxencrypt-cli encrypt --input document.pdf --output document.fxe
fluxencrypt-cli --config ./project.json config set default_output_dir ./encrypted
```

| Setting | Default for |
|---------|-------------|
| `default_public_key` | `--key` of `encrypt`, `batch-encrypt` and `stream-encrypt` |
| `default_private_key` | `--key` of `decrypt`, `batch-decrypt`, `stream-decrypt` and `verify` |
| `default_output_dir` | `--output-dir` of the batch commands |
| `default_pattern` | `--pattern` of the batch commands: text that a file name must contain |
| `default_chunk_size` | `--chunk-size` of v2 `stream-encrypt`, from 1024 to 1048576 bytes |
| `use_parallel` | Whether batches run in parallel; `--max-parallel` above 1 overrides `false`. A v2 batch runs in parallel, and `--max-parallel` limits it, only if it continues on error; otherwise it processes one file at a time |
| `continue_on_error` | `--continue-on-error[=true\|false]` of the batch commands |
| `preserve_structure` | The opposite of `--flatten[=true\|false]` of the batch commands |
| `verbose` | `--verbose`; `--quiet` overrides it |

A batch that goes on after an error lists the failed files and ends with exit code 1. The exception is a legacy RSA batch with `--continue-on-error` on the command line, which keeps exit code 0; with the stored `continue_on_error` it ends with 1 too.

Flags win over the key environment variables, which win over the file. `verify` does not read those variables; it uses `--key` or the stored key. Each stored value that a command uses, except `verbose`, is named on standard error, unless `--quiet` is set. `config set` stores absolute paths; a relative path written into the file by hand is read from the file's own directory. No command except `config` and `keygen` replaces the configuration file or a key file that the settings, the environment or the command line name. An unreadable file, an unknown setting or an invalid value stops the command; only `config` still opens a file whose `default_chunk_size` is out of range, so that you can correct it. Where the system reports no configuration directory, as in the scratch container, only the `config` command uses `.fluxencrypt-config.json` in the working directory on its own; name the file with `--config` for the others.

V2 private bundles are unencrypted. `--password` is rejected for v2 keys; use a protected key store or restricted filesystem permissions. V2 decryption with `--output` never overwrites an existing file, whether the input is a binary envelope or base64 text. Surrounding whitespace in base64 input counts toward the encoded-size limit. `verify` with a private key checks the authenticated terminal record unless `--structure-only` is set; that flag checks only the header and skips content authentication even when a key is supplied. A stream reader may receive authenticated records before whole-stream completion and must discard them if the operation later returns an error. See [v2 wire format and threat model](docs/security/v2-encryption.md).

## Container Image

The CLI is published to the GitHub Container Registry as
`ghcr.io/threatflux/fluxencrypt` for `linux/amd64` and `linux/arm64`. Each
release is tagged with its version (for example `0.10.2`); `0.10`, `0` and
`latest` point at the newest release of their line. `main` and the full and
short commit SHAs follow the `main` branch. A tag is applied only after every
platform passed its smoke test and its Trivy scan and the image was signed
with keyless [cosign](https://github.com/sigstore/cosign). The image is
scratch-based (no shell), runs as the non-root user 65532, and its entrypoint is
the CLI:

```bash
# Verify the signature of a release image
cosign verify ghcr.io/threatflux/fluxencrypt:0.10 \
  --certificate-identity-regexp '^https://github\.com/ThreatFlux/FluxEncrypt/\.github/workflows/docker\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Generate keys and encrypt a file in the current directory
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  ghcr.io/threatflux/fluxencrypt:0.10 keygen --output-dir ./keys
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  ghcr.io/threatflux/fluxencrypt:0.10 encrypt --key ./keys/fluxencrypt_key.pub --input document.pdf --output document.fxe
```

The [Compose example](docker/docker-compose.yml) pins a release by tag and index
digest. Run it from `docker/`:

```bash
mkdir -p data keys
FLUXENCRYPT_UID=$(id -u) FLUXENCRYPT_GID=$(id -g) docker compose run --rm fluxencrypt keygen
```

To upgrade, set `FLUXENCRYPT_IMAGE` to a complete image reference; prefer a
verified release tag and index digest together. To run a local build instead,
give it its own tag and select it with the same override:

```bash
docker build -f Dockerfile -t fluxencrypt-local:dev ..
FLUXENCRYPT_IMAGE=fluxencrypt-local:dev docker compose run --rm fluxencrypt --version
```

The optional `fluxencrypt-alpine` service builds `docker/Dockerfile.alpine`
locally. No Alpine image is published, and the release scans do not cover it. Use
`docker compose run --rm fluxencrypt-alpine --version` to build and run it.

## Configuration

`Config` is shared by the v2 and legacy RSA APIs. The v2 cipher uses only
`stream_chunk_size` and `memory_limit_mb`. The latter is a scoped budget for
requested payload record-buffer capacities
in MiB (1,048,576 bytes). It conservatively reserves two chunk-sized
buffers plus a 16-byte GCM tag:
`2 * chunk_size + 16 <= memory_limit_mb * 1024 * 1024`. Encryption uses the
configured chunk size; decryption uses the envelope's advertised chunk size,
even when actual records are smaller. The contract requires rejection before
encryption writes a header or decryption writes plaintext when that reservation
exceeds the budget. It does not bound actual allocator overhead or
total-process RSS and excludes caller-owned buffers, HPKE/provider allocations,
and bounded header structures.

Legacy `Config::validate` remains unchanged and does not establish the v2
reservation by itself. Recipient suites are chosen through `RecipientSuite`:

```rust
use fluxencrypt::config::{CipherSuite, Config};

let config = Config::builder()
    .cipher_suite(CipherSuite::Aes256Gcm)
    .stream_chunk_size(256 * 1024)
    .memory_limit_mb(256)
    .build()?;
```

### Configuration Options

| Option | Default | Used by |
|--------|---------|-------------|
| `stream_chunk_size` | 64 KiB | V2 and legacy streams and files; v2 allows at most 1 MiB |
| `memory_limit_mb` | `256` | V2 record-buffer budget (see above); largest encrypted chunk accepted in a legacy RSA stream |
| `cipher_suite` | `Aes256Gcm` | Legacy RSA envelopes and streams only; v2 always uses AES-256-GCM |

`rsa_key_size`, `key_derivation`, `compression`, `hardware_acceleration` and
`secure_memory` are accepted for source compatibility and have no effect on
encryption. Pass the RSA key size to `generate_keypair` or `KeyPair::generate`.

## Benchmarks

```bash
make bench
```

This runs the Criterion suite, which includes 1 MiB stream and file comparisons
of v2 hybrid encryption with the legacy RSA path. Results depend on the host
hardware. See [v2 format size and throughput](docs/security/v2-performance.md)
for envelope sizes and how CI records the comparison.

## Security Considerations

### Cryptographic Standards
- Uses NIST ML-KEM parameter sets, P-256/P-384, HPKE, and AES-256-GCM in a fixed suite registry
- The hybrid HPKE KEMs follow an IETF draft whose wire assignments may still change
- The v2 HPKE provider and full envelope require independent side-channel and protocol review before production security claims

### Memory Safety
- Transient v2 keys and data-encryption material are zeroized where held in application buffers
- Exported private key bundles remain unencrypted and require protected storage
- Key generation, data keys and segment identifiers are seeded from the operating system's random number generator

### Side-channel Resistance
- V2's hybrid combiner is supplied by the pinned HPKE provider; published vectors and roundtrip tests do not replace an independent review.
- Legacy RSA decryption runs in AWS-LC, and the workspace uses `rsa` 0.10, the first series that fixes [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html). `PrivateKey::inner()` exposes the raw RustCrypto key, and operations on it do not go through AWS-LC. See [RSA private operations](docs/security/rsa-advisory.md).
- An authenticated v2 segment does not by itself prove writer identity or prevent whole-segment deletion/replay; use a signed manifest or authenticated writer and trusted sequence state.

## Project Structure

```
FluxEncrypt/
├── fluxencrypt/           # Core library, with its examples and benchmarks
├── fluxencrypt-cli/       # Command line interface
├── fluxencrypt-async/     # Tokio support
├── tests/                 # Integration, property and CLI end-to-end tests
├── compat/legacy-0-5/     # Compatibility check against the published 0.5.0 crate
├── docker/                # Alternate Dockerfiles and the Compose example
└── docs/security/         # V2 format specification and security notes
```

## Examples

The `fluxencrypt/examples/` directory contains:

- `basic_encryption.rs` - V2 hybrid blob encryption and decryption
- `file_encryption.rs` - V2 file encryption with authenticated completion
- `key_management.rs` - V2 typed key generation, export, and import
- `legacy_rsa.rs` - Explicit legacy RSA compatibility
- `environment_config.rs` - Environment-based legacy configuration without printing secrets

Run an example:

```bash
cargo run -p fluxencrypt --example basic_encryption
cargo run -p fluxencrypt --example file_encryption
```

The v2 envelope specification and log provenance contract are in [v2 encryption](docs/security/v2-encryption.md).

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the
toolchain, the checks to run and how releases work. Report vulnerabilities
privately, as described in the
[security policy](https://github.com/ThreatFlux/FluxEncrypt/security/policy).

```bash
git clone https://github.com/ThreatFlux/FluxEncrypt.git
cd FluxEncrypt
cargo test --locked --workspace --all-features
```

## Support

- **Documentation**: https://docs.rs/fluxencrypt
- **Issues**: https://github.com/ThreatFlux/FluxEncrypt/issues
- **Discussions**: https://github.com/ThreatFlux/FluxEncrypt/discussions
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)

## Authors

- **Wyatt Roersma** - Lead Developer
- **Claude Code** - AI Assistant Developer
- **Codex** - Architecture Consultant

*Developed for the ThreatFlux Organization*

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
