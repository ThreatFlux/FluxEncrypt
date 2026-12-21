# FluxEncrypt

[![CI](https://github.com/ThreatFlux/FluxEncrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/ThreatFlux/FluxEncrypt/actions/workflows/ci.yml)
[![Security Audit](https://github.com/ThreatFlux/FluxEncrypt/actions/workflows/security.yml/badge.svg)](https://github.com/ThreatFlux/FluxEncrypt/actions/workflows/security.yml)
[![Crates.io](https://img.shields.io/crates/v/fluxencrypt.svg)](https://crates.io/crates/fluxencrypt)
[![Codacy Badge](https://app.codacy.com/project/badge/Grade/f7735393ff1e4afab40895af059ad36b)](https://app.codacy.com/gh/ThreatFlux/FluxEncrypt/dashboard?utm_source=gh&utm_medium=referral&utm_content=&utm_campaign=Badge_grade)
[![codecov](https://codecov.io/gh/ThreatFlux/FluxEncrypt/graph/badge.svg?token=4xESkaVrry)](https://codecov.io/gh/ThreatFlux/FluxEncrypt)
[![Documentation](https://docs.rs/fluxencrypt/badge.svg)](https://docs.rs/fluxencrypt)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A Rust SDK and CLI for recipient encryption of blobs, files, and streams. New v2 keys use P-256 + ML-KEM-768 hybrid HPKE to wrap one AES-256-GCM data key per file or segment. Existing RSA ciphertext remains readable through the legacy APIs.

## Authors

- **Wyatt Roersma** - Lead Developer
- **Claude Code** - AI Assistant Developer  
- **Codex** - Architecture Consultant

*Developed for the ThreatFlux Organization*

## Features

### 🔐 Core Encryption
- **Versioned recipient envelope**: P-256 + ML-KEM-768 by default; P-384 + ML-KEM-1024, P-256, P-384, and ML-KEM-512/768/1024 are explicit choices
- **AES-256-GCM records**: One fresh data key per file or bounded segment, with an authenticated header and terminal record
- **Multiple recipients**: One independent HPKE wrap per recipient around the same data key
- **Legacy RSA-OAEP**: Explicit key selection retains access to existing data
- **Symmetric Cipher**: Simple AES-256-GCM for secret storage (API tokens, MFA secrets, etc.)
- **Key Derivation**: PBKDF2 and Argon2 support for secure key generation
- **Base64 Encoding**: Default base64 output for easy handling in text environments
- **Unified API**: `Cryptum` exposes v2 methods alongside its source-compatible RSA methods

### 🚀 Performance
- **Stream Processing**: Handle large files and data streams efficiently
- **Batch Operations**: Process multiple files with parallel execution
- **Bounded Memory**: Files and streams are processed in bounded records
- **Hardware Acceleration**: Leverages hardware crypto instructions

### 🔧 Developer Experience
- **Simple API**: Intuitive interface for common use cases
- **Flexible Configuration**: Customizable security parameters
- **String Data Support**: Direct encryption/decryption of string data via CLI
- **Multiple Output Formats**: Binary v2 files and base64-encoded direct-data output
- **Comprehensive Examples**: Ready-to-use code samples
- **Excellent Documentation**: Detailed guides and API references

### 🛡️ Security
- **Memory Protection**: Transient v2 secret material is zeroized; exported private key bundles require protected storage
- **RSA timing**: Current `rsa 0.10.0` includes the [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) fix; private OAEP decryption uses AWS-LC. The published 0.5 compatibility harness retains an older RSA dependency; see [modernization notes](https://github.com/ThreatFlux/FluxEncrypt/blob/main/docs/MODERNIZATION.md).
- **Secure Random Generation**: Cryptographically secure randomness
- **Environment Integration**: Secure secret management from environment variables

### 📦 Async Support
- **Tokio Integration**: Full async/await support
- **Streaming Operations**: Process large datasets asynchronously
- **Concurrent Processing**: Handle multiple operations simultaneously

## Quick Start

### Installation

FluxEncrypt is published on [crates.io](https://crates.io/crates/fluxencrypt). The v2 examples below target this source tree; check the published release notes before selecting a registry version with v2 support. For a workspace checkout, add:

```toml
[dependencies]
fluxencrypt = { path = "../FluxEncrypt/fluxencrypt" }

# For async support
fluxencrypt-async = { path = "../FluxEncrypt/fluxencrypt-async" }
```

Build the v2 CLI from this checkout with `cargo install --path fluxencrypt-cli`.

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

The following `EnvSecretProvider`, `HybridCipher`, and `KeyPair` APIs retain the original RSA format for compatibility. V2 key bundles use `RecipientPublicKey::from_bytes` and `RecipientPrivateKey::from_bytes`; authenticate public bundles before encryption and keep private bundles in protected storage.

```rust
use fluxencrypt::env::EnvSecretProvider;

// Load keys from environment variables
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
    .hardware_acceleration(true)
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

// File operations with progress
crypto.encrypt_file("input.pdf", "output.enc", rsa_keypair.public_key())?;
crypto.decrypt_file("output.enc", "restored.pdf", rsa_keypair.private_key())?;
```

## Command Line Interface

The CLI chooses v2 for new keys. Supplying an existing RSA key explicitly selects legacy encryption or decryption:

```bash
# Install the CLI
cargo install --path fluxencrypt-cli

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

# Files are binary v2 envelopes; direct data is base64 by default.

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

V2 private bundles are unencrypted. `--password` is rejected for v2 keys; use a protected key store or restricted filesystem permissions. V2 decryption with `--output` never overwrites an existing file, whether the input is a binary envelope or base64 text. Surrounding whitespace in base64 input counts toward the encoded-size limit. `verify` with a private key checks the authenticated terminal record unless `--structure-only` is set; that flag checks only the header and skips content authentication even when a key is supplied. A stream reader may receive authenticated records before whole-stream completion and must discard them if the operation later returns an error. See [v2 wire format and threat model](docs/security/v2-encryption.md).

### Container Image

The published 0.8.5 image contains the legacy RSA CLI; the v2 changes in this source tree are not part of that image. The CLI is published to the GitHub Container Registry as
`ghcr.io/threatflux/fluxencrypt` for `linux/amd64` and `linux/arm64`. Each
release is tagged with its version (for example `0.8.5`); `0.8`, `0` and
`latest` point at the newest release of their line. `main` and the short
commit SHA follow the `main` branch. A tag is applied only after every
platform passed its smoke test and its Trivy scan and the image was signed
with keyless [cosign](https://github.com/sigstore/cosign). The image is
scratch-based (no shell), runs as the non-root user 65532, and its entrypoint is
the CLI:

```bash
# Verify the signature of a release image
cosign verify ghcr.io/threatflux/fluxencrypt:0.8.5 \
  --certificate-identity-regexp '^https://github\.com/ThreatFlux/FluxEncrypt/\.github/workflows/docker\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# Generate keys and encrypt a file in the current directory
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  ghcr.io/threatflux/fluxencrypt:0.8.5 keygen --output-dir ./keys
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work \
  ghcr.io/threatflux/fluxencrypt:0.8.5 encrypt --key ./keys/fluxencrypt_key.pub --input document.pdf --output document.pdf.enc
```

The [Compose example](docker/docker-compose.yml) defaults to
`ghcr.io/threatflux/fluxencrypt:0.8.5@sha256:ad807a8e6325bb423103c103c995f237bf59e58ea9b4c699617a989507555053`,
the verified multi-platform release index for source
`d2dc9bff3d3ede8ddb1125095dbd9f1fd721d55c`. The [0.8.5 image delivery](https://github.com/ThreatFlux/FluxEncrypt/actions/runs/47260119938)
records both-platform smoke tests, scans, SBOMs, signing and publication.
The [dated release and scan evidence](docs/security/dependency-security-rollup.md#released-image-and-consumer-status-2026-10-31)
retains the 2026-10-31 checkpoint and its scanner limits. Run from `docker/`:

```bash
mkdir -p data keys
FLUXENCRYPT_UID=$(id -u) FLUXENCRYPT_GID=$(id -g) docker compose run --rm fluxencrypt keygen
```

Set `FLUXENCRYPT_IMAGE` to a complete image reference when upgrading; prefer a
verified release tag and index digest together. The default stays on the verified
release until explicitly updated rather than following the mutable `latest` tag.
For a local scratch build, build `docker/Dockerfile` with a separate local tag
and select it with the same override:

```bash
docker build -f Dockerfile -t fluxencrypt-local:dev ..
FLUXENCRYPT_IMAGE=fluxencrypt-local:dev docker compose run --rm fluxencrypt --version
```

The optional `fluxencrypt-alpine` service builds `docker/Dockerfile.alpine` locally
as `fluxencrypt-local:alpine` (`pull_policy: build`). No published GHCR `:alpine`
tag is established by the release evidence; the scratch release's digest and
scan results do not cover this dynamic Alpine runtime. Use
`docker compose run --rm fluxencrypt-alpine --version` to build and run it.
These examples replace the repository's Docker Hub references; migration of
external Docker Hub consumers remains unverified.

## Configuration

`Config` retains options for the legacy RSA and symmetric APIs. The v2 cipher
uses `stream_chunk_size`; its `memory_limit_mb` contract is a scoped budget
for requested payload record-buffer capacities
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
use fluxencrypt::config::{Config, CipherSuite, KeyDerivation, RsaKeySize};

let config = Config::builder()
    .cipher_suite(CipherSuite::Aes256Gcm)
    .rsa_key_size(RsaKeySize::Rsa4096)
    .key_derivation(KeyDerivation::Pbkdf2 {
        iterations: 100_000,
        salt_len: 32,
    })
    .memory_limit_mb(256)
    .hardware_acceleration(true)
    .secure_memory(true)
    .build()?;
```

### Configuration Options

| Option | Default | Description |
|--------|---------|-------------|
| `cipher_suite` | `Aes256Gcm` | Symmetric encryption algorithm |
| `rsa_key_size` | `Rsa4096` | Legacy RSA key size |
| `memory_limit_mb` | `256` | Scoped v2 payload record-buffer budget in MiB (see above) |
| `hardware_acceleration` | `true` | Enable hardware crypto instructions |
| `stream_chunk_size` | `64KB` | Chunk size for streaming operations |
| `secure_memory` | `true` | Enable automatic secret zeroization |

## Performance Benchmarks

The repository benchmark compares 1 MiB v2 hybrid stream encryption and decryption with the current RSA path and reports envelope sizes. Results depend on host hardware and must be measured before making throughput claims. Run it with:

```bash
cd fluxencrypt && cargo bench
```

## Security Considerations

### Cryptographic Standards
- Uses NIST ML-KEM parameter sets, P-256/P-384, HPKE, and AES-256-GCM in a fixed suite registry
- The hybrid HPKE KEMs follow an IETF draft whose wire assignments may still change
- The v2 HPKE provider and full envelope require independent side-channel and protocol review before production security claims

### Memory Safety
- Transient v2 keys and data-encryption material are zeroized where held in application buffers
- Exported private key bundles remain unencrypted and require protected storage
- Secure random number generation

### Side-channel Resistance
- V2's hybrid combiner is supplied by the pinned HPKE provider; published vectors and roundtrip tests do not replace an independent review.
- RSA private-key timing risk remains; avoid remotely observable decryption endpoints until upstream supplies a patched stable release.
- An authenticated v2 segment does not by itself prove writer identity or prevent whole-segment deletion/replay; use a signed manifest or authenticated writer and trusted sequence state.

## Project Structure

```
fluxencrypt/
├── fluxencrypt/           # Core library
├── fluxencrypt-cli/       # Command line interface  
├── fluxencrypt-async/     # Async support
├── examples/              # Usage examples
├── benches/               # Performance benchmarks
├── tests/                 # Integration tests
└── docs/                  # Additional documentation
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
cargo run --example basic_encryption
cargo run --example file_encryption
```

The v2 envelope specification and log provenance contract are in [v2 encryption](docs/security/v2-encryption.md).

## Contributing

We welcome contributions! Please see our [Contributing Guidelines](CONTRIBUTING.md) for details.

### Development Setup

```bash
# Clone the repository
git clone https://github.com/ThreatFlux/fluxencrypt.git
cd fluxencrypt

# Install development dependencies
cargo install cargo-audit cargo-deny cargo-outdated

# Run tests
cargo test --all

# Run security audit
cargo audit

# Check for license compliance
cargo deny check
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Support

- **Documentation**: https://docs.rs/fluxencrypt
- **Issues**: https://github.com/ThreatFlux/fluxencrypt/issues
- **Discussions**: https://github.com/ThreatFlux/fluxencrypt/discussions

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for a detailed history of changes.

---

**FluxEncrypt** - Secure, Fast, Reliable Encryption for Rust Applications
