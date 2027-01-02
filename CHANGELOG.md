# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Some versions have no section here. [GitHub Releases](https://github.com/ThreatFlux/FluxEncrypt/releases) has the notes
of those from 0.7.4 on. To see what changed in an earlier one, compare its tag with the
one before, for example [0.7.2 with 0.7.3](https://github.com/ThreatFlux/FluxEncrypt/compare/v0.7.2...v0.7.3).

## [Unreleased]

## [0.10.3] - 2027-01-01

### Fixed

- The CLI's `--config` option selects the configuration file. It was accepted
  and ignored.
- The settings that `config set` stores are now defaults for the other commands;
  before, nothing read them. Flags win over the key environment variables, which
  win over the file. `verify` does not read those variables.
  Check an existing file with `config show`: files written by earlier versions
  contain `continue_on_error: true`, which now takes effect. New files store
  `false`, which matches the batch commands.
- An unreadable configuration file, an unknown setting or an invalid value stops
  the command. `config show` and `config reset` also stop if the system cannot look
  up the file; they reported it as missing and succeeded. `config set` no longer
  replaces a file that it cannot parse with defaults, and limits
  `default_chunk_size` to the 1 MiB that v2 accepts.
- The commands that `config show`, `config init` and the error for a missing key or
  output directory suggest name the file of `--config`, quoted if necessary: for
  PowerShell on Windows, and for a POSIX shell elsewhere.
- `BatchProcessor::sequential` stops at the first failed file when
  `continue_on_error` is false. It went on and reported success. The error names
  the file; one from the system or another library is returned as it is, and the log
  names the file. A parallel legacy batch starts no other file after a failure; it
  returned the error only after it had processed every file.
- `BatchProcessor` and legacy RSA batches refuse to start when two outputs share a
  path or an output would replace an input. They overwrote the file and reported
  success. V2 batches already refused. Hard links count as the same file, and an
  output whose path uses a link to a missing file or folder is refused, because
  the batch could create the target. `BatchProcessor::check_outputs`
  runs the same check on its own.
- The batch and stream commands and `verify` read legacy RSA keys from
  `keygen --legacy-rsa --base64`, and `info` recognises them. Only `encrypt` and
  `decrypt` did. All of them take a key in PEM or DER, or in base64 of either;
  `decrypt` did not read DER private keys. `info --show-raw` shows a binary public
  key in base64.
- Encryption and decryption refuse an output that would replace the configuration
  file or a key file that the settings, the environment or the command line name.
  `fluxencrypt::stream::would_replace` makes the comparison. If the system cannot
  tell which file a key is, an existing output is refused with that reason.
  `BatchProcessor::output_path` gives the output that a batch writes for an input.
- `FileStreamCipher` and the commands that use it refuse an output that would
  replace the input. They emptied the file before they read it.
- `config set` and `config init` read a file first whose path becomes valid only
  when they create its folder, such as `new/../config.json`. They replaced it.
- `BatchConfig::max_parallel` and `--max-parallel` limit legacy RSA batches. They
  used the whole Rayon thread pool whatever the limit was.
- A legacy batch in which a file failed no longer ends with "completed
  successfully".
- `PrivateKey::crt_coefficient()` returns the CRT coefficient, the inverse of the
  second prime modulo the first. It returned the first prime.
- `EnvSecret` also zeroizes the original value that it keeps, not only the
  decoded bytes. The temporary copies made for a secret that fails to decode, or
  is not UTF-8, are avoided or wiped.

### Changed

- The batch and stream commands read `FLUXENCRYPT_PUBLIC_KEY` or
  `FLUXENCRYPT_PRIVATE_KEY` when `--key` is not given, as `encrypt` and `decrypt`
  do. An empty variable counts as not set if a key is stored.
- `--continue-on-error` and `--flatten` accept `=true` or `=false`, so that they
  can override a stored setting.
- The dependency requirements are raised to `subtle` 2.6.1, `serde_json` 1.0.158 and
  `thiserror` 2.0.28. On Windows, the SDK now uses `same-file` 1.0.6 to compare files.

## [0.10.0]

This feature release adds a way to check private key storage requirements
before exporting a key. The SDK, async crate and CLI move together to 0.10.0.
The default recipient suite and key and envelope formats are unchanged.

If you upgrade from a version before 0.8.0 and exchange raw RSA keys with
the SDK, update your direct `rsa` dependency to 0.10. The key type change
first shipped in [v0.8.0](https://github.com/ThreatFlux/FluxEncrypt/releases/tag/v0.8.0).

### Added

- `RecipientPrivateKey::encoded_len()` reports the binary FXK2 bundle length
  without copying private material. Tests compare it with the serialized
  size for all seven recipient suites.
- The Windows recovery test stores a disposable P-384 + ML-KEM-1024 bundle
  in Credential Manager, reopens it and decrypts a test message within the
  same logon session. Use binary secret storage for the 1,740-byte bundle.
  Encoding it as Base64 and then UTF-16 exceeds the 2,560-byte limit.

### Changed

- Updated AWS-LC, HPKE, ML-KEM, rand_chacha, Tokio and libc dependencies.
  The new Windows keyring dependencies are used only by tests.
- Refreshed the pinned CI, code scanning and release actions.

## [0.8.0] - 2026-11-12

### Changed

- Upgrade RustCrypto RSA to 0.10 and AWS-LC to 1.19. The `PrivateKey::new`,
  `PublicKey::new` and `inner()` accessors now use RSA 0.10 key types; callers
  that exchange underlying RSA keys must upgrade their direct `rsa` dependency.
  Key encoding, minimal big-endian integer exports and RSA-OAEP SHA-512 wire
  formats stay compatible. Private decryption continues to use AWS-LC.
- Use the current operating-system RNG and PKCS#8 encoding APIs, and extend
  the private-operation guard to cover RSA 0.10 method names.

## [0.7.10] - 2026-10-21

### Fixed
- `release.yml` writes the Windows archive's `.sha256` file with an LF line
  ending, like the Unix archives' files. Every
  `fluxencrypt-cli-windows-amd64.zip.sha256` asset published so far (0.7.7 to
  0.7.9) ends in CRLF, so `shasum -a 256 -c` and macOS `sha256sum -c` report
  the archive as missing; check one with
  `tr -d '\r' < fluxencrypt-cli-windows-amd64.zip.sha256 | shasum -a 256 -c`
  (the hash itself is correct).

## [0.7.9] - 2026-10-06

No library, async or CLI code changed; the crates behave exactly as 0.7.8.

### Added
- The CLI container image is now published to
  `ghcr.io/threatflux/fluxencrypt` for `linux/amd64` and `linux/arm64` and
  signed with keyless cosign. The new `docker.yml` workflow builds the
  distroless image from the root `Dockerfile` on every push to `main` (tags
  `main` and the short commit SHA) and every release tag (tag `X.Y.Z`, and
  `X.Y`, `X` and `latest` when it is the newest release of that line). The
  image is pushed by digest and tagged only after each platform passed its
  smoke test (key generation and an encrypt/decrypt roundtrip) and its Trivy
  scan, and cosign signed it. An SPDX SBOM for each platform is kept with the
  run. Pull requests build and test `linux/amd64` without pushing. When a
  release is cut with `GITHUB_TOKEN` instead of the automation App,
  auto-release now dispatches `docker.yml` on the new tag as well as
  `release.yml`.

### Changed
- When CHANGELOG.md has no section for a release and the auto-release notes
  list no features or fixes, `release.yml` now writes the commits since the
  previous tag into the GitHub Release instead of leaving only a heading.
- Dependabot pull requests now carry its default labels (`dependencies` plus
  the ecosystem), which it creates when missing, instead of custom labels that
  did not exist in the repository.

## [0.7.8] - 2026-10-06

No library, async or CLI code changed; the crates behave exactly as 0.7.7.

### Changed
- Dependabot no longer proposes semver-major updates of `pkcs8`, `sha2` and
  `rand`. `rsa` 0.9.x needs `pkcs8` 0.10, `sha2` 0.10 and `rand` 0.8, so those
  majors cannot build until the `rsa` 0.10 migration. Minor and patch updates
  still arrive.

## [0.7.7] - 2026-10-06

### Changed
- Pinned the build toolchain to Rust 1.99.0 with `rust-toolchain.toml` (the MSRV
  stays 1.97.1), refreshed dependencies (including `thiserror` 2.0.21, `tokio`
  1.53.2, `clap` 4.6.7, `log` 0.4.34 and `rand` 0.8.8) and updated the pinned
  GitHub Actions.
- Releases now come from tag-triggered `release.yml`: it builds the CLI for six
  targets, attaches CycloneDX SBOMs, and publishes `fluxencrypt`,
  `fluxencrypt-async` and `fluxencrypt-cli` to crates.io through trusted
  publishing (OIDC) instead of a stored registry token. `release.yml` and
  `auto-release.yml` both accept `dry_run`. The manual prepare-release workflow
  that pushed directly to `main` is gone.
- The `Dockerfile` and `docker/Dockerfile` runtimes are now
  `gcr.io/distroless/cc-debian13:nonroot` (no shell or package manager, uid
  65532, `tini` as PID 1), and CI builds and smoke-tests all three Dockerfiles.
- CI hardening: Codecov uploads use OIDC, checkouts no longer persist
  credentials, CodeQL also analyzes the workflows, and Dependabot covers Cargo,
  GitHub Actions and Docker.

### Fixed
- The Windows GNU target builds with the current MinGW toolchain again, and the
  outstanding lint findings are resolved.

## [0.7.6] - 2026-08-12

### Changed
- Bumped every declared dependency to its latest stable release, raising each
  requirement's minimum to that version so the declared floor matches the
  lockfile. Requirements stay caret ranges, so patch and minor updates continue
  to resolve normally; `Cargo.lock` remains the source of exact versions.
- Documented why `pkcs8`, `sha2` and `rand` stay on 0.10/0.10/0.8: `rsa` 0.9.x is
  the latest stable release line (0.10 is still a release candidate) and its
  public API is built on `pkcs8` 0.10, `digest` 0.10 and `rand_core` 0.6.
- Refreshed the lockfile again to the latest stable releases and raised the
  `futures` requirement to 0.3.34. Everything else was already at its latest
  stable version; `generic-array` stays on 0.14.7 because `crypto-common` 0.1.7
  pins it exactly.

### Removed
- Dropped the unused `num-bigint` and `num-traits` dependencies; neither was
  referenced anywhere in the source.

### Fixed
- The RSA key component length test no longer fails about 1% of runs: it keeps
  exact widths for the modulus and primes and bounds the private exponent and
  CRT coefficient, whose encodings can drop a leading zero byte.

## [0.7.5] - 2026-08-02

### Changed
- Updated the supported Rust toolchain and MSRV to 1.97.1.
- Refreshed Rust dependencies and the locked dependency graph.
- Updated Docker builder images to Rust 1.97.1.

## [0.5.0] - 2025-12-30

### Added
- **SymmetricCipher**: New simple AES-256-GCM encryption for secret storage (API tokens, MFA secrets, database credentials)
- **Cryptum**: Unified API providing single interface for all encryption operations
- **CryptumBuilder**: Fluent builder pattern for configuring Cryptum instances
- Python-compatible CLI features for easier integration
- String data encryption/decryption via `--data` flag
- Base64 encoded output by default for text-friendly handling
- Raw binary output option via `--raw` flag
- Base64 encoded keys support via `--base64` flag in keygen
- 4096-bit RSA keys as new secure default (upgraded from 2048-bit)
- Major code refactoring for reduced complexity
- Split large modules into focused, maintainable files
- Enhanced CLI user experience with better output formatting
- Improved error handling and validation
- `generate_key()` method for SymmetricCipher to create random encryption keys

### Changed
- **BREAKING**: Default RSA key size increased from 2048 to 4096 bits
- **BREAKING**: CLI output format changed to base64 by default
- **BREAKING**: Minimum supported Rust version (MSRV) is now 1.89.0
- Refactored codebase structure for better maintainability
- Enhanced security with pinned GitHub Actions versions
- Improved temporary file handling with secure permissions
- Updated documentation to reflect current functionality
- Version bump to 0.5.0 (major feature release)

### Security
- Upgraded to 4096-bit RSA keys by default for enhanced security
- Pinned GitHub Actions to specific versions to prevent supply chain attacks
- Secure temporary file creation with proper permissions
- Memory-safe cryptographic operations
- Automatic secret zeroization
- Constant-time implementations for critical operations

### Fixed
- Documentation build issues resolved
- Test failures addressed
- CLI help text now matches actual functionality
- Corrected examples to use current API
- Fixed clippy warnings for Rust 1.92.0 compatibility
- Integration tests now run without `#[ignore]` attributes

### Performance
- Optimized key generation for 4096-bit keys
- Improved streaming encryption performance
- Better memory management in large file operations

## [0.1.3] - 2024-09-06

### Added
- Complete CLI implementation with all major commands
- String data encryption support via `--data` flag
- Base64 output format as default
- Raw binary output option via `--raw` flag
- Base64 key storage option via `--base64` flag
- 4096-bit RSA key generation by default
- Enhanced user experience with progress indicators
- Comprehensive test coverage
- Security audit compliance

### Changed
- Default RSA key size upgraded to 4096 bits
- CLI output format defaults to base64 encoding
- Improved error messages and user feedback
- Enhanced key management capabilities

### Security  
- Upgraded cryptographic defaults for better security
- Secure random number generation
- Protected memory operations

## [0.1.0] - 2024-12-XX

### Added
- Initial release of FluxEncrypt
- Hybrid encryption support (RSA-OAEP + AES-GCM)
- Stream processing capabilities
- Environment-based secret management
- Command line interface
- Async/await support
- Comprehensive test suite
- Performance benchmarks
- Security audit compliance

### Features
- AES-256-GCM symmetric encryption
- RSA-OAEP asymmetric encryption
- PBKDF2 key derivation
- Batch file processing
- Memory protection with zeroization
- Hardware acceleration support
- Cross-platform compatibility

### Documentation
- Complete API documentation
- Usage examples and tutorials
- Security best practices guide
- Performance optimization tips
- CLI usage guide

### Infrastructure
- Continuous integration with GitHub Actions
- Automated security scanning
- Code quality checks with Clippy
- Dependency vulnerability scanning
- Automated release process
