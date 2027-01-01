//! # FluxEncrypt
//!
//! Versioned recipient encryption for Rust applications. New encryption uses a
//! P-256 + ML-KEM-768 hybrid recipient by default. The original RSA API remains
//! available for reading and migrating existing data.
//!
//! ## Features
//!
//! - **V2 recipient encryption**: Typed HPKE suites with a hybrid default, plus
//!   explicit classical and post-quantum profiles
//! - **Bounded streaming**: Authenticated records, a required terminal record,
//!   and staged file output
//! - **Legacy compatibility**: Explicit RSA key and ciphertext APIs
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use fluxencrypt::{RecipientKeyPair, RecipientSuite, V2Cipher};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let keypair = RecipientKeyPair::generate(RecipientSuite::default())?;
//! let cipher = V2Cipher::default();
//!
//! let plaintext = b"Hello, FluxEncrypt!";
//! let ciphertext = cipher.encrypt_blob(&[keypair.public_key().clone()], plaintext)?;
//!
//! let decrypted = cipher.decrypt_blob(keypair.private_key(), &ciphertext)?;
//! assert_eq!(plaintext, &decrypted[..]);
//! # Ok(())
//! # }
//! ```
//!
//! ## Module Organization
//!
//! - [`v2`] - New recipient encryption, key bundles, and authenticated envelopes
//! - [`encryption`] and [`keys`] - Legacy RSA encryption and key management
//! - [`mod@env`] - Environment-based secret management
//! - [`stream`] - Legacy RSA streaming encryption
//! - [`config`] - Configuration options and builders
//! - [`error`] - Error types and handling

#![deny(missing_docs)]
#![deny(unsafe_code)]
#![warn(clippy::all)]
#![allow(clippy::result_large_err)]
#![warn(rust_2018_idioms)]

pub mod config;
pub mod encryption;
pub mod env;
pub mod error;
pub mod keys;
// Windows file creation needs a descriptor installed atomically via Win32.
// Keep the audited FFI isolated behind a safe constructor in this module.
#[cfg_attr(windows, allow(unsafe_code))]
mod secure_temp;
pub mod stream;
pub mod symmetric;
pub mod v2;

// Re-export commonly used types
pub use config::Config;
pub use encryption::HybridCipher;
pub use error::{FluxError, Result};
// Internal CLI infrastructure; not part of the documented public API.
#[doc(hidden)]
pub use secure_temp::{publication_path, secure_tempfile_in};
pub use symmetric::SymmetricCipher;
pub use v2::{
    RecipientKeyPair, RecipientPrivateKey, RecipientPublicKey, RecipientSuite, V2Cipher, V2Header,
};

use encryption::hybrid::HybridCipher as InternalHybridCipher;
use keys::{KeyPair, PrivateKey, PublicKey};
use std::path::Path;
use stream::{FileStreamCipher, StreamCipher};

/// Current version of the FluxEncrypt library
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Compatibility facade with explicit v2 methods alongside the legacy RSA API.
#[derive(Debug)]
pub struct Cryptum {
    config: Config,
    hybrid_cipher: InternalHybridCipher,
    stream_cipher: StreamCipher,
    file_cipher: FileStreamCipher,
}

impl Cryptum {
    /// Create a new Cryptum instance with custom configuration
    pub fn new(config: Config) -> Result<Self> {
        config.validate()?;

        Ok(Self {
            hybrid_cipher: InternalHybridCipher::new(config.clone()),
            stream_cipher: StreamCipher::new(config.clone()),
            file_cipher: FileStreamCipher::new(config.clone()),
            config,
        })
    }

    /// Create a new Cryptum instance with default configuration
    pub fn with_defaults() -> Result<Self> {
        Self::new(Config::default())
    }

    /// Create a Cryptum instance with a configuration builder
    pub fn builder() -> CryptumBuilder {
        CryptumBuilder::new()
    }

    /// Get the current configuration
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Generate a legacy RSA key pair for compatibility with existing data.
    pub fn generate_keypair(&self, key_size: usize) -> Result<KeyPair> {
        KeyPair::generate(key_size)
    }

    /// Generate a typed v2 recipient key pair. The default suite is the
    /// P-256 + ML-KEM-768 hybrid profile.
    pub fn generate_recipient_keypair(&self, suite: RecipientSuite) -> Result<RecipientKeyPair> {
        RecipientKeyPair::generate(suite)
    }

    /// Encrypt a bounded v2 blob using the recipients' typed suite.
    pub fn encrypt_v2(
        &self,
        recipients: &[RecipientPublicKey],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        V2Cipher::new(self.config.clone()).encrypt_blob(recipients, plaintext)
    }

    /// Decrypt a v2 blob with no fallback to legacy RSA.
    pub fn decrypt_v2(&self, private: &RecipientPrivateKey, ciphertext: &[u8]) -> Result<Vec<u8>> {
        V2Cipher::new(self.config.clone()).decrypt_blob(private, ciphertext)
    }

    /// Encrypt using the legacy RSA envelope. Use `encrypt_v2` for new data.
    pub fn encrypt(&self, public_key: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.hybrid_cipher.encrypt(public_key, plaintext)
    }

    /// Decrypt a legacy RSA envelope. Use `decrypt_v2` for v2 data.
    pub fn decrypt(&self, private_key: &PrivateKey, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.hybrid_cipher.decrypt(private_key, ciphertext)
    }

    /// Encrypt a file using the legacy RSA stream format.
    pub fn encrypt_file<P: AsRef<Path>>(
        &self,
        input_path: P,
        output_path: P,
        public_key: &PublicKey,
    ) -> Result<u64> {
        self.file_cipher
            .encrypt_file(input_path, output_path, public_key, None)
    }

    /// Decrypt a file using the legacy RSA stream format.
    pub fn decrypt_file<P: AsRef<Path>>(
        &self,
        input_path: P,
        output_path: P,
        private_key: &PrivateKey,
    ) -> Result<u64> {
        self.file_cipher
            .decrypt_file(input_path, output_path, private_key, None)
    }

    /// Encrypt a file using the legacy RSA stream format and progress callback.
    pub fn encrypt_file_with_progress<P: AsRef<Path>>(
        &self,
        input_path: P,
        output_path: P,
        public_key: &PublicKey,
        progress: stream::ProgressCallback,
    ) -> Result<u64> {
        self.file_cipher
            .encrypt_file(input_path, output_path, public_key, Some(progress))
    }

    /// Decrypt a file using the legacy RSA stream format and progress callback.
    pub fn decrypt_file_with_progress<P: AsRef<Path>>(
        &self,
        input_path: P,
        output_path: P,
        private_key: &PrivateKey,
        progress: stream::ProgressCallback,
    ) -> Result<u64> {
        self.file_cipher
            .decrypt_file(input_path, output_path, private_key, Some(progress))
    }

    /// Access the legacy RSA hybrid cipher for advanced operations.
    pub fn hybrid_cipher(&self) -> &InternalHybridCipher {
        &self.hybrid_cipher
    }

    /// Access the legacy RSA stream cipher for advanced operations.
    pub fn stream_cipher(&self) -> &StreamCipher {
        &self.stream_cipher
    }

    /// Access the legacy RSA file cipher for advanced operations.
    pub fn file_cipher(&self) -> &FileStreamCipher {
        &self.file_cipher
    }

    /// Get the legacy RSA batch processor for multiple file operations.
    pub fn batch_processor(&self) -> stream::BatchProcessor {
        stream::BatchProcessor::new(self.config.clone())
    }
}

/// Builder for configuring and creating Cryptum instances
#[derive(Debug, Default)]
pub struct CryptumBuilder {
    config_builder: config::ConfigBuilder,
}

impl CryptumBuilder {
    /// Create a new Cryptum builder
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the cipher suite for legacy RSA envelopes
    pub fn cipher_suite(mut self, cipher_suite: config::CipherSuite) -> Self {
        self.config_builder = self.config_builder.cipher_suite(cipher_suite);
        self
    }

    /// Set the RSA key size (see [`Config::rsa_key_size`])
    pub fn rsa_key_size(mut self, key_size: config::RsaKeySize) -> Self {
        self.config_builder = self.config_builder.rsa_key_size(key_size);
        self
    }

    /// Set the memory limit
    pub fn memory_limit_mb(mut self, limit: usize) -> Self {
        self.config_builder = self.config_builder.memory_limit_mb(limit);
        self
    }

    /// Set the hardware acceleration flag (see [`Config::hardware_acceleration`])
    pub fn hardware_acceleration(mut self, enable: bool) -> Self {
        self.config_builder = self.config_builder.hardware_acceleration(enable);
        self
    }

    /// Set the stream chunk size
    pub fn stream_chunk_size(mut self, size: usize) -> Self {
        self.config_builder = self.config_builder.stream_chunk_size(size);
        self
    }

    /// Set the secure memory flag (see [`Config::secure_memory`])
    pub fn secure_memory(mut self, enable: bool) -> Self {
        self.config_builder = self.config_builder.secure_memory(enable);
        self
    }

    /// Build the Cryptum instance
    pub fn build(self) -> Result<Cryptum> {
        let config = self.config_builder.build()?;
        Cryptum::new(config)
    }
}

/// Convenience function to create a Cryptum instance with default settings
pub fn cryptum() -> Result<Cryptum> {
    Cryptum::with_defaults()
}
