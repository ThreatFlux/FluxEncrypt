//! # FluxEncrypt Async
//!
//! Async/await support for the FluxEncrypt encryption SDK, providing non-blocking
//! encryption and decryption operations suitable for high-concurrency applications.
//!
//! ## Features
//!
//! - **Async Encryption/Decryption**: V2 recipient encryption on blocking workers
//! - **Streaming Support**: Process large files asynchronously without blocking
//! - **Concurrent Processing**: Handle multiple operations simultaneously
//! - **Tokio Integration**: Full compatibility with the Tokio async runtime
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use fluxencrypt_async::AsyncV2Cipher;
//! use fluxencrypt::v2::RecipientSuite;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Generate the default P-256 + ML-KEM-768 recipient key pair
//!     let keypair = AsyncV2Cipher::generate_keypair_async(RecipientSuite::default()).await?;
//!
//!     // Create async cipher
//!     let cipher = AsyncV2Cipher::default();
//!
//!     // Encrypt data asynchronously
//!     let plaintext = b"Hello, async FluxEncrypt!";
//!     let ciphertext = cipher.encrypt_blob_async(&[keypair.public_key().clone()], plaintext).await?;
//!
//!     // Decrypt data asynchronously
//!     let decrypted = cipher.decrypt_blob_async(keypair.private_key(), &ciphertext).await?;
//!     assert_eq!(plaintext, &decrypted[..]);
//!
//!     Ok(())
//! }
//! ```
//!
//! [`AsyncHybridCipher`] remains available for explicit legacy RSA operations.

#![deny(missing_docs)]
#![deny(unsafe_code)]
#![warn(clippy::all)]
#![allow(clippy::result_large_err)]
#![warn(rust_2018_idioms)]

pub mod futures;
pub mod tokio;
pub mod v2;

// Re-export commonly used types
pub use crate::tokio::AsyncHybridCipher;
pub use crate::v2::AsyncV2Cipher;
pub use fluxencrypt::Config;

/// Current version of the FluxEncrypt Async library
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
