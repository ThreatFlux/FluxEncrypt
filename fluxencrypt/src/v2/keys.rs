//! Versioned recipient key bundles for the v2 envelope.

use hpke::{Deserializable, Serializable, kem::Kem};
use ring::digest::{SHA256, digest};
use zeroize::Zeroizing;

use crate::error::{FluxError, Result};

/// Prefix of every v2 public or private recipient key bundle.
pub const KEY_BUNDLE_MAGIC: &[u8; 4] = b"FXK2";
const PUBLIC_KIND: u8 = 1;
const PRIVATE_KIND: u8 = 2;
const KEY_ID_DOMAIN: &[u8] = b"FluxEncrypt-v2-recipient-key-id\0";

/// The only recipient suites accepted by the v2 wire format.
///
/// Every variant has a fixed HPKE KEM, KDF, and AEAD; callers cannot combine
/// components or choose an unreviewed cross-pairing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RecipientSuite {
    /// The default post-quantum/traditional profile.
    #[default]
    HybridP256MlKem768,
    /// Explicit high-assurance post-quantum/traditional profile.
    HybridP384MlKem1024,
    /// Explicit classical-only P-256 profile.
    P256,
    /// Explicit classical-only P-384 profile.
    P384,
    /// Explicit post-quantum-only ML-KEM-512 profile.
    MlKem512,
    /// Explicit post-quantum-only ML-KEM-768 profile.
    MlKem768,
    /// Explicit post-quantum-only ML-KEM-1024 profile.
    MlKem1024,
}

impl RecipientSuite {
    /// Default suite when the caller explicitly chooses the PQ-only family.
    pub const fn pq_only_default() -> Self {
        Self::MlKem768
    }

    /// Stable KEM identifier encoded in keys and envelopes.
    pub const fn id(self) -> u16 {
        match self {
            Self::P256 => 0x0010,
            Self::P384 => 0x0011,
            Self::MlKem512 => 0x0040,
            Self::MlKem768 => 0x0041,
            Self::MlKem1024 => 0x0042,
            Self::HybridP256MlKem768 => 0x0050,
            Self::HybridP384MlKem1024 => 0x0051,
        }
    }

    /// Parse a stable suite identifier. Unknown suites fail closed.
    pub fn from_id(id: u16) -> Result<Self> {
        match id {
            0x0010 => Ok(Self::P256),
            0x0011 => Ok(Self::P384),
            0x0040 => Ok(Self::MlKem512),
            0x0041 => Ok(Self::MlKem768),
            0x0042 => Ok(Self::MlKem1024),
            0x0050 => Ok(Self::HybridP256MlKem768),
            0x0051 => Ok(Self::HybridP384MlKem1024),
            _ => Err(FluxError::invalid_input("Unknown v2 recipient suite")),
        }
    }

    /// Human-readable registry name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
            Self::HybridP256MlKem768 => "P-256+ML-KEM-768",
            Self::HybridP384MlKem1024 => "P-384+ML-KEM-1024",
        }
    }
}

/// Public recipient key with a cryptographically bound suite and key ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecipientPublicKey {
    pub(crate) suite: RecipientSuite,
    pub(crate) key_id: [u8; 32],
    pub(crate) material: Vec<u8>,
}

/// Private recipient key. Exported bytes must be protected as a secret.
#[derive(Clone)]
pub struct RecipientPrivateKey {
    pub(crate) public: RecipientPublicKey,
    pub(crate) secret: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for RecipientPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecipientPrivateKey")
            .field("suite", &self.public.suite)
            .field("key_id", &self.public.key_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// A matching public and private recipient key bundle.
#[derive(Debug)]
pub struct RecipientKeyPair {
    public: RecipientPublicKey,
    private: RecipientPrivateKey,
}

impl RecipientKeyPair {
    /// Generate a recipient key pair for an explicit suite.
    pub fn generate(suite: RecipientSuite) -> Result<Self> {
        use hpke::kem::{
            DhP256HkdfSha256, DhP384HkdfSha384, MlKem768, MlKem768P256, MlKem1024, MlKem1024P384,
        };
        match suite {
            RecipientSuite::HybridP256MlKem768 => generate::<MlKem768P256>(suite),
            RecipientSuite::HybridP384MlKem1024 => generate::<MlKem1024P384>(suite),
            RecipientSuite::P256 => generate::<DhP256HkdfSha256>(suite),
            RecipientSuite::P384 => generate::<DhP384HkdfSha384>(suite),
            RecipientSuite::MlKem512 => generate::<super::kem512::MlKem512>(suite),
            RecipientSuite::MlKem768 => generate::<MlKem768>(suite),
            RecipientSuite::MlKem1024 => generate::<MlKem1024>(suite),
        }
    }

    /// The public key. Safe to share with senders after authenticating its ID.
    pub fn public_key(&self) -> &RecipientPublicKey {
        &self.public
    }

    /// The private key. Keep this material under ordinary secret-key protections.
    pub fn private_key(&self) -> &RecipientPrivateKey {
        &self.private
    }
}

impl RecipientPublicKey {
    /// The selected suite.
    pub fn suite(&self) -> RecipientSuite {
        self.suite
    }

    /// SHA-256 key ID over the exact suite and public-key bytes.
    pub fn key_id(&self) -> &[u8; 32] {
        &self.key_id
    }

    /// Export a versioned public key bundle.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 2 + 32 + 2 + self.material.len());
        out.extend_from_slice(KEY_BUNDLE_MAGIC);
        out.push(PUBLIC_KIND);
        out.extend_from_slice(&self.suite.id().to_be_bytes());
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&(self.material.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.material);
        out
    }

    /// Import and fully validate a versioned public key bundle.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut input = bytes;
        let (kind, suite, id, material) = parse_common(&mut input)?;
        if kind != PUBLIC_KIND || !input.is_empty() {
            return Err(FluxError::invalid_input("Malformed v2 public key bundle"));
        }
        validate_public(suite, &material)?;
        if key_id(suite, &material) != id {
            return Err(FluxError::key("Recipient key ID mismatch"));
        }
        Ok(Self {
            suite,
            key_id: id,
            material,
        })
    }
}

impl RecipientPrivateKey {
    /// The selected suite.
    pub fn suite(&self) -> RecipientSuite {
        self.public.suite
    }

    /// The corresponding public key, including its key ID.
    pub fn public_key(&self) -> &RecipientPublicKey {
        &self.public
    }

    /// Size in bytes of the binary FXK2 bundle, without exporting secret data.
    /// Check this against the binary store's byte limit before export. Text
    /// encodings such as Base64 and UTF-16 require additional space.
    pub fn encoded_len(&self) -> usize {
        4 + 1 + 2 + 32 + 2 + self.public.material.len() + 2 + self.secret.len()
    }

    /// Export a versioned private key bundle. The returned bytes are secret;
    /// callers should zeroize them after use. Prefer `to_bytes_zeroizing`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(KEY_BUNDLE_MAGIC);
        out.push(PRIVATE_KIND);
        out.extend_from_slice(&self.public.suite.id().to_be_bytes());
        out.extend_from_slice(&self.public.key_id);
        out.extend_from_slice(&(self.public.material.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.public.material);
        out.extend_from_slice(&(self.secret.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.secret);
        out
    }

    /// Export a private key bundle that wipes its buffer when dropped.
    /// Store these unencrypted bytes with a binary secret API. To recover,
    /// pass the original bytes to [`Self::from_bytes`].
    pub fn to_bytes_zeroizing(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.to_bytes())
    }

    /// Import a private key, rederive its public key, and check its key ID.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut input = bytes;
        let (kind, suite, id, material) = parse_common(&mut input)?;
        if kind != PRIVATE_KIND || input.len() < 2 {
            return Err(FluxError::invalid_input("Malformed v2 private key bundle"));
        }
        let len = u16::from_be_bytes(input[..2].try_into().unwrap()) as usize;
        input = &input[2..];
        if input.len() != len {
            return Err(FluxError::invalid_input("Invalid v2 private key length"));
        }
        validate_private(suite, input, &material)?;
        if key_id(suite, &material) != id {
            return Err(FluxError::key("Recipient key ID mismatch"));
        }
        Ok(Self {
            public: RecipientPublicKey {
                suite,
                key_id: id,
                material,
            },
            secret: Zeroizing::new(input.to_vec()),
        })
    }
}

fn parse_common(input: &mut &[u8]) -> Result<(u8, RecipientSuite, [u8; 32], Vec<u8>)> {
    if input.len() < 41 || &input[..4] != KEY_BUNDLE_MAGIC {
        return Err(FluxError::invalid_input("Unknown v2 key bundle"));
    }
    let kind = input[4];
    let suite = RecipientSuite::from_id(u16::from_be_bytes(input[5..7].try_into().unwrap()))?;
    let id: [u8; 32] = input[7..39].try_into().unwrap();
    let len = u16::from_be_bytes(input[39..41].try_into().unwrap()) as usize;
    if input.len() < 41 + len {
        return Err(FluxError::invalid_input("Truncated v2 key bundle"));
    }
    let material = input[41..41 + len].to_vec();
    *input = &input[41 + len..];
    Ok((kind, suite, id, material))
}

fn key_id(suite: RecipientSuite, public: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(KEY_ID_DOMAIN.len() + 2 + public.len());
    input.extend_from_slice(KEY_ID_DOMAIN);
    input.extend_from_slice(&suite.id().to_be_bytes());
    input.extend_from_slice(public);
    digest(&SHA256, &input).as_ref().try_into().unwrap()
}

fn generate<K: Kem>(suite: RecipientSuite) -> Result<RecipientKeyPair> {
    let mut seed = Zeroizing::new([0u8; 64]);
    getrandom::fill(seed.as_mut())
        .map_err(|_| FluxError::crypto("Secure random key generation failed"))?;
    let (private, public) = K::derive_keypair(seed.as_ref());
    let material = public.to_bytes().to_vec();
    let public = RecipientPublicKey {
        suite,
        key_id: key_id(suite, &material),
        material,
    };
    // Serialize directly into the allocation that will be wiped on drop.
    // `to_bytes().to_vec()` leaves the provider's temporary byte array
    // containing the private scalar/seed on the stack.
    let mut secret = Zeroizing::new(vec![0u8; K::PrivateKey::size()]);
    private.write_exact(&mut secret);
    let private = RecipientPrivateKey {
        public: public.clone(),
        secret,
    };
    Ok(RecipientKeyPair { public, private })
}

macro_rules! dispatch_suite {
    ($suite:expr, $operation:ident, $($arg:expr),*) => {{
        use hpke::kem::{DhP256HkdfSha256, DhP384HkdfSha384, MlKem768, MlKem768P256, MlKem1024, MlKem1024P384};
        match $suite {
            RecipientSuite::HybridP256MlKem768 => $operation::<MlKem768P256>($($arg),*),
            RecipientSuite::HybridP384MlKem1024 => $operation::<MlKem1024P384>($($arg),*),
            RecipientSuite::P256 => $operation::<DhP256HkdfSha256>($($arg),*),
            RecipientSuite::P384 => $operation::<DhP384HkdfSha384>($($arg),*),
            RecipientSuite::MlKem512 => $operation::<super::kem512::MlKem512>($($arg),*),
            RecipientSuite::MlKem768 => $operation::<MlKem768>($($arg),*),
            RecipientSuite::MlKem1024 => $operation::<MlKem1024>($($arg),*),
        }
    }};
}

pub(crate) fn validate_public(suite: RecipientSuite, bytes: &[u8]) -> Result<()> {
    dispatch_suite!(suite, validate_public_for, bytes)
}

fn validate_public_for<K: Kem>(bytes: &[u8]) -> Result<()> {
    K::PublicKey::from_bytes(bytes).map_err(|_| FluxError::key("Invalid recipient public key"))?;
    Ok(())
}

fn validate_private(suite: RecipientSuite, secret: &[u8], public: &[u8]) -> Result<()> {
    dispatch_suite!(suite, validate_private_for, secret, public)
}

fn validate_private_for<K: Kem>(secret: &[u8], public: &[u8]) -> Result<()> {
    let private = K::PrivateKey::from_bytes(secret)
        .map_err(|_| FluxError::key("Invalid recipient private key"))?;
    let derived = K::sk_to_pk(&private);
    if derived.to_bytes().as_slice() != public {
        return Err(FluxError::key("Recipient public/private key mismatch"));
    }
    Ok(())
}

pub(crate) fn public_from_material(
    suite: RecipientSuite,
    material: Vec<u8>,
    id: [u8; 32],
) -> Result<RecipientPublicKey> {
    validate_public(suite, &material)?;
    if key_id(suite, &material) != id {
        return Err(FluxError::key("Recipient key ID mismatch"));
    }
    Ok(RecipientPublicKey {
        suite,
        key_id: id,
        material,
    })
}
