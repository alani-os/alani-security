//! Cryptographic provider, key, secret, digest, and proof contracts.

use crate::{
    validate_redaction, validate_security_label, DataClass, RedactionState, SecurityError,
    SecurityResult, SecurityRights, TraceContext,
};

/// Crypto metadata schema emitted by this crate version.
pub const CRYPTO_SCHEMA_VERSION: &str = "alani.security.crypto.v1";
/// Fixed digest length used by crypto skeleton metadata.
pub const DIGEST_LEN: usize = 32;
/// Maximum key identifier length.
pub const MAX_KEY_ID_LEN: usize = 128;
/// Maximum secret byte length represented by this skeleton.
pub const MAX_SECRET_LEN: usize = 4096;
/// Maximum provider label length.
pub const MAX_CRYPTO_LABEL_LEN: usize = 128;

/// Digest bytes.
pub type DigestBytes = [u8; DIGEST_LEN];

/// Digest algorithm identifier.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestAlgorithm {
    /// SHA-256 digest bytes.
    Sha256 = 0,
    /// SHA-384 digest bytes truncated or represented by provider metadata.
    Sha384 = 1,
    /// BLAKE3 host-mode fixture digest.
    Blake3Fixture = 2,
}

/// Key algorithm identifier.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyAlgorithm {
    /// Ed25519 signing key.
    Ed25519 = 0,
    /// X25519 key exchange key.
    X25519 = 1,
    /// AES-256-GCM key.
    Aes256Gcm = 2,
    /// HMAC-SHA256 key.
    HmacSha256 = 3,
    /// Host-mode fixture key.
    Fixture = 4,
}

/// AEAD/cipher suite identifier.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherSuite {
    /// No cipher suite.
    None = 0,
    /// AES-256-GCM.
    Aes256Gcm = 1,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305 = 2,
    /// Host-mode fixture cipher.
    Fixture = 3,
}

/// Key purpose.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyPurpose {
    /// Signing and verification.
    Signing = 0,
    /// Encryption and decryption.
    Encryption = 1,
    /// Message authentication.
    Mac = 2,
    /// Attestation.
    Attestation = 3,
    /// Randomness derivation.
    Randomness = 4,
    /// Host-mode fixture use.
    Fixture = 5,
}

/// Crypto operation kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoOperation {
    /// Generate random bytes.
    Random = 0,
    /// Compute digest.
    Digest = 1,
    /// Compute MAC.
    Mac = 2,
    /// Sign data.
    Sign = 3,
    /// Verify signature.
    Verify = 4,
    /// Encrypt data.
    Encrypt = 5,
    /// Decrypt data.
    Decrypt = 6,
    /// Attestation measurement.
    Attest = 7,
}

impl CryptoOperation {
    /// Returns `true` when this operation requires audit evidence.
    pub const fn requires_audit(self) -> bool {
        matches!(
            self,
            Self::Sign | Self::Decrypt | Self::Encrypt | Self::Attest
        )
    }
}

/// Crypto validation policy.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CryptoPolicy {
    /// Whether host-mode fixture algorithms are allowed.
    pub allow_fixture: bool,
    /// Whether digest/proof bytes must be nonzero.
    pub require_nonzero_proof: bool,
    /// Whether exportable key handles are allowed.
    pub allow_exportable_keys: bool,
    /// Maximum secret length.
    pub max_secret_len: usize,
}

impl CryptoPolicy {
    /// Default release/runtime policy.
    pub const DEFAULT: Self = Self {
        allow_fixture: false,
        require_nonzero_proof: true,
        allow_exportable_keys: false,
        max_secret_len: MAX_SECRET_LEN,
    };

    /// Host-mode fixture policy.
    pub const HOST_FIXTURE: Self = Self {
        allow_fixture: true,
        require_nonzero_proof: true,
        allow_exportable_keys: false,
        max_secret_len: MAX_SECRET_LEN,
    };

    /// Validates policy metadata.
    pub const fn validate(self) -> SecurityResult<()> {
        if self.max_secret_len == 0 || self.max_secret_len > MAX_SECRET_LEN {
            Err(SecurityError::InvalidCrypto)
        } else {
            Ok(())
        }
    }
}

impl Default for CryptoPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Key handle metadata. This is not key material.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyHandle<'a> {
    /// Key identifier.
    pub key_id: &'a str,
    /// Key algorithm.
    pub algorithm: KeyAlgorithm,
    /// Key purpose.
    pub purpose: KeyPurpose,
    /// Generation counter supplied by key management tooling.
    pub generation_counter: u64,
    /// Whether key material is exportable.
    pub exportable: bool,
    /// Whether the key has been revoked.
    pub revoked: bool,
    /// Key metadata classification.
    pub data_class: DataClass,
    /// Key metadata redaction state.
    pub redaction: RedactionState,
}

impl<'a> KeyHandle<'a> {
    /// Creates key handle metadata.
    pub const fn new(key_id: &'a str, algorithm: KeyAlgorithm, purpose: KeyPurpose) -> Self {
        Self {
            key_id,
            algorithm,
            purpose,
            generation_counter: 0,
            exportable: false,
            revoked: false,
            data_class: DataClass::Sensitive,
            redaction: RedactionState::SensitiveRedacted,
        }
    }

    /// Sets generation counter.
    pub const fn with_generation(mut self, generation_counter: u64) -> Self {
        self.generation_counter = generation_counter;
        self
    }

    /// Marks the key exportable or non-exportable.
    pub const fn exportable(mut self, exportable: bool) -> Self {
        self.exportable = exportable;
        self
    }

    /// Marks the key revoked or active.
    pub const fn revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Validates key metadata under policy.
    pub fn validate(self, policy: CryptoPolicy) -> SecurityResult<()> {
        policy.validate()?;
        validate_security_label(self.key_id, MAX_KEY_ID_LEN)?;
        if self.generation_counter == 0 {
            return Err(SecurityError::InvalidKey);
        }
        if self.revoked {
            return Err(SecurityError::InvalidKey);
        }
        if self.exportable && !policy.allow_exportable_keys {
            return Err(SecurityError::InvalidKey);
        }
        if matches!(self.algorithm, KeyAlgorithm::Fixture) && !policy.allow_fixture {
            return Err(SecurityError::InvalidKey);
        }
        if matches!(self.purpose, KeyPurpose::Fixture) && !policy.allow_fixture {
            return Err(SecurityError::InvalidKey);
        }
        if !algorithm_allows_purpose(self.algorithm, self.purpose, policy.allow_fixture) {
            return Err(SecurityError::InvalidKey);
        }
        validate_redaction(self.data_class, self.redaction)
    }
}

/// Secret byte wrapper. It intentionally does not implement `Debug`, `Clone`, or `Copy`.
pub struct SecretBytes<'a> {
    bytes: &'a [u8],
    data_class: DataClass,
    redaction: RedactionState,
}

impl<'a> SecretBytes<'a> {
    /// Creates a borrowed secret byte wrapper.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            data_class: DataClass::Secret,
            redaction: RedactionState::SecretRedacted,
        }
    }

    /// Returns secret length.
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when no secret bytes are present.
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns redaction metadata.
    pub const fn redaction(&self) -> RedactionState {
        self.redaction
    }

    /// Validates secret metadata under policy.
    pub fn validate(&self, policy: CryptoPolicy) -> SecurityResult<()> {
        policy.validate()?;
        if self.bytes.is_empty() || self.bytes.len() > policy.max_secret_len {
            return Err(SecurityError::InvalidSecret);
        }
        if self.bytes.iter().all(|byte| *byte == 0) {
            return Err(SecurityError::InvalidSecret);
        }
        validate_redaction(self.data_class, self.redaction)
    }
}

/// Crypto operation proof/output metadata.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CryptoMaterial<'a> {
    /// Key handle used by the operation, when applicable.
    pub key: Option<KeyHandle<'a>>,
    /// Operation kind.
    pub operation: CryptoOperation,
    /// Input length.
    pub input_len: usize,
    /// Digest, MAC, signature digest, or fixture proof bytes.
    pub proof: DigestBytes,
    /// Provider-specific proof length.
    pub proof_len: usize,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> CryptoMaterial<'a> {
    /// Creates crypto operation material metadata.
    pub const fn new(operation: CryptoOperation, input_len: usize, proof: DigestBytes) -> Self {
        Self {
            key: None,
            operation,
            input_len,
            proof,
            proof_len: DIGEST_LEN,
            trace: TraceContext::EMPTY,
        }
    }

    /// Attaches key metadata.
    pub const fn with_key(mut self, key: KeyHandle<'a>) -> Self {
        self.key = Some(key);
        self
    }

    /// Sets provider proof length.
    pub const fn with_proof_len(mut self, proof_len: usize) -> Self {
        self.proof_len = proof_len;
        self
    }

    /// Sets trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Validates material metadata under policy.
    pub fn validate(self, policy: CryptoPolicy) -> SecurityResult<()> {
        validate_digest(self.proof, policy)?;
        if self.input_len == 0 || self.proof_len == 0 || self.proof_len > DIGEST_LEN {
            return Err(SecurityError::InvalidProof);
        }
        if let Some(key) = self.key {
            key.validate(policy)?;
            if !purpose_allows_operation(key.purpose, self.operation, policy.allow_fixture) {
                return Err(SecurityError::InvalidKey);
            }
        } else if !matches!(
            self.operation,
            CryptoOperation::Digest | CryptoOperation::Random
        ) {
            return Err(SecurityError::InvalidKey);
        }
        self.trace.validate()
    }
}

/// Crypto provider descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CryptoDescriptor<'a> {
    /// Provider label.
    pub name: &'a str,
    /// Schema version.
    pub schema: &'static str,
    /// Provider label/version.
    pub provider: &'a str,
    /// Crypto policy.
    pub policy: CryptoPolicy,
    /// Descriptor metadata classification.
    pub data_class: DataClass,
    /// Descriptor metadata redaction state.
    pub redaction: RedactionState,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> CryptoDescriptor<'a> {
    /// Creates a crypto provider descriptor.
    pub const fn new(name: &'a str, provider: &'a str, policy: CryptoPolicy) -> Self {
        Self {
            name,
            schema: CRYPTO_SCHEMA_VERSION,
            provider,
            policy,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            trace: TraceContext::EMPTY,
        }
    }

    /// Sets trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Validates descriptor metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.name, MAX_CRYPTO_LABEL_LEN)?;
        validate_security_label(self.provider, MAX_CRYPTO_LABEL_LEN)?;
        if self.schema != CRYPTO_SCHEMA_VERSION {
            return Err(SecurityError::InvalidCrypto);
        }
        self.policy.validate()?;
        validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()
    }

    /// Authorizes a crypto material record.
    pub fn authorize_material(
        self,
        rights: SecurityRights,
        material: CryptoMaterial<'a>,
    ) -> SecurityResult<CryptoMaterial<'a>> {
        rights.require(SecurityRights::CRYPTO)?;
        if material.operation.requires_audit() {
            rights
                .require(SecurityRights::AUDIT)
                .map_err(|_| SecurityError::AuditRequired)?;
        }
        self.validate()?;
        material.validate(self.policy)?;
        Ok(material)
    }
}

fn algorithm_allows_purpose(
    algorithm: KeyAlgorithm,
    purpose: KeyPurpose,
    allow_fixture: bool,
) -> bool {
    if allow_fixture && matches!(algorithm, KeyAlgorithm::Fixture) {
        return true;
    }
    match purpose {
        KeyPurpose::Signing => matches!(algorithm, KeyAlgorithm::Ed25519),
        KeyPurpose::Encryption => {
            matches!(algorithm, KeyAlgorithm::Aes256Gcm | KeyAlgorithm::X25519)
        }
        KeyPurpose::Mac => matches!(algorithm, KeyAlgorithm::HmacSha256),
        KeyPurpose::Attestation => matches!(algorithm, KeyAlgorithm::Ed25519),
        KeyPurpose::Randomness => false,
        KeyPurpose::Fixture => false,
    }
}

fn purpose_allows_operation(
    purpose: KeyPurpose,
    operation: CryptoOperation,
    allow_fixture: bool,
) -> bool {
    if allow_fixture && matches!(purpose, KeyPurpose::Fixture) {
        return true;
    }
    match operation {
        CryptoOperation::Random | CryptoOperation::Digest => false,
        CryptoOperation::Mac => matches!(purpose, KeyPurpose::Mac),
        CryptoOperation::Sign | CryptoOperation::Verify => matches!(purpose, KeyPurpose::Signing),
        CryptoOperation::Encrypt | CryptoOperation::Decrypt => {
            matches!(purpose, KeyPurpose::Encryption)
        }
        CryptoOperation::Attest => matches!(purpose, KeyPurpose::Attestation),
    }
}

/// Provider trait for future concrete cryptographic backends.
pub trait CryptoProvider {
    /// Returns provider descriptor.
    fn descriptor(&self) -> CryptoDescriptor<'_>;

    /// Computes digest metadata for host-mode tests or concrete providers.
    fn digest(
        &self,
        rights: SecurityRights,
        input_len: usize,
        proof: DigestBytes,
    ) -> SecurityResult<CryptoMaterial<'_>>;

    /// Signs data using an existing key handle.
    fn sign(
        &self,
        rights: SecurityRights,
        key: KeyHandle<'_>,
        input_len: usize,
        proof: DigestBytes,
    ) -> SecurityResult<CryptoMaterial<'_>>;
}

/// Validates digest/proof bytes under a crypto policy.
pub fn validate_digest(digest: DigestBytes, policy: CryptoPolicy) -> SecurityResult<()> {
    policy.validate()?;
    if policy.require_nonzero_proof && digest.iter().all(|byte| *byte == 0) {
        return Err(SecurityError::InvalidProof);
    }
    Ok(())
}
