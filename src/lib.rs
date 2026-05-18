#![cfg_attr(not(feature = "std"), no_std)]

//! Security primitives, authorization helpers, crypto provider contracts, authentication
//! plumbing, and sandbox boundaries.
//!
//! `alani-security` owns capability and mechanism contracts while ABI, policy,
//! identity, and library crates stabilize their public APIs. The API is
//! dependency-free, `no_std` compatible, and explicit about default-deny
//! authorization, secret handling, trace propagation, redaction, and audit
//! evidence.

pub mod auth;
pub mod capability;
pub mod crypto;
pub mod sandbox;

pub use auth::{
    AuthChallenge, AuthCredential, AuthDecision, AuthDescriptor, AuthFactor, AuthMechanism,
    AuthSession, AuthState, PrincipalId, PrincipalKind, AUTH_SCHEMA_VERSION, MAX_AUTH_LABEL_LEN,
    MAX_PRINCIPAL_ID_LEN,
};
pub use capability::{
    Capability, CapabilityDescriptor, CapabilityGrant, CapabilityRecord, CapabilityRegistry,
    CapabilityRights, CapabilityScope, CapabilityState, Operation, ResourceKind,
    CAPABILITY_RIGHT_ADMIN, CAPABILITY_RIGHT_AUDIT, CAPABILITY_RIGHT_CONFIGURE,
    CAPABILITY_RIGHT_CONTROL, CAPABILITY_RIGHT_EXECUTE, CAPABILITY_RIGHT_ISSUE,
    CAPABILITY_RIGHT_MANAGE, CAPABILITY_RIGHT_READ, CAPABILITY_RIGHT_REVOKE,
    CAPABILITY_RIGHT_WRITE, CAPABILITY_SCHEMA_VERSION, KNOWN_CAPABILITY_RIGHTS,
    MAX_CAPABILITY_LABEL_LEN, MAX_CAPABILITY_RECORDS,
};
pub use crypto::{
    validate_digest, CipherSuite, CryptoDescriptor, CryptoMaterial, CryptoOperation, CryptoPolicy,
    DigestAlgorithm, KeyAlgorithm, KeyHandle, KeyPurpose, SecretBytes, CRYPTO_SCHEMA_VERSION,
    DIGEST_LEN, MAX_KEY_ID_LEN, MAX_SECRET_LEN,
};
pub use sandbox::{
    LimitKind, SandboxDecision, SandboxDescriptor, SandboxPlan, SandboxProfile, SandboxRule,
    SandboxState, MAX_SANDBOX_LABEL_LEN, MAX_SANDBOX_RULES, SANDBOX_DENY_AUDIT_LOG,
    SANDBOX_DENY_DEVICE, SANDBOX_DENY_FILESYSTEM, SANDBOX_DENY_MEMORY, SANDBOX_DENY_NETWORK,
    SANDBOX_DENY_PROCESS_CONTROL, SANDBOX_DENY_RAW_SYSCALL, SANDBOX_KNOWN_DENIES,
    SANDBOX_SCHEMA_VERSION,
};

/// Repository name.
pub const REPOSITORY: &str = "alani-security";
/// Crate version.
pub const VERSION: &str = "0.1.0";
/// Machine-readable security contract schema version.
pub const SECURITY_SCHEMA_VERSION: &str = "alani.security.v1";
/// Public module names exposed by this crate.
pub const MODULES: &[&str] = &["auth", "crypto", "capability", "sandbox"];

/// Feature bit for authentication contracts.
pub const SECURITY_FEATURE_AUTH: u64 = 1 << 0;
/// Feature bit for cryptographic provider contracts.
pub const SECURITY_FEATURE_CRYPTO: u64 = 1 << 1;
/// Feature bit for capability contracts.
pub const SECURITY_FEATURE_CAPABILITIES: u64 = 1 << 2;
/// Feature bit for sandbox contracts.
pub const SECURITY_FEATURE_SANDBOX: u64 = 1 << 3;
/// Feature bit for attestation stubs.
pub const SECURITY_FEATURE_ATTESTATION: u64 = 1 << 4;
/// Feature bit for trace-context propagation.
pub const SECURITY_FEATURE_TRACE_CONTEXT: u64 = 1 << 5;
/// Feature bit for audit evidence.
pub const SECURITY_FEATURE_AUDIT_EVIDENCE: u64 = 1 << 6;

/// All security feature bits known by this crate version.
pub const SECURITY_KNOWN_FEATURES: u64 = SECURITY_FEATURE_AUTH
    | SECURITY_FEATURE_CRYPTO
    | SECURITY_FEATURE_CAPABILITIES
    | SECURITY_FEATURE_SANDBOX
    | SECURITY_FEATURE_ATTESTATION
    | SECURITY_FEATURE_TRACE_CONTEXT
    | SECURITY_FEATURE_AUDIT_EVIDENCE;

/// Caller may read security metadata.
pub const SECURITY_RIGHT_READ: u64 = 1 << 0;
/// Caller may authenticate principals.
pub const SECURITY_RIGHT_AUTHENTICATE: u64 = 1 << 1;
/// Caller may issue capabilities.
pub const SECURITY_RIGHT_ISSUE_CAPABILITY: u64 = 1 << 2;
/// Caller may derive attenuated capabilities.
pub const SECURITY_RIGHT_DERIVE_CAPABILITY: u64 = 1 << 3;
/// Caller may revoke capabilities.
pub const SECURITY_RIGHT_REVOKE_CAPABILITY: u64 = 1 << 4;
/// Caller may use cryptographic operations.
pub const SECURITY_RIGHT_CRYPTO: u64 = 1 << 5;
/// Caller may configure sandbox state.
pub const SECURITY_RIGHT_SANDBOX: u64 = 1 << 6;
/// Caller may produce attestation reports.
pub const SECURITY_RIGHT_ATTEST: u64 = 1 << 7;
/// Caller may emit or preserve audit evidence.
pub const SECURITY_RIGHT_AUDIT: u64 = 1 << 8;
/// Caller has administrative security authority.
pub const SECURITY_RIGHT_ADMIN: u64 = 1 << 9;

/// All security rights known by this crate version.
pub const SECURITY_KNOWN_RIGHTS: u64 = SECURITY_RIGHT_READ
    | SECURITY_RIGHT_AUTHENTICATE
    | SECURITY_RIGHT_ISSUE_CAPABILITY
    | SECURITY_RIGHT_DERIVE_CAPABILITY
    | SECURITY_RIGHT_REVOKE_CAPABILITY
    | SECURITY_RIGHT_CRYPTO
    | SECURITY_RIGHT_SANDBOX
    | SECURITY_RIGHT_ATTEST
    | SECURITY_RIGHT_AUDIT
    | SECURITY_RIGHT_ADMIN;

/// Trace flag indicating the event was sampled.
pub const TRACE_FLAG_SAMPLED: u32 = 1 << 0;
/// Trace flag indicating debug metadata may be attached by a trusted sink.
pub const TRACE_FLAG_DEBUG: u32 = 1 << 1;
/// Trace flag indicating a trust boundary was crossed.
pub const TRACE_FLAG_TRUST_BOUNDARY: u32 = 1 << 2;
/// Trace flag indicating audit evidence must be preserved.
pub const TRACE_FLAG_AUDIT_REQUIRED: u32 = 1 << 3;

/// Trace flags known by this crate version.
pub const TRACE_KNOWN_FLAGS: u32 =
    TRACE_FLAG_SAMPLED | TRACE_FLAG_DEBUG | TRACE_FLAG_TRUST_BOUNDARY | TRACE_FLAG_AUDIT_REQUIRED;

/// Result alias for security validation and host-mode operations.
pub type SecurityResult<T> = Result<T, SecurityError>;

/// Error taxonomy for auth, crypto, capability, and sandbox contracts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityError {
    /// A required field was empty or omitted.
    MissingField,
    /// A bounded field exceeded its documented maximum length.
    FieldTooLong,
    /// A label contained a disallowed character.
    InvalidLabel,
    /// Unknown feature, flag, right, or mechanism bits were supplied.
    ReservedBits,
    /// Authentication metadata failed validation.
    InvalidAuth,
    /// Principal metadata failed validation.
    InvalidPrincipal,
    /// Credential or factor metadata failed validation.
    InvalidCredential,
    /// Authentication failed.
    AuthenticationFailed,
    /// Authorization denied by default-deny policy.
    AuthorizationDenied,
    /// Capability metadata failed validation.
    InvalidCapability,
    /// Capability derivation would exceed parent authority.
    CapabilityEscalation,
    /// Capability has been revoked or is not active.
    CapabilityRevoked,
    /// Cryptographic metadata failed validation.
    InvalidCrypto,
    /// Key metadata failed validation.
    InvalidKey,
    /// Digest, MAC, signature, or cipher output failed validation.
    InvalidProof,
    /// Secret material failed validation.
    InvalidSecret,
    /// Sandbox metadata failed validation.
    InvalidSandbox,
    /// Sandbox policy denied the operation.
    SandboxDenied,
    /// Caller lacks required security authority.
    AccessDenied,
    /// Operation attempted to mutate a sealed target.
    Sealed,
    /// Fixed-capacity collection is full.
    CapacityExceeded,
    /// Duplicate entry was supplied.
    Duplicate,
    /// State machine transition is not allowed.
    InvalidState,
    /// Trace context was malformed.
    InvalidTrace,
    /// Redaction state is incompatible with data classification.
    InvalidRedaction,
    /// Audit evidence is required but not authorized or present.
    AuditRequired,
    /// Internal invariant failed.
    Internal,
}

impl SecurityError {
    /// Stable reason label for diagnostics and tests.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::MissingField => "missing_field",
            Self::FieldTooLong => "field_too_long",
            Self::InvalidLabel => "invalid_label",
            Self::ReservedBits => "reserved_bits",
            Self::InvalidAuth => "invalid_auth",
            Self::InvalidPrincipal => "invalid_principal",
            Self::InvalidCredential => "invalid_credential",
            Self::AuthenticationFailed => "authentication_failed",
            Self::AuthorizationDenied => "authorization_denied",
            Self::InvalidCapability => "invalid_capability",
            Self::CapabilityEscalation => "capability_escalation",
            Self::CapabilityRevoked => "capability_revoked",
            Self::InvalidCrypto => "invalid_crypto",
            Self::InvalidKey => "invalid_key",
            Self::InvalidProof => "invalid_proof",
            Self::InvalidSecret => "invalid_secret",
            Self::InvalidSandbox => "invalid_sandbox",
            Self::SandboxDenied => "sandbox_denied",
            Self::AccessDenied => "access_denied",
            Self::Sealed => "sealed",
            Self::CapacityExceeded => "capacity_exceeded",
            Self::Duplicate => "duplicate",
            Self::InvalidState => "invalid_state",
            Self::InvalidTrace => "invalid_trace",
            Self::InvalidRedaction => "invalid_redaction",
            Self::AuditRequired => "audit_required",
            Self::Internal => "internal",
        }
    }

    /// Returns `true` when this error represents a fail-closed security boundary.
    pub const fn is_security_relevant(self) -> bool {
        matches!(
            self,
            Self::ReservedBits
                | Self::AuthenticationFailed
                | Self::AuthorizationDenied
                | Self::CapabilityEscalation
                | Self::CapabilityRevoked
                | Self::InvalidKey
                | Self::InvalidProof
                | Self::InvalidSecret
                | Self::SandboxDenied
                | Self::AccessDenied
                | Self::Sealed
                | Self::InvalidRedaction
                | Self::AuditRequired
        )
    }
}

/// Data sensitivity classification for security metadata.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum DataClass {
    /// Public metadata.
    Public = 0,
    /// Operational metadata suitable for trusted operators.
    Operational = 1,
    /// Sensitive metadata requiring redaction before broad export.
    Sensitive = 2,
    /// Secret metadata or key material that must not be exported raw.
    Secret = 3,
}

impl DataClass {
    /// Returns `true` when data with this class must be redacted before export.
    pub const fn requires_redaction(self) -> bool {
        matches!(self, Self::Sensitive | Self::Secret)
    }
}

/// Redaction state applied to security metadata.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedactionState {
    /// Public fields only.
    Public = 0,
    /// Operational metadata only.
    Operational = 1,
    /// Sensitive fields were redacted.
    SensitiveRedacted = 2,
    /// Secret fields were redacted.
    SecretRedacted = 3,
    /// Sensitive fields are present and must not be exported broadly.
    UnredactedSensitive = 4,
}

/// Stable trace context copied from observability/syscall layers when present.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TraceContext {
    /// Trace identifier shared across component boundaries.
    pub trace_id: u64,
    /// Current span identifier.
    pub span_id: u64,
    /// Parent span identifier.
    pub parent_span_id: u64,
    /// Trace flags.
    pub flags: u32,
}

impl TraceContext {
    /// Empty trace context used when no trace is available.
    pub const EMPTY: Self = Self {
        trace_id: 0,
        span_id: 0,
        parent_span_id: 0,
        flags: 0,
    };

    /// Creates a root trace context.
    pub const fn root(trace_id: u64, span_id: u64) -> Self {
        Self {
            trace_id,
            span_id,
            parent_span_id: 0,
            flags: TRACE_FLAG_SAMPLED,
        }
    }

    /// Creates a child trace context preserving trace flags.
    pub const fn child(self, span_id: u64) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id,
            parent_span_id: self.span_id,
            flags: self.flags,
        }
    }

    /// Sets trace flags.
    pub const fn with_flags(mut self, flags: u32) -> Self {
        self.flags = flags;
        self
    }

    /// Returns `true` when both trace and span identifiers are present.
    pub const fn is_present(self) -> bool {
        self.trace_id != 0 && self.span_id != 0
    }

    /// Validates trace metadata.
    pub const fn validate(self) -> SecurityResult<()> {
        if self.flags & !TRACE_KNOWN_FLAGS != 0 {
            return Err(SecurityError::ReservedBits);
        }
        if self.trace_id == 0 && self.span_id == 0 && self.parent_span_id == 0 {
            return Ok(());
        }
        if self.trace_id == 0 || self.span_id == 0 {
            return Err(SecurityError::InvalidTrace);
        }
        if self.parent_span_id != 0 && self.parent_span_id == self.span_id {
            return Err(SecurityError::InvalidTrace);
        }
        Ok(())
    }
}

/// Security authority bitmap used for host-mode API gates.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SecurityRights(pub u64);

impl SecurityRights {
    /// No authority.
    pub const NONE: Self = Self(0);
    /// Read security metadata.
    pub const READ: Self = Self(SECURITY_RIGHT_READ);
    /// Authenticate principals.
    pub const AUTHENTICATE: Self = Self(SECURITY_RIGHT_AUTHENTICATE);
    /// Issue capabilities.
    pub const ISSUE_CAPABILITY: Self = Self(SECURITY_RIGHT_ISSUE_CAPABILITY);
    /// Derive capabilities.
    pub const DERIVE_CAPABILITY: Self = Self(SECURITY_RIGHT_DERIVE_CAPABILITY);
    /// Revoke capabilities.
    pub const REVOKE_CAPABILITY: Self = Self(SECURITY_RIGHT_REVOKE_CAPABILITY);
    /// Use crypto operations.
    pub const CRYPTO: Self = Self(SECURITY_RIGHT_CRYPTO);
    /// Configure sandbox state.
    pub const SANDBOX: Self = Self(SECURITY_RIGHT_SANDBOX);
    /// Produce attestation reports.
    pub const ATTEST: Self = Self(SECURITY_RIGHT_ATTEST);
    /// Emit audit evidence.
    pub const AUDIT: Self = Self(SECURITY_RIGHT_AUDIT);
    /// Administrative security authority.
    pub const ADMIN: Self = Self(SECURITY_RIGHT_ADMIN);
    /// Full authority for host-mode administrative tests.
    pub const ADMINISTRATOR: Self = Self(SECURITY_KNOWN_RIGHTS);

    /// Creates rights from raw bits after rejecting unknown bits.
    pub const fn from_bits(bits: u64) -> SecurityResult<Self> {
        if bits & !SECURITY_KNOWN_RIGHTS != 0 {
            Err(SecurityError::ReservedBits)
        } else {
            Ok(Self(bits))
        }
    }

    /// Returns raw rights bits.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns `true` when all required rights are present.
    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    /// Combines two rights sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Validates reserved bits.
    pub const fn validate(self) -> SecurityResult<()> {
        if self.0 & !SECURITY_KNOWN_RIGHTS != 0 {
            Err(SecurityError::ReservedBits)
        } else {
            Ok(())
        }
    }

    /// Fails closed when required rights are absent.
    pub const fn require(self, required: Self) -> SecurityResult<()> {
        if self.0 & !SECURITY_KNOWN_RIGHTS != 0 || required.0 & !SECURITY_KNOWN_RIGHTS != 0 {
            return Err(SecurityError::ReservedBits);
        }
        if self.contains(required) {
            Ok(())
        } else {
            Err(SecurityError::AccessDenied)
        }
    }
}

/// Implementation maturity marker for generated repository metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentStatus {
    /// API is present as a draft skeleton.
    Draft,
    /// API is implemented enough for host-mode experimentation.
    Experimental,
    /// API is compatible and stable.
    Stable,
}

/// Stable component identity record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComponentInfo {
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Current implementation status.
    pub status: ComponentStatus,
}

/// Returns stable component identity metadata.
pub const fn component_info() -> ComponentInfo {
    ComponentInfo {
        repository: REPOSITORY,
        version: VERSION,
        status: ComponentStatus::Experimental,
    }
}

/// Returns the repository name.
pub const fn repository_name() -> &'static str {
    REPOSITORY
}

/// Returns public module names.
pub fn module_names() -> &'static [&'static str] {
    MODULES
}

/// Compact root view of the security crate contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityCatalog {
    /// Public schema version for machine-readable security metadata.
    pub schema_version: &'static str,
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Feature bitmap.
    pub features: u64,
    /// Rights bitmap recognized by this crate version.
    pub rights: u64,
    /// Authentication schema version.
    pub auth_schema: &'static str,
    /// Crypto schema version.
    pub crypto_schema: &'static str,
    /// Capability schema version.
    pub capability_schema: &'static str,
    /// Sandbox schema version.
    pub sandbox_schema: &'static str,
}

impl SecurityCatalog {
    /// Current security catalog.
    pub const CURRENT: Self = Self {
        schema_version: SECURITY_SCHEMA_VERSION,
        repository: REPOSITORY,
        version: VERSION,
        features: SECURITY_KNOWN_FEATURES,
        rights: SECURITY_KNOWN_RIGHTS,
        auth_schema: AUTH_SCHEMA_VERSION,
        crypto_schema: CRYPTO_SCHEMA_VERSION,
        capability_schema: CAPABILITY_SCHEMA_VERSION,
        sandbox_schema: SANDBOX_SCHEMA_VERSION,
    };

    /// Validates catalog metadata.
    pub const fn validate(self) -> SecurityResult<()> {
        if self.schema_version.is_empty()
            || self.repository.is_empty()
            || self.version.is_empty()
            || self.auth_schema.is_empty()
            || self.crypto_schema.is_empty()
            || self.capability_schema.is_empty()
            || self.sandbox_schema.is_empty()
        {
            return Err(SecurityError::MissingField);
        }
        if self.features & !SECURITY_KNOWN_FEATURES != 0
            || self.rights & !SECURITY_KNOWN_RIGHTS != 0
        {
            return Err(SecurityError::ReservedBits);
        }
        Ok(())
    }
}

/// Current security catalog.
pub const SECURITY_CATALOG: SecurityCatalog = SecurityCatalog::CURRENT;

/// Returns the current security catalog.
pub const fn security_catalog() -> SecurityCatalog {
    SecurityCatalog::CURRENT
}

/// Validates redaction state for a data class.
pub const fn validate_redaction(
    data_class: DataClass,
    redaction: RedactionState,
) -> SecurityResult<()> {
    match data_class {
        DataClass::Public => {
            if matches!(redaction, RedactionState::Public) {
                Ok(())
            } else {
                Err(SecurityError::InvalidRedaction)
            }
        }
        DataClass::Operational => {
            if matches!(redaction, RedactionState::Operational) {
                Ok(())
            } else {
                Err(SecurityError::InvalidRedaction)
            }
        }
        DataClass::Sensitive => {
            if matches!(
                redaction,
                RedactionState::SensitiveRedacted | RedactionState::SecretRedacted
            ) {
                Ok(())
            } else {
                Err(SecurityError::InvalidRedaction)
            }
        }
        DataClass::Secret => {
            if matches!(redaction, RedactionState::SecretRedacted) {
                Ok(())
            } else {
                Err(SecurityError::InvalidRedaction)
            }
        }
    }
}

/// Validates a stable security label.
pub fn validate_security_label(label: &str, max_len: usize) -> SecurityResult<()> {
    if label.is_empty() {
        return Err(SecurityError::MissingField);
    }
    if label.len() > max_len {
        return Err(SecurityError::FieldTooLong);
    }
    if !label.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b':' | b'_' | b'-' | b'.' | b'/' | b'@' | b'+' | b'#')
    }) {
        return Err(SecurityError::InvalidLabel);
    }
    Ok(())
}
