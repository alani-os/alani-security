//! Authentication principal, credential, challenge, and session contracts.

use crate::{
    validate_redaction, validate_security_label, DataClass, RedactionState, SecurityError,
    SecurityResult, SecurityRights, TraceContext,
};

/// Authentication schema emitted by this crate version.
pub const AUTH_SCHEMA_VERSION: &str = "alani.security.auth.v1";
/// Maximum principal identifier length.
pub const MAX_PRINCIPAL_ID_LEN: usize = 128;
/// Maximum authentication label length.
pub const MAX_AUTH_LABEL_LEN: usize = 128;
/// Fixed challenge nonce length.
pub const CHALLENGE_NONCE_LEN: usize = 16;
/// Maximum credential response length represented by host-mode metadata.
pub const MAX_CREDENTIAL_RESPONSE_LEN: usize = 4096;

/// Principal kind recognized by the security boundary.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalKind {
    /// Kernel principal.
    Kernel = 0,
    /// Runtime service principal.
    Runtime = 1,
    /// Userspace service principal.
    Service = 2,
    /// Agent principal.
    Agent = 3,
    /// Operator principal.
    Operator = 4,
    /// Device principal.
    Device = 5,
    /// Corpus contributor principal.
    CorpusContributor = 6,
    /// Anonymous or unauthenticated principal.
    Anonymous = 7,
}

/// Stable principal identifier.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrincipalId<'a> {
    /// Principal kind.
    pub kind: PrincipalKind,
    /// Principal identifier label.
    pub id: &'a str,
}

impl<'a> PrincipalId<'a> {
    /// Creates a principal identifier.
    pub const fn new(kind: PrincipalKind, id: &'a str) -> Self {
        Self { kind, id }
    }

    /// Anonymous principal.
    pub const fn anonymous() -> Self {
        Self {
            kind: PrincipalKind::Anonymous,
            id: "anonymous",
        }
    }

    /// Returns `true` when this is an authenticated principal kind.
    pub const fn is_authenticatable(self) -> bool {
        !matches!(self.kind, PrincipalKind::Anonymous)
    }

    /// Validates principal metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.id, MAX_PRINCIPAL_ID_LEN)?;
        if matches!(self.kind, PrincipalKind::Anonymous) && self.id != "anonymous" {
            return Err(SecurityError::InvalidPrincipal);
        }
        Ok(())
    }
}

/// Authentication mechanism.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthMechanism {
    /// Local operator authentication.
    LocalOperator = 0,
    /// Service token authentication.
    ServiceToken = 1,
    /// Hardware-backed key authentication.
    HardwareKey = 2,
    /// Remote attestation authentication.
    Attestation = 3,
    /// Host-mode fixture authentication.
    Fixture = 4,
}

/// Authentication factor kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthFactor {
    /// Password-like factor metadata.
    Password = 0,
    /// Token factor metadata.
    Token = 1,
    /// Public key challenge factor.
    PublicKey = 2,
    /// Device attestation factor.
    DeviceAttestation = 3,
    /// Host-mode fixture factor.
    Fixture = 4,
}

/// Authentication credential metadata. Secret material is intentionally not stored here.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthCredential<'a> {
    /// Principal owning the credential.
    pub principal: PrincipalId<'a>,
    /// Authentication mechanism.
    pub mechanism: AuthMechanism,
    /// Authentication factor.
    pub factor: AuthFactor,
    /// Credential identifier.
    pub credential_id: &'a str,
    /// Issuance counter supplied by identity/auth tooling.
    pub issued_counter: u64,
    /// Expiration counter; zero means unspecified.
    pub expires_counter: u64,
    /// Whether the credential has been revoked.
    pub revoked: bool,
    /// Credential metadata classification.
    pub data_class: DataClass,
    /// Credential metadata redaction state.
    pub redaction: RedactionState,
}

impl<'a> AuthCredential<'a> {
    /// Creates credential metadata.
    pub const fn new(
        principal: PrincipalId<'a>,
        mechanism: AuthMechanism,
        factor: AuthFactor,
        credential_id: &'a str,
    ) -> Self {
        Self {
            principal,
            mechanism,
            factor,
            credential_id,
            issued_counter: 0,
            expires_counter: 0,
            revoked: false,
            data_class: DataClass::Sensitive,
            redaction: RedactionState::SensitiveRedacted,
        }
    }

    /// Sets issuance and expiration counters.
    pub const fn with_counters(mut self, issued_counter: u64, expires_counter: u64) -> Self {
        self.issued_counter = issued_counter;
        self.expires_counter = expires_counter;
        self
    }

    /// Marks the credential revoked or active.
    pub const fn revoked(mut self, revoked: bool) -> Self {
        self.revoked = revoked;
        self
    }

    /// Validates credential metadata.
    pub fn validate(self) -> SecurityResult<()> {
        self.principal.validate()?;
        if !self.principal.is_authenticatable() {
            return Err(SecurityError::InvalidPrincipal);
        }
        validate_security_label(self.credential_id, MAX_AUTH_LABEL_LEN)?;
        if self.revoked {
            return Err(SecurityError::AuthenticationFailed);
        }
        if self.issued_counter != 0
            && self.expires_counter != 0
            && self.expires_counter <= self.issued_counter
        {
            return Err(SecurityError::InvalidCredential);
        }
        if matches!(self.factor, AuthFactor::Fixture)
            && !matches!(self.mechanism, AuthMechanism::Fixture)
        {
            return Err(SecurityError::InvalidCredential);
        }
        validate_redaction(self.data_class, self.redaction)
    }
}

/// Authentication challenge metadata.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthChallenge<'a> {
    /// Challenge identifier.
    pub challenge_id: &'a str,
    /// Challenge nonce.
    pub nonce: [u8; CHALLENGE_NONCE_LEN],
    /// Response length supplied by host-mode auth plumbing.
    pub response_len: usize,
    /// Expiration counter.
    pub expires_counter: u64,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> AuthChallenge<'a> {
    /// Creates a challenge.
    pub const fn new(
        challenge_id: &'a str,
        nonce: [u8; CHALLENGE_NONCE_LEN],
        response_len: usize,
    ) -> Self {
        Self {
            challenge_id,
            nonce,
            response_len,
            expires_counter: 0,
            trace: TraceContext::EMPTY,
        }
    }

    /// Sets expiration counter.
    pub const fn with_expiration(mut self, expires_counter: u64) -> Self {
        self.expires_counter = expires_counter;
        self
    }

    /// Sets trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Validates challenge metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.challenge_id, MAX_AUTH_LABEL_LEN)?;
        if self.nonce.iter().all(|byte| *byte == 0)
            || self.response_len == 0
            || self.response_len > MAX_CREDENTIAL_RESPONSE_LEN
        {
            return Err(SecurityError::InvalidCredential);
        }
        self.trace.validate()
    }
}

/// Authentication lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthState {
    /// Principal is unauthenticated.
    Unauthenticated = 0,
    /// Challenge was issued.
    Challenged = 1,
    /// Principal authenticated.
    Authenticated = 2,
    /// Authentication denied.
    Denied = 3,
    /// Session expired.
    Expired = 4,
    /// Session revoked.
    Revoked = 5,
}

impl AuthState {
    /// Returns `true` when this state allows privileged use.
    pub const fn is_authenticated(self) -> bool {
        matches!(self, Self::Authenticated)
    }
}

/// Authentication session record.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthSession<'a> {
    /// Authenticated principal.
    pub principal: PrincipalId<'a>,
    /// Session identifier.
    pub session_id: u64,
    /// Authentication mechanism.
    pub mechanism: AuthMechanism,
    /// Current authentication state.
    pub state: AuthState,
    /// Authentication counter.
    pub authenticated_counter: u64,
    /// Expiration counter; zero means unspecified.
    pub expires_counter: u64,
    /// Whether the authentication decision requires audit evidence.
    pub requires_audit: bool,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> AuthSession<'a> {
    /// Creates an authentication session.
    pub const fn new(
        principal: PrincipalId<'a>,
        session_id: u64,
        mechanism: AuthMechanism,
        authenticated_counter: u64,
    ) -> Self {
        Self {
            principal,
            session_id,
            mechanism,
            state: AuthState::Authenticated,
            authenticated_counter,
            expires_counter: 0,
            requires_audit: true,
            trace: TraceContext::EMPTY,
        }
    }

    /// Sets expiration counter.
    pub const fn with_expiration(mut self, expires_counter: u64) -> Self {
        self.expires_counter = expires_counter;
        self
    }

    /// Sets authentication state.
    pub const fn with_state(mut self, state: AuthState) -> Self {
        self.state = state;
        self
    }

    /// Sets trace context.
    pub const fn with_trace(mut self, trace: TraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Validates session metadata.
    pub fn validate(self) -> SecurityResult<()> {
        self.principal.validate()?;
        if !self.principal.is_authenticatable() {
            return Err(SecurityError::InvalidPrincipal);
        }
        if self.session_id == 0 || self.authenticated_counter == 0 {
            return Err(SecurityError::InvalidAuth);
        }
        if self.expires_counter != 0 && self.expires_counter <= self.authenticated_counter {
            return Err(SecurityError::InvalidAuth);
        }
        if !self.state.is_authenticated() {
            return Err(SecurityError::AuthenticationFailed);
        }
        self.trace.validate()
    }
}

/// Authentication decision record.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthDecision<'a> {
    /// Principal evaluated.
    pub principal: PrincipalId<'a>,
    /// Resulting state.
    pub state: AuthState,
    /// Session identifier when authenticated.
    pub session_id: u64,
    /// Whether durable audit evidence is required.
    pub requires_audit: bool,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> AuthDecision<'a> {
    /// Creates an allow decision.
    pub const fn allow(session: AuthSession<'a>) -> Self {
        Self {
            principal: session.principal,
            state: session.state,
            session_id: session.session_id,
            requires_audit: session.requires_audit,
            trace: session.trace,
        }
    }

    /// Creates a deny decision.
    pub const fn deny(principal: PrincipalId<'a>, trace: TraceContext) -> Self {
        Self {
            principal,
            state: AuthState::Denied,
            session_id: 0,
            requires_audit: true,
            trace,
        }
    }

    /// Validates decision metadata.
    pub fn validate(self) -> SecurityResult<()> {
        self.principal.validate()?;
        if self.state.is_authenticated() && self.session_id == 0 {
            return Err(SecurityError::InvalidAuth);
        }
        if !self.state.is_authenticated() && self.session_id != 0 {
            return Err(SecurityError::InvalidAuth);
        }
        self.trace.validate()
    }
}

/// Authentication service descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthDescriptor<'a> {
    /// Descriptor label.
    pub name: &'a str,
    /// Schema version.
    pub schema: &'static str,
    /// Accepted mechanism.
    pub mechanism: AuthMechanism,
    /// Whether audit is required for decisions.
    pub require_audit: bool,
    /// Descriptor metadata classification.
    pub data_class: DataClass,
    /// Descriptor metadata redaction state.
    pub redaction: RedactionState,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> AuthDescriptor<'a> {
    /// Creates an authentication descriptor.
    pub const fn new(name: &'a str, mechanism: AuthMechanism) -> Self {
        Self {
            name,
            schema: AUTH_SCHEMA_VERSION,
            mechanism,
            require_audit: true,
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
        validate_security_label(self.name, MAX_AUTH_LABEL_LEN)?;
        if self.schema != AUTH_SCHEMA_VERSION {
            return Err(SecurityError::InvalidAuth);
        }
        validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()
    }

    /// Authenticates credential metadata against a host-mode challenge.
    pub fn authenticate(
        self,
        rights: SecurityRights,
        credential: AuthCredential<'a>,
        challenge: AuthChallenge<'a>,
        session_id: u64,
        authenticated_counter: u64,
    ) -> SecurityResult<AuthSession<'a>> {
        rights.require(SecurityRights::AUTHENTICATE)?;
        if self.require_audit {
            rights
                .require(SecurityRights::AUDIT)
                .map_err(|_| SecurityError::AuditRequired)?;
        }
        self.validate()?;
        credential.validate()?;
        challenge.validate()?;
        if credential.mechanism != self.mechanism {
            return Err(SecurityError::AuthenticationFailed);
        }
        if challenge.expires_counter != 0 && authenticated_counter >= challenge.expires_counter {
            return Err(SecurityError::AuthenticationFailed);
        }
        let session = AuthSession::new(
            credential.principal,
            session_id,
            credential.mechanism,
            authenticated_counter,
        )
        .with_trace(challenge.trace);
        session.validate()?;
        Ok(session)
    }
}
