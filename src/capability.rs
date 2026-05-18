//! Capability, authorization, derivation, and registry contracts.

use crate::{
    auth::PrincipalId, validate_redaction, validate_security_label, DataClass, RedactionState,
    SecurityError, SecurityResult, SecurityRights, TraceContext,
};

/// Capability schema emitted by this crate version.
pub const CAPABILITY_SCHEMA_VERSION: &str = "alani.security.capability.v1";
/// Maximum capability label length.
pub const MAX_CAPABILITY_LABEL_LEN: usize = 128;
/// Maximum capability records represented by this skeleton.
pub const MAX_CAPABILITY_RECORDS: usize = 256;

/// Capability grants read authority.
pub const CAPABILITY_RIGHT_READ: u64 = 1 << 0;
/// Capability grants write authority.
pub const CAPABILITY_RIGHT_WRITE: u64 = 1 << 1;
/// Capability grants execute/call authority.
pub const CAPABILITY_RIGHT_EXECUTE: u64 = 1 << 2;
/// Capability grants control authority.
pub const CAPABILITY_RIGHT_CONTROL: u64 = 1 << 3;
/// Capability grants configuration authority.
pub const CAPABILITY_RIGHT_CONFIGURE: u64 = 1 << 4;
/// Capability grants management authority.
pub const CAPABILITY_RIGHT_MANAGE: u64 = 1 << 5;
/// Capability may issue child capabilities.
pub const CAPABILITY_RIGHT_ISSUE: u64 = 1 << 6;
/// Capability may revoke related authority.
pub const CAPABILITY_RIGHT_REVOKE: u64 = 1 << 7;
/// Capability grants audit log authority.
pub const CAPABILITY_RIGHT_AUDIT: u64 = 1 << 8;
/// Capability grants administrative authority.
pub const CAPABILITY_RIGHT_ADMIN: u64 = 1 << 9;

/// All capability rights known by this crate version.
pub const KNOWN_CAPABILITY_RIGHTS: u64 = CAPABILITY_RIGHT_READ
    | CAPABILITY_RIGHT_WRITE
    | CAPABILITY_RIGHT_EXECUTE
    | CAPABILITY_RIGHT_CONTROL
    | CAPABILITY_RIGHT_CONFIGURE
    | CAPABILITY_RIGHT_MANAGE
    | CAPABILITY_RIGHT_ISSUE
    | CAPABILITY_RIGHT_REVOKE
    | CAPABILITY_RIGHT_AUDIT
    | CAPABILITY_RIGHT_ADMIN;

/// Resource kind governed by capabilities.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    /// Kernel resource.
    Kernel = 0,
    /// Runtime resource.
    Runtime = 1,
    /// Process or task resource.
    Process = 2,
    /// Memory resource.
    Memory = 3,
    /// Device resource.
    Device = 4,
    /// Filesystem resource.
    Filesystem = 5,
    /// Network resource.
    Network = 6,
    /// Audit log resource.
    AuditLog = 7,
    /// Corpus resource.
    Corpus = 8,
    /// Model resource.
    Model = 9,
    /// Release/build resource.
    Release = 10,
}

/// Security operation.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Read metadata or data.
    Read = 0,
    /// Write data.
    Write = 1,
    /// Execute or call.
    Execute = 2,
    /// Configure resource.
    Configure = 3,
    /// Control resource lifecycle.
    Control = 4,
    /// Manage resource namespace.
    Manage = 5,
    /// Issue authority.
    Issue = 6,
    /// Revoke authority.
    Revoke = 7,
    /// Audit access.
    Audit = 8,
    /// Administrative access.
    Admin = 9,
}

impl Operation {
    /// Capability rights required by this operation.
    pub const fn required_rights(self) -> CapabilityRights {
        match self {
            Self::Read => CapabilityRights(CAPABILITY_RIGHT_READ),
            Self::Write => CapabilityRights(CAPABILITY_RIGHT_WRITE),
            Self::Execute => CapabilityRights(CAPABILITY_RIGHT_EXECUTE),
            Self::Configure => CapabilityRights(CAPABILITY_RIGHT_CONFIGURE),
            Self::Control => CapabilityRights(CAPABILITY_RIGHT_CONTROL),
            Self::Manage => CapabilityRights(CAPABILITY_RIGHT_MANAGE),
            Self::Issue => CapabilityRights(CAPABILITY_RIGHT_ISSUE),
            Self::Revoke => CapabilityRights(CAPABILITY_RIGHT_REVOKE),
            Self::Audit => CapabilityRights(CAPABILITY_RIGHT_AUDIT),
            Self::Admin => CapabilityRights(CAPABILITY_RIGHT_ADMIN),
        }
    }

    /// Returns `true` when operation requires audit evidence.
    pub const fn requires_audit(self) -> bool {
        !matches!(self, Self::Read)
    }
}

/// Capability scope.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityScope {
    /// System-wide scope.
    System = 0,
    /// Kernel-local scope.
    Kernel = 1,
    /// Runtime service scope.
    Runtime = 2,
    /// Process-local scope.
    Process = 3,
    /// Device-local scope.
    Device = 4,
    /// Session-local scope.
    Session = 5,
}

/// Capability lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityState {
    /// Capability is active.
    Active = 0,
    /// Capability is suspended.
    Suspended = 1,
    /// Capability is revoked.
    Revoked = 2,
    /// Capability expired.
    Expired = 3,
}

impl CapabilityState {
    /// Returns `true` when this state may authorize an operation.
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Capability right bitmap.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CapabilityRights(pub u64);

impl CapabilityRights {
    /// Empty rights.
    pub const NONE: Self = Self(0);
    /// Read authority.
    pub const READ: Self = Self(CAPABILITY_RIGHT_READ);
    /// Write authority.
    pub const WRITE: Self = Self(CAPABILITY_RIGHT_WRITE);
    /// Execute authority.
    pub const EXECUTE: Self = Self(CAPABILITY_RIGHT_EXECUTE);
    /// Control authority.
    pub const CONTROL: Self = Self(CAPABILITY_RIGHT_CONTROL);
    /// Configure authority.
    pub const CONFIGURE: Self = Self(CAPABILITY_RIGHT_CONFIGURE);
    /// Manage authority.
    pub const MANAGE: Self = Self(CAPABILITY_RIGHT_MANAGE);
    /// Issue authority.
    pub const ISSUE: Self = Self(CAPABILITY_RIGHT_ISSUE);
    /// Revoke authority.
    pub const REVOKE: Self = Self(CAPABILITY_RIGHT_REVOKE);
    /// Audit authority.
    pub const AUDIT: Self = Self(CAPABILITY_RIGHT_AUDIT);
    /// Administrative authority.
    pub const ADMIN: Self = Self(CAPABILITY_RIGHT_ADMIN);

    /// Creates rights after rejecting reserved bits.
    pub const fn from_bits(bits: u64) -> SecurityResult<Self> {
        if bits & !KNOWN_CAPABILITY_RIGHTS != 0 {
            Err(SecurityError::ReservedBits)
        } else {
            Ok(Self(bits))
        }
    }

    /// Returns raw bits.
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
        if self.0 & !KNOWN_CAPABILITY_RIGHTS != 0 {
            Err(SecurityError::ReservedBits)
        } else {
            Ok(())
        }
    }
}

/// Capability grant request metadata.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityGrant<'a> {
    /// Grant label.
    pub label: &'a str,
    /// Issuing principal.
    pub issuer: PrincipalId<'a>,
    /// Subject principal.
    pub subject: PrincipalId<'a>,
    /// Resource kind.
    pub resource: ResourceKind,
    /// Scope.
    pub scope: CapabilityScope,
    /// Requested rights.
    pub rights: CapabilityRights,
    /// Expiration counter; zero means unspecified.
    pub expires_counter: u64,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> CapabilityGrant<'a> {
    /// Creates grant metadata.
    pub const fn new(
        label: &'a str,
        issuer: PrincipalId<'a>,
        subject: PrincipalId<'a>,
        resource: ResourceKind,
        rights: CapabilityRights,
    ) -> Self {
        Self {
            label,
            issuer,
            subject,
            resource,
            scope: CapabilityScope::Session,
            rights,
            expires_counter: 0,
            trace: TraceContext::EMPTY,
        }
    }

    /// Sets scope.
    pub const fn with_scope(mut self, scope: CapabilityScope) -> Self {
        self.scope = scope;
        self
    }

    /// Sets expiration counter.
    pub const fn with_expiration(mut self, expires_counter: u64) -> Self {
        self.expires_counter = expires_counter;
        self
    }

    /// Validates grant metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.label, MAX_CAPABILITY_LABEL_LEN)?;
        self.issuer.validate()?;
        self.subject.validate()?;
        self.rights.validate()?;
        if self.rights.bits() == 0 {
            return Err(SecurityError::InvalidCapability);
        }
        self.trace.validate()
    }
}

/// Capability metadata.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capability<'a> {
    /// Capability handle.
    pub handle: u64,
    /// Issuing principal.
    pub issuer: PrincipalId<'a>,
    /// Subject principal.
    pub subject: PrincipalId<'a>,
    /// Resource kind.
    pub resource: ResourceKind,
    /// Scope.
    pub scope: CapabilityScope,
    /// Rights.
    pub rights: CapabilityRights,
    /// Lifecycle state.
    pub state: CapabilityState,
    /// Generation counter.
    pub generation_counter: u64,
    /// Expiration counter; zero means unspecified.
    pub expires_counter: u64,
    /// Parent capability handle, when derived.
    pub parent_handle: Option<u64>,
    /// Whether durable audit evidence is required for use.
    pub requires_audit: bool,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> Capability<'a> {
    /// Issues a capability from a grant.
    pub const fn issue(handle: u64, grant: CapabilityGrant<'a>, generation_counter: u64) -> Self {
        Self {
            handle,
            issuer: grant.issuer,
            subject: grant.subject,
            resource: grant.resource,
            scope: grant.scope,
            rights: grant.rights,
            state: CapabilityState::Active,
            generation_counter,
            expires_counter: grant.expires_counter,
            parent_handle: None,
            requires_audit: true,
            trace: grant.trace,
        }
    }

    /// Returns `true` when this capability can authorize operations.
    pub const fn is_active(self) -> bool {
        self.state.is_active()
    }

    /// Validates capability metadata.
    pub fn validate(self) -> SecurityResult<()> {
        if self.handle == 0 || self.generation_counter == 0 {
            return Err(SecurityError::InvalidCapability);
        }
        self.issuer.validate()?;
        self.subject.validate()?;
        self.rights.validate()?;
        if self.rights.bits() == 0 {
            return Err(SecurityError::InvalidCapability);
        }
        if self.expires_counter != 0 && self.expires_counter <= self.generation_counter {
            return Err(SecurityError::InvalidCapability);
        }
        if !self.state.is_active() {
            return Err(SecurityError::CapabilityRevoked);
        }
        self.trace.validate()
    }

    /// Authorizes an operation.
    pub fn authorize(self, operation: Operation) -> SecurityResult<()> {
        self.validate()?;
        let required = operation.required_rights();
        if !self.rights.contains(required) && !self.rights.contains(CapabilityRights::ADMIN) {
            return Err(SecurityError::AuthorizationDenied);
        }
        if self.requires_audit
            && operation.requires_audit()
            && !self.rights.contains(CapabilityRights::AUDIT)
            && !self.rights.contains(CapabilityRights::ADMIN)
        {
            return Err(SecurityError::AuditRequired);
        }
        Ok(())
    }

    /// Derives an attenuated child capability.
    pub fn derive(
        self,
        rights: SecurityRights,
        child_handle: u64,
        child_subject: PrincipalId<'a>,
        child_rights: CapabilityRights,
        generation_counter: u64,
    ) -> SecurityResult<Self> {
        rights.require(SecurityRights::DERIVE_CAPABILITY)?;
        rights
            .require(SecurityRights::AUDIT)
            .map_err(|_| SecurityError::AuditRequired)?;
        self.authorize(Operation::Issue)?;
        child_subject.validate()?;
        child_rights.validate()?;
        if child_handle == 0 || generation_counter == 0 {
            return Err(SecurityError::InvalidCapability);
        }
        if self.expires_counter != 0 && generation_counter >= self.expires_counter {
            return Err(SecurityError::InvalidCapability);
        }
        if child_rights.bits() == 0 || !self.rights.contains(child_rights) {
            return Err(SecurityError::CapabilityEscalation);
        }
        Ok(Self {
            handle: child_handle,
            issuer: self.subject,
            subject: child_subject,
            resource: self.resource,
            scope: self.scope,
            rights: child_rights,
            state: CapabilityState::Active,
            generation_counter,
            expires_counter: self.expires_counter,
            parent_handle: Some(self.handle),
            requires_audit: true,
            trace: self.trace,
        })
    }

    /// Revokes the capability metadata.
    pub const fn revoked(mut self) -> Self {
        self.state = CapabilityState::Revoked;
        self
    }
}

/// Capability registry record.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityRecord<'a> {
    /// Capability metadata.
    pub capability: Capability<'a>,
    /// Human-readable label.
    pub label: &'a str,
    /// Record metadata classification.
    pub data_class: DataClass,
    /// Record metadata redaction state.
    pub redaction: RedactionState,
}

impl<'a> CapabilityRecord<'a> {
    /// Creates a capability record.
    pub const fn new(label: &'a str, capability: Capability<'a>) -> Self {
        Self {
            capability,
            label,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
        }
    }

    /// Validates record metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.label, MAX_CAPABILITY_LABEL_LEN)?;
        self.capability.validate()?;
        validate_redaction(self.data_class, self.redaction)
    }
}

/// Capability service descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityDescriptor<'a> {
    /// Descriptor label.
    pub name: &'a str,
    /// Schema version.
    pub schema: &'static str,
    /// Whether registry operations require audit.
    pub require_audit: bool,
    /// Descriptor metadata classification.
    pub data_class: DataClass,
    /// Descriptor metadata redaction state.
    pub redaction: RedactionState,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> CapabilityDescriptor<'a> {
    /// Creates a capability descriptor.
    pub const fn new(name: &'a str) -> Self {
        Self {
            name,
            schema: CAPABILITY_SCHEMA_VERSION,
            require_audit: true,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            trace: TraceContext::EMPTY,
        }
    }

    /// Validates descriptor metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.name, MAX_CAPABILITY_LABEL_LEN)?;
        if self.schema != CAPABILITY_SCHEMA_VERSION {
            return Err(SecurityError::InvalidCapability);
        }
        validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()
    }
}

/// Fixed-capacity capability registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityRegistry<'a, const N: usize> {
    /// Registry descriptor.
    pub descriptor: CapabilityDescriptor<'a>,
    records: [Option<CapabilityRecord<'a>>; N],
    len: usize,
    sealed: bool,
}

impl<'a, const N: usize> CapabilityRegistry<'a, N> {
    /// Creates an empty capability registry.
    pub const fn new(descriptor: CapabilityDescriptor<'a>) -> Self {
        Self {
            descriptor,
            records: [None; N],
            len: 0,
            sealed: false,
        }
    }

    /// Returns registry capacity.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns record count.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when registry is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns record slots.
    pub const fn records(&self) -> &[Option<CapabilityRecord<'a>>; N] {
        &self.records
    }

    /// Issues and records a capability.
    pub fn issue(
        &mut self,
        rights: SecurityRights,
        record: CapabilityRecord<'a>,
    ) -> SecurityResult<()> {
        rights.require(SecurityRights::ISSUE_CAPABILITY)?;
        if self.descriptor.require_audit {
            rights
                .require(SecurityRights::AUDIT)
                .map_err(|_| SecurityError::AuditRequired)?;
        }
        if self.sealed {
            return Err(SecurityError::Sealed);
        }
        self.descriptor.validate()?;
        record.validate()?;
        if self.len >= N || self.len >= MAX_CAPABILITY_RECORDS {
            return Err(SecurityError::CapacityExceeded);
        }
        let mut index = 0;
        while index < N {
            if let Some(existing) = self.records[index] {
                if existing.capability.handle == record.capability.handle {
                    return Err(SecurityError::Duplicate);
                }
            }
            index += 1;
        }
        self.records[self.len] = Some(record);
        self.len += 1;
        Ok(())
    }

    /// Finds a capability by handle.
    pub fn find(&self, handle: u64) -> SecurityResult<Capability<'a>> {
        if handle == 0 {
            return Err(SecurityError::InvalidCapability);
        }
        let mut index = 0;
        while index < N {
            if let Some(record) = self.records[index] {
                if record.capability.handle == handle {
                    return Ok(record.capability);
                }
            }
            index += 1;
        }
        Err(SecurityError::InvalidCapability)
    }

    /// Authorizes an operation using a stored capability.
    pub fn authorize(&self, handle: u64, operation: Operation) -> SecurityResult<()> {
        self.find(handle)?.authorize(operation)
    }

    /// Revokes a capability by handle.
    pub fn revoke(
        &mut self,
        rights: SecurityRights,
        handle: u64,
    ) -> SecurityResult<CapabilityRecord<'a>> {
        rights.require(SecurityRights::REVOKE_CAPABILITY)?;
        rights
            .require(SecurityRights::AUDIT)
            .map_err(|_| SecurityError::AuditRequired)?;
        if self.sealed {
            return Err(SecurityError::Sealed);
        }
        let mut remove_index = None;
        let mut index = 0;
        while index < N {
            if let Some(record) = self.records[index] {
                if record.capability.handle == handle {
                    remove_index = Some(index);
                    break;
                }
            }
            index += 1;
        }
        let remove_index = remove_index.ok_or(SecurityError::InvalidCapability)?;
        let removed = self.records[remove_index].ok_or(SecurityError::Internal)?;
        self.records[remove_index] = None;
        self.len -= 1;
        self.compact();
        Ok(CapabilityRecord {
            capability: removed.capability.revoked(),
            ..removed
        })
    }

    /// Seals the registry.
    pub fn seal(&mut self, rights: SecurityRights) -> SecurityResult<()> {
        rights.require(SecurityRights::ADMIN)?;
        self.validate()?;
        self.sealed = true;
        Ok(())
    }

    /// Validates registry invariants.
    pub fn validate(&self) -> SecurityResult<()> {
        self.descriptor.validate()?;
        if self.len > N || self.len > MAX_CAPABILITY_RECORDS {
            return Err(SecurityError::InvalidCapability);
        }
        let mut count = 0;
        let mut index = 0;
        while index < N {
            if let Some(record) = self.records[index] {
                record.validate()?;
                count += 1;
                let mut other = index + 1;
                while other < N {
                    if let Some(other_record) = self.records[other] {
                        if record.capability.handle == other_record.capability.handle {
                            return Err(SecurityError::Duplicate);
                        }
                    }
                    other += 1;
                }
            }
            index += 1;
        }
        if count != self.len {
            return Err(SecurityError::InvalidCapability);
        }
        Ok(())
    }

    fn compact(&mut self) {
        let mut write = 0;
        let mut read = 0;
        while read < N {
            if let Some(record) = self.records[read] {
                if write != read {
                    self.records[write] = Some(record);
                    self.records[read] = None;
                }
                write += 1;
            }
            read += 1;
        }
    }
}
