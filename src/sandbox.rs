//! Sandbox profile, rule, decision, and fixed-capacity plan contracts.

use crate::{
    capability::{Capability, CapabilityRights, Operation, ResourceKind},
    validate_redaction, validate_security_label, DataClass, RedactionState, SecurityError,
    SecurityResult, SecurityRights, TraceContext,
};

/// Sandbox schema emitted by this crate version.
pub const SANDBOX_SCHEMA_VERSION: &str = "alani.security.sandbox.v1";
/// Maximum sandbox label length.
pub const MAX_SANDBOX_LABEL_LEN: usize = 128;
/// Maximum sandbox rules represented by this skeleton.
pub const MAX_SANDBOX_RULES: usize = 128;

/// Sandbox denies filesystem access.
pub const SANDBOX_DENY_FILESYSTEM: u64 = 1 << 0;
/// Sandbox denies network access.
pub const SANDBOX_DENY_NETWORK: u64 = 1 << 1;
/// Sandbox denies device access.
pub const SANDBOX_DENY_DEVICE: u64 = 1 << 2;
/// Sandbox denies memory object access.
pub const SANDBOX_DENY_MEMORY: u64 = 1 << 3;
/// Sandbox denies audit log access.
pub const SANDBOX_DENY_AUDIT_LOG: u64 = 1 << 4;
/// Sandbox denies process control.
pub const SANDBOX_DENY_PROCESS_CONTROL: u64 = 1 << 5;
/// Sandbox denies raw syscall access.
pub const SANDBOX_DENY_RAW_SYSCALL: u64 = 1 << 6;

/// All sandbox deny bits known by this crate version.
pub const SANDBOX_KNOWN_DENIES: u64 = SANDBOX_DENY_FILESYSTEM
    | SANDBOX_DENY_NETWORK
    | SANDBOX_DENY_DEVICE
    | SANDBOX_DENY_MEMORY
    | SANDBOX_DENY_AUDIT_LOG
    | SANDBOX_DENY_PROCESS_CONTROL
    | SANDBOX_DENY_RAW_SYSCALL;

/// Sandbox resource limit kind.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LimitKind {
    /// No limit.
    None = 0,
    /// Memory byte limit.
    MemoryBytes = 1,
    /// CPU time in milliseconds.
    CpuMillis = 2,
    /// Operation count.
    OperationCount = 3,
    /// Open handle count.
    OpenHandles = 4,
    /// IPC message count.
    IpcMessages = 5,
}

/// Sandbox lifecycle state.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SandboxState {
    /// Plan is being assembled.
    Draft = 0,
    /// Plan is active.
    Active = 1,
    /// Plan is suspended.
    Suspended = 2,
    /// Plan is sealed against mutation.
    Sealed = 3,
}

impl SandboxState {
    /// Returns `true` when rules may be added.
    pub const fn allows_mutation(self) -> bool {
        matches!(self, Self::Draft)
    }
}

/// Sandbox profile metadata.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SandboxProfile<'a> {
    /// Profile label.
    pub name: &'a str,
    /// Deny bitmask.
    pub deny_flags: u64,
    /// Maximum memory bytes; zero means unspecified.
    pub max_memory_bytes: u64,
    /// Maximum CPU milliseconds; zero means unspecified.
    pub max_cpu_millis: u64,
    /// Whether raw syscall access is allowed by profile.
    pub allow_raw_syscalls: bool,
    /// Profile metadata classification.
    pub data_class: DataClass,
    /// Profile metadata redaction state.
    pub redaction: RedactionState,
}

impl<'a> SandboxProfile<'a> {
    /// Creates a restrictive sandbox profile.
    pub const fn restricted(name: &'a str) -> Self {
        Self {
            name,
            deny_flags: SANDBOX_DENY_FILESYSTEM
                | SANDBOX_DENY_NETWORK
                | SANDBOX_DENY_DEVICE
                | SANDBOX_DENY_MEMORY
                | SANDBOX_DENY_AUDIT_LOG
                | SANDBOX_DENY_PROCESS_CONTROL
                | SANDBOX_DENY_RAW_SYSCALL,
            max_memory_bytes: 0,
            max_cpu_millis: 0,
            allow_raw_syscalls: false,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
        }
    }

    /// Sets deny flags.
    pub const fn with_deny_flags(mut self, deny_flags: u64) -> Self {
        self.deny_flags = deny_flags;
        self
    }

    /// Sets resource limits.
    pub const fn with_limits(mut self, max_memory_bytes: u64, max_cpu_millis: u64) -> Self {
        self.max_memory_bytes = max_memory_bytes;
        self.max_cpu_millis = max_cpu_millis;
        self
    }

    /// Validates profile metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.name, MAX_SANDBOX_LABEL_LEN)?;
        if self.deny_flags & !SANDBOX_KNOWN_DENIES != 0 {
            return Err(SecurityError::ReservedBits);
        }
        if self.allow_raw_syscalls && self.deny_flags & SANDBOX_DENY_RAW_SYSCALL != 0 {
            return Err(SecurityError::InvalidSandbox);
        }
        validate_redaction(self.data_class, self.redaction)
    }

    /// Returns `true` when the profile denies a resource kind.
    pub const fn denies_resource(self, resource: ResourceKind) -> bool {
        let flag = match resource {
            ResourceKind::Filesystem => SANDBOX_DENY_FILESYSTEM,
            ResourceKind::Network => SANDBOX_DENY_NETWORK,
            ResourceKind::Device => SANDBOX_DENY_DEVICE,
            ResourceKind::Memory => SANDBOX_DENY_MEMORY,
            ResourceKind::AuditLog => SANDBOX_DENY_AUDIT_LOG,
            ResourceKind::Process => SANDBOX_DENY_PROCESS_CONTROL,
            ResourceKind::Kernel
            | ResourceKind::Runtime
            | ResourceKind::Corpus
            | ResourceKind::Model
            | ResourceKind::Release => 0,
        };
        flag != 0 && self.deny_flags & flag != 0
    }
}

/// Sandbox rule metadata.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SandboxRule<'a> {
    /// Rule label.
    pub label: &'a str,
    /// Resource kind.
    pub resource: ResourceKind,
    /// Operation.
    pub operation: Operation,
    /// Required capability rights.
    pub required_rights: CapabilityRights,
    /// Limit kind.
    pub limit_kind: LimitKind,
    /// Limit value; zero means unspecified.
    pub limit_value: u64,
    /// Whether denied decisions require audit.
    pub audit_denials: bool,
}

impl<'a> SandboxRule<'a> {
    /// Creates a sandbox rule.
    pub const fn new(label: &'a str, resource: ResourceKind, operation: Operation) -> Self {
        Self {
            label,
            resource,
            operation,
            required_rights: operation.required_rights(),
            limit_kind: LimitKind::None,
            limit_value: 0,
            audit_denials: true,
        }
    }

    /// Sets a resource limit.
    pub const fn with_limit(mut self, limit_kind: LimitKind, limit_value: u64) -> Self {
        self.limit_kind = limit_kind;
        self.limit_value = limit_value;
        self
    }

    /// Validates rule metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.label, MAX_SANDBOX_LABEL_LEN)?;
        self.required_rights.validate()?;
        if !self
            .required_rights
            .contains(self.operation.required_rights())
        {
            return Err(SecurityError::InvalidSandbox);
        }
        if !matches!(self.limit_kind, LimitKind::None) && self.limit_value == 0 {
            return Err(SecurityError::InvalidSandbox);
        }
        Ok(())
    }
}

/// Sandbox evaluation decision.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SandboxDecision<'a> {
    /// Whether the operation was allowed.
    pub allowed: bool,
    /// Principal or decision label.
    pub subject: &'a str,
    /// Resource kind.
    pub resource: ResourceKind,
    /// Operation.
    pub operation: Operation,
    /// Whether durable audit evidence is required.
    pub requires_audit: bool,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> SandboxDecision<'a> {
    /// Creates an allow decision.
    pub const fn allow(subject: &'a str, resource: ResourceKind, operation: Operation) -> Self {
        Self {
            allowed: true,
            subject,
            resource,
            operation,
            requires_audit: operation.requires_audit(),
            trace: TraceContext::EMPTY,
        }
    }

    /// Creates a deny decision.
    pub const fn deny(subject: &'a str, resource: ResourceKind, operation: Operation) -> Self {
        Self {
            allowed: false,
            subject,
            resource,
            operation,
            requires_audit: true,
            trace: TraceContext::EMPTY,
        }
    }

    /// Validates decision metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.subject, MAX_SANDBOX_LABEL_LEN)?;
        self.trace.validate()
    }
}

/// Sandbox descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SandboxDescriptor<'a> {
    /// Descriptor label.
    pub name: &'a str,
    /// Schema version.
    pub schema: &'static str,
    /// Whether rule changes require audit.
    pub require_audit: bool,
    /// Descriptor metadata classification.
    pub data_class: DataClass,
    /// Descriptor metadata redaction state.
    pub redaction: RedactionState,
    /// Trace context.
    pub trace: TraceContext,
}

impl<'a> SandboxDescriptor<'a> {
    /// Creates a sandbox descriptor.
    pub const fn new(name: &'a str) -> Self {
        Self {
            name,
            schema: SANDBOX_SCHEMA_VERSION,
            require_audit: true,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            trace: TraceContext::EMPTY,
        }
    }

    /// Validates descriptor metadata.
    pub fn validate(self) -> SecurityResult<()> {
        validate_security_label(self.name, MAX_SANDBOX_LABEL_LEN)?;
        if self.schema != SANDBOX_SCHEMA_VERSION {
            return Err(SecurityError::InvalidSandbox);
        }
        validate_redaction(self.data_class, self.redaction)?;
        self.trace.validate()
    }
}

/// Fixed-capacity sandbox plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxPlan<'a, const N: usize> {
    /// Sandbox descriptor.
    pub descriptor: SandboxDescriptor<'a>,
    /// Sandbox profile.
    pub profile: SandboxProfile<'a>,
    /// Current state.
    pub state: SandboxState,
    rules: [Option<SandboxRule<'a>>; N],
    len: usize,
}

impl<'a, const N: usize> SandboxPlan<'a, N> {
    /// Creates an empty sandbox plan.
    pub const fn new(descriptor: SandboxDescriptor<'a>, profile: SandboxProfile<'a>) -> Self {
        Self {
            descriptor,
            profile,
            state: SandboxState::Draft,
            rules: [None; N],
            len: 0,
        }
    }

    /// Returns rule count.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no rules are present.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns rule slots.
    pub const fn rules(&self) -> &[Option<SandboxRule<'a>>; N] {
        &self.rules
    }

    /// Adds a sandbox rule after authorization.
    pub fn add_rule(
        &mut self,
        rights: SecurityRights,
        rule: SandboxRule<'a>,
    ) -> SecurityResult<()> {
        rights.require(SecurityRights::SANDBOX)?;
        if self.descriptor.require_audit {
            rights
                .require(SecurityRights::AUDIT)
                .map_err(|_| SecurityError::AuditRequired)?;
        }
        if !self.state.allows_mutation() {
            return Err(SecurityError::Sealed);
        }
        self.descriptor.validate()?;
        self.profile.validate()?;
        rule.validate()?;
        if self.len >= N || self.len >= MAX_SANDBOX_RULES {
            return Err(SecurityError::CapacityExceeded);
        }
        let mut index = 0;
        while index < N {
            if let Some(existing) = self.rules[index] {
                if existing.resource == rule.resource && existing.operation == rule.operation {
                    return Err(SecurityError::Duplicate);
                }
            }
            index += 1;
        }
        self.rules[self.len] = Some(rule);
        self.len += 1;
        Ok(())
    }

    /// Activates the plan.
    pub fn activate(&mut self, rights: SecurityRights) -> SecurityResult<()> {
        rights.require(SecurityRights::SANDBOX)?;
        self.validate()?;
        self.state = SandboxState::Active;
        Ok(())
    }

    /// Seals the plan against mutation.
    pub fn seal(&mut self, rights: SecurityRights) -> SecurityResult<()> {
        rights.require(SecurityRights::ADMIN)?;
        self.validate()?;
        self.state = SandboxState::Sealed;
        Ok(())
    }

    /// Evaluates a capability against sandbox rules.
    pub fn evaluate(
        &self,
        subject: &'a str,
        capability: Option<Capability<'a>>,
        resource: ResourceKind,
        operation: Operation,
    ) -> SecurityResult<SandboxDecision<'a>> {
        validate_security_label(subject, MAX_SANDBOX_LABEL_LEN)?;
        if self.state != SandboxState::Active && self.state != SandboxState::Sealed {
            return Err(SecurityError::InvalidState);
        }
        self.validate()?;
        if self.profile.denies_resource(resource) {
            return Err(SecurityError::SandboxDenied);
        }
        let rule = self.find_rule(resource, operation)?;
        if let Some(capability) = capability {
            capability.authorize(operation)?;
            if !capability.rights.contains(rule.required_rights)
                && !capability.rights.contains(CapabilityRights::ADMIN)
            {
                return Err(SecurityError::AuthorizationDenied);
            }
            let decision = SandboxDecision::allow(subject, resource, operation);
            decision.validate()?;
            Ok(decision)
        } else {
            Err(SecurityError::AuthorizationDenied)
        }
    }

    /// Validates plan invariants.
    pub fn validate(&self) -> SecurityResult<()> {
        self.descriptor.validate()?;
        self.profile.validate()?;
        if self.len > N || self.len > MAX_SANDBOX_RULES {
            return Err(SecurityError::InvalidSandbox);
        }
        let mut count = 0;
        let mut index = 0;
        while index < N {
            if let Some(rule) = self.rules[index] {
                rule.validate()?;
                count += 1;
                let mut other = index + 1;
                while other < N {
                    if let Some(other_rule) = self.rules[other] {
                        if rule.resource == other_rule.resource
                            && rule.operation == other_rule.operation
                        {
                            return Err(SecurityError::Duplicate);
                        }
                    }
                    other += 1;
                }
            }
            index += 1;
        }
        if count != self.len {
            return Err(SecurityError::InvalidSandbox);
        }
        Ok(())
    }

    fn find_rule(
        &self,
        resource: ResourceKind,
        operation: Operation,
    ) -> SecurityResult<SandboxRule<'a>> {
        let mut index = 0;
        while index < N {
            if let Some(rule) = self.rules[index] {
                if rule.resource == resource && rule.operation == operation {
                    return Ok(rule);
                }
            }
            index += 1;
        }
        Err(SecurityError::SandboxDenied)
    }
}
