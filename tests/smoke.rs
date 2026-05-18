use alani_security::{
    validate_digest, AuthChallenge, AuthCredential, AuthDescriptor, AuthFactor, AuthMechanism,
    Capability, CapabilityDescriptor, CapabilityGrant, CapabilityRecord, CapabilityRegistry,
    CapabilityRights, CryptoDescriptor, CryptoMaterial, CryptoOperation, CryptoPolicy, DataClass,
    DigestAlgorithm, KeyAlgorithm, KeyHandle, KeyPurpose, Operation, PrincipalId, PrincipalKind,
    RedactionState, ResourceKind, SandboxDescriptor, SandboxPlan, SandboxProfile, SandboxRule,
    SecretBytes, SecurityError, SecurityRights, TraceContext, DIGEST_LEN, SECURITY_SCHEMA_VERSION,
};

fn digest(byte: u8) -> [u8; DIGEST_LEN] {
    [byte; DIGEST_LEN]
}

fn operator() -> PrincipalId<'static> {
    PrincipalId::new(PrincipalKind::Operator, "operator:root")
}

fn service() -> PrincipalId<'static> {
    PrincipalId::new(PrincipalKind::Service, "service:runtime")
}

#[test]
fn repository_identity_and_catalog_are_stable() {
    assert_eq!(alani_security::repository_name(), "alani-security");
    assert_eq!(
        alani_security::module_names(),
        &["auth", "crypto", "capability", "sandbox"]
    );
    assert!(alani_security::security_catalog().validate().is_ok());
    assert_eq!(SECURITY_SCHEMA_VERSION, "alani.security.v1");
    assert_eq!(
        alani_security::security_catalog().schema_version,
        SECURITY_SCHEMA_VERSION
    );
    assert_eq!(
        alani_security::SecurityCatalog {
            features: alani_security::SECURITY_KNOWN_FEATURES | (1 << 63),
            ..alani_security::security_catalog()
        }
        .validate(),
        Err(SecurityError::ReservedBits)
    );
}

#[test]
fn auth_requires_audit_and_rejects_revoked_credentials() {
    let descriptor = AuthDescriptor::new("fixture-auth", AuthMechanism::Fixture);
    let credential = AuthCredential::new(
        operator(),
        AuthMechanism::Fixture,
        AuthFactor::Fixture,
        "credential:fixture",
    )
    .with_counters(1, 10);
    let challenge = AuthChallenge::new("challenge:1", [1; 16], 32);

    assert_eq!(
        descriptor.authenticate(SecurityRights::AUTHENTICATE, credential, challenge, 1, 1),
        Err(SecurityError::AuditRequired)
    );

    let session = descriptor
        .authenticate(
            SecurityRights::AUTHENTICATE.union(SecurityRights::AUDIT),
            credential,
            challenge,
            1,
            1,
        )
        .unwrap();
    assert!(session.validate().is_ok());

    assert_eq!(
        descriptor.authenticate(
            SecurityRights::AUTHENTICATE.union(SecurityRights::AUDIT),
            credential.revoked(true),
            challenge,
            2,
            2,
        ),
        Err(SecurityError::AuthenticationFailed)
    );
    assert_eq!(
        descriptor.authenticate(
            SecurityRights::AUTHENTICATE.union(SecurityRights::AUDIT),
            credential,
            challenge.with_expiration(2),
            3,
            2,
        ),
        Err(SecurityError::AuthenticationFailed)
    );
}

#[test]
fn crypto_policy_rejects_fixture_keys_zero_proofs_and_bad_secrets() {
    let fixture_key = KeyHandle::new("key:fixture", KeyAlgorithm::Fixture, KeyPurpose::Fixture)
        .with_generation(1);
    assert_eq!(
        fixture_key.validate(CryptoPolicy::DEFAULT),
        Err(SecurityError::InvalidKey)
    );
    assert!(fixture_key.validate(CryptoPolicy::HOST_FIXTURE).is_ok());

    assert_eq!(
        validate_digest([0; DIGEST_LEN], CryptoPolicy::HOST_FIXTURE),
        Err(SecurityError::InvalidProof)
    );

    let zero_secret = [0_u8; 8];
    let secret = SecretBytes::new(&zero_secret);
    assert_eq!(
        secret.validate(CryptoPolicy::HOST_FIXTURE),
        Err(SecurityError::InvalidSecret)
    );

    let descriptor = CryptoDescriptor::new("fixture-crypto", "fixture", CryptoPolicy::HOST_FIXTURE);
    let material = CryptoMaterial::new(CryptoOperation::Sign, 16, digest(7)).with_key(fixture_key);
    assert_eq!(
        descriptor.authorize_material(SecurityRights::CRYPTO, material),
        Err(SecurityError::AuditRequired)
    );
    assert!(descriptor
        .authorize_material(
            SecurityRights::CRYPTO.union(SecurityRights::AUDIT),
            material
        )
        .is_ok());

    let signing_key = KeyHandle::new("key:signing", KeyAlgorithm::Ed25519, KeyPurpose::Signing)
        .with_generation(1);
    let encryption_material =
        CryptoMaterial::new(CryptoOperation::Encrypt, 16, digest(9)).with_key(signing_key);
    assert_eq!(
        descriptor.authorize_material(
            SecurityRights::CRYPTO.union(SecurityRights::AUDIT),
            encryption_material,
        ),
        Err(SecurityError::InvalidKey)
    );

    let _digest_algorithm = DigestAlgorithm::Sha256;
}

#[test]
fn capabilities_enforce_attenuation_registry_rights_and_revocation() {
    let rights = CapabilityRights::READ
        .union(CapabilityRights::ISSUE)
        .union(CapabilityRights::AUDIT);
    let grant = CapabilityGrant::new(
        "grant:root",
        operator(),
        service(),
        ResourceKind::Device,
        rights,
    );
    let root = Capability::issue(1, grant, 1);
    assert!(root.authorize(Operation::Read).is_ok());
    assert_eq!(
        root.authorize(Operation::Write),
        Err(SecurityError::AuthorizationDenied)
    );
    let write_without_audit = Capability::issue(
        5,
        CapabilityGrant::new(
            "grant:write",
            operator(),
            service(),
            ResourceKind::Device,
            CapabilityRights::WRITE,
        ),
        1,
    );
    assert_eq!(
        write_without_audit.authorize(Operation::Write),
        Err(SecurityError::AuditRequired)
    );

    let child = root
        .derive(
            SecurityRights::DERIVE_CAPABILITY.union(SecurityRights::AUDIT),
            2,
            service(),
            CapabilityRights::READ,
            2,
        )
        .unwrap();
    assert_eq!(
        root.derive(
            SecurityRights::DERIVE_CAPABILITY.union(SecurityRights::AUDIT),
            3,
            service(),
            CapabilityRights::WRITE,
            3,
        ),
        Err(SecurityError::CapabilityEscalation)
    );

    let mut registry = CapabilityRegistry::<4>::new(CapabilityDescriptor::new("registry"));
    assert_eq!(
        registry.issue(
            SecurityRights::ISSUE_CAPABILITY,
            CapabilityRecord::new("root-cap", root)
        ),
        Err(SecurityError::AuditRequired)
    );
    registry
        .issue(
            SecurityRights::ISSUE_CAPABILITY.union(SecurityRights::AUDIT),
            CapabilityRecord::new("root-cap", root),
        )
        .unwrap();
    registry
        .issue(
            SecurityRights::ISSUE_CAPABILITY.union(SecurityRights::AUDIT),
            CapabilityRecord::new("child-cap", child),
        )
        .unwrap();
    assert_eq!(registry.len(), 2);
    let revoked = registry
        .revoke(
            SecurityRights::REVOKE_CAPABILITY.union(SecurityRights::AUDIT),
            1,
        )
        .unwrap();
    assert_eq!(
        revoked.capability.validate(),
        Err(SecurityError::CapabilityRevoked)
    );
}

#[test]
fn sandbox_defaults_to_deny_and_allows_capability_backed_rules() {
    let root_rights = CapabilityRights::READ.union(CapabilityRights::AUDIT);
    let cap = Capability::issue(
        10,
        CapabilityGrant::new(
            "grant:device",
            operator(),
            service(),
            ResourceKind::Device,
            root_rights,
        ),
        1,
    );
    let descriptor = SandboxDescriptor::new("agent-sandbox");
    assert!(SandboxProfile::restricted("default-agent").denies_resource(ResourceKind::Memory));
    let profile = SandboxProfile::restricted("agent").with_deny_flags(0);
    let mut plan = SandboxPlan::<4>::new(descriptor, profile);

    assert_eq!(
        plan.add_rule(
            SecurityRights::SANDBOX,
            SandboxRule::new("device-read", ResourceKind::Device, Operation::Read)
        ),
        Err(SecurityError::AuditRequired)
    );
    plan.add_rule(
        SecurityRights::SANDBOX.union(SecurityRights::AUDIT),
        SandboxRule::new("device-read", ResourceKind::Device, Operation::Read),
    )
    .unwrap();
    plan.activate(SecurityRights::SANDBOX).unwrap();

    let decision = plan
        .evaluate(
            "service:runtime",
            Some(cap),
            ResourceKind::Device,
            Operation::Read,
        )
        .unwrap();
    assert!(decision.allowed);

    assert_eq!(
        plan.evaluate(
            "service:runtime",
            None,
            ResourceKind::Device,
            Operation::Read
        ),
        Err(SecurityError::AuthorizationDenied)
    );
    assert_eq!(
        plan.evaluate(
            "service:runtime",
            Some(cap),
            ResourceKind::Network,
            Operation::Read
        ),
        Err(SecurityError::SandboxDenied)
    );
}

#[test]
fn redaction_trace_and_reserved_bits_fail_closed() {
    assert_eq!(
        alani_security::validate_redaction(DataClass::Secret, RedactionState::Operational),
        Err(SecurityError::InvalidRedaction)
    );
    assert_eq!(
        TraceContext::EMPTY.with_flags(1 << 31).validate(),
        Err(SecurityError::ReservedBits)
    );
    assert_eq!(
        SecurityRights::from_bits(1 << 63),
        Err(SecurityError::ReservedBits)
    );
    assert_eq!(
        CapabilityRights::from_bits(1 << 63),
        Err(SecurityError::ReservedBits)
    );
}
