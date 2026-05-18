# alani-security

Security primitives, authorization helpers, crypto provider traits, authentication plumbing, and sandbox mechanism boundaries.

| Field | Value |
|---|---|
| Tier | MVK required |
| Owner | Security team |
| Aliases | None |
| Architectural dependencies | `alani-lib`, `alani-abi`, `alani-policy`, `alani-identity` |

## Status

Experimental MVK implementation. The crate is dependency-free and `no_std` compatible; sibling repositories are recorded in Cargo metadata until their public contracts are stable enough to consume directly.

## Quick start

```bash
cargo fmt -- --check
cargo test --all-features
cargo test --no-default-features
cargo check --no-default-features
cargo clippy --all-targets --all-features -- -D warnings
python3 tools/validate_security_examples.py
```

## Repository Layout

- `src/auth.rs`: principals, credential metadata, challenge/session records, authentication decisions, and audit-required host-mode authentication.
- `src/crypto.rs`: provider traits, key handles, digest/proof validation, crypto policies, operation metadata, and non-`Debug`/non-`Clone` secret bytes.
- `src/capability.rs`: resource kinds, operations, capability rights, grants, capabilities, attenuation, revocation, authorization, and a fixed-capacity registry.
- `src/sandbox.rs`: deny flags, sandbox profiles, rules, decisions, resource limits, and fixed-capacity sandbox plans.
- `schemas/security-catalog.schema.json`: stable metadata for the `alani.security.v1` public catalog.
- `examples/security-catalog.json`: checked catalog example covering modules, operations, rights, security classifications, crypto metadata, and sandbox denies.
- `tools/validate_security_examples.py`: dependency-free validator for checked-in catalog examples.

## Public Contracts

- Capability authorization is default-deny, rejects revoked/expired capabilities, enforces attenuation, and requires audit authority for audited operations.
- Crypto contracts validate key purpose, algorithm family, nonzero proof material, fixture policy, export policy, and redaction state without implementing production cryptography.
- Sandbox evaluation requires an active or sealed plan, explicit rules, and matching capability rights; the restricted profile denies device, memory, audit-log, process-control, raw-syscall, filesystem, and network access.
- Auth challenges, credentials, sessions, and decisions validate principal labels, counters, trace context, and redaction state.
- Security-sensitive paths fail closed on reserved bits, unauthenticated principals, revoked credentials, fixture crypto without fixture policy, key export, capability escalation, missing audit authority, sandbox denials, invalid redaction, and sealed state.

## Feature Flags

- `std` is enabled by default for host-mode tests.
- `--no-default-features` builds the library as `no_std`.

## Troubleshooting

- `AuditRequired` means the operation changes authority, uses sensitive crypto, or otherwise requires durable evidence.
- `InvalidKey` often means the key algorithm, key purpose, operation, fixture policy, or export policy is incompatible.
- `SandboxDenied` means the profile or plan rejected the resource before capability use could proceed.

Keep public API changes synchronized with `docs/repositories/alani-security.md`, Doc 15, Doc 16, Doc 35, Doc 36, Doc 42, and Doc 43 in `alani-spec`.
