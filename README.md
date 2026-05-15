# alani-security

Security primitives, authorization helpers, crypto provider traits, authentication plumbing, and sandbox mechanism boundaries.

| Field | Value |
|---|---|
| Tier | MVK required |
| Owner | Security team |
| Aliases | None |
| Architectural dependencies | `alani-lib`, `alani-abi`, `alani-policy`, `alani-identity` |

## Quick start

```bash
cargo fmt -- --check
cargo test --all-features
cargo test --no-default-features
cargo check --no-default-features
cargo clippy --all-features -- -D warnings
```

## API surface

This crate is a dependency-free Rust 2021 skeleton that remains `no_std` compatible when the default `std` feature is disabled. Architectural dependencies are recorded in Cargo metadata only until `alani-lib`, `alani-abi`, `alani-policy`, and `alani-identity` publish stable public APIs.

- `auth` defines principals, credential metadata, challenge/session records, authentication decisions, and audit-required host-mode authentication.
- `crypto` defines provider traits, key handles, digest/proof validation, crypto policies, operation metadata, and a secret byte wrapper that does not derive `Debug` or `Clone`.
- `capability` defines resource kinds, operations, capability rights, grants, capabilities, attenuation, revocation, authorization, and a fixed-capacity capability registry.
- `sandbox` defines deny flags, sandbox profiles, rules, decisions, resource limits, and fixed-capacity sandbox plans.

Security-sensitive paths fail closed on reserved bits, unauthenticated principals, revoked credentials, fixture crypto without fixture policy, key export, capability escalation, missing audit authority, sandbox denials, invalid redaction, and sealed state.

Keep public API changes synchronized with `docs/repositories/alani-security.md`, Doc 15, Doc 16, Doc 35, Doc 36, Doc 42, and Doc 43 in `alani-spec`.
