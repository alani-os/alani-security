#!/usr/bin/env python3
"""Validate security catalog JSON examples against local schema metadata."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "security-catalog.schema.json"
EXAMPLE_DIR = ROOT / "examples"
LABEL_RE = re.compile(r"^[A-Za-z0-9:_./@+#-]+$")
AUDITED_OPERATIONS = {
    "authenticate",
    "crypto_sign",
    "crypto_encrypt",
    "crypto_decrypt",
    "capability_issue",
    "capability_derive",
    "capability_revoke",
    "sandbox_add_rule",
    "attest",
}
AUTHORITY_MUTATIONS = {
    "authenticate",
    "capability_issue",
    "capability_derive",
    "capability_revoke",
    "sandbox_add_rule",
}


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def schema_set(schema: dict[str, Any], key: str) -> set[str]:
    value = schema.get(key)
    if not isinstance(value, list):
        return set()
    return {item for item in value if isinstance(item, str)}


def require_object(value: Any, path: str, errors: list[str]) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        errors.append(f"{path}: expected object")
        return None
    return value


def require_keys(value: dict[str, Any], path: str, required: set[str], errors: list[str]) -> None:
    for key in required:
        if key not in value:
            errors.append(f"{path}.{key}: missing required field")


def reject_unknown(value: dict[str, Any], path: str, allowed: set[str], errors: list[str]) -> None:
    for key in value:
        if key not in allowed:
            errors.append(f"{path}.{key}: unexpected field")


def validate_bool(value: Any, path: str, errors: list[str]) -> None:
    if not isinstance(value, bool):
        errors.append(f"{path}: expected boolean")


def validate_label(value: Any, path: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value:
        errors.append(f"{path}: expected non-empty string")
        return
    if len(value) > 128:
        errors.append(f"{path}: label too long")
    if not LABEL_RE.fullmatch(value):
        errors.append(f"{path}: invalid label characters")


def validate_enum(value: Any, path: str, allowed: set[str], errors: list[str]) -> None:
    if not isinstance(value, str) or value not in allowed:
        errors.append(f"{path}: unsupported value {value!r}")


def validate_enum_list(value: Any, path: str, allowed: set[str], errors: list[str]) -> set[str]:
    if not isinstance(value, list) or not value:
        errors.append(f"{path}: expected non-empty list")
        return set()
    seen: set[str] = set()
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        validate_enum(item, item_path, allowed, errors)
        if isinstance(item, str):
            if item in seen:
                errors.append(f"{item_path}: duplicate value")
            seen.add(item)
    return seen


def validate_root_set(
    manifest: dict[str, Any],
    key: str,
    metadata_key: str,
    metadata: dict[str, Any],
    errors: list[str],
) -> None:
    observed = validate_enum_list(manifest.get(key), key, metadata[metadata_key], errors)
    if observed != metadata[metadata_key]:
        errors.append(f"{key}: expected {sorted(metadata[metadata_key])}")


def validate_limits(value: Any, path: str, errors: list[str]) -> None:
    limits = require_object(value, path, errors)
    if limits is None:
        return
    required = {
        "max_auth_label_len",
        "max_capability_label_len",
        "max_crypto_label_len",
        "max_sandbox_label_len",
        "max_secret_len",
        "digest_len",
    }
    reject_unknown(limits, path, required, errors)
    require_keys(limits, path, required, errors)
    for key in required:
        value = limits.get(key)
        if not isinstance(value, int) or value <= 0:
            errors.append(f"{path}.{key}: expected positive integer")
    if limits.get("digest_len") != 32:
        errors.append(f"{path}.digest_len: expected 32")


def validate_operation(
    value: Any, path: str, metadata: dict[str, Any], seen: set[str], errors: list[str]
) -> None:
    entry = require_object(value, path, errors)
    if entry is None:
        return
    required = {"operation", "required_rights", "mutates_authority", "audit_required"}
    reject_unknown(entry, path, required, errors)
    require_keys(entry, path, required, errors)
    operation = entry.get("operation")
    validate_enum(operation, f"{path}.operation", metadata["operations"], errors)
    rights = validate_enum_list(
        entry.get("required_rights"), f"{path}.required_rights", metadata["rights"], errors
    )
    validate_bool(entry.get("mutates_authority"), f"{path}.mutates_authority", errors)
    validate_bool(entry.get("audit_required"), f"{path}.audit_required", errors)
    if not isinstance(operation, str):
        return
    if operation in seen:
        errors.append(f"{path}.operation: duplicate operation")
    seen.add(operation)
    if entry.get("audit_required") is not (operation in AUDITED_OPERATIONS):
        errors.append(f"{path}.audit_required: unexpected value")
    if entry.get("mutates_authority") is not (operation in AUTHORITY_MUTATIONS):
        errors.append(f"{path}.mutates_authority: unexpected value")
    if operation in AUDITED_OPERATIONS and "audit" not in rights:
        errors.append(f"{path}.required_rights: audited operation requires audit")


def validate_manifest(path: Path, metadata: dict[str, Any], errors: list[str]) -> None:
    manifest = require_object(load_json(path), path.name, errors)
    if manifest is None:
        return
    required = {
        "schema_version",
        "repository",
        "version",
        "modules",
        "module_schemas",
        "features",
        "operations",
        "rights",
        "principal_kinds",
        "auth_mechanisms",
        "auth_factors",
        "resource_kinds",
        "capability_rights",
        "crypto_operations",
        "key_algorithms",
        "key_purposes",
        "sandbox_denies",
        "data_classes",
        "redaction_states",
        "limits",
    }
    reject_unknown(manifest, path.name, required, errors)
    require_keys(manifest, path.name, required, errors)
    if manifest.get("schema_version") != metadata["schema_version"]:
        errors.append(f"{path.name}.schema_version: expected {metadata['schema_version']!r}")
    if manifest.get("repository") != metadata["repository"]:
        errors.append(f"{path.name}.repository: expected {metadata['repository']!r}")
    validate_label(manifest.get("version"), f"{path.name}.version", errors)
    validate_root_set(manifest, "modules", "modules", metadata, errors)
    validate_root_set(manifest, "module_schemas", "module_schemas", metadata, errors)
    validate_root_set(manifest, "features", "features", metadata, errors)
    validate_root_set(manifest, "rights", "rights", metadata, errors)
    validate_root_set(manifest, "principal_kinds", "principal_kinds", metadata, errors)
    validate_root_set(manifest, "auth_mechanisms", "auth_mechanisms", metadata, errors)
    validate_root_set(manifest, "auth_factors", "auth_factors", metadata, errors)
    validate_root_set(manifest, "resource_kinds", "resource_kinds", metadata, errors)
    validate_root_set(manifest, "capability_rights", "capability_rights", metadata, errors)
    validate_root_set(manifest, "crypto_operations", "crypto_operations", metadata, errors)
    validate_root_set(manifest, "key_algorithms", "key_algorithms", metadata, errors)
    validate_root_set(manifest, "key_purposes", "key_purposes", metadata, errors)
    validate_root_set(manifest, "sandbox_denies", "sandbox_denies", metadata, errors)
    validate_root_set(manifest, "data_classes", "data_classes", metadata, errors)
    validate_root_set(manifest, "redaction_states", "redaction_states", metadata, errors)
    validate_limits(manifest.get("limits"), "limits", errors)

    operations = manifest.get("operations")
    if not isinstance(operations, list) or not operations:
        errors.append("operations: expected non-empty list")
    else:
        seen: set[str] = set()
        for index, entry in enumerate(operations):
            validate_operation(entry, f"operations[{index}]", metadata, seen, errors)
        if seen != metadata["operations"]:
            errors.append(f"operations: expected {sorted(metadata['operations'])}")


def main() -> int:
    schema = load_json(SCHEMA_PATH)
    metadata = {
        "schema_version": schema.get("x-alani-schema-version", ""),
        "repository": schema.get("x-alani-repository", ""),
        "modules": schema_set(schema, "x-alani-modules"),
        "module_schemas": schema_set(schema, "x-alani-module-schemas"),
        "features": schema_set(schema, "x-alani-features"),
        "rights": schema_set(schema, "x-alani-rights"),
        "operations": schema_set(schema, "x-alani-operations"),
        "principal_kinds": schema_set(schema, "x-alani-principal-kinds"),
        "auth_mechanisms": schema_set(schema, "x-alani-auth-mechanisms"),
        "auth_factors": schema_set(schema, "x-alani-auth-factors"),
        "resource_kinds": schema_set(schema, "x-alani-resource-kinds"),
        "capability_rights": schema_set(schema, "x-alani-capability-rights"),
        "crypto_operations": schema_set(schema, "x-alani-crypto-operations"),
        "key_algorithms": schema_set(schema, "x-alani-key-algorithms"),
        "key_purposes": schema_set(schema, "x-alani-key-purposes"),
        "sandbox_denies": schema_set(schema, "x-alani-sandbox-denies"),
        "data_classes": schema_set(schema, "x-alani-data-classes"),
        "redaction_states": schema_set(schema, "x-alani-redaction-states"),
    }
    if metadata["schema_version"] != "alani.security.v1":
        print("invalid security schema metadata", file=sys.stderr)
        return 1
    if metadata["repository"] != "alani-security":
        print("invalid security repository metadata", file=sys.stderr)
        return 1
    if any(not value for key, value in metadata.items() if key not in {"schema_version", "repository"}):
        print("security schema enum metadata is incomplete", file=sys.stderr)
        return 1

    examples = sorted(EXAMPLE_DIR.glob("*.json"))
    if not examples:
        print("no security JSON examples found", file=sys.stderr)
        return 1

    errors: list[str] = []
    for example in examples:
        validate_manifest(example, metadata, errors)

    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1

    print(f"validated {len(examples)} security example(s) against {SCHEMA_PATH.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
