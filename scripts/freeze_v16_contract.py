"""Reproduce the additive v1.6 contract without writing any earlier contract."""

from __future__ import annotations

import copy
import hashlib
import importlib
import inspect
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DRAFT = "https://json-schema.org/draft/2020-12/schema"
NONBLANK = {"type": "string", "pattern": r"\S"}
BOOLEAN = {"type": "boolean"}
COUNT = {"type": "integer", "minimum": 0}
KEY_ID = {"type": "string", "pattern": "^[0-9a-f]{16}$"}


def _object(properties: dict[str, Any], *, optional: bool = False) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        **({} if optional else {"required": list(properties)}),
    }


def _array(items: dict[str, Any], *, unique: bool = False) -> dict[str, Any]:
    return {
        "type": "array",
        "items": items,
        **({"uniqueItems": True} if unique else {}),
    }


def build_contract() -> dict[str, Any]:
    """Return all six baseline hashes, full signatures and Draft 2020-12 schemas."""
    schemas = ROOT / "docs/schemas"
    previous = json.loads((schemas / "v1.5-additions.json").read_bytes())
    old_policy = json.loads((schemas / "v1.3-additions.json").read_bytes())[
        "policy_schema"
    ]
    policy = copy.deepcopy(old_policy)
    policy.pop("$schema")
    for field in (
        "allowed_algorithms",
        "required_key_ids",
        "forbidden_key_ids",
        "allowed_modalities",
    ):
        policy["properties"][field]["items"] = NONBLANK
    roles = _array(NONBLANK, unique=True)
    metadata = {
        "type": "object",
        "maxProperties": 128,
        "propertyNames": KEY_ID,
        "additionalProperties": _object(
            {"owner": NONBLANK, "roles": roles}, optional=True
        ),
    }
    quorum_policy = _object(
        {
            "threshold": {"type": "integer", "minimum": 1, "maximum": 128},
            "distinct_owners": BOOLEAN,
            "required_roles": roles,
            "signer_metadata": metadata,
            "fail_on_revoked_cosigner": BOOLEAN,
        },
        optional=True,
    )
    counts = _object(
        {
            name: COUNT
            for name in (
                "verified",
                "tampered",
                "unsigned",
                "unverified",
                "error",
                "unsupported",
                "skipped",
            )
        }
    )
    violation = _object(
        {
            "rule_id": NONBLANK,
            "severity": {"const": "error"},
            "path": {"type": "string"},
            "message": {"type": "string"},
        }
    )
    violations = _array(violation)
    signer = _object(
        {
            "key_id": KEY_ID,
            "signature_valid": BOOLEAN,
            "key_trusted": BOOLEAN,
            "counted": BOOLEAN,
            "trust_state": {
                "enum": [
                    "revoked",
                    "trusted-active",
                    "trusted-rotated",
                    "pinned",
                    "unknown",
                ]
            },
            "owner": {"anyOf": [NONBLANK, {"type": "null"}]},
            "roles": roles,
        }
    )
    quorum = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "kind": {"const": "aegismark-quorum-verification"},
            "verification_passed": BOOLEAN,
            "quorum_passed": BOOLEAN,
            "envelope_valid": BOOLEAN,
            "threshold": {"type": "integer", "minimum": 1, "maximum": 128},
            "signature_count": {**COUNT, "maximum": 128},
            "trusted_signer_count": {**COUNT, "maximum": 128},
            "distinct_owner_count": {**COUNT, "maximum": 128},
            "verified_key_ids": _array(KEY_ID, unique=True),
            "revoked_key_ids": _array(KEY_ID, unique=True),
            "missing_roles": roles,
            "signers": _array(signer),
            "violations": violations,
            "payload_sha256": {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"},
            "evidence_scope": {
                "const": "dsse-endorsement; subject content not re-read"
            },
            "reason": {"type": "string"},
        }
    )
    profiles = {
        "type": "object",
        "minProperties": 1,
        "maxProperties": 64,
        "propertyNames": NONBLANK,
        "additionalProperties": policy,
    }
    cell = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "policy_passed": BOOLEAN,
            "violations": violations,
            "artifact_count": COUNT,
            "status_counts": counts,
            "evidence_scope": NONBLANK,
            "profile": NONBLANK,
            "evidence": NONBLANK,
        }
    )
    aggregate = copy.deepcopy(cell)
    for field in ("profile", "evidence"):
        aggregate["properties"].pop(field)
        aggregate["required"].remove(field)
    matrix = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "kind": {"const": "aegismark-policy-matrix"},
            "matrix_passed": BOOLEAN,
            "release_ready": BOOLEAN,
            "profile_count": {"type": "integer", "minimum": 1, "maximum": 64},
            "evidence_count": {"type": "integer", "minimum": 1, "maximum": 128},
            "profiles": _array(
                _object(
                    {
                        "name": NONBLANK,
                        "policy": policy,
                        "policy_passed": BOOLEAN,
                        "violation_count": COUNT,
                        "aggregate_result": aggregate,
                    }
                )
            ),
            "evidence": _array(
                _object(
                    {
                        "name": NONBLANK,
                        "evidence_scope": NONBLANK,
                        "artifact_count": COUNT,
                        "status_counts": counts,
                    }
                )
            ),
            "cells": _array(cell),
        }
    )
    envelope = {
        "type": "object",
        "required": ["payloadType", "payload", "signatures"],
        "properties": {
            "payloadType": {"const": "application/vnd.in-toto+json"},
            "payload": {"type": "string", "minLength": 1},
            "signatures": {
                "type": "array",
                "minItems": 1,
                "maxItems": 128,
                "items": {
                    "type": "object",
                    "required": ["keyid", "sig"],
                    "properties": {
                        "keyid": KEY_ID,
                        "sig": {
                            "type": "string",
                            "pattern": "^[A-Za-z0-9+/_-]{86}==$",
                        },
                    },
                },
            },
        },
    }
    added: list[str] = []
    for module_name in ("aegismark.quorum", "aegismark.policy_matrix"):
        module = importlib.import_module(module_name)
        added.extend(module_name + ":" + name for name in module.__all__)
    signatures = dict(previous["signatures"])
    for name in added:
        module_name, member = name.split(":")
        value = getattr(importlib.import_module(module_name), member)
        signatures[name] = [
            {
                "name": p.name,
                "kind": p.kind.name,
                "required": p.default is inspect.Parameter.empty,
                **(
                    {"default": repr(p.default)}
                    if p.default is not inspect.Parameter.empty
                    else {}
                ),
            }
            for p in inspect.signature(value).parameters.values()
        ]
    filenames = ["v1-contract.json"] + [f"v1.{i}-additions.json" for i in range(1, 6)]
    return {
        "version": "1.6.0",
        "frozen_contract_sha256": {
            name: hashlib.sha256((schemas / name).read_bytes()).hexdigest()
            for name in filenames
        },
        "public_callables_added": added,
        "signatures": dict(sorted(signatures.items())),
        "cli": {
            "attest cosign": [
                "input",
                "output",
                "signing_key",
                "public_key",
                "keyring",
            ],
            "attest verify-quorum": [
                "input",
                "output",
                "public_key",
                "keyring",
                "threshold",
                "distinct_owners",
                "required_role",
                "signer_metadata",
                "policy",
                "fail_on_revoked_cosigner",
                "format",
            ],
            "policy matrix": [
                "profiles",
                "profile",
                "input",
                "evidence_manifest",
                "secret",
                "secret_file",
                "public_key",
                "keyring",
                "format",
                "output",
            ],
        },
        "quorum_policy_schema": {"$schema": DRAFT, **quorum_policy},
        "quorum_result_schema": {"$schema": DRAFT, **quorum},
        "cosigned_envelope_schema": {"$schema": DRAFT, **envelope},
        "policy_profiles_schema": {"$schema": DRAFT, **profiles},
        "policy_matrix_schema": {"$schema": DRAFT, **matrix},
        "semantics": {
            "trust": (
                "Union of explicit full-key pins and keyring keys; "
                "revocation overrides pins."
            ),
            "owners": (
                "M distinct known owners; keyring owner overrides metadata "
                "and conflicts reject."
            ),
            "roles": (
                "Operator-assigned nonexclusive roles covered by verified "
                "trusted endorsers."
            ),
            "cosign": (
                "All prior endorsements must pass; exact payload and "
                "prior signatures are preserved."
            ),
            "schemas": (
                "Wire shapes; cryptographic consistency, unique key IDs and "
                "policy results are runtime gates."
            ),
            "matrix": (
                "Each evidence entry is verified once; readiness requires "
                "all cells and combined-evidence count limits."
            ),
            "scope": (
                "Caller-supplied audits remain observations; signature "
                "endorsement never rereads DSSE subjects."
            ),
        },
    }


if __name__ == "__main__":
    destination = ROOT / "docs/schemas/v1.6-additions.json"
    destination.write_text(
        json.dumps(build_contract(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
