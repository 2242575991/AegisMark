"""Freeze v1.9 without rewriting the nine earlier LF-encoded contracts."""

from __future__ import annotations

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

from scripts.freeze_v17_contract import (  # noqa: E402
    BOOLEAN,
    COUNT,
    DRAFT,
    NONBLANK,
    _array,
    _object,
)

HASH = {"type": "string", "pattern": r"^[0-9a-f]{64}(?![\s\S])"}
KEY_ID = {"type": "string", "pattern": r"^[0-9a-f]{16}(?![\s\S])"}


def build_contract() -> dict[str, Any]:
    from aegismark.custody_chain import ROLES
    from aegismark.custody_chain import SCOPE as chain_scope
    from aegismark.gate_compare import SCOPE as gate_scope

    previous = json.loads((ROOT / "docs/schemas/v1.8-additions.json").read_bytes())
    signatures = dict(previous["signatures"])
    added = []
    for name in ("aegismark.custody_chain", "aegismark.gate_compare"):
        module = importlib.import_module(name)
        for member in module.__all__:
            qualified = name + ":" + member
            added.append(qualified)
            signature = inspect.signature(getattr(module, member))
            signatures[qualified] = [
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
                for p in signature.parameters.values()
            ]
    typed = {}
    for qualified in signatures:
        module_name, member = qualified.split(":")
        value = importlib.import_module(module_name)
        for part in member.split("."):
            value = getattr(value, part)
        typed[qualified] = str(inspect.signature(value))
    epoch = {"type": "integer", "minimum": 0, "maximum": 2**32 - 1}
    version = {"type": "integer", "const": 1}
    digests = _array(HASH, minItems=1, maxItems=4096, uniqueItems=True)
    role = {**NONBLANK, "enum": [r for group in ROLES for r in group]}
    signature_fields = {
        "signer_key_id": KEY_ID,
        "public_key_pem": NONBLANK,
        "signature_b64": NONBLANK,
    }
    stage = _object(
        {
            "schema_version": version,
            "chain_id": NONBLANK,
            "sequence": {"type": "integer", "minimum": 0, "maximum": 5},
            "stage_role": role,
            "timestamp": epoch,
            "prev_stage_digest": HASH,
            "input_digests": digests,
            "output_digests": digests,
            **signature_fields,
        }
    )
    manifest_stage = _object(
        {
            "stage_role": role,
            "input_digests": digests,
            "output_digests": digests,
            "timestamp": epoch,
        }
    )
    manifest_stage["required"] = ["stage_role", "input_digests", "output_digests"]
    finding = _object(
        {
            "rule_id": NONBLANK,
            "path": {"type": "string"},
            "key_id": {"type": "string"},
            "profile": {"type": "string"},
            "evidence": {"type": "string"},
            "tool": {"type": "string"},
            "severity": {"enum": ["note", "warning", "error"]},
            "message": NONBLANK,
            "fingerprint": HASH,
        }
    )
    waiver_fields = {
        "schema_version": version,
        "kind": {"const": "aegismark-gate-waiver"},
        "waiver_id": NONBLANK,
        "finding_fingerprint": HASH,
        "reason": NONBLANK,
        "owner": NONBLANK,
        "reference": NONBLANK,
        "issued_at": epoch,
        "expires_at": epoch,
        "max_severity": {"enum": ["note", "warning", "error"]},
    }
    waiver = {
        "oneOf": [
            _object(waiver_fields),
            _object({**waiver_fields, **signature_fields}),
        ]
    }
    regression = _object(
        {
            **finding["properties"],
            "regression_kind": {"enum": ["new", "severity-increased"]},
        }
    )
    waived = _object({**regression["properties"], "waiver": waiver})
    schemas = {
        "chain_manifest_schema": _array(manifest_stage, minItems=6, maxItems=6),
        "custody_stage_schema": stage,
        "custody_chain_schema": _object(
            {
                "schema_version": version,
                "kind": {"const": "aegismark-custody-chain"},
                "chain_id": NONBLANK,
                "stages": _array(stage, minItems=6, maxItems=6),
                "head_digest": HASH,
            }
        ),
        "custody_verification_schema": _object(
            {
                "schema_version": version,
                "kind": {"const": "aegismark-custody-verification"},
                "verification_passed": BOOLEAN,
                "stage_count": {**COUNT, "maximum": 6},
                "head_digest": {"oneOf": [HASH, {"type": "null"}]},
                "chain_id": {"oneOf": [NONBLANK, {"type": "null"}]},
                "findings": _array(
                    _object(
                        {
                            "rule_id": NONBLANK,
                            "severity": {"const": "error"},
                            "message": NONBLANK,
                        }
                    )
                ),
                "reason": {"type": "string"},
                "evidence_scope": {"const": chain_scope},
            }
        ),
        "normalized_finding_schema": finding,
        "gate_waiver_schema": waiver,
        "gate_comparison_schema": _object(
            {
                "schema_version": version,
                "kind": {"const": "aegismark-gate-comparison"},
                "at_time": epoch,
                "new_regressions": _array(regression),
                "resolved_findings": _array(finding),
                "unchanged_findings": _array(finding),
                "waived_findings": _array(waived),
                "unused_waiver_ids": _array(NONBLANK, uniqueItems=True),
                "regression_count": COUNT,
                "gate_passed": BOOLEAN,
                "evidence_scope": {"const": gate_scope},
            }
        ),
    }
    filenames = ["v1-contract.json", *[f"v1.{i}-additions.json" for i in range(1, 9)]]
    return {
        "version": "1.9.0",
        "frozen_contract_sha256": {
            name: hashlib.sha256(
                (ROOT / "docs/schemas" / name).read_bytes()
            ).hexdigest()
            for name in filenames
        },
        "public_callables_added": added,
        "signatures": dict(sorted(signatures.items())),
        "typed_signatures": dict(sorted(typed.items())),
        "typed_signatures_added": {name: typed[name] for name in added},
        "cli": {
            "chain build": [
                "input",
                "output",
                "signing_key",
                "chain_id",
                "timestamp",
                "keyring",
                "public_key",
                "format",
            ],
            "chain verify": [
                "input",
                "output",
                "keyring",
                "public_key",
                "expected_head_digest",
                "expected_chain_id",
                "format",
            ],
            "gate compare": [
                "baseline",
                "candidate",
                "waivers",
                "at_time",
                "keyring",
                "public_key",
                "require_signed_waivers",
                "fail_on_regression",
                "format",
                "output",
            ],
        },
        **{name: {"$schema": DRAFT, **schema} for name, schema in schemas.items()},
        "semantics": {
            "chain": (
                "Exactly six stages; zero-based contiguous sequence; nondecreasing "
                "unsigned 32-bit epochs; every prior output in next inputs; sorted "
                "unique digest sets. Signatures bind chain identity and previous "
                "digest. Sign and digest domains differ."
            ),
            "trust": (
                "External full PEM pins or Keyring required; known revocation "
                "always rejects, including explicit pins and historical "
                "signatures. Half-open creation/rotation windows. Stage time and "
                "waiver issuance are signed claims, not trusted timestamps."
            ),
            "rollback": (
                "External expected chain ID/head required to distinguish a valid "
                "replacement or rollback. Ledger consistency does not establish "
                "global uniqueness."
            ),
            "identity": (
                "SHA-256 domain-separated canonical "
                "rule/path/key_id/profile/evidence/tool identity; severity "
                "excluded, message excluded. Deduplicate highest severity then "
                "canonical message. Escalation is a regression."
            ),
            "waivers": (
                "Exact finding fingerprint and maximum severity; nonblank "
                "reason/owner/reference; issued_at < expires_at. Half-open "
                "lifetime checked at explicit at_time, including unused waivers. "
                "Signed waivers require external trust. Unsigned documented "
                "waivers require operator authority; optional signature-only mode."
            ),
            "inputs": (
                "16 MiB strict finite JSON with duplicate-key rejection, 64 "
                "nesting levels and 4096 findings. Supported native trust audit, "
                "policy matrix, repro-check, audit-diff and multi-run SARIF 2.1.0; "
                "truncated reports and failed invocations reject. SARIF "
                "suppressions do not authorize waivers."
            ),
            "schema_runtime_boundary": (
                "Draft 2020-12 wire shapes use nonblank pattern \\S. Cryptography, "
                "canonical PEM/base64, byte limits, sorted digests, six-stage "
                "order/continuity, timestamp order/lifetime, report consistency "
                "and external trust remain runtime gates."
            ),
            "scope": chain_scope + " " + gate_scope,
        },
    }


if __name__ == "__main__":
    (ROOT / "docs/schemas/v1.9-additions.json").write_bytes(
        (json.dumps(build_contract(), ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        )
    )
