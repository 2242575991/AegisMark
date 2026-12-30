"""Freeze the v1.8 addition without rewriting eight immutable contracts."""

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

from scripts.freeze_v17_contract import (  # noqa: E402
    BOOLEAN,
    COUNT,
    DRAFT,
    HASH,
    KEY_ID,
    NONBLANK,
    _array,
    _case,
    _object,
)


def build_contract() -> dict[str, Any]:
    """Capture complete inherited signatures, strict wire shapes and trust scope."""
    from aegismark._airgap_format import BOUND_ROLES, REQUIRED, ROLES
    from aegismark.airgap_bundle import SCOPE as airgap_scope
    from aegismark.trust_audit import SCOPE as audit_scope
    from aegismark.trust_audit import SEVERITIES

    previous = json.loads((ROOT / "docs/schemas/v1.7-additions.json").read_bytes())
    quorum = json.loads((ROOT / "docs/schemas/v1.6-additions.json").read_bytes())
    signatures = dict(previous["signatures"])
    added, typed_added = [], {}
    for module_name in ("aegismark.trust_audit", "aegismark.airgap_bundle"):
        module = importlib.import_module(module_name)
        for member in module.__all__:
            name = module_name + ":" + member
            added.append(name)
            signature = inspect.signature(getattr(module, member))
            typed_added[name] = str(signature)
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
                for p in signature.parameters.values()
            ]
    typed_all = {}
    for name in signatures:
        module_name, member = name.split(":")
        value = importlib.import_module(module_name)
        for part in member.split("."):
            value = getattr(value, part)
        typed_all[name] = str(inspect.signature(value))
    epoch = {"type": "integer", "minimum": 0, "maximum": 2**32 - 1}
    threshold = {"type": "integer", "minimum": 1, "maximum": 128}
    audit_policy = _object(
        {
            "profile": {**NONBLANK, "enum": ["recommended", "strict", "legacy"]},
            "max_key_age_seconds": {**epoch, "minimum": 1},
            "minimum_quorum": threshold,
            "require_distinct_owners": BOOLEAN,
            "require_inclusion": BOOLEAN,
            "require_consistency": BOOLEAN,
        },
        optional=True,
    )
    finding = _object(
        {
            "rule_id": NONBLANK,
            "severity": {"enum": list(SEVERITIES)},
            "path": NONBLANK,
            "key_id": {"oneOf": [KEY_ID, {"const": ""}]},
            "message": NONBLANK,
        }
    )
    audit_result = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "kind": {"const": "aegismark-trust-audit"},
            "at_time": epoch,
            "policy": {**audit_policy, "required": list(audit_policy["properties"])},
            "key_count": COUNT,
            "evidence": _array(
                _object(
                    {
                        "path": NONBLANK,
                        "kind": {
                            "enum": [
                                "receipt",
                                "checkpoint",
                                "inclusion",
                                "consistency",
                                "capsule",
                                "redacted-proof",
                            ]
                        },
                        "verification_passed": BOOLEAN,
                    }
                )
            ),
            "findings": _array(finding),
            "summary": _object({s: COUNT for s in SEVERITIES}),
            "fail_on": {"enum": [*SEVERITIES, "none"]},
            "audit_passed": BOOLEAN,
            "evidence_scope": {"const": audit_scope},
        }
    )
    quorum_policy = copy.deepcopy(quorum["quorum_policy_schema"])
    quorum_policy.pop("$schema", None)
    quorum_policy["properties"]["fail_on_revoked_cosigner"] = {"const": True}
    quorum_policy["required"] = ["fail_on_revoked_cosigner"]
    airgap_policy = _object(
        {
            "quorum": quorum_policy,
            "redacted_threshold": threshold,
            "required_evidence": _array(
                {"enum": list(REQUIRED)}, uniqueItems=True, maxItems=len(REQUIRED)
            ),
            "require_watermarks": BOOLEAN,
        },
        optional=True,
    )
    device = (
        "|".join(_case(n) for n in ("CON", "PRN", "AUX", "NUL"))
        + "|"
        + _case("COM")
        + "[1-9]|"
        + _case("LPT")
        + "[1-9]"
    )
    path_pattern = (
        r"^(?![\\/])(?!.*[\\:\x00-\x1f\x7f])(?!.*//)"
        r"(?!.*(?:^|/)\.{1,2}(?:/|$))(?!.*[. ](?:/|$))"
        r"(?!.*(?:^|/)(?:" + device + r")(?:\.[^/]*)?(?:/|$))"
        r"[^/]+(?:/[^/]+)*$"
    )
    path = {**NONBLANK, "maxLength": 1024, "allOf": [{"pattern": path_pattern}]}
    member = _object(
        {
            "path": path,
            "size": {**COUNT, "maximum": 16 * 1024 * 1024},
            "sha256": HASH,
            "role": {"enum": list(ROLES)},
        }
    )
    binding = _object(
        {"evidence": path, "subjects": _array(path, minItems=1, maxItems=4096)}
    )
    inventory = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "kind": {"const": "aegismark-airgap-inventory"},
            "timestamp": epoch,
            "members": _array(member, minItems=1, maxItems=4094),
            "bindings": _array(binding, maxItems=4096),
            "keyring": {"enum": [None, "airgap_keyring.json"]},
            "policy": {**airgap_policy, "required": list(airgap_policy["properties"])},
        }
    )
    root_receipt = _object(
        {
            "statement": _object(
                {
                    "schema_version": {"type": "integer", "const": 1},
                    "kind": {"const": "aegismark-airgap-root"},
                    "inventory_sha256": HASH,
                }
            ),
            "algorithm": {"const": "Ed25519"},
            "public_key_pem": {**NONBLANK, "maxLength": 4096},
            "signature_b64": {"type": "string", "pattern": "^[A-Za-z0-9+/]{86}==$"},
        }
    )
    verification = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "kind": {"const": "aegismark-airgap-verification"},
            "verification_passed": BOOLEAN,
            "signature_valid": BOOLEAN,
            "key_trusted": BOOLEAN,
            "members_valid": BOOLEAN,
            "evidence_valid": BOOLEAN,
            "inventory_sha256": {"oneOf": [HASH, {"type": "null"}]},
            "member_count": COUNT,
            "files": _array(
                _object(
                    {
                        "path": path,
                        "role": {"enum": list(ROLES)},
                        "verification_passed": BOOLEAN,
                        "evidence_scope": NONBLANK,
                        "reason": {"type": "string"},
                    }
                )
            ),
            "reason": {"type": "string"},
            "evidence_scope": {"const": airgap_scope},
        }
    )
    filenames = ["v1-contract.json"] + [f"v1.{i}-additions.json" for i in range(1, 8)]
    schemas = {
        "audit_policy_schema": audit_policy,
        "trust_audit_result_schema": audit_result,
        "airgap_policy_schema": airgap_policy,
        "airgap_inventory_schema": inventory,
        "airgap_root_receipt_schema": root_receipt,
        "airgap_verification_schema": verification,
        "airgap_bindings_schema": {
            "type": "object",
            "maxProperties": 4096,
            "propertyNames": path,
            "additionalProperties": _array(path, minItems=1, maxItems=4096),
        },
    }
    return {
        "version": "1.8.0",
        "frozen_contract_sha256": {
            name: hashlib.sha256(
                (ROOT / "docs/schemas" / name).read_bytes()
            ).hexdigest()
            for name in filenames
        },
        "public_callables_added": added,
        "signatures": dict(sorted(signatures.items())),
        "typed_signatures_added": typed_added,
        "typed_signatures": dict(sorted(typed_all.items())),
        "cli": {
            "trust audit": [
                "keyring",
                "receipt",
                "checkpoint",
                "inclusion_proof",
                "consistency_proof",
                "capsule",
                "redacted_proof",
                "public_key",
                "secret",
                "secret_file",
                "policy",
                "at_time",
                "fail_on",
                "format",
                "output",
            ],
            "bundle pack-airgap": [
                "input_dir",
                "output",
                "signing_key",
                "keyring",
                "public_key",
                "secret",
                "secret_file",
                "policy",
                "bindings",
                "timestamp",
            ],
            "bundle verify-airgap": [
                "input",
                "output",
                "keyring",
                "public_key",
                "secret",
                "secret_file",
                "policy",
                "format",
            ],
        },
        **{name: {"$schema": DRAFT, **schema} for name, schema in schemas.items()},
        "semantics": {
            "audit": (
                "Explicit unsigned 32-bit epoch (default zero), operator "
                "maximum-age expiry, half-open same-owner/label windows, sorted "
                "deduplicated findings; note/warning/error CI gates and none override."
            ),
            "transparency": (
                "RFC 6962 inclusion requires authenticated checkpoint; consistency "
                "requires both authenticated endpoints. Separate log identities "
                "separately; leaf hash does not assert receipt-to-log association."
            ),
            "root": (
                "External Ed25519 trust before evidence use; SHA-256 of canonical "
                "compact sorted UTF-8 inventory excluding trailing LF, signed in "
                "AegisMark/statement/airgap-bundle/v1 domain."
            ),
            "archive": (
                "64 MiB archive/expanded total, 16 MiB member/JSON, 4096 ZIP members, "
                "64 JSON levels, 128 witnesses; regular portable paths, NFC/case "
                "alias and prefix collision rejection; expansion ratio over 1000 "
                "for members over 1 MiB rejects."
            ),
            "links": "One binding per evidence role: "
            + ", ".join(BOUND_ROLES)
            + (
                ". Every subject digest recomputed under its existing native scope; "
                "explicit links only disambiguate. Redacted /artifact_sha256 or "
                "/subject/N/digest/sha256 must disclose exact file hashes; repro "
                "inputs replay in ordered left/right binding."
            ),
            "trust": (
                "Every included witness valid/trusted/non-revoked even above quorum. "
                "DSSE source receipt reverified. Bundled and external "
                "keyrings/policies checked independently; neither may weaken the other."
            ),
            "scope": (
                "Root authenticates bytes. Native watermark evidence verified when "
                "detected or required; opaque artifacts retain byte-integrity scope. "
                "Repro equivalence is replayed, not independent build infrastructure; "
                "retain inventory hash externally for rollback resistance."
            ),
            "schemas": (
                "Draft 2020-12 finite wire shapes and nonblank pattern \\S. Canonical "
                "JSON bytes, aggregate limits, sorted/unique inventories, graph links, "
                "normalized defaults, cryptographic signatures and native subject "
                "scopes remain runtime gates."
            ),
        },
    }


if __name__ == "__main__":
    (ROOT / "docs/schemas/v1.8-additions.json").write_bytes(
        (json.dumps(build_contract(), ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        )
    )
