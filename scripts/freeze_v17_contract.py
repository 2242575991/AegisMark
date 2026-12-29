"""Reproduce the v1.7 addition without rewriting seven immutable contracts."""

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

DRAFT = "https://json-schema.org/draft/2020-12/schema"
NONBLANK = {"type": "string", "pattern": r"\S"}
BOOLEAN = {"type": "boolean"}
COUNT = {"type": "integer", "minimum": 0}
HASH = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
KEY_ID = {"type": "string", "pattern": "^[0-9a-f]{16}$"}
POINTER = {"type": "string", "pattern": r"^(?:/(?:[^~]|~[01])*)*$"}


def _object(properties: dict[str, Any], *, optional: bool = False) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        **({} if optional else {"required": list(properties)}),
    }


def _array(item: dict[str, Any], **bounds: Any) -> dict[str, Any]:
    return {"type": "array", "items": item, **bounds}


def _case(value: str) -> str:
    return "".join(
        "[" + c.lower() + c.upper() + "]" if c.isalpha() else c for c in value
    )


def build_contract() -> dict[str, Any]:
    """Freeze wire shapes, every inherited signature and all previous hashes."""
    from aegismark.redacted_proof import SCOPE as proof_scope
    from aegismark.repro_check import _PATHS, _TIMESTAMPS
    from aegismark.repro_check import SCOPE as repro_scope

    previous = json.loads((ROOT / "docs/schemas/v1.6-additions.json").read_bytes())
    added = []
    signatures = dict(previous["signatures"])
    typed = {}
    for module_name in ("aegismark.redacted_proof", "aegismark.repro_check"):
        module = importlib.import_module(module_name)
        for member in module.__all__:
            name = module_name + ":" + member
            added.append(name)
            signature = inspect.signature(getattr(module, member))
            typed[name] = str(signature)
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
    commitment = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "kind": {"const": "aegismark-redacted-commitment"},
            "algorithm": {"const": "SHA-256/Ed25519"},
            "domain": {"const": "aegismark/redacted-proof/v1"},
            "root_sha256": HASH,
            "leaf_count": {"type": "integer", "minimum": 1, "maximum": 4096},
            "source_kind": {"enum": ["json", "dsse", "capsule", "dataset-jsonl"]},
            "evidence_scope": {"const": proof_scope},
        }
    )
    terminal_value = {
        "anyOf": [
            {"type": ["null", "boolean", "number", "string"]},
            {"type": "object", "maxProperties": 0},
            {"type": "array", "maxItems": 0},
        ]
    }
    disclosure = _object({"path": POINTER, "value": terminal_value, "salt": HASH})
    leaf = _object(
        {
            "index": {**COUNT, "maximum": 4095},
            "salt_sha256": HASH,
            "claim_sha256": HASH,
            "digest_sha256": HASH,
            "disclosure": {"oneOf": [{"type": "null"}, disclosure]},
            "proof": _array(
                _object({"side": {"enum": ["left", "right"]}, "sha256": HASH}),
                maxItems=12,
            ),
        }
    )
    proof = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "kind": {"const": "aegismark-redacted-proof"},
            "commitment": commitment,
            "leaves": _array(leaf, minItems=1, maxItems=4096),
            "signatures": _array(
                _object(
                    {
                        "keyid": KEY_ID,
                        "sig": {"type": "string", "pattern": "^[A-Za-z0-9+/]{86}==$"},
                    }
                ),
                minItems=1,
                maxItems=128,
            ),
        }
    )
    verification = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "kind": {"const": "aegismark-redacted-verification"},
            "verification_passed": BOOLEAN,
            "root_sha256": {"oneOf": [HASH, {"type": "null"}]},
            "leaf_count": COUNT,
            "disclosed_count": COUNT,
            "redacted_count": COUNT,
            "verified_key_ids": _array(KEY_ID, uniqueItems=True),
            "revoked_key_ids": _array(KEY_ID, uniqueItems=True),
            "disclosed_claims": {"type": "object", "propertyNames": POINTER},
            "evidence_scope": {"const": proof_scope},
            "reason": {"type": "string"},
        }
    )
    # Restrict field names and protected ancestors in both wire and runtime policy.
    protected = "|".join(
        _case(v)
        for v in (
            "payload",
            "content",
            "watermark",
            "signature",
            "schema",
            "digest",
            "sha",
            "hash",
            "bit_error",
            "biterror",
            "bit-error",
        )
    )
    exact = "|".join(
        _case(v) for v in ("sig", "data", "value", "subject", "keyid", "key_id")
    )

    def paths(names: set[str]) -> dict[str, Any]:
        terminal = "|".join(_case(v) for v in sorted(names))
        pattern = (
            "^(?!.*(?:" + protected + "))"
            "(?!.*(?:/|_)[bB][eE][rR](?:/|_|$))"
            "(?!.*\x2f(?:" + exact + ")(?:/|$))"
            "(?!.*\x2f[pP][uU][bB][lL][iI][cC]_[kK][eE][yY])"
            r"(?:/(?:[^~/]|~[01])*){0,63}/(?:" + terminal + ")$"
        )
        return _array(
            {**NONBLANK, "maxLength": 16384, "allOf": [{"pattern": pattern}]},
            maxItems=128,
            uniqueItems=True,
        )

    policy = _object(
        {
            "volatile_timestamps": paths(_TIMESTAMPS),
            "volatile_paths": paths(_PATHS),
            "archive_timestamps": BOOLEAN,
        },
        optional=True,
    )
    difference = _object(
        {
            "rule_id": {
                "enum": [
                    "repro.schema_drift",
                    "repro.signature_drift",
                    "repro.watermark_drift",
                    "repro.payload_drift",
                    "repro.digest_drift",
                    "repro.content_drift",
                ]
            },
            "severity": {"const": "error"},
            "path": POINTER,
            "message": NONBLANK,
            "left": {},
            "right": {},
        }
    )
    repro = _object(
        {
            "schema_version": {"type": "integer", "const": 1},
            "kind": {"const": "aegismark-repro-check"},
            "equivalent": BOOLEAN,
            "left": _object(
                {
                    "kind": {"enum": ["json", "jsonl", "zip", "tar", "binary"]},
                    "sha256": HASH,
                }
            ),
            "right": _object(
                {
                    "kind": {"enum": ["json", "jsonl", "zip", "tar", "binary"]},
                    "sha256": HASH,
                }
            ),
            "policy": policy,
            "difference_count": COUNT,
            "differences_truncated": BOOLEAN,
            "differences": _array(difference, maxItems=4096),
            "evidence_scope": {"const": repro_scope},
        }
    )
    filenames = ["v1-contract.json"] + [f"v1.{i}-additions.json" for i in range(1, 7)]
    return {
        "version": "1.7.0",
        "frozen_contract_sha256": {
            name: hashlib.sha256(
                (ROOT / "docs/schemas" / name).read_bytes()
            ).hexdigest()
            for name in filenames
        },
        "public_callables_added": added,
        "signatures": dict(sorted(signatures.items())),
        "typed_signatures_added": typed,
        "cli": {
            "redact-proof create": [
                "input",
                "output",
                "signing_key",
                "disclose",
                "keyring",
            ],
            "redact-proof verify": [
                "input",
                "output",
                "public_key",
                "keyring",
                "threshold",
                "required_path",
            ],
            "redact-proof cosign": [
                "input",
                "output",
                "signing_key",
                "public_key",
                "keyring",
            ],
            "repro-check": ["left", "right", "policy", "format", "output"],
        },
        "redacted_proof_schema": {"$schema": DRAFT, **proof},
        "redacted_verification_schema": {"$schema": DRAFT, **verification},
        "repro_policy_schema": {"$schema": DRAFT, **policy},
        "repro_result_schema": {"$schema": DRAFT, **repro},
        "semantics": {
            "tree": (
                "SHA-256 domain-separated claim, leaf, node and signature messages; "
                "odd nodes promoted; sorted terminal RFC 6901 paths; "
                "256-bit random salts."
            ),
            "privacy": (
                "Hidden paths, values and salts absent; leaf count and opaque "
                "salt/claim digests public. Salt hashes are bound into each "
                "outer leaf; repeated salts reject globally."
            ),
            "trust": (
                "Every included endorsement must verify with external full-key "
                "pins or keyring; revocation overrides pins; threshold and "
                "required claims are verifier policy."
            ),
            "cosigning": (
                "Preserve commitment, leaves and prior signatures exactly; "
                "authenticate all prior endorsements before appending."
            ),
            "normalization": (
                "Explicit timestamp/absolute-host-path pointers or standard "
                "archive mtimes only; protected evidence never normalized; "
                "retain normalized value types."
            ),
            "equivalence": (
                "JSON key order/whitespace and archive ordering/compression "
                "bitstreams are representation details; member payload bytes, "
                "names, metadata, schema, digest, signature and watermark drift fail."
            ),
            "limits": (
                "16 MiB JSON/member, 64 MiB archives/expanded data, "
                "4096 claims/members, "
                "64 JSON levels; binary files hashed in chunks; bounded report "
                "rows with exact difference counts."
            ),
            "schemas": (
                "Draft 2020-12 wire shapes; indexed tree consistency, cryptographic "
                "authenticity, overlapping selectors, finite JSON and byte/depth "
                "limits remain runtime gates."
            ),
            "scope": (
                "Commitments do not reverify original provenance; equality does "
                "not authenticate signatures or independently measure watermark "
                "bit errors."
            ),
        },
    }


if __name__ == "__main__":
    (ROOT / "docs/schemas/v1.7-additions.json").write_text(
        json.dumps(build_contract(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
