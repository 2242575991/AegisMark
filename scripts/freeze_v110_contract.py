"""Freeze v1.10 callable and wire contracts without rewriting prior schemas."""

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
from scripts.freeze_v19_contract import HASH, KEY_ID  # noqa: E402


def build_contract() -> dict[str, Any]:
    from aegismark._rotation_evidence import KINDS as evidence_kinds
    from aegismark.release_graph import KINDS
    from aegismark.release_graph import SCOPE as graph_scope
    from aegismark.trust_rotation_sim import CLASSIFICATIONS
    from aegismark.trust_rotation_sim import SCOPE as rotation_scope

    previous = json.loads((ROOT / "docs/schemas/v1.9-additions.json").read_bytes())
    signatures = dict(previous["signatures"])
    added = []
    for name in ("aegismark.release_graph", "aegismark.trust_rotation_sim"):
        module = importlib.import_module(name)
        for member in module.__all__:
            qualified = name + ":" + member
            added.append(qualified)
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
                for p in inspect.signature(getattr(module, member)).parameters.values()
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
    signature_fields = {
        "signer_key_id": KEY_ID,
        "public_key_pem": NONBLANK,
        "signature_b64": NONBLANK,
    }
    dependency = _object({"node_id": NONBLANK, "artifact_sha256": HASH})
    signed_dependency = _object({**dependency["properties"], "node_digest": HASH})
    node = _object(
        {
            "node_id": NONBLANK,
            "artifact_kind": {"enum": list(KINDS)},
            "artifact_sha256": HASH,
            "dependencies": _array(dependency, maxItems=4096),
            "timestamp": epoch,
        }
    )
    node["required"] = ["node_id", "artifact_kind", "artifact_sha256", "dependencies"]
    signed_node = _object(
        {
            **node["properties"],
            "dependencies": _array(signed_dependency, maxItems=4096),
            "schema_version": version,
            "graph_id": NONBLANK,
            **signature_fields,
        }
    )
    names = _array(NONBLANK, minItems=1, maxItems=4096, uniqueItems=True)
    finding = _object(
        {
            "rule_id": NONBLANK,
            "severity": {"enum": ["warning", "error"]},
            "message": NONBLANK,
        }
    )
    rotation_finding = _object({**finding["properties"], "artifact_id": NONBLANK})
    optional_hash = {"oneOf": [HASH, {"type": "null"}]}
    optional_name = {"oneOf": [NONBLANK, {"type": "null"}]}
    optional_count = {"oneOf": [COUNT, {"type": "null"}]}
    key_ids = _array(KEY_ID, uniqueItems=True)
    result_row = _object(
        {
            "artifact_id": NONBLANK,
            "kind": {"enum": list(evidence_kinds)},
            "classification": {"enum": list(CLASSIFICATIONS)},
            "baseline_verification_passed": {"const": True},
            "candidate_verification_passed": BOOLEAN,
            "signer_key_ids": key_ids,
            "revoked_key_ids": key_ids,
            "sunset_key_ids": key_ids,
            "quorum_loss": BOOLEAN,
            "embedded_quorums": _array(
                _object(
                    {
                        "path": NONBLANK,
                        "threshold": COUNT,
                        "candidate_trusted_signer_count": COUNT,
                        "candidate_distinct_owner_count": COUNT,
                        "missing_roles": _array(NONBLANK, uniqueItems=True),
                        "quorum_loss": BOOLEAN,
                    }
                )
            ),
            "threshold": optional_count,
            "candidate_trusted_signer_count": optional_count,
            "reason": {"type": "string"},
        }
    )
    quorum_policy = json.loads(
        (ROOT / "docs/schemas/v1.6-additions.json").read_bytes()
    )["quorum_policy_schema"]
    branches = []
    for kind in evidence_kinds:
        fields: dict[str, Any] = {"artifact_id": NONBLANK, "kind": {"const": kind}}
        fields["path" if kind == "airgap-bundle" else "document"] = (
            NONBLANK
            if kind == "airgap-bundle"
            else {"oneOf": [{"type": "object"}, NONBLANK]}
        )
        branch = _object(fields)
        if kind == "quorum":
            branch["properties"]["quorum_policy"] = quorum_policy
        branches.append(branch)
    schemas = {
        "release_graph_manifest_schema": _object(
            {"nodes": _array(node, minItems=1, maxItems=4096), "deliverables": names}
        ),
        "release_graph_node_manifest_schema": node,
        "release_graph_node_schema": signed_node,
        "release_graph_schema": _object(
            {
                "schema_version": version,
                "kind": {"const": "aegismark-release-graph"},
                "graph_id": NONBLANK,
                "timestamp": epoch,
                "nodes": _array(signed_node, minItems=1, maxItems=4096),
                "deliverables": names,
                **signature_fields,
            }
        ),
        "release_graph_verification_schema": _object(
            {
                "schema_version": version,
                "kind": {"const": "aegismark-release-graph-verification"},
                "verification_passed": BOOLEAN,
                "graph_id": optional_name,
                "graph_digest": optional_hash,
                "node_count": COUNT,
                "edge_count": COUNT,
                "artifact_bytes_checked": _array(NONBLANK, uniqueItems=True),
                "deliverables": _array(NONBLANK, uniqueItems=True),
                "findings": _array(finding),
                "reason": {"type": "string"},
                "evidence_scope": {"const": graph_scope},
            }
        ),
        "rotation_corpus_schema": _array(
            {"oneOf": branches}, minItems=1, maxItems=4096
        ),
        "rotation_sunsets_schema": {
            "type": "object",
            "propertyNames": KEY_ID,
            "additionalProperties": epoch,
        },
        "rotation_artifact_schema": result_row,
        "rotation_simulation_schema": _object(
            {
                "schema_version": version,
                "kind": {"const": "aegismark-rotation-simulation"},
                "at_time": epoch,
                "artifacts": _array(result_row, minItems=1, maxItems=4096),
                "summary": _object(dict.fromkeys(CLASSIFICATIONS, COUNT)),
                "quorum_loss_count": COUNT,
                "candidate_all_valid": BOOLEAN,
                "findings": _array(rotation_finding),
                "evidence_scope": {"const": rotation_scope},
            }
        ),
    }
    filenames = ["v1-contract.json", *[f"v1.{i}-additions.json" for i in range(1, 10)]]
    return {
        "version": "1.10.0",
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
            "release-graph build": [
                "input",
                "output",
                "graph_id",
                "signing_key",
                "keyring",
                "public_key",
                "timestamp",
                "format",
            ],
            "release-graph verify": [
                "input",
                "output",
                "keyring",
                "public_key",
                "expected_graph_id",
                "expected_graph_digest",
                "expected_artifacts",
                "artifact_paths",
                "format",
            ],
            "trust simulate-rotation": [
                "input",
                "output",
                "keyring",
                "candidate_keyring",
                "public_key",
                "at_time",
                "sunsets",
                "fail_on_quorum_loss",
                "format",
            ],
        },
        **{name: {"$schema": DRAFT, **schema} for name, schema in schemas.items()},
        "semantics": {
            "graph": (
                "Canonical lexicographic Kahn order; unique node IDs, sorted "
                "unique dependencies/deliverables; at most 4096 nodes and 16384 "
                "edges. Each edge binds the parent artifact SHA-256 and domain- "
                "separated full signed node hash. Every node is an ancestor of a "
                "declared release-artifact. Release artifacts require dependency "
                "attestations. Aggregate and per-node Ed25519 signatures bind "
                "graph identity. Timestamp order is nondecreasing along edges and "
                "bounded by release time."
            ),
            "trust": (
                "External full PEM pins or Keyring records; revocation always "
                "overrides explicit pins and historical claims. Creation/rotation "
                "windows are half-open. Retain external expected graph ID/digest "
                "and inventory to detect valid replacement, omission or rollback. "
                "Artifact paths are operator supplied; graph strings never cause "
                "filesystem reads."
            ),
            "rotation": (
                "Verify baseline evidence with native verifiers; invalid baseline "
                "aborts. Candidate retains all historical keys and immutable "
                "identities; revoked keys cannot be resurrected. Quorum policy is "
                "explicit operator input. Active/rotated/revoked candidate state "
                "and at_time sunset cutoffs are evaluated without writes. Quorum "
                "loss takes precedence, then revocation, then retirement "
                "recommendation, then unaffected. fail-on-quorum-loss exits 1 for "
                "actual threshold/owner/role loss; invalid inputs exit 2."
            ),
            "inputs": (
                "Strict finite JSON, duplicate key rejection, 16 MiB documents, 64 "
                "nesting levels, at most 4096 corpus items. Air-gap bundles use "
                "bounded native archive replay. Baseline signer records are "
                "mandatory. Native verification scopes remain explicit."
            ),
            "schema_runtime_boundary": (
                "Draft 2020-12 structural schemas use nonblank pattern \\S. "
                "Cryptographic validity, canonical PEM/base64, byte limits, "
                "sortedness, uniqueness by node/artifact ID, graph ancestry, "
                "digest continuity, lifecycle/temporal policy and report "
                "consistency remain runtime gates. JSON Schema treats 1.0 as an "
                "integer; Python protocol epochs require int and reject "
                "bool/float."
            ),
            "scope": graph_scope + " " + rotation_scope,
        },
    }


if __name__ == "__main__":
    (ROOT / "docs/schemas/v1.10-additions.json").write_bytes(
        (json.dumps(build_contract(), ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        )
    )
