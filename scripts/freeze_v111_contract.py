"""Freeze v1.11 additions and all eleven earlier contracts without rewriting them."""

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
    from aegismark._incident_evidence import KINDS
    from aegismark.fleet_benchmark import CASES, SCOPE, SUITE
    from aegismark.incident_trace import INDICATORS
    from aegismark.incident_trace import SCOPE as incident_scope

    previous = json.loads((ROOT / "docs/schemas/v1.10-additions.json").read_bytes())
    signatures = dict(previous["signatures"])
    added = []
    typed = dict(previous["typed_signatures"])
    for name in ("aegismark.fleet_benchmark", "aegismark.incident_trace"):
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
            typed[qualified] = str(signature)
    version = {"type": "integer", "const": 1}
    epoch = {"type": "integer", "minimum": 0, "maximum": 2**32 - 1}
    unit = {"type": "number", "minimum": 0, "maximum": 1}
    null = {"type": "null"}
    names = _array(NONBLANK, uniqueItems=True)
    hashes = _array(HASH, uniqueItems=True)
    findings = _array(
        _object(
            {
                "rule_id": NONBLANK,
                "severity": {"enum": ["error", "warning"]},
                "message": NONBLANK,
            }
        )
    )
    measurement = _object(
        {
            "modality": {"enum": list(CASES)},
            "case": NONBLANK,
            "recovery_success": BOOLEAN,
            "tamper_rejected": {"oneOf": [BOOLEAN, null]},
            "bit_errors": {"oneOf": [COUNT, null]},
            "bit_count": COUNT,
            "observed_bits": COUNT,
            "ber": {"oneOf": [unit, null]},
            "coverage": unit,
            "ber_scope": {
                "enum": ["raw-carrier", "authenticated-payload", "not-a-bit-carrier"]
            },
        }
    )
    fleet_findings = _array(
        _object(
            {
                "rule_id": {"const": "fleet.regression"},
                "severity": {"const": "error"},
                "modality": {"enum": list(CASES)},
                "case": NONBLANK,
                "message": NONBLANK,
            }
        )
    )
    indicator = {
        "oneOf": [
            _object(
                {
                    "kind": {"const": kind},
                    "value": KEY_ID
                    if kind == "key_id"
                    else NONBLANK
                    if kind == "component"
                    else HASH,
                }
            )
            for kind in INDICATORS
        ]
    }
    match = {
        "oneOf": [
            _object({**branch["properties"], "matched_digests": hashes})
            for branch in indicator["oneOf"]
        ]
    }
    quorum = _object(
        {
            "artifact_id": NONBLANK,
            "digest": HASH,
            "threshold": {"type": "integer", "minimum": 1, "maximum": 128},
            "remaining_trusted_signers": COUNT,
            "remaining_distinct_owners": COUNT,
            "missing_roles": names,
            "quorum_degraded": BOOLEAN,
        }
    )
    corpus = []
    quorum_policy = json.loads(
        (ROOT / "docs/schemas/v1.6-additions.json").read_bytes()
    )["quorum_policy_schema"]
    for kind in KINDS:
        field = "path" if kind == "airgap-bundle" else "document"
        branch = _object(
            {
                "artifact_id": NONBLANK,
                "kind": {"const": kind},
                field: NONBLANK
                if field == "path"
                else {"oneOf": [{"type": "object"}, NONBLANK]},
            }
        )
        if kind == "quorum":
            branch["properties"]["quorum_policy"] = quorum_policy
        if kind == "checkpoint":
            branch["properties"]["entries"] = _array({"type": "object"}, maxItems=4096)
        corpus.append(branch)
    size = sum(map(len, CASES.values()))
    schemas = {
        "fleet_measurement_schema": measurement,
        "fleet_receipt_schema": _object(
            {
                "schema_version": version,
                "kind": {"const": "aegismark-fleet-benchmark"},
                "suite": {"const": SUITE},
                "seed": epoch,
                "timestamp": epoch,
                "rows": _array(measurement, minItems=size, maxItems=size),
                "evidence_scope": {"const": SCOPE},
                "signer_key_id": KEY_ID,
                "public_key_pem": NONBLANK,
                "signature_b64": NONBLANK,
            }
        ),
        "fleet_comparison_schema": _object(
            {
                "schema_version": version,
                "kind": {"const": "aegismark-fleet-comparison"},
                "suite": {"const": SUITE},
                "seed": epoch,
                "ber_tolerance": unit,
                "regression_count": COUNT,
                "comparison_passed": BOOLEAN,
                "findings": fleet_findings,
                "evidence_scope": {"const": SCOPE},
            }
        ),
        "incident_indicator_schema": indicator,
        "incident_indicators_schema": _array(indicator, minItems=1, maxItems=4096),
        "incident_corpus_schema": _array({"oneOf": corpus}, minItems=1, maxItems=4096),
        "incident_trace_schema": _object(
            {
                "schema_version": version,
                "kind": {"const": "aegismark-incident-trace"},
                "indicators": _array(match, minItems=1, maxItems=4096),
                "root_cause_entry_digests": hashes,
                "upstream_context_digests": hashes,
                "impacted_digests": hashes,
                "impacted_release_artifacts": hashes,
                "impact_count": COUNT,
                "quorums": _array(quorum),
                "checkpoints": _array(
                    _object(
                        {
                            "artifact_id": NONBLANK,
                            "digest": HASH,
                            "tree_size": COUNT,
                            "impacted": BOOLEAN,
                        }
                    )
                ),
                "nodes": _array(
                    _object(
                        {
                            "sha256": HASH,
                            "labels": names,
                            "signer_key_ids": _array(KEY_ID, uniqueItems=True),
                        }
                    ),
                    maxItems=16384,
                ),
                "edges": _array(
                    _object({"upstream": HASH, "downstream": HASH}), maxItems=65536
                ),
                "containment_steps": _array(
                    _object(
                        {
                            "priority": {"type": "integer", "minimum": 0, "maximum": 4},
                            "action": NONBLANK,
                            "target": NONBLANK,
                        }
                    )
                ),
                "findings": findings,
                "evidence_scope": {"const": incident_scope},
            }
        ),
    }
    return {
        "version": "1.11.0",
        "frozen_contract_sha256": {
            name: hashlib.sha256(
                (ROOT / "docs/schemas" / name).read_bytes()
            ).hexdigest()
            for name in [
                "v1-contract.json",
                *[f"v1.{i}-additions.json" for i in range(1, 11)],
            ]
        },
        "public_callables_added": added,
        "signatures": dict(sorted(signatures.items())),
        "typed_signatures": dict(sorted(typed.items())),
        "typed_signatures_added": {name: typed[name] for name in added},
        "cli": {
            "fleet-benchmark run": [
                "signing_key",
                "seed",
                "timestamp",
                "format",
                "output",
            ],
            "fleet-benchmark compare": [
                "baseline",
                "candidate",
                "public_key",
                "keyring",
                "ber_tolerance",
                "fail_on_ber_regression",
                "format",
                "output",
            ],
            "incident trace": [
                "input",
                "keyring",
                "public_key",
                "indicators",
                "artifact_sha256",
                "key_id",
                "dataset_digest",
                "component",
                "fail_on_impact",
                "format",
                "output",
            ],
        },
        **{name: {"$schema": DRAFT, **schema} for name, schema in schemas.items()},
        "semantics": {
            "fleet": SCOPE,
            "incident": incident_scope,
            "runtime_gates": (
                "Draft 2020-12 schemas use nonblank pattern \\S. Cryptographic "
                "signatures, external trust, key lifetime windows, finite values, "
                "canonical encodings, exact case inventory/order, metric arithmetic, "
                "evidence graph continuity, hash joins and report consistency are "
                "runtime gates. JSON Schema accepts integer-valued floats; runtime "
                "rejects float/bool protocol integers. Invalid input exits 2; "
                "optional regression and impact gates exit 1, otherwise 0. The "
                "regression gate includes BER, coverage, recovery and tamper "
                "rejection. Unmatched incident indicators are explicit coverage "
                "warnings."
            ),
            "limits": (
                "16 MiB strict JSON documents; 64 nesting levels; 4096 corpus "
                "entries and indicators; 16384 graph digest vertices; 65536 edges; "
                "native archive replay bounds; no network, code execution or "
                "containment mutations."
            ),
        },
    }


if __name__ == "__main__":
    (ROOT / "docs/schemas/v1.11-additions.json").write_bytes(
        (json.dumps(build_contract(), ensure_ascii=False, indent=2) + "\n").encode(
            "utf-8"
        )
    )
