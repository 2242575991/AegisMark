"""Domain-separated Ed25519 custody attestations over six ordered release stages.

The ledger authenticates signer claims about digests. It does not execute native
watermark, DSSE, quorum or air-gap verifiers; retain those reports with the ledger.
An externally retained head digest is required to detect replacement/rollback.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm

from aegismark._custody_format import (
    authenticate,
    document,
    nonblank,
    private_key,
    render_html,
    render_json,
    render_markdown,
    render_sarif,
    sha256,
    sign,
)
from aegismark._provenance_input import json_copy
from aegismark.trust._validation import digest, integer
from aegismark.trust.keyring import Keyring

__all__ = [
    "build_custody_chain",
    "verify_custody_chain",
    "render_chain_json",
    "render_chain_markdown",
    "render_chain_sarif",
    "render_chain_html",
]

SIGN_DOMAIN = b"AegisMark/custody-stage/sign/v1\0"
HASH_DOMAIN = b"AegisMark/custody-stage/hash/v1\0"
ROLES = (
    ("dataset",),
    ("stream", "model-weights"),
    ("release-artifact",),
    ("sbom-dsse",),
    ("witness-quorum",),
    ("airgap-bundle",),
)
SCOPE = (
    "Signed custody digest claims; native watermark, SBOM, quorum and air-gap "
    "semantics require their own verifiers. Retain the head externally "
    "to detect rollback."
)
_BODY = {
    "schema_version",
    "chain_id",
    "sequence",
    "stage_role",
    "timestamp",
    "prev_stage_digest",
    "input_digests",
    "output_digests",
    "signer_key_id",
    "public_key_pem",
    "signature_b64",
}


def _digests(value: Any) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= 4096:
        raise ValueError("digest arrays require 1 to 4096 entries")
    for item in value:
        digest(item)
    if value != sorted(set(value)):
        raise ValueError("digest arrays must be sorted and unique")
    return value


def build_custody_chain(
    stages: Sequence[Mapping[str, Any]],
    signing_key: str | bytes,
    *,
    chain_id: str,
    timestamp: int = 0,
    signing_keys: Mapping[str, str | bytes] | None = None,
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Sign a complete six-stage manifest; optional role keys support handovers."""
    nonblank(chain_id, "chain_id")
    integer(timestamp, "timestamp", 2**32 - 1)
    if not isinstance(stages, (list, tuple)) or len(stages) != 6:
        raise ValueError("a complete chain requires exactly six stages")
    keys = dict(signing_keys or {})
    if set(keys) - {role for group in ROLES for role in group}:
        raise ValueError("unknown signing key stage role")
    previous = "0" * 64
    entries, pins = [], []
    for index, source in enumerate(stages):
        stage = json_copy(source)
        if (
            not isinstance(stage, dict)
            or not {"stage_role", "input_digests", "output_digests"} <= stage.keys()
            or stage.keys()
            - {"stage_role", "input_digests", "output_digests", "timestamp"}
        ):
            raise ValueError("invalid stage manifest fields")
        role = stage["stage_role"]
        if not isinstance(role, str) or role not in ROLES[index]:
            raise ValueError("invalid custody stage ordering")
        entry = sign(
            {
                "schema_version": 1,
                "chain_id": chain_id,
                "sequence": index,
                "stage_role": role,
                "timestamp": stage.get("timestamp", timestamp),
                "prev_stage_digest": previous,
                "input_digests": _digests(stage["input_digests"]),
                "output_digests": _digests(stage["output_digests"]),
            },
            private_key(keys.get(role, signing_key)),
            SIGN_DOMAIN,
        )
        previous = sha256(entry, HASH_DOMAIN)
        entries.append(entry)
        pins.append(entry["public_key_pem"])
    ledger = {
        "schema_version": 1,
        "kind": "aegismark-custody-chain",
        "chain_id": chain_id,
        "stages": entries,
        "head_digest": previous,
    }
    verdict = verify_custody_chain(ledger, public_keys=pins, keyring=keyring)
    if not verdict["verification_passed"]:
        raise ValueError(verdict["reason"])
    return ledger


def verify_custody_chain(
    ledger: Mapping[str, Any] | str | Path,
    *,
    public_keys: Sequence[str | bytes] = (),
    keyring: Keyring | str | Path | None = None,
    expected_head_digest: str | None = None,
    expected_chain_id: str | None = None,
) -> dict[str, Any]:
    """Verify full signatures, continuity, ordering, time windows and external trust."""
    result: dict[str, Any] = {
        "schema_version": 1,
        "kind": "aegismark-custody-verification",
        "verification_passed": False,
        "stage_count": 0,
        "head_digest": None,
        "chain_id": None,
        "findings": [],
        "reason": "",
        "evidence_scope": SCOPE,
    }
    try:
        value = document(ledger)
        if (
            set(value)
            != {"schema_version", "kind", "chain_id", "stages", "head_digest"}
            or type(value["schema_version"]) is not int
            or value["schema_version"] != 1
        ):
            raise ValueError("invalid custody ledger schema")
        if value["kind"] != "aegismark-custody-chain":
            raise ValueError("invalid custody ledger kind")
        nonblank(value["chain_id"], "chain_id")
        if expected_chain_id is not None:
            nonblank(expected_chain_id, "expected_chain_id")
            if value["chain_id"] != expected_chain_id:
                raise ValueError("unexpected custody chain identity")
        stages = value["stages"]
        if not isinstance(stages, list) or len(stages) != 6:
            raise ValueError("a complete chain requires exactly six stages")
        previous, outputs, last_time = "0" * 64, None, 0
        for index, stage in enumerate(stages):
            if not isinstance(stage, dict) or set(stage) != _BODY:
                raise ValueError("invalid signed stage schema")
            if type(stage["schema_version"]) is not int or stage["schema_version"] != 1:
                raise ValueError("invalid stage schema version")
            integer(stage["sequence"], "sequence", 5)
            if stage["sequence"] != index:
                raise ValueError("non-monotonic or forked stage sequence")
            if stage["chain_id"] != value["chain_id"]:
                raise ValueError("stage belongs to another chain")
            if (
                not isinstance(stage["stage_role"], str)
                or stage["stage_role"] not in ROLES[index]
            ):
                raise ValueError("invalid custody stage ordering")
            digest(stage["prev_stage_digest"])
            if stage["prev_stage_digest"] != previous:
                raise ValueError("broken previous stage digest")
            inputs = _digests(stage["input_digests"])
            if outputs is not None and not set(outputs) <= set(inputs):
                raise ValueError("stage input digest continuity broken")
            outputs = _digests(stage["output_digests"])
            when = integer(stage["timestamp"], "timestamp", 2**32 - 1)
            if when < last_time:
                raise ValueError("stage timestamps must be monotonic")
            authenticate(stage, SIGN_DOMAIN, when, public_keys, keyring)
            previous, last_time = sha256(stage, HASH_DOMAIN), when
        digest(value["head_digest"])
        if value["head_digest"] != previous:
            raise ValueError("ledger head digest mismatch")
        if expected_head_digest is not None:
            digest(expected_head_digest)
            if previous != expected_head_digest:
                raise ValueError("externally retained head digest mismatch")
        result.update(
            verification_passed=True,
            stage_count=len(stages),
            head_digest=previous,
            chain_id=value["chain_id"],
        )
    except (ValueError, TypeError, KeyError, OSError, UnsupportedAlgorithm) as exc:
        result["reason"] = str(exc) or "invalid custody ledger"
        result["findings"] = [
            {
                "rule_id": "chain.invalid",
                "severity": "error",
                "message": result["reason"],
            }
        ]
    return result


def render_chain_json(report: Mapping[str, Any]) -> str:
    return render_json(report)


def render_chain_markdown(report: Mapping[str, Any]) -> str:
    return render_markdown(report, "AegisMark custody chain")


def render_chain_sarif(report: Mapping[str, Any]) -> str:
    return render_sarif(report, "AegisMark custody chain", report.get("findings", []))


def render_chain_html(report: Mapping[str, Any]) -> str:
    return render_html(report, "AegisMark custody chain")
