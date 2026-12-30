"""Deterministic policy dry runs over a baseline-verified signed corpus.

The operator supplies baseline and candidate Keyring snapshots. Neither is
modified. Invalid baseline evidence aborts rather than being called unaffected.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from aegismark._custody_format import (
    document,
    nonblank,
    render_html,
    render_json,
    render_markdown,
    render_sarif,
)
from aegismark._provenance_input import json_copy
from aegismark._rotation_evidence import KINDS, embedded_quorums, references, verify
from aegismark.crypto.asymmetric import canonical_json
from aegismark.quorum import validate_quorum_policy
from aegismark.trust._validation import digest, integer
from aegismark.trust.keyring import Keyring, canonical_public_key

__all__ = [
    "simulate_rotation",
    "rotation_exit_code",
    "render_rotation_json",
    "render_rotation_markdown",
    "render_rotation_sarif",
    "render_rotation_html",
]

CLASSIFICATIONS = (
    "unaffected",
    "re_attestation_recommended",
    "quorum_below_threshold",
    "invalidated_by_revocation",
)
SCOPE = (
    "Read-only candidate Keyring dry run over native baseline-verified evidence. "
    "Receipts and DSSE attest signed claims; subject bytes are not re-read except "
    "inside native air-gap verification. Sunset disables trust at at_time; "
    "rotation recommends fresh attestations for historical signatures. "
    "Signer timestamps are claims, not trusted time."
)


def _ring(value: Keyring | str | Path) -> Keyring:
    # Always take an independent, read-only snapshot, including mutable callers.
    original = value if isinstance(value, Keyring) else Keyring(value)
    return Keyring.from_json(canonical_json(original.to_dict()))


def _transition(before: Keyring, after: Keyring) -> None:
    for old in before.keys:
        new = after.resolve_key(old.key_id)
        if new is None:
            raise ValueError("candidate must retain historical keys; revoke explicitly")
        for field in (
            "public_key_pem",
            "owner",
            "label",
            "created_at",
            "supersedes_key_id",
        ):
            if getattr(old, field) != getattr(new, field):
                raise ValueError("candidate rewrites historical key identity")
        if old.status == "revoked" and new.to_dict() != old.to_dict():
            raise ValueError("candidate cannot rewrite or resurrect a revoked key")
        if old.rotated_at is not None and old.rotated_at != new.rotated_at:
            raise ValueError("candidate cannot rewrite a rotation window")


def simulate_rotation(
    baseline_keyring: Keyring | str | Path,
    candidate_keyring: Keyring | str | Path,
    corpus: Sequence[Mapping[str, Any]],
    *,
    at_time: int = 0,
    sunsets: Mapping[str, int] | None = None,
    public_keys: Sequence[str | bytes] = (),
) -> dict[str, Any]:
    """Classify every item; fail closed on invalid baseline or policy transitions.

    Corpus rows contain artifact_id, kind and document (or path for an air-gap
    bundle); quorum rows optionally contain an operator-controlled quorum_policy.
    At most 4096 entries are accepted. All signers must be in the baseline ring.
    """
    integer(at_time, "at_time", 2**32 - 1)
    before, after = _ring(baseline_keyring), _ring(candidate_keyring)
    _transition(before, after)
    if isinstance(public_keys, (str, bytes)) or len(public_keys) > 128:
        raise ValueError("public_keys requires at most 128 PEM pins")
    pins = [canonical_public_key(p) for p in public_keys]
    if not isinstance(corpus, (list, tuple)) or not 1 <= len(corpus) <= 4096:
        raise ValueError("corpus requires 1 to 4096 entries")
    entries = json_copy(list(corpus))
    deadlines = dict(sunsets or {})
    expired = set()
    for kid, deadline in deadlines.items():
        digest(kid, "sunset key_id", 16)
        integer(deadline, "sunset epoch", 2**32 - 1)
        record = after.resolve_key(kid)
        if record is None or deadline < record.created_at:
            raise ValueError("sunset requires a known key and a valid lifetime")
        if at_time >= deadline:
            expired.add(kid)
    effective = after.to_dict()
    for row in effective["keys"]:
        if row["key_id"] in expired and row["status"] != "revoked":
            row.update(
                status="revoked",
                revoked_at=max(at_time, row.get("rotated_at", 0)),
                revocation_reason="simulation sunset",
            )
    policy_ring = Keyring.from_json(canonical_json(effective))
    seen = set()
    rows: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict) or not {"artifact_id", "kind"} <= entry.keys():
            raise ValueError("invalid corpus entry")
        aid = nonblank(entry["artifact_id"], "artifact_id")
        kind = entry["kind"]
        if aid in seen or not isinstance(kind, str) or kind not in KINDS:
            raise ValueError("duplicate artifact_id or unsupported corpus kind")
        seen.add(aid)
        field = "path" if kind == "airgap-bundle" else "document"
        allowed = {"artifact_id", "kind", field} | (
            {"quorum_policy"} if kind == "quorum" else set()
        )
        if field not in entry or entry.keys() - allowed:
            raise ValueError("invalid corpus evidence fields")
        source = entry[field]
        if kind == "airgap-bundle":
            nonblank(source, "air-gap path")
        else:
            source = document(source)
        config = validate_quorum_policy(entry.get("quorum_policy", {}))
        initial = verify(kind, source, before, pins, config)
        if not initial["verification_passed"]:
            raise ValueError(
                "invalid baseline evidence "
                + aid
                + ": "
                + str(initial.get("reason", "verification failed"))
            )
        refs = references(kind, source, before, pins, config)
        if not refs:
            raise ValueError("baseline evidence has no authenticated Ed25519 signer")
        revoked, retired, disabled = set(), set(), set()
        for kid, when in refs:
            old, new = before.resolve_key(kid), after.resolve_key(kid)
            if old is None or new is None:
                raise ValueError(
                    "every baseline signer must have a full Keyring record"
                )
            if when is not None and (
                when < old.created_at
                or (old.rotated_at is not None and when >= old.rotated_at)
            ):
                raise ValueError(
                    "baseline signature outside key creation/rotation window"
                )
            if new.status == "revoked":
                revoked.add(kid)
            if (
                new.status == "rotated" and old.status != "rotated"
            ) or kid in deadlines:
                retired.add(kid)
            if kid in expired or (
                when is not None
                and (
                    when < new.created_at
                    or (new.rotated_at is not None and when >= new.rotated_at)
                )
            ):
                disabled.add(kid)
        candidate = verify(kind, source, policy_ring, pins, config)
        nested = (
            embedded_quorums(source, policy_ring, pins)
            if kind == "airgap-bundle"
            else []
        )
        candidate_passed = bool(candidate["verification_passed"]) and (
            kind == "quorum" or not disabled
        )
        below = (
            kind == "quorum"
            and not candidate_passed
            and (
                candidate.get("trusted_signer_count", 0) < config["threshold"]
                or (
                    config["distinct_owners"]
                    and candidate.get("distinct_owner_count", 0) < config["threshold"]
                )
                or bool(candidate.get("missing_roles"))
            )
        )
        below = below or any(row["quorum_loss"] for row in nested)
        classification = (
            "quorum_below_threshold"
            if below
            else "invalidated_by_revocation"
            if revoked and not candidate_passed
            else "re_attestation_recommended"
            if retired or revoked or disabled or not candidate_passed
            else "unaffected"
        )
        rows.append(
            {
                "artifact_id": aid,
                "kind": kind,
                "classification": classification,
                "baseline_verification_passed": True,
                "candidate_verification_passed": bool(candidate_passed),
                "signer_key_ids": sorted({kid for kid, _ in refs}),
                "revoked_key_ids": sorted(revoked),
                "sunset_key_ids": sorted(expired & {kid for kid, _ in refs}),
                "quorum_loss": bool(below),
                "embedded_quorums": nested,
                "threshold": config["threshold"] if kind == "quorum" else None,
                "candidate_trusted_signer_count": candidate.get("trusted_signer_count")
                if kind == "quorum"
                else None,
                "reason": str(
                    candidate.get("reason")
                    or (
                        "policy retirement requires re-attestation"
                        if retired or disabled
                        else ""
                    )
                ),
            }
        )
    rows.sort(key=lambda row: row["artifact_id"])
    findings = [
        {
            "rule_id": "rotation." + row["classification"],
            "severity": "error"
            if not row["candidate_verification_passed"]
            else "warning",
            "message": row["artifact_id"] + ": " + row["classification"],
            "artifact_id": row["artifact_id"],
        }
        for row in rows
        if row["classification"] != "unaffected"
    ]
    return {
        "schema_version": 1,
        "kind": "aegismark-rotation-simulation",
        "at_time": at_time,
        "artifacts": rows,
        "summary": {
            state: sum(r["classification"] == state for r in rows)
            for state in CLASSIFICATIONS
        },
        "quorum_loss_count": sum(r["quorum_loss"] for r in rows),
        "candidate_all_valid": all(r["candidate_verification_passed"] for r in rows),
        "findings": findings,
        "evidence_scope": SCOPE,
    }


def rotation_exit_code(
    report: Mapping[str, Any], fail_on_quorum_loss: bool = False
) -> int:
    if type(fail_on_quorum_loss) is not bool:
        raise ValueError("fail_on_quorum_loss must be boolean")
    return int(fail_on_quorum_loss and report["quorum_loss_count"] > 0)


def render_rotation_json(report: Mapping[str, Any]) -> str:
    return render_json(report)


def render_rotation_markdown(report: Mapping[str, Any]) -> str:
    return render_markdown(report, "AegisMark rotation simulation")


def render_rotation_sarif(report: Mapping[str, Any]) -> str:
    return render_sarif(
        report, "AegisMark rotation simulation", report.get("findings", [])
    )


def render_rotation_html(report: Mapping[str, Any]) -> str:
    return render_html(report, "AegisMark rotation simulation")
