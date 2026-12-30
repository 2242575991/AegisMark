"""Deterministic offline trust hygiene findings, separate from artifact verdicts.

The evaluation epoch is explicit (zero by default); no wall clock or network is
consulted. Key expiry is an operator maximum-age policy, not a new KeyRecord
field. References to key IDs are reported as references, never as endorsements.
"""

from __future__ import annotations

import html
import json
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from aegismark import __version__
from aegismark._provenance_input import (
    MAX_ITEMS,
    json_copy,
    read_json,
    sha256,
)
from aegismark.attest import _decode
from aegismark.capsule import _archive, _receipt_trust, verify_capsule
from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.quorum import verify_quorum
from aegismark.redacted_proof import verify_redacted_proof
from aegismark.trust._validation import integer, strict_json
from aegismark.trust.keyring import KeyRecord, Keyring, canonical_public_key, key_id
from aegismark.trust.proofs import (
    _authenticate,
    verify_consistency_export,
    verify_inclusion_export,
)
from aegismark.trust.transparency import Checkpoint

__all__ = [
    "audit_trust",
    "validate_audit_policy",
    "trust_audit_exit_code",
    "render_trust_audit_json",
    "render_trust_audit_markdown",
    "render_trust_audit_sarif",
    "render_trust_audit_html",
]

SEVERITIES = ("note", "warning", "error")
SCOPE = "offline trust hygiene; receipt signatures checked, artifact bytes not re-read"
_DEFAULTS: dict[str, Any] = {
    "profile": "recommended",
    "max_key_age_seconds": 365 * 86400,
    "minimum_quorum": 2,
    "require_distinct_owners": True,
    "require_inclusion": True,
    "require_consistency": True,
}


def validate_audit_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize a strict, finite JSON policy without mutating the caller."""
    if not isinstance(policy, Mapping) or set(policy) - _DEFAULTS.keys():
        raise ValueError("unknown trust audit policy fields")
    result = {**_DEFAULTS, **json_copy(policy)}
    if result["profile"] not in ("recommended", "strict", "legacy"):
        raise ValueError("profile must be recommended, strict or legacy")
    for field, limit in (("max_key_age_seconds", 2**32 - 1), ("minimum_quorum", 128)):
        integer(result[field], field, limit)
        if result[field] < 1:
            raise ValueError(field + " must be positive")
    for field in (
        "require_distinct_owners",
        "require_inclusion",
        "require_consistency",
    ):
        if type(result[field]) is not bool:
            raise ValueError(field + " must be boolean")
    return result


def trust_audit_exit_code(report: Mapping[str, Any], fail_on: str = "warning") -> int:
    """Return one when any finding meets the chosen severity, otherwise zero."""
    if fail_on not in (*SEVERITIES, "none"):
        raise ValueError("fail_on must be none, note, warning or error")
    if fail_on == "none":
        return 0
    return int(
        any(
            SEVERITIES.index(row["severity"]) >= SEVERITIES.index(fail_on)
            for row in report["findings"]
        )
    )


def _document(source: Mapping[str, Any] | str | Path) -> tuple[str, dict[str, Any]]:
    document = (
        read_json(Path(source))
        if isinstance(source, (str, Path))
        else json_copy(source)
    )
    if not isinstance(document, dict):
        raise ValueError("audit evidence must be a JSON object")
    label = (
        Path(source).as_posix()
        if isinstance(source, (str, Path))
        else "sha256:" + sha256(canonical_json(document))
    )
    return label, document


def _sequence(value: Any) -> None:
    if isinstance(value, (str, bytes, Mapping)) or not isinstance(value, Sequence):
        raise ValueError("evidence inputs must be sequences")
    if len(value) > MAX_ITEMS:
        raise ValueError("at most 4096 evidence inputs per category")


def audit_trust(
    keyring: Keyring | str | Path,
    *,
    receipts: Sequence[Mapping[str, Any] | str | Path] = (),
    checkpoints: Sequence[Mapping[str, Any] | str | Path] = (),
    inclusion_proofs: Sequence[Mapping[str, Any] | str | Path] = (),
    consistency_proofs: Sequence[Mapping[str, Any] | str | Path] = (),
    capsules: Sequence[str | Path] = (),
    redacted_proofs: Sequence[Mapping[str, Any] | str | Path] = (),
    public_keys: Sequence[bytes] = (),
    secret: Secret | None = None,
    policy: Mapping[str, Any] | None = None,
    at_time: int = 0,
    fail_on: str = "warning",
) -> dict[str, Any]:
    """Inspect key windows and all supplied evidence in a single offline pass.

    Same-owner, same-label windows are half-open; adjacent rotations do not
    overlap. Included RFC 6962 proofs must match authenticated checkpoints.
    Consistency is required between successive checkpoints of the same signer;
    separate log identities should be audited separately. A redacted proof only
    establishes the disclosed issuer commitment's scope.
    """
    ring = keyring if isinstance(keyring, Keyring) else Keyring(keyring)
    integer(at_time, "at_time", 2**32 - 1)
    config = validate_audit_policy({} if policy is None else policy)
    trust_audit_exit_code({"findings": []}, fail_on)
    groups = (
        receipts,
        checkpoints,
        inclusion_proofs,
        consistency_proofs,
        capsules,
        redacted_proofs,
    )
    for group in (*groups, public_keys):
        _sequence(group)
    if sum(map(len, groups)) > MAX_ITEMS:
        raise ValueError("at most 4096 total evidence inputs")
    pins = {key_id(p): canonical_public_key(p) for p in public_keys}
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []

    def finding(
        rule: str, severity: str, path: str, message: str, kid: str = ""
    ) -> None:
        findings.append(
            {
                "rule_id": rule,
                "severity": severity,
                "path": path,
                "key_id": kid,
                "message": message,
            }
        )

    def reference(kid: str, path: str) -> None:
        record = ring.resolve_key(kid)
        if record is not None and record.status == "revoked":
            finding(
                "trust.revoked_reference",
                "error",
                path,
                "Evidence references a revoked key; this reference alone "
                "does not authenticate an endorsement.",
                kid,
            )
        elif record is None and kid not in pins:
            finding(
                "trust.unpinned_signer",
                "error",
                path,
                "Signer has no external full-key pin or keyring record.",
                kid,
            )

    def scan(document: Any, path: str, depth: int = 0) -> None:
        # json_copy/read_json have already bounded depth and JSON item counts.
        if depth > 64:
            raise ValueError("embedded audit evidence exceeds 64 nesting levels")
        if isinstance(document, dict):
            pem = document.get("public_key_pem")
            if pem is not None:
                try:
                    reference(key_id(pem), path)
                except (ValueError, TypeError):
                    finding(
                        "trust.invalid_key",
                        "error",
                        path,
                        "Evidence contains an invalid Ed25519 public key.",
                    )
            for field in ("keyid", "key_id", "signer_key_id"):
                kid = document.get(field)
                if isinstance(kid, str) and len(kid) == 16:
                    reference(kid, path)
            if document.get("algorithm") == "HMAC-SHA256":
                finding(
                    "trust.legacy_profile",
                    "warning",
                    path,
                    "Shared-secret receipt profile provides no independently "
                    "pinned publisher identity.",
                )
            if document.get("profile") in ("legacy", "permissive", "compatibility"):
                finding(
                    "trust.legacy_profile",
                    "warning",
                    path,
                    "Evidence declares a legacy or permissive governance profile.",
                )
            if "payloadType" in document:
                scan(
                    json_copy(strict_json(_decode(document.get("payload")))),
                    path + "/payload",
                    depth + 1,
                )
            for name, value in sorted(document.items()):
                scan(
                    value,
                    path + "/" + name.replace("~", "~0").replace("/", "~1"),
                    depth + 1,
                )
        elif isinstance(document, list):
            for index, value in enumerate(document):
                scan(value, path + "/" + str(index), depth + 1)

    def verdict(path: str, kind: str, result: Mapping[str, Any]) -> None:
        passed = bool(result.get("verification_passed"))
        evidence.append({"path": path, "kind": kind, "verification_passed": passed})
        if not passed:
            finding(
                "trust.invalid_evidence",
                "error",
                path,
                str(result.get("reason") or "Evidence verification failed."),
            )

    if not ring.keys:
        finding(
            "trust.empty_keyring",
            "warning",
            "keyring",
            "Keyring contains no publisher keys.",
        )
    for record in ring.keys:
        location = "keyring/" + record.key_id
        if record.created_at > at_time:
            finding(
                "trust.future_key_window",
                "warning",
                location,
                "Key validity window starts after the evaluation epoch.",
                record.key_id,
            )
        if (
            record.status == "active"
            and at_time >= record.created_at + config["max_key_age_seconds"]
        ):
            finding(
                "trust.expired_key_window",
                "error",
                location,
                "Active key exceeds the operator maximum-age window.",
                record.key_id,
            )

    def end(record: KeyRecord) -> int:
        bounds = [record.created_at + config["max_key_age_seconds"]]
        bounds.extend(
            v for v in (record.rotated_at, record.revoked_at) if v is not None
        )
        return min(bounds)

    # Retain the longest preceding window for each owner/label. This detects
    # every incoming overlap without quadratic comparisons or report expansion.
    windows: dict[tuple[str, str], KeyRecord] = {}
    for right in sorted(ring.keys, key=lambda r: (r.created_at, r.key_id)):
        identity = (right.owner, right.label)
        left = windows.get(identity)
        if left is not None and max(left.created_at, right.created_at) < min(
            end(left), end(right)
        ):
            finding(
                "trust.overlapping_key_windows",
                "warning",
                "keyring",
                "Publisher label has overlapping key windows: "
                + left.key_id
                + ", "
                + right.key_id,
            )
        if left is None or end(right) > end(left):
            windows[identity] = right
    if (
        config["profile"] == "legacy"
        or config["minimum_quorum"] < 2
        or not all(
            config[f]
            for f in (
                "require_distinct_owners",
                "require_inclusion",
                "require_consistency",
            )
        )
    ):
        finding(
            "trust.weak_policy",
            "warning",
            "policy",
            "Audit policy relaxes recommended quorum, owner "
            "or transparency requirements.",
        )

    loaded: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for kind, sources in (
        ("receipt", receipts),
        ("checkpoint", checkpoints),
        ("inclusion", inclusion_proofs),
        ("consistency", consistency_proofs),
        ("redacted-proof", redacted_proofs),
    ):
        loaded[kind] = []
        for source in sources:
            path = Path(source).as_posix() if isinstance(source, (str, Path)) else kind
            try:
                path, document = _document(source)
                scan(document, path)
                loaded[kind].append((path, document))
            except (OSError, ValueError, TypeError, RecursionError) as exc:
                verdict(path, kind, {"reason": str(exc)})
        loaded[kind].sort(key=lambda row: (row[0], canonical_json(row[1])))

    anchors: list[tuple[str, dict[str, Any]]] = []
    for path, document in loaded["checkpoint"]:
        try:
            checkpoint_record = Checkpoint.from_dict(document)
            checked: dict[str, Any] = {"verification_passed": False}
            checkpoint_ring = (
                ring
                if ring.resolve_key(checkpoint_record.signer_key_id or "0" * 16)
                else None
            )
            _authenticate(
                checkpoint_record,
                pins.get(checkpoint_record.signer_key_id or ""),
                checkpoint_ring,
                checked,
            )
            checked["verification_passed"] = bool(checked.get("authenticated"))
            verdict(path, "checkpoint", checked)
            if checked["verification_passed"]:
                anchors.append((path, document))
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm) as exc:
            verdict(
                path,
                "checkpoint",
                {"reason": str(exc) or "Invalid checkpoint signature."},
            )

    valid_inclusion: set[tuple[int, str]] = set()
    for path, proof in loaded["inclusion"]:
        matches = [
            c
            for _, c in anchors
            if (c["tree_size"], c["merkle_root"])
            == (proof.get("tree_size"), proof.get("merkle_root"))
        ]
        result = (
            verify_inclusion_export(
                proof,
                checkpoint=matches[0],
                public_key=pins.get(matches[0]["signer_key_id"]),
                keyring=ring if ring.resolve_key(matches[0]["signer_key_id"]) else None,
            )
            if matches
            else {
                "verification_passed": False,
                "reason": "Inclusion proof has no authenticated checkpoint.",
            }
        )
        verdict(path, "inclusion", result)
        if result["verification_passed"]:
            valid_inclusion.add((proof["tree_size"], proof["merkle_root"]))
    valid_consistency: set[tuple[Any, ...]] = set()
    for path, proof in loaded["consistency"]:
        result = verify_consistency_export(proof)
        bounds = tuple(
            proof.get(f) for f in ("from_size", "from_root", "to_size", "to_root")
        )
        if result["verification_passed"] and all(
            any((c["tree_size"], c["merkle_root"]) == bound for _, c in anchors)
            for bound in (bounds[:2], bounds[2:])
        ):
            valid_consistency.add(bounds)
        else:
            result = {
                "verification_passed": False,
                "reason": "Invalid consistency proof or "
                "unauthenticated endpoint checkpoints.",
            }
        verdict(path, "consistency", result)
    for path, anchor in anchors:
        if (
            config["require_inclusion"]
            and anchor["tree_size"]
            and (anchor["tree_size"], anchor["merkle_root"]) not in valid_inclusion
        ):
            finding(
                "trust.missing_inclusion",
                "warning",
                path,
                "Checkpoint has no verified RFC 6962 inclusion proof.",
            )
    if (
        config["require_inclusion"]
        and not valid_inclusion
        and any((receipts, capsules, redacted_proofs))
        and not anchors
    ):
        finding(
            "trust.missing_inclusion",
            "warning",
            "transparency",
            "Receipt audit has no authenticated RFC 6962 inclusion coverage.",
        )
    if config["require_consistency"]:
        ordered = sorted(
            anchors,
            key=lambda row: (
                row[1]["signer_key_id"],
                row[1]["tree_size"],
                row[1]["merkle_root"],
                row[0],
            ),
        )
        for (_, before), (path, after) in zip(ordered, ordered[1:], strict=False):
            if before["signer_key_id"] != after["signer_key_id"]:
                continue
            bounds = (
                before["tree_size"],
                before["merkle_root"],
                after["tree_size"],
                after["merkle_root"],
            )
            if bounds[:2] != bounds[2:] and bounds not in valid_consistency:
                finding(
                    "trust.missing_consistency",
                    "warning",
                    path,
                    "Successive checkpoints lack a verified RFC 6962 "
                    "consistency proof.",
                )

    for path, document in loaded["receipt"]:
        try:
            if "payloadType" in document:
                checked = verify_quorum(
                    document,
                    threshold=config["minimum_quorum"],
                    public_keys=public_keys,
                    keyring=ring,
                    distinct_owners=config["require_distinct_owners"],
                    fail_on_revoked_cosigner=True,
                )
                counted = [r for r in checked["signers"] if r["counted"]]
                owners = {r["owner"] for r in counted if r["owner"] is not None}
                if counted and len(owners) < 2:
                    finding(
                        "trust.quorum_owner_concentration",
                        "warning",
                        path,
                        "Quorum lacks at least two independently known owners.",
                    )
            else:
                receipt = document.get("provenance", document.get("receipt", document))
                pem = receipt.get("public_key_pem")
                pinned = pins.get(key_id(pem)) if isinstance(pem, str) else None
                checked = _receipt_trust(receipt, secret, pinned, ring)
            verdict(path, "receipt", checked)
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            RecursionError,
        ) as exc:
            verdict(path, "receipt", {"reason": str(exc)})
    for path, document in loaded["redacted-proof"]:
        verdict(
            path,
            "redacted-proof",
            verify_redacted_proof(
                document,
                public_keys=public_keys,
                keyring=ring,
                threshold=config["minimum_quorum"],
            ),
        )
    for source in capsules:
        path = Path(source).as_posix()
        try:
            for name, raw in sorted(_archive(Path(source)).items()):
                if name.lower().endswith(".json"):
                    document = json_copy(strict_json(raw))
                    if isinstance(document, dict) and set(document) == {
                        "schema_version",
                        "keys",
                    }:
                        continue  # Dormant policy keys are not receipt references.
                    scan(document, path + "!/" + name)
            verdict(
                path, "capsule", verify_capsule(source, secret=secret, keyring=ring)
            )
        except (
            OSError,
            ValueError,
            TypeError,
            RecursionError,
            zipfile.BadZipFile,
            RuntimeError,
            NotImplementedError,
        ) as exc:
            verdict(path, "capsule", {"reason": str(exc)})
    # Duplicate references do not create duplicate CI findings.
    findings = list({canonical_json(row): row for row in findings}.values())
    findings.sort(key=lambda r: (r["path"], r["rule_id"], r["key_id"], r["message"]))
    evidence.sort(key=lambda r: (r["path"], r["kind"], r["verification_passed"]))
    report: dict[str, Any] = {
        "schema_version": 1,
        "kind": "aegismark-trust-audit",
        "at_time": at_time,
        "policy": config,
        "key_count": len(ring.keys),
        "evidence": evidence,
        "findings": findings,
        "summary": {s: sum(r["severity"] == s for r in findings) for s in SEVERITIES},
        "fail_on": fail_on,
        "audit_passed": False,
        "evidence_scope": SCOPE,
    }
    report["audit_passed"] = trust_audit_exit_code(report, fail_on) == 0
    return report


def render_trust_audit_json(report: Mapping[str, Any]) -> str:
    """Render stable JSON without timestamps or nonfinite numbers."""
    return (
        json.dumps(
            dict(report), ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False
        )
        + "\n"
    )


def render_trust_audit_markdown(report: Mapping[str, Any]) -> str:
    """Render portable, injection-safe fenced JSON evidence."""
    return (
        "# Trust hygiene audit\n\n```json\n"
        + render_trust_audit_json(report)
        .replace("`", "\\u0060")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        + "```\n"
    )


def render_trust_audit_sarif(report: Mapping[str, Any]) -> str:
    """Emit deterministic SARIF 2.1.0 with stable rules and fingerprints."""
    rules = sorted({row["rule_id"] for row in report["findings"]})
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegisMark trust audit",
                        "version": __version__,
                        "rules": [
                            {"id": rule, "shortDescription": {"text": rule}}
                            for rule in rules
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": row["rule_id"],
                        "ruleIndex": rules.index(row["rule_id"]),
                        "level": row["severity"],
                        "message": {"text": row["message"]},
                        "properties": {"path": row["path"], "key_id": row["key_id"]},
                        "partialFingerprints": {
                            "primaryLocationLineHash": sha256(canonical_json(row))
                        },
                    }
                    for row in report["findings"]
                ],
            }
        ],
    }
    return render_trust_audit_json(document)


def render_trust_audit_html(report: Mapping[str, Any]) -> str:
    """Render script-free offline HTML; all evidence is escaped text."""
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        'content="default-src &#39;none&#39;; base-uri &#39;none&#39;; '
        'form-action &#39;none&#39;"><title>Trust hygiene audit</title>'
        "<h1>Trust hygiene audit</h1><pre>"
        + html.escape(render_trust_audit_json(report))
        + "</pre></html>\n"
    )
