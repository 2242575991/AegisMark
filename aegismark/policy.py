"""Declarative, deterministic CI policy over explicit provenance evidence.

Audit snapshots are caller-supplied observations, not signed attestations.
Sidecars and DSSE envelopes are cryptographically checked using caller trust.
Missing evidence never satisfies an allowlist, trust or confidence constraint.
"""

from __future__ import annotations

import html
import json
import math
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

from aegismark.audit import STATUSES
from aegismark.crypto.payload import Secret
from aegismark.dataset import _trust, read_dataset_provenance, verify_dataset
from aegismark.trust._validation import strict_json
from aegismark.trust.keyring import Keyring

__all__ = [
    "check_policy",
    "render_policy_json",
    "render_policy_markdown",
    "render_policy_sarif",
]

_BOOL = {"require_all_verified", "require_keyring_trust"}
_LIST = {
    "allowed_algorithms",
    "required_key_ids",
    "forbidden_key_ids",
    "allowed_modalities",
}
_COUNT = {"max_unsigned_count", "max_tampered_count"}
_RULES = _BOOL | _LIST | _COUNT | {"min_watermark_confidence"}


def _object(value: Mapping[str, Any] | str | Path) -> dict[str, Any]:
    data = (
        strict_json(Path(value).read_bytes())
        if isinstance(value, (str, Path))
        else value
    )
    if not isinstance(data, Mapping):
        raise ValueError("policy and evidence must be JSON objects")
    return dict(data)


def _validate_policy(policy: dict[str, Any]) -> None:
    unknown = set(policy) - _RULES - {"schema_version"}
    if unknown:
        raise ValueError("unknown policy rules: " + ", ".join(sorted(unknown)))
    if "schema_version" in policy and (
        type(policy["schema_version"]) is not int or policy["schema_version"] != 1
    ):
        raise ValueError("unsupported policy schema_version")
    if not set(policy) & _RULES:
        raise ValueError("policy must specify at least one rule")
    for name, value in policy.items():
        if name in _BOOL and type(value) is not bool:
            raise ValueError(f"{name} must be boolean")
        if name in _COUNT and (type(value) is not int or value < 0):
            raise ValueError(f"{name} must be a nonnegative integer")
        if name in _LIST and (
            not isinstance(value, list)
            or any(not isinstance(v, str) or not v.strip() for v in value)
            or len(set(value)) != len(value)
        ):
            raise ValueError(f"{name} must be an array of unique nonempty strings")
        if name == "min_watermark_confidence" and (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or not 0 <= value <= 1
        ):
            raise ValueError("min_watermark_confidence must be between 0 and 1")


def _audit_rows(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    rows = snapshot.get("files")
    if not isinstance(rows, list):
        raise ValueError("audit snapshot must contain a files array")
    seen: set[str] = set()
    for row in rows:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("path"), str)
            or not row["path"]
        ):
            raise ValueError("audit entries require nonempty paths")
        path = row["path"]
        if path in seen:
            raise ValueError("duplicate artifact path in audit snapshot")
        if (
            "\\" in path
            or ":" in path
            or PurePosixPath(path).is_absolute()
            or any(p in {"", ".", ".."} for p in path.split("/"))
        ):
            raise ValueError("audit paths must be normalized relative POSIX paths")
        if row.get("status") not in STATUSES:
            raise ValueError("invalid audit status")
        if "inspection" in row and not isinstance(row["inspection"], dict):
            raise ValueError("inspection must be an object")
        details = {**row, **row.get("inspection", {})}
        for field in ("algorithm", "key_id", "trust_state", "modality"):
            if details.get(field) is not None and not isinstance(details[field], str):
                raise ValueError(f"audit {field} must be text or null")
        if "key_trusted" in details and type(details["key_trusted"]) is not bool:
            raise ValueError("audit key_trusted must be boolean")
        seen.add(path)
    return sorted(rows, key=lambda row: row["path"])


def _details(row: dict[str, Any]) -> dict[str, Any]:
    inspection = row.get("inspection", {})
    receipt = inspection.get("receipt", inspection.get("provenance", {}))
    receipt = receipt if isinstance(receipt, dict) else {}
    # Snapshot producers put verdicts in inspection; accept explicit top-level
    # fields for normalized sidecar/DSSE evidence, preserving missing values.
    result = {**row, **inspection}
    result["algorithm"] = result.get(
        "algorithm",
        receipt.get(
            "algorithm", "Ed25519" if "ed25519_signature_b64" in receipt else None
        ),
    )
    if result.get("key_id") is None and isinstance(receipt.get("public_key_pem"), str):
        from aegismark.trust.keyring import key_id

        try:
            result["key_id"] = key_id(receipt["public_key_pem"])
        except ValueError:
            pass
    return result


def _evidence(
    value: Mapping[str, Any] | str | Path,
    secret: Secret | None,
    public_key: bytes | None,
    keyring: Keyring | str | Path | None,
) -> tuple[list[dict[str, Any]], str]:
    data = _object(value)
    if "files" in data:
        return _audit_rows(data), "caller-supplied-audit-snapshot"
    source = Path(value) if isinstance(value, (str, Path)) else None
    if "payloadType" in data:
        from aegismark.attest import verify_intoto

        verdict = verify_intoto(data, public_key=public_key, keyring=keyring)
        statement = verdict.get("statement", {})
        modality = statement.get("predicate", {}).get("source_kind", "attestation")
        row = {
            "path": source.name if source else "attestation.json",
            "modality": modality,
            **verdict,
            "algorithm": "Ed25519",
            "keyring_configured": keyring is not None,
        }
        row["status"] = "verified" if verdict["verification_passed"] else "unverified"
        return [row], "dsse-endorsement; subject content not re-read"
    envelope = data.get("provenance")
    if not isinstance(envelope, dict) or not isinstance(
        envelope.get("statement"), dict
    ):
        raise ValueError("evidence must be an audit snapshot, sidecar or DSSE envelope")
    statement = envelope["statement"]
    kind = statement.get("kind")
    if kind not in {"dataset", "stream"}:
        raise ValueError("unsupported provenance sidecar kind")
    # Validate the authenticated digest index before considering any evidence.
    if source is None:
        if kind == "dataset":
            from aegismark.dataset import _validate

            _validate(data)
        else:
            raise ValueError("stream sidecar evidence requires a file path")
    elif kind == "dataset":
        read_dataset_provenance(source)
    else:
        from aegismark.stream import read_stream_provenance

        read_stream_provenance(source)
    verdict = _trust(envelope, kind, secret, public_key, keyring)
    sibling = (
        Path(str(source)[: -len(".aegismark.json")])
        if source is not None and str(source).endswith(".aegismark.json")
        else None
    )
    scope = "signed-summary-only; artifact unavailable"
    if sibling is not None and sibling.is_file():
        if kind == "dataset":
            verdict = verify_dataset(
                sibling, secret, sidecar=source, public_key=public_key, keyring=keyring
            )
        else:
            from aegismark.stream import verify_stream

            verdict = {
                **verdict,
                **verify_stream(
                    sibling,
                    secret,
                    sidecar=source,
                    public_key=public_key,
                    keyring=keyring,
                ),
            }
        scope = "canonical-dataset-rows" if kind == "dataset" else "exact-file-bytes"
    passed = (
        verdict["verification_passed"]
        and scope != "signed-summary-only; artifact unavailable"
    )
    content_checked = (
        "row_merkle_root" in verdict if kind == "dataset" else "whole_sha256" in verdict
    )
    status = (
        "verified"
        if passed
        else "tampered"
        if content_checked and verdict.get("content_matches") is False
        else "unverified"
    )
    return [
        {
            "path": sibling.name if sibling else statement["file_name"],
            "modality": kind,
            **verdict,
            "status": status,
        }
    ], scope


def check_policy(
    policy: Mapping[str, Any] | str | Path,
    evidence: Mapping[str, Any] | str | Path,
    *,
    secret: Secret | None = None,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate validated JSON rules; return sorted violations and derived counts.

    For snapshots the caller authenticates their collection and distribution.
    For sidecars, a sibling artifact is required to satisfy full verification.
    """
    rules = _object(policy)
    _validate_policy(rules)
    rows, scope = _evidence(evidence, secret, public_key, keyring)
    violations: list[dict[str, Any]] = []

    def fail(rule: str, path: str, message: str) -> None:
        violations.append(
            {"rule_id": rule, "severity": "error", "path": path, "message": message}
        )

    active = [row for row in rows if row["status"] not in {"skipped", "unsupported"}]
    if rules.get("require_all_verified") and not active:
        fail("require_all_verified", "", "no supported artifact evidence was supplied")
    for row in rows:
        details = _details(row)
        path = row["path"]
        if rules.get("require_all_verified") and row["status"] not in {
            "verified",
            "skipped",
            "unsupported",
        }:
            fail("require_all_verified", path, "artifact is " + row["status"])
        if row["status"] in {"skipped", "unsupported"}:
            continue
        for rule, field in (
            ("allowed_algorithms", "algorithm"),
            ("allowed_modalities", "modality"),
        ):
            if rule in rules and details.get(field) not in rules[rule]:
                fail(rule, path, f"{field} is absent or disallowed")
        if (
            "required_key_ids" in rules
            and details.get("key_id") not in rules["required_key_ids"]
        ):
            fail(
                "required_key_ids", path, "signer is absent or not in required_key_ids"
            )
        if details.get("key_id") in rules.get("forbidden_key_ids", []):
            fail("forbidden_key_ids", path, "signer is forbidden")
        if rules.get("require_keyring_trust") and not (
            details.get("key_trusted") is True
            and details.get("trust_state") in {"trusted-active", "trusted-rotated"}
        ):
            fail(
                "require_keyring_trust",
                path,
                "artifact has no active or historical keyring trust",
            )
        if "min_watermark_confidence" in rules:
            confidence = details.get("confidence")
            if (
                isinstance(confidence, bool)
                or not isinstance(confidence, (int, float))
                or not math.isfinite(confidence)
                or not 0 <= confidence <= 1
                or confidence < rules["min_watermark_confidence"]
            ):
                fail(
                    "min_watermark_confidence",
                    path,
                    "watermark confidence is absent, invalid or below threshold",
                )
    counts = {
        status: sum(row["status"] == status for row in rows) for status in STATUSES
    }
    for rule, status in (
        ("max_unsigned_count", "unsigned"),
        ("max_tampered_count", "tampered"),
    ):
        if rule in rules and counts[status] > rules[rule]:
            fail(
                rule,
                "",
                f"{counts[status]} {status} artifacts exceed limit {rules[rule]}",
            )
    violations.sort(key=lambda v: (v["rule_id"], v["path"], v["message"]))
    return {
        "schema_version": 1,
        "policy_passed": not violations,
        "violations": violations,
        "artifact_count": len(rows),
        "status_counts": counts,
        "evidence_scope": scope,
    }


def _cell(value: Any) -> str:
    result = html.escape(str(value), quote=True).replace("\n", " ").replace("\r", " ")
    for character in "|`*[]_\\":
        result = result.replace(character, f"&#{ord(character)};")
    return result


def render_policy_json(report: Mapping[str, Any]) -> str:
    """Serialize policy results deterministically."""
    return (
        json.dumps(report, ensure_ascii=True, allow_nan=False, sort_keys=True, indent=2)
        + "\n"
    )


def render_policy_markdown(report: Mapping[str, Any]) -> str:
    """Render policy findings with escaped untrusted paths and messages."""
    lines = [
        "# AegisMark policy check",
        "",
        "Passed: " + str(report["policy_passed"]).lower(),
        "",
        "| Rule | Severity | Artifact | Violation |",
        "| --- | --- | --- | --- |",
    ]
    lines.extend(
        "| "
        + " | ".join(_cell(row[k]) for k in ("rule_id", "severity", "path", "message"))
        + " |"
        for row in report["violations"]
    )
    return "\n".join(lines) + "\n"


def render_policy_sarif(report: Mapping[str, Any]) -> str:
    """Export valid SARIF 2.1.0 with stable rule IDs and URI-encoded paths."""
    rules = sorted({v["rule_id"] for v in report["violations"]})
    results = []
    for row in report["violations"]:
        result: dict[str, Any] = {
            "ruleId": row["rule_id"],
            "level": row["severity"],
            "message": {"text": row["message"]},
        }
        if row["path"]:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": quote(row["path"], safe="/")}
                    }
                }
            ]
        results.append(result)
    value = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegisMark policy",
                        "rules": [{"id": rule} for rule in rules],
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
                "properties": {"policy_passed": report["policy_passed"]},
            }
        ],
    }
    return render_policy_json(value)
