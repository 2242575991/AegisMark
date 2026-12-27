"""Deterministic SARIF 2.1.0 reports for artifact-level provenance findings.

No source line is invented for a binary or whole-artifact finding. Paths are
relative to the audited directory, which should be the checkout root for upload.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import quote

from aegismark import __version__

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_HOME = "https://github.com/2242575991/AegisMark"
_DEFINITIONS = (
    (
        "AEGIS-TAMPER-001",
        "ArtifactTampered",
        "Artifact integrity or authentication failed",
        "error",
    ),
    (
        "AEGIS-KEY-REVOKED-002",
        "SigningKeyRevoked",
        "Signing key revoked by local policy",
        "error",
    ),
    (
        "AEGIS-KEY-UNTRUSTED-003",
        "ProvenanceUnverified",
        "Provenance or signing key could not be trusted",
        "warning",
    ),
    (
        "AEGIS-UNSIGNED-004",
        "ArtifactUnsigned",
        "No authenticated provenance was found",
        "warning",
    ),
    (
        "AEGIS-ERROR-005",
        "InspectionError",
        "Artifact inspection could not complete",
        "error",
    ),
)


def _artifact_path(value: Any) -> str:
    if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        raise ValueError("SARIF artifact path must be nonempty relative text")
    path = PurePosixPath(value.replace("\\", "/"))
    if (
        path.is_absolute()
        or PureWindowsPath(value).drive
        or ".." in path.parts
        or not path.parts
    ):
        raise ValueError("SARIF artifact path must stay inside the audit directory")
    return path.as_posix()


def _findings(row: dict[str, Any]) -> list[tuple[int, str]]:
    status = row["status"]
    inspection = row.get("inspection") or {}
    trust = inspection.get("trust_state", "")
    findings = []
    if status == "tampered":
        findings.append((0, "error"))
    elif status == "error":
        findings.append((4, "error"))
    if status == "revoked" or trust == "revoked":
        findings.append((1, "error"))
    elif status == "untrusted" or str(trust).startswith("untrusted"):
        findings.append((2, "warning"))
    elif status == "unverified":
        findings.append((2, "note"))
    if status == "unsigned":
        findings.append((3, "warning"))
    return findings


def render_audit_sarif(report: dict[str, Any]) -> str:
    """Render one deterministic SARIF run without I/O or copying raw receipts.

    Tampering and a policy violation can produce distinct results for one file.
    Unverified evidence uses the untrusted rule at note level; an explicit policy
    rejection is a warning (revocation is an error). Verified/skipped/unsupported
    files produce no alerts. Fingerprints remain stable across reason changes.
    """
    rules = [
        {
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": description},
            "fullDescription": {
                "text": description
                + ". Verification scope is preserved in result properties."
            },
            "defaultConfiguration": {"level": level},
            "helpUri": _HOME + "/blob/main/docs/SARIF.md#rules",
            "help": {
                "text": description
                + ". Inspect the reported verification scope and configure "
                "the intended provenance policy."
            },
            "properties": {"tags": ["provenance", "supply-chain"]},
        }
        for rule_id, name, description, level in _DEFINITIONS
    ]
    artifacts: list[dict[str, Any]] = []
    indices: dict[str, int] = {}
    results = []
    for row in sorted(report["files"], key=lambda item: item["path"]):
        findings = _findings(row)
        if not findings:
            continue
        path = _artifact_path(row["path"])
        uri = quote(path, safe="/-._~")
        if uri not in indices:
            indices[uri] = len(artifacts)
            artifacts.append({"location": {"uri": uri}})
        inspection = row.get("inspection") or {}
        properties = {
            "status": row["status"],
            "modality": row.get("modality"),
            "format": row.get("format"),
            "verification_scope": inspection.get("verification_scope", "unknown"),
        }
        for key in (
            "owner",
            "owner_id",
            "asset_id",
            "timestamp",
            "key_id",
            "trust_state",
            "trust_warning",
            "trust_reason",
            "signature_valid",
            "key_trusted",
            "verification_passed",
            "content_matches",
            "artifact_sha256",
            "algorithm",
            "issuer",
        ):
            if key in inspection:
                properties[key] = inspection[key]
        provenance = inspection.get("provenance")
        if not isinstance(provenance, dict):
            receipt = inspection.get("receipt")
            provenance = (
                receipt.get("statement", receipt) if isinstance(receipt, dict) else {}
            )
        if isinstance(provenance, dict):
            properties["provenance"] = {
                key: provenance[key]
                for key in (
                    "kind",
                    "version",
                    "owner",
                    "owner_id",
                    "asset_id",
                    "issuer",
                    "timestamp",
                    "timestamp_utc",
                    "artifact_sha256",
                    "body_sha256",
                )
                if key in provenance
                and isinstance(provenance[key], (str, int, float, bool, type(None)))
            }
        for rule_index, level in findings:
            rule_id, _, description, _ = _DEFINITIONS[rule_index]
            fingerprint = hashlib.sha256(
                ("AegisMark/SARIF/v1\0" + rule_id + "\0" + path).encode("utf-8")
            ).hexdigest()
            results.append(
                {
                    "ruleId": rule_id,
                    "ruleIndex": rule_index,
                    "level": level,
                    "message": {"text": str(row.get("reason") or description)},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": uri,
                                    "index": indices[uri],
                                }
                            }
                        }
                    ],
                    "partialFingerprints": {"aegismark/v1": fingerprint},
                    "properties": properties.copy(),
                }
            )
    document = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegisMark",
                        "version": report.get("auditor_version", __version__),
                        "semanticVersion": report.get("auditor_version", __version__),
                        "informationUri": _HOME,
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": "aegismark/audit-dir/"},
                "artifacts": artifacts,
                "results": results,
                "properties": {
                    "schema_version": report["schema_version"],
                    "path_base": report["path_base"],
                    "summary": report["summary"],
                },
            }
        ],
    }
    return (
        json.dumps(
            document, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False
        )
        + "\n"
    )
