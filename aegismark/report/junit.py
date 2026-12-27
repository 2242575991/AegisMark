"""Dependency-free deterministic JUnit XML for directory compliance findings."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any


def _xml_text(value: Any) -> str:
    # XML 1.0 cannot encode control characters or lone UTF-16 surrogates.
    return "".join(
        c
        if c in "\t\n\r"
        or 0x20 <= ord(c) <= 0xD7FF
        or 0xE000 <= ord(c) <= 0xFFFD
        or 0x10000 <= ord(c) <= 0x10FFFF
        else f"\\u{ord(c):04x}"
        for c in str(value)
    )


def render_audit_junit(report: dict[str, Any]) -> str:
    """One testcase per artifact; noncompliance fails even without CLI fail flags.

    Skipped and unsupported artifacts are skipped, never counted as verified.
    CLI exit policy remains independent and preserves the frozen v1 contract.
    No timestamps, durations, private receipts or external resources are emitted.
    """
    rows = sorted(report["files"], key=lambda row: row["path"])
    skipped = sum(row["status"] in {"skipped", "unsupported"} for row in rows)
    failed = sum(
        row["status"] not in {"verified", "skipped", "unsupported"} for row in rows
    )
    counts = {
        "tests": str(len(rows)),
        "failures": str(failed),
        "errors": "0",
        "skipped": str(skipped),
    }
    suites = ET.Element("testsuites", {"name": "AegisMark", **counts})
    suite = ET.SubElement(
        suites, "testsuite", {"name": "aegismark.audit-dir", **counts}
    )
    properties = ET.SubElement(suite, "properties")
    policy = report.get("trust_store", {})
    for name, value in {
        "aegismark.version": report["auditor_version"],
        "verification.scope": "per-artifact; identity is not exact content integrity",
        "trust_store.configured": str(policy.get("configured", False)).lower(),
        "trust_store.key_count": policy.get("key_count", 0),
        "trust_store.revoked": policy.get("revoked", 0),
    }.items():
        ET.SubElement(properties, "property", {"name": name, "value": _xml_text(value)})
    for row in rows:
        case = ET.SubElement(
            suite,
            "testcase",
            {
                "classname": "aegismark." + _xml_text(row.get("modality") or "unknown"),
                "name": _xml_text(row["path"]),
            },
        )
        status = row["status"]
        reason = _xml_text(row.get("reason") or status)
        if status in {"skipped", "unsupported"}:
            ET.SubElement(case, "skipped", {"message": reason})
        elif status != "verified":
            failure = ET.SubElement(
                case, "failure", {"type": status, "message": reason}
            )
            inspection = row.get("inspection") or {}
            failure.text = (
                f"status={status}\nreason={reason}\nverification_scope="
                + _xml_text(inspection.get("verification_scope", "unknown"))
                + "\ntrust_state="
                + _xml_text(inspection.get("trust_state", "not configured"))
            )
    ET.indent(suites, space="  ")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        + ET.tostring(suites, encoding="unicode")
        + "\n"
    )
