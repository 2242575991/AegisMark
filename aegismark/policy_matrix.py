"""Evaluate named policy profiles against evidence normalized exactly once.

Audit JSON is caller-supplied observation. Artifacts, capsules and sidecars use
the existing offline verifiers with external trust and retain their own scopes.
No report claims that watermark identity or DSSE endorsement binds unread bytes.
"""

from __future__ import annotations

import html
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import quote

from aegismark.audit import STATUSES
from aegismark.crypto.payload import Secret
from aegismark.policy import (
    _audit_rows,
    _cell,
    _evidence,
    _validate_policy,
    check_policy,
    render_policy_json,
)
from aegismark.trust._validation import strict_json
from aegismark.trust.keyring import Keyring, load_keyring

MAX_MATRIX_JSON_BYTES = 16 * 1024 * 1024

__all__ = [
    "evaluate_policy_matrix",
    "validate_policy_profiles",
    "render_matrix_json",
    "render_matrix_markdown",
    "render_matrix_sarif",
    "render_matrix_html",
]


def _object(value: Mapping[str, Any] | str | Path) -> dict[str, Any]:
    if isinstance(value, (str, Path)):
        with Path(value).open("rb") as source:
            raw = source.read(MAX_MATRIX_JSON_BYTES + 1)
        if len(raw) > MAX_MATRIX_JSON_BYTES:
            raise ValueError("matrix JSON exceeds 16 MiB")
        value = strict_json(raw)
    if not isinstance(value, Mapping):
        raise ValueError("matrix inputs must be JSON objects")
    return dict(value)


def _name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("profile and evidence names must be nonblank strings")
    return value


def validate_policy_profiles(
    profiles: Mapping[str, Any] | str | Path,
) -> dict[str, dict[str, Any]]:
    """Validate 1 to 64 named existing v1 policy objects; sort profile names.

    All profiles are validated before collecting any evidence. JSON input uses
    strict duplicate-field, finite-number and bounded UTF-8 parsing.
    """
    value = _object(profiles)
    if not 1 <= len(value) <= 64:
        raise ValueError("provide 1 to 64 policy profiles")
    normalized = {}
    for name, rules in value.items():
        _name(name)
        if not isinstance(rules, Mapping):
            raise ValueError("each profile must contain a policy object")
        _validate_policy(dict(rules))
        normalized[name] = dict(rules)
    return dict(sorted(normalized.items()))


def _verified_row(
    path: str,
    modality: str,
    verdict: Mapping[str, Any],
    *,
    checked: bool = True,
) -> dict[str, Any]:
    passed = checked and verdict.get("verification_passed") is True
    return {
        **verdict,
        "path": path,
        "modality": modality,
        "status": "verified"
        if passed
        else (
            "tampered"
            if checked
            and verdict.get("signature_valid") is True
            and verdict.get("content_matches") is False
            else "unverified"
        ),
    }


def _streaming_dataset(
    sidecar: Path,
    artifact: Path | None,
    secret: Secret | None,
    public_key: bytes | None,
    keyring: Keyring | None,
) -> tuple[list[dict[str, Any]], str]:
    from aegismark.dataset import _trust
    from aegismark.dataset_stream import (
        read_stream_dataset_provenance,
        stream_verify_jsonl,
    )

    if artifact is not None and artifact.is_file():
        verdict = stream_verify_jsonl(
            artifact, secret, sidecar=sidecar, public_key=public_key, keyring=keyring
        )
        scope = "canonical-jsonl-rows; exact bytes reported separately"
        name = artifact.name
    else:
        envelope = read_stream_dataset_provenance(sidecar)
        verdict = _trust(envelope, "dataset-stream", secret, public_key, keyring)
        scope = "signed-summary-only; artifact unavailable"
        name = envelope["statement"]["file_name"]
    return [
        _verified_row(
            name,
            "dataset-stream",
            verdict,
            checked=artifact is not None and artifact.is_file(),
        )
    ], scope


def _normalize(
    value: Mapping[str, Any] | str | Path,
    secret: Secret | None,
    public_key: bytes | None,
    keyring: Keyring | None,
) -> tuple[list[dict[str, Any]], str]:
    if isinstance(value, Mapping):
        return _evidence(value, secret, public_key, keyring)
    if not isinstance(value, (str, Path)):
        raise ValueError("evidence entries must be JSON objects or local paths")
    path = Path(value)
    if path.is_symlink():
        raise ValueError("matrix evidence cannot be a symbolic link")
    if path.is_dir():
        from aegismark.audit import audit_directory

        audit = audit_directory(path, secret, public_key=public_key, keyring=keyring)
        return _audit_rows(audit), "live-directory-audit; per-artifact scopes retained"
    if path.name.endswith(".aegismark-capsule.zip"):
        from aegismark.capsule import verify_capsule

        verdict = verify_capsule(
            path, secret=secret, public_key=public_key, keyring=keyring
        )
        rows = list(verdict["files"])
        # A rejected manifest, inventory or bundled policy must stay visible,
        # even when there are no member rows or all members independently pass.
        if not verdict["verification_passed"] or not rows:
            rows.append(_verified_row(path.name, "capsule", verdict))
        return _audit_rows({"files": rows}), "offline-capsule; member scopes retained"
    streaming_suffix = ".aegismark-dataset-stream.json"
    streaming_sidecar = (
        path
        if path.name.endswith(streaming_suffix)
        else Path(str(path) + streaming_suffix)
    )
    if streaming_sidecar.is_file():
        artifact = (
            Path(str(path)[: -len(streaming_suffix)])
            if path == streaming_sidecar
            else path
        )
        return _streaming_dataset(
            streaming_sidecar, artifact, secret, public_key, keyring
        )
    sidecar = (
        path
        if path.name.endswith(".aegismark.json")
        else Path(str(path) + ".aegismark.json")
    )
    if sidecar.is_file():
        with sidecar.open("rb") as source:
            prefix = source.read(65536)
        artifact = (
            Path(str(path)[: -len(".aegismark.json")]) if sidecar == path else path
        )
        if b'"dataset-stream"' in prefix:
            return _streaming_dataset(sidecar, artifact, secret, public_key, keyring)
        if sidecar != path:
            data = _object(sidecar)
            if isinstance(data.get("provenance"), dict):
                # Legacy stream/dataset APIs check siblings, never just summaries.
                return _evidence(sidecar, secret, public_key, keyring)
    if path.suffix.lower() == ".json":
        data = _object(path)
        if "files" in data or "payloadType" in data or "provenance" in data:
            return _evidence(path, secret, public_key, keyring)
    from aegismark.audit import _status
    from aegismark.inspect import inspect_artifact

    inspection = inspect_artifact(path, secret, public_key=public_key, keyring=keyring)
    row = {
        "path": path.name,
        "modality": inspection["modality"],
        "status": _status(inspection, secret),
        "inspection": {**inspection, "path": path.name},
    }
    return [row], inspection["verification_scope"]


def evaluate_policy_matrix(
    profiles: Mapping[str, Any] | str | Path,
    evidence: Mapping[str, Any],
    *,
    secret: Secret | None = None,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate every named evidence set against every named profile once.

    Evidence is collected/verified once per entry, then the same normalized
    snapshot is used for all profiles. Readiness requires every specified cell
    and combined-evidence count limits. Input ordering and clocks do not enter
    the output. Callers must keep input artifacts quiescent during collection.
    """
    policies = validate_policy_profiles(profiles)
    if not isinstance(evidence, Mapping) or not 1 <= len(evidence) <= 128:
        raise ValueError("provide 1 to 128 named evidence entries")
    for name in evidence:
        _name(name)
    ring = load_keyring(keyring)
    cells = []
    inventories = []
    combined: list[dict[str, Any]] = []
    for index, name in enumerate(sorted(evidence)):
        rows, scope = _normalize(evidence[name], secret, public_key, ring)
        # Validate even if a permissive profile would ignore a malformed field.
        rows = _audit_rows({"files": rows})
        # Stable namespaces avoid collisions between independent inventories;
        # human-supplied names are never interpreted as filesystem paths.
        combined.extend(
            {**r, "path": f"evidence-{index:03d}/" + r["path"]} for r in rows
        )
        inventories.append(
            {
                "name": name,
                "evidence_scope": scope,
                "artifact_count": len(rows),
                "status_counts": {
                    s: sum(r["status"] == s for r in rows) for s in STATUSES
                },
            }
        )
        for profile, rules in policies.items():
            verdict = check_policy(rules, {"files": rows})
            cells.append(
                {
                    **verdict,
                    "profile": profile,
                    "evidence": name,
                    "evidence_scope": scope,
                }
            )
    summaries = []
    for name, rules in policies.items():
        selected = [c for c in cells if c["profile"] == name]
        aggregate = check_policy(rules, {"files": combined})
        aggregate["evidence_scope"] = (
            "combined-evidence-set; per-evidence scopes retained"
        )
        summaries.append(
            {
                "name": name,
                "policy": rules,
                "policy_passed": aggregate["policy_passed"]
                and all(c["policy_passed"] for c in selected),
                "violation_count": len(aggregate["violations"])
                + sum(len(c["violations"]) for c in selected),
                "aggregate_result": aggregate,
            }
        )
    ready = all(p["policy_passed"] for p in summaries)
    return {
        "schema_version": 1,
        "kind": "aegismark-policy-matrix",
        "matrix_passed": ready,
        "release_ready": ready,
        "profile_count": len(policies),
        "evidence_count": len(evidence),
        "profiles": summaries,
        "evidence": inventories,
        "cells": cells,
    }


def render_matrix_json(report: Mapping[str, Any]) -> str:
    """Render a deterministic release-readiness JSON bundle."""
    return render_policy_json(report)


def _global_findings(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            **profile["aggregate_result"],
            "profile": profile["name"],
            "evidence": "All evidence (combined)",
            # Per-file findings are already shown in their named evidence cells.
            "violations": [
                v for v in profile["aggregate_result"]["violations"] if not v["path"]
            ],
        }
        for profile in report["profiles"]
    ]


def render_matrix_markdown(report: Mapping[str, Any]) -> str:
    """Render escaped side-by-side results plus every violation and scope."""
    profiles = [p["name"] for p in report["profiles"]]
    cells = {(c["evidence"], c["profile"]): c for c in report["cells"]}
    lines = [
        "# AegisMark policy matrix",
        "",
        "Release ready: " + str(report["release_ready"]).lower(),
        "",
        "| Evidence | " + " | ".join(_cell(p) for p in profiles) + " | Scope |",
        "| --- | " + " | ".join("---" for _ in profiles) + " | --- |",
    ]
    for item in report["evidence"]:
        statuses = [
            "PASS" if cells[item["name"], p]["policy_passed"] else "FAIL"
            for p in profiles
        ]
        lines.append(
            "| "
            + " | ".join(
                [_cell(item["name"]), *statuses, _cell(item["evidence_scope"])]
            )
            + " |"
        )
    lines.append(
        "| All evidence (combined) | "
        + " | ".join(
            "PASS" if p["policy_passed"] else "FAIL" for p in report["profiles"]
        )
        + " | Combined count limits and every evidence cell |"
    )
    lines.extend(
        [
            "",
            "| Profile | Evidence | Rule | Artifact | Violation |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for cell in [*report["cells"], *_global_findings(report)]:
        for row in cell["violations"]:
            lines.append(
                "| "
                + " | ".join(
                    _cell(v)
                    for v in (
                        cell["profile"],
                        cell["evidence"],
                        row["rule_id"],
                        row["path"],
                        row["message"],
                    )
                )
                + " |"
            )
    return "\n".join(lines) + "\n"


def render_matrix_sarif(report: Mapping[str, Any]) -> str:
    """Render SARIF 2.1.0 results attributed to profile and evidence names."""
    results = []
    rules = set()
    for cell in [*report["cells"], *_global_findings(report)]:
        for row in cell["violations"]:
            rule = "matrix." + row["rule_id"]
            rules.add(rule)
            result: dict[str, Any] = {
                "ruleId": rule,
                "level": row["severity"],
                "message": {"text": row["message"]},
                "properties": {
                    "profile": cell["profile"],
                    "evidence": cell["evidence"],
                    "evidence_scope": cell["evidence_scope"],
                },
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
    return render_policy_json(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AegisMark policy matrix",
                            "rules": [{"id": r} for r in sorted(rules)],
                        }
                    },
                    "results": results,
                    "invocations": [{"executionSuccessful": True}],
                    "properties": {"release_ready": report["release_ready"]},
                }
            ],
        }
    )


def render_matrix_html(report: Mapping[str, Any]) -> str:
    """Render a self-contained offline HTML bundle with escaped raw JSON."""

    def escape(value: Any) -> str:
        return html.escape(str(value), quote=True)

    profiles = [p["name"] for p in report["profiles"]]
    cells = {(c["evidence"], c["profile"]): c for c in report["cells"]}
    header = "".join("<th scope=col>" + escape(p) + "</th>" for p in profiles)
    body = []
    for item in report["evidence"]:
        row = "<tr><th scope=row>" + escape(item["name"]) + "</th>"
        for profile in profiles:
            cell = cells[item["name"], profile]
            passed = cell["policy_passed"]
            row += '<td class="' + ("pass" if passed else "fail") + '">'
            row += "PASS" if passed else "FAIL"
            row += (
                "<ul>"
                + "".join(
                    "<li>"
                    + escape(v["rule_id"])
                    + ": "
                    + escape(v["path"])
                    + " — "
                    + escape(v["message"])
                    + "</li>"
                    for v in cell["violations"]
                )
                + "</ul></td>"
            )
        body.append(row + "<td>" + escape(item["evidence_scope"]) + "</td></tr>")
    overall = "<tr><th scope=row>All evidence (combined)</th>"
    for profile in report["profiles"]:
        overall += (
            '<td class="' + ("pass" if profile["policy_passed"] else "fail") + '">'
        )
        overall += "PASS" if profile["policy_passed"] else "FAIL"
        overall += (
            "<ul>"
            + "".join(
                "<li>" + escape(v["rule_id"]) + ": " + escape(v["message"]) + "</li>"
                for v in profile["aggregate_result"]["violations"]
                if not v["path"]
            )
            + "</ul></td>"
        )
    body.append(overall + "<td>Combined count limits and every evidence cell</td></tr>")
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
        "<title>AegisMark policy matrix</title><style>"
        "body{font:16px system-ui;margin:2rem;color:#172234;background:#f5f7fa}"
        "table{border-collapse:collapse;width:100%;background:white}"
        "td,th{border:1px solid #aab5c5;padding:.7rem;text-align:left}"
        ".pass{color:#08623b}.fail{color:#9b1c28}pre{white-space:pre-wrap;"
        "overflow-wrap:anywhere}ul:empty{display:none}</style><body>"
        "<h1>AegisMark policy matrix</h1><p>Release ready: <strong>"
        + escape(str(report["release_ready"]).lower())
        + "</strong></p><p>Audit snapshots are caller-supplied observations. "
        "Each evidence set retains its verification scope.</p>"
        + "<table><caption>Release readiness by policy profile</caption><thead>"
        + "<tr><th scope=col>Evidence</th>"
        + header
        + "<th scope=col>Scope</th></tr></thead><tbody>"
        + "".join(body)
        + "</tbody></table><details><summary>Raw JSON release bundle</summary><pre>"
        + escape(render_matrix_json(report))
        + "</pre></details></body></html>\n"
    )
