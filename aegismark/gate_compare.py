"""Deterministic governance regression gates and scoped, expiring waivers.

Reports and documented waivers are operator-supplied observations. Signed waivers
require an external Ed25519 trust anchor. No wall clock or network is consulted.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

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
from aegismark._provenance_input import MAX_ITEMS, json_copy
from aegismark.trust._validation import digest, integer
from aegismark.trust.keyring import Keyring

__all__ = [
    "normalize_findings",
    "validate_gate_waiver",
    "sign_gate_waiver",
    "compare_gate_reports",
    "gate_exit_code",
    "render_gate_json",
    "render_gate_markdown",
    "render_gate_sarif",
    "render_gate_html",
]
WAIVER_DOMAIN = b"AegisMark/gate-waiver/sign/v1\0"
FINDING_DOMAIN = b"AegisMark/gate-finding/id/v1\0"
SCOPE = (
    "Deterministic comparison of caller-supplied governance observations; "
    "documented waivers require operator authorization, signed waivers require "
    "external Ed25519 trust. No independent artifact verification is implied."
)
LEVELS = {"note": 0, "warning": 1, "error": 2}
WAIVER_FIELDS = {
    "schema_version",
    "kind",
    "waiver_id",
    "finding_fingerprint",
    "reason",
    "owner",
    "reference",
    "issued_at",
    "expires_at",
    "max_severity",
}
SIGNED_FIELDS = {"signer_key_id", "public_key_pem", "signature_b64"}


def _rows(value: Any) -> list[dict[str, Any]]:
    if (
        not isinstance(value, list)
        or len(value) > MAX_ITEMS
        or any(not isinstance(row, dict) for row in value)
    ):
        raise ValueError("findings require a bounded array of objects")
    return value


def _mapping(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("expected a report object")
    return value


def normalize_findings(
    report: Mapping[str, Any] | str | Path,
) -> list[dict[str, Any]]:
    """Normalize native reports and all SARIF runs using stable rule/location IDs.

    Message changes retain identity; severity increases are separate regressions.
    Duplicate identities collapse to their highest severity, deterministically.
    """
    value = document(report)
    found: list[dict[str, Any]] = []

    def add(row: Mapping[str, Any], context: Mapping[str, Any] | None = None) -> None:
        rule = nonblank(row.get("rule_id"), "rule_id")
        severity = row.get("severity")
        if not isinstance(severity, str) or severity not in LEVELS:
            raise ValueError("unsupported finding severity")
        path = row.get("path", "")
        if not isinstance(path, str):
            raise ValueError("finding path must be text")
        message = nonblank(row.get("message"), "message")
        dimensions = dict(context or {})
        for field in ("key_id", "profile", "evidence", "tool"):
            item = dimensions.get(field, row.get(field, ""))
            if not isinstance(item, str):
                raise ValueError("finding context must be text")
            dimensions[field] = item
        identity = {"rule_id": rule, "path": path, **dimensions}
        found.append(
            {
                **identity,
                "severity": severity,
                "message": message,
                "fingerprint": sha256(identity, FINDING_DOMAIN),
            }
        )
        if len(found) > MAX_ITEMS:
            raise ValueError("too many normalized findings")

    kind = value.get("kind")
    if value.get("version") == "2.1.0":
        runs = _rows(value.get("runs"))
        if not runs:
            raise ValueError("SARIF requires at least one run")
        for run in runs:
            driver = _mapping(_mapping(run.get("tool")).get("driver"))
            tool = nonblank(driver.get("name"), "SARIF tool name")
            # Native exports retain the same identity as native input reports.
            native = tool in {
                "AegisMark trust audit",
                "AegisMark policy matrix",
                "AegisMark reproducibility",
                "AegisMark policy",
            }
            metadata = _mapping(run.get("properties", {}))
            if metadata.get("differences_truncated") is True:
                raise ValueError("truncated SARIF reproducibility report")
            for invocation in _rows(run.get("invocations", [])):
                if invocation.get("executionSuccessful") is False:
                    raise ValueError("SARIF invocation did not complete successfully")
            for row in _rows(run.get("results")):
                if row.get("baselineState") == "absent":
                    continue
                result_kind = row.get("kind", "fail")
                if not isinstance(result_kind, str):
                    raise ValueError("SARIF result kind must be text")
                if result_kind not in {"fail", "review", "open"}:
                    if result_kind in {"pass", "notApplicable", "informational"}:
                        continue
                    raise ValueError("unsupported SARIF result kind")
                props = row.get("properties", {})
                if not isinstance(props, dict):
                    raise ValueError("SARIF result properties must be an object")
                locations = _rows(row.get("locations", []))
                location_keys = []
                for loc in locations:
                    physical = _mapping(loc.get("physicalLocation", {}))
                    uri = _mapping(physical.get("artifactLocation", {})).get("uri", "")
                    logical = loc.get("logicalLocations", [])
                    for item in _rows(logical):
                        location_keys.append(
                            nonblank(item.get("fullyQualifiedName"), "logical location")
                        )
                    if uri:
                        nonblank(uri, "artifact URI")
                        region = _mapping(physical.get("region", {}))
                        location_keys.append(
                            render_json({"uri": uri, "region": region}).strip()
                        )
                path = props.get("path", " | ".join(sorted(location_keys)))
                if tool == "AegisMark policy matrix" and locations:
                    from urllib.parse import unquote

                    path = unquote(
                        locations[0]["physicalLocation"]["artifactLocation"]["uri"]
                    )
                message = _mapping(row.get("message")).get("text")
                if (
                    tool == "AegisMark reproducibility"
                    and isinstance(path, str)
                    and isinstance(message, str)
                    and message.startswith(path + ": ")
                ):
                    message = message[len(path) + 2 :]
                add(
                    {
                        "rule_id": row.get("ruleId"),
                        "severity": row.get("level", "warning"),
                        "path": path,
                        "message": message,
                        **{
                            k: props.get(k, "")
                            for k in ("key_id", "profile", "evidence")
                        },
                    },
                    {"tool": "" if native else tool},
                )
    elif kind == "aegismark-trust-audit":
        if type(value.get("audit_passed")) is not bool:
            raise ValueError("missing trust audit outcome")
        for row in _rows(value.get("findings")):
            add(row)
        if value.get("audit_passed") is False and not found:
            raise ValueError("failed trust audit has no findings")
    elif kind == "aegismark-policy-matrix":
        if type(value.get("release_ready")) is not bool:
            raise ValueError("missing policy matrix outcome")
        for cell in _rows(value.get("cells")):
            for row in _rows(cell.get("violations")):
                add(
                    {
                        **row,
                        "rule_id": "matrix." + nonblank(row.get("rule_id"), "rule_id"),
                    },
                    {
                        "profile": cell.get("profile"),
                        "evidence": cell.get("evidence"),
                    },
                )
        for profile in _rows(value.get("profiles")):
            for row in _rows(
                _mapping(profile.get("aggregate_result")).get("violations")
            ):
                if not row.get("path"):
                    add(
                        {
                            **row,
                            "rule_id": "matrix."
                            + nonblank(row.get("rule_id"), "rule_id"),
                        },
                        {
                            "profile": profile.get("name"),
                            "evidence": "All evidence (combined)",
                        },
                    )
        if value.get("release_ready") is False and not found:
            raise ValueError("failed policy matrix has no findings")
    elif kind == "aegismark-repro-check":
        if value.get("differences_truncated") is not False:
            raise ValueError("truncated or incomplete repro-check report")
        rows = _rows(value.get("differences"))
        if type(value.get("difference_count")) is not int or value[
            "difference_count"
        ] != len(rows):
            raise ValueError("repro-check difference count mismatch")
        for row in rows:
            add(row)
        if value.get("equivalent") is not (len(rows) == 0):
            raise ValueError("repro-check equivalence contradicts findings")
    elif "regressions" in value and "has_regressions" in value:
        categories = value["regressions"]
        allowed = {
            "newly_tampered",
            "newly_unsigned",
            "trust_downgraded",
            "signer_changed",
            "removed_verified",
        }
        if not isinstance(categories, dict) or set(categories) != allowed:
            raise ValueError("invalid audit-diff regression categories")
        count = 0
        for rule, paths in sorted(categories.items()):
            if not isinstance(paths, list) or len(paths) > MAX_ITEMS:
                raise ValueError("invalid audit-diff paths")
            for path in paths:
                nonblank(path, "artifact path")
                add(
                    {
                        "rule_id": "audit-diff." + rule,
                        "severity": "error",
                        "path": path,
                        "message": rule,
                    }
                )
                count += 1
        if (
            type(value.get("regression_count")) is not int
            or value["regression_count"] != count
            or value["has_regressions"] is not bool(count)
        ):
            raise ValueError("audit-diff regression count mismatch")
    else:
        raise ValueError("unsupported governance report kind")
    if len(found) > MAX_ITEMS:
        raise ValueError("too many normalized findings")
    indexed: dict[str, dict[str, Any]] = {}
    for row in sorted(found, key=lambda r: (LEVELS[r["severity"]], render_json(r))):
        indexed[row["fingerprint"]] = row
    return [indexed[k] for k in sorted(indexed)]


def validate_gate_waiver(waiver: Mapping[str, Any]) -> dict[str, Any]:
    """Validate wire shape and lifetime without assuming signature or authority."""
    value = json_copy(waiver)
    if not isinstance(value, dict) or set(value) not in (
        WAIVER_FIELDS,
        WAIVER_FIELDS | SIGNED_FIELDS,
    ):
        raise ValueError("invalid waiver fields")
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or value["kind"] != "aegismark-gate-waiver"
    ):
        raise ValueError("invalid waiver schema")
    for field in ("waiver_id", "reason", "owner", "reference"):
        nonblank(value[field], field)
    digest(value["finding_fingerprint"])
    for field in ("issued_at", "expires_at"):
        integer(value[field], field, 2**32 - 1)
    if value["issued_at"] >= value["expires_at"]:
        raise ValueError("waiver must have a positive finite lifetime")
    if (
        not isinstance(value["max_severity"], str)
        or value["max_severity"] not in LEVELS
    ):
        raise ValueError("invalid waiver maximum severity")
    if SIGNED_FIELDS <= value.keys():
        digest(value["signer_key_id"], "signer_key_id", 16)
        for field in ("public_key_pem", "signature_b64"):
            nonblank(value[field], field)
    return value


def sign_gate_waiver(
    waiver: Mapping[str, Any],
    signing_key: str | bytes,
) -> dict[str, Any]:
    """Sign a documented waiver in a separate domain; never replace a signature."""
    value = validate_gate_waiver(waiver)
    if SIGNED_FIELDS & value.keys():
        raise ValueError("waiver is already signed")
    return sign(value, private_key(signing_key), WAIVER_DOMAIN)


def compare_gate_reports(
    baseline: Mapping[str, Any] | str | Path,
    candidate: Mapping[str, Any] | str | Path,
    *,
    waivers: Sequence[Mapping[str, Any]] = (),
    at_time: int = 0,
    public_keys: Sequence[str | bytes] = (),
    keyring: Keyring | str | Path | None = None,
    require_signed_waivers: bool = False,
) -> dict[str, Any]:
    """Compare finding identity and severity; reject invalid/expired waiver input."""
    integer(at_time, "at_time", 2**32 - 1)
    if type(require_signed_waivers) is not bool:
        raise ValueError("require_signed_waivers must be boolean")
    before = {r["fingerprint"]: r for r in normalize_findings(baseline)}
    after = {r["fingerprint"]: r for r in normalize_findings(candidate)}
    if not isinstance(waivers, (list, tuple)) or len(waivers) > MAX_ITEMS:
        raise ValueError("waivers require a bounded sequence")
    active: dict[str, dict[str, Any]] = {}
    ids: set[str] = set()
    for source in waivers:
        waiver = validate_gate_waiver(source)
        if not waiver["issued_at"] <= at_time < waiver["expires_at"]:
            raise ValueError("expired or not-yet-valid waiver: " + waiver["waiver_id"])
        if SIGNED_FIELDS <= waiver.keys():
            authenticate(
                waiver, WAIVER_DOMAIN, waiver["issued_at"], public_keys, keyring
            )
        elif require_signed_waivers:
            raise ValueError("documented waiver requires an Ed25519 signature")
        fingerprint = waiver["finding_fingerprint"]
        if fingerprint in active or waiver["waiver_id"] in ids:
            raise ValueError("duplicate waiver identity or finding")
        active[fingerprint] = waiver
        ids.add(waiver["waiver_id"])
    new, unchanged, waived = [], [], []
    for fingerprint, finding in sorted(after.items()):
        prior = before.get(fingerprint)
        if (
            prior is not None
            and LEVELS[finding["severity"]] <= LEVELS[prior["severity"]]
        ):
            unchanged.append(finding)
            continue
        regression = {
            **finding,
            "regression_kind": "new" if prior is None else "severity-increased",
        }
        matching_waiver = active.get(fingerprint)
        if (
            matching_waiver is not None
            and LEVELS[finding["severity"]] <= LEVELS[matching_waiver["max_severity"]]
        ):
            waived.append({**regression, "waiver": matching_waiver})
        else:
            new.append(regression)
    return {
        "schema_version": 1,
        "kind": "aegismark-gate-comparison",
        "at_time": at_time,
        "new_regressions": new,
        "resolved_findings": [before[k] for k in sorted(before.keys() - after.keys())],
        "unchanged_findings": unchanged,
        "waived_findings": waived,
        "unused_waiver_ids": sorted(
            w["waiver_id"]
            for k, w in active.items()
            if k not in {r["fingerprint"] for r in waived}
        ),
        "regression_count": len(new),
        "gate_passed": not new,
        "evidence_scope": SCOPE,
    }


def gate_exit_code(report: Mapping[str, Any], fail_on_regression: bool = True) -> int:
    if type(fail_on_regression) is not bool:
        raise ValueError("fail_on_regression must be boolean")
    return 1 if fail_on_regression and report["new_regressions"] else 0


def render_gate_json(report: Mapping[str, Any]) -> str:
    return render_json(report)


def render_gate_markdown(report: Mapping[str, Any]) -> str:
    return render_markdown(report, "AegisMark compliance gate comparison")


def render_gate_sarif(report: Mapping[str, Any]) -> str:
    value = document(
        json.loads(
            render_sarif(
                report,
                "AegisMark compliance gate",
                [
                    *report["new_regressions"],
                    *report["unchanged_findings"],
                    *report["waived_findings"],
                ],
            )
        )
    )
    results = value["runs"][0]["results"]
    new_count, old_count = (
        len(report["new_regressions"]),
        len(report["unchanged_findings"]),
    )
    for index, row in enumerate(results):
        row["baselineState"] = (
            "new"
            if index < new_count
            else "unchanged"
            if index < new_count + old_count
            else "new"
        )
        if index >= new_count + old_count:
            row["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": row["properties"]["waiver"]["reason"],
                }
            ]
    for finding in report["resolved_findings"]:
        results.append(
            {
                "ruleId": finding["rule_id"],
                "level": finding["severity"],
                "message": {"text": finding["message"]},
                "baselineState": "absent",
                "properties": finding,
            }
        )
    rules = sorted({r["ruleId"] for r in results})
    value["runs"][0]["tool"]["driver"]["rules"] = [{"id": r} for r in rules]
    return render_json(value)


def render_gate_html(report: Mapping[str, Any]) -> str:
    return render_html(report, "AegisMark compliance gate comparison")
