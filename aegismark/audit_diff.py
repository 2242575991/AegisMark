"""Compare deterministic audit snapshots by their normalized relative paths."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from aegismark.policy import _audit_rows, _cell, _details, _object, render_policy_json

__all__ = ["diff_audits", "render_diff_json", "render_diff_markdown"]

_REGRESSIONS = (
    "newly_tampered",
    "newly_unsigned",
    "trust_downgraded",
    "signer_changed",
    "removed_verified",
)
_TRUST = {
    "revoked": 0,
    "untrusted-unknown": 0,
    "untrusted": 0,
    "trusted-rotated": 2,
    "pinned": 3,
    "trusted-active": 3,
}


def _trust_level(details: dict[str, Any]) -> int:
    if details.get("key_trusted") is not True:
        return 0
    return _TRUST.get(str(details.get("trust_state")), 1)


def diff_audits(
    baseline: Mapping[str, Any] | str | Path, current: Mapping[str, Any] | str | Path
) -> dict[str, Any]:
    """Classify observed regressions without inferring trust from status alone.

    Newly added tampered/unsigned artifacts are regressions. Signer removal is
    a signer change; a previously verified missing file is removed_verified.
    """
    before = {row["path"]: row for row in _audit_rows(_object(baseline))}
    after = {row["path"]: row for row in _audit_rows(_object(current))}
    regressions: dict[str, list[str]] = {name: [] for name in _REGRESSIONS}
    improved: list[str] = []
    for path in sorted(set(before) | set(after)):
        old, new = before.get(path), after.get(path)
        if new is None:
            if old is not None and old["status"] == "verified":
                regressions["removed_verified"].append(path)
            continue
        for status in ("tampered", "unsigned"):
            if new["status"] == status and (old is None or old["status"] != status):
                regressions["newly_" + status].append(path)
        if new["status"] == "verified" and (old is None or old["status"] != "verified"):
            improved.append(path)
        if old is not None:
            left, right = _details(old), _details(new)
            if _trust_level(right) < _trust_level(left):
                regressions["trust_downgraded"].append(path)
            old_signer, new_signer = left.get("key_id"), right.get("key_id")
            if old_signer is not None and old_signer != new_signer:
                regressions["signer_changed"].append(path)
    count = sum(len(paths) for paths in regressions.values())
    return {
        "schema_version": 1,
        "has_regressions": bool(count),
        "regression_count": count,
        "regressions": regressions,
        "improvements": {"newly_verified": improved},
        "added": sorted(set(after) - set(before)),
        "removed": sorted(set(before) - set(after)),
        "baseline_count": len(before),
        "current_count": len(after),
    }


def render_diff_json(report: Mapping[str, Any]) -> str:
    """Return stable JSON for snapshot diff consumers."""
    return render_policy_json(report)


def render_diff_markdown(report: Mapping[str, Any]) -> str:
    """Render escaped forensic classifications as a portable Markdown table."""
    lines = [
        "# AegisMark audit snapshot diff",
        "",
        f"Regressions: {report['regression_count']} (categories may overlap).",
        "",
        "| Classification | Artifact |",
        "| --- | --- |",
    ]
    for category, paths in [
        *report["regressions"].items(),
        *report["improvements"].items(),
        ("added", report["added"]),
        ("removed", report["removed"]),
    ]:
        lines.extend(f"| {_cell(category)} | {_cell(path)} |" for path in paths)
    return "\n".join(lines) + "\n"
