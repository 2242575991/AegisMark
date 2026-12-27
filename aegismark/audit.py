"""Deterministic parallel directory inspection with portable compliance reports.

Files are never executed and symbolic links are not followed. Status describes
available evidence: an absent or stripped watermark is unsigned; a key-dependent
channel without a key is unverified. A signature mismatch can also mean a wrong
HMAC key. Watermark identity verification alone does not assert exact content
integrity; each row preserves the inspector's verification scope.
"""

from __future__ import annotations

import fnmatch
import html
import json
import os
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from aegismark import __version__
from aegismark.crypto.payload import Secret
from aegismark.inspect import inspect_artifact
from aegismark.trust.keyring import Keyring, load_keyring

MODALITIES = (
    "image",
    "svg",
    "audio",
    "pdf",
    "source",
    "sbom",
    "bundle",
    "docx",
    "xlsx",
    "pptx",
)
STATUSES = (
    "verified",
    "tampered",
    "unsigned",
    "unverified",
    "error",
    "unsupported",
    "skipped",
)
DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)


def _is_link(path: Path) -> bool:
    # FILE_ATTRIBUTE_REPARSE_POINT also covers Windows directory junctions on 3.10.
    return path.is_symlink() or bool(
        getattr(path.lstat(), "st_file_attributes", 0) & 0x400
    )


def _audio_sidecar(path: Path) -> bool:
    suffix = ".aegismark.json"
    if not path.name.endswith(suffix) or path.stat().st_size > 65536:
        return False
    sibling = path.with_name(path.name[: -len(suffix)])
    if not sibling.is_file() or _is_link(sibling):
        return False
    with sibling.open("rb") as stream:
        magic = stream.read(12)
    if magic[:4] != b"RIFF" or magic[8:] != b"WAVE":
        return False
    try:
        receipt = json.loads(path.read_bytes())
        return (
            isinstance(receipt, dict)
            and isinstance(receipt.get("statement"), dict)
            and receipt["statement"].get("kind") == "aegismark-audio-receipt"
        )
    except (ValueError, RecursionError):
        return False


def _excluded(relative: str, patterns: tuple[str, ...]) -> bool:
    return any(
        fnmatch.fnmatchcase(relative, pattern)
        or (pattern.startswith("**/") and fnmatch.fnmatchcase(relative, pattern[3:]))
        or (
            "/" not in pattern
            and fnmatch.fnmatchcase(relative.rsplit("/", 1)[-1], pattern)
        )
        for pattern in patterns
    )


def _paths(root: Path, patterns: tuple[str, ...]) -> list[Path]:
    paths: list[Path] = []

    def fail(error: OSError) -> None:
        raise error

    for directory, names, files in os.walk(root, followlinks=False, onerror=fail):
        base = Path(directory)
        kept = []
        for name in sorted(names):
            path = base / name
            relative = path.relative_to(root).as_posix()
            if (
                name in DEFAULT_EXCLUDED_DIRS
                or _excluded(relative + "/", patterns)
                or _excluded(relative, patterns)
            ):
                continue
            if _is_link(path):
                paths.append(path)
            else:
                kept.append(name)
        names[:] = kept
        for name in sorted(files):
            path = base / name
            if not _excluded(path.relative_to(root).as_posix(), patterns):
                paths.append(path)
    return sorted(paths, key=lambda path: path.relative_to(root).as_posix())


def _status(report: dict[str, Any], secret: Secret | None) -> str:
    if report["verification_passed"]:
        return "verified"
    if report.get("inspection_error"):
        return "error"
    if report.get("detected"):
        if report.get("content_matches") is False or report.get("malformed"):
            return "tampered"
        receipt = report.get("receipt")
        algorithm = receipt.get("algorithm") if isinstance(receipt, dict) else None
        if report.get("signature_valid") is False and (
            algorithm == "Ed25519" or secret is not None
        ):
            return "tampered"
        return "unverified"
    if report.get("malformed"):
        return "error"
    if secret is None and report["modality"] in {"image", "source", "svg", "audio"}:
        return "unverified"
    return "unsigned"


def audit_directory(
    directory: str | Path,
    secret: Secret | None = None,
    *,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
    workers: int = 4,
    excludes: tuple[str, ...] | list[str] = (),
    strength: float = 28,
    audio_strength: float = 0.18,
) -> dict[str, Any]:
    """Inspect a stable, sorted snapshot with bounded parallelism.

    Reports contain relative paths and no clock or worker-dependent values.
    The caller must audit a quiescent directory for reproducible evidence.
    SBOMs use their document scope; bundle inventories use the bundle's parent.
    """
    policy = load_keyring(keyring)
    root = Path(directory)
    if not root.is_dir() or _is_link(root):
        raise ValueError(
            "audit directory must be a real directory, not a symbolic link"
        )
    if type(workers) is not int or not 1 <= workers <= 32:
        raise ValueError("workers must be an integer between 1 and 32")
    if isinstance(excludes, str) or any(
        not isinstance(p, str) or not p for p in excludes
    ):
        raise ValueError("excludes must contain nonempty glob strings")
    patterns = tuple(sorted(set(excludes)))
    paths = _paths(root, patterns)

    def inspect_one(path: Path) -> dict[str, Any]:
        relative = path.relative_to(root).as_posix()
        row: dict[str, Any] = {"path": relative, "modality": None, "format": None}
        try:
            if _is_link(path):
                return {
                    **row,
                    "status": "skipped",
                    "reason": "symbolic links and junctions are not followed",
                }
            if not path.is_file():
                return {**row, "status": "skipped", "reason": "not a regular file"}
            if _audio_sidecar(path):
                return {
                    **row,
                    "status": "skipped",
                    "reason": "auxiliary audio receipt checked with its WAV artifact",
                }
            result = inspect_artifact(
                path,
                secret,
                public_key=public_key,
                keyring=policy,
                strength=strength,
                audio_strength=audio_strength,
            )
            result["path"] = relative
            return {
                **row,
                "modality": result["modality"],
                "format": result["format"],
                "status": _status(result, secret),
                "reason": result["reason"],
                "inspection": result,
            }
        except ValueError as exc:
            reason = str(exc)
            unsupported = reason.startswith(
                ("unsupported binary artifact", "unsupported Office main document")
            )
            return {
                **row,
                "status": "unsupported" if unsupported else "error",
                "reason": reason,
            }
        except (OSError, TypeError, KeyError, RecursionError) as exc:
            return {**row, "status": "error", "reason": str(exc)}

    with ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="aegismark-audit"
    ) as executor:
        rows = list(executor.map(inspect_one, paths))
    counts = Counter(row["status"] for row in rows)
    supported = sum(row["modality"] in MODALITIES for row in rows)
    summary = {
        "total_files": len(rows),
        "supported_files": supported,
        "status_counts": {status: counts[status] for status in STATUSES},
        "verified_coverage": counts["verified"] / supported if supported else 0.0,
        "modalities": {
            modality: {
                "files": sum(row["modality"] == modality for row in rows),
                "verified": sum(
                    row["modality"] == modality and row["status"] == "verified"
                    for row in rows
                ),
            }
            for modality in MODALITIES
        },
        "compliant": not any(
            counts[status] for status in ("tampered", "unsigned", "unverified", "error")
        ),
    }
    return {
        "schema_version": 1,
        "auditor_version": __version__,
        "path_base": "audit-directory",
        "excluded_directory_names": sorted(DEFAULT_EXCLUDED_DIRS),
        "exclude_globs": list(patterns),
        "trust_store": {
            "configured": policy is not None,
            "key_count": len(policy.keys) if policy is not None else 0,
            **{
                state: sum(k.status == state for k in policy.keys)
                if policy is not None
                else 0
                for state in ("active", "rotated", "revoked")
            },
        },
        "summary": summary,
        "files": rows,
    }


def audit_exit_code(
    report: dict[str, Any],
    *,
    fail_on_tampered: bool = False,
    fail_on_unsigned: bool = False,
    fail_on_unverified: bool = False,
) -> int:
    """Return 2 for errors, 1 for requested compliance failures, otherwise 0."""
    counts = report["summary"]["status_counts"]
    if counts["error"]:
        return 2
    return int(
        (fail_on_tampered and counts["tampered"] > 0)
        or (fail_on_unsigned and counts["unsigned"] > 0)
        or (fail_on_unverified and counts["unverified"] > 0)
    )


def render_audit_json(report: dict[str, Any]) -> str:
    """Return stable JSON suitable for CI artifact comparisons."""
    return (
        json.dumps(report, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False)
        + "\n"
    )


def render_audit_markdown(report: dict[str, Any]) -> str:
    """Render a portable Markdown compliance table with escaped untrusted cells."""

    def cell(value: Any) -> str:
        return (
            html.escape(str(value), quote=True)
            .replace("|", "&#124;")
            .replace("`", "&#96;")
            .replace("\n", " ")
            .replace("\r", " ")
            .replace("*", "&#42;")
            .replace("[", "&#91;")
            .replace("]", "&#93;")
            .replace("_", "&#95;")
            .replace("\\", "&#92;")
        )

    summary = report["summary"]
    policy = report.get("trust_store", {})
    badges = {
        "verified": "✅",
        "tampered": "❌",
        "unsigned": "⚠️",
        "unverified": "⚠️",
        "error": "❌",
        "unsupported": "⏭️",
        "skipped": "⏭️",
    }
    lines = [
        "# AegisMark directory audit",
        "",
        f"Version: {report['auditor_version']}. Files: {summary['total_files']}; "
        f"supported: {summary['supported_files']}; "
        f"verified coverage: {summary['verified_coverage']:.2%}.",
        "",
        " | ".join(
            f"{status}: {summary['status_counts'][status]}" for status in STATUSES
        ),
        "",
        "Verification scope is reported per file; identity-only evidence "
        "does not assert exact content integrity.",
        "",
        "## Trust store",
        "",
        (
            f"Configured: **{str(policy.get('configured', False)).lower()}**; "
            f"keys: {policy.get('key_count', 0)}; active: {policy.get('active', 0)}; "
            f"rotated: {policy.get('rotated', 0)}; "
            f"revoked: {policy.get('revoked', 0)}. "
            "Authenticate policy distribution independently."
        ),
        "",
        "## Modality counts",
        "",
        "| Modality | Files | Verified |",
        "|:--|--:|--:|",
        *[
            f"| {modality} | {counts['files']} | {counts['verified']} |"
            for modality, counts in summary["modalities"].items()
        ],
        "",
        "## Failure highlights",
        "",
        *(
            [
                f"- {badges.get(row['status'], '❌')} **{cell(row['status'])}** "
                f"{cell(row['path'])}: {cell(row['reason'])}"
                for row in report["files"]
                if row["status"] not in {"verified", "unsupported", "skipped"}
            ]
            or ["No compliance failures found."]
        ),
        "",
        "## Artifacts",
        "",
        "| Path | Modality | Status | Verification scope | Reason |",
        "|:--|:--|:--|:--|:--|",
    ]
    for row in report["files"]:
        values = (
            row["path"],
            row["modality"] or "n/a",
            badges.get(row["status"], "❌") + " " + row["status"],
            row.get("inspection", {}).get("verification_scope", "n/a"),
            row["reason"],
        )
        lines.append("| " + " | ".join(cell(value) for value in values) + " |")
    return "\n".join(lines) + "\n"


def render_audit_html(report: dict[str, Any]) -> str:
    """Render self-contained HTML with escaped paths, scopes and raw JSON evidence."""
    summary = report["summary"]
    rows = []
    for row in report["files"]:
        values = (
            row["path"],
            row["modality"] or "n/a",
            row["status"],
            row.get("inspection", {}).get("verification_scope", "n/a"),
            row["reason"],
        )
        rows.append(
            "<tr>"
            + "".join(
                "<td>" + html.escape(str(value), quote=True) + "</td>"
                for value in values
            )
            + "</tr>"
        )
    evidence = (
        render_audit_json(report)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    statuses = " · ".join(
        f"{status}: {summary['status_counts'][status]}" for status in STATUSES
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>AegisMark directory audit</title><style>
body{{font:15px/1.6 system-ui,sans-serif;color:#173431;background:#f3f6f3;margin:24px}}
main{{max-width:1400px;margin:auto}}table{{width:100%;border-collapse:collapse;background:white}}
th,td{{text-align:left;padding:10px;border:1px solid #dce6e2;overflow-wrap:anywhere}}
.table{{overflow:auto}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}
</style></head><body><main><h1>AegisMark directory audit</h1>
<p>Version {html.escape(report["auditor_version"])}.
Files: {summary["total_files"]}; supported: {summary["supported_files"]};
verified coverage: {summary["verified_coverage"]:.2%}.</p>
<p>{statuses}</p><p>Verification scope is reported per file.
Identity-only evidence does not assert exact content integrity.</p>
<div class="table"><table><thead><tr><th>Path</th><th>Modality</th>
<th>Status</th><th>Verification scope</th><th>Reason</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table></div>
<details><summary>Full JSON evidence</summary>
<pre>{html.escape(render_audit_json(report))}</pre></details>
<script id="audit-data" type="application/json">{evidence}</script>
</main></body></html>
"""
