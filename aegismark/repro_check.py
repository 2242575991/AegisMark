"""Deterministic cross-environment content and provenance drift comparisons.

Structured JSON is compared semantically (object order/whitespace are irrelevant).
Archive members, names, modes and metadata are inspected without extraction.
Only explicitly selected timestamps and absolute host paths may be normalized.
This checks equivalence of observations, not provenance authenticity.
"""

from __future__ import annotations

import bz2
import hashlib
import html
import lzma
import re
import zlib
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from aegismark._provenance_input import (
    MAX_BYTES,
    MAX_ITEMS,
    archive_members,
    bounded_read,
    disjoint,
    encode,
    json_copy,
    pointer,
    pointer_parts,
    read_json,
    resolve,
    sha256,
)
from aegismark.policy import _cell, render_policy_json, render_policy_sarif
from aegismark.trust._validation import strict_json

__all__ = [
    "validate_repro_policy",
    "compare_artifacts",
    "render_repro_json",
    "render_repro_markdown",
    "render_repro_sarif",
    "render_repro_html",
]

SCOPE = (
    "content/provenance equivalence only; "
    "signatures and watermark authenticity not reverified"
)
_TIMESTAMPS = {
    "timestamp",
    "created_at",
    "created",
    "generated_at",
    "generated_utc",
    "built_at",
    "build_timestamp",
    "modified_at",
    "last_modified",
    "creationdate",
}
_PATHS = {
    "path",
    "source_path",
    "build_path",
    "working_directory",
    "host_path",
    "output_path",
    "source_root",
    "build_root",
    "cwd",
}
_PROTECTED = re.compile(
    r"payload|content|watermark|signature|schema|digest|sha[0-9]*|hash|bit.?error|"
    r"(^|_)ber($|_)|^sig$|^data$|^value$|^subject$|^keyid$|^key_id$|^public_key"
)


def validate_repro_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an exact, opt-in policy; never permit ignored security evidence.

    Pointers must identify allowlisted timestamp/host-path field names without
    protected ancestors. archive_timestamps permits standard member mtimes and
    gzip header mtimes only; opaque extra headers remain strictly compared.
    """
    if not isinstance(policy, Mapping) or set(policy) - {
        "volatile_timestamps",
        "volatile_paths",
        "archive_timestamps",
    }:
        raise ValueError("unknown reproducibility policy fields")
    result: dict[str, Any] = {}
    all_paths = []
    for field, allowed in (
        ("volatile_timestamps", _TIMESTAMPS),
        ("volatile_paths", _PATHS),
    ):
        values = policy.get(field, [])
        if not isinstance(values, list) or len(values) > 128:
            raise ValueError(field + " must be an array of at most 128 JSON Pointers")
        for path in values:
            parts = pointer_parts(path)
            if not parts or not path.strip():
                raise ValueError("normalization requires nonblank field pointers")
            if parts[-1].casefold() not in allowed or any(
                _PROTECTED.search(p.casefold()) for p in parts
            ):
                raise ValueError("policy cannot normalize payload or security evidence")
        all_paths.extend(values)
        result[field] = sorted(values)
    disjoint(all_paths)
    value = policy.get("archive_timestamps", False)
    if type(value) is not bool:
        raise ValueError("archive_timestamps must be boolean")
    result["archive_timestamps"] = value
    return result


def _snapshot(
    source: Mapping[str, Any] | list[Any] | str | Path,
) -> tuple[str, str, Any]:
    if not isinstance(source, (str, Path)):
        document = json_copy(source)
        if not isinstance(document, (dict, list)):
            raise ValueError("structured inputs must be objects or arrays")
        return "json", sha256(encode(document)), document
    path = Path(source)
    suffix = path.suffix.lower()
    if suffix in {".json", ".jsonl", ".ndjson", ".jsonld", ".sarif"}:
        document = read_json(path)
        kind = "jsonl" if suffix in {".jsonl", ".ndjson"} else "json"
        return kind, sha256(bounded_read(path)), document
    archive_kind = (
        "zip"
        if suffix in {".zip", ".whl"}
        else "tar"
        if suffix in {".tar", ".tgz", ".gz", ".bz2", ".xz"}
        else None
    )
    if archive_kind:
        raw = bounded_read(path)
        metadata: dict[str, Any] = {}
        if archive_kind == "zip":
            import io
            import zipfile

            members = archive_members(raw, archive_kind)
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                metadata["comment"] = archive.comment.hex()
                first = min(info.header_offset for info in archive.infolist())
                metadata["prefix_sha256"] = sha256(raw[:first])
                end = raw.rfind(b"PK\x05\x06", max(0, len(raw) - 65557))
                if end < 0 or end + 22 > len(raw):
                    raise ValueError("invalid ZIP end record")
                record_end = (
                    end + 22 + int.from_bytes(raw[end + 20 : end + 22], "little")
                )
                if record_end > len(raw):
                    raise ValueError("truncated ZIP comment")
                metadata["trailer_sha256"] = sha256(raw[record_end:])
        else:
            archive_raw = raw
            if raw.startswith(b"\x1f\x8b"):
                metadata.update(_gzip_metadata(raw))
                inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
                try:
                    archive_raw = inflater.decompress(raw, MAX_BYTES + 1)
                except zlib.error as exc:
                    raise ValueError("invalid gzip stream or checksum") from exc
                if len(archive_raw) > MAX_BYTES or not inflater.eof:
                    raise ValueError("truncated or oversized gzip expansion")
                if inflater.unused_data:
                    raise ValueError(
                        "concatenated or trailing gzip data is unsupported"
                    )
            elif raw.startswith((b"BZh", b"\xfd7zXZ\x00")):
                compressed: Any = (
                    bz2.BZ2Decompressor()
                    if raw.startswith(b"BZh")
                    else lzma.LZMADecompressor(memlimit=MAX_BYTES)
                )
                try:
                    archive_raw = compressed.decompress(raw, max_length=MAX_BYTES + 1)
                except (OSError, EOFError, lzma.LZMAError) as exc:
                    raise ValueError("invalid compressed TAR stream") from exc
                if (
                    len(archive_raw) > MAX_BYTES
                    or not compressed.eof
                    or compressed.unused_data
                ):
                    raise ValueError(
                        "oversized, truncated or trailing compressed TAR data"
                    )
                metadata["compression"] = "bzip2" if raw.startswith(b"BZh") else "xz"
            members = archive_members(archive_raw, archive_kind)
        document = {
            "archive_metadata": metadata,
            "members": {
                name: {
                    "payload_sha256": sha256(member["data"]),
                    "size_bytes": len(member["data"]),
                    "metadata": member["metadata"],
                }
                for name, member in members.items()
            },
        }
        return archive_kind, sha256(raw), document
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
            size += len(chunk)
    return (
        "binary",
        hasher.hexdigest(),
        {"payload_sha256": hasher.hexdigest(), "size_bytes": size},
    )


def _gzip_metadata(raw: bytes) -> dict[str, Any]:
    """Preserve bounded optional headers; zlib checks the derived header CRC."""
    if len(raw) < 10 or raw[2] != 8 or raw[3] & 0xE0:
        raise ValueError("invalid gzip header")
    result: dict[str, Any] = {
        "gzip_mtime": int.from_bytes(raw[4:8], "little"),
        "gzip_header": raw[:4].hex() + raw[8:10].hex(),
    }
    offset = 10
    if raw[3] & 4:
        if offset + 2 > len(raw):
            raise ValueError("truncated gzip extra header")
        size = int.from_bytes(raw[offset : offset + 2], "little")
        offset += 2
        if offset + size > len(raw):
            raise ValueError("truncated gzip extra header")
        result["gzip_extra"] = raw[offset : offset + size].hex()
        offset += size
    for flag, name in ((8, "gzip_filename"), (16, "gzip_comment")):
        if raw[3] & flag:
            end = raw.find(b"\0", offset, min(len(raw), offset + 65536))
            if end == -1:
                raise ValueError("truncated or oversized gzip optional header")
            result[name] = raw[offset:end].hex()
            offset = end + 1
    if raw[3] & 2 and offset + 2 > len(raw):
        raise ValueError("truncated gzip header checksum")
    return result


def _normalize(document: Any, kind: str, policy: dict[str, Any]) -> Any:
    result = json_copy(document)
    if (
        kind != "json"
        and kind != "jsonl"
        and (policy["volatile_timestamps"] or policy["volatile_paths"])
    ):
        raise ValueError("field normalization applies only to structured JSON inputs")
    for field in ("volatile_timestamps", "volatile_paths"):
        for path in policy[field]:
            value = resolve(result, path)
            if field == "volatile_timestamps":
                if type(value) in {int, float}:
                    valid = value >= 0
                elif isinstance(value, str) and re.match(r"^\d{4}-\d{2}-\d{2}T", value):
                    try:
                        valid = (
                            datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo
                            is not None
                        )
                    except ValueError:
                        valid = False
                else:
                    valid = False
                if not valid:
                    raise ValueError(
                        "volatile timestamp must be an epoch or "
                        "timezone-qualified ISO timestamp"
                    )
            elif (
                not isinstance(value, str)
                or not (
                    PurePosixPath(value).is_absolute()
                    or PureWindowsPath(value).is_absolute()
                )
                or any(ord(c) < 32 for c in value)
            ):
                raise ValueError("volatile host path must be an absolute path string")
            parts = pointer_parts(path)
            parent = resolve(result, pointer(parts[:-1]))
            replacement = {"normalized": field, "original_type": type(value).__name__}
            if isinstance(parent, list):
                parent[int(parts[-1])] = replacement
            else:
                parent[parts[-1]] = replacement
    if kind in {"zip", "tar"} and policy["archive_timestamps"]:
        for member in result["members"].values():
            metadata = member["metadata"]
            metadata["mtime"] = {
                "normalized": "archive timestamp",
                "original_type": type(metadata["mtime"]).__name__,
            }
            for name in ("mtime", "atime", "ctime"):
                if name in metadata.get("pax_headers", {}):
                    metadata["pax_headers"][name] = "<normalized archive timestamp>"
        if "gzip_mtime" in result["archive_metadata"]:
            result["archive_metadata"]["gzip_mtime"] = 0
    return result


def _rule(path: str, schema: bool) -> str:
    lowered = path.casefold()
    if schema or "schema" in lowered:
        return "repro.schema_drift"
    if "signature" in lowered or lowered.endswith(("/sig", "/keyid", "/key_id")):
        return "repro.signature_drift"
    if "watermark" in lowered or re.search(
        r"(?:^|[_/])ber(?:$|[_/])|bit.?error", lowered
    ):
        return "repro.watermark_drift"
    if "payload" in lowered:
        return "repro.payload_drift"
    if re.search(r"sha[0-9]*|digest|hash", lowered):
        return "repro.digest_drift"
    return "repro.content_drift"


def compare_artifacts(
    left: Mapping[str, Any] | list[Any] | str | Path,
    right: Mapping[str, Any] | list[Any] | str | Path,
    *,
    policy: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare independent builds; return sorted, bounded exact drift evidence.

    JSON whitespace and key order, archive ordering and compression bitstreams
    do not establish payload differences. Archive metadata does. Binary files
    compare exact bytes. Invalid inputs/policies raise ValueError or OSError.
    Every difference is counted; at most 4096 rows are retained in the report.
    """
    config = validate_repro_policy({} if policy is None else policy)
    left_kind, left_hash, left_doc = _snapshot(left)
    right_kind, right_hash, right_doc = _snapshot(right)
    left_doc = _normalize(left_doc, left_kind, config)
    right_doc = _normalize(right_doc, right_kind, config)
    differences: list[dict[str, Any]] = []
    count = 0

    def add(path: str, before: Any, after: Any, *, schema: bool = False) -> None:
        nonlocal count
        count += 1
        if len(differences) < MAX_ITEMS:
            differences.append(
                {
                    "rule_id": _rule(path, schema),
                    "severity": "error",
                    "path": path,
                    "message": "schema/type or field presence changed"
                    if schema
                    else "value changed",
                    "left": before,
                    "right": after,
                }
            )

    def visit(before: Any, after: Any, parts: list[str]) -> None:
        path = pointer(parts)
        if type(before) is not type(after):
            add(path, before, after, schema=True)
        elif isinstance(before, dict):
            for key in sorted(before.keys() | after.keys()):
                if key not in before or key not in after:
                    add(
                        pointer([*parts, key]),
                        {"present": key in before},
                        {"present": key in after},
                        schema=True,
                    )
                else:
                    visit(before[key], after[key], [*parts, key])
        elif isinstance(before, list):
            for index in range(max(len(before), len(after))):
                if index >= len(before) or index >= len(after):
                    add(
                        pointer([*parts, str(index)]),
                        {"present": index < len(before)},
                        {"present": index < len(after)},
                        schema=True,
                    )
                else:
                    visit(before[index], after[index], [*parts, str(index)])
        elif before != after:
            add(path, before, after)

    if left_kind != right_kind:
        add("", left_kind, right_kind, schema=True)
    else:
        visit(left_doc, right_doc, [])
    return {
        "schema_version": 1,
        "kind": "aegismark-repro-check",
        "equivalent": count == 0,
        "left": {"kind": left_kind, "sha256": left_hash},
        "right": {"kind": right_kind, "sha256": right_hash},
        "policy": config,
        "difference_count": count,
        "differences_truncated": count > len(differences),
        "differences": sorted(
            differences, key=lambda row: (row["path"], row["rule_id"])
        ),
        "evidence_scope": SCOPE,
    }


def render_repro_json(report: Mapping[str, Any]) -> str:
    """Render deterministic, finite JSON."""
    return render_policy_json(report)


def render_repro_markdown(report: Mapping[str, Any]) -> str:
    """Render escaped Markdown including the applied normalization policy."""
    lines = [
        "# AegisMark reproducibility comparison",
        "",
        "Equivalent: " + str(report["equivalent"]).lower(),
        "Scope: " + _cell(report["evidence_scope"]),
        "Policy: " + _cell(encode(report["policy"]).decode("utf-8")),
        f"Differences: {report['difference_count']} "
        f"(truncated: {report['differences_truncated']})",
        "",
        "| Rule | JSON Pointer | Left | Right |",
        "| --- | --- | --- | --- |",
    ]
    for row in report["differences"]:
        lines.append(
            "| "
            + " | ".join(_cell(row[k]) for k in ("rule_id", "path", "left", "right"))
            + " |"
        )
    return "\n".join(lines) + "\n"


def render_repro_sarif(report: Mapping[str, Any]) -> str:
    """Render SARIF 2.1.0 using stable rule IDs and logical JSON Pointers."""
    violations = [
        {**row, "path": "", "message": row["path"] + ": " + row["message"]}
        for row in report["differences"]
    ]
    value = strict_json(
        render_policy_sarif(
            {"policy_passed": report["equivalent"], "violations": violations}
        ).encode("utf-8")
    )
    run = value["runs"][0]
    run["tool"]["driver"]["name"] = "AegisMark reproducibility"
    run["properties"] = {
        k: report[k]
        for k in (
            "equivalent",
            "policy",
            "difference_count",
            "differences_truncated",
            "evidence_scope",
        )
    }
    for result, row in zip(run["results"], report["differences"], strict=True):
        result["locations"] = [
            {
                "logicalLocations": [
                    {"fullyQualifiedName": row["path"] or "/", "kind": "member"}
                ]
            }
        ]
        result["properties"] = {k: row[k] for k in ("path", "left", "right")}
    return render_policy_json(value)


def render_repro_html(report: Mapping[str, Any]) -> str:
    """Render one escaped, script-free, network-free offline HTML report."""

    def escape(value: Any) -> str:
        return html.escape(str(value), quote=True)

    rows = "".join(
        "<tr>"
        + "".join(
            "<td><pre>" + escape(row[k]) + "</pre></td>"
            for k in ("rule_id", "path", "left", "right")
        )
        + "</tr>"
        for row in report["differences"]
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
        "<title>AegisMark reproducibility</title><style>"
        "body{font:15px/1.6 system-ui,sans-serif;color:#19364a;margin:2rem}"
        "table{border-collapse:collapse;width:100%}"
        "td,th{border:1px solid #b5c8d3;padding:8px;text-align:left}"
        "pre{white-space:pre-wrap;overflow-wrap:anywhere}aside{background:#fff3ce;padding:16px}"
        "</style></head><body><h1>Reproducibility / 跨环境复现</h1>"
        "<aside>" + escape(report["evidence_scope"]) + "</aside>"
        "<p>Equivalent: "
        + escape(report["equivalent"])
        + "; differences: "
        + escape(report["difference_count"])
        + "</p>"
        "<table><thead><tr><th>Rule</th><th>JSON Pointer</th>"
        "<th>Left</th><th>Right</th></tr></thead><tbody>"
        + rows
        + "</tbody></table><details><summary>Complete report and policy</summary><pre>"
        + escape(render_repro_json(report))
        + "</pre></details></body></html>\n"
    )
