"""Bounded, strict provenance inputs and canonical RFC 6901 paths.

Archives are inspected in memory and never extracted. These readers establish
structure, not authenticity of caller-supplied provenance.
"""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
import stat
import tarfile
import unicodedata
import zipfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from aegismark.trust._validation import strict_json

MAX_BYTES = 64 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_ITEMS = 4096
MAX_DEPTH = 64


def encode(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def json_copy(value: Any) -> Any:
    """Reject Python-only values before serialization can erase their types."""
    count = 0

    def visit(item: Any, depth: int) -> Any:
        nonlocal count
        count += 1
        if depth > MAX_DEPTH or count > MAX_ITEMS * 128:
            raise ValueError("JSON exceeds nesting or item limit")
        if isinstance(item, Mapping):
            if any(not isinstance(k, str) for k in item):
                raise ValueError("JSON object keys must be strings")
            return {k: visit(v, depth + 1) for k, v in item.items()}
        if isinstance(item, list):
            return [visit(v, depth + 1) for v in item]
        if item is None or type(item) in {str, bool, int}:
            return item
        if type(item) is float and math.isfinite(item):
            return item
        raise ValueError("claims must contain only finite JSON values")

    result = visit(value, 0)
    if len(encode(result)) > MAX_JSON_BYTES:
        raise ValueError("JSON exceeds 16 MiB")
    return result


def pointer(parts: list[str]) -> str:
    return "".join("/" + p.replace("~", "~0").replace("/", "~1") for p in parts)


def pointer_parts(path: Any) -> list[str]:
    if not isinstance(path, str) or (path and not path.startswith("/")):
        raise ValueError("use a canonical JSON Pointer")
    if re.search(r"~(?![01])", path):
        raise ValueError("invalid JSON Pointer escape")
    parts = [p.replace("~1", "/").replace("~0", "~") for p in path.split("/")[1:]]
    if len(parts) > MAX_DEPTH or len(path.encode("utf-8")) > 16384:
        raise ValueError("JSON Pointer exceeds limit")
    return parts


def resolve(document: Any, path: str) -> Any:
    current = document
    for part in pointer_parts(path):
        if isinstance(current, list):
            if re.fullmatch(r"0|[1-9][0-9]*", part) is None:
                raise ValueError("array indexes must be canonical nonnegative integers")
            index = int(part)
            if index >= len(current):
                raise ValueError("claim path does not exist")
            current = current[index]
        elif isinstance(current, dict) and part in current:
            current = current[part]
        else:
            raise ValueError("claim path does not exist")
    return current


def flatten(document: Any) -> list[tuple[str, Any]]:
    result: list[tuple[str, Any]] = []

    def visit(value: Any, parts: list[str]) -> None:
        if isinstance(value, dict) and value:
            for key in sorted(value):
                visit(value[key], [*parts, key])
        elif isinstance(value, list) and value:
            for index, child in enumerate(value):
                visit(child, [*parts, str(index)])
        else:
            result.append((pointer(parts), value))
            if len(result) > MAX_ITEMS:
                raise ValueError("at most 4096 terminal claims are supported")

    visit(document, [])
    return sorted(result, key=lambda row: row[0])


def selection(document: Any, path: Any) -> str:
    if not isinstance(path, str):
        raise ValueError("claim selectors must be strings")
    if path == "" or path.startswith("/"):
        resolve(document, path)
        return path
    parts = path.split(".")
    if any(not part.strip() for part in parts):
        raise ValueError("dot paths must contain nonblank components")
    # A literal dotted key could mean a different claim: require a pointer.
    current = document
    for index, part in enumerate(parts):
        if isinstance(current, dict) and any(
            ".".join(parts[index : end + 1]) in current
            for end in range(index + 1, len(parts))
        ):
            raise ValueError("ambiguous dot path; use an explicit JSON Pointer")
        current = resolve(current, pointer([part]))
    return pointer(parts)


def disjoint(paths: list[str]) -> None:
    seen: set[str] = set()
    for path in sorted(paths):
        parts = pointer_parts(path)
        if path in seen or any(pointer(parts[:i]) in seen for i in range(len(parts))):
            raise ValueError("duplicate or overlapping claim paths")
        seen.add(path)


def bounded_read(path: Path, limit: int = MAX_BYTES) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("input exceeds size limit")
    return raw


def read_json(path: Path) -> Any:
    raw = bounded_read(path, MAX_JSON_BYTES)
    if path.suffix.lower() in {".jsonl", ".ndjson"}:
        lines = raw.splitlines()
        if (
            not lines
            or len(lines) > MAX_ITEMS
            or any(not line.strip() for line in lines)
        ):
            raise ValueError("JSONL requires 1 to 4096 nonblank records")
        value = [strict_json(line) for line in lines]
        if any(not isinstance(row, dict) for row in value):
            raise ValueError("JSONL records must be objects")
    else:
        value = strict_json(raw)
    return json_copy(value)


def _member_name(name: str, directory: bool) -> str:
    clean = name[:-1] if directory and name.endswith("/") else name
    parts = clean.split("/")
    if (
        not clean.strip()
        or len(clean) > 1024
        or "\\" in clean
        or ":" in clean
        or any(ord(c) < 32 or ord(c) == 127 for c in clean)
        or any(p in {"", ".", ".."} for p in parts)
        or any(p.endswith((" ", ".")) for p in parts)
        or any(
            re.match(r"(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", p)
            for p in parts
        )
        or PurePosixPath(clean).is_absolute()
    ):
        raise ValueError("unsafe archive member path")
    return clean + ("/" if directory else "")


def archive_members(raw: bytes, kind: str) -> dict[str, dict[str, Any]]:
    """Return bounded member bytes and strict metadata without extraction."""
    result: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    total = 0

    def add(name: str, data: bytes, metadata: dict[str, Any], size: int) -> None:
        nonlocal total
        identity = unicodedata.normalize("NFC", name.rstrip("/")).casefold()
        total += len(data)
        if identity in seen or len(result) >= MAX_ITEMS or total > MAX_BYTES:
            raise ValueError("duplicate, ambiguous or oversized archive members")
        if len(data) != size or len(data) > MAX_JSON_BYTES:
            raise ValueError("archive member exceeds size limit")
        seen.add(identity)
        result[name] = {"data": data, "metadata": metadata}

    try:
        if kind == "zip":
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                entries = archive.infolist()
                if not entries or len(entries) > MAX_ITEMS:
                    raise ValueError("invalid archive member count")
                for info in entries:
                    name = _member_name(info.orig_filename, info.is_dir())
                    mode = stat.S_IFMT(info.external_attr >> 16)
                    if (
                        info.filename != info.orig_filename
                        or info.flag_bits & 1
                        or mode not in {0, stat.S_IFREG, stat.S_IFDIR}
                        or info.file_size > MAX_JSON_BYTES
                        or total + info.file_size > MAX_BYTES
                    ):
                        raise ValueError("unsafe or oversized ZIP member")
                    with archive.open(info) as stream:
                        data = stream.read(MAX_JSON_BYTES + 1)
                    header = info.header_offset
                    name_size = int.from_bytes(raw[header + 26 : header + 28], "little")
                    extra_size = int.from_bytes(
                        raw[header + 28 : header + 30], "little"
                    )
                    extra_start = header + 30 + name_size
                    add(
                        name,
                        data,
                        {
                            "mtime": list(info.date_time),
                            "mode": info.external_attr,
                            "create_system": info.create_system,
                            "create_version": info.create_version,
                            "extract_version": info.extract_version,
                            "flag_bits": info.flag_bits,
                            "internal_attr": info.internal_attr,
                            "compression": info.compress_type,
                            "comment": info.comment.hex(),
                            "extra": info.extra.hex(),
                            "local_extra": raw[
                                extra_start : extra_start + extra_size
                            ].hex(),
                        },
                        info.file_size,
                    )
        else:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tar:
                for member in tar:
                    if not (member.isfile() or member.isdir()):
                        raise ValueError("TAR links and special members are forbidden")
                    name = _member_name(member.name, member.isdir())
                    if member.size > MAX_JSON_BYTES or total + member.size > MAX_BYTES:
                        raise ValueError("oversized TAR member")
                    tar_stream = tar.extractfile(member) if member.isfile() else None
                    if tar_stream is None:
                        data = b""
                    else:
                        with tar_stream:
                            data = tar_stream.read(MAX_JSON_BYTES + 1)
                    add(
                        name,
                        data,
                        {
                            "mtime": member.mtime,
                            "mode": member.mode,
                            "uid": member.uid,
                            "gid": member.gid,
                            "uname": member.uname,
                            "gname": member.gname,
                            "pax_headers": member.pax_headers,
                        },
                        member.size,
                    )
                if not result:
                    raise ValueError("empty TAR archive")
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, RuntimeError) as exc:
        raise ValueError("invalid archive") from exc
    files = {
        unicodedata.normalize("NFC", name).casefold()
        for name in result
        if not name.endswith("/")
    }
    for name in result:
        parts = name.rstrip("/").split("/")
        if any(
            unicodedata.normalize("NFC", "/".join(parts[:i])).casefold() in files
            for i in range(1, len(parts))
        ):
            raise ValueError("archive file/directory prefix collision")
    return dict(sorted(result.items()))


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()
