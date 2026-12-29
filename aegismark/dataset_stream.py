"""Single-pass JSONL provenance and profiling with bounded RAM and disk indexes.

Rows are UTF-8 JSON objects; blank physical lines are ignored. Canonical object
digests preserve row order but normalize key order and JSON whitespace. A signed,
domain-separated indexed Merkle root authenticates the disk-streamed sidecar.
Schema metadata is capped at 32 KiB; SQLite uses a fixed 2 MiB page cache.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any, BinaryIO, cast

from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import sign_statement
from aegismark.dataset import _STEALTH, _VISIBLE, _destination, _trust
from aegismark.stream import _check_stable, _JsonStream, _regular, _snapshot
from aegismark.trust._validation import digest, integer, strict_json, text
from aegismark.trust._validation import timestamp as epoch
from aegismark.trust.keyring import Keyring

DEFAULT_MAX_LINE_BYTES = 1024 * 1024
MAX_LINE_BYTES = 64 * 1024 * 1024
MAX_SCHEMA_BYTES = 32768
MAX_SCHEMA_VARIANTS = 128
_DOMAIN = b"AegisMark/dataset-stream/v1\0"
_SUFFIX = ".aegismark-dataset-stream.json"
_FIELDS = {
    "schema_version",
    "kind",
    "file_name",
    "owner",
    "timestamp",
    "format",
    "hash_algorithm",
    "merkle_algorithm",
    "max_line_bytes",
    "row_count",
    "file_size",
    "whole_sha256",
    "row_merkle_root",
    "schema_variants",
    "schema_fingerprint",
}

__all__ = [
    "DEFAULT_MAX_LINE_BYTES",
    "MAX_LINE_BYTES",
    "stream_sign_jsonl",
    "stream_verify_jsonl",
    "read_stream_dataset_provenance",
    "profile_jsonl_corpus",
    "render_corpus_profile",
]


def _line_bound(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= MAX_LINE_BYTES:
        raise ValueError("max_line_bytes must be an integer from 1 to 67108864")
    return value


class _RowMerkle:
    def __init__(self) -> None:
        self.frontier: list[bytes | None] = []
        self.count = 0

    def add(self, hexdigest: str) -> None:
        integer(self.count + 1, "row_count")
        node = hashlib.sha256(
            _DOMAIN
            + b"leaf\0"
            + self.count.to_bytes(8, "big")
            + bytes.fromhex(hexdigest)
        ).digest()
        self.count += 1
        level = 0
        while level < len(self.frontier) and self.frontier[level] is not None:
            left = self.frontier[level]
            assert left is not None
            node = hashlib.sha256(_DOMAIN + b"node\0" + left + node).digest()
            self.frontier[level] = None
            level += 1
        if level == len(self.frontier):
            self.frontier.append(node)
        else:
            self.frontier[level] = node

    def root(self) -> str:
        result = None
        for node in self.frontier:
            if node is not None:
                result = (
                    node
                    if result is None
                    else hashlib.sha256(_DOMAIN + b"node\0" + node + result).digest()
                )
        return (result or hashlib.sha256(_DOMAIN + b"empty\0").digest()).hex()


def _canonical_value(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _schema_fingerprint(variants: list[dict[str, Any]]) -> str:
    return hashlib.sha256(
        _DOMAIN + b"schema\0" + _canonical_value([v["fields"] for v in variants])
    ).hexdigest()


def _validate_variants(value: Any, rows: int) -> None:
    if not isinstance(value, list) or len(value) > MAX_SCHEMA_VARIANTS:
        raise ValueError("at most 128 schema variants are supported")
    if len(_canonical_value(value)) > MAX_SCHEMA_BYTES:
        raise ValueError("schema variants exceed 32 KiB metadata bound")
    keys = []
    count = 0
    for variant in value:
        if not isinstance(variant, dict) or set(variant) != {"fields", "row_count"}:
            raise ValueError("invalid schema variant")
        fields = variant["fields"]
        if (
            not isinstance(fields, list)
            or any(not isinstance(f, str) for f in fields)
            or fields != sorted(set(fields))
        ):
            raise ValueError("schema fields must be sorted unique strings")
        number = integer(variant["row_count"], "schema row_count")
        if not number:
            raise ValueError("schema row_count must be positive")
        count += number
        keys.append(_canonical_value(fields))
    if keys != sorted(set(keys)) or count != rows:
        raise ValueError("schema variants must be sorted, unique and cover every row")


def _validate_statement(value: Any) -> None:
    if not isinstance(value, dict) or set(value) != _FIELDS:
        raise ValueError("invalid streaming dataset statement fields")
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or value["kind"] != "dataset-stream"
        or value["format"] != "jsonl"
        or value["hash_algorithm"] != "sha256"
        or value["merkle_algorithm"] != "aegismark-dataset-stream-v1"
    ):
        raise ValueError("unsupported streaming dataset schema or algorithm")
    text(value["file_name"], "file_name")
    if (
        not isinstance(value["owner"], str)
        or len(value["owner"].encode("utf-8")) > 1024
    ):
        raise ValueError("owner must be text of at most 1024 UTF-8 bytes")
    integer(value["timestamp"], "timestamp", 2**32 - 1)
    _line_bound(value["max_line_bytes"])
    integer(value["file_size"], "file_size")
    rows = integer(value["row_count"], "row_count")
    _validate_variants(value["schema_variants"], rows)
    if value["schema_fingerprint"] != _schema_fingerprint(value["schema_variants"]):
        raise ValueError("schema fingerprint mismatch")
    digest(value["whole_sha256"], "whole_sha256")
    digest(value["row_merkle_root"], "row_merkle_root")


def _strings(value: Any) -> Iterator[str]:
    """Visit strings in nested field values, bounded by the current row."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _scan(
    source: Path, bound: int, index: BinaryIO, *, duplicates: bool = False
) -> dict[str, Any]:
    _regular(source)
    with tempfile.TemporaryDirectory(prefix="aegismark-jsonl-") as directory:
        database = sqlite3.connect(str(Path(directory) / "index.sqlite"))
        try:
            database.execute("PRAGMA cache_size=-2048")
            database.execute("PRAGMA temp_store=FILE")
            database.execute(
                "CREATE TABLE schemas (fields BLOB PRIMARY KEY, n INTEGER)"
            )
            if duplicates:
                database.execute(
                    "CREATE TABLE digests (hash BLOB PRIMARY KEY, n INTEGER)"
                )
            tree, whole = _RowMerkle(), hashlib.sha256()
            size = maximum = lines = blank = schema_bytes = schema_count = 0
            visible = stealth = visible_rows = stealth_rows = 0
            with source.open("rb") as stream:
                before = _snapshot(source, stream)
                while raw := stream.readline(bound + 1):
                    if len(raw) > bound:
                        raise ValueError(
                            f"physical line {lines} exceeds max_line_bytes"
                        )
                    size += len(raw)
                    integer(size, "file_size")
                    maximum = max(maximum, len(raw))
                    whole.update(raw)
                    content = raw.removeprefix(b"\xef\xbb\xbf") if lines == 0 else raw
                    lines += 1
                    if not content.strip():
                        blank += 1
                        continue
                    row = strict_json(content)
                    if not isinstance(row, dict):
                        raise ValueError(
                            f"JSONL physical line {lines - 1} must be an object"
                        )
                    hexdigest = hashlib.sha256(
                        _DOMAIN + b"row\0" + canonical_json(row)
                    ).hexdigest()
                    tree.add(hexdigest)
                    index.write(hexdigest.encode("ascii") + b"\n")
                    fields = _canonical_value(sorted(row))
                    found = database.execute(
                        "SELECT n FROM schemas WHERE fields=?", (fields,)
                    ).fetchone()
                    if found is None:
                        schema_count += 1
                        schema_bytes += len(fields) + 64
                        if (
                            schema_count > MAX_SCHEMA_VARIANTS
                            or schema_bytes > MAX_SCHEMA_BYTES
                        ):
                            raise ValueError(
                                "schema variants exceed bounded metadata budget"
                            )
                        database.execute("INSERT INTO schemas VALUES (?,1)", (fields,))
                    else:
                        database.execute(
                            "UPDATE schemas SET n=n+1 WHERE fields=?", (fields,)
                        )
                    if duplicates:
                        database.execute(
                            "INSERT INTO digests VALUES (?,1) ON CONFLICT(hash) "
                            "DO UPDATE SET n=n+1",
                            (bytes.fromhex(hexdigest),),
                        )
                        row_visible = row_stealth = 0
                        for value in _strings(row):
                            row_visible += sum(1 for _ in _VISIBLE.finditer(value))
                            row_stealth += sum(1 for _ in _STEALTH.finditer(value))
                        visible += row_visible
                        stealth += row_stealth
                        visible_rows += bool(row_visible)
                        stealth_rows += bool(row_stealth)
                    if tree.count % 4096 == 0:
                        database.commit()
                _check_stable(source, stream, before, size)
            variants = [
                {"fields": json.loads(fields), "row_count": n}
                for fields, n in database.execute(
                    "SELECT fields,n FROM schemas ORDER BY fields"
                )
            ]
            _validate_variants(variants, tree.count)
            result = {
                "row_count": tree.count,
                "file_size": size,
                "whole_sha256": whole.hexdigest(),
                "row_merkle_root": tree.root(),
                "schema_variants": variants,
                "schema_fingerprint": _schema_fingerprint(variants),
                "line_count": lines,
                "blank_line_count": blank,
                "total_line_bytes": size,
                "max_line_bytes": maximum,
                "mean_line_bytes": size / lines if lines else 0.0,
            }
            if duplicates:
                unique = database.execute("SELECT COUNT(*) FROM digests").fetchone()[0]
                result.update(
                    unique_row_count=unique,
                    duplicate_row_count=tree.count - unique,
                    duplicate_row_rate=(tree.count - unique) / tree.count
                    if tree.count
                    else 0.0,
                    visible_marker_count=visible,
                    stealth_marker_count=stealth,
                    rows_with_visible_markers=visible_rows,
                    rows_with_stealth_markers=stealth_rows,
                )
            index.seek(0)
            return result
        finally:
            database.close()


def _read_index(path: Path, index: BinaryIO) -> dict[str, Any]:
    seen: set[str] = set()
    envelope: Any = None
    tree = _RowMerkle()
    _regular(path)
    with path.open("r", encoding="utf-8", newline="") as source:
        reader = _JsonStream(source)
        reader.token("{")
        while reader.peek() != "}":
            field = reader.value()
            if (
                not isinstance(field, str)
                or field in seen
                or field not in {"provenance", "row_digests"}
            ):
                raise ValueError("invalid or duplicate streaming dataset sidecar field")
            seen.add(field)
            reader.token(":")
            if field == "provenance":
                envelope = reader.value()
            else:
                reader.token("[")
                while reader.peek() != "]":
                    value = digest(reader.value(), "row digest")
                    tree.add(value)
                    index.write(value.encode("ascii") + b"\n")
                    if reader.peek() != ",":
                        break
                    reader.token(",")
                    if reader.peek() == "]":
                        raise ValueError("trailing comma in row index")
                reader.token("]")
            if reader.peek() != ",":
                break
            reader.token(",")
            if reader.peek() == "}":
                raise ValueError("trailing comma in streaming dataset sidecar")
        reader.token("}")
        if reader.peek() or seen != {"provenance", "row_digests"}:
            raise ValueError("invalid streaming dataset sidecar structure")
    if not isinstance(envelope, dict):
        raise ValueError("provenance must be a signature envelope")
    _validate_statement(envelope.get("statement"))
    statement = envelope["statement"]
    if (
        tree.count != statement["row_count"]
        or tree.root() != statement["row_merkle_root"]
    ):
        raise ValueError("row digest index does not match signed Merkle root/count")
    index.seek(0)
    return envelope


def read_stream_dataset_provenance(sidecar: str | Path) -> dict[str, Any]:
    """Validate the complete disk-backed row index without asserting trust."""
    with tempfile.TemporaryFile() as index:
        return _read_index(Path(sidecar), cast(BinaryIO, index))


def _write_sidecar(path: Path, envelope: dict[str, Any], index: BinaryIO) -> None:
    encoded = canonical_json(envelope)
    if len(encoded) > 65536:
        raise ValueError("signature metadata exceeds 64 KiB")
    fd, name = tempfile.mkstemp(prefix=".aegismark-jsonl-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(b'{"provenance":' + encoded + b',"row_digests":[\n')
            index.seek(0)
            first = True
            for line in index:
                if not first:
                    output.write(b",\n")
                output.write(b'"' + line.strip() + b'"')
                first = False
            output.write(b"\n]}\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def stream_sign_jsonl(
    path: str | Path,
    secret: Secret | None = None,
    *,
    signing_key: bytes | None = None,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    output: str | Path | None = None,
    owner: str = "",
    timestamp: int | None = None,
) -> dict[str, Any]:
    """Sign one pass of JSONL, atomically publishing a detached disk-streamed index."""
    source = Path(path)
    destination = _destination(source, output, suffix=_SUFFIX)
    bound = _line_bound(max_line_bytes)
    statement = {
        "schema_version": 1,
        "kind": "dataset-stream",
        "format": "jsonl",
        "file_name": source.name,
        "owner": owner,
        "timestamp": epoch(timestamp),
        "hash_algorithm": "sha256",
        "merkle_algorithm": "aegismark-dataset-stream-v1",
        "max_line_bytes": bound,
        "row_count": 0,
        "file_size": 0,
        "whole_sha256": "0" * 64,
        "row_merkle_root": "0" * 64,
        "schema_variants": [],
        "schema_fingerprint": _schema_fingerprint([]),
    }
    _validate_statement(statement)
    sign_statement(statement, "dataset-stream", secret=secret, signing_key=signing_key)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile(dir=destination.parent) as index:
        scanned = _scan(source, bound, cast(BinaryIO, index))
        statement.update(
            {k: v for k, v in scanned.items() if k in _FIELDS and k != "max_line_bytes"}
        )
        _validate_statement(statement)
        envelope = sign_statement(
            statement, "dataset-stream", secret=secret, signing_key=signing_key
        )
        _write_sidecar(destination, envelope, cast(BinaryIO, index))
    return {"output": str(destination), "provenance": envelope}


def stream_verify_jsonl(
    path: str | Path,
    secret: Secret | None = None,
    *,
    sidecar: str | Path | None = None,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_reported_rows: int = 1024,
) -> dict[str, Any]:
    """Verify trust, schema and indexed canonical rows; cap positional diagnostics.

    Byte equality is a separate verdict. Insertions/deletions in the middle shift
    later positions; these diagnostics do not claim edit-distance alignment.
    """
    result: dict[str, Any] = {
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "content_matches": False,
        "byte_matches": False,
        "reason": "",
        "tampered_rows": [],
        "missing_rows": [],
        "added_rows": [],
        "tampered_row_count": 0,
        "missing_row_count": 0,
        "added_row_count": 0,
        "mismatched_row_count": 0,
        "localization_truncated": False,
        "verification_scope": "canonical-jsonl-rows; exact bytes reported separately",
    }
    try:
        bound = _line_bound(max_line_bytes)
        if type(max_reported_rows) is not int or not 1 <= max_reported_rows <= 100000:
            raise ValueError("max_reported_rows must be an integer from 1 to 100000")
        source = Path(path)
        receipt = Path(sidecar) if sidecar is not None else Path(str(source) + _SUFFIX)
        with tempfile.TemporaryFile() as expected, tempfile.TemporaryFile() as actual:
            envelope = _read_index(receipt, cast(BinaryIO, expected))
            trust = _trust(envelope, "dataset-stream", secret, public_key, keyring)
            result.update(trust, verification_passed=False)
            if not trust["verification_passed"]:
                return result
            statement = envelope["statement"]
            scanned = _scan(source, bound, cast(BinaryIO, actual))
            reported = number = 0
            while True:
                left, right = expected.readline(66), actual.readline(66)
                if not left and not right:
                    break
                if left != right:
                    field = (
                        "added" if not left else "missing" if not right else "tampered"
                    )
                    result[field + "_row_count"] += 1
                    result["mismatched_row_count"] += 1
                    if reported < max_reported_rows:
                        result[field + "_rows"].append(number)
                        reported += 1
                    else:
                        result["localization_truncated"] = True
                number += 1
            schema_matches = scanned["schema_variants"] == statement["schema_variants"]
            matches = (
                schema_matches
                and scanned["row_count"] == statement["row_count"]
                and scanned["row_merkle_root"] == statement["row_merkle_root"]
                and result["mismatched_row_count"] == 0
            )
            result.update(
                verification_passed=matches,
                content_matches=matches,
                byte_matches=scanned["whole_sha256"] == statement["whole_sha256"],
                schema_matches=schema_matches,
                row_count=scanned["row_count"],
                expected_row_count=statement["row_count"],
                row_merkle_root=scanned["row_merkle_root"],
                whole_sha256=scanned["whole_sha256"],
                reason=""
                if matches
                else "canonical JSONL rows differ from signed provenance",
            )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        sqlite3.Error,
    ) as exc:
        result.update(verification_passed=False, reason=str(exc))
    return result


def profile_jsonl_corpus(
    path: str | Path, *, max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
) -> dict[str, Any]:
    """Profile rows once; duplicate rate is (rows - unique canonical rows) / rows.

    Physical line-byte statistics include blank lines, terminators and the BOM.
    Marker counts describe syntax presence in nested string values, not trust.
    """
    with tempfile.TemporaryFile() as index:
        scanned = _scan(
            Path(path),
            _line_bound(max_line_bytes),
            cast(BinaryIO, index),
            duplicates=True,
        )
    return {
        "schema_version": 1,
        "kind": "aegismark-jsonl-profile",
        "format": "jsonl",
        "line_byte_limit": max_line_bytes,
        **scanned,
        "marker_scope": "syntactic-presence-only; no watermark authentication",
    }


def render_corpus_profile(profile: Mapping[str, Any], format: str = "json") -> str:
    """Render deterministic JSON or fenced, injection-safe Markdown."""
    raw = json.dumps(
        dict(profile), ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False
    )
    if format == "json":
        return raw + "\n"
    if format == "markdown":
        fence = chr(96) * 3
        return (
            "# JSONL corpus profile\n\n"
            + fence
            + "json\n"
            + raw.replace(chr(96), "\\u0060")
            + "\n"
            + fence
            + "\n"
        )
    raise ValueError("format must be json or markdown")
