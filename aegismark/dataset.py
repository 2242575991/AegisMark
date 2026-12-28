"""Canonical row provenance and independently recoverable dataset watermarks.

JSONL object whitespace/key order and CSV/TSV quoting/record newlines are
normalized. Cell text is preserved exactly. All row diagnostics are zero based.
Watermarks authenticate each original row and provenance, not subset completeness.
"""

from __future__ import annotations

import base64
import csv
import difflib
import hashlib
import io
import math
import re
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import sign_statement, verify_statement
from aegismark.io_utils import atomic_write
from aegismark.stream import _regular
from aegismark.trust._validation import digest, integer, strict_json, text
from aegismark.trust._validation import timestamp as epoch
from aegismark.trust.keyring import Keyring, key_id, load_keyring, receipt_public_key

__all__ = [
    "sign_dataset",
    "verify_dataset",
    "read_dataset_provenance",
    "watermark_dataset",
    "detect_dataset",
]

_DOMAIN = b"AegisMark/dataset-rows/v1\0"
_VISIBLE = re.compile(r"\[aegismark:v1:([A-Za-z0-9_-]+)\]")
_STEALTH = re.compile("\u2063\u2060([\ufe00-\ufe0f]+)\u2060\u2063")
_FIELDS = {
    "schema_version",
    "kind",
    "file_name",
    "owner",
    "timestamp",
    "format",
    "columns",
    "schema_fingerprint",
    "row_count",
    "hash_algorithm",
    "merkle_algorithm",
    "whole_sha256",
    "row_merkle_root",
}
_WATERMARK_FIELDS = {
    "schema_version",
    "kind",
    "owner",
    "asset_id",
    "timestamp",
    "format",
    "columns",
    "schema_columns",
    "source_row_merkle_root",
    "source_row_count",
    "schema_fingerprint",
    "density",
    "stealth",
    "row_index",
    "row_sha256",
}


def _format(path: Path, format: str | None) -> str:
    if format is not None and (not isinstance(format, str) or not format):
        raise ValueError("dataset format must be jsonl, csv or tsv")
    value = (format or path.suffix.lstrip(".")).lower()
    if value == "ndjson":
        value = "jsonl"
    if value not in {"jsonl", "csv", "tsv"}:
        raise ValueError("dataset format must be jsonl, csv or tsv")
    return value


def _read(
    path: Path, format: str | None = None
) -> tuple[str, list[str], list[dict[str, Any]], bytes]:
    _regular(path)
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    if (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        raise ValueError("dataset changed while reading")
    kind = _format(path, format)
    rows: list[dict[str, Any]] = []
    content = raw.decode("utf-8-sig")
    if kind == "jsonl":
        for line in content.split("\n"):
            if not line.strip():
                continue
            value = strict_json(line.encode("utf-8"))
            if not isinstance(value, dict):
                raise ValueError("each JSONL row must be an object")
            rows.append(value)
        columns = sorted({key for row in rows for key in row})
    else:
        reader = csv.reader(
            io.StringIO(content, newline=""),
            delimiter="," if kind == "csv" else "\t",
            strict=True,
        )
        try:
            columns = next(reader)
            if (
                not columns
                or any(not key for key in columns)
                or len(set(columns)) != len(columns)
            ):
                raise ValueError("CSV/TSV requires unique nonempty column names")
            for values in reader:
                if not values:
                    continue
                if len(values) != len(columns):
                    raise ValueError("CSV/TSV row width differs from the header")
                rows.append(dict(zip(columns, values, strict=True)))
        except StopIteration as exc:
            raise ValueError("CSV/TSV requires a header") from exc
        except csv.Error as exc:
            raise ValueError(f"invalid CSV/TSV: {exc}") from exc
    return kind, columns, rows, raw


def _schema(kind: str, columns: list[str]) -> str:
    return hashlib.sha256(
        _DOMAIN + b"schema\0" + canonical_json({"format": kind, "columns": columns})
    ).hexdigest()


def _row_hash(row: dict[str, Any]) -> str:
    return hashlib.sha256(_DOMAIN + b"row\0" + canonical_json(row)).hexdigest()


def _root(hashes: list[str]) -> str:
    nodes = [
        hashlib.sha256(
            _DOMAIN + b"leaf\0" + i.to_bytes(8, "big") + bytes.fromhex(value)
        ).digest()
        for i, value in enumerate(hashes)
    ]
    if not nodes:
        return hashlib.sha256(_DOMAIN + b"empty\0").hexdigest()
    while len(nodes) > 1:
        nodes = [
            hashlib.sha256(_DOMAIN + b"node\0" + nodes[i] + nodes[i + 1]).digest()
            if i + 1 < len(nodes)
            else nodes[i]
            for i in range(0, len(nodes), 2)
        ]
    return nodes[0].hex()


def _validate(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"provenance", "row_digests"}:
        raise ValueError("invalid dataset sidecar fields")
    envelope = value["provenance"]
    statement = envelope.get("statement") if isinstance(envelope, dict) else None
    if not isinstance(statement, dict) or set(statement) != _FIELDS:
        raise ValueError("invalid dataset provenance statement")
    if (
        type(statement["schema_version"]) is not int
        or statement["schema_version"] != 1
        or statement["kind"] != "dataset"
        or statement["hash_algorithm"] != "sha256"
        or statement["merkle_algorithm"] != "aegismark-dataset-rows-v1"
    ):
        raise ValueError("unsupported dataset provenance schema or algorithm")
    text(statement["file_name"], "file_name")
    if (
        not isinstance(statement["owner"], str)
        or len(statement["owner"].encode("utf-8")) > 1024
    ):
        raise ValueError("owner must be text of at most 1024 UTF-8 bytes")
    integer(statement["timestamp"], "timestamp", 2**32 - 1)
    kind = _format(Path("dataset"), statement["format"])
    columns = statement["columns"]
    if (
        not isinstance(columns, list)
        or any(not isinstance(c, str) for c in columns)
        or len(set(columns)) != len(columns)
    ):
        raise ValueError("invalid dataset columns")
    if kind == "jsonl" and columns != sorted(columns):
        raise ValueError("JSONL columns must be sorted")
    if statement["schema_fingerprint"] != _schema(kind, columns):
        raise ValueError("dataset schema fingerprint mismatch")
    hashes = value["row_digests"]
    if not isinstance(hashes, list) or len(hashes) != integer(
        statement["row_count"], "row_count"
    ):
        raise ValueError("dataset row digest count mismatch")
    for item in hashes:
        digest(item, "row digest")
    digest(statement["whole_sha256"])
    if digest(statement["row_merkle_root"]) != _root(hashes):
        raise ValueError("row digest index does not match signed Merkle root")
    return envelope


def read_dataset_provenance(sidecar: str | Path) -> dict[str, Any]:
    """Validate the row index and signed summary structure without asserting trust."""
    return _validate(strict_json(Path(sidecar).read_bytes()))


def _trust(
    envelope: dict[str, Any],
    context: str,
    secret: Secret | None,
    public_key: bytes | None,
    keyring: Keyring | str | Path | None,
) -> dict[str, Any]:
    policy = load_keyring(keyring)
    result = verify_statement(
        envelope,
        context,
        secret=secret,
        public_key=receipt_public_key(envelope, public_key, policy),
    )
    result["algorithm"] = envelope.get("algorithm")
    result["keyring_configured"] = policy is not None
    if envelope.get("algorithm") == "Ed25519":
        result["key_id"] = key_id(envelope["public_key_pem"])
        result["trust_state"] = "pinned" if result["key_trusted"] else "untrusted"
    if policy is not None:
        if envelope.get("algorithm") != "Ed25519":
            result.update(
                verification_passed=False,
                key_trusted=False,
                reason="keyring requires Ed25519 provenance",
            )
        else:
            verdict = policy.evaluate_trust(envelope["public_key_pem"])
            passed = result["verification_passed"] and verdict["key_trusted"]
            pinned = result["key_trusted"]
            result.update(verdict, verification_passed=passed)
            result["key_trusted"] = pinned and verdict["key_trusted"]
            if not verdict["key_trusted"]:
                result["reason"] = verdict["trust_reason"] or "key is not trusted"
    return result


def _destination(
    source: Path, output: str | Path | None, *, suffix: str = ".aegismark.json"
) -> Path:
    destination = Path(output) if output is not None else Path(str(source) + suffix)
    if destination.resolve() == source.resolve() or (
        destination.exists() and destination.samefile(source)
    ):
        raise ValueError("dataset output must not overwrite its input")
    return destination


def sign_dataset(
    path: str | Path,
    secret: Secret | None = None,
    *,
    signing_key: bytes | None = None,
    output: str | Path | None = None,
    format: str | None = None,
    owner: str = "",
    timestamp: int | None = None,
) -> dict[str, Any]:
    """Write deterministic canonical row digests and a signed detached summary."""
    source = Path(path)
    destination = _destination(source, output)
    kind, columns, rows, raw = _read(source, format)
    hashes = [_row_hash(row) for row in rows]
    statement = {
        "schema_version": 1,
        "kind": "dataset",
        "file_name": source.name,
        "owner": owner,
        "timestamp": epoch(timestamp),
        "format": kind,
        "columns": columns,
        "schema_fingerprint": _schema(kind, columns),
        "row_count": len(rows),
        "hash_algorithm": "sha256",
        "merkle_algorithm": "aegismark-dataset-rows-v1",
        "whole_sha256": hashlib.sha256(raw).hexdigest(),
        "row_merkle_root": _root(hashes),
    }
    envelope = sign_statement(
        statement, "dataset", secret=secret, signing_key=signing_key
    )
    sidecar = {"provenance": envelope, "row_digests": hashes}
    _validate(sidecar)
    atomic_write(destination, canonical_json(sidecar) + b"\n")
    return {"output": str(destination), "provenance": envelope}


def _localize(expected: list[str], actual: list[str]) -> dict[str, Any]:
    modified: list[int] = []
    inserted: list[int] = []
    deleted: list[int] = []
    replacements: list[tuple[list[int], list[int]]] = []
    for operation, a, b, c, d in difflib.SequenceMatcher(
        a=expected, b=actual, autojunk=False
    ).get_opcodes():
        if operation == "replace":
            replacements.append((list(range(a, b)), list(range(c, d))))
        elif operation == "delete":
            deleted.extend(range(a, b))
        elif operation == "insert":
            inserted.extend(range(c, d))
    # Pair relocated identical rows before interpreting unmatched replacements.
    old = deleted + [i for left, _ in replacements for i in left]
    new = inserted + [i for _, right in replacements for i in right]
    positions: dict[str, deque[int]] = defaultdict(deque)
    for i in sorted(old):
        positions[expected[i]].append(i)
    moved: list[dict[str, int]] = []
    used_old: set[int] = set()
    used_new: set[int] = set()
    for i in sorted(new):
        if positions[actual[i]]:
            j = positions[actual[i]].popleft()
            moved.append({"from": j, "to": i})
            used_old.add(j)
            used_new.add(i)
    deleted = [i for i in deleted if i not in used_old]
    inserted = [i for i in inserted if i not in used_new]
    for left, right in replacements:
        left = [i for i in left if i not in used_old]
        right = [i for i in right if i not in used_new]
        paired = min(len(left), len(right))
        modified.extend(right[:paired])
        deleted.extend(left[paired:])
        inserted.extend(right[paired:])
    return {
        "modified_rows": sorted(modified),
        "inserted_rows": sorted(inserted),
        "deleted_rows": sorted(deleted),
        "reordered_rows": sorted(moved, key=lambda row: (row["from"], row["to"])),
    }


def verify_dataset(
    path: str | Path,
    secret: Secret | None = None,
    *,
    sidecar: str | Path | None = None,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
    format: str | None = None,
) -> dict[str, Any]:
    """Verify trust and canonical content, retaining a separate exact-byte verdict."""
    result: dict[str, Any] = {
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "content_matches": False,
        "byte_matches": False,
        "reason": "",
        "modified_rows": [],
        "inserted_rows": [],
        "deleted_rows": [],
        "reordered_rows": [],
        "verification_scope": "canonical-dataset-rows",
    }
    try:
        source = Path(path)
        value = strict_json(
            (
                Path(sidecar)
                if sidecar is not None
                else Path(str(source) + ".aegismark.json")
            ).read_bytes()
        )
        envelope = _validate(value)
        trust = _trust(envelope, "dataset", secret, public_key, keyring)
        result.update(trust)
        if not trust["verification_passed"]:
            return result
        result["verification_passed"] = False
        statement = envelope["statement"]
        kind, columns, rows, raw = _read(source, format or statement["format"])
        hashes = [_row_hash(row) for row in rows]
        schema_matches = (
            kind == statement["format"]
            and _schema(kind, columns) == statement["schema_fingerprint"]
        )
        matches = (
            schema_matches
            and _root(hashes) == statement["row_merkle_root"]
            and len(rows) == statement["row_count"]
        )
        result.update(_localize(value["row_digests"], hashes))
        result.update(
            verification_passed=matches,
            content_matches=matches,
            byte_matches=hashlib.sha256(raw).hexdigest() == statement["whole_sha256"],
            schema_matches=schema_matches,
            row_count=len(rows),
            expected_row_count=statement["row_count"],
            row_merkle_root=_root(hashes),
            whole_sha256=hashlib.sha256(raw).hexdigest(),
            format=kind,
            columns=columns,
            reason=""
            if matches
            else "canonical dataset rows differ from signed provenance",
        )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
    ) as exc:
        result.update(verification_passed=False, reason=str(exc))
    return result


def _strip(value: str) -> str:
    return _STEALTH.sub("", _VISIBLE.sub("", value))


def _validate_watermark(statement: Any, kind: str) -> None:
    if (
        not isinstance(statement, dict)
        or set(statement) != _WATERMARK_FIELDS
        or statement["kind"] != "dataset-watermark"
        or type(statement["schema_version"]) is not int
        or statement["schema_version"] != 1
        or statement["format"] != kind
    ):
        raise ValueError("invalid dataset watermark statement")
    for field in ("columns", "schema_columns"):
        values = statement[field]
        if (
            not isinstance(values, list)
            or not values
            or any(not isinstance(c, str) for c in values)
            or len(set(values)) != len(values)
        ):
            raise ValueError("invalid watermark columns")
    if not set(statement["columns"]) <= set(statement["schema_columns"]):
        raise ValueError("selected columns are absent from watermark schema")
    integer(statement["timestamp"], "timestamp", 2**32 - 1)
    text(statement["asset_id"], "asset_id")
    if (
        not isinstance(statement["owner"], str)
        or len(statement["owner"].encode("utf-8")) > 1024
    ):
        raise ValueError("invalid watermark owner")
    density = statement["density"]
    if (
        isinstance(density, bool)
        or not isinstance(density, (int, float))
        or not math.isfinite(density)
        or not 0 < density <= 1
        or type(statement["stealth"]) is not bool
    ):
        raise ValueError("invalid watermark density or stealth mode")
    for field in ("schema_fingerprint", "source_row_merkle_root", "row_sha256"):
        digest(statement[field], field)
    if integer(statement["row_index"], "row_index") >= integer(
        statement["source_row_count"], "source_row_count"
    ):
        raise ValueError("watermark row index is outside the source")


def _encode(envelope: dict[str, Any], stealth: bool) -> str:
    raw = canonical_json(envelope)
    if stealth:
        return (
            "\u2063\u2060"
            + "".join(chr(0xFE00 + n) for byte in raw for n in (byte >> 4, byte & 15))
            + "\u2060\u2063"
        )
    return (
        "[aegismark:v1:"
        + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        + "]"
    )


def _markers(value: str) -> list[dict[str, Any]]:
    found = []
    for match in _VISIBLE.finditer(value):
        encoded = match[1]
        found.append(
            strict_json(
                base64.b64decode(
                    encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True
                )
            )
        )
    for match in _STEALTH.finditer(value):
        encoded = match[1]
        if len(encoded) % 2:
            raise ValueError("invalid stealth watermark encoding")
        found.append(
            strict_json(
                bytes(
                    (ord(encoded[i]) - 0xFE00) * 16 + ord(encoded[i + 1]) - 0xFE00
                    for i in range(0, len(encoded), 2)
                )
            )
        )
    return found


def _serialize(kind: str, columns: list[str], rows: list[dict[str, Any]]) -> bytes:
    if kind == "jsonl":
        return b"".join(canonical_json(row) + b"\n" for row in rows)
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(
        stream,
        fieldnames=columns,
        delimiter="," if kind == "csv" else "\t",
        lineterminator="\n",
    )
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("utf-8")


def watermark_dataset(
    path: str | Path,
    secret: Secret | None = None,
    *,
    signing_key: bytes | None = None,
    output: str | Path,
    columns: list[str] | tuple[str, ...],
    density: float = 1.0,
    stealth: bool = False,
    format: str | None = None,
    owner: str = "",
    asset_id: str = "",
    timestamp: int | None = None,
) -> dict[str, Any]:
    """Append a self-contained signed row marker to selected top-level text fields.

    Density selects rows deterministically; every chosen field on a selected row
    carries the complete marker, so extraction needs neither sidecar nor source.
    """
    if (
        isinstance(density, bool)
        or not isinstance(density, (int, float))
        or not math.isfinite(density)
        or not 0 < density <= 1
    ):
        raise ValueError("density must be a finite number in (0, 1]")
    if type(stealth) is not bool:
        raise ValueError("stealth must be boolean")
    if (
        not isinstance(columns, (list, tuple))
        or not columns
        or any(not isinstance(c, str) for c in columns)
        or len(set(columns)) != len(columns)
    ):
        raise ValueError("select unique text columns")
    source = Path(path)
    destination = _destination(source, output)
    kind, fields, rows, _ = _read(source, format)
    if _format(destination, format) != kind:
        raise ValueError("watermark output must retain the dataset format")
    if any(c not in fields for c in columns) or any(
        not isinstance(row.get(c), str) for row in rows for c in columns
    ):
        raise ValueError("selected fields must exist and contain text in every row")
    if any(
        _strip(value) != value or "[aegismark:v1:" in value or "\u2063\u2060" in value
        for row in rows
        for value in row.values()
        if isinstance(value, str)
    ):
        raise ValueError("dataset already contains watermark markers")
    if (
        not isinstance(owner, str)
        or len(owner.encode("utf-8")) > 1024
        or not isinstance(asset_id, str)
        or len(asset_id.encode("utf-8")) > 1024
    ):
        raise ValueError("owner and asset_id must be text of at most 1024 UTF-8 bytes")
    text(asset_id or source.name, "asset_id")
    hashes = [_row_hash(row) for row in rows]
    root = _root(hashes)
    template = {
        "schema_version": 1,
        "kind": "dataset-watermark",
        "owner": owner,
        "asset_id": asset_id or source.name,
        "timestamp": epoch(timestamp),
        "format": kind,
        "columns": list(columns),
        "schema_columns": fields,
        "source_row_merkle_root": root,
        "source_row_count": len(rows),
        "schema_fingerprint": _schema(kind, fields),
        "density": density,
        "stealth": stealth,
    }
    sign_statement(
        template, "dataset-watermark", secret=secret, signing_key=signing_key
    )
    count = 0
    for i, row in enumerate(rows):
        selected = (
            int.from_bytes(
                hashlib.sha256(
                    _DOMAIN + b"select\0" + bytes.fromhex(root) + i.to_bytes(8, "big")
                ).digest()[:8],
                "big",
            )
            / 2**64
            < density
        )
        if not selected:
            continue
        envelope = sign_statement(
            {**template, "row_index": i, "row_sha256": hashes[i]},
            "dataset-watermark",
            secret=secret,
            signing_key=signing_key,
        )
        marker = _encode(envelope, stealth)
        for column in columns:
            row[column] += marker
        count += 1
    atomic_write(destination, _serialize(kind, fields, rows))
    return {
        "output": str(destination),
        "row_count": len(rows),
        "watermarked_rows": count,
        "density": density,
        "stealth": stealth,
        "source_row_merkle_root": root,
        "verification_scope": "signed-row-provenance",
    }


def detect_dataset(
    path: str | Path,
    secret: Secret | None = None,
    *,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
    columns: list[str] | tuple[str, ...] | None = None,
    format: str | None = None,
) -> dict[str, Any]:
    """Recover and verify complete row markers after offline row subset sampling."""
    result: dict[str, Any] = {
        "detected": False,
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "confidence": 0.0,
        "unmarked_rows": [],
        "verified_rows": [],
        "recovered_row_indices": [],
        "modified_rows": [],
        "invalid_markers": 0,
        "provenances": [],
        "reason": "",
        "verification_scope": "signed-row-provenance; subset completeness not asserted",
    }
    try:
        kind, fields, rows, _ = _read(Path(path), format)
        if columns is not None and (
            not isinstance(columns, (list, tuple))
            or any(c not in fields for c in columns)
        ):
            raise ValueError("unknown watermark text columns")
        chosen = list(columns) if columns is not None else fields
        identities: dict[bytes, dict[str, Any]] = {}
        recovered: set[int] = set()
        trusted_seen = False
        trust_failed = False
        for i, row in enumerate(rows):
            clean = {c: _strip(v) if isinstance(v, str) else v for c, v in row.items()}
            envelopes: dict[bytes, dict[str, Any]] = {}
            for column in chosen:
                value = row.get(column)
                if not isinstance(value, str):
                    continue
                try:
                    markers = _markers(value)
                    remainder = _strip(value)
                    if "[aegismark:v1:" in remainder or "\u2063\u2060" in remainder:
                        raise ValueError("malformed watermark marker")
                    for envelope in markers:
                        if not isinstance(envelope, dict):
                            raise ValueError("invalid watermark envelope")
                        envelopes[canonical_json(envelope)] = envelope
                except (ValueError, TypeError, RecursionError) as exc:
                    result["invalid_markers"] += 1
                    result["reason"] = str(exc)
            valid = False
            if not envelopes:
                result["unmarked_rows"].append(i)
            for envelope in envelopes.values():
                try:
                    statement = envelope.get("statement", {})
                    _validate_watermark(statement, kind)
                    index = statement["row_index"]
                    trust = _trust(
                        envelope, "dataset-watermark", secret, public_key, keyring
                    )
                    result["signature_valid"] |= trust["signature_valid"]
                    trusted_seen |= trust["key_trusted"]
                    trust_failed |= not trust["key_trusted"]
                    result.update(
                        {
                            k: trust[k]
                            for k in (
                                "algorithm",
                                "keyring_configured",
                                "trust_state",
                                "key_id",
                            )
                            if k in trust
                        }
                    )
                    if not trust["verification_passed"]:
                        raise ValueError(trust["reason"])
                    schema_fields = statement["schema_columns"]
                    if not isinstance(schema_fields, list) or any(
                        not isinstance(c, str) for c in schema_fields
                    ):
                        raise ValueError("invalid watermark schema columns")
                    if (
                        statement["schema_fingerprint"] != _schema(kind, schema_fields)
                        or (kind != "jsonl" and schema_fields != fields)
                        or not set(clean) <= set(schema_fields)
                        or statement["row_sha256"] != _row_hash(clean)
                    ):
                        result["modified_rows"].append(i)
                        raise ValueError(
                            "watermarked row content or schema has changed"
                        )
                    provenance = {
                        k: v
                        for k, v in statement.items()
                        if k not in {"row_index", "row_sha256"}
                    }
                    provenance.update(
                        algorithm=trust["algorithm"], key_id=trust.get("key_id")
                    )
                    identities[canonical_json(provenance)] = provenance
                    recovered.add(index)
                    valid = True
                except (ValueError, TypeError, KeyError, AttributeError) as exc:
                    result["invalid_markers"] += 1
                    result["reason"] = str(exc)
            if valid:
                result["verified_rows"].append(i)
        result["modified_rows"] = sorted(set(result["modified_rows"]))
        result["recovered_row_indices"] = sorted(recovered)
        result["provenances"] = [identities[k] for k in sorted(identities)]
        result["detected"] = bool(result["verified_rows"])
        passed = (
            result["detected"]
            and not result["invalid_markers"]
            and len(identities) == 1
        )
        result.update(
            verification_passed=passed,
            key_trusted=trusted_seen and not trust_failed,
            row_count=len(rows),
            confidence=len(result["verified_rows"]) / len(rows) if rows else 0.0,
        )
        if len(identities) > 1:
            result["reason"] = "mixed dataset watermark provenances"
        elif passed:
            result["reason"] = ""
        elif not result["reason"]:
            result["reason"] = "no verifiable dataset watermark found"
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
    ) as exc:
        result.update(verification_passed=False, reason=str(exc))
    return result
