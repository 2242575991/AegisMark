"""Bounded-memory detached provenance for arbitrarily large regular files.

The JSON sidecar contains a small signed summary and a disk-streamed digest
index. The signed Merkle root authenticates that index before localization.
RAM is bounded by the configured chunk size, 64 frontier hashes, 64 KiB of
JSON metadata, and a caller-bounded diagnostic list; no artifact is read whole.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, TextIO, cast

from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import sign_statement, verify_statement
from aegismark.trust._validation import digest, integer, text
from aegismark.trust._validation import timestamp as epoch
from aegismark.trust.keyring import Keyring, load_keyring, receipt_public_key

DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_CHUNK_SIZE = 64 * 1024 * 1024
MAX_METADATA_BYTES = 65536
_DOMAIN = b"AegisMark/chunks/v1\0"
_FIELDS = {
    "schema_version",
    "kind",
    "file_name",
    "owner",
    "timestamp",
    "hash_algorithm",
    "merkle_algorithm",
    "chunk_count",
    "chunk_size",
    "file_size",
    "whole_sha256",
    "chunk_merkle_root",
}

__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "MAX_CHUNK_SIZE",
    "sign_stream",
    "verify_stream",
    "read_stream_provenance",
]


def _chunk_size(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= MAX_CHUNK_SIZE:
        raise ValueError("chunk_size must be an integer from 1 to 67108864 bytes")
    return value


class _Merkle:
    def __init__(self) -> None:
        self.frontier: list[bytes | None] = []
        self.count = 0

    def add(self, hexdigest: str, size: int) -> None:
        integer(self.count, "chunk index")
        node = hashlib.sha256(
            _DOMAIN
            + b"leaf\0"
            + self.count.to_bytes(8, "big")
            + size.to_bytes(8, "big")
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


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _nonfinite(value: str) -> None:
    raise ValueError(f"nonfinite JSON value: {value}")


class _JsonStream:
    """Read bounded JSON values; the unbounded digest array is parsed itemwise."""

    def __init__(self, source: TextIO) -> None:
        self.source = source
        self.buffer = ""
        self.eof = False
        self.decoder = json.JSONDecoder(
            object_pairs_hook=_unique, parse_constant=_nonfinite
        )

    def fill(self) -> None:
        part = self.source.read(4096)
        self.eof = not part
        self.buffer += part

    def peek(self) -> str:
        while True:
            self.buffer = self.buffer.lstrip(" \t\r\n")
            if self.buffer or self.eof:
                return self.buffer[:1]
            self.fill()

    def token(self, expected: str) -> None:
        if self.peek() != expected:
            raise ValueError(f"invalid streaming sidecar: expected {expected!r}")
        self.buffer = self.buffer[1:]

    def value(self) -> Any:
        self.peek()
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buffer)
            except RecursionError as exc:
                raise ValueError("excessive sidecar JSON nesting") from exc
            except json.JSONDecodeError as exc:
                if self.eof or len(self.buffer.encode("utf-8")) > MAX_METADATA_BYTES:
                    raise ValueError("invalid or oversized sidecar metadata") from exc
                self.fill()
                continue
            if len(self.buffer[:end].encode("utf-8")) > MAX_METADATA_BYTES:
                raise ValueError("sidecar metadata exceeds 64 KiB")
            self.buffer = self.buffer[end:]
            return value


def _validate_statement(statement: Any) -> None:
    if not isinstance(statement, dict) or set(statement) != _FIELDS:
        raise ValueError("invalid streaming provenance statement fields")
    if (
        type(statement["schema_version"]) is not int
        or statement["schema_version"] != 1
        or statement["kind"] != "stream"
        or statement["hash_algorithm"] != "sha256"
        or statement["merkle_algorithm"] != "aegismark-chunks-v1"
    ):
        raise ValueError("unsupported streaming provenance schema or algorithm")
    text(statement["file_name"], "file_name")
    if (
        not isinstance(statement["owner"], str)
        or len(statement["owner"].encode("utf-8")) > 1024
    ):
        raise ValueError("owner must be text of at most 1024 UTF-8 bytes")
    epoch(statement["timestamp"])
    if statement["timestamp"] is None:
        raise ValueError("timestamp is required")
    size = integer(statement["file_size"], "file_size")
    chunks = integer(statement["chunk_count"], "chunk_count")
    block = _chunk_size(statement["chunk_size"])
    if chunks != (size + block - 1) // block:
        raise ValueError("chunk_count does not match file_size and chunk_size")
    digest(statement["whole_sha256"], "whole_sha256")
    digest(statement["chunk_merkle_root"], "chunk_merkle_root")


def _read_index(path: Path, index: BinaryIO) -> dict[str, Any]:
    seen: set[str] = set()
    envelope: Any = None
    count = 0
    with path.open("r", encoding="utf-8", newline="") as source:
        reader = _JsonStream(source)
        reader.token("{")
        while reader.peek() != "}":
            field = reader.value()
            if (
                not isinstance(field, str)
                or field in seen
                or field not in {"provenance", "chunk_digests"}
            ):
                raise ValueError("invalid or duplicate sidecar field")
            seen.add(field)
            reader.token(":")
            if field == "provenance":
                envelope = reader.value()
            else:
                reader.token("[")
                while reader.peek() != "]":
                    value = digest(reader.value(), "chunk digest")
                    index.write(value.encode("ascii") + b"\n")
                    count += 1
                    integer(count, "chunk_count")
                    if reader.peek() != ",":
                        break
                    reader.token(",")
                    if reader.peek() == "]":
                        raise ValueError("trailing comma in chunk index")
                reader.token("]")
            if reader.peek() != ",":
                break
            reader.token(",")
            if reader.peek() == "}":
                raise ValueError("trailing comma in sidecar")
        reader.token("}")
        if reader.peek() or seen != {"provenance", "chunk_digests"}:
            raise ValueError("invalid streaming sidecar structure")
    if not isinstance(envelope, dict):
        raise ValueError("provenance must be a signature envelope")
    _validate_statement(envelope.get("statement"))
    statement = envelope["statement"]
    if count != statement["chunk_count"]:
        raise ValueError("chunk digest index count mismatch")
    tree = _Merkle()
    index.seek(0)
    for number, line in enumerate(index):
        length = min(
            statement["chunk_size"],
            statement["file_size"] - number * statement["chunk_size"],
        )
        tree.add(line.strip().decode("ascii"), length)
    if tree.root() != statement["chunk_merkle_root"]:
        raise ValueError("chunk digest index does not match signed Merkle root")
    index.seek(0)
    return envelope


def read_stream_provenance(sidecar: str | Path) -> dict[str, Any]:
    """Read the small envelope and validate its index; does not establish trust."""
    with tempfile.TemporaryFile() as index:
        return _read_index(Path(sidecar), cast(BinaryIO, index))


def _regular(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("stream input must be a regular file, not a symbolic link")


def _identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _snapshot(
    source: Path, stream: BinaryIO
) -> tuple[tuple[int, int, int, int, int], tuple[int, int, int, int, int]]:
    fd_info = os.fstat(stream.fileno())
    path_info = source.stat()
    if not os.path.samestat(fd_info, path_info):
        raise ValueError("input file changed while streaming")
    return _identity(fd_info), _identity(path_info)


def _check_stable(
    source: Path,
    stream: BinaryIO,
    before: tuple[tuple[int, int, int, int, int], tuple[int, int, int, int, int]],
    size: int,
) -> None:
    _regular(source)
    before_fd, before_path = before
    after_fd, after_path = _snapshot(source, stream)
    if before_fd != after_fd or before_path != after_path or size != before_fd[2]:
        raise ValueError("input file changed while streaming")


def _write_sidecar(path: Path, envelope: dict[str, Any], index: BinaryIO) -> None:
    fd, name = tempfile.mkstemp(prefix=".aegismark-stream-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(
                b'{"provenance":' + canonical_json(envelope) + b',"chunk_digests":[\n'
            )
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


def sign_stream(
    path: str | Path,
    secret: Secret | None = None,
    *,
    signing_key: bytes | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    output: str | Path | None = None,
    owner: str = "",
    timestamp: int | None = None,
) -> dict[str, Any]:
    """Sign exact file bytes, writing an atomic JSON sidecar without loading it.

    Chunk digests cost about 68 bytes per chunk on disk. Empty files have zero
    leaves and the domain-separated empty root. Timestamps may be fixed for
    byte-reproducible output. The artifact itself is never changed.
    """
    source = Path(path)
    destination = (
        Path(output) if output is not None else Path(str(source) + ".aegismark.json")
    )
    block = _chunk_size(chunk_size)
    _regular(source)
    if destination.resolve() == source.resolve() or (
        destination.exists() and destination.samefile(source)
    ):
        raise ValueError("stream sidecar must not overwrite the input artifact")
    statement: dict[str, Any] = {
        "schema_version": 1,
        "kind": "stream",
        "file_name": source.name,
        "owner": owner,
        "timestamp": epoch(timestamp),
        "hash_algorithm": "sha256",
        "merkle_algorithm": "aegismark-chunks-v1",
        "chunk_size": block,
        "chunk_count": 0,
        "file_size": 0,
        "whole_sha256": "0" * 64,
        "chunk_merkle_root": "0" * 64,
    }
    _validate_statement(statement)
    # Validate the signing mechanism before scanning a possibly multi-TB artifact.
    sign_statement(statement, "stream", secret=secret, signing_key=signing_key)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.TemporaryFile(dir=destination.parent) as index,
        source.open("rb") as stream,
    ):
        before = _snapshot(source, stream)
        whole, tree = hashlib.sha256(), _Merkle()
        size = 0
        while chunk := stream.read(block):
            whole.update(chunk)
            hexdigest = hashlib.sha256(chunk).hexdigest()
            tree.add(hexdigest, len(chunk))
            index.write(hexdigest.encode("ascii") + b"\n")
            size += len(chunk)
            integer(size, "file_size")
        _check_stable(source, stream, before, size)
        statement.update(
            chunk_count=tree.count,
            file_size=size,
            whole_sha256=whole.hexdigest(),
            chunk_merkle_root=tree.root(),
        )
        envelope = sign_statement(
            statement, "stream", secret=secret, signing_key=signing_key
        )
        _write_sidecar(destination, envelope, cast(BinaryIO, index))
    return {"output": str(destination), "provenance": envelope}


def verify_stream(
    path: str | Path,
    secret: Secret | None = None,
    *,
    sidecar: str | Path | None = None,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
    chunk_size: int | None = None,
    max_reported_chunks: int = 1024,
) -> dict[str, Any]:
    """Verify pinned trust, index, full SHA-256 and root; localize zero-based chunks.

    Exact mismatch counts are always returned. Diagnostic indices are capped
    collectively at max_reported_chunks to preserve bounded memory under mass
    corruption. Both a pin and a keyring, when supplied, must permit the key.
    """
    result: dict[str, Any] = {
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "content_matches": False,
        "reason": "",
        "tampered_chunks": [],
        "missing_chunks": [],
        "added_chunks": [],
        "mismatched_chunk_count": 0,
        "localization_truncated": False,
    }
    try:
        if (
            type(max_reported_chunks) is not int
            or not 1 <= max_reported_chunks <= 100000
        ):
            raise ValueError("max_reported_chunks must be an integer from 1 to 100000")
        if chunk_size is not None:
            _chunk_size(chunk_size)
        source = Path(path)
        _regular(source)
        policy = load_keyring(keyring)
        receipt_path = (
            Path(sidecar)
            if sidecar is not None
            else Path(str(source) + ".aegismark.json")
        )
        with tempfile.TemporaryFile() as index:
            envelope = _read_index(receipt_path, cast(BinaryIO, index))
            trust = verify_statement(
                envelope,
                "stream",
                secret=secret,
                public_key=receipt_public_key(envelope, public_key, policy),
            )
            result.update(trust)
            result["verification_passed"] = False
            if policy is not None:
                if envelope.get("algorithm") != "Ed25519":
                    result.update(
                        key_trusted=False, reason="keyring requires Ed25519 provenance"
                    )
                    return result
                verdict = policy.evaluate_trust(envelope["public_key_pem"])
                result.update(verdict)
                if not verdict["key_trusted"]:
                    result["reason"] = verdict["trust_reason"] or "key is not trusted"
                    return result
            if not trust["verification_passed"]:
                # A policy cannot override a failed explicit pin or signature.
                result["key_trusted"] = trust["key_trusted"]
                return result
            statement = envelope["statement"]
            block = statement["chunk_size"]
            if chunk_size is not None and chunk_size != block:
                raise ValueError("chunk-size mismatch with signed provenance")
            reported = 0

            def mismatch(field: str, number: int) -> None:
                nonlocal reported
                result["mismatched_chunk_count"] += 1
                if reported < max_reported_chunks:
                    result[field].append(number)
                    reported += 1
                else:
                    result["localization_truncated"] = True

            whole, tree = hashlib.sha256(), _Merkle()
            size = 0
            with source.open("rb") as stream:
                before = _snapshot(source, stream)
                while chunk := stream.read(block):
                    whole.update(chunk)
                    hexdigest = hashlib.sha256(chunk).hexdigest()
                    number = tree.count
                    tree.add(hexdigest, len(chunk))
                    size += len(chunk)
                    expected = index.readline(66).strip().decode("ascii")
                    if not expected:
                        mismatch("added_chunks", number)
                    elif expected != hexdigest:
                        mismatch("tampered_chunks", number)
                for number, _ in enumerate(index, tree.count):
                    mismatch("missing_chunks", number)
                _check_stable(source, stream, before, size)
            matches = (
                size == statement["file_size"]
                and tree.count == statement["chunk_count"]
                and whole.hexdigest() == statement["whole_sha256"]
                and tree.root() == statement["chunk_merkle_root"]
                and result["mismatched_chunk_count"] == 0
            )
            result.update(
                content_matches=matches,
                verification_passed=matches,
                file_size=size,
                chunk_count=tree.count,
                chunk_size=block,
                whole_sha256=whole.hexdigest(),
                chunk_merkle_root=tree.root(),
                expected_file_size=statement["file_size"],
                expected_chunk_count=statement["chunk_count"],
                reason=""
                if matches
                else "file content does not match streaming provenance",
            )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
    ) as exc:
        result["verification_passed"] = False
        result["reason"] = str(exc)
    return result
