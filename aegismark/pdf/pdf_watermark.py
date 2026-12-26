"""PDF provenance in comments within a standards-shaped incremental revision.

Original bytes, objects, encryption and page trees are never rewritten. Classic
xrefs receive an empty-body revision; xref streams receive one new xref stream.
The trailer's document references are retained and /Prev links the old revision.
This is a comment channel, not an XMP editor or a PDF digital signature. Existing
certification permissions may disallow incremental edits. Rewriting/optimizing
the PDF loses this exact-byte binding. Missing and completely stripped marks
both fail verification; their histories cannot be distinguished without evidence.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import sign_statement, verify_statement

MAX_PDF_BYTES = 64 * 1024 * 1024
PROVENANCE_MARKER = b"%AEGISMARK-PROVENANCE-V1"
_BEGIN = b"\n" + PROVENANCE_MARKER + b"\n"
_END = b"%AEGISMARK-END-PROVENANCE-V1\n"
_WS = b"\x00\t\n\x0c\r "
_DELIM = _WS + b"()<>[]{}/%"
_SEPARATOR = rb"(?:[\x00\t\n\x0c\r ]|%[^\r\n]*(?:\r\n|\r|\n))+"
_REFERENCE = re.compile(
    rb"\+?\d+"
    + _SEPARATOR
    + rb"\+?\d+"
    + _SEPARATOR
    + rb"R(?=[\x00\t\n\x0c\r ()<>\[\]{}/%]|$)"
)
_FOOTER = re.compile(
    rb"startxref[\x00\t\n\x0c\r ]+(\d+)[\x00\t\n\x0c\r ]+%%EOF[\x00\t\n\x0c\r ]*\Z"
)
_FIELDS = {
    "schema_version",
    "kind",
    "owner",
    "asset_id",
    "timestamp",
    "body_sha256",
    "body_size",
}


def _read(source: bytes | str | Path) -> bytes:
    if isinstance(source, bytes):
        raw = source
    else:
        path = Path(source)
        if path.stat().st_size > MAX_PDF_BYTES:
            raise ValueError(f"PDF exceeds {MAX_PDF_BYTES} bytes")
        raw = path.read_bytes()
    if len(raw) > MAX_PDF_BYTES:
        raise ValueError(f"PDF exceeds {MAX_PDF_BYTES} bytes")
    return raw


def _skip(raw: bytes, pos: int) -> int:
    while pos < len(raw):
        if raw[pos] in _WS:
            pos += 1
        elif raw[pos] == 37:
            match = re.search(rb"[\r\n]", raw[pos:])
            pos = len(raw) if match is None else pos + match.end()
        else:
            break
    return pos


def _object_end(raw: bytes, pos: int, depth: int = 0) -> int:
    """Scan direct COS objects only; never decompress, decrypt or execute data."""
    if depth > 32 or pos >= len(raw):
        raise ValueError("invalid or excessively nested PDF trailer")
    if raw[pos : pos + 2] == b"<<":
        return _dictionary(raw, pos, depth + 1)[1]
    if raw[pos] == 91:
        pos = _skip(raw, pos + 1)
        while pos < len(raw) and raw[pos] != 93:
            pos = _skip(raw, _object_end(raw, pos, depth + 1))
        if pos == len(raw):
            raise ValueError("unterminated PDF array")
        return pos + 1
    if raw[pos] == 40:
        nesting, pos = 1, pos + 1
        while pos < len(raw) and nesting:
            char = raw[pos]
            if char == 92:
                pos += 2
                continue
            nesting += (char == 40) - (char == 41)
            pos += 1
        if nesting:
            raise ValueError("unterminated PDF string")
        return pos
    if raw[pos] == 60:
        end = raw.find(b">", pos + 1)
        if end < 0 or re.sub(rb"[\s\x00]", b"", raw[pos + 1 : end]).strip(
            b"0123456789abcdefABCDEF"
        ):
            raise ValueError("invalid PDF hex string")
        return end + 1
    if raw[pos] == 47:
        end = pos + 1
        while end < len(raw) and raw[end] not in _DELIM:
            end += 1
        return end
    reference = _REFERENCE.match(raw, pos)
    if reference:
        return reference.end()
    end = pos
    while end < len(raw) and raw[end] not in _DELIM:
        end += 1
    if end == pos:
        raise ValueError("invalid PDF trailer object")
    return end


def _dictionary(raw: bytes, pos: int, depth: int = 0) -> tuple[dict[bytes, bytes], int]:
    if raw[pos : pos + 2] != b"<<":
        raise ValueError("PDF trailer dictionary is missing")
    entries: dict[bytes, bytes] = {}
    pos = _skip(raw, pos + 2)
    while raw[pos : pos + 2] != b">>":
        if pos >= len(raw) or raw[pos] != 47:
            raise ValueError("invalid PDF trailer dictionary key")
        end = _object_end(raw, pos, depth)
        key = re.sub(
            rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), raw[pos + 1 : end]
        )
        if key in entries:
            raise ValueError("duplicate PDF trailer dictionary key")
        pos = _skip(raw, end)
        end = _object_end(raw, pos, depth)
        entries[key] = raw[pos:end]
        pos = _skip(raw, end)
    return entries, pos + 2


def _trailer(raw: bytes) -> tuple[int, dict[bytes, bytes], bool]:
    if not re.match(rb"%PDF-(?:1\.[0-7]|2\.0)(?:\r\n|\r|\n)", raw):
        raise ValueError("expected a PDF 1.0..2.0 header at byte zero")
    footer = _FOOTER.search(raw, max(0, len(raw) - 4096))
    if footer is None:
        raise ValueError("PDF final startxref/EOF is missing or malformed")
    offset = int(footer[1])
    if not 0 <= offset < footer.start():
        raise ValueError("PDF startxref is out of range")
    classic = raw[offset : offset + 4] == b"xref"
    if classic:
        match = next(
            (
                m
                for m in re.finditer(
                    rb"%[^\r\n]*|\btrailer\b", raw[offset : footer.start()]
                )
                if m.group() == b"trailer"
            ),
            None,
        )
        if match is None:
            raise ValueError("PDF xref trailer is missing")
        pos = _skip(raw, offset + match.end())
    else:
        match = re.match(rb"\+?\d+\s+\+?\d+\s+obj\b", raw[offset:])
        if match is None:
            raise ValueError("PDF startxref must reference an xref table or stream")
        pos = _skip(raw, offset + match.end())
    entries, _ = _dictionary(raw, pos)
    stream_type = re.sub(
        rb"#([0-9a-fA-F]{2})",
        lambda m: bytes([int(m[1], 16)]),
        entries.get(b"Type", b""),
    )
    if not classic and stream_type != b"/XRef":
        raise ValueError("PDF startxref object must be an XRef stream")
    if not re.fullmatch(
        rb"\+?\d+", entries.get(b"Size", b"")
    ) or not _REFERENCE.fullmatch(entries.get(b"Root", b"")):
        raise ValueError("PDF trailer needs a direct Size and indirect Root")
    if not 1 <= int(entries[b"Size"]) < 2**31:
        raise ValueError("PDF object count is out of range")
    return offset, entries, classic


def _revision(body: bytes, receipt: dict[str, Any]) -> bytes:
    previous, entries, classic = _trailer(body)
    encoded = base64.b64encode(canonical_json(receipt))
    if len(encoded) > 16384:
        raise ValueError("PDF provenance exceeds 16 KiB")
    comments = b"".join(
        b"%" + encoded[i : i + 96] + b"\n" for i in range(0, len(encoded), 96)
    )
    prefix = body + _BEGIN + comments + _END
    offset, size = len(prefix), int(entries[b"Size"])
    # Retain document-level references, including encryption and file IDs.
    preserved = b"".join(
        b" /" + name + b" " + entries[name]
        for name in (b"Root", b"Info", b"Encrypt", b"ID")
        if name in entries
    )
    dictionary = (
        b" /Size "
        + str(size if classic else size + 1).encode()
        + preserved
        + b" /Prev "
        + str(previous).encode()
    )
    if classic:
        update = b"xref\n0 1\n0000000000 65535 f \ntrailer\n<<" + dictionary + b" >>\n"
    else:
        record = b"\x01" + offset.to_bytes(8, "big") + b"\x00\x00"
        update = (
            str(size).encode()
            + b" 0 obj\n<< /Type /XRef"
            + dictionary
            + b" /W [1 8 2] /Index ["
            + str(size).encode()
            + b" 1] /Length 11 >>\nstream\n"
            + record
            + b"\nendstream\nendobj\n"
        )
    return prefix + update + b"startxref\n" + str(offset).encode() + b"\n%%EOF\n"


def make_minimal_pdf(text: str = "AegisMark provenance fixture") -> bytes:
    """Return a deterministic one-page PDF 1.4 with correct byte offsets.

    The built-in Helvetica fixture accepts printable ASCII; real PDFs need not.
    """
    if (
        not isinstance(text, str)
        or len(text) > 4096
        or any(not 32 <= ord(c) <= 126 for c in text)
    ):
        raise ValueError("fixture text must be at most 4096 printable ASCII characters")
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content = ("BT /F1 12 Tf 72 720 Td (" + escaped + ") Tj ET\n").encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length "
        + str(len(content)).encode()
        + b" >>\nstream\n"
        + content
        + b"endstream",
    ]
    raw = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(raw))
        raw += str(number).encode() + b" 0 obj\n" + obj + b"\nendobj\n"
    offset = len(raw)
    raw += b"xref\n0 6\n0000000000 65535 f \n"
    raw += b"".join(f"{value:010d} 00000 n \n".encode() for value in offsets[1:])
    return (
        raw
        + b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n"
        + str(offset).encode()
        + b"\n%%EOF\n"
    )


def embed_pdf(
    source: bytes | str | Path,
    secret: Secret | None = None,
    owner: str = "",
    asset_id: str | None = None,
    timestamp: int | None = None,
    *,
    signing_key: bytes | None = None,
) -> bytes:
    """Append a signed revision while preserving the complete original prefix.

    Exactly one HMAC secret or Ed25519 private PEM is required. Only trailer
    structure is validated; this module is not a full PDF conformance validator.
    """
    body = _read(source)
    _trailer(body)
    digest = hashlib.sha256(body).hexdigest()
    asset_id = digest if asset_id is None else asset_id
    for name, value in (("owner", owner), ("asset_id", asset_id)):
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value.encode("utf-8")) > 1024
        ):
            raise ValueError(f"{name} must be nonempty and at most 1024 UTF-8 bytes")
    epoch = int(time.time()) if timestamp is None else timestamp
    if type(epoch) is not int or not 0 <= epoch < 2**32:
        raise ValueError("timestamp must be an unsigned 32-bit UNIX epoch")
    receipt = sign_statement(
        {
            "schema_version": 1,
            "kind": "pdf",
            "owner": owner,
            "asset_id": asset_id,
            "timestamp": epoch,
            "body_sha256": digest,
            "body_size": len(body),
        },
        "pdf",
        secret=secret,
        signing_key=signing_key,
    )
    marked = _revision(body, receipt)
    if len(marked) > MAX_PDF_BYTES:
        raise ValueError(f"marked PDF exceeds {MAX_PDF_BYTES} bytes")
    return marked


def _schema(statement: Any) -> bool:
    return (
        isinstance(statement, dict)
        and set(statement) == _FIELDS
        and type(statement["schema_version"]) is int
        and statement["schema_version"] == 1
        and statement["kind"] == "pdf"
        and all(
            isinstance(statement[k], str)
            and bool(statement[k].strip())
            and len(statement[k].encode("utf-8")) <= 1024
            for k in ("owner", "asset_id")
        )
        and type(statement["timestamp"]) is int
        and 0 <= statement["timestamp"] < 2**32
        and type(statement["body_size"]) is int
        and 0 < statement["body_size"] <= MAX_PDF_BYTES
        and isinstance(statement["body_sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", statement["body_sha256"]) is not None
    )


def extract_pdf(
    source: bytes | str | Path,
    secret: Secret | None = None,
    *,
    public_key: bytes | None = None,
) -> dict[str, Any]:
    """Blindly recover the latest receipt and report authentication separately.

    Receipt fields remain untrusted until verification_passed is true. Ed25519
    signature consistency without a pinned key does not establish trusted identity.
    """
    raw = _read(source)
    result: dict[str, Any] = {
        "detected": False,
        "authenticated": False,
        "signature_valid": False,
        "key_trusted": False,
        "content_matches": False,
        "verification_passed": False,
        "channel": "pdf-incremental-comments",
        "provenance": None,
        "receipt": None,
        "reason": "PDF provenance missing or stripped",
    }
    start = raw.rfind(_BEGIN, max(0, len(raw) - 32768))
    if start < 0:
        return result
    result["detected"] = True
    try:
        end = raw.find(_END, start + len(_BEGIN))
        if end < 0:
            raise ValueError("truncated PDF provenance trailer")
        lines = raw[start + len(_BEGIN) : end].splitlines()
        if not lines or any(not line.startswith(b"%") for line in lines):
            raise ValueError("invalid PDF provenance comments")
        encoded = b"".join(line[1:] for line in lines)
        if len(encoded) > 16384:
            raise ValueError("PDF provenance exceeds 16 KiB")
        receipt = json.loads(base64.b64decode(encoded, validate=True))
        if not isinstance(receipt, dict) or not _schema(receipt.get("statement")):
            raise ValueError("invalid PDF provenance schema")
        signature = receipt.get("signature_b64")
        if (
            not isinstance(signature, str)
            or base64.b64encode(base64.b64decode(signature, validate=True)).decode(
                "ascii"
            )
            != signature
        ):
            raise ValueError("PDF signature encoding is not canonical Base64")
        statement = receipt["statement"]
        result.update(
            receipt=receipt, provenance=statement, algorithm=receipt.get("algorithm")
        )
        verification = verify_statement(
            receipt, "pdf", secret=secret, public_key=public_key
        )
        result.update(verification)
        result["authenticated"] = verification["verification_passed"]
        body = raw[:start]
        matches = (
            len(body) == statement["body_size"]
            and hashlib.sha256(body).hexdigest() == statement["body_sha256"]
        )
        canonical = matches and raw == _revision(body, receipt)
        result["content_matches"] = bool(canonical)
        result["verification_passed"] = bool(
            verification["verification_passed"] and canonical
        )
        if not canonical:
            result["reason"] = "PDF body digest or incremental trailer mismatch"
    except (ValueError, TypeError, KeyError, RecursionError, UnicodeError) as exc:
        result["verification_passed"] = False
        result["reason"] = str(exc)
    return result


def verify_pdf(
    source: bytes | str | Path,
    secret: Secret | None = None,
    *,
    public_key: bytes | None = None,
) -> dict[str, Any]:
    """Require a trusted signature, exact body digest and canonical full revision."""
    return extract_pdf(source, secret, public_key=public_key)
