"""Two independent provenance carriers for Python source.

A visible ECC comment header carries the complete authenticated payload. Safe
string literal quote choices form a second carrier, independently recoverable
when at least 336 eligible literals exist. Short files get a partial structural
channel and a full header; stripping that header can destroy their provenance.

Only literal spelling changes: AST equality and compile validation are mandatory.
Embedding never imports or executes the supplied source. Filename/line-number
introspection and formatting-sensitive tools are outside this semantic contract.
"""

from __future__ import annotations

import ast
import base64
import binascii
import io
import re
import tokenize

import numpy as np

from aegismark.code.common import SourceDetection
from aegismark.crypto import PAYLOAD_SIZE, create_payload, verify_payload
from aegismark.crypto.payload import Secret
from aegismark.ecc import WatermarkCodec
from aegismark.errors import AegisMarkError, AuthenticationError, DecodeError

_HEADER = re.compile(r"(?m)^# AegisMark:v1:([A-Za-z0-9_=-]+)[ \t]*\r?\n?")
_CODING = re.compile(r"coding[:=]\s*[-\w.]+")
_STRUCTURAL_BITS = PAYLOAD_SIZE * 16


def _literal_tokens(source: str) -> list[tuple[tokenize.TokenInfo, str]]:
    found = []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type != tokenize.STRING:
            continue
        try:
            value = ast.literal_eval(token.string)
        except (ValueError, SyntaxError):
            continue  # f-strings, byte strings and nonconstant expressions.
        if isinstance(value, str):
            found.append((token, value))
    return found


def code_capacity(source: str) -> dict[str, int | bool]:
    """Report literal capacity before claiming comment-stripping resilience."""
    ast.parse(source.lstrip("\ufeff"))
    count = len(_literal_tokens(source.lstrip("\ufeff")))
    return {
        "structural_bits": count,
        "required_bits": _STRUCTURAL_BITS,
        "structural_complete": count >= _STRUCTURAL_BITS,
    }


def _spell_literal(value: str, bit: int) -> str:
    quote = '"' if bit else "'"
    escaped = (
        value.encode("unicode_escape").decode("ascii").replace(quote, "\\" + quote)
    )
    literal = quote + escaped + quote
    if ast.literal_eval(literal) != value:
        raise AegisMarkError("literal normalization did not preserve its value")
    return literal


def _insert_header(source: str, header: str) -> str:
    lines = source.splitlines(keepends=True)
    index = 1 if lines and lines[0].startswith("#!") else 0
    for i, line in enumerate(lines[:2]):
        if _CODING.search(line) and line.lstrip().startswith("#"):
            index = max(index, i + 1)
    before = "".join(lines[:index])
    if before and not before.endswith(("\n", "\r")):
        before += "\n"
    return before + header + "".join(lines[index:])


def embed_code(
    source: str,
    secret: Secret,
    owner: str,
    asset_id: str | None = None,
    timestamp: int | None = None,
) -> str:
    """Embed a complete header and as many structural bits as the source permits."""
    bom = "\ufeff" if source.startswith("\ufeff") else ""
    clean = _HEADER.sub("", source.removeprefix("\ufeff"))
    original_tree = ast.dump(ast.parse(clean), include_attributes=False)
    compile(clean, "<aegismark-original>", "exec")
    payload = create_payload(secret, owner, asset_id, timestamp)
    structural = WatermarkCodec(1).encode(payload)
    offsets = [0]
    for line in clean.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    replacements = []
    for i, (token, value) in enumerate(_literal_tokens(clean)):
        start = offsets[token.start[0] - 1] + token.start[1]
        end = offsets[token.end[0] - 1] + token.end[1]
        replacement = _spell_literal(value, int(structural[i % len(structural)]))
        replacements.append((start, end, replacement))
    changed = clean
    for start, end, replacement in reversed(replacements):
        changed = changed[:start] + replacement + changed[end:]
    header_bits = WatermarkCodec(3).encode(payload)
    encoded = base64.urlsafe_b64encode(np.packbits(header_bits).tobytes()).decode(
        "ascii"
    )
    changed = _insert_header(changed, f"# AegisMark:v1:{encoded}\n")
    if ast.dump(ast.parse(changed), include_attributes=False) != original_tree:
        raise AegisMarkError(
            "AST equality check failed; no transformed source returned"
        )
    compile(changed, "<aegismark-watermarked>", "exec")
    return bom + changed


def extract_code(source: str, secret: Secret) -> SourceDetection:
    """Try authenticated headers, then the independent complete quote channel."""
    clean = source.removeprefix("\ufeff")
    for match in list(_HEADER.finditer(clean))[:128]:
        try:
            raw = base64.b64decode(match.group(1), altchars=b"-_", validate=True)
            if len(raw) != WatermarkCodec(3).encoded_size(PAYLOAD_SIZE) // 8:
                continue
            decoded = WatermarkCodec(3).decode(
                np.unpackbits(np.frombuffer(raw, dtype=np.uint8))
            )
            provenance = verify_payload(decoded.data, secret)
            return SourceDetection(
                True,
                provenance,
                "comment-header",
                decoded.corrected_words,
                watermark_payload=decoded.data,
            )
        except (ValueError, binascii.Error, AuthenticationError, DecodeError):
            continue
    try:
        ast.parse(clean)
        tokens = _literal_tokens(clean)
        if len(tokens) >= _STRUCTURAL_BITS:
            bits = []
            for token, _ in tokens[:_STRUCTURAL_BITS]:
                first_quote = re.search("['\"]", token.string)
                assert first_quote is not None
                bits.append(int(first_quote.group() == '"'))
            decoded = WatermarkCodec(1).decode(np.array(bits, dtype=np.uint8))
            provenance = verify_payload(decoded.data, secret)
            return SourceDetection(
                True,
                provenance,
                "structural-quotes",
                decoded.corrected_words,
                watermark_payload=decoded.data,
            )
    except (SyntaxError, tokenize.TokenError, AuthenticationError, DecodeError):
        pass
    return SourceDetection(
        False, None, "none", reason="no authenticated complete code payload"
    )
