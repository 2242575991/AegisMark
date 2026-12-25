"""Redundant zero-width document frames distributed over word boundaries.

Four Unicode symbols encode two bits each. Each independently authenticated
frame contains an interleaved, triply repeated SEC-DED payload. There is one
frame per paragraph, and at least three frames overall. This survives common
tail truncations/paragraph deletions as long as one complete frame remains.
Unicode sanitization, reflow across frame deletions, or removal of all markers
can remove this channel. It does not authenticate the visible document content.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict

import numpy as np

from aegismark.code.common import SourceDetection
from aegismark.crypto import PAYLOAD_SIZE, create_payload, verify_payload
from aegismark.crypto.payload import Secret
from aegismark.ecc import WatermarkCodec
from aegismark.errors import AuthenticationError, DecodeError

SYMBOLS = ("\u200b", "\u200c", "\u200d", "\ufeff")
_SYMBOL_SET = frozenset(SYMBOLS)
_PREFIX = "\ufeff\u200d\ufeff\u200d\u200c\u200b\u200d\ufeff"
_CODEC = WatermarkCodec(3)
_SYMBOL_COUNT = _CODEC.encoded_size(PAYLOAD_SIZE) // 2


def strip_invisible(text: str) -> str:
    """Remove the four channel symbols, including any preexisting uses.

    This helper is for inspection/sanitization, not a universal Unicode cleanup:
    ZWJ can carry meaningful shaping and emoji semantics in natural text.
    """
    return "".join(char for char in text if char not in _SYMBOL_SET)


def embed_text(
    text: str,
    secret: Secret,
    owner: str,
    asset_id: str | None = None,
    timestamp: int | None = None,
) -> str:
    """Spread complete redundant frames across visible-word boundaries.

    Original characters are retained exactly; only the four channel symbols are
    inserted. A frame costs 512 Unicode characters (typically 1536 UTF-8 bytes).
    Existing ZWJ/zero-width content may interfere with frame synchronization.
    """
    if not text.strip():
        raise ValueError("text must contain a visible word")
    payload = create_payload(secret, owner, asset_id, timestamp)
    bits = _CODEC.encode(payload).reshape(-1, 2)
    frame = _PREFIX + "".join(SYMBOLS[int(a) * 2 + int(b)] for a, b in bits)
    paragraphs = [
        (match.start(), match.group())
        for match in re.finditer(r"[^\n]+(?:\n(?![ \t]*\n)[^\n]+)*", text)
        if match.group().strip()
    ]
    insertions: dict[int, str] = defaultdict(str)
    copies_per_paragraph = max(1, math.ceil(3 / len(paragraphs)))
    for start, paragraph in paragraphs:
        positions = [
            start + match.end() for match in re.finditer(r"\S+(?=\s|$)", paragraph)
        ]
        for copy in range(copies_per_paragraph):
            low = copy * len(positions) // copies_per_paragraph
            high = (copy + 1) * len(positions) // copies_per_paragraph
            group = positions[low:high] or [positions[-1]]
            for i, position in enumerate(group):
                fragment = frame[
                    i * len(frame) // len(group) : (i + 1) * len(frame) // len(group)
                ]
                insertions[position] += fragment
    pieces = []
    cursor = 0
    for position in sorted(insertions):
        pieces.extend([text[cursor:position], insertions[position]])
        cursor = position
    pieces.append(text[cursor:])
    return "".join(pieces)


def extract_text(text: str, secret: Secret) -> SourceDetection:
    """Recover the first verified complete frame, without visible source text."""
    stream = "".join(char for char in text if char in _SYMBOL_SET)
    position = 0
    table = {symbol: i for i, symbol in enumerate(SYMBOLS)}
    for _ in range(2048):
        start = stream.find(_PREFIX, position)
        if start < 0:
            break
        position = start + len(_PREFIX)
        symbols = stream[position : position + _SYMBOL_COUNT]
        if len(symbols) < _SYMBOL_COUNT:
            continue
        values = [table[symbol] for symbol in symbols]
        bits = np.array(
            [bit for v in values for bit in (v >> 1, v & 1)], dtype=np.uint8
        )
        try:
            decoded = _CODEC.decode(bits)
            provenance = verify_payload(decoded.data, secret)
            return SourceDetection(
                True,
                provenance,
                "zero-width-frames",
                decoded.corrected_words,
                watermark_payload=decoded.data,
            )
        except (AuthenticationError, DecodeError):
            continue
    return SourceDetection(
        False, None, "none", reason="no authenticated complete text frame"
    )
