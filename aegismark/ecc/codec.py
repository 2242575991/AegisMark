"""A small auditable extended Hamming(8,4) SEC-DED implementation.

Data occupy positions 3, 5, 6, 7 (one-based); parity checks occupy 1, 2, 4.
Position 8 is overall even parity. Hamming(7,4) alone is not SEC-DED.
Repetition addresses random errors and interleaving disperses local damage;
neither guarantees correction of an arbitrary percentage of corrupted bits.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from numpy.typing import NDArray

from aegismark.errors import DecodeError

Bits = NDArray[np.uint8]
Weights = NDArray[np.float64]


def _bits(values: Bits) -> Bits:
    result = np.asarray(values)
    if result.ndim != 1 or not np.isin(result, [0, 1]).all():
        raise ValueError("expected a one-dimensional binary array")
    return result.astype(np.uint8)


def hamming_encode(bits: Bits) -> Bits:
    """Encode a multiple of four data bits as extended Hamming codewords."""
    data = _bits(bits)
    if data.size % 4:
        raise ValueError("Hamming input length must be a multiple of 4")
    words = np.zeros((data.size // 4, 8), dtype=np.uint8)
    words[:, [2, 4, 5, 6]] = data.reshape(-1, 4)
    words[:, 0] = words[:, 2] ^ words[:, 4] ^ words[:, 6]
    words[:, 1] = words[:, 2] ^ words[:, 5] ^ words[:, 6]
    words[:, 3] = words[:, 4] ^ words[:, 5] ^ words[:, 6]
    words[:, 7] = (words[:, :7].sum(axis=1, dtype=np.uint64) % 2).astype(np.uint8)
    return words.ravel()


@dataclass(frozen=True)
class DecodeResult:
    """Decoded bytes and the number of corrected SEC-DED words."""

    data: bytes
    corrected_words: int


def hamming_decode(bits: Bits) -> tuple[Bits, int]:
    """Correct one bit per word, rejecting detected two-bit errors."""
    encoded = _bits(bits)
    if encoded.size % 8:
        raise ValueError("Hamming code length must be a multiple of 8")
    words = encoded.reshape(-1, 8).copy()
    s1 = words[:, 0] ^ words[:, 2] ^ words[:, 4] ^ words[:, 6]
    s2 = words[:, 1] ^ words[:, 2] ^ words[:, 5] ^ words[:, 6]
    s4 = words[:, 3] ^ words[:, 4] ^ words[:, 5] ^ words[:, 6]
    syndrome = s1 + 2 * s2 + 4 * s4
    odd = (words.sum(axis=1, dtype=np.uint64) % 2).astype(bool)
    if np.any((syndrome != 0) & ~odd):
        raise DecodeError("SEC-DED detected an uncorrectable two-bit error")
    rows = np.flatnonzero(odd)
    columns = np.where(syndrome[rows] == 0, 7, syndrome[rows] - 1)
    words[rows, columns] ^= 1
    return words[:, [2, 4, 5, 6]].ravel(), len(rows)


def interleave(bits: Bits, depth: int = 16) -> Bits:
    """Read a rectangular matrix by columns to separate adjacent code bits."""
    data = _bits(bits)
    if depth < 1 or data.size % depth:
        raise ValueError("interleaver depth must divide the bit count")
    return data.reshape(depth, -1).T.ravel().copy()


def deinterleave(bits: Bits, depth: int = 16) -> Bits:
    """Invert :func:`interleave`."""
    data = _bits(bits)
    if depth < 1 or data.size % depth:
        raise ValueError("interleaver depth must divide the bit count")
    return data.reshape(-1, depth).T.ravel().copy()


class WatermarkCodec:
    """Repeat SEC-DED bits, interleave, and combine hard or weighted votes."""

    def __init__(self, repetition: int = 9) -> None:
        if repetition < 1 or repetition > 31 or repetition % 2 == 0:
            raise ValueError("repetition must be odd and between 1 and 31")
        self.repetition = repetition

    def encoded_size(self, byte_count: int) -> int:
        """Return the exact encoded bit count for a byte payload."""
        if byte_count < 0:
            raise ValueError("byte_count must be nonnegative")
        return byte_count * 16 * self.repetition

    def encode(self, data: bytes) -> Bits:
        """Encode bytes into interleaved, repeated SEC-DED bits."""
        bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))
        return interleave(np.repeat(hamming_encode(bits), self.repetition))

    def decode(self, bits: Bits, weights: Weights | None = None) -> DecodeResult:
        """Decode, treating zero-weight observations as geometric erasures."""
        data = _bits(bits)
        if not data.size or data.size % (16 * self.repetition):
            raise ValueError("encoded bit count is incompatible with the codec")
        votes = deinterleave(data).reshape(-1, self.repetition)
        if weights is None:
            weight = np.ones(votes.shape, dtype=np.float64)
        else:
            values = np.asarray(weights, dtype=np.float64)
            if values.shape != data.shape or not np.isfinite(values).all():
                raise ValueError("weights must match bits and be finite")
            if np.any(values < 0):
                raise ValueError("weights must be nonnegative")
            weight = values.reshape(-1, 16).T.ravel().reshape(votes.shape)
        voted = np.sum((votes.astype(float) * 2 - 1) * weight, axis=1) > 0
        decoded, corrected = hamming_decode(voted.astype(np.uint8))
        return DecodeResult(np.packbits(decoded).tobytes(), corrected)
