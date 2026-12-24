"""Extended Hamming SEC-DED, repetition and rectangular bit interleaving."""

from aegismark.ecc.codec import (
    DecodeResult,
    WatermarkCodec,
    deinterleave,
    hamming_decode,
    hamming_encode,
    interleave,
)

__all__ = [
    "DecodeResult",
    "WatermarkCodec",
    "hamming_decode",
    "hamming_encode",
    "interleave",
    "deinterleave",
]
