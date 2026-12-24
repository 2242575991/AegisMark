"""Authenticated provenance using standard-library HMAC-SHA256."""

from aegismark.crypto.payload import (
    PAYLOAD_SIZE,
    Provenance,
    create_payload,
    derive_key,
    verify_payload,
)
from aegismark.crypto.statistics import binomial_tail

__all__ = [
    "PAYLOAD_SIZE",
    "Provenance",
    "create_payload",
    "derive_key",
    "verify_payload",
    "binomial_tail",
]
