"""Authenticated provenance using HMAC-SHA256 and Ed25519 receipts."""

from aegismark.crypto.asymmetric import (
    generate_ed25519_keypair,
    sign_provenance_receipt,
    verify_provenance_receipt,
)
from aegismark.crypto.payload import (
    PAYLOAD_SIZE,
    Provenance,
    create_payload,
    derive_key,
    verify_payload,
)
from aegismark.crypto.statistics import binomial_tail

__all__ = [
    "generate_ed25519_keypair",
    "sign_provenance_receipt",
    "verify_provenance_receipt",
    "PAYLOAD_SIZE",
    "Provenance",
    "create_payload",
    "derive_key",
    "verify_payload",
    "binomial_tail",
]
