"""Versioned binary provenance and domain-separated key derivation.

Wire format (network byte order): magic[2], version[1], UNIX epoch[4],
owner fingerprint[4], asset fingerprint[4], HMAC-SHA256 tag[6] = 21 bytes.
The identifiers are compact lookup hints, not collision-resistant identities.
The 48-bit tag is a size/security tradeoff; rate-limit an online verifier.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
import time
from dataclasses import asdict, dataclass

from aegismark.errors import AuthenticationError

Secret = str | bytes
_BODY = struct.Struct("!2sBI4s4s")
_MAGIC = b"AM"
_VERSION = 1
TAG_SIZE = 6
PAYLOAD_SIZE = _BODY.size + TAG_SIZE


def secret_bytes(secret: Secret) -> bytes:
    """Encode a UTF-8 passphrase, rejecting empty or wrongly typed keys."""
    if not isinstance(secret, (str, bytes)):
        raise TypeError("secret must be str or bytes")
    value = secret.encode("utf-8") if isinstance(secret, str) else secret
    if not value:
        raise ValueError("secret must not be empty")
    return value


def derive_key(secret: Secret, context: bytes | str, length: int = 32) -> bytes:
    """RFC 5869 HKDF-Extract/Expand with SHA-256 and explicit domain labels.

    This is key separation, not password stretching. Supply a high-entropy key.
    The fixed public salt identifies this application and format version.
    """
    if not 1 <= length <= 255 * 32:
        raise ValueError("HKDF length must be between 1 and 8160 bytes")
    info = context.encode("utf-8") if isinstance(context, str) else context
    prk = hmac.digest(b"AegisMark/HKDF/v1", secret_bytes(secret), "sha256")
    output = b""
    previous = b""
    for counter in range(1, (length + 31) // 32 + 1):
        previous = hmac.digest(prk, previous + info + bytes([counter]), "sha256")
        output += previous
    return output[:length]


@dataclass(frozen=True)
class Provenance:
    """Authenticated identifiers; the full owner name is deliberately external."""

    version: int
    timestamp: int
    owner_id: str
    asset_id: str

    def to_dict(self) -> dict[str, int | str]:
        """Return a JSON-serializable representation."""
        return asdict(self)


def create_payload(
    secret: Secret,
    owner: str,
    asset_id: str | None = None,
    timestamp: int | None = None,
) -> bytes:
    """Create a compact authenticated payload, with a random asset ID by default."""
    if not owner or not owner.strip():
        raise ValueError("owner must not be blank")
    epoch = int(time.time()) if timestamp is None else timestamp
    if isinstance(epoch, bool) or not isinstance(epoch, int) or not 0 <= epoch < 2**32:
        raise ValueError("timestamp must be an unsigned 32-bit UNIX epoch")
    owner_hash = hashlib.sha256(owner.encode("utf-8")).digest()[:4]
    asset_hash = (
        secrets.token_bytes(4)
        if asset_id is None
        else hashlib.sha256(asset_id.encode("utf-8")).digest()[:4]
    )
    body = _BODY.pack(_MAGIC, _VERSION, epoch, owner_hash, asset_hash)
    tag = hmac.digest(derive_key(secret, "payload-auth"), body, "sha256")[:TAG_SIZE]
    return body + tag


def verify_payload(payload: bytes, secret: Secret) -> Provenance:
    """Authenticate before interpreting fields, using constant-time comparison."""
    if len(payload) != PAYLOAD_SIZE:
        raise AuthenticationError(f"payload must contain {PAYLOAD_SIZE} bytes")
    body, tag = payload[:-TAG_SIZE], payload[-TAG_SIZE:]
    expected = hmac.digest(derive_key(secret, "payload-auth"), body, "sha256")[
        :TAG_SIZE
    ]
    if not hmac.compare_digest(tag, expected):
        raise AuthenticationError("payload authentication failed")
    magic, version, epoch, owner, asset = _BODY.unpack(body)
    if magic != _MAGIC or version != _VERSION:
        raise AuthenticationError("unsupported payload magic/version")
    return Provenance(version, epoch, owner.hex(), asset.hex())


def keyed_permutation(size: int, secret: Secret, context: str) -> list[int]:
    """Order carrier indices by HMAC scores, without a noncryptographic PRNG.

    The key-dependent order is deterministic. It is an embedding convention, not
    an encryption scheme or a claim that watermark locations are undiscoverable.
    """
    if size < 0:
        raise ValueError("size must be nonnegative")
    key = derive_key(secret, "permutation/" + context)
    return sorted(
        range(size), key=lambda i: hmac.digest(key, i.to_bytes(8, "big"), "sha256")
    )


def keyed_bits(count: int, secret: Secret, context: str) -> list[int]:
    """Generate a reproducible pilot sequence with a domain-separated HMAC key."""
    if count < 0:
        raise ValueError("count must be nonnegative")
    key = derive_key(secret, "pilot/" + context)
    blocks = (
        hmac.digest(key, i.to_bytes(8, "big"), "sha256")
        for i in range((count + 255) // 256)
    )
    return [
        ((byte >> shift) & 1)
        for block in blocks
        for byte in block
        for shift in range(7, -1, -1)
    ][:count]
