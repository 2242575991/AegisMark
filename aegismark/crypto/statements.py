"""Domain-separated full-length signatures for structured provenance records."""

from __future__ import annotations

import base64
import binascii
import hmac
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import (
    InternalError,
    InvalidSignature,
    UnsupportedAlgorithm,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret, derive_key


def sign_statement(
    statement: Mapping[str, Any],
    context: str,
    *,
    secret: Secret | None = None,
    signing_key: bytes | None = None,
) -> dict[str, Any]:
    """Sign canonical JSON with exactly one caller-supplied key mechanism."""
    if (secret is None) == (signing_key is None):
        raise ValueError("provide exactly one secret or Ed25519 signing key")
    envelope: dict[str, Any] = {"statement": dict(statement)}
    domain = ("AegisMark/statement/" + context + "/v1\0").encode("ascii")
    if signing_key is not None:
        key = serialization.load_pem_private_key(signing_key, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("signing key must be Ed25519")
        envelope.update(
            algorithm="Ed25519",
            public_key_pem=key.public_key()
            .public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("ascii"),
        )
        signature = key.sign(domain + canonical_json(envelope))
    else:
        assert secret is not None
        envelope["algorithm"] = "HMAC-SHA256"
        signature = hmac.digest(
            derive_key(secret, "statement/" + context),
            domain + canonical_json(envelope),
            "sha256",
        )
    envelope["signature_b64"] = base64.b64encode(signature).decode("ascii")
    return envelope


def verify_statement(
    envelope: Mapping[str, Any],
    context: str,
    *,
    secret: Secret | None = None,
    public_key: bytes | None = None,
) -> dict[str, Any]:
    """Verify consistency and caller-pinned trust separately; fail closed."""
    result = {
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "reason": "",
    }
    try:
        algorithm = envelope["algorithm"]
        fields = {"statement", "algorithm", "signature_b64"}
        if algorithm == "Ed25519":
            fields.add("public_key_pem")
        if set(envelope) != fields or not isinstance(envelope["statement"], dict):
            raise ValueError("invalid signature envelope")
        signature = base64.b64decode(envelope["signature_b64"], validate=True)
        body = {k: v for k, v in envelope.items() if k != "signature_b64"}
        message = ("AegisMark/statement/" + context + "/v1\0").encode("ascii")
        message += canonical_json(body)
        if algorithm == "Ed25519":
            embedded = serialization.load_pem_public_key(
                envelope["public_key_pem"].encode("ascii")
            )
            if not isinstance(embedded, Ed25519PublicKey):
                raise ValueError("public key must be Ed25519")
            embedded.verify(signature, message)
            result["signature_valid"] = True
            if public_key is None:
                raise ValueError("provide a trusted Ed25519 public key")
            pinned = serialization.load_pem_public_key(public_key)
            if not isinstance(pinned, Ed25519PublicKey):
                raise ValueError("trusted key must be Ed25519")
            if embedded.public_bytes_raw() != pinned.public_bytes_raw():
                raise ValueError("public key does not match the trusted key")
        elif algorithm == "HMAC-SHA256":
            if secret is None:
                raise ValueError("provide a secret to verify HMAC-SHA256")
            expected = hmac.digest(
                derive_key(secret, "statement/" + context), message, "sha256"
            )
            if not hmac.compare_digest(signature, expected):
                raise ValueError("HMAC-SHA256 signature mismatch")
            result["signature_valid"] = True
        else:
            raise ValueError("unsupported signature algorithm")
        result["key_trusted"] = True
        result["verification_passed"] = True
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        UnicodeError,
        InternalError,
        InvalidSignature,
        UnsupportedAlgorithm,
        binascii.Error,
    ) as exc:
        result["reason"] = str(exc) or "signature verification failed"
    return result
