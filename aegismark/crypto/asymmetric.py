"""Ed25519 receipts using the standard cryptography implementation.

Receipts bind exact artifact bytes to a recovered authenticated watermark.
The eight-hex fingerprint is a lookup hint; trust pins the entire public key.
An embedded key alone establishes signature consistency, not publisher identity.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegismark.crypto.payload import PAYLOAD_SIZE, Secret, verify_payload

DOMAIN = b"AEGISMARK-ED25519-RECEIPT-V1\x00"
_FIELDS = frozenset(
    {
        "schema_version",
        "modality",
        "owner",
        "owner_id",
        "asset_id",
        "timestamp_utc",
        "artifact_sha256",
        "watermark_payload_hex",
        "public_key_fingerprint",
        "public_key_pem",
        "ed25519_signature_b64",
    }
)
_MODALITIES = frozenset({"image", "python", "markdown", "repository", "media_batch"})


def canonical_json(data: Mapping[str, Any]) -> bytes:
    """Serialize protocol JSON as sorted, compact UTF-8 without NaN values."""
    return json.dumps(
        dict(data),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _pem(value: str | bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else value


def _public(value: str | bytes) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(_pem(value))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key must be Ed25519")
    return key


def _der(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _fingerprint(key: Ed25519PublicKey) -> str:
    return hashlib.sha256(_der(key)).hexdigest()[:8]


def generate_ed25519_keypair() -> tuple[bytes, bytes, str]:
    """Return PKCS8 private PEM, SPKI public PEM, and SHA-256(SPKI DER)[:8]."""
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    return (
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        _fingerprint(public),
    )


def _timestamp(payload: bytes) -> str:
    return (
        datetime.fromtimestamp(int.from_bytes(payload[3:7], "big"), timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def sign_provenance_receipt(
    signing_key: str | bytes,
    *,
    modality: str,
    owner: str,
    artifact_sha256: str,
    watermark_payload: bytes,
    secret: Secret,
) -> dict[str, Any]:
    """Authenticate a recovered payload, then sign its exact artifact binding."""
    if modality not in _MODALITIES:
        raise ValueError("unsupported receipt modality")
    if not re.fullmatch(r"[0-9a-f]{64}", artifact_sha256):
        raise ValueError("artifact_sha256 must be a lowercase SHA-256 digest")
    provenance = verify_payload(watermark_payload, secret)
    if not owner.strip() or hashlib.sha256(owner.encode()).hexdigest()[:8] != (
        provenance.owner_id
    ):
        raise ValueError("owner does not match the recovered watermark")
    key = serialization.load_pem_private_key(_pem(signing_key), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing key must be Ed25519")
    public = key.public_key()
    receipt: dict[str, Any] = {
        "schema_version": 1,
        "modality": modality,
        "owner": owner,
        "owner_id": provenance.owner_id,
        "asset_id": provenance.asset_id,
        "timestamp_utc": _timestamp(watermark_payload),
        "artifact_sha256": artifact_sha256,
        "watermark_payload_hex": watermark_payload.hex(),
        "public_key_fingerprint": _fingerprint(public),
        "public_key_pem": public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii"),
    }
    receipt["ed25519_signature_b64"] = base64.b64encode(
        key.sign(DOMAIN + canonical_json(receipt))
    ).decode("ascii")
    return receipt


def verify_provenance_receipt(
    receipt: Mapping[str, Any],
    artifact_sha256: str | None = None,
    public_key_pem: str | bytes | None = None,
    secret: Secret | None = None,
) -> dict[str, Any]:
    """Check the signature, full pinned key, digest, and optional payload HMAC.

    Without a supplied public key, key_trusted is false even for a valid signature.
    No symmetric-key possession is needed to verify the Ed25519 binding.
    """
    result: dict[str, Any] = {
        "verification_passed": False,
        "signature_valid": False,
        "artifact_matches": None,
        "key_trusted": False,
        "watermark_authenticated": None,
        "reason": "",
    }
    try:
        if set(receipt) != _FIELDS or type(receipt["schema_version"]) is not int:
            raise ValueError("invalid receipt schema")
        if receipt["schema_version"] != 1:
            raise ValueError("unsupported receipt schema")
        if any(not isinstance(receipt[k], str) for k in _FIELDS - {"schema_version"}):
            raise ValueError("receipt fields must be strings")
        if receipt["modality"] not in _MODALITIES:
            raise ValueError("unsupported receipt modality")
        if not re.fullmatch(r"[0-9a-f]{64}", receipt["artifact_sha256"]):
            raise ValueError("invalid artifact digest")
        payload = bytes.fromhex(receipt["watermark_payload_hex"])
        if (
            len(payload) != PAYLOAD_SIZE
            or payload[:3] != b"AM\x01"
            or payload.hex() != receipt["watermark_payload_hex"]
            or payload[7:11].hex() != receipt["owner_id"]
            or payload[11:15].hex() != receipt["asset_id"]
            or _timestamp(payload) != receipt["timestamp_utc"]
            or not receipt["owner"].strip()
            or hashlib.sha256(receipt["owner"].encode()).hexdigest()[:8]
            != receipt["owner_id"]
        ):
            raise ValueError("receipt metadata does not match the watermark payload")
        key = _public(receipt["public_key_pem"])
        if receipt["public_key_fingerprint"] != _fingerprint(key):
            raise ValueError("public key fingerprint mismatch")
        if public_key_pem is not None:
            if _der(_public(public_key_pem)) != _der(key):
                raise ValueError("receipt public key does not match the trusted key")
            result["key_trusted"] = True
        signature = base64.b64decode(receipt["ed25519_signature_b64"], validate=True)
        body = {k: v for k, v in receipt.items() if k != "ed25519_signature_b64"}
        key.verify(signature, DOMAIN + canonical_json(body))
        result["signature_valid"] = True
        if artifact_sha256 is not None:
            result["artifact_matches"] = receipt["artifact_sha256"] == artifact_sha256
            if not result["artifact_matches"]:
                raise ValueError("artifact SHA-256 does not match receipt")
        if secret is not None:
            result["watermark_authenticated"] = False
            verify_payload(payload, secret)
            result["watermark_authenticated"] = True
        result["verification_passed"] = True
        result["public_key_fingerprint"] = receipt["public_key_fingerprint"]
    except (
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        InvalidSignature,
        UnsupportedAlgorithm,
        binascii.Error,
    ) as exc:
        result["reason"] = str(exc) or "Ed25519 signature verification failed"
    return result


def _artifact_payload(
    path: Path, secret: Secret, strength: float, raw: bytes
) -> tuple[str, bytes]:
    # Lazy imports keep cryptographic primitives independent of media packages.
    from aegismark.code import extract_code, extract_text
    from aegismark.image import BlindWatermarker

    suffix = path.suffix.lower()
    if suffix in {".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff"}:
        modality = "image"
        from PIL import Image

        with Image.open(io.BytesIO(raw)) as image:
            detection = BlindWatermarker(secret, strength).extract(image)
        payload = detection.watermark_payload
        detected = detection.detected
    elif suffix in {".py", ".md", ".markdown"}:
        modality = "python" if suffix == ".py" else "markdown"
        source = raw.decode("utf-8")
        evidence = (extract_code if modality == "python" else extract_text)(
            source, secret
        )
        payload, detected = evidence.watermark_payload, evidence.detected
    else:
        raise ValueError("receipt input must be a supported image, Python or Markdown")
    if not detected or payload is None:
        raise ValueError(
            "artifact has no authenticated watermark for this secret/profile"
        )
    return modality, payload


def sign_artifact_receipt(
    path: str | Path,
    secret: Secret,
    signing_key: str | bytes,
    owner: str,
    strength: float = 28,
) -> dict[str, Any]:
    """Extract an existing watermark and sign a detached receipt; do not edit input."""
    source = Path(path)
    raw = source.read_bytes()
    modality, payload = _artifact_payload(source, secret, strength, raw)
    return sign_provenance_receipt(
        signing_key,
        modality=modality,
        owner=owner,
        artifact_sha256=hashlib.sha256(raw).hexdigest(),
        watermark_payload=payload,
        secret=secret,
    )


def verify_artifact_receipt(
    path: str | Path,
    receipt: Mapping[str, Any],
    public_key_pem: str | bytes | None = None,
    secret: Secret | None = None,
    strength: float = 28,
) -> dict[str, Any]:
    """Verify exact bytes, then optionally recover and compare the blind payload."""
    source = Path(path)
    raw = source.read_bytes()
    result = verify_provenance_receipt(
        receipt, hashlib.sha256(raw).hexdigest(), public_key_pem
    )
    result["watermark_matches"] = None
    if result["verification_passed"] and secret is not None:
        result["watermark_matches"] = False
        try:
            modality, payload = _artifact_payload(source, secret, strength, raw)
            if (
                modality != receipt["modality"]
                or payload.hex() != (receipt["watermark_payload_hex"])
            ):
                raise ValueError("recovered watermark does not match receipt")
            result["watermark_matches"] = True
            result["watermark_authenticated"] = True
        except ValueError as exc:
            result["verification_passed"] = False
            result["watermark_authenticated"] = False
            result["reason"] = str(exc)
    return result
