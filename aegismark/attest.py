"""Offline in-toto Statement v1 export and Ed25519 DSSE PAE verification.

This is a custom AegisMark predicate, not a claim of a SLSA assurance level,
Sigstore identity, certificate validation or transparency-log inclusion.
The exporter endorses the original receipt; subject digests retain its scope.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegismark.crypto.asymmetric import canonical_json, verify_provenance_receipt
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import verify_statement
from aegismark.stream import read_stream_provenance
from aegismark.trust._validation import digest, strict_json, text
from aegismark.trust.keyring import (
    Keyring,
    canonical_public_key,
    key_id,
    load_keyring,
)

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://aegismark.dev/provenance/v1"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
MAX_ATTESTATION_BYTES = 16 * 1024 * 1024
_CONTEXTS = {
    "stream": "stream",
    "pdf": "pdf",
    "office": "office",
    "svg": "svg",
    "aegismark-audio-receipt": "audio-receipt",
    "aegismark-bundle": "bundle",
    "sbom": "sbom",
}

__all__ = [
    "STATEMENT_TYPE",
    "PREDICATE_TYPE",
    "PAYLOAD_TYPE",
    "dsse_pae",
    "export_intoto",
    "verify_intoto",
    "read_intoto",
]


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSEv1 + SP + decimal UTF-8 byte lengths; payload bytes are not reserialized."""
    if not isinstance(payload_type, str) or not isinstance(payload, bytes):
        raise ValueError("PAE requires a text payload type and bytes payload")
    encoded = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(encoded)).encode("ascii")
        + b" "
        + encoded
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def _read_json(path: Path) -> dict[str, Any]:
    with path.open("rb") as source:
        raw = source.read(MAX_ATTESTATION_BYTES + 1)
    if len(raw) > MAX_ATTESTATION_BYTES:
        raise ValueError("attestation JSON exceeds 16 MiB")
    value = strict_json(raw)
    if not isinstance(value, dict):
        raise ValueError("attestation must be a JSON object")
    return value


def read_intoto(path: str | Path) -> dict[str, Any]:
    """Read bounded JSON with duplicate-field, nonfinite and UTF-8 validation."""
    return _read_json(Path(path))


def _receipt(source: Mapping[str, Any] | str | Path) -> dict[str, Any]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        try:
            return read_stream_provenance(path)
        except ValueError as error:
            value = _read_json(path)
            if "chunk_digests" in value:
                raise ValueError(f"invalid streaming sidecar: {error}") from error
    elif isinstance(source, Mapping):
        value = dict(source)
    else:
        raise ValueError("source must be a receipt object or JSON path")
    # Accept receipt-sign, stream-sign and inspect --json command output too.
    if isinstance(value.get("receipt"), dict):
        value = value["receipt"]
    elif isinstance(value.get("provenance"), dict):
        value = value["provenance"]
    elif "output" in value and "ed25519_signature_b64" in value:
        value = {k: v for k, v in value.items() if k != "output"}
    return value


def _subject_data(receipt: dict[str, Any]) -> tuple[list[dict[str, Any]], str, str]:
    if "ed25519_signature_b64" in receipt:
        return (
            [
                {
                    "name": str(receipt.get("asset_id", "artifact")),
                    "digest": {"sha256": digest(receipt.get("artifact_sha256"))},
                }
            ],
            "receipt",
            "exact-artifact-bytes",
        )
    statement = receipt.get("statement")
    if not isinstance(statement, dict) or statement.get("kind") not in _CONTEXTS:
        raise ValueError("unsupported AegisMark receipt kind")
    kind = statement["kind"]
    name = str(statement.get("file_name", statement.get("asset_id", kind)))
    if kind == "aegismark-bundle" and statement.get("files"):
        return (
            [
                {
                    "name": text(row["path"], "subject name"),
                    "digest": {"sha256": digest(row["sha256"])},
                }
                for row in statement["files"]
            ],
            kind,
            "bundle-file-bytes",
        )
    fields = {
        "stream": ("whole_sha256", "exact-file-bytes"),
        "pdf": ("body_sha256", "original-pdf-prefix-bytes"),
        "office": ("inventory_sha256", "canonical-office-member-inventory"),
        "svg": ("artwork_sha256", "canonical-svg-artwork"),
        "aegismark-audio-receipt": ("pcm_sha256", "pcm-sample-bytes"),
        "sbom": ("document_sha256", "canonical-unattested-sbom"),
    }
    if kind in fields:
        field, scope = fields[kind]
        return (
            [{"name": name, "digest": {"sha256": digest(statement.get(field))}}],
            kind,
            scope,
        )
    # An empty bundle has no artifact subjects: explicitly attest the receipt.
    return (
        [
            {
                "name": "aegismark-receipt.json",
                "digest": {
                    "sha256": hashlib.sha256(canonical_json(receipt)).hexdigest()
                },
            }
        ],
        kind,
        "canonical-receipt-bytes",
    )


def export_intoto(
    source: Mapping[str, Any] | str | Path,
    signing_key: bytes,
    *,
    secret: Secret | None = None,
    subject_name: str | None = None,
) -> dict[str, Any]:
    """Check receipt consistency and endorse it in a standard DSSE envelope.

    HMAC sources require their secret; Ed25519 sources are checked using their
    embedded key. Publisher identity is the new DSSE signer's endorsement,
    independently pinned by the downstream verifier. No source file is read.
    """
    receipt = _receipt(source)
    subjects, kind, scope = _subject_data(receipt)
    if "ed25519_signature_b64" in receipt:
        trust = verify_provenance_receipt(
            receipt, public_key_pem=receipt.get("public_key_pem"), secret=secret
        )
    else:
        embedded = receipt.get("public_key_pem")
        trust = verify_statement(
            receipt,
            _CONTEXTS[kind],
            secret=secret,
            public_key=embedded.encode("ascii") if isinstance(embedded, str) else None,
        )
    if not trust["verification_passed"]:
        raise ValueError("source receipt verification failed: " + trust["reason"])
    if subject_name is not None:
        if len(subjects) != 1:
            raise ValueError("subject_name requires a single-subject receipt")
        subjects[0]["name"] = text(subject_name, "subject_name", 4096)
    key = serialization.load_pem_private_key(signing_key, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("DSSE signing key must be Ed25519")
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    statement = {
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "schema_version": 1,
            "source_kind": kind,
            "verification_scope": scope,
            "receipt_sha256": hashlib.sha256(canonical_json(receipt)).hexdigest(),
            "receipt": receipt,
        },
    }
    payload = canonical_json(statement)
    envelope = {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {
                "keyid": key_id(public),
                "sig": base64.b64encode(
                    key.sign(dsse_pae(PAYLOAD_TYPE, payload))
                ).decode("ascii"),
            }
        ],
    }
    if len(canonical_json(envelope)) > MAX_ATTESTATION_BYTES:
        raise ValueError("DSSE envelope exceeds 16 MiB")
    return envelope


def _decode(value: Any) -> bytes:
    if not isinstance(value, str):
        raise ValueError("DSSE base64 fields must be strings")
    # The DSSE protocol requires accepting standard and URL-safe base64.
    return base64.b64decode(value, altchars=b"-_", validate=True)


def _validate_intoto(statement: Any) -> dict[str, Any]:
    if not isinstance(statement, dict) or statement.get("_type") != STATEMENT_TYPE:
        raise ValueError("expected in-toto Statement v1")
    if statement.get("predicateType") != PREDICATE_TYPE:
        raise ValueError("unsupported in-toto predicateType")
    subjects, predicate = statement.get("subject"), statement.get("predicate")
    if (
        not isinstance(subjects, list)
        or not subjects
        or not isinstance(predicate, dict)
    ):
        raise ValueError("in-toto requires subjects and an AegisMark predicate")
    for subject in subjects:
        if not isinstance(subject, dict) or not isinstance(subject.get("digest"), dict):
            raise ValueError("invalid in-toto subject")
        digest(subject["digest"].get("sha256"), "subject sha256")
        if "name" in subject:
            text(subject["name"], "subject name", 4096)
    receipt = predicate.get("receipt")
    if (
        not isinstance(receipt, dict)
        or type(predicate.get("schema_version")) is not int
        or predicate["schema_version"] != 1
    ):
        raise ValueError("invalid AegisMark predicate schema")
    if (
        predicate.get("receipt_sha256")
        != hashlib.sha256(canonical_json(receipt)).hexdigest()
    ):
        raise ValueError("predicate receipt digest mismatch")
    expected, kind, scope = _subject_data(receipt)
    if (
        predicate.get("source_kind") != kind
        or predicate.get("verification_scope") != scope
        or [s["digest"]["sha256"] for s in subjects]
        != [s["digest"]["sha256"] for s in expected]
    ):
        raise ValueError("in-toto subject or scope does not match source receipt")
    return statement


def verify_intoto(
    envelope: Mapping[str, Any],
    *,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Verify exact PAE bytes offline with at least one full trusted Ed25519 key.

    keyid is an unauthenticated lookup hint, never an authority. Unknown DSSE
    fields are ignored per the envelope specification. A keyring's revocation
    policy is enforced even when a matching explicit public key is provided.
    """
    result: dict[str, Any] = {
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "reason": "",
        "trust_state": "unconfigured",
        "verified_key_ids": [],
    }
    try:
        if (
            not isinstance(envelope, Mapping)
            or len(canonical_json(envelope)) > MAX_ATTESTATION_BYTES
        ):
            raise ValueError("invalid or oversized DSSE envelope")
        if envelope.get("payloadType") != PAYLOAD_TYPE:
            raise ValueError("unsupported DSSE payloadType")
        payload = _decode(envelope.get("payload"))
        signatures = envelope.get("signatures")
        if not isinstance(signatures, list) or not signatures or len(signatures) > 128:
            raise ValueError("DSSE requires 1 to 128 signatures")
        decoded = []
        for signature in signatures:
            if not isinstance(signature, dict) or not isinstance(
                signature.get("keyid", ""), str
            ):
                raise ValueError("invalid DSSE signature entry")
            decoded.append(_decode(signature.get("sig")))
        policy = load_keyring(keyring)
        candidates = (
            [canonical_public_key(public_key)]
            if public_key is not None
            else (
                [record.public_key_pem.encode("ascii") for record in policy.keys]
                if policy is not None
                else []
            )
        )
        if not candidates:
            raise ValueError("provide a trusted Ed25519 public key or nonempty keyring")
        message = dsse_pae(PAYLOAD_TYPE, payload)
        rejected_reason = ""
        for pem in candidates:
            key = serialization.load_pem_public_key(pem)
            assert isinstance(key, Ed25519PublicKey)
            for signature in decoded:
                try:
                    key.verify(signature, message)
                except InvalidSignature:
                    continue
                result["signature_valid"] = True
                verdict = (
                    policy.evaluate_trust(pem)
                    if policy is not None
                    else {
                        "key_id": key_id(pem),
                        "key_trusted": True,
                        "trust_state": "pinned",
                    }
                )
                if not verdict["key_trusted"]:
                    if not result["key_trusted"]:
                        result.update(verdict)
                    rejected_reason = str(
                        verdict.get("trust_reason") or "signing key is not trusted"
                    )
                    continue
                result.update(verdict)
                if key_id(pem) not in result["verified_key_ids"]:
                    result["verified_key_ids"].append(key_id(pem))
        if not result["key_trusted"]:
            raise ValueError(
                rejected_reason or "DSSE Ed25519 signature verification failed"
            )
        # Parse the already-verified bytes exactly once; never serialize before PAE.
        statement = _validate_intoto(strict_json(payload))
        result.update(verification_passed=True, statement=statement)
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OSError,
        UnicodeError,
        RecursionError,
        binascii.Error,
        UnsupportedAlgorithm,
    ) as exc:
        result["verification_passed"] = False
        result["reason"] = str(exc)
    return result
