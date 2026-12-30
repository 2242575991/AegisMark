"""Bounded signed statements and inert renderers shared by release governance."""

from __future__ import annotations

import base64
import hashlib
import html
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegismark import __version__
from aegismark._provenance_input import json_copy, read_json
from aegismark.crypto.asymmetric import canonical_json
from aegismark.trust._validation import integer
from aegismark.trust.keyring import (
    Keyring,
    canonical_public_key,
    key_id,
    load_keyring,
)


def document(value: Mapping[str, Any] | str | Path) -> dict[str, Any]:
    result = (
        read_json(Path(value)) if isinstance(value, (str, Path)) else json_copy(value)
    )
    if not isinstance(result, dict):
        raise ValueError("expected a JSON object")
    return result


def nonblank(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(name + " must contain non-whitespace text")
    return value


def sha256(value: Mapping[str, Any], domain: bytes) -> str:
    return hashlib.sha256(domain + canonical_json(value)).hexdigest()


def private_key(value: str | bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(
        value.encode("utf-8") if isinstance(value, str) else value, password=None
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing key must be Ed25519")
    return key


def sign(
    body: Mapping[str, Any], key: Ed25519PrivateKey, domain: bytes
) -> dict[str, Any]:
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    statement = {**body, "signer_key_id": key_id(pem), "public_key_pem": pem.decode()}
    return {
        **statement,
        "signature_b64": base64.b64encode(
            key.sign(domain + canonical_json(statement))
        ).decode("ascii"),
    }


def authenticate(
    signed: Mapping[str, Any],
    domain: bytes,
    when: int,
    pins: Sequence[str | bytes],
    keyring: Keyring | str | Path | None,
) -> None:
    """External trust is mandatory; known retirement policy overrides every pin."""
    integer(when, "timestamp", 2**32 - 1)
    pem = canonical_public_key(signed["public_key_pem"])
    if signed["public_key_pem"] != pem.decode("ascii"):
        raise ValueError("public key must be canonical PEM")
    if signed["signer_key_id"] != key_id(pem):
        raise ValueError("signer_key_id does not match full public key")
    ring = load_keyring(keyring)
    record = ring.resolve_key(pem) if ring else None
    if record:
        if record.status == "revoked":
            raise ValueError("revoked signer: " + record.key_id)
        if when < record.created_at or (
            record.rotated_at is not None and when >= record.rotated_at
        ):
            raise ValueError("signer outside half-open rotation window")
    trusted = record is not None or pem in {canonical_public_key(p) for p in pins}
    if not trusted:
        raise ValueError("signer has no external trust anchor")
    signature = signed["signature_b64"]
    if not isinstance(signature, str):
        raise ValueError("signature must be base64 text")
    raw = base64.b64decode(signature, validate=True)
    if len(raw) != 64 or base64.b64encode(raw).decode("ascii") != signature:
        raise ValueError("signature must be canonical Ed25519 base64")
    public = serialization.load_pem_public_key(pem)
    assert isinstance(public, Ed25519PublicKey)
    try:
        public.verify(
            raw,
            domain
            + canonical_json({k: v for k, v in signed.items() if k != "signature_b64"}),
        )
    except InvalidSignature as exc:
        raise ValueError("Ed25519 signature verification failed") from exc


def render_json(report: Mapping[str, Any]) -> str:
    return (
        json.dumps(
            dict(report), ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False
        )
        + "\n"
    )


def render_markdown(report: Mapping[str, Any], title: str) -> str:
    raw = render_json(report)
    for char in "`<>":
        raw = raw.replace(char, f"\\u{ord(char):04x}")
    return "# " + title + "\n\n```json\n" + raw + "```\n"


def render_html(report: Mapping[str, Any], title: str) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" '
        'content="default-src &#39;none&#39;; base-uri &#39;none&#39;; '
        'form-action &#39;none&#39;"><title>'
        + html.escape(title)
        + "</title></head><body><h1>"
        + html.escape(title)
        + "</h1><pre>"
        + html.escape(render_json(report), quote=True)
        + "</pre></body></html>\n"
    )


def render_sarif(
    report: Mapping[str, Any], title: str, findings: Sequence[Mapping[str, Any]]
) -> str:
    rules = sorted({row["rule_id"] for row in findings})
    return render_json(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": title,
                            "version": __version__,
                            "rules": [{"id": r} for r in rules],
                        }
                    },
                    "results": [
                        {
                            "ruleId": row["rule_id"],
                            "level": row.get("severity", "error"),
                            "message": {"text": row["message"]},
                            "properties": dict(row),
                            "partialFingerprints": {
                                "aegismark/v1": row.get(
                                    "fingerprint",
                                    sha256(row, b"AegisMark/finding/v1\0"),
                                )
                            },
                        }
                        for row in findings
                    ],
                    "properties": dict(report),
                    "invocations": [{"executionSuccessful": True}],
                }
            ],
        }
    )
