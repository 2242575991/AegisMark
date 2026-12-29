"""Offline Ed25519 witness endorsements over unchanged in-toto DSSE bytes.

Pins and keyrings are external trust inputs. Signer metadata is operator policy,
never envelope identity. Revocation overrides pins; an unknown or invalid
signature cannot contribute to a threshold, an owner count or a required role.
"""

from __future__ import annotations

import base64
import copy
import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegismark.attest import (
    MAX_ATTESTATION_BYTES,
    PAYLOAD_TYPE,
    _decode,
    _validate_intoto,
    dsse_pae,
    read_intoto,
)
from aegismark.crypto.asymmetric import canonical_json
from aegismark.policy import _cell, render_policy_json, render_policy_sarif
from aegismark.trust._validation import digest, strict_json
from aegismark.trust.keyring import (
    Keyring,
    canonical_public_key,
    key_id,
    load_keyring,
)

__all__ = [
    "cosign_intoto",
    "verify_quorum",
    "validate_quorum_policy",
    "render_quorum_json",
    "render_quorum_markdown",
    "render_quorum_sarif",
]


def _name(value: Any) -> str:
    # Same nonblank rule as the published JSON Schema (including Unicode).
    if not isinstance(value, str) or not value.strip():
        raise ValueError("names must be nonblank strings")
    return value


def _names(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("roles must be an array of unique nonblank strings")
    names = [_name(item) for item in value]
    if len(set(names)) != len(names):
        raise ValueError("duplicate role")
    return sorted(names)


def validate_quorum_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    """Validate strict operator policy and return a normalized independent copy.

    Missing optional fields acquire defaults. Keyring owners take precedence
    over metadata owners and a conflicting override is rejected.
    """
    allowed = {
        "threshold",
        "distinct_owners",
        "required_roles",
        "signer_metadata",
        "fail_on_revoked_cosigner",
    }
    if not isinstance(policy, Mapping) or set(policy) - allowed:
        raise ValueError("unknown quorum policy fields")
    threshold = policy.get("threshold", 1)
    if type(threshold) is not int or not 1 <= threshold <= 128:
        raise ValueError("threshold must be an integer from 1 to 128")
    result: dict[str, Any] = {"threshold": threshold}
    for name in ("distinct_owners", "fail_on_revoked_cosigner"):
        value = policy.get(name, False)
        if type(value) is not bool:
            raise ValueError(name + " must be boolean")
        result[name] = value
    result["required_roles"] = _names(policy.get("required_roles", []))
    metadata = policy.get("signer_metadata", {})
    if not isinstance(metadata, Mapping) or len(metadata) > 128:
        raise ValueError("signer_metadata must map at most 128 key IDs to metadata")
    normalized = {}
    for kid, entry in metadata.items():
        digest(kid, "signer key_id", 16)
        if not isinstance(entry, Mapping) or set(entry) - {"owner", "roles"}:
            raise ValueError("signer metadata accepts only owner and roles")
        normalized[kid] = {
            **({"owner": _name(entry["owner"])} if "owner" in entry else {}),
            "roles": _names(entry.get("roles", [])),
        }
    result["signer_metadata"] = dict(sorted(normalized.items()))
    return result


def _envelope(
    source: Mapping[str, Any] | str | Path,
) -> tuple[dict[str, Any], bytes, list[dict[str, Any]]]:
    envelope = read_intoto(source) if isinstance(source, (str, Path)) else source
    if not isinstance(envelope, Mapping):
        raise ValueError("DSSE envelope must be an object")
    if len(canonical_json(envelope)) > MAX_ATTESTATION_BYTES:
        raise ValueError("DSSE envelope exceeds 16 MiB")
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        raise ValueError("unsupported DSSE payloadType")
    payload = _decode(envelope.get("payload"))
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not 1 <= len(signatures) <= 128:
        raise ValueError("DSSE requires 1 to 128 signatures")
    seen = set()
    for entry in signatures:
        if not isinstance(entry, dict):
            raise ValueError("invalid DSSE signature entry")
        kid = digest(entry.get("keyid"), "signature keyid", 16)
        if kid in seen:
            raise ValueError("duplicate signature keyid")
        seen.add(kid)
        if len(_decode(entry.get("sig"))) != 64:
            raise ValueError("Ed25519 signatures must contain 64 bytes")
    return dict(envelope), payload, signatures


def verify_quorum(
    envelope: Mapping[str, Any] | str | Path,
    *,
    threshold: int = 1,
    public_keys: Sequence[bytes] = (),
    keyring: Keyring | str | Path | None = None,
    distinct_owners: bool = False,
    required_roles: Sequence[str] = (),
    signer_metadata: Mapping[str, Mapping[str, Any]] | None = None,
    fail_on_revoked_cosigner: bool = False,
) -> dict[str, Any]:
    """Check M-of-N signatures, external trust and optional owner/role gates.

    With distinct_owners, at least M distinct known owners must endorse. Required
    roles must be covered by counted signers. Roles are nonexclusive labels, so
    one signer can cover several. Rotated keys retain historical keyring trust.
    Subject artifact bytes are not read; this verdict covers DSSE endorsement.
    Invalid signatures do not count; malformed envelopes fail closed.
    """
    result: dict[str, Any] = {
        "schema_version": 1,
        "kind": "aegismark-quorum-verification",
        "verification_passed": False,
        "quorum_passed": False,
        "envelope_valid": False,
        "threshold": 1,
        "signature_count": 0,
        "trusted_signer_count": 0,
        "distinct_owner_count": 0,
        "verified_key_ids": [],
        "revoked_key_ids": [],
        "missing_roles": [],
        "signers": [],
        "violations": [],
        "payload_sha256": None,
        "evidence_scope": "dsse-endorsement; subject content not re-read",
        "reason": "",
    }

    def fail(rule: str, message: str) -> None:
        result["violations"].append(
            {"rule_id": rule, "severity": "error", "path": "", "message": message}
        )

    try:
        if isinstance(required_roles, (str, bytes)):
            raise ValueError("required_roles must be a sequence of role names")
        config = validate_quorum_policy(
            {
                "threshold": threshold,
                "distinct_owners": distinct_owners,
                "required_roles": list(required_roles),
                "signer_metadata": {} if signer_metadata is None else signer_metadata,
                "fail_on_revoked_cosigner": fail_on_revoked_cosigner,
            }
        )
        result["threshold"] = config["threshold"]
        _, payload, signatures = _envelope(envelope)
        _validate_intoto(strict_json(payload))
        result["signature_count"] = len(signatures)
        policy = load_keyring(keyring)
        if isinstance(public_keys, (str, bytes)):
            raise ValueError("public_keys must be a sequence of PEM keys")
        candidates: dict[str, bytes] = {}
        pinned: set[str] = set()
        for pin in public_keys:
            canonical = canonical_public_key(pin)
            kid = key_id(canonical)
            if kid in candidates and candidates[kid] != canonical:
                raise ValueError("colliding key IDs require separate trust policies")
            candidates[kid] = canonical
            pinned.add(kid)
        for ring_record in policy.keys if policy else ():
            canonical = ring_record.public_key_pem.encode("ascii")
            if (
                ring_record.key_id in candidates
                and candidates[ring_record.key_id] != canonical
            ):
                raise ValueError("colliding key IDs require separate trust policies")
            candidates[ring_record.key_id] = canonical
        if not candidates:
            raise ValueError("provide trusted public-key pins or a nonempty keyring")
        metadata = config["signer_metadata"]
        for kid, entry in metadata.items():
            record = policy.resolve_key(kid) if policy else None
            if record and "owner" in entry and entry["owner"] != record.owner:
                raise ValueError("metadata owner conflicts with keyring owner")
        message = dsse_pae(PAYLOAD_TYPE, payload)
        for signature in sorted(signatures, key=lambda s: s["keyid"]):
            kid = signature["keyid"]
            pem = candidates.get(kid)
            record = policy.resolve_key(pem) if policy and pem else None
            revoked = bool(record and record.status == "revoked")
            entry = metadata.get(kid, {})
            valid = False
            if pem is not None:
                key = serialization.load_pem_public_key(pem)
                assert isinstance(key, Ed25519PublicKey)
                try:
                    key.verify(_decode(signature["sig"]), message)
                    valid = True
                except InvalidSignature:
                    pass
            trusted = not revoked and (
                kid in pinned or bool(record and record.status in {"active", "rotated"})
            )
            # A tainted signer is a *valid* signature by a revoked full key;
            # an unauthenticated keyid alone cannot falsely assert endorsement.
            if revoked and valid:
                result["revoked_key_ids"].append(kid)
            counted = valid and trusted
            result["signers"].append(
                {
                    "key_id": kid,
                    "signature_valid": valid,
                    "key_trusted": trusted,
                    "counted": counted,
                    "trust_state": "revoked"
                    if revoked
                    else (
                        "trusted-" + record.status
                        if record
                        else "pinned"
                        if kid in pinned
                        else "unknown"
                    ),
                    "owner": record.owner if record else entry.get("owner"),
                    "roles": entry.get("roles", []),
                }
            )
        result.update(
            envelope_valid=True, payload_sha256=hashlib.sha256(payload).hexdigest()
        )
        counted_rows = [r for r in result["signers"] if r["counted"]]
        owners = {r["owner"] for r in counted_rows if r["owner"] is not None}
        roles = {role for r in counted_rows for role in r["roles"]}
        result.update(
            trusted_signer_count=len(counted_rows),
            distinct_owner_count=len(owners),
            verified_key_ids=[r["key_id"] for r in counted_rows],
            missing_roles=sorted(set(config["required_roles"]) - roles),
        )
        if len(counted_rows) < threshold:
            fail(
                "quorum.threshold",
                f"{len(counted_rows)} trusted signers; need {threshold}",
            )
        if distinct_owners and len(owners) < threshold:
            fail(
                "quorum.distinct_owners",
                f"{len(owners)} known owners; need {threshold}",
            )
        if result["missing_roles"]:
            fail("quorum.required_roles", "required roles are not covered")
        if fail_on_revoked_cosigner and result["revoked_key_ids"]:
            fail("quorum.revoked_cosigner", "envelope contains a revoked endorsement")
        result["verification_passed"] = result["quorum_passed"] = not result[
            "violations"
        ]
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OSError,
        UnicodeError,
        RecursionError,
        UnsupportedAlgorithm,
    ) as exc:
        fail("quorum.invalid_input", str(exc) or "invalid quorum input")
    result["violations"].sort(key=lambda r: (r["rule_id"], r["message"]))
    result["reason"] = "; ".join(r["message"] for r in result["violations"])
    return result


def cosign_intoto(
    envelope: Mapping[str, Any] | str | Path,
    signing_key: bytes,
    *,
    public_keys: Sequence[bytes] = (),
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Append a witness signature only after verifying every prior endorsement.

    Supply pins or a keyring covering all prior keys. Duplicate or revoked keys,
    invalid signatures and semantically tampered statements are rejected. The
    input object and all original payload/signature fields remain untouched.
    """
    source, payload, signatures = _envelope(envelope)
    key = serialization.load_pem_private_key(signing_key, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("DSSE signing key must be Ed25519")
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    kid = key_id(public)
    if any(s["keyid"] == kid for s in signatures):
        raise ValueError("duplicate signature keyid")
    if len(signatures) == 128:
        raise ValueError("DSSE supports at most 128 signatures")
    verdict = verify_quorum(
        source,
        threshold=len(signatures),
        public_keys=public_keys,
        keyring=keyring,
        fail_on_revoked_cosigner=True,
    )
    if not verdict["verification_passed"]:
        raise ValueError("prior endorsements failed: " + verdict["reason"])
    policy = load_keyring(keyring)
    record = policy.resolve_key(public) if policy else None
    if record and record.status == "revoked":
        raise ValueError("witness key is revoked")
    result = copy.deepcopy(source)
    result["signatures"].append(
        {
            "keyid": kid,
            "sig": base64.b64encode(key.sign(dsse_pae(PAYLOAD_TYPE, payload))).decode(
                "ascii"
            ),
        }
    )
    if len(canonical_json(result)) > MAX_ATTESTATION_BYTES:
        raise ValueError("DSSE envelope exceeds 16 MiB")
    return result


def render_quorum_json(report: Mapping[str, Any]) -> str:
    """Render a deterministic quorum verdict as JSON."""
    return render_policy_json(report)


def render_quorum_markdown(report: Mapping[str, Any]) -> str:
    """Render a quorum verdict with escaped signer and policy metadata."""
    lines = [
        "# AegisMark quorum verification",
        "",
        "Passed: " + str(report["verification_passed"]).lower(),
        f"Trusted signers: {report['trusted_signer_count']} / {report['threshold']}",
        "Scope: " + _cell(report["evidence_scope"]),
        "",
        "| Key ID | Signature valid | Counted | Trust | Owner | Roles |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in report["signers"]:
        lines.append(
            "| "
            + " | ".join(
                _cell(row[k])
                for k in (
                    "key_id",
                    "signature_valid",
                    "counted",
                    "trust_state",
                    "owner",
                    "roles",
                )
            )
            + " |"
        )
    lines.extend(["", "Reason: " + _cell(report["reason"])])
    return "\n".join(lines) + "\n"


def render_quorum_sarif(report: Mapping[str, Any]) -> str:
    """Render a stable SARIF 2.1.0 quorum policy verdict."""
    value = strict_json(
        render_policy_sarif(
            {
                "policy_passed": report["verification_passed"],
                "violations": report["violations"],
            }
        ).encode("utf-8")
    )
    run = value["runs"][0]
    run["tool"]["driver"]["name"] = "AegisMark quorum"
    run["properties"] = {
        name: report[name]
        for name in (
            "verification_passed",
            "threshold",
            "trusted_signer_count",
            "evidence_scope",
        )
    }
    return render_policy_json(value)
