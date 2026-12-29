"""Salted selective-disclosure Merkle commitments with external Ed25519 trust.

This is an issuer's signed commitment to supplied claims. It does not reverify
the original audit, dataset, SBOM or DSSE subject. Hidden paths, values and salts
never enter the public proof. Public salt commitments allow reuse detection
even for hidden leaves. Trust must be supplied separately.
"""

from __future__ import annotations

import base64
import copy
import secrets
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegismark._provenance_input import (
    MAX_BYTES,
    MAX_ITEMS,
    MAX_JSON_BYTES,
    archive_members,
    bounded_read,
    disjoint,
    encode,
    flatten,
    json_copy,
    pointer_parts,
    read_json,
    selection,
    sha256,
)
from aegismark.trust._validation import digest, strict_json
from aegismark.trust.keyring import (
    Keyring,
    canonical_public_key,
    key_id,
    load_keyring,
)

__all__ = [
    "create_redacted_proof",
    "verify_redacted_proof",
    "cosign_redacted_proof",
]

DOMAIN = b"aegismark/redacted-proof/v1\x00"
SCOPE = "issuer-committed claims; original provenance and subject not reverified"


def _source(source: Mapping[str, Any] | list[Any] | str | Path) -> tuple[Any, str]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        if path.name.endswith(".aegismark-capsule.zip"):
            from aegismark.capsule import MANIFEST, _validate_manifest

            members = archive_members(bounded_read(path, MAX_BYTES), "zip")
            if MANIFEST not in members:
                raise ValueError("capsule manifest is missing")
            envelope = strict_json(members[MANIFEST]["data"])
            if not isinstance(envelope, dict):
                raise ValueError("capsule manifest envelope must be an object")
            manifest = _validate_manifest(envelope.get("statement"))
            documents = {}
            for name, member in members.items():
                raw = member["data"]
                if name.endswith(".json"):
                    documents[name] = strict_json(raw)
                elif name.endswith((".jsonl", ".ndjson")):
                    lines = raw.splitlines()
                    if not lines or len(lines) > MAX_ITEMS:
                        raise ValueError("invalid capsule JSONL member")
                    documents[name] = [strict_json(line) for line in lines]
                else:
                    documents[name] = {"sha256": sha256(raw), "size_bytes": len(raw)}
            return json_copy({"manifest": manifest, "members": documents}), "capsule"
        document = read_json(path)
        kind = (
            "dataset-jsonl" if path.suffix.lower() in {".jsonl", ".ndjson"} else "json"
        )
    else:
        document, kind = json_copy(source), "json"
    if not isinstance(document, (dict, list)):
        raise ValueError("structured provenance must be a JSON object or array")
    if isinstance(document, dict) and "payloadType" in document:
        from aegismark.attest import _validate_intoto
        from aegismark.quorum import _envelope

        envelope, payload, _ = _envelope(document)
        statement = strict_json(payload)
        _validate_intoto(statement)
        document = {"envelope": envelope, "statement": statement}
        kind = "dsse"
    return document, kind


def _claim(salt: bytes, path: str, value: Any) -> str:
    return sha256(b"\x02" + DOMAIN + salt + encode({"path": path, "value": value}))


def _leaf(salt_hash: str, claim_hash: str) -> str:
    return sha256(b"\x00" + DOMAIN + bytes.fromhex(salt_hash + claim_hash))


def _node(left: str, right: str) -> str:
    return sha256(b"\x01" + DOMAIN + bytes.fromhex(left + right))


def _levels(leaves: list[str]) -> list[list[str]]:
    levels = [leaves]
    while len(levels[-1]) > 1:
        row = levels[-1]
        # An unpaired node is promoted unchanged, rather than duplicated.
        levels.append(
            [
                _node(row[i], row[i + 1]) if i + 1 < len(row) else row[i]
                for i in range(0, len(row), 2)
            ]
        )
    return levels


def _inclusion(levels: list[list[str]], index: int) -> list[dict[str, str]]:
    result = []
    for row in levels[:-1]:
        sibling = index ^ 1
        if sibling < len(row):
            result.append(
                {"side": "left" if index & 1 else "right", "sha256": row[sibling]}
            )
        index //= 2
    return result


def _private(raw: bytes) -> tuple[Ed25519PrivateKey, bytes, str]:
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing key must be Ed25519")
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return key, public, key_id(public)


def _signature(
    key: Ed25519PrivateKey, kid: str, commitment: Mapping[str, Any]
) -> dict[str, str]:
    return {
        "keyid": kid,
        "sig": base64.b64encode(key.sign(b"\x03" + DOMAIN + encode(commitment))).decode(
            "ascii"
        ),
    }


def create_redacted_proof(
    source: Mapping[str, Any] | list[Any] | str | Path,
    signing_key: bytes,
    *,
    disclose: Sequence[str] = (),
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Commit terminal claims; disclose only explicit pointer/dot-path selections.

    Selecting a container discloses its terminal descendants, including empty
    containers. Empty selections hide everything; the empty pointer selects the
    entire document. Overlapping or ambiguous selections are input errors.
    Each invocation uses fresh independent 256-bit salts and never mutates input.
    """
    document, kind = _source(source)
    if isinstance(disclose, (str, bytes)) or len(disclose) > MAX_ITEMS:
        raise ValueError("disclose must be a sequence of at most 4096 selectors")
    paths = [selection(document, path) for path in disclose]
    disjoint(paths)
    key, public, kid = _private(signing_key)
    ring = load_keyring(keyring)
    record = ring.resolve_key(public) if ring else None
    if record and record.status == "revoked":
        raise ValueError("signing key is revoked")
    leaves: list[dict[str, Any]] = []
    salts: set[bytes] = set()
    for index, (path, value) in enumerate(flatten(document)):
        salt = secrets.token_bytes(32)
        if len(salt) != 32 or salt in salts:
            raise ValueError("salt reuse or invalid random salt")
        salts.add(salt)
        salt_hash, claim_hash = sha256(salt), _claim(salt, path, value)
        visible = any(path == p or path.startswith(p + "/") for p in paths)
        leaves.append(
            {
                "index": index,
                "salt_sha256": salt_hash,
                "claim_sha256": claim_hash,
                "digest_sha256": _leaf(salt_hash, claim_hash),
                "disclosure": {"path": path, "value": value, "salt": salt.hex()}
                if visible
                else None,
            }
        )
    levels = _levels([leaf["digest_sha256"] for leaf in leaves])
    for leaf in leaves:
        leaf["proof"] = _inclusion(levels, leaf["index"])
    commitment = {
        "schema_version": 1,
        "kind": "aegismark-redacted-commitment",
        "algorithm": "SHA-256/Ed25519",
        "domain": DOMAIN[:-1].decode("ascii"),
        "root_sha256": levels[-1][0],
        "leaf_count": len(leaves),
        "source_kind": kind,
        "evidence_scope": SCOPE,
    }
    result = {
        "schema_version": 1,
        "kind": "aegismark-redacted-proof",
        "commitment": commitment,
        "leaves": leaves,
        "signatures": [_signature(key, kid, commitment)],
    }
    if len(encode(result)) > MAX_JSON_BYTES:
        raise ValueError("redacted proof exceeds 16 MiB")
    return result


def _structure(source: Mapping[str, Any] | str | Path) -> dict[str, Any]:
    proof = (
        read_json(Path(source))
        if isinstance(source, (str, Path))
        else json_copy(source)
    )
    if not isinstance(proof, dict) or set(proof) != {
        "schema_version",
        "kind",
        "commitment",
        "leaves",
        "signatures",
    }:
        raise ValueError("invalid redacted proof fields")
    if (
        type(proof["schema_version"]) is not int
        or proof["schema_version"] != 1
        or proof["kind"] != "aegismark-redacted-proof"
    ):
        raise ValueError("invalid redacted proof version or kind")
    commitment = proof["commitment"]
    if not isinstance(commitment, dict) or set(commitment) != {
        "schema_version",
        "kind",
        "algorithm",
        "domain",
        "root_sha256",
        "leaf_count",
        "source_kind",
        "evidence_scope",
    }:
        raise ValueError("invalid commitment fields")
    if (
        type(commitment["schema_version"]) is not int
        or commitment["schema_version"] != 1
        or commitment["kind"] != "aegismark-redacted-commitment"
        or commitment["algorithm"] != "SHA-256/Ed25519"
        or commitment["domain"] != DOMAIN[:-1].decode("ascii")
        or commitment["source_kind"] not in ("json", "dsse", "capsule", "dataset-jsonl")
        or commitment["evidence_scope"] != SCOPE
        or type(commitment["leaf_count"]) is not int
        or not 1 <= commitment["leaf_count"] <= MAX_ITEMS
    ):
        raise ValueError("invalid commitment parameters")
    digest(commitment["root_sha256"])
    leaves = proof["leaves"]
    if not isinstance(leaves, list) or len(leaves) != commitment["leaf_count"]:
        raise ValueError("leaf count mismatch")
    seen_salts, paths = set(), []
    for index, leaf in enumerate(leaves):
        if not isinstance(leaf, dict) or set(leaf) != {
            "index",
            "salt_sha256",
            "claim_sha256",
            "digest_sha256",
            "disclosure",
            "proof",
        }:
            raise ValueError("invalid leaf fields")
        if type(leaf["index"]) is not int or leaf["index"] != index:
            raise ValueError("duplicate or out-of-order leaf index")
        for field in ("salt_sha256", "claim_sha256", "digest_sha256"):
            digest(leaf[field], field)
        if leaf["salt_sha256"] in seen_salts:
            raise ValueError("salt reuse")
        seen_salts.add(leaf["salt_sha256"])
        if leaf["digest_sha256"] != _leaf(leaf["salt_sha256"], leaf["claim_sha256"]):
            raise ValueError("leaf commitment mismatch")
        disclosed = leaf["disclosure"]
        if disclosed is not None:
            if not isinstance(disclosed, dict) or set(disclosed) != {
                "path",
                "value",
                "salt",
            }:
                raise ValueError("invalid disclosure fields")
            pointer_parts(disclosed["path"])
            value = disclosed["value"]
            if isinstance(value, (dict, list)) and value:
                raise ValueError("disclosures must be terminal claims")
            salt = bytes.fromhex(digest(disclosed["salt"], "salt"))
            if (
                sha256(salt) != leaf["salt_sha256"]
                or _claim(salt, disclosed["path"], value) != leaf["claim_sha256"]
            ):
                raise ValueError("disclosed value, path or salt was tampered")
            paths.append(disclosed["path"])
    disjoint(paths)
    if paths != sorted(paths):
        raise ValueError("disclosed paths are not in canonical order")
    levels = _levels([leaf["digest_sha256"] for leaf in leaves])
    if levels[-1][0] != commitment["root_sha256"]:
        raise ValueError("Merkle root mismatch")
    for index, leaf in enumerate(leaves):
        if leaf["proof"] != _inclusion(levels, index):
            raise ValueError("invalid indexed Merkle inclusion proof")
    return proof


def verify_redacted_proof(
    proof: Mapping[str, Any] | str | Path,
    *,
    public_keys: Sequence[bytes] = (),
    keyring: Keyring | str | Path | None = None,
    threshold: int = 1,
    required_paths: Sequence[str] = (),
) -> dict[str, Any]:
    """Verify every leaf and endorsement against external full-key trust.

    All included signers must be trusted and valid; threshold is an additional
    minimum count. Revocation overrides pins. Only authenticated disclosed
    claims enter the result. Required paths are exact terminal JSON Pointers;
    operators retain roots externally if rollback resistance is required.
    """
    result: dict[str, Any] = {
        "schema_version": 1,
        "kind": "aegismark-redacted-verification",
        "verification_passed": False,
        "root_sha256": None,
        "leaf_count": 0,
        "disclosed_count": 0,
        "redacted_count": 0,
        "verified_key_ids": [],
        "revoked_key_ids": [],
        "disclosed_claims": {},
        "evidence_scope": SCOPE,
        "reason": "",
    }
    try:
        if type(threshold) is not int or not 1 <= threshold <= 128:
            raise ValueError("threshold must be an integer from 1 to 128")
        if isinstance(required_paths, (str, bytes)) or len(required_paths) > MAX_ITEMS:
            raise ValueError("required_paths must be a sequence of JSON Pointers")
        required = list(required_paths)
        disjoint(required)
        document = _structure(proof)
        ring = load_keyring(keyring)
        if isinstance(public_keys, (str, bytes)) or len(public_keys) > 128:
            raise ValueError("public_keys must be a sequence of at most 128 PEM keys")
        candidates: dict[str, bytes] = {}
        supplied = list(public_keys)
        if ring:
            supplied.extend(r.public_key_pem.encode("ascii") for r in ring.keys)
        for pem in supplied:
            public = canonical_public_key(pem)
            kid = key_id(public)
            if kid in candidates and candidates[kid] != public:
                raise ValueError("colliding key IDs")
            candidates[kid] = public
        if not candidates:
            raise ValueError("provide trusted public-key pins or a nonempty keyring")
        signatures = document["signatures"]
        if not isinstance(signatures, list) or not 1 <= len(signatures) <= 128:
            raise ValueError("proof requires 1 to 128 signatures")
        seen: set[str] = set()
        message = b"\x03" + DOMAIN + encode(document["commitment"])
        for entry in signatures:
            if not isinstance(entry, dict) or set(entry) != {"keyid", "sig"}:
                raise ValueError("invalid signature fields")
            kid = digest(entry["keyid"], "keyid", 16)
            if kid in seen:
                raise ValueError("duplicate signer key ID")
            seen.add(kid)
            if not isinstance(entry["sig"], str):
                raise ValueError("signature must be base64 text")
            raw = base64.b64decode(entry["sig"], validate=True)
            if len(raw) != 64 or base64.b64encode(raw).decode("ascii") != entry["sig"]:
                raise ValueError("invalid canonical Ed25519 signature")
            trusted_public = candidates.get(kid)
            if trusted_public is None:
                raise ValueError("unknown signer")
            key = serialization.load_pem_public_key(trusted_public)
            assert isinstance(key, Ed25519PublicKey)
            key.verify(raw, message)
            record = ring.resolve_key(trusted_public) if ring else None
            if record and record.status == "revoked":
                result["revoked_key_ids"].append(kid)
                raise ValueError("signer is revoked")
            result["verified_key_ids"].append(kid)
        if len(seen) < threshold:
            raise ValueError("trusted signer count is below threshold")
        disclosed = {
            leaf["disclosure"]["path"]: leaf["disclosure"]["value"]
            for leaf in document["leaves"]
            if leaf["disclosure"] is not None
        }
        if set(required) - disclosed.keys():
            raise ValueError("required claims were not disclosed")
        result.update(
            verification_passed=True,
            root_sha256=document["commitment"]["root_sha256"],
            leaf_count=len(document["leaves"]),
            disclosed_count=len(disclosed),
            redacted_count=len(document["leaves"]) - len(disclosed),
            disclosed_claims=disclosed,
        )
    except InvalidSignature:
        result["reason"] = "invalid Ed25519 endorsement"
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
        result["reason"] = str(exc) or "invalid proof input"
    result["verified_key_ids"].sort()
    result["revoked_key_ids"].sort()
    return result


def cosign_redacted_proof(
    proof: Mapping[str, Any] | str | Path,
    signing_key: bytes,
    *,
    public_keys: Sequence[bytes] = (),
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Append a witness only after all existing endorsements verify unchanged."""
    document = _structure(proof)
    verdict = verify_redacted_proof(document, public_keys=public_keys, keyring=keyring)
    if not verdict["verification_passed"]:
        raise ValueError("prior endorsements failed: " + verdict["reason"])
    key, public, kid = _private(signing_key)
    ring = load_keyring(keyring)
    record = ring.resolve_key(public) if ring else None
    if record and record.status == "revoked":
        raise ValueError("witness key is revoked")
    if kid in verdict["verified_key_ids"] or len(document["signatures"]) == 128:
        raise ValueError("duplicate signer or signature count limit")
    result = copy.deepcopy(document)
    result["signatures"].append(_signature(key, kid, result["commitment"]))
    if len(encode(result)) > MAX_JSON_BYTES:
        raise ValueError("redacted proof exceeds 16 MiB")
    return result
