"""Portable RFC 6962 section 2.1 proofs over AegisMark entry-hash bytes.

Proofs establish a relation to the supplied roots. Authenticate and retain those
roots independently; a self-consistent proof alone does not identify a publisher.
All verification is offline. No certificate-transparency wire format is implied.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from aegismark.trust._validation import digest, integer, strict_json
from aegismark.trust.keyring import (
    Keyring,
    canonical_public_key,
    key_id,
    load_keyring,
)
from aegismark.trust.transparency import (
    Checkpoint,
    Entry,
    _checkpoint,
    _hashes,
    _root,
    _split,
    generate_inclusion_proof,
    verify_inclusion_proof,
)

MAX_PROOF_BYTES = 16 * 1024
_EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
_LEGACY_INCLUSION = {"entry_hash", "index", "tree_size", "proof", "merkle_root"}
_HEADER = {"schema_version", "proof_type", "hash_algorithm"}


def _parent(left: str, right: str) -> str:
    return hashlib.sha256(
        b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)
    ).hexdigest()


def _nodes(proof: Any) -> list[str]:
    if not isinstance(proof, (list, tuple)) or len(proof) > 64:
        raise ValueError("proof must contain at most 64 sibling hashes")
    return [digest(node, "proof hash") for node in proof]


def _header(kind: str) -> dict[str, Any]:
    return {"schema_version": 1, "proof_type": kind, "hash_algorithm": "sha256"}


def _schema(value: Mapping[str, Any], kind: str, fields: set[str]) -> None:
    if set(value) != fields | _HEADER or any(
        type(value.get(key)) is not type(expected) or value[key] != expected
        for key, expected in _header(kind).items()
    ):
        raise ValueError(f"invalid {kind} proof schema or algorithm")


def read_proof(path: str | Path) -> dict[str, Any]:
    """Read bounded strict UTF-8 JSON, rejecting duplicate and nonfinite fields."""
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_PROOF_BYTES + 1)
    if len(raw) > MAX_PROOF_BYTES:
        raise ValueError("proof exceeds 16 KiB")
    value = strict_json(raw)
    if not isinstance(value, dict):
        raise ValueError("proof must be a JSON object")
    return value


def create_inclusion_export(entries: Sequence[Entry], index: int) -> dict[str, Any]:
    """Export entry digest, domain-separated leaf hash and compact audit path."""
    hashes = _hashes(entries)
    path = generate_inclusion_proof(hashes, index)
    return {
        **_header("inclusion"),
        "entry_hash": hashes[index],
        "leaf_hash": hashlib.sha256(b"\x00" + bytes.fromhex(hashes[index])).hexdigest(),
        "index": index,
        "tree_size": len(hashes),
        "proof": path,
        "merkle_root": _root(hashes),
    }


def generate_consistency_proof(
    entries: Sequence[Entry], from_size: int, *, to_size: int | None = None
) -> list[str]:
    """RFC 6962 SUBPROOF, with empty/equal prefixes represented by an empty path."""
    hashes = _hashes(entries)
    start = integer(from_size, "from_size")
    end = len(hashes) if to_size is None else integer(to_size, "to_size")
    if not start <= end <= len(hashes):
        raise ValueError("require 0 <= from_size <= to_size <= log size")
    if start == 0 or start == end:
        return []

    def subproof(values: Sequence[str], size: int, known: bool) -> list[str]:
        if size == len(values):
            return [] if known else [_root(values)]
        split = _split(len(values))
        if size <= split:
            return subproof(values[:split], size, known) + [_root(values[split:])]
        return subproof(values[split:], size - split, False) + [_root(values[:split])]

    return subproof(hashes[:end], start, True)


def verify_consistency_proof(
    from_size: int,
    to_size: int,
    proof: Sequence[str],
    from_root: str,
    to_root: str,
) -> bool:
    """Rebuild both roots, failing closed for bounds or missing/extra siblings.

    An empty prefix is consistent with any tree; it authenticates no history.
    Equal sizes require identical roots and an empty proof.
    """
    try:
        start = integer(from_size, "from_size")
        end = integer(to_size, "to_size")
        digest(from_root, "from_root")
        digest(to_root, "to_root")
        nodes = _nodes(proof)
        if start > end:
            return False
        if start == end:
            return (
                not nodes
                and from_root == to_root
                and (start != 0 or from_root == _EMPTY_ROOT)
            )
        if start == 0:
            return not nodes and from_root == _EMPTY_ROOT
        old_index, new_index = start - 1, end - 1
        while old_index & 1:
            old_index >>= 1
            new_index >>= 1
        if old_index == 0:
            old_hash = new_hash = from_root
        elif nodes:
            old_hash = new_hash = nodes.pop(0)
        else:
            return False
        for node in nodes:
            if new_index == 0:
                return False
            if old_index & 1 or old_index == new_index:
                old_hash = _parent(node, old_hash)
                new_hash = _parent(node, new_hash)
                while old_index != 0 and not old_index & 1:
                    old_index >>= 1
                    new_index >>= 1
            else:
                new_hash = _parent(new_hash, node)
            old_index >>= 1
            new_index >>= 1
        return new_index == 0 and old_hash == from_root and new_hash == to_root
    except (ValueError, TypeError, AttributeError):
        return False


def create_consistency_export(
    entries: Sequence[Entry], from_size: int, *, to_size: int | None = None
) -> dict[str, Any]:
    """Export a compact consistency proof between two prefixes of one snapshot."""
    hashes = _hashes(entries)
    end = len(hashes) if to_size is None else to_size
    proof = generate_consistency_proof(hashes, from_size, to_size=end)
    return {
        **_header("consistency"),
        "from_size": from_size,
        "to_size": end,
        "from_root": _root(hashes[:from_size]),
        "to_root": _root(hashes[:end]),
        "proof": proof,
    }


def _result(kind: str) -> dict[str, Any]:
    return {
        **_header(kind),
        "verification_passed": False,
        "proof_valid": False,
        "authenticated": False,
        "checkpoint_valid": None,
        "signature_valid": None,
        "key_trusted": None,
        "reason": "",
    }


def _authenticate(
    anchor: Checkpoint,
    public_key: str | bytes | None,
    policy: Keyring | None,
    result: dict[str, Any],
) -> None:
    if anchor.signature_b64 is None:
        if public_key is not None or policy is not None:
            raise ValueError("unsigned checkpoint cannot satisfy a signed policy")
        return
    result.update(signature_valid=False, key_trusted=False)
    pinned = canonical_public_key(public_key) if public_key is not None else None
    if policy is not None:
        record = policy.resolve_key(anchor.signer_key_id or "")
        if record is None:
            raise ValueError("checkpoint signer is unknown to this trust store")
        verdict = policy.evaluate_trust(record.public_key_pem)
        result.update({k: v for k, v in verdict.items() if k != "key_trusted"})
        if not verdict["key_trusted"]:
            raise ValueError("checkpoint signer is revoked")
        policy_pem = record.public_key_pem.encode("ascii")
        if pinned is not None and pinned != policy_pem:
            raise ValueError("checkpoint signer does not match the pinned key")
        pinned = policy_pem
    if pinned is None:
        raise ValueError("provide a trusted checkpoint public key or trust store")
    if key_id(pinned) != anchor.signer_key_id:
        raise ValueError("checkpoint signer_key_id does not match the full public key")
    key = serialization.load_pem_public_key(pinned)
    assert isinstance(key, Ed25519PublicKey)
    key.verify(base64.b64decode(anchor.signature_b64, validate=True), anchor.message())
    result.update(signature_valid=True, key_trusted=True, authenticated=True)


def verify_inclusion_export(
    value: Mapping[str, Any],
    *,
    checkpoint: Checkpoint | Mapping[str, Any] | str | Path | None = None,
    keyring: Keyring | str | Path | None = None,
    public_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Verify without the log, optionally binding the exact root/size to a signer.

    The frozen v1.0.0 five-field ``log prove`` document is accepted too. Without
    an authenticated checkpoint the result explicitly reports consistency only.
    """
    result = _result("inclusion")
    try:
        if not isinstance(value, Mapping):
            raise ValueError("proof must be a JSON object")
        if set(value) != _LEGACY_INCLUSION:
            _schema(value, "inclusion", _LEGACY_INCLUSION | {"leaf_hash"})
            leaf = hashlib.sha256(
                b"\x00" + bytes.fromhex(digest(value["entry_hash"], "entry_hash"))
            ).hexdigest()
            if digest(value["leaf_hash"], "leaf_hash") != leaf:
                raise ValueError("leaf_hash does not match entry_hash")
        if not verify_inclusion_proof(
            value["entry_hash"],
            value["index"],
            value["tree_size"],
            value["proof"],
            value["merkle_root"],
        ):
            raise ValueError("inclusion proof root, size or audit path mismatch")
        result.update(
            proof_valid=True,
            tree_size=value["tree_size"],
            index=value["index"],
            merkle_root=value["merkle_root"],
        )
        policy = load_keyring(keyring)
        if checkpoint is None:
            if policy is not None or public_key is not None:
                raise ValueError("a checkpoint is required with a trust store or key")
        else:
            result["checkpoint_valid"] = False
            anchor = _checkpoint(checkpoint)
            if (anchor.tree_size, anchor.merkle_root) != (
                value["tree_size"],
                value["merkle_root"],
            ):
                raise ValueError(
                    "proof must match checkpoint tree_size and Merkle root"
                )
            _authenticate(anchor, public_key, policy, result)
            result["checkpoint_valid"] = True
        result.update(
            verification_passed=True,
            reason="authenticated inclusion proof"
            if result["authenticated"]
            else "inclusion verified; no authenticated checkpoint",
        )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        InvalidSignature,
        UnsupportedAlgorithm,
        binascii.Error,
    ) as exc:
        result.update(
            verification_passed=False,
            authenticated=False,
            reason=str(exc) or "Ed25519 checkpoint signature verification failed",
        )
    return result


def verify_consistency_export(value: Mapping[str, Any]) -> dict[str, Any]:
    """Verify an append-only relation; roots still require independent trust."""
    result = _result("consistency")
    try:
        if not isinstance(value, Mapping):
            raise ValueError("proof must be a JSON object")
        _schema(
            value,
            "consistency",
            {"from_size", "to_size", "from_root", "to_root", "proof"},
        )
        valid = verify_consistency_proof(
            value["from_size"],
            value["to_size"],
            value["proof"],
            value["from_root"],
            value["to_root"],
        )
        result.update(
            verification_passed=valid,
            proof_valid=valid,
            from_size=value["from_size"],
            to_size=value["to_size"],
            from_root=value["from_root"],
            to_root=value["to_root"],
            reason="append-only relation verified; authenticate roots independently"
            if valid
            else "consistency proof bounds, roots or path mismatch",
        )
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        result["reason"] = str(exc)
    return result
