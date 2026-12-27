"""Bounded, disk-free adapters for the Studio trust and transparency workspace."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.trust._validation import integer, strict_json
from aegismark.trust.keyring import Keyring, key_id
from aegismark.trust.transparency import (
    ENTRY_DOMAIN,
    GENESIS_HASH,
    MAX_ENTRY_BYTES,
    Checkpoint,
    compute_merkle_root,
    generate_inclusion_proof,
    parse_log_bytes,
    verify_inclusion_proof,
    verify_log_bytes,
)

MAX_TRUST_BODY_BYTES = 2 * 1024 * 1024
MAX_TRUST_LOG_BYTES = 1024 * 1024
MAX_TRUST_KEYRING_BYTES = 256 * 1024
MAX_TRUST_ENTRIES = 2048


def _document(value: Any, name: str, limit: int) -> dict[str, Any]:
    if isinstance(value, str):
        raw = value.encode("utf-8")
    elif isinstance(value, dict):
        raw = canonical_json(value)
    else:
        raise ValueError(f"{name} must be a JSON object or JSON text")
    if len(raw) > limit:
        raise ValueError(f"{name} exceeds {limit} bytes")
    parsed = strict_json(raw)
    if not isinstance(parsed, dict):
        raise ValueError(f"{name} must be a JSON object")
    return parsed


def _demo() -> dict[str, Any]:
    """Ephemeral public test evidence; receipt digests are illustrative claims."""
    private, public, _ = generate_ed25519_keypair()
    identifier = key_id(public)
    policy = {
        "schema_version": 1,
        "keys": [
            {
                "key_id": identifier,
                "label": "Studio demo",
                "owner": "Demo publisher",
                "algorithm": "Ed25519",
                "public_key_pem": public.decode("ascii"),
                "status": "active",
                "created_at": 0,
            }
        ],
    }
    entries = []
    previous = GENESIS_HASH
    for index in range(3):
        entry = {
            "index": index,
            "timestamp": index,
            "artifact_path": f"demo/artifact-{index}.pdf",
            "modality": "pdf",
            "receipt_sha256": hashlib.sha256(
                f"demo receipt {index}".encode()
            ).hexdigest(),
            "owner": "Demo publisher",
            "asset_id": f"demo-{index}",
            "key_id": identifier,
            "prev_entry_hash": previous,
        }
        entry["entry_hash"] = hashlib.sha256(
            ENTRY_DOMAIN + canonical_json(entry)
        ).hexdigest()
        previous = str(entry["entry_hash"])
        entries.append(entry)
    anchor = Checkpoint(
        3,
        compute_merkle_root(entries),
        3,
        identifier,
        base64.b64encode(bytes(64)).decode("ascii"),
    )
    signer = serialization.load_pem_private_key(private, password=None)
    assert isinstance(signer, Ed25519PrivateKey)
    checkpoint = {
        **anchor.to_dict(),
        "signature_b64": base64.b64encode(signer.sign(anchor.message())).decode(
            "ascii"
        ),
    }
    return {
        "keyring": policy,
        "log_jsonl": b"".join(canonical_json(e) + b"\n" for e in entries).decode(
            "utf-8"
        ),
        "checkpoint": checkpoint,
        "index": 0,
    }


def verify_trust_request(data: dict[str, Any]) -> dict[str, Any]:
    """Inspect policy, verify a log/anchor, and generate or check an audit path.

    Paths inside log records remain inert metadata. A supplied proof must agree
    with this log snapshot, not merely a root chosen by its submitter.
    """
    allowed = {
        "demo",
        "keyring",
        "log_jsonl",
        "checkpoint",
        "public_key_pem",
        "index",
        "proof",
    }
    if data.keys() - allowed:
        raise ValueError("unknown trust request field")
    demo = data.get("demo", False)
    if not isinstance(demo, bool):
        raise ValueError("demo must be a boolean")
    demo_inputs = None
    if demo:
        if set(data) != {"demo"}:
            raise ValueError("demo cannot be combined with uploaded evidence")
        data = demo_inputs = _demo()
    policy = None
    if "keyring" in data:
        policy = Keyring.from_json(
            canonical_json(
                _document(data["keyring"], "keyring", MAX_TRUST_KEYRING_BYTES)
            )
        )
    public = data.get("public_key_pem")
    if public is not None and (
        not isinstance(public, str) or len(public.encode("utf-8")) > 4096
    ):
        raise ValueError("public_key_pem must be PEM text, at most 4096 bytes")
    result: dict[str, Any] = {
        "schema_version": 1,
        "keyring": policy.to_dict() if policy is not None else None,
        "key_count": len(policy.keys) if policy is not None else 0,
        "log": None,
        "inclusion": None,
        "proof_valid": None,
        "authenticated": False,
        "verification_passed": False,
        "limitations": (
            "Policy authenticity is an operator decision. Logs contain receipt "
            "claims, not artifact verification. Retain authenticated checkpoints "
            "independently to detect rollback."
        ),
    }
    if "log_jsonl" not in data:
        if policy is None or any(
            k in data for k in ("checkpoint", "index", "proof", "public_key_pem")
        ):
            raise ValueError(
                "log_jsonl is required for log, checkpoint or proof verification"
            )
        result.update(
            verification_passed=True, verification_scope="keyring-structure-only"
        )
        return result
    log = data["log_jsonl"]
    if not isinstance(log, str):
        raise ValueError("log_jsonl must be UTF-8 JSONL text")
    raw = log.encode("utf-8")
    if len(raw) > MAX_TRUST_LOG_BYTES:
        raise ValueError("log_jsonl exceeds 1 MiB")
    entries = parse_log_bytes(raw, max_entries=MAX_TRUST_ENTRIES)
    checkpoint = None
    if "checkpoint" in data:
        checkpoint = Checkpoint.from_dict(
            _document(data["checkpoint"], "checkpoint", MAX_ENTRY_BYTES)
        )
    verdict = verify_log_bytes(
        raw, checkpoint=checkpoint, public_key=public, keyring=policy
    )
    authenticated = bool(
        verdict["verification_passed"]
        and verdict["signature_valid"]
        and verdict["key_trusted"]
    )
    result.update(
        log=verdict,
        verification_passed=verdict["verification_passed"],
        authenticated=authenticated,
        verification_scope="transparency-log",
    )
    if "index" in data:
        index = integer(data["index"], "index")
        if index >= len(entries):
            raise ValueError("inclusion index is outside the tree")
        # Generate against the retained prefix so the proof's root and size match
        # the same checkpoint, even if the local snapshot has a newer suffix.
        tree = entries
        if checkpoint is not None and verdict["checkpoint_valid"]:
            tree = entries[: checkpoint.tree_size]
            if index >= len(tree):
                raise ValueError("inclusion index is outside the checkpoint prefix")
        proof = generate_inclusion_proof(tree, index)
        root = compute_merkle_root(tree)
        result["inclusion"] = {
            "entry_hash": tree[index]["entry_hash"],
            "index": index,
            "tree_size": len(tree),
            "proof": proof,
            "merkle_root": root,
            "verification_passed": verify_inclusion_proof(
                tree[index]["entry_hash"], index, len(tree), proof, root
            ),
            "authenticated": authenticated,
        }
    if "proof" in data:
        supplied = _document(data["proof"], "proof", MAX_ENTRY_BYTES)
        fields = {"entry_hash", "index", "tree_size", "proof", "merkle_root"}
        if not fields <= supplied.keys():
            raise ValueError("invalid inclusion proof schema")
        index = integer(supplied["index"], "proof index")
        size = integer(supplied["tree_size"], "proof tree_size")
        expected_size = (
            checkpoint.tree_size
            if checkpoint is not None and verdict["checkpoint_valid"]
            else len(entries)
        )
        consistent = (
            size == expected_size
            and index < size
            and index < len(entries)
            and supplied["entry_hash"] == entries[index]["entry_hash"]
            and supplied["merkle_root"] == compute_merkle_root(entries[:size])
        )
        valid = consistent and verify_inclusion_proof(
            supplied["entry_hash"],
            index,
            size,
            supplied["proof"],
            supplied["merkle_root"],
        )
        result["proof_valid"] = valid
        result["verification_passed"] = bool(verdict["verification_passed"] and valid)
        result["authenticated"] = authenticated and valid
    if demo_inputs is not None:
        result["demo_inputs"] = demo_inputs
    return result
