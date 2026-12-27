"""Hash-chained receipt records, binary Merkle audit paths and Ed25519 anchors.

An unanchored log cannot expose deletion of a complete tail or a full rewrite.
Retain a checkpoint independently and authenticate its signer to detect rollback.
This local file protocol requires a single writer and a quiescent reader snapshot;
it does not claim immutable storage, global consistency, or trusted wall-clock time.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegismark.crypto.asymmetric import canonical_json
from aegismark.io_utils import atomic_write
from aegismark.trust._validation import digest, integer, strict_json, text
from aegismark.trust.keyring import Keyring, canonical_public_key, key_id, load_keyring

ENTRY_DOMAIN = b"AegisMark/transparency-entry/v1\0"
CHECKPOINT_DOMAIN = b"AegisMark/transparency-checkpoint/v1\0"
GENESIS_HASH = "0" * 64
MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_ENTRY_BYTES = 16 * 1024
_FIELDS = {
    "index",
    "timestamp",
    "artifact_path",
    "modality",
    "receipt_sha256",
    "owner",
    "asset_id",
    "key_id",
    "prev_entry_hash",
    "entry_hash",
}
Entry = Mapping[str, Any] | str


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _entry_hash(entry: Mapping[str, Any]) -> str:
    return _hash(
        ENTRY_DOMAIN
        + canonical_json({k: v for k, v in entry.items() if k != "entry_hash"})
    )


def _hashes(entries: Sequence[Entry]) -> list[str]:
    if isinstance(entries, (str, bytes)) or not isinstance(entries, Sequence):
        raise ValueError("entries must be a sequence of entries or hashes")
    result = []
    for entry in entries:
        if not isinstance(entry, (str, Mapping)):
            raise ValueError("each entry must be a hash or a mapping")
        result.append(
            digest(
                entry if isinstance(entry, str) else entry.get("entry_hash"),
                "entry_hash",
            )
        )
    return result


def _split(size: int) -> int:
    return 1 << ((size - 1).bit_length() - 1)


def _root(hashes: Sequence[str]) -> str:
    size = len(hashes)
    if size == 0:
        return _hash(b"")
    if size == 1:
        return _hash(b"\x00" + bytes.fromhex(hashes[0]))
    split = _split(size)
    return _hash(
        b"\x01"
        + bytes.fromhex(_root(hashes[:split]))
        + bytes.fromhex(_root(hashes[split:]))
    )


def compute_merkle_root(entries: Sequence[Entry]) -> str:
    """RFC 6962 tree shape: split at the largest power of two below tree size.

    Leaves hash 0x00 || entry_hash_bytes; parents hash 0x01 || left || right.
    Unpaired subtrees are carried, never duplicated. The empty root is SHA-256(b'').
    """
    return _root(_hashes(entries))


def generate_inclusion_proof(entries: Sequence[Entry], index: int) -> list[str]:
    """Return sibling digests from the leaf towards the root, without directions."""
    hashes = _hashes(entries)
    integer(index, "index")
    if index >= len(hashes):
        raise ValueError("inclusion index is outside the tree")

    def path(values: Sequence[str], offset: int) -> list[str]:
        if len(values) == 1:
            return []
        split = _split(len(values))
        if offset < split:
            return path(values[:split], offset) + [_root(values[split:])]
        return path(values[split:], offset - split) + [_root(values[:split])]

    return path(hashes, index)


def verify_inclusion_proof(
    entry_hash: str,
    index: int,
    tree_size: int,
    proof: Sequence[str],
    expected_root: str,
) -> bool:
    """Check an audit path using size/root from the same authenticated checkpoint.

    Fail closed for invalid bounds, malformed digests, or extra/missing nodes.
    """
    try:
        digest(entry_hash, "entry_hash")
        digest(expected_root, "expected_root")
        integer(index, "index")
        integer(tree_size, "tree_size")
        if (
            tree_size == 0
            or index >= tree_size
            or not isinstance(proof, (list, tuple))
            or len(proof) > 63
        ):
            return False
        siblings = [bytes.fromhex(digest(h, "proof hash")) for h in proof]
        position = 0

        def rebuild(offset: int, size: int) -> bytes:
            nonlocal position
            if size == 1:
                return hashlib.sha256(b"\x00" + bytes.fromhex(entry_hash)).digest()
            split = _split(size)
            child = (
                rebuild(offset, split)
                if offset < split
                else rebuild(offset - split, size - split)
            )
            if position >= len(siblings):
                raise ValueError("incomplete proof")
            sibling = siblings[position]
            position += 1
            return hashlib.sha256(
                b"\x01" + (child + sibling if offset < split else sibling + child)
            ).digest()

        root = rebuild(index, tree_size)
        return position == len(siblings) and root.hex() == expected_root
    except (ValueError, TypeError, AttributeError):
        return False


def _read_entries(path: Path) -> tuple[bytes, list[dict[str, Any]]]:
    if path.stat().st_size > MAX_LOG_BYTES:
        raise ValueError("transparency log exceeds 64 MiB")
    raw = path.read_bytes()
    return raw, parse_log_bytes(raw)


def parse_log_bytes(
    raw: bytes, *, max_entries: int | None = None
) -> list[dict[str, Any]]:
    """Validate a bounded canonical JSONL snapshot without filesystem access."""
    if len(raw) > MAX_LOG_BYTES:
        raise ValueError("transparency log exceeds 64 MiB")
    if raw and not raw.endswith(b"\n"):
        raise ValueError("incomplete log tail: missing final newline")
    entries: list[dict[str, Any]] = []
    prior = GENESIS_HASH
    for index, line in enumerate(raw.split(b"\n")[:-1]):
        if max_entries is not None and index >= max_entries:
            raise ValueError("transparency log entry limit exceeded")
        if not line or len(line) > MAX_ENTRY_BYTES:
            raise ValueError(f"empty or oversized log entry at index {index}")
        entry = strict_json(line)
        if not isinstance(entry, dict) or set(entry) != _FIELDS:
            raise ValueError(f"invalid log entry schema at index {index}")
        integer(entry["index"], "index")
        integer(entry["timestamp"], "timestamp", 2**32 - 1)
        for field in ("artifact_path", "modality", "owner", "asset_id"):
            text(entry[field], field)
        digest(entry["key_id"], "key_id", 16)
        for field in ("receipt_sha256", "prev_entry_hash", "entry_hash"):
            digest(entry[field], field)
        if entry["index"] != index:
            raise ValueError(f"noncontiguous or reordered log index {index}")
        if entry["prev_entry_hash"] != prior:
            raise ValueError(f"broken prev_entry_hash chain at index {index}")
        if entry["entry_hash"] != _entry_hash(entry):
            raise ValueError(f"entry_hash mismatch at index {index}")
        if line != canonical_json(entry):
            raise ValueError(f"noncanonical log JSON at index {index}")
        entries.append(entry)
        prior = entry["entry_hash"]
    return entries


@dataclass(frozen=True)
class Checkpoint:
    tree_size: int
    merkle_root: str
    timestamp: int
    signer_key_id: str | None = None
    signature_b64: str | None = None

    def __post_init__(self) -> None:
        integer(self.tree_size, "tree_size")
        digest(self.merkle_root, "merkle_root")
        integer(self.timestamp, "timestamp", 2**32 - 1)
        if (self.signer_key_id is None) != (self.signature_b64 is None):
            raise ValueError("checkpoint signer and signature must both be present")
        if self.signer_key_id is not None:
            digest(self.signer_key_id, "signer_key_id", 16)
            if not isinstance(self.signature_b64, str):
                raise ValueError("checkpoint signature must be base64 text")
            try:
                signature = base64.b64decode(self.signature_b64, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise ValueError("invalid checkpoint base64 signature") from exc
            if (
                len(signature) != 64
                or base64.b64encode(signature).decode("ascii") != self.signature_b64
            ):
                raise ValueError("checkpoint signature must encode exactly 64 bytes")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: Any) -> Checkpoint:
        if not isinstance(value, dict) or set(value) != {
            "tree_size",
            "merkle_root",
            "timestamp",
            "signer_key_id",
            "signature_b64",
        }:
            raise ValueError("invalid checkpoint schema")
        return cls(**value)

    @classmethod
    def read(cls, path: str | Path) -> Checkpoint:
        source = Path(path)
        if source.stat().st_size > MAX_ENTRY_BYTES:
            raise ValueError("checkpoint exceeds 16 KiB")
        return cls.from_dict(strict_json(source.read_bytes()))

    def write(self, path: str | Path) -> None:
        atomic_write(path, canonical_json(self.to_dict()) + b"\n")

    def message(self) -> bytes:
        return CHECKPOINT_DOMAIN + canonical_json(
            {k: v for k, v in self.to_dict().items() if k != "signature_b64"}
        )


def _checkpoint(value: Checkpoint | Mapping[str, Any] | str | Path) -> Checkpoint:
    if isinstance(value, Checkpoint):
        return value
    return (
        Checkpoint.from_dict(dict(value))
        if isinstance(value, Mapping)
        else Checkpoint.read(value)
    )


def _check_prefix(entries: Sequence[Entry], checkpoint: Checkpoint) -> None:
    if len(entries) < checkpoint.tree_size:
        raise ValueError("log truncated below retained checkpoint tree_size")
    if compute_merkle_root(entries[: checkpoint.tree_size]) != checkpoint.merkle_root:
        raise ValueError("checkpoint Merkle root mismatch")


def verify_log(
    log_path: str | Path,
    *,
    checkpoint: Checkpoint | Mapping[str, Any] | str | Path | None = None,
    public_key: str | bytes | None = None,
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Verify a snapshot and optional retained checkpoint; signed anchors need trust.

    The default sibling LOG.checkpoint.json is discovered if present. Absence of
    an anchor is reported explicitly. Pass a separately retained checkpoint to defend
    against an actor able to replace or delete both local files.
    """
    try:
        path = Path(log_path)
        raw, _ = _read_entries(path)
        sibling = Path(str(path) + ".checkpoint.json")
        if checkpoint is None and sibling.exists():
            checkpoint = sibling
        return verify_log_bytes(
            raw,
            checkpoint=_checkpoint(checkpoint) if checkpoint is not None else None,
            public_key=public_key,
            keyring=load_keyring(keyring),
        )
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        return {**_log_result(), "reason": str(exc)}


def _log_result() -> dict[str, Any]:
    return {
        "verification_passed": False,
        "chain_valid": False,
        "checkpoint_valid": None,
        "signature_valid": None,
        "key_trusted": None,
        "tree_size": 0,
        "merkle_root": None,
        "anchored": False,
        "tail_protected": False,
        "reason": "",
    }


def verify_log_bytes(
    raw: bytes,
    *,
    checkpoint: Checkpoint | Mapping[str, Any] | None = None,
    public_key: str | bytes | None = None,
    keyring: Keyring | None = None,
) -> dict[str, Any]:
    """Verify an in-memory snapshot and optional in-memory retained anchor.

    No filenames are accepted for policy or checkpoint inputs. An unsigned
    checkpoint checks consistency only; signature_valid and key_trusted report
    whether an anchor is authenticated by a configured key.
    """
    result = _log_result()
    try:
        entries = parse_log_bytes(raw)
        result.update(
            chain_valid=True,
            tree_size=len(entries),
            merkle_root=compute_merkle_root(entries),
        )
        if keyring is not None and not isinstance(keyring, Keyring):
            raise ValueError("in-memory verification requires a Keyring snapshot")
        policy = keyring
        if checkpoint is None:
            if public_key is not None or policy is not None:
                raise ValueError(
                    "a signed checkpoint is required when a verification key "
                    "or keyring is supplied"
                )
            result.update(
                verification_passed=True,
                reason="chain verified; no retained checkpoint, so complete-tail "
                "deletion and rewrites are not detectable",
            )
            return result
        anchor = (
            checkpoint
            if isinstance(checkpoint, Checkpoint)
            else Checkpoint.from_dict(dict(checkpoint))
        )
        result.update(checkpoint_valid=False, checkpoint_tree_size=anchor.tree_size)
        _check_prefix(entries, anchor)
        if anchor.signature_b64 is not None:
            result.update(signature_valid=False, key_trusted=False)
            pinned = (
                canonical_public_key(public_key) if public_key is not None else None
            )
            if policy is not None:
                record = policy.resolve_key(anchor.signer_key_id or "")
                if record is None:
                    result["trust_state"] = "untrusted-unknown"
                    raise ValueError("checkpoint signer is unknown to this keyring")
                verdict = policy.evaluate_trust(record.public_key_pem)
                result.update({k: v for k, v in verdict.items() if k != "key_trusted"})
                if not verdict["key_trusted"]:
                    raise ValueError("checkpoint signer is revoked")
                policy_pem = record.public_key_pem.encode("ascii")
                if pinned is not None and pinned != policy_pem:
                    raise ValueError("checkpoint signer does not match the pinned key")
                pinned = policy_pem
            if pinned is None:
                raise ValueError("provide a trusted checkpoint public key or keyring")
            if key_id(pinned) != anchor.signer_key_id:
                raise ValueError(
                    "checkpoint signer_key_id does not match the full public key"
                )
            key = serialization.load_pem_public_key(pinned)
            assert isinstance(key, Ed25519PublicKey)
            key.verify(
                base64.b64decode(anchor.signature_b64, validate=True), anchor.message()
            )
            result.update(signature_valid=True, key_trusted=True)
        elif public_key is not None or policy is not None:
            raise ValueError(
                "unsigned checkpoint cannot satisfy a signed checkpoint policy"
            )
        result.update(
            verification_passed=True,
            checkpoint_valid=True,
            anchored=True,
            tail_protected=len(entries) == anchor.tree_size,
            uncheckpointed_entries=len(entries) - anchor.tree_size,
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
        result["verification_passed"] = False
        result["reason"] = (
            str(exc) or "Ed25519 checkpoint signature verification failed"
        )
    return result


class TransparencyLog:
    """A local logically append-only log, persisted by atomic snapshot replacement."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @property
    def entries(self) -> list[dict[str, Any]]:
        return _read_entries(self.path)[1]

    def append(
        self,
        *,
        artifact_path: str,
        modality: str,
        receipt_sha256: str,
        owner: str,
        asset_id: str,
        key_id: str,
        timestamp: int | None = None,
    ) -> dict[str, Any]:
        from aegismark.trust._validation import timestamp as epoch

        existed = self.path.exists()
        raw, entries = _read_entries(self.path) if existed else (b"", [])
        anchor_path = Path(str(self.path) + ".checkpoint.json")
        if anchor_path.exists():
            # Prefix integrity is enforceable here even without the checkpoint's
            # public key. Authenticity is checked separately by verify_log.
            _check_prefix(entries, Checkpoint.read(anchor_path))
        for name, value in (
            ("artifact_path", artifact_path),
            ("modality", modality),
            ("owner", owner),
            ("asset_id", asset_id),
        ):
            text(value, name)
        digest(receipt_sha256, "receipt_sha256")
        digest(key_id, "key_id", 16)
        entry = {
            "index": len(entries),
            "timestamp": epoch(timestamp),
            "artifact_path": artifact_path,
            "modality": modality,
            "receipt_sha256": receipt_sha256,
            "owner": owner,
            "asset_id": asset_id,
            "key_id": key_id,
            "prev_entry_hash": entries[-1]["entry_hash"] if entries else GENESIS_HASH,
        }
        entry["entry_hash"] = _entry_hash(entry)
        addition = canonical_json(entry) + b"\n"
        if len(addition) > MAX_ENTRY_BYTES or len(raw) + len(addition) > MAX_LOG_BYTES:
            raise ValueError("transparency log size limit exceeded")
        if self.path.exists() != existed or (existed and self.path.read_bytes() != raw):
            raise ValueError("log changed; retry with serialized writers")
        atomic_write(self.path, raw + addition)
        return entry

    def prove(self, index: int) -> dict[str, Any]:
        entries = self.entries
        proof = generate_inclusion_proof(entries, index)
        return {
            "entry_hash": entries[index]["entry_hash"],
            "index": index,
            "tree_size": len(entries),
            "proof": proof,
            "merkle_root": compute_merkle_root(entries),
        }

    def checkpoint(
        self,
        *,
        signing_key: str | bytes | None = None,
        timestamp: int | None = None,
        output: str | Path | None = None,
    ) -> Checkpoint:
        from aegismark.trust._validation import timestamp as epoch

        _, entries = _read_entries(self.path)
        anchor_path = Path(str(self.path) + ".checkpoint.json")
        if anchor_path.exists():
            _check_prefix(entries, Checkpoint.read(anchor_path))
        anchor = Checkpoint(
            len(entries), compute_merkle_root(entries), epoch(timestamp)
        )
        if signing_key is not None:
            pem = (
                signing_key.encode("utf-8")
                if isinstance(signing_key, str)
                else signing_key
            )
            try:
                private = serialization.load_pem_private_key(pem, password=None)
            except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
                raise ValueError(
                    "provide an unencrypted Ed25519 signing key PEM"
                ) from exc
            if not isinstance(private, Ed25519PrivateKey):
                raise ValueError("checkpoint signing key must be Ed25519")
            public = private.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            # A syntactically valid placeholder permits construction of the exact
            # signed body; signature_b64 itself is excluded from that body.
            unsigned = Checkpoint(
                anchor.tree_size,
                anchor.merkle_root,
                anchor.timestamp,
                key_id(public),
                base64.b64encode(bytes(64)).decode("ascii"),
            )
            anchor = Checkpoint(
                unsigned.tree_size,
                unsigned.merkle_root,
                unsigned.timestamp,
                unsigned.signer_key_id,
                base64.b64encode(private.sign(unsigned.message())).decode("ascii"),
            )
        destination = Path(output) if output is not None else anchor_path
        if destination.resolve() == self.path.resolve():
            raise ValueError("checkpoint output must differ from the log")
        anchor.write(destination)
        return anchor

    def _proof_snapshot(self) -> list[dict[str, Any]]:
        entries = self.entries
        retained = Path(str(self.path) + ".checkpoint.json")
        if retained.exists():
            _check_prefix(entries, Checkpoint.read(retained))
        return entries

    def prove_inclusion(self, index: int) -> dict[str, Any]:
        """Export a portable v1.1 inclusion proof from a validated snapshot."""
        from aegismark.trust.proofs import create_inclusion_export

        return create_inclusion_export(self._proof_snapshot(), index)

    def prove_consistency(
        self, from_size: int, *, to_size: int | None = None
    ) -> dict[str, Any]:
        """Export append-only evidence for two prefixes of a validated snapshot."""
        from aegismark.trust.proofs import create_consistency_export

        return create_consistency_export(
            self._proof_snapshot(), from_size, to_size=to_size
        )
