"""Local Ed25519 publisher policy with atomic, explicitly authorized rotation.

Key identifiers are lookup hints, not signatures or identity certificates. Trust
comes from the operator's authenticated distribution of this local policy file.
Private keys are never stored here. Mutations require a single serialized writer.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from aegismark.crypto.asymmetric import canonical_json
from aegismark.io_utils import atomic_write
from aegismark.trust._validation import digest, integer, strict_json, text, timestamp

MAX_KEYRING_BYTES = 4 * 1024 * 1024
_REQUIRED = {
    "key_id",
    "label",
    "owner",
    "algorithm",
    "public_key_pem",
    "status",
    "created_at",
}
_OPTIONAL = {"rotated_at", "revoked_at", "revocation_reason", "supersedes_key_id"}


def canonical_public_key(value: str | bytes) -> bytes:
    """Normalize exactly one Ed25519 SPKI PEM to canonical LF-terminated PEM."""
    if not isinstance(value, (str, bytes)):
        raise ValueError("public key must be PEM text or bytes")
    raw = value.encode("utf-8") if isinstance(value, str) else value
    if (
        len(raw) > 4096
        or re.fullmatch(
            rb"-----BEGIN PUBLIC KEY-----\r?\n"
            rb"[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----",
            raw.strip(),
        )
        is None
    ):
        raise ValueError("provide exactly one SPKI public key PEM")
    try:
        key = serialization.load_pem_public_key(raw)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise ValueError("invalid Ed25519 public key PEM") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key must be Ed25519")
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def key_id(public_key_pem: str | bytes) -> str:
    """SHA-256(canonical SPKI PEM)[:16]; distinct from legacy DER fingerprints."""
    return hashlib.sha256(canonical_public_key(public_key_pem)).hexdigest()[:16]


@dataclass(frozen=True)
class KeyRecord:
    key_id: str
    label: str
    owner: str
    algorithm: str
    public_key_pem: str
    status: str
    created_at: int
    rotated_at: int | None = None
    revoked_at: int | None = None
    revocation_reason: str | None = None
    supersedes_key_id: str | None = None

    def __post_init__(self) -> None:
        digest(self.key_id, "key_id", 16)
        text(self.label, "label")
        text(self.owner, "owner")
        if (
            self.algorithm != "Ed25519"
            or not isinstance(self.status, str)
            or self.status
            not in {
                "active",
                "rotated",
                "revoked",
            }
        ):
            raise ValueError("invalid key algorithm or status")
        canonical = canonical_public_key(self.public_key_pem)
        if (
            not isinstance(self.public_key_pem, str)
            or canonical.decode("ascii") != self.public_key_pem
        ):
            raise ValueError("stored public key must use canonical SPKI PEM")
        if key_id(canonical) != self.key_id:
            raise ValueError("key_id does not match the full public key")
        integer(self.created_at, "created_at", 2**32 - 1)
        for name in ("rotated_at", "revoked_at"):
            value = getattr(self, name)
            if value is not None:
                integer(value, name, 2**32 - 1)
                if value < self.created_at:
                    raise ValueError(f"{name} precedes key creation")
        if self.supersedes_key_id is not None:
            digest(self.supersedes_key_id, "supersedes_key_id", 16)
            if self.supersedes_key_id == self.key_id:
                raise ValueError("a key cannot supersede itself")
        if self.status == "active" and any(
            v is not None
            for v in (self.rotated_at, self.revoked_at, self.revocation_reason)
        ):
            raise ValueError("active key has retirement metadata")
        if self.status == "rotated" and (
            self.rotated_at is None
            or self.revoked_at is not None
            or self.revocation_reason is not None
        ):
            raise ValueError("invalid rotated key metadata")
        if self.status == "revoked":
            if self.revoked_at is None:
                raise ValueError("revoked key requires revoked_at")
            text(self.revocation_reason, "revocation_reason")
            if self.rotated_at is not None and self.revoked_at < self.rotated_at:
                raise ValueError("revocation precedes rotation")

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_dict(cls, value: Any) -> KeyRecord:
        if (
            not isinstance(value, dict)
            or not _REQUIRED <= value.keys()
            or value.keys() - (_REQUIRED | _OPTIONAL)
        ):
            raise ValueError("invalid key record schema")
        if any(value[k] is None for k in value.keys() & _OPTIONAL):
            raise ValueError("omit absent optional key fields instead of using null")
        return cls(**value)


class Keyring:
    """A validated snapshot; call methods to persist changes atomically."""

    def __init__(self, path: str | Path) -> None:
        self.path: Path | None = Path(path)
        if self.path.stat().st_size > MAX_KEYRING_BYTES:
            raise ValueError("keyring exceeds 4 MiB")
        self._load(self.path.read_bytes())

    @classmethod
    def from_json(cls, raw: bytes) -> Keyring:
        """Validate a read-only policy snapshot entirely in memory."""
        snapshot = cls.__new__(cls)
        snapshot.path = None
        snapshot._load(raw)
        return snapshot

    def _load(self, raw: bytes) -> None:
        if len(raw) > MAX_KEYRING_BYTES:
            raise ValueError("keyring exceeds 4 MiB")
        self._source = raw
        document = strict_json(self._source)
        if (
            not isinstance(document, dict)
            or set(document) != {"schema_version", "keys"}
            or type(document["schema_version"]) is not int
            or document["schema_version"] != 1
            or not isinstance(document["keys"], list)
        ):
            raise ValueError("invalid keyring schema")
        records = [KeyRecord.from_dict(v) for v in document["keys"]]
        self._records = self._validate(records)

    @staticmethod
    def _validate(records: list[KeyRecord]) -> dict[str, KeyRecord]:
        indexed = {record.key_id: record for record in records}
        if len(indexed) != len(records):
            raise ValueError("duplicate key_id")
        successors: set[str] = set()
        for record in records:
            prior_id = record.supersedes_key_id
            if prior_id is None:
                continue
            prior = indexed.get(prior_id)
            if (
                prior is None
                or prior.rotated_at != record.created_at
                or prior.status == "active"
            ):
                raise ValueError("invalid rotation predecessor")
            if prior_id in successors:
                raise ValueError("multiple rotation successors")
            successors.add(prior_id)
            visited = {record.key_id}
            cursor: KeyRecord | None = prior
            while cursor is not None:
                if cursor.key_id in visited:
                    raise ValueError("rotation cycle")
                visited.add(cursor.key_id)
                cursor = indexed.get(cursor.supersedes_key_id or "")
        if any(
            r.rotated_at is not None and r.key_id not in successors for r in records
        ):
            raise ValueError("rotated key requires its successor")
        return indexed

    @classmethod
    def init_keyring(cls, path: str | Path) -> Keyring:
        destination = Path(path)
        if destination.exists():
            raise ValueError(
                "keyring already exists; refusing to overwrite trust policy"
            )
        atomic_write(
            destination, canonical_json({"schema_version": 1, "keys": []}) + b"\n"
        )
        return cls(destination)

    @property
    def keys(self) -> tuple[KeyRecord, ...]:
        return tuple(self._records[k] for k in sorted(self._records))

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": 1, "keys": [r.to_dict() for r in self.keys]}

    def _save(self, records: list[KeyRecord]) -> None:
        if self.path is None:
            raise ValueError("in-memory keyring snapshots are read-only")
        indexed = self._validate(records)
        raw = (
            canonical_json(
                {
                    "schema_version": 1,
                    "keys": [indexed[k].to_dict() for k in sorted(indexed)],
                }
            )
            + b"\n"
        )
        if len(raw) > MAX_KEYRING_BYTES:
            raise ValueError("keyring exceeds 4 MiB")
        if self.path.read_bytes() != self._source:
            raise ValueError("keyring changed; reload before writing")
        atomic_write(self.path, raw)
        self._source, self._records = raw, indexed

    def add_key(
        self,
        public_key_pem: str | bytes,
        label: str,
        owner: str,
        *,
        created_at: int | None = None,
    ) -> KeyRecord:
        pem = canonical_public_key(public_key_pem)
        record = KeyRecord(
            key_id(pem),
            label,
            owner,
            "Ed25519",
            pem.decode("ascii"),
            "active",
            timestamp(created_at),
        )
        if record.key_id in self._records:
            raise ValueError("duplicate key_id")
        self._save([*self.keys, record])
        return record

    def resolve_key(self, public_key_pem_or_id: str | bytes) -> KeyRecord | None:
        if isinstance(public_key_pem_or_id, str) and re.fullmatch(
            r"[0-9a-f]{16}", public_key_pem_or_id
        ):
            return self._records.get(public_key_pem_or_id)
        pem = canonical_public_key(public_key_pem_or_id)
        record = self._records.get(key_id(pem))
        # Always compare the entire key, even if the short lookup ID collides.
        return (
            record if record and record.public_key_pem.encode("ascii") == pem else None
        )

    def rotate_key(
        self,
        old_key: str | bytes,
        public_key_pem: str | bytes,
        *,
        label: str | None = None,
        owner: str | None = None,
        timestamp: int | None = None,
    ) -> KeyRecord:
        from aegismark.trust._validation import timestamp as epoch

        prior = self.resolve_key(old_key)
        if prior is None or prior.status != "active":
            raise ValueError("rotation requires an active known key")
        when = epoch(timestamp)
        if when < prior.created_at:
            raise ValueError("rotation precedes key creation")
        pem = canonical_public_key(public_key_pem)
        successor = KeyRecord(
            key_id(pem),
            prior.label if label is None else label,
            prior.owner if owner is None else owner,
            "Ed25519",
            pem.decode("ascii"),
            "active",
            when,
            supersedes_key_id=prior.key_id,
        )
        if successor.key_id in self._records:
            raise ValueError("duplicate key_id")
        retired = KeyRecord.from_dict(
            {**prior.to_dict(), "status": "rotated", "rotated_at": when}
        )
        self._save(
            [r for r in self.keys if r.key_id != prior.key_id] + [retired, successor]
        )
        return successor

    def revoke_key(
        self, key: str | bytes, reason: str, *, timestamp: int | None = None
    ) -> KeyRecord:
        from aegismark.trust._validation import timestamp as epoch

        prior = self.resolve_key(key)
        if prior is None or prior.status == "revoked":
            raise ValueError("revocation requires a known, non-revoked key")
        record = KeyRecord.from_dict(
            {
                **prior.to_dict(),
                "status": "revoked",
                "revoked_at": epoch(timestamp),
                "revocation_reason": reason,
            }
        )
        self._save([r for r in self.keys if r.key_id != prior.key_id] + [record])
        return record

    def evaluate_trust(self, public_key_pem: str | bytes) -> dict[str, Any]:
        record = self.resolve_key(public_key_pem)
        state = (
            "untrusted-unknown"
            if record is None
            else {
                "active": "trusted-active",
                "rotated": "trusted-rotated",
                "revoked": "revoked",
            }[record.status]
        )
        return {
            "key_id": key_id(public_key_pem),
            "key_trusted": state in {"trusted-active", "trusted-rotated"},
            "trust_state": state,
            "trust_warning": "historically trusted rotated key; "
            "do not use for new signing"
            if state == "trusted-rotated"
            else "",
            "trust_reason": "key is unknown to this keyring"
            if record is None
            else record.revocation_reason or "",
        }


def init_keyring(path: str | Path) -> Keyring:
    return Keyring.init_keyring(path)


def load_keyring(value: Keyring | str | Path | None) -> Keyring | None:
    return value if isinstance(value, Keyring) or value is None else Keyring(value)


def receipt_public_key(
    receipt: Mapping[str, Any] | None, public_key: bytes | None, keyring: Keyring | None
) -> bytes | None:
    """Use a full policy key when no explicit pin was supplied; never bypass pins."""
    if public_key is None and keyring is not None and receipt is not None:
        pem = receipt.get("public_key_pem")
        if isinstance(pem, str):
            try:
                verdict = keyring.evaluate_trust(pem)
                if verdict["key_trusted"]:
                    return canonical_public_key(pem)
            except ValueError:
                pass  # The receipt verifier reports malformed or wrong-algorithm PEM.
    return public_key
