"""Publisher-policy schema, atomic persistence, and irreversible key lifecycles."""

from __future__ import annotations

import hashlib
import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448

from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.trust import KeyRecord, Keyring, init_keyring, key_id
from aegismark.trust.keyring import canonical_public_key


@pytest.fixture
def policy(tmp_path: Path) -> Keyring:
    return init_keyring(tmp_path / "publisher-policy.json")


@pytest.fixture(scope="module")
def public_keys() -> tuple[bytes, bytes, bytes]:
    return tuple(generate_ed25519_keypair()[1] for _ in range(3))


def test_init_is_deterministic_and_never_overwrites(policy: Keyring) -> None:
    assert policy.to_dict() == {"schema_version": 1, "keys": []}
    assert policy.path.read_bytes() == b'{"keys":[],"schema_version":1}\n'
    with pytest.raises(ValueError, match="already exists"):
        init_keyring(policy.path)
    assert Keyring(policy.path).keys == ()


@pytest.mark.parametrize("variant", ["bytes", "text", "crlf", "outer-space"])
def test_canonical_spki_id_and_full_key_resolution(
    policy, public_keys, variant
) -> None:
    public = public_keys[0]
    supplied = {
        "bytes": public,
        "text": public.decode(),
        "crlf": public.replace(b"\n", b"\r\n"),
        "outer-space": b" \n" + public + b"\t ",
    }[variant]
    record = policy.add_key(supplied, "发布签名", "Publisher", created_at=0)
    assert record.key_id == hashlib.sha256(public).hexdigest()[:16]
    assert record.public_key_pem.encode() == public
    assert policy.resolve_key(supplied) == policy.resolve_key(record.key_id) == record
    assert policy.evaluate_trust(supplied)["trust_state"] == "trusted-active"
    assert Keyring(policy.path).keys == (record,)
    with pytest.raises(ValueError, match="duplicate"):
        policy.add_key(public, "different label", "another owner", created_at=1)


@pytest.mark.parametrize("value", [None, True, 42, [], {}, b"", b"not PEM", "x" * 4097])
def test_invalid_pem_never_mutates_policy(policy, value) -> None:
    before = policy.path.read_bytes()
    with pytest.raises(ValueError):
        policy.add_key(value, "release", "Publisher", created_at=0)
    assert policy.path.read_bytes() == before and not policy.keys


@pytest.mark.parametrize(
    "variant", ["trailing-data", "two-keys", "private", "ec", "ed448"]
)
def test_only_one_ed25519_spki_is_accepted(policy, public_keys, variant) -> None:
    private, _, _ = generate_ed25519_keypair()
    other = {
        "ec": ec.generate_private_key(ec.SECP256R1()).public_key(),
        "ed448": ed448.Ed448PrivateKey.generate().public_key(),
    }
    value = (
        other[variant].public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if variant in other
        else {
            "trailing-data": public_keys[0] + b"junk",
            "two-keys": public_keys[0] + public_keys[1],
            "private": private,
        }[variant]
    )
    with pytest.raises(ValueError):
        policy.add_key(value, "label", "owner", created_at=0)
    assert not policy.keys


@pytest.mark.parametrize("state", ["active", "rotated", "revoked", "unknown"])
def test_trust_verdicts_preserve_historical_trust_but_reject_revocation(
    policy, public_keys, state
) -> None:
    if state != "unknown":
        first = policy.add_key(public_keys[0], "old", "Publisher", created_at=10)
        if state == "rotated":
            successor = policy.rotate_key(first.key_id, public_keys[1], timestamp=20)
            assert successor.supersedes_key_id == first.key_id
        elif state == "revoked":
            policy.revoke_key(first.key_id, "operator revocation", timestamp=20)
    verdict = Keyring(policy.path).evaluate_trust(public_keys[0])
    assert verdict["key_trusted"] is (state in {"active", "rotated"})
    assert (
        verdict["trust_state"]
        == {
            "active": "trusted-active",
            "rotated": "trusted-rotated",
            "revoked": "revoked",
            "unknown": "untrusted-unknown",
        }[state]
    )
    assert bool(verdict["trust_warning"]) is (state == "rotated")
    if state == "revoked":
        assert verdict["trust_reason"] == "operator revocation"


def test_rotation_chain_and_revoking_retired_key(policy, public_keys) -> None:
    a = policy.add_key(public_keys[0], "a", "Publisher", created_at=0)
    b = policy.rotate_key(a.key_id, public_keys[1], label="b", timestamp=1)
    c = policy.rotate_key(b.key_id, public_keys[2], label="c", timestamp=2)
    revoked = policy.revoke_key(a.key_id, "compromised historical key", timestamp=3)
    assert revoked.rotated_at == 1 and revoked.revoked_at == 3
    assert policy.resolve_key(b.key_id).status == "rotated"
    assert policy.resolve_key(c.key_id).status == "active"
    assert Keyring(policy.path).to_dict() == policy.to_dict()
    assert [r.key_id for r in policy.keys] == sorted(r.key_id for r in policy.keys)
    assert "PRIVATE KEY" not in policy.path.read_text(encoding="utf-8")
    with pytest.raises(FrozenInstanceError):
        a.status = "revoked"


@pytest.mark.parametrize(
    "action",
    [
        "rotate-retired",
        "rotate-revoked",
        "revoke-twice",
        "rotate-unknown",
        "revoke-unknown",
        "rotate-duplicate",
        "rotate-backwards",
        "revoke-backwards",
    ],
)
def test_invalid_lifecycle_operations_are_atomic(policy, public_keys, action) -> None:
    first = policy.add_key(public_keys[0], "release", "Publisher", created_at=10)
    if action == "rotate-retired":
        policy.rotate_key(first.key_id, public_keys[1], timestamp=20)
    if action in {"rotate-revoked", "revoke-twice"}:
        policy.revoke_key(first.key_id, "retired", timestamp=20)
    before = policy.path.read_bytes()
    target = "f" * 16 if action.endswith("unknown") else first.key_id
    with pytest.raises(ValueError):
        if action.startswith("rotate"):
            policy.rotate_key(
                target,
                public_keys[0] if action == "rotate-duplicate" else public_keys[2],
                timestamp=9 if action == "rotate-backwards" else 30,
            )
        else:
            policy.revoke_key(
                target,
                "revocation",
                timestamp=9 if action == "revoke-backwards" else 30,
            )
    assert policy.path.read_bytes() == before


@pytest.mark.parametrize(
    "field",
    ["key_id", "label", "owner", "algorithm", "public_key_pem", "status", "created_at"],
)
def test_missing_required_key_fields_rejected(policy, public_keys, field) -> None:
    record = policy.add_key(
        public_keys[0], "release", "Publisher", created_at=0
    ).to_dict()
    del record[field]
    with pytest.raises(ValueError, match="schema"):
        KeyRecord.from_dict(record)


@pytest.mark.parametrize(
    "field,value",
    [
        ("key_id", "f" * 16),
        ("key_id", "A" * 16),
        ("label", ""),
        ("label", "x" * 1025),
        ("owner", "\nPublisher"),
        ("owner", None),
        ("algorithm", "RSA"),
        ("status", "deleted"),
        ("status", []),
        ("created_at", True),
        ("created_at", -1),
        ("created_at", 2**32),
        ("created_at", 0.0),
        ("created_at", "0"),
        ("rotated_at", 1),
        ("revoked_at", 1),
        ("revocation_reason", "unexpected"),
        ("supersedes_key_id", "wrong"),
        ("supersedes_key_id", None),
        ("extension", "unexpected"),
    ],
)
def test_malformed_key_records_fail_closed(policy, public_keys, field, value) -> None:
    record = policy.add_key(
        public_keys[0], "release", "Publisher", created_at=0
    ).to_dict()
    record[field] = value
    with pytest.raises(ValueError):
        KeyRecord.from_dict(record)


@pytest.mark.parametrize(
    "raw",
    [
        b"[]",
        b"null",
        b"{}",
        b'{"schema_version":true,"keys":[]}',
        b'{"schema_version":2,"keys":[]}',
        b'{"schema_version":1,"keys":{}}',
        b'{"schema_version":1,"schema_version":1,"keys":[]}',
        b'{"schema_version":1,"keys":[],"x":NaN}',
        b"\xff",
    ],
)
def test_strict_policy_json_rejected(tmp_path, raw) -> None:
    path = tmp_path / "bad.json"
    path.write_bytes(raw)
    with pytest.raises(ValueError):
        Keyring(path)


@pytest.mark.parametrize(
    "change",
    ["duplicate", "orphan", "lost-successor", "bad-time", "cycle", "noncanonical-pem"],
)
def test_persisted_policy_rotation_relationships_validated(
    policy, public_keys, change
) -> None:
    first = policy.add_key(public_keys[0], "release", "Publisher", created_at=0)
    second = policy.rotate_key(first.key_id, public_keys[1], timestamp=1)
    records = {r.key_id: r.to_dict() for r in policy.keys}
    if change == "duplicate":
        values = [*records.values(), records[first.key_id]]
    else:
        if change == "orphan":
            records[second.key_id]["supersedes_key_id"] = "f" * 16
        elif change == "lost-successor":
            del records[second.key_id]
        elif change == "bad-time":
            records[second.key_id]["created_at"] = 2
        elif change == "cycle":
            records[first.key_id]["supersedes_key_id"] = second.key_id
        else:
            records[first.key_id]["public_key_pem"] = (
                public_keys[0].decode().replace("\n", "\r\n")
            )
        values = list(records.values())
    policy.path.write_bytes(canonical_json({"schema_version": 1, "keys": values}))
    with pytest.raises(ValueError):
        Keyring(policy.path)


def test_stale_writer_cannot_erase_policy_updates(policy, public_keys) -> None:
    stale = Keyring(policy.path)
    policy.add_key(public_keys[0], "first", "Publisher", created_at=0)
    before = policy.path.read_bytes()
    with pytest.raises(ValueError, match="reload"):
        stale.add_key(public_keys[1], "second", "Publisher", created_at=1)
    assert stale.keys == () and policy.path.read_bytes() == before


def test_failed_atomic_write_keeps_memory_and_disk(
    policy, public_keys, monkeypatch
) -> None:
    import aegismark.trust.keyring as module

    before = policy.path.read_bytes()

    def fail(*args) -> None:
        raise OSError("simulated write failure")

    monkeypatch.setattr(module, "atomic_write", fail)
    with pytest.raises(OSError):
        policy.add_key(public_keys[0], "label", "Publisher", created_at=0)
    assert policy.keys == () and policy.path.read_bytes() == before
    assert not list(policy.path.parent.glob(".aegismark-*"))


def test_key_id_is_pem_based_and_not_legacy_der_fingerprint(public_keys) -> None:
    pem = public_keys[0]
    assert key_id(pem) == hashlib.sha256(canonical_public_key(pem)).hexdigest()[:16]
    parsed = serialization.load_pem_public_key(pem)
    der = parsed.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert key_id(pem) != hashlib.sha256(der).hexdigest()[:16]
    assert json.loads(canonical_json({"key_id": key_id(pem)}))["key_id"] == key_id(pem)


@pytest.mark.parametrize(
    "field,value",
    [
        ("revoked_at", 9),
        ("revoked_at", True),
        ("revocation_reason", ""),
        ("revocation_reason", "\n"),
        ("rotated_at", 21),
    ],
)
def test_revoked_record_cannot_forge_lifecycle_metadata(
    policy, public_keys, field, value
) -> None:
    first = policy.add_key(public_keys[0], "release", "Publisher", created_at=10)
    record = policy.revoke_key(first.key_id, "revoked", timestamp=20).to_dict()
    record[field] = value
    with pytest.raises(ValueError):
        KeyRecord.from_dict(record)


def test_keyring_size_limit_checked_before_persistence(
    policy, public_keys, monkeypatch
) -> None:
    import aegismark.trust.keyring as module

    before = policy.path.read_bytes()
    monkeypatch.setattr(module, "MAX_KEYRING_BYTES", len(before))
    with pytest.raises(ValueError, match="4 MiB"):
        policy.add_key(public_keys[0], "release", "Publisher", created_at=0)
    assert policy.path.read_bytes() == before and not policy.keys
    monkeypatch.setattr(module, "MAX_KEYRING_BYTES", len(before) - 1)
    with pytest.raises(ValueError, match="4 MiB"):
        Keyring(policy.path)
