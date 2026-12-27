"""Independent Merkle vectors, strict logs, retained anchors and signature checks."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.trust import Keyring, key_id
from aegismark.trust.transparency import (
    ENTRY_DOMAIN,
    GENESIS_HASH,
    Checkpoint,
    TransparencyLog,
    compute_merkle_root,
    generate_inclusion_proof,
    verify_inclusion_proof,
    verify_log,
)


def hashes(size: int) -> list[str]:
    return [hashlib.sha256(f"receipt {i}".encode()).hexdigest() for i in range(size)]


def oracle(values: list[str], index: int = 0) -> tuple[str, list[str]]:
    """Independent bottom-up pair/carry tree and positional sibling collector."""
    level = [hashlib.sha256(b"\x00" + bytes.fromhex(v)).digest() for v in values]
    proof = []
    while len(level) > 1:
        sibling = index ^ 1
        if sibling < len(level):
            proof.append(level[sibling].hex())
        level = [
            hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest()
            if i + 1 < len(level)
            else level[i]
            for i in range(0, len(level), 2)
        ]
        index //= 2
    return (level[0].hex() if level else hashlib.sha256(b"").hexdigest()), proof


SIZES = (1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65)


@pytest.mark.parametrize("size", [0, *SIZES])
def test_merkle_roots_match_independent_pair_carry_reference(size) -> None:
    values = hashes(size)
    assert compute_merkle_root(values) == oracle(values)[0]
    assert compute_merkle_root([{"entry_hash": v} for v in values]) == oracle(values)[0]


@pytest.mark.parametrize(
    "size,index", [(n, i) for n in SIZES for i in sorted({0, n // 2, n - 1})]
)
def test_compact_proofs_for_even_odd_and_power_boundaries(size, index) -> None:
    values = hashes(size)
    root, reference = oracle(values, index)
    proof = generate_inclusion_proof(values, index)
    assert proof == reference
    assert verify_inclusion_proof(values[index], index, size, proof, root)
    assert verify_inclusion_proof(values[index], index, size, tuple(proof), root)
    assert len(proof) <= (size - 1).bit_length()


@pytest.mark.parametrize(
    "change",
    ["leaf", "root", "index", "size", "extra", "missing", "sibling", "reverse"],
)
@pytest.mark.parametrize("size", [5, 7, 8, 9, 17, 33, 65])
def test_modified_inclusion_parameters_fail(size, change) -> None:
    values, index = hashes(size), 1
    proof = generate_inclusion_proof(values, index)
    root, leaf = compute_merkle_root(values), values[index]
    if change == "leaf":
        leaf = "f" * 64
    elif change == "root":
        root = "f" * 64
    elif change == "index":
        index = 0
    elif change == "size":
        size *= 2
    elif change == "extra":
        proof.append("f" * 64)
    elif change == "missing":
        proof.pop()
    elif change == "sibling":
        proof[0] = "f" * 64
    else:
        proof.reverse()
    assert not verify_inclusion_proof(leaf, index, size, proof, root)


@pytest.mark.parametrize(
    "index,size,proof,root,leaf",
    [
        (-1, 1, [], "a" * 64, "b" * 64),
        (True, 1, [], "a" * 64, "b" * 64),
        (0, 0, [], "a" * 64, "b" * 64),
        (1, 1, [], "a" * 64, "b" * 64),
        (0, -1, [], "a" * 64, "b" * 64),
        (0, True, [], "a" * 64, "b" * 64),
        (0, 2**63, [], "a" * 64, "b" * 64),
        (0, 1, None, "a" * 64, "b" * 64),
        (0, 1, "", "a" * 64, "b" * 64),
        (0, 2, ["wrong"], "a" * 64, "b" * 64),
        (0, 1, [], "A" * 64, "b" * 64),
        (0, 1, [], "a" * 64, None),
        (0.0, 1, [], "a" * 64, "b" * 64),
        (0, 1, ["a" * 64] * 64, "a" * 64, "b" * 64),
    ],
)
def test_malformed_proofs_return_false(index, size, proof, root, leaf) -> None:
    assert verify_inclusion_proof(leaf, index, size, proof, root) is False


@pytest.mark.parametrize(
    "values", ["a" * 64, None, [True], [None], [{}], ["A" * 64], ["a" * 63]]
)
def test_merkle_input_schema_is_strict(values) -> None:
    with pytest.raises(ValueError):
        compute_merkle_root(values)


@pytest.mark.parametrize("index", [-1, True, 3, 1.0, "0"])
def test_out_of_range_proof_requests_rejected(index) -> None:
    with pytest.raises(ValueError):
        generate_inclusion_proof(hashes(3), index)


def append(log: TransparencyLog, count: int = 1) -> list[dict]:
    return [
        log.append(
            artifact_path=f"assets/文件-{i}.pdf",
            modality="pdf",
            receipt_sha256=hashes(count)[i],
            owner="Publisher",
            asset_id=f"asset-{i}",
            key_id="a" * 16,
            timestamp=i,
        )
        for i in range(count)
    ]


@pytest.fixture
def log(tmp_path: Path) -> TransparencyLog:
    instance = TransparencyLog(tmp_path / "receipts.jsonl")
    append(instance, 5)
    return instance


def test_append_chain_is_canonical_and_proofs_survive_reload(log) -> None:
    entries = log.entries
    assert entries[0]["prev_entry_hash"] == GENESIS_HASH
    for i, entry in enumerate(entries):
        assert entry["index"] == i
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        assert (
            entry["entry_hash"]
            == hashlib.sha256(ENTRY_DOMAIN + canonical_json(body)).hexdigest()
        )
        if i:
            assert entry["prev_entry_hash"] == entries[i - 1]["entry_hash"]
        proof = TransparencyLog(log.path).prove(i)
        assert verify_inclusion_proof(
            proof["entry_hash"],
            i,
            proof["tree_size"],
            proof["proof"],
            proof["merkle_root"],
        )
    assert log.path.read_bytes() == b"".join(canonical_json(e) + b"\n" for e in entries)
    verdict = verify_log(log.path)
    assert verdict["chain_valid"] and verdict["verification_passed"]
    assert not verdict["anchored"] and not verdict["tail_protected"]


@pytest.mark.parametrize(
    "field",
    [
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
    ],
)
@pytest.mark.parametrize("change", ["modify", "delete"])
def test_every_log_field_is_bound_and_required(log, field, change) -> None:
    entries = log.entries
    if change == "delete":
        del entries[2][field]
    else:
        entries[2][field] = (
            100
            if field in {"timestamp", "index"}
            else "f" * (16 if field == "key_id" else 64)
            if "hash" in field or field == "key_id" or field == "receipt_sha256"
            else "modified"
        )
    log.path.write_bytes(b"".join(canonical_json(e) + b"\n" for e in entries))
    assert not verify_log(log.path)["verification_passed"]
    with pytest.raises(ValueError):
        append(log)


@pytest.mark.parametrize(
    "change",
    [
        "delete-first",
        "delete-middle",
        "delete-tail",
        "swap",
        "reverse",
        "empty",
        "partial-tail",
        "missing-lf",
        "blank-line",
        "duplicate",
        "pretty-json",
        "duplicate-field",
        "extra-field",
        "crlf",
    ],
)
def test_checkpoint_exposes_deletion_reordering_and_noncanonical_records(
    log, change
) -> None:
    checkpoint = log.checkpoint(timestamp=10)
    lines = log.path.read_bytes().splitlines()
    if change.startswith("delete"):
        del lines[{"delete-first": 0, "delete-middle": 2, "delete-tail": -1}[change]]
    elif change == "swap":
        lines[1], lines[2] = lines[2], lines[1]
    elif change == "reverse":
        lines.reverse()
    elif change == "empty":
        lines = []
    elif change == "partial-tail":
        lines[-1] = lines[-1][:-10]
    elif change == "blank-line":
        lines.insert(2, b"")
    elif change == "duplicate":
        lines.insert(2, lines[1])
    elif change == "pretty-json":
        lines[0] = json.dumps(json.loads(lines[0])).encode()
    elif change == "duplicate-field":
        lines[0] = b'{"index":0,' + lines[0][1:]
    elif change == "extra-field":
        lines[0] = b'{"extra":1,' + lines[0][1:]
    raw = b"\n".join(lines) + (b"\n" if lines else b"")
    if change == "missing-lf":
        raw = raw[:-1]
    elif change == "crlf":
        raw = raw.replace(b"\n", b"\r\n")
    log.path.write_bytes(raw)
    assert not verify_log(log.path, checkpoint=checkpoint)["verification_passed"]
    assert not verify_log(log.path)["verification_passed"]


def test_honest_boundary_unanchored_complete_tail_deletion_cannot_be_detected(
    log,
) -> None:
    lines = log.path.read_bytes().splitlines(keepends=True)
    log.path.write_bytes(b"".join(lines[:-1]))
    report = verify_log(log.path)
    assert report["verification_passed"] and not report["tail_protected"]
    assert "complete-tail" in report["reason"]


def test_retained_checkpoint_detects_fully_recomputed_rewrite(log) -> None:
    checkpoint = log.checkpoint(timestamp=10)
    entries = log.entries
    entries[0]["owner"] = "substituted metadata"
    previous = GENESIS_HASH
    for entry in entries:
        entry["prev_entry_hash"] = previous
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        entry["entry_hash"] = hashlib.sha256(
            ENTRY_DOMAIN + canonical_json(body)
        ).hexdigest()
        previous = entry["entry_hash"]
    log.path.write_bytes(b"".join(canonical_json(e) + b"\n" for e in entries))
    report = verify_log(log.path, checkpoint=checkpoint)
    assert report["chain_valid"] and not report["verification_passed"]
    assert "Merkle root" in report["reason"]


def test_prior_checkpoint_remains_valid_after_append_but_only_anchors_its_prefix(
    log,
) -> None:
    checkpoint = log.checkpoint(timestamp=10)
    append(log)
    report = verify_log(log.path, checkpoint=checkpoint)
    assert report["verification_passed"] and report["anchored"]
    assert not report["tail_protected"] and report["uncheckpointed_entries"] == 1
    updated = log.checkpoint(timestamp=11)
    assert updated.tree_size == 6 and verify_log(log.path)["tail_protected"]


@pytest.mark.parametrize("state", ["active", "rotated", "revoked", "unknown"])
@pytest.mark.parametrize("pin", [False, True])
def test_signed_checkpoint_enforces_keyring_even_with_explicit_pin(
    log, tmp_path, state, pin
) -> None:
    private, public, _ = generate_ed25519_keypair()
    checkpoint = log.checkpoint(signing_key=private, timestamp=10)
    policy = Keyring.init_keyring(tmp_path / "policy.json")
    if state != "unknown":
        record = policy.add_key(public, "log signer", "Publisher", created_at=0)
        if state == "rotated":
            policy.rotate_key(record.key_id, generate_ed25519_keypair()[1], timestamp=1)
        elif state == "revoked":
            policy.revoke_key(record.key_id, "compromised", timestamp=1)
    result = verify_log(
        log.path,
        checkpoint=checkpoint,
        public_key=public if pin else None,
        keyring=policy.path,
    )
    assert result["verification_passed"] is (state in {"active", "rotated"})
    if state == "rotated":
        assert result["trust_warning"]


@pytest.mark.parametrize(
    "field", ["tree_size", "merkle_root", "timestamp", "signer_key_id", "signature_b64"]
)
def test_signed_checkpoint_binds_every_field(log, field) -> None:
    private, public, _ = generate_ed25519_keypair()
    checkpoint = log.checkpoint(signing_key=private, timestamp=10)
    value = checkpoint.to_dict()
    value[field] = (
        4
        if field == "tree_size"
        else 11
        if field == "timestamp"
        else "b" * (16 if field == "signer_key_id" else 64)
        if field != "signature_b64"
        else base64.b64encode(bytes(64)).decode()
    )
    assert not verify_log(log.path, checkpoint=value, public_key=public)[
        "verification_passed"
    ]


def test_checkpoint_signature_needs_authenticated_key_and_rejects_wrong_pin(
    log,
) -> None:
    private, public, _ = generate_ed25519_keypair()
    anchor = log.checkpoint(signing_key=private.decode(), timestamp=10)
    assert anchor.signer_key_id == key_id(public)
    assert not verify_log(log.path)["verification_passed"]
    assert not verify_log(log.path, public_key=generate_ed25519_keypair()[1])[
        "verification_passed"
    ]
    assert verify_log(log.path, public_key=public)["signature_valid"]
    assert Checkpoint.read(Path(str(log.path) + ".checkpoint.json")) == anchor
    assert not verify_log(
        log.path, checkpoint=replace(anchor, timestamp=11), public_key=public
    )["verification_passed"]


@pytest.mark.parametrize(
    "value",
    [
        None,
        {},
        [],
        {"tree_size": 0},
        {
            "tree_size": True,
            "merkle_root": "a" * 64,
            "timestamp": 0,
            "signer_key_id": None,
            "signature_b64": None,
        },
    ],
)
def test_checkpoint_schema_rejects_missing_and_wrong_fields(value) -> None:
    with pytest.raises(ValueError):
        Checkpoint.from_dict(value)


@pytest.mark.parametrize(
    "signature",
    [
        "",
        "!invalid",
        "YQ==",
        base64.b64encode(bytes(63)).decode(),
        base64.b64encode(bytes(65)).decode(),
        True,
    ],
)
def test_checkpoint_requires_exact_canonical_ed25519_signature(signature) -> None:
    with pytest.raises(ValueError):
        Checkpoint(0, compute_merkle_root([]), 0, "a" * 16, signature)


def test_unsigned_anchor_cannot_satisfy_explicit_signature_policy(
    log, tmp_path
) -> None:
    log.checkpoint(timestamp=10)
    public = generate_ed25519_keypair()[1]
    policy = Keyring.init_keyring(tmp_path / "policy.json")
    assert verify_log(log.path)["verification_passed"]
    assert not verify_log(log.path, public_key=public)["verification_passed"]
    assert not verify_log(log.path, keyring=policy)["verification_passed"]


def test_missing_anchor_cannot_satisfy_explicit_signature_policy(log, tmp_path) -> None:
    assert not verify_log(log.path, public_key=generate_ed25519_keypair()[1])[
        "verification_passed"
    ]
    assert not verify_log(
        log.path, keyring=Keyring.init_keyring(tmp_path / "keys.json")
    )["verification_passed"]


def test_rollback_cannot_be_hidden_by_append_or_checkpoint_refresh(log) -> None:
    log.checkpoint(timestamp=10)
    lines = log.path.read_bytes().splitlines(keepends=True)
    log.path.write_bytes(b"".join(lines[:-1]))
    before = log.path.read_bytes()
    with pytest.raises(ValueError, match="truncated"):
        append(log)
    with pytest.raises(ValueError, match="truncated"):
        log.checkpoint(timestamp=11)
    assert log.path.read_bytes() == before


def test_empty_log_checkpoint_and_single_leaf_proof(tmp_path) -> None:
    log = TransparencyLog(tmp_path / "empty.jsonl")
    log.path.write_bytes(b"")
    anchor = log.checkpoint(timestamp=0)
    assert anchor.tree_size == 0 and verify_log(log.path)["tail_protected"]
    append(log)
    proof = log.prove(0)
    assert proof["proof"] == []
    assert verify_inclusion_proof(proof["entry_hash"], 0, 1, [], proof["merkle_root"])
    with pytest.raises(ValueError):
        log.checkpoint(output=log.path)


def test_wrong_signing_algorithm_rejected(log) -> None:
    private = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(ValueError, match="Ed25519"):
        log.checkpoint(signing_key=private)


@pytest.mark.parametrize(
    "field,value",
    [
        ("timestamp", True),
        ("timestamp", -1),
        ("owner", ""),
        ("owner", "x" * 1025),
        ("asset_id", None),
        ("artifact_path", "bad\npath"),
        ("modality", ""),
        ("receipt_sha256", "g" * 64),
        ("key_id", "A" * 16),
    ],
)
def test_append_validation_never_changes_an_existing_log(log, field, value) -> None:
    args = dict(
        artifact_path="new.pdf",
        modality="pdf",
        receipt_sha256="a" * 64,
        owner="Publisher",
        asset_id="new",
        key_id="a" * 16,
        timestamp=0,
    )
    args[field] = value
    before = log.path.read_bytes()
    with pytest.raises(ValueError):
        log.append(**args)
    assert log.path.read_bytes() == before


def test_missing_log_fails_closed(tmp_path) -> None:
    assert not verify_log(tmp_path / "missing.jsonl")["verification_passed"]


@pytest.mark.parametrize("change", ["wrong-pin", "invalid-signature"])
def test_checkpoint_does_not_report_trusted_verification_after_policy_failure(
    log, tmp_path, change
) -> None:
    private, public, _ = generate_ed25519_keypair()
    anchor = log.checkpoint(signing_key=private, timestamp=10)
    policy = Keyring.init_keyring(tmp_path / "trust.json")
    policy.add_key(public, "log signer", "Publisher", created_at=0)
    if change == "invalid-signature":
        anchor = replace(anchor, signature_b64=base64.b64encode(bytes(64)).decode())
    report = verify_log(
        log.path,
        checkpoint=anchor,
        keyring=policy,
        public_key=generate_ed25519_keypair()[1] if change == "wrong-pin" else public,
    )
    assert report["trust_state"] == "trusted-active"
    assert not report["key_trusted"] and not report["verification_passed"]


def test_failed_atomic_log_write_preserves_previous_snapshot(log, monkeypatch) -> None:
    import aegismark.trust.transparency as module

    before = log.path.read_bytes()

    def fail(*args) -> None:
        raise OSError("simulated replace failure")

    monkeypatch.setattr(module, "atomic_write", fail)
    with pytest.raises(OSError):
        append(log)
    assert log.path.read_bytes() == before


def test_log_size_limit_checked_on_read_and_append(log, monkeypatch) -> None:
    import aegismark.trust.transparency as module

    before = log.path.read_bytes()
    monkeypatch.setattr(module, "MAX_LOG_BYTES", len(before))
    assert verify_log(log.path)["verification_passed"]
    with pytest.raises(ValueError, match="size limit"):
        append(log)
    assert log.path.read_bytes() == before
    monkeypatch.setattr(module, "MAX_LOG_BYTES", len(before) - 1)
    assert not verify_log(log.path)["verification_passed"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("tree_size", -1),
        ("tree_size", True),
        ("tree_size", 2**63),
        ("timestamp", True),
        ("timestamp", -1),
        ("timestamp", 2**32),
        ("merkle_root", "A" * 64),
        ("signer_key_id", "a" * 16),
        ("signature_b64", base64.b64encode(bytes(64)).decode()),
    ],
)
def test_checkpoint_field_bounds_and_signature_pair_are_strict(field, value) -> None:
    fields = Checkpoint(0, compute_merkle_root([]), 0).to_dict()
    fields[field] = value
    with pytest.raises(ValueError):
        Checkpoint.from_dict(fields)
