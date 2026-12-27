"""Offline proofs, independent tree roots, RFC examples and strict input checks."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from dataclasses import replace

import pytest

from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.trust import (
    Keyring,
    TransparencyLog,
    create_consistency_export,
    create_inclusion_export,
    generate_consistency_proof,
    read_proof,
    verify_consistency_export,
    verify_consistency_proof,
    verify_inclusion_export,
)
from aegismark.trust.proofs import MAX_PROOF_BYTES


def entries(size):
    return [hashlib.sha256(f"record {i}".encode()).hexdigest() for i in range(size)]


def oracle(values):
    """Independent iterative pair/carry implementation, never using production roots."""
    level = [hashlib.sha256(b"\x00" + bytes.fromhex(v)).digest() for v in values]
    while len(level) > 1:
        level = [
            hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest()
            if i + 1 < len(level)
            else level[i]
            for i in range(0, len(level), 2)
        ]
    return level[0].hex() if level else hashlib.sha256(b"").hexdigest()


@pytest.mark.parametrize(
    "old,new",
    [(m, n) for n in range(21) for m in range(n + 1)]
    + [
        (m, n)
        for n in (31, 32, 33, 63, 64, 65, 255, 256, 257, 1025)
        for m in (0, 1, 3, n // 2, n - 1, n)
    ],
)
def test_all_prefix_pairs_and_power_boundaries_match_independent_roots(old, new):
    values = entries(new)
    proof = generate_consistency_proof(values, old)
    assert len(proof) <= (new - 1).bit_length() + 1 if new else not proof
    assert verify_consistency_proof(
        old, new, proof, oracle(values[:old]), oracle(values)
    )
    export = create_consistency_export(values, old)
    assert export["from_root"] == oracle(values[:old])
    assert export["to_root"] == oracle(values)
    assert verify_consistency_export(export)["verification_passed"]
    assert not verify_consistency_export(export)["authenticated"]


@pytest.mark.parametrize("old,new", [(3, 7), (4, 7), (6, 7)])
def test_rfc6962_section_2_1_3_explicit_consistency_paths(old, new):
    values = entries(new)
    a, b, c, d, e, f, j = [oracle([v]) for v in values]

    def node(left, right):
        return hashlib.sha256(b"\x01" + bytes.fromhex(left + right)).hexdigest()

    g, h, i = node(a, b), node(c, d), node(e, f)
    k, right = node(g, h), node(i, j)
    expected = {3: [c, d, g, right], 4: [right], 6: [i, j, k]}[old]
    assert generate_consistency_proof(values, old) == expected
    assert verify_consistency_proof(
        old, new, expected, oracle(values[:old]), node(k, right)
    )


@pytest.mark.parametrize("old,new", [(3, 7), (4, 8), (6, 9), (15, 33)])
@pytest.mark.parametrize(
    "change",
    [
        "missing",
        "extra",
        "swap",
        "sibling",
        "old-root",
        "new-root",
        "size",
        "rewritten",
    ],
)
def test_consistency_rejects_changed_nodes_roots_sizes_and_prefix(old, new, change):
    values = entries(new)
    proof = generate_consistency_proof(values, old)
    start_root, end_root = oracle(values[:old]), oracle(values)
    if change == "missing":
        proof = proof[:-1]
    elif change == "extra":
        proof.append("f" * 64)
    elif change == "swap":
        if len(proof) == 1:
            proof.append(proof[0])
        else:
            proof[0], proof[-1] = proof[-1], proof[0]
    elif change == "sibling":
        proof[0] = "f" * 64
    elif change == "old-root":
        start_root = "f" * 64
    elif change == "new-root":
        end_root = "f" * 64
    elif change == "size":
        new *= 2
    else:
        rewritten = list(values)
        rewritten[0] = "f" * 64
        proof = generate_consistency_proof(rewritten, old)
        end_root = oracle(rewritten)
    assert not verify_consistency_proof(old, new, proof, start_root, end_root)


@pytest.mark.parametrize(
    "field,value",
    [
        ("from_size", -1),
        ("from_size", True),
        ("from_size", 2**63),
        ("from_size", 8),
        ("to_size", 2),
        ("to_size", "7"),
        ("proof", "bad"),
        ("proof", ["a" * 64] * 65),
        ("proof", [None]),
        ("from_root", "A" * 64),
        ("to_root", None),
        ("schema_version", True),
        ("proof_type", "inclusion"),
        ("hash_algorithm", "sha512"),
    ],
)
def test_consistency_protocol_fails_closed(field, value):
    proof = create_consistency_export(entries(7), 3)
    proof[field] = value
    assert not verify_consistency_export(proof)["verification_passed"]


@pytest.mark.parametrize(
    "old,new", [(-1, 4), (5, 4), (0, 5), (True, 4), (1, -1), (1, True)]
)
def test_generation_rejects_invalid_prefix_sizes(old, new):
    with pytest.raises(ValueError):
        generate_consistency_proof(entries(4), old, to_size=new)


@pytest.mark.parametrize(
    "change",
    [
        "entry",
        "leaf",
        "root",
        "swap",
        "missing",
        "extra",
        "index",
        "size",
        "boolean",
        "schema",
        "unknown",
    ],
)
def test_inclusion_document_tampering(change):
    proof = create_inclusion_export(entries(7), 1)
    if change in {"entry", "leaf", "root"}:
        proof[
            {"entry": "entry_hash", "leaf": "leaf_hash", "root": "merkle_root"}[change]
        ] = "f" * 64
    elif change == "swap":
        proof["proof"].reverse()
    elif change == "missing":
        proof["proof"].pop()
    elif change == "extra":
        proof["proof"].append("f" * 64)
    elif change == "index":
        proof["index"] = 3
    elif change == "size":
        proof["tree_size"] = 3
    elif change == "boolean":
        proof["index"] = True
    elif change == "schema":
        proof["schema_version"] = True
    else:
        proof["unrecognized"] = 1
    assert not verify_inclusion_export(proof)["verification_passed"]


@pytest.fixture
def signed(tmp_path):
    private, public, _ = generate_ed25519_keypair()
    store = Keyring.init_keyring(tmp_path / "trust.json")
    record = store.add_key(public, "checkpoint", "Publisher", created_at=0)
    log = TransparencyLog(tmp_path / "receipts.jsonl")
    for i in range(7):
        log.append(
            artifact_path=f"artifact-{i}.pdf",
            modality="pdf",
            receipt_sha256=entries(7)[i],
            owner="Publisher",
            asset_id=str(i),
            key_id=record.key_id,
            timestamp=i,
        )
    checkpoint = log.checkpoint(signing_key=private, timestamp=10)
    return log, checkpoint, store, public


@pytest.mark.parametrize(
    "state",
    [
        "active",
        "rotated",
        "revoked",
        "unknown",
        "wrong-pin",
        "bad-signature",
        "wrong-root",
        "wrong-size",
        "no-trust",
    ],
)
def test_offline_checkpoint_signature_and_trust_policy(signed, state):
    log, checkpoint, store, public = signed
    proof = log.prove_inclusion(2)
    if state == "rotated":
        store.rotate_key(
            checkpoint.signer_key_id, generate_ed25519_keypair()[1], timestamp=11
        )
    elif state == "revoked":
        store.revoke_key(checkpoint.signer_key_id, "test", timestamp=11)
    elif state == "unknown":
        store = Keyring.from_json(canonical_json({"schema_version": 1, "keys": []}))
        public = None
    elif state == "wrong-pin":
        public = generate_ed25519_keypair()[1]
    elif state == "bad-signature":
        checkpoint = replace(
            checkpoint, signature_b64=base64.b64encode(bytes(64)).decode()
        )
    elif state == "wrong-root":
        checkpoint = replace(checkpoint, merkle_root="f" * 64)
    elif state == "wrong-size":
        checkpoint = replace(checkpoint, tree_size=8)
    elif state == "no-trust":
        store = public = None
    result = verify_inclusion_export(
        proof, checkpoint=checkpoint, keyring=store, public_key=public
    )
    assert result["proof_valid"]
    assert result["verification_passed"] is (state in {"active", "rotated"})
    assert result["authenticated"] is (state in {"active", "rotated"})
    if state not in {"active", "rotated"}:
        assert result["reason"]


def test_optional_unsigned_checkpoint_and_explicit_policy(signed):
    log, checkpoint, store, public = signed
    proof = log.prove_inclusion(0)
    unsigned = replace(checkpoint, signer_key_id=None, signature_b64=None)
    result = verify_inclusion_export(proof, checkpoint=unsigned)
    assert result["verification_passed"] and not result["authenticated"]
    assert not verify_inclusion_export(proof, checkpoint=unsigned, keyring=store)[
        "verification_passed"
    ]
    assert not verify_inclusion_export(proof, keyring=store)["verification_passed"]
    assert verify_inclusion_export(proof, checkpoint=checkpoint, public_key=public)[
        "authenticated"
    ]


def test_cli_exports_and_verifies_with_log_removed(signed, tmp_path, capsys):
    log, checkpoint, store, _ = signed
    inclusion, consistency = tmp_path / "proof.json", tmp_path / "consistency.json"
    assert (
        main(
            [
                "log",
                "prove-inclusion",
                str(log.path),
                "--index",
                "2",
                "--output",
                str(inclusion),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "log",
                "prove-consistency",
                str(log.path),
                "--from-size",
                "3",
                "--to-size",
                "7",
                "--output",
                str(consistency),
            ]
        )
        == 0
    )
    capsys.readouterr()
    log.path.unlink()
    assert (
        main(
            [
                "log",
                "verify-inclusion",
                str(inclusion),
                "--checkpoint",
                str(log.path) + ".checkpoint.json",
                "--trust-store",
                str(store.path),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["authenticated"]
    assert main(["log", "verify-consistency", str(consistency)]) == 0
    assert json.loads(capsys.readouterr().out)["verification_passed"]
    proof = read_proof(inclusion)
    proof["merkle_root"] = "f" * 64
    inclusion.write_bytes(canonical_json(proof))
    assert main(["log", "verify-inclusion", str(inclusion)]) == 1


@pytest.mark.parametrize("operation", ["prove-inclusion", "prove-consistency"])
def test_proof_export_never_overwrites_log_or_retained_checkpoint(
    signed, capsys, operation
):
    log, _, _, _ = signed
    before = log.path.read_bytes()
    flag = ["--index", "0"] if operation == "prove-inclusion" else ["--from-size", "3"]
    for destination in (log.path, str(log.path) + ".checkpoint.json"):
        assert (
            main(["log", operation, str(log.path), *flag, "--output", str(destination)])
            == 2
        )
        assert "must differ" in capsys.readouterr().err
    assert log.path.read_bytes() == before


def test_new_exports_reject_truncated_checkpoint_and_malformed_log(signed):
    log, _, _, _ = signed
    raw = log.path.read_bytes()
    log.path.write_bytes(b"".join(raw.splitlines(keepends=True)[:-1]))
    for operation in (lambda: log.prove_inclusion(0), lambda: log.prove_consistency(3)):
        with pytest.raises(ValueError, match="truncated"):
            operation()
    log.path.write_bytes(raw[:-1])
    with pytest.raises(ValueError, match="incomplete"):
        log.prove_inclusion(0)


def test_legacy_prove_wire_format_is_unchanged_and_verifies_offline(signed):
    log, _, _, _ = signed
    old = log.prove(0)
    assert set(old) == {"entry_hash", "index", "tree_size", "proof", "merkle_root"}
    assert verify_inclusion_export(old)["verification_passed"]
    assert not verify_inclusion_export(old)["authenticated"]


def test_empty_log_and_prefix_export(tmp_path, capsys):
    log = TransparencyLog(tmp_path / "empty.jsonl")
    log.path.write_bytes(b"")
    with pytest.raises(ValueError):
        log.prove_inclusion(0)
    assert verify_consistency_export(log.prove_consistency(0))["verification_passed"]
    assert main(["log", "prove-inclusion", str(log.path), "--index", "0"]) == 2
    capsys.readouterr()
    proof = create_consistency_export(entries(9), 3, to_size=7)
    assert proof["to_size"] == 7 and proof["to_root"] == oracle(entries(7))


@pytest.mark.parametrize(
    "raw",
    [
        b"{}",
        b"[]",
        b'{"index":0,"index":1}',
        b'{"x":NaN}',
        b"\xff",
        b"x" * (MAX_PROOF_BYTES + 1),
    ],
)
def test_bounded_strict_proof_file_and_cli_errors(tmp_path, capsys, raw):
    path = tmp_path / "proof.json"
    path.write_bytes(raw)
    status = main(["log", "verify-inclusion", str(path)])
    captured = capsys.readouterr()
    assert status in (1, 2)
    assert (
        not json.loads(captured.out).get("verification_passed")
        if status == 1
        else captured.err
    )


def test_empty_or_equal_prefix_proofs_do_not_accept_extra_nodes_or_false_empty_roots():
    empty = oracle([])
    assert not verify_consistency_proof(0, 0, [], "a" * 64, "a" * 64)
    assert not verify_consistency_proof(0, 3, [empty], empty, oracle(entries(3)))
    assert not verify_consistency_proof(
        3, 3, [empty], oracle(entries(3)), oracle(entries(3))
    )
    for value in (None, [], "proof"):
        assert not verify_inclusion_export(value)["verification_passed"]
        assert not verify_consistency_export(value)["verification_passed"]


def test_verification_never_mutates_input():
    for proof, verifier in (
        (create_inclusion_export(entries(5), 0), verify_inclusion_export),
        (create_consistency_export(entries(5), 3), verify_consistency_export),
    ):
        before = copy.deepcopy(proof)
        assert verifier(proof)["verification_passed"]
        assert proof == before
