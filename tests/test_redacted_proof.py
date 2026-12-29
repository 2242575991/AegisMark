"""Independent wire checks, disclosure boundaries and fail-closed trust gates."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegismark.attest import export_intoto
from aegismark.capsule import pack_capsule
from aegismark.cli import main
from aegismark.quorum import cosign_intoto
from aegismark.redacted_proof import (
    cosign_redacted_proof,
    create_redacted_proof,
    verify_redacted_proof,
)
from aegismark.sbom import attest_sbom, generate_sbom
from aegismark.stream import sign_stream
from aegismark.trust import Keyring, key_id


@pytest.fixture(scope="module")
def signers():
    keys = []
    for n in (11, 12, 13):
        key = Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
        keys.append(
            (
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ),
                key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                ),
            )
        )
    return keys


def _canonical(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


@pytest.mark.parametrize("count", [1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32])
@pytest.mark.parametrize("mode", ["none", "all", "first", "last", "alternating"])
def test_independent_merkle_paths_and_signature_for_odd_and_power_of_two_trees(
    signers, count, mode
):
    source = {f"claim{i:03}": {"value": i} for i in range(count)}
    if mode == "none":
        selectors = []
    elif mode == "all":
        selectors = [""]
    elif mode == "first":
        selectors = ["claim000.value"]
    elif mode == "last":
        selectors = [f"/claim{count - 1:03}/value"]
    else:
        selectors = [f"/claim{i:03}/value" for i in range(0, count, 2)]
    proof = create_redacted_proof(source, signers[0][0], disclose=selectors)
    domain = b"aegismark/redacted-proof/v1\0"
    commitment = proof["commitment"]
    public = serialization.load_pem_public_key(signers[0][1])
    public.verify(
        base64.b64decode(proof["signatures"][0]["sig"]),
        b"\x03" + domain + _canonical(commitment),
    )
    for leaf in proof["leaves"]:
        value = leaf["disclosure"]
        if value is not None:
            salt = bytes.fromhex(value["salt"])
            assert len(salt) == 32
            assert hashlib.sha256(salt).hexdigest() == leaf["salt_sha256"]
            inner = hashlib.sha256(
                b"\x02"
                + domain
                + salt
                + _canonical({"path": value["path"], "value": value["value"]})
            ).hexdigest()
            assert inner == leaf["claim_sha256"]
        node = hashlib.sha256(
            b"\x00" + domain + bytes.fromhex(leaf["salt_sha256"] + leaf["claim_sha256"])
        ).digest()
        index, width, steps = leaf["index"], count, iter(leaf["proof"])
        while width > 1:
            if index ^ 1 < width:
                step = next(steps)
                sibling = bytes.fromhex(step["sha256"])
                assert step["side"] == ("left" if index % 2 else "right")
                pair = sibling + node if index % 2 else node + sibling
                node = hashlib.sha256(b"\x01" + domain + pair).digest()
            index //= 2
            width = (width + 1) // 2
        assert list(steps) == []
        assert node.hex() == commitment["root_sha256"]
    assert len({leaf["salt_sha256"] for leaf in proof["leaves"]}) == count
    report = verify_redacted_proof(proof, public_keys=[signers[0][1]])
    assert report["verification_passed"], report
    expected = (
        count
        if mode == "all"
        else 0
        if mode == "none"
        else (count + 1) // 2
        if mode == "alternating"
        else 1
    )
    assert report["disclosed_count"] == expected
    assert report["redacted_count"] == count - expected


def test_secret_paths_values_and_salts_are_absent_and_issuer_input_unchanged(signers):
    source = {
        "public": {"owner": "Publisher"},
        "customer-secret-path": {"rows": ["sensitive-customer-value"]},
        "internal-model": "private-model-metadata",
    }
    original = copy.deepcopy(source)
    proof = create_redacted_proof(source, signers[0][0], disclose=["public"])
    assert source == original
    raw = json.dumps(proof)
    for hidden in (
        "customer-secret-path",
        "sensitive-customer-value",
        "internal-model",
        "private-model-metadata",
    ):
        assert hidden not in raw
    assert verify_redacted_proof(
        proof, public_keys=[signers[0][1]], required_paths=["/public/owner"]
    )["verification_passed"]
    assert not verify_redacted_proof(
        proof, public_keys=[signers[0][1]], required_paths=["/internal-model"]
    )["verification_passed"]
    assert (
        create_redacted_proof(source, signers[0][0])["commitment"]["root_sha256"]
        != proof["commitment"]["root_sha256"]
    )


@pytest.mark.parametrize(
    "source,path,expected",
    [
        ({"a/b": {"~": "值"}}, "/a~1b/~0", {"/a~1b/~0": "值"}),
        ({"a.b": 3}, "/a.b", {"/a.b": 3}),
        ({"": None}, "/", {"/": None}),
        ({"a": []}, "a", {"/a": []}),
        ([{}, {"x": False}], "/1", {"/1/x": False}),
        ({}, "", {"": {}}),
        ([], "", {"": []}),
        ({"a": [1, 2]}, "a.0", {"/a/0": 1}),
    ],
)
def test_pointer_escaping_arrays_empty_containers_and_dot_paths(
    signers, source, path, expected
):
    proof = create_redacted_proof(source, signers[0][0], disclose=[path])
    result = verify_redacted_proof(proof, public_keys=[signers[0][1]])
    assert result["verification_passed"]
    assert result["disclosed_claims"] == expected


@pytest.mark.parametrize(
    "selectors",
    [
        ["a", "/a"],
        ["a", "a.b"],
        ["", "/a"],
        ["/a", "/a-b", "/a/b"],
        ["a.b"],
        ["missing"],
        ["a..b"],
        ["/a~2b"],
        ["/a/b/00"],
        [True],
        "a",
        [" "],
    ],
)
def test_duplicate_ancestor_noncanonical_and_ambiguous_paths_reject(signers, selectors):
    with pytest.raises(ValueError):
        create_redacted_proof(
            {"a": {"b": [1]}, "a.b": 7, "a-b": 2}, signers[0][0], disclose=selectors
        )


@pytest.fixture(scope="module")
def disclosed(signers):
    return create_redacted_proof(
        {"a": 1, "b": ["secret", False], "c": None, "d": {}},
        signers[0][0],
        disclose=[""],
    )


@pytest.mark.parametrize("leaf_index", range(5))
@pytest.mark.parametrize(
    "field",
    [
        "value",
        "path",
        "salt",
        "salt_sha256",
        "claim_sha256",
        "digest_sha256",
        "index",
        "proof",
        "side",
        "sibling",
    ],
)
def test_every_disclosed_leaf_rejects_tampering_and_never_exposes_unverified_claims(
    signers, disclosed, leaf_index, field
):
    proof = copy.deepcopy(disclosed)
    leaf = proof["leaves"][leaf_index]
    if field in {"value", "path", "salt"}:
        leaf["disclosure"][field] = {
            "value": "changed",
            "path": "/other",
            "salt": "00" * 32,
        }[field]
    elif field == "index":
        leaf[field] = True
    elif field == "proof":
        leaf[field] = []
    elif field == "side":
        leaf["proof"][0]["side"] = (
            "left" if leaf["proof"][0]["side"] == "right" else "right"
        )
    elif field == "sibling":
        leaf["proof"][0]["sha256"] = "f" * 64
    else:
        leaf[field] = "e" * 64
    result = verify_redacted_proof(proof, public_keys=[signers[0][1]])
    assert not result["verification_passed"]
    assert result["disclosed_claims"] == {}


@pytest.mark.parametrize(
    "field,value",
    [
        ("root_sha256", "0" * 64),
        ("leaf_count", 6),
        ("leaf_count", True),
        ("algorithm", "SHA-1"),
        ("source_kind", "unknown"),
        ("domain", "other-domain"),
        ("schema_version", True),
        ("evidence_scope", "verified original artifact"),
    ],
)
def test_signed_commitment_fields_are_strict(signers, disclosed, field, value):
    proof = copy.deepcopy(disclosed)
    proof["commitment"][field] = value
    assert not verify_redacted_proof(proof, public_keys=[signers[0][1]])[
        "verification_passed"
    ]


@pytest.mark.parametrize(
    "level", ["proof", "commitment", "leaf", "disclosure", "signature", "step"]
)
def test_unknown_protocol_fields_reject(signers, disclosed, level):
    proof = copy.deepcopy(disclosed)
    target = {
        "proof": proof,
        "commitment": proof["commitment"],
        "leaf": proof["leaves"][0],
        "disclosure": proof["leaves"][0]["disclosure"],
        "signature": proof["signatures"][0],
        "step": proof["leaves"][0]["proof"][0],
    }[level]
    target["unknown"] = True
    assert not verify_redacted_proof(proof, public_keys=[signers[0][1]])[
        "verification_passed"
    ]


def test_reuse_of_hidden_salts_and_broken_random_source_reject(signers):
    with (
        patch("aegismark.redacted_proof.secrets.token_bytes", return_value=b"a" * 32),
        pytest.raises(ValueError, match="salt reuse"),
    ):
        create_redacted_proof({"a": 1, "b": 2}, signers[0][0])
    proof = create_redacted_proof({"a": 1, "b": 2}, signers[0][0])
    proof["leaves"][1]["salt_sha256"] = proof["leaves"][0]["salt_sha256"]
    result = verify_redacted_proof(proof, public_keys=[signers[0][1]])
    assert not result["verification_passed"] and "salt reuse" in result["reason"]


@pytest.mark.parametrize("threshold", [0, True, -1, 129, "1", None, 2])
def test_invalid_or_unmet_signer_threshold_fails(signers, disclosed, threshold):
    assert not verify_redacted_proof(
        disclosed, public_keys=[signers[0][1]], threshold=threshold
    )["verification_passed"]


def test_cosigning_preserves_exact_prior_material_and_external_trust(
    signers, disclosed, tmp_path
):
    original = copy.deepcopy(disclosed)
    signed = cosign_redacted_proof(
        disclosed, signers[1][0], public_keys=[signers[0][1]]
    )
    assert disclosed == original
    assert signed["commitment"] == original["commitment"]
    assert signed["leaves"] == original["leaves"]
    assert signed["signatures"][:-1] == original["signatures"]
    pins = [p for _, p in signers[:2]]
    assert verify_redacted_proof(signed, public_keys=pins, threshold=2)[
        "verification_passed"
    ]
    assert not verify_redacted_proof(signed, public_keys=[pins[0]])[
        "verification_passed"
    ]
    assert not verify_redacted_proof(disclosed)["verification_passed"]
    with pytest.raises(ValueError, match="duplicate signer"):
        cosign_redacted_proof(signed, signers[1][0], public_keys=pins)
    with pytest.raises(ValueError, match="prior endorsements"):
        cosign_redacted_proof(signed, signers[2][0], public_keys=[pins[0]])
    ring = Keyring.init_keyring(tmp_path / "ring.json")
    for public in pins:
        ring.add_key(public, "publisher", "owner", created_at=0)
    assert verify_redacted_proof(signed, keyring=ring, threshold=2)[
        "verification_passed"
    ]
    ring.revoke_key(key_id(pins[1]), "retired", timestamp=1)
    revoked = verify_redacted_proof(signed, public_keys=pins, keyring=ring)
    assert not revoked["verification_passed"]
    assert revoked["revoked_key_ids"] == [key_id(pins[1])]
    with pytest.raises(ValueError, match="revoked"):
        create_redacted_proof({"a": 1}, signers[1][0], keyring=ring)
    with pytest.raises(ValueError, match="revoked"):
        cosign_redacted_proof(disclosed, signers[1][0], public_keys=pins, keyring=ring)


@pytest.mark.parametrize("signature", ["!", "", "AA==", "a" * 88, None, True])
def test_bad_signature_encoding_fails_closed(signers, disclosed, signature):
    proof = copy.deepcopy(disclosed)
    proof["signatures"][0]["sig"] = signature
    assert not verify_redacted_proof(proof, public_keys=[signers[0][1]])[
        "verification_passed"
    ]


@pytest.mark.parametrize(
    "source",
    [
        {1: "bad"},
        {"a": float("nan")},
        {"a": float("inf")},
        {"a": (1,)},
        {"a": b"bytes"},
        42,
        None,
    ],
)
def test_non_json_claims_cannot_be_silently_coerced(signers, source):
    with pytest.raises((ValueError, TypeError)):
        create_redacted_proof(source, signers[0][0])


def test_strict_file_parsing_and_bounded_claims(signers, tmp_path):
    path = tmp_path / "receipt.json"
    path.write_bytes(b'{"a":1,"a":2}')
    with pytest.raises(ValueError, match="duplicate"):
        create_redacted_proof(path, signers[0][0])
    path.write_bytes(b'{"a":NaN}')
    with pytest.raises(ValueError, match="nonfinite"):
        create_redacted_proof(path, signers[0][0])
    with pytest.raises(ValueError, match="4096"):
        create_redacted_proof(list(range(4097)), signers[0][0])
    nested = {}
    for _ in range(65):
        nested = {"a": nested}
    with pytest.raises(ValueError, match="nesting"):
        create_redacted_proof(nested, signers[0][0])


def test_audit_jsonl_dsse_quorum_sbom_and_capsule_sources(signers, tmp_path):
    audit = {
        "schema_version": 1,
        "files": [
            {"path": "internal/model.bin", "status": "verified", "owner": "Public"}
        ],
    }
    content = tmp_path / "content"
    content.mkdir()
    artifact = content / "model.bin"
    artifact.write_bytes(b"original fixture payload")
    receipt = sign_stream(artifact, "fixture", timestamp=0)["provenance"]
    envelope = export_intoto(receipt, signers[0][0], secret="fixture")
    endorsed = cosign_intoto(envelope, signers[1][0], public_keys=[signers[0][1]])
    sbom = generate_sbom(content, timestamp=0)
    sbom_attestation = attest_sbom(
        sbom, content, "Publisher", secret="fixture", timestamp=0
    )
    rows = tmp_path / "dataset.jsonl"
    rows.write_text('{"owner":"Publisher","text":"private row"}\n', encoding="utf-8")
    capsule = tmp_path / "fixture.aegismark-capsule.zip"
    pack_capsule(content, capsule, secret="fixture")
    for source, selectors, kind in [
        (audit, ["/schema_version"], "json"),
        (rows, ["/0/owner"], "dataset-jsonl"),
        (envelope, ["/statement/_type"], "dsse"),
        (endorsed, ["/statement/_type"], "dsse"),
        (sbom_attestation, [], "json"),
        (capsule, ["/manifest/schema_version"], "capsule"),
    ]:
        proof = create_redacted_proof(source, signers[2][0], disclose=selectors)
        assert proof["commitment"]["source_kind"] == kind
        assert verify_redacted_proof(proof, public_keys=[signers[2][1]])[
            "verification_passed"
        ]


def test_cli_create_verify_cosign_and_output_alias_protection(
    signers, tmp_path, capsys
):
    source = tmp_path / "audit.json"
    source.write_text('{"owner":"Public","internal_path":"private"}', encoding="utf-8")
    private, public, witness, witness_public = [
        tmp_path / name
        for name in ("issuer.pem", "issuer.pub", "witness.pem", "witness.pub")
    ]
    private.write_bytes(signers[0][0])
    public.write_bytes(signers[0][1])
    witness.write_bytes(signers[1][0])
    witness_public.write_bytes(signers[1][1])
    proof, signed = tmp_path / "proof.json", tmp_path / "cosigned.json"
    assert (
        main(
            [
                "redact-proof",
                "create",
                "--input",
                str(source),
                "--output",
                str(proof),
                "--signing-key",
                str(private),
                "--disclose",
                "owner",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert "internal_path" not in proof.read_text()
    assert (
        main(
            [
                "redact-proof",
                "verify",
                "--input",
                str(proof),
                "--public-key",
                str(public),
                "--required-path",
                "/owner",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["disclosed_claims"] == {
        "/owner": "Public"
    }
    assert (
        main(
            [
                "redact-proof",
                "cosign",
                "--input",
                str(proof),
                "--output",
                str(signed),
                "--signing-key",
                str(witness),
                "--public-key",
                str(public),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "redact-proof",
                "verify",
                "--input",
                str(signed),
                "--public-key",
                str(public),
                "--public-key",
                str(witness_public),
                "--threshold",
                "2",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["redact-proof", "verify", "--input", str(proof)]) == 1
    capsys.readouterr()
    for target in (source, private):
        before = target.read_bytes()
        assert (
            main(
                [
                    "redact-proof",
                    "create",
                    "--input",
                    str(source),
                    "--output",
                    str(target),
                    "--signing-key",
                    str(private),
                ]
            )
            == 2
        )
        assert target.read_bytes() == before
        capsys.readouterr()
