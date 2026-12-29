"""Independent witness PAE checks, threshold arithmetic and external trust gates."""

from __future__ import annotations

import base64
import copy
import itertools
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegismark.attest import export_intoto, verify_intoto
from aegismark.cli import main
from aegismark.quorum import (
    cosign_intoto,
    render_quorum_json,
    render_quorum_markdown,
    render_quorum_sarif,
    verify_quorum,
)
from aegismark.stream import sign_stream
from aegismark.trust import Keyring, key_id


@pytest.fixture(scope="module")
def witnesses():
    result = []
    for number in range(1, 6):
        key = Ed25519PrivateKey.from_private_bytes(bytes([number]) * 32)
        result.append(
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
    return result


@pytest.fixture(scope="module")
def endorsed(tmp_path_factory, witnesses):
    root = tmp_path_factory.mktemp("quorum")
    artifact = root / "model.bin"
    artifact.write_bytes(b"original local model fixture")
    receipt = sign_stream(artifact, "fixture", timestamp=0)["provenance"]
    envelope = export_intoto(receipt, witnesses[0][0], secret="fixture")
    for index in range(1, 4):
        envelope = cosign_intoto(
            envelope, witnesses[index][0], public_keys=[p for _, p in witnesses[:index]]
        )
    return envelope


@pytest.fixture
def ring(tmp_path, witnesses):
    result = Keyring.init_keyring(tmp_path / "keyring.json")
    for index, (_, public) in enumerate(witnesses[:4]):
        result.add_key(public, "witness", "owner-" + str(index), created_at=0)
    return result


@pytest.mark.parametrize("threshold", range(1, 6))
@pytest.mark.parametrize("mask", range(16))
def test_m_of_n_counts_only_distinct_trusted_full_keys(
    endorsed, witnesses, threshold, mask
):
    pins = [public for i, (_, public) in enumerate(witnesses[:4]) if mask & (1 << i)]
    report = verify_quorum(endorsed, threshold=threshold, public_keys=pins)
    assert report["verification_passed"] == (len(pins) >= threshold)
    assert report["trusted_signer_count"] == len(pins)
    assert len(report["verified_key_ids"]) == len(set(report["verified_key_ids"]))


@pytest.mark.parametrize("threshold", range(1, 5))
@pytest.mark.parametrize("revoked", [(), (0,), (1, 3), (0, 1, 2, 3)])
@pytest.mark.parametrize("strict", [False, True])
def test_revocation_always_overrides_explicit_pins(
    endorsed,
    witnesses,
    ring,
    threshold,
    revoked,
    strict,
):
    for index in revoked:
        ring.revoke_key(witnesses[index][1], reason="retired", timestamp=1)
    report = verify_quorum(
        endorsed,
        threshold=threshold,
        keyring=ring,
        public_keys=[p for _, p in witnesses[:4]],
        fail_on_revoked_cosigner=strict,
    )
    assert report["verification_passed"] == (
        4 - len(revoked) >= threshold and not (strict and revoked)
    )
    assert report["trusted_signer_count"] == 4 - len(revoked)
    assert report["revoked_key_ids"] == sorted(key_id(witnesses[i][1]) for i in revoked)


def test_cosign_preserves_original_fields_and_independent_pae(endorsed, witnesses):
    original = copy.deepcopy(endorsed)
    original["extra"] = {"operator-note": ["preserved"]}
    original["signatures"][0]["extra"] = "preserved"
    before = copy.deepcopy(original)
    result = cosign_intoto(
        original, witnesses[4][0], public_keys=[p for _, p in witnesses[:4]]
    )
    assert original == before
    assert result["payload"] == original["payload"]
    assert result["payloadType"] == original["payloadType"]
    assert result["signatures"][:-1] == original["signatures"]
    assert result["extra"] == original["extra"]
    payload = base64.b64decode(result["payload"])
    message = b"DSSEv1 28 application/vnd.in-toto+json " + str(len(payload)).encode()
    message += b" " + payload
    for private, public in witnesses:
        del private
        signature = next(
            s for s in result["signatures"] if s["keyid"] == key_id(public)
        )
        serialization.load_pem_public_key(public).verify(
            base64.b64decode(signature["sig"]), message
        )
        assert verify_intoto(result, public_key=public)["verification_passed"]


@pytest.mark.parametrize("order", list(itertools.permutations(range(4))))
def test_verdict_and_all_renderers_ignore_signature_and_pin_order(
    endorsed, witnesses, order
):
    pins = [p for _, p in witnesses[:4]]
    expected = verify_quorum(endorsed, threshold=3, public_keys=pins)
    shuffled = {**endorsed, "signatures": [endorsed["signatures"][i] for i in order]}
    actual = verify_quorum(shuffled, threshold=3, public_keys=[pins[i] for i in order])
    assert actual == expected
    for renderer in (render_quorum_json, render_quorum_markdown, render_quorum_sarif):
        assert renderer(actual) == renderer(expected)


@pytest.mark.parametrize("owners", [None, ["one"] * 4, ["one", "one", "two", "three"]])
@pytest.mark.parametrize("threshold", [1, 2, 3, 4])
def test_owner_threshold_requires_known_independent_owners(
    endorsed, witnesses, owners, threshold
):
    metadata = (
        {}
        if owners is None
        else {
            key_id(public): {"owner": owners[i]}
            for i, (_, public) in enumerate(witnesses[:4])
        }
    )
    report = verify_quorum(
        endorsed,
        threshold=threshold,
        public_keys=[p for _, p in witnesses[:4]],
        distinct_owners=True,
        signer_metadata=metadata,
    )
    assert report["verification_passed"] == (
        owners is not None and len(set(owners)) >= threshold
    )


def test_roles_are_operator_metadata_and_only_verified_endorsers_cover_roles(
    endorsed, witnesses
):
    metadata = {
        key_id(witnesses[0][1]): {"owner": "publisher", "roles": ["build"]},
        key_id(witnesses[1][1]): {"owner": "reviewer", "roles": ["review", "release"]},
    }
    report = verify_quorum(
        endorsed,
        threshold=2,
        public_keys=[p for _, p in witnesses[:2]],
        required_roles=["review", "build"],
        signer_metadata=metadata,
        distinct_owners=True,
    )
    assert report["verification_passed"]
    missing = verify_quorum(
        endorsed,
        public_keys=[witnesses[0][1]],
        required_roles=["review"],
        signer_metadata=metadata,
    )
    assert missing["missing_roles"] == ["review"] and not missing["verification_passed"]


def test_keyring_owner_cannot_be_overridden_and_unknown_pins_can_extend_trust(
    endorsed, witnesses, ring
):
    metadata = {key_id(witnesses[0][1]): {"owner": "spoofed"}}
    assert not verify_quorum(endorsed, keyring=ring, signer_metadata=metadata)[
        "verification_passed"
    ]
    small = Keyring.from_json(
        json.dumps({"schema_version": 1, "keys": [ring.keys[0].to_dict()]}).encode()
    )
    assert verify_quorum(
        endorsed, keyring=small, public_keys=[p for _, p in witnesses[:4]], threshold=4
    )["verification_passed"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("payloadType", "changed"),
        ("payload", "%%%%"),
        ("payload", ""),
        ("payload", base64.b64encode(b"{}").decode()),
        ("signatures", []),
        ("signatures", None),
        ("signatures", [None]),
        ("signatures", [{"keyid": "a" * 16, "sig": ""}]),
    ],
)
def test_malformed_or_tampered_envelopes_cannot_be_cosigned(
    endorsed, witnesses, field, value
):
    changed = {**endorsed, field: value}
    assert not verify_quorum(changed, public_keys=[p for _, p in witnesses])[
        "verification_passed"
    ]
    with pytest.raises(ValueError):
        cosign_intoto(
            changed, witnesses[4][0], public_keys=[p for _, p in witnesses[:4]]
        )


def test_duplicate_keyids_and_relabeling_do_not_inflate_threshold(endorsed, witnesses):
    pins = [p for _, p in witnesses]
    duplicate = copy.deepcopy(endorsed)
    duplicate["signatures"].append(copy.deepcopy(duplicate["signatures"][0]))
    assert not verify_quorum(duplicate, public_keys=pins)["verification_passed"]
    relabeled = copy.deepcopy(endorsed)
    relabeled["signatures"][0]["keyid"] = key_id(witnesses[4][1])
    assert verify_quorum(relabeled, public_keys=pins)["trusted_signer_count"] == 3
    with pytest.raises(ValueError, match="duplicate"):
        cosign_intoto(endorsed, witnesses[0][0], public_keys=pins)
    with pytest.raises(ValueError, match="prior endorsements"):
        cosign_intoto(relabeled, witnesses[0][0], public_keys=pins)


def test_invalid_extra_signature_does_not_count_but_quorum_can_still_pass(
    endorsed, witnesses
):
    changed = copy.deepcopy(endorsed)
    changed["signatures"][0]["sig"] = base64.b64encode(b"x" * 64).decode()
    report = verify_quorum(changed, threshold=3, public_keys=[p for _, p in witnesses])
    assert report["verification_passed"] and report["trusted_signer_count"] == 3
    with pytest.raises(ValueError):
        cosign_intoto(changed, witnesses[4][0], public_keys=[p for _, p in witnesses])


def test_revoked_hint_without_valid_signature_cannot_forge_tainted_endorsement(
    endorsed, witnesses, ring
):
    ring.revoke_key(witnesses[0][1], reason="revoked", timestamp=1)
    changed = copy.deepcopy(endorsed)
    target = next(
        s for s in changed["signatures"] if s["keyid"] == key_id(witnesses[0][1])
    )
    target["sig"] = base64.b64encode(b"z" * 64).decode()
    report = verify_quorum(
        changed, threshold=3, keyring=ring, fail_on_revoked_cosigner=True
    )
    assert report["verification_passed"] and not report["revoked_key_ids"]


def test_revoked_witness_and_revoked_prior_endorsements_rejected(
    endorsed, witnesses, ring
):
    ring.add_key(witnesses[4][1], "new", "new-owner", created_at=0)
    ring.revoke_key(witnesses[4][1], reason="revoked", timestamp=1)
    with pytest.raises(ValueError, match="witness key is revoked"):
        cosign_intoto(endorsed, witnesses[4][0], keyring=ring)
    ring.revoke_key(witnesses[0][1], reason="revoked", timestamp=1)
    with pytest.raises(ValueError, match="prior endorsements"):
        cosign_intoto(endorsed, witnesses[4][0], keyring=ring)


def test_markdown_and_sarif_escape_untrusted_metadata(endorsed, witnesses):
    report = verify_quorum(
        endorsed,
        threshold=4,
        public_keys=[witnesses[0][1]],
        signer_metadata={key_id(witnesses[0][1]): {"owner": "<script>|[x]\nowner"}},
    )
    markdown = render_quorum_markdown(report)
    assert "<script>" not in markdown and "&lt;script&gt;" in markdown
    sarif = json.loads(render_quorum_sarif(report))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]


@pytest.mark.parametrize("format", ["json", "markdown", "sarif"])
def test_quorum_cli_formats_statuses_and_output_protection(
    tmp_path, witnesses, endorsed, capsys, format
):
    source = tmp_path / "envelope.json"
    source.write_text(json.dumps(endorsed), encoding="utf-8")
    pins = []
    for index, (_, public) in enumerate(witnesses[:4]):
        path = tmp_path / (str(index) + ".pub")
        path.write_bytes(public)
        pins.extend(["--public-key", str(path)])
    output = tmp_path / ("verdict." + format)
    command = [
        "attest",
        "verify-quorum",
        "--input",
        str(source),
        *pins,
        "--format",
        format,
        "--output",
        str(output),
    ]
    assert main([*command, "--threshold", "4"]) == 0
    assert capsys.readouterr().out == output.read_text(encoding="utf-8")
    assert main([*command, "--threshold", "5"]) == 1
    capsys.readouterr()
    assert main([*command[:-2], "--output", str(source)]) == 2
    assert "overwrite" in capsys.readouterr().err


def test_cosign_cli_and_policy_file(tmp_path, witnesses, endorsed, capsys):
    source, output = tmp_path / "source.json", tmp_path / "cosigned.json"
    source.write_text(json.dumps(endorsed), encoding="utf-8")
    ring = Keyring.init_keyring(tmp_path / "keyring.json")
    for i, (_, public) in enumerate(witnesses):
        ring.add_key(public, "witness", str(i), created_at=0)
    private = tmp_path / "witness.key"
    private.write_bytes(witnesses[4][0])
    assert (
        main(
            [
                "attest",
                "cosign",
                "--input",
                str(source),
                "--output",
                str(output),
                "--signing-key",
                str(private),
                "--keyring",
                str(ring.path),
            ]
        )
        == 0
    )
    assert len(json.loads(capsys.readouterr().out)["signatures"]) == 5
    policy = tmp_path / "quorum-policy.json"
    policy.write_text(
        json.dumps({"threshold": 5, "distinct_owners": True}), encoding="utf-8"
    )
    assert (
        main(
            [
                "attest",
                "verify-quorum",
                "--input",
                str(output),
                "--policy",
                str(policy),
                "--keyring",
                str(ring.path),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["distinct_owner_count"] == 5
