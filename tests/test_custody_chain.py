"""Custody correctness, independent signature checks and policy boundaries."""

from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization

from aegismark._custody_format import private_key, sha256, sign
from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.custody_chain import (
    HASH_DOMAIN,
    ROLES,
    SIGN_DOMAIN,
    build_custody_chain,
    render_chain_html,
    render_chain_json,
    render_chain_markdown,
    render_chain_sarif,
    verify_custody_chain,
)
from aegismark.trust import Keyring


@pytest.fixture
def custody():
    private, public, _ = generate_ed25519_keypair()
    hashes = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(7)]
    stages = [
        {
            "stage_role": roles[0],
            "input_digests": [hashes[i]],
            "output_digests": [hashes[i + 1]],
        }
        for i, roles in enumerate(ROLES)
    ]
    ledger = build_custody_chain(stages, private, chain_id="release-001", timestamp=10)
    return private, public, stages, ledger


def resign(ledger, private):
    previous = "0" * 64
    for stage in ledger["stages"]:
        stage["prev_stage_digest"] = previous
        body = {
            k: v
            for k, v in stage.items()
            if k not in {"signature_b64", "signer_key_id", "public_key_pem"}
        }
        stage.update(sign(body, private_key(private), SIGN_DOMAIN))
        previous = sha256(stage, HASH_DOMAIN)
    ledger["head_digest"] = previous
    return ledger


def test_independent_protocol_signature_and_domain(custody):
    private, public, stages, ledger = custody
    assert (
        build_custody_chain(stages, private, chain_id="release-001", timestamp=10)
        == ledger
    )
    previous = "0" * 64
    for stage in ledger["stages"]:
        assert stage["prev_stage_digest"] == previous
        body = {k: v for k, v in stage.items() if k != "signature_b64"}
        serialization.load_pem_public_key(public).verify(
            base64.b64decode(stage["signature_b64"]),
            b"AegisMark/custody-stage/sign/v1\0" + canonical_json(body),
        )
        previous = hashlib.sha256(
            b"AegisMark/custody-stage/hash/v1\0" + canonical_json(stage)
        ).hexdigest()
    assert previous == ledger["head_digest"]
    assert verify_custody_chain(
        ledger,
        public_keys=[public],
        expected_head_digest=previous,
        expected_chain_id="release-001",
    )["verification_passed"]
    assert not verify_custody_chain(ledger)["verification_passed"]
    assert not verify_custody_chain(
        ledger, public_keys=[public], expected_head_digest="f" * 64
    )["verification_passed"]
    assert not verify_custody_chain(
        ledger, public_keys=[public], expected_chain_id="other"
    )["verification_passed"]


@pytest.mark.parametrize("index", range(6))
@pytest.mark.parametrize(
    "field,value",
    [
        ("chain_id", "other"),
        ("sequence", 100),
        ("stage_role", "other"),
        ("timestamp", 11),
        ("prev_stage_digest", "f" * 64),
        ("input_digests", ["f" * 64]),
        ("output_digests", ["f" * 64]),
        ("signer_key_id", "f" * 16),
        ("signature_b64", "A" * 86 + "=="),
        ("schema_version", True),
        ("public_key_pem", "malformed"),
    ],
)
def test_every_signed_field_tamper_rejects(custody, index, field, value):
    _, public, _, original = custody
    ledger = copy.deepcopy(original)
    ledger["stages"][index][field] = value
    assert not verify_custody_chain(ledger, public_keys=[public])["verification_passed"]


@pytest.mark.parametrize("index", range(6))
@pytest.mark.parametrize(
    "field,value",
    [
        ("sequence", True),
        ("sequence", -1),
        ("sequence", 1.0),
        ("timestamp", True),
        ("timestamp", -1),
        ("timestamp", 2**32),
        ("stage_role", "wrong"),
        ("input_digests", []),
        ("output_digests", ["F" * 64]),
        ("input_digests", ["f" * 64, "f" * 64]),
    ],
)
def test_resigned_invalid_semantics_reject(custody, index, field, value):
    private, public, _, ledger = custody
    ledger["stages"][index][field] = value
    resign(ledger, private)
    assert not verify_custody_chain(ledger, public_keys=[public])["verification_passed"]


@pytest.mark.parametrize(
    "operation",
    [
        "truncate",
        "duplicate",
        "swap",
        "drop-output",
        "reverse-time",
        "cross-chain",
        "extra-field",
    ],
)
def test_signed_order_forks_and_continuity(custody, operation):
    private, public, _, ledger = custody
    if operation == "truncate":
        ledger["stages"].pop()
    elif operation == "duplicate":
        ledger["stages"][2] = copy.deepcopy(ledger["stages"][1])
    elif operation == "swap":
        ledger["stages"][1], ledger["stages"][2] = (
            ledger["stages"][2],
            ledger["stages"][1],
        )
    elif operation == "drop-output":
        ledger["stages"][2]["input_digests"] = ["f" * 64]
    elif operation == "reverse-time":
        ledger["stages"][2]["timestamp"] = 9
    elif operation == "cross-chain":
        ledger["stages"][2]["chain_id"] = "other"
    else:
        ledger["stages"][2]["unknown"] = "signed"
    resign(ledger, private)
    assert not verify_custody_chain(ledger, public_keys=[public])["verification_passed"]


def test_additional_inputs_and_branched_outputs(custody):
    private, public, stages, _ = custody
    stages[0]["output_digests"] = sorted([*stages[0]["output_digests"], "f" * 64])
    with pytest.raises(ValueError, match="continuity"):
        build_custody_chain(stages, private, chain_id="many", timestamp=10)
    stages[1]["input_digests"] = sorted([*stages[1]["input_digests"], "f" * 64])
    stages[1]["stage_role"] = "model-weights"
    result = build_custody_chain(stages, private, chain_id="many", timestamp=10)
    assert verify_custody_chain(result, public_keys=[public])["verification_passed"]


@pytest.mark.parametrize(
    "when,allowed", [(0, False), (1, True), (9, True), (10, False), (11, False)]
)
def test_rotation_window_and_revocation_over_pins(custody, tmp_path, when, allowed):
    private, public, stages, _ = custody
    _, successor, _ = generate_ed25519_keypair()
    ring = Keyring.init_keyring(tmp_path / "ring.json")
    ring.add_key(public, "build", "publisher", created_at=1)
    ring.rotate_key(public, successor, timestamp=10)
    ledger = build_custody_chain(stages, private, chain_id="rotation", timestamp=when)
    assert (
        verify_custody_chain(ledger, public_keys=[public], keyring=ring)[
            "verification_passed"
        ]
        is allowed
    )
    ring.revoke_key(public, "compromised", timestamp=11)
    assert not verify_custody_chain(ledger, public_keys=[public], keyring=ring)[
        "verification_passed"
    ]
    with pytest.raises(ValueError, match="revoked"):
        build_custody_chain(
            stages, private, chain_id="rotation", timestamp=when, keyring=ring
        )


def test_multi_signer_handover(custody, tmp_path):
    private, public, stages, _ = custody
    successor_private, successor, _ = generate_ed25519_keypair()
    ring = Keyring.init_keyring(tmp_path / "ring.json")
    ring.add_key(public, "build", "publisher", created_at=0)
    ring.rotate_key(public, successor, timestamp=10)
    for index, stage in enumerate(stages):
        stage["timestamp"] = 9 if index < 2 else 10
    ledger = build_custody_chain(
        stages,
        private,
        chain_id="handover",
        signing_keys={r[0]: successor_private for r in ROLES[2:]},
        keyring=ring,
    )
    assert verify_custody_chain(ledger, keyring=ring)["verification_passed"]
    ring.revoke_key(successor, "retired", timestamp=11)
    assert not verify_custody_chain(
        ledger, keyring=ring, public_keys=[public, successor]
    )["verification_passed"]


@pytest.mark.parametrize("format", ["json", "markdown", "sarif", "html"])
def test_chain_cli_outputs_and_input_protection(custody, tmp_path, capsys, format):
    private, public, stages, _ = custody
    source, ledger, key, pin = [
        tmp_path / name
        for name in ("stages.json", "custody.json", "private.key", "public.pub")
    ]
    source.write_text(json.dumps(stages), encoding="utf-8")
    key.write_bytes(private)
    pin.write_bytes(public)
    build = [
        "chain",
        "build",
        "--input",
        str(source),
        "--chain-id",
        "cli",
        "--signing-key",
        str(key),
        "--output",
        str(ledger),
    ]
    assert main(build) == 0
    assert json.loads(capsys.readouterr().out) == json.loads(ledger.read_bytes())
    output = tmp_path / ("report." + format)
    verify = [
        "chain",
        "verify",
        "--input",
        str(ledger),
        "--public-key",
        str(pin),
        "--format",
        format,
        "--output",
        str(output),
    ]
    assert main(verify) == 0
    assert capsys.readouterr().out == output.read_text(encoding="utf-8")
    original = ledger.read_bytes()
    assert main([*verify[:-1], str(ledger)]) == 2
    assert ledger.read_bytes() == original
    capsys.readouterr()
    assert main(["chain", "verify", "--input", str(ledger)]) == 1
    capsys.readouterr()
    source.write_bytes(b'{"stages":[],"stages":[]}')
    assert main(build) == 2


def test_inert_renderers(custody):
    _, public, _, ledger = custody
    report = verify_custody_chain(ledger, public_keys=[public])
    report["reason"] = '</pre><script>alert("x")</script>```<img src=x>'
    html = render_chain_html(report)
    assert (
        "<script" not in html
        and "<img" not in html
        and "Content-Security-Policy" in html
    )
    assert "&lt;script&gt;" in html
    markdown = render_chain_markdown(report)
    assert markdown.count("```") == 2 and "<script" not in markdown
    assert json.loads(render_chain_json(report)) == report
    assert json.loads(render_chain_sarif(report))["version"] == "2.1.0"


def test_real_evidence_bytes_chain(governance_release, tmp_path):
    from aegismark.airgap_bundle import pack_airgap_bundle, verify_airgap_bundle
    from aegismark.dataset import sign_dataset
    from aegismark.quorum import verify_quorum
    from aegismark.stream import sign_stream

    release = governance_release
    private, public = release["pairs"][0]
    dataset = tmp_path / "data.jsonl"
    dataset.write_bytes(b'{"value":1}\n')
    # Native reports are retained separately; custody digests bind their bytes.
    data_report = sign_dataset(dataset, signing_key=private, timestamp=0)
    model = tmp_path / "model.bin"
    model.write_bytes(b"original synthetic model fixture")
    stream = sign_stream(model, signing_key=private, timestamp=0)
    quorum = verify_quorum(release["dsse"], keyring=release["ring"], threshold=2)
    assert quorum["verification_passed"]
    pack_airgap_bundle(
        release["source"],
        release["output"],
        signing_key=private,
        keyring=release["ring"],
    )
    assert verify_airgap_bundle(release["output"], keyring=release["ring"])[
        "verification_passed"
    ]
    evidence = [
        canonical_json(data_report),
        canonical_json(stream),
        (release["source"] / "manual.pdf").read_bytes(),
        (release["source"] / "sbom.json").read_bytes(),
        canonical_json(quorum),
        release["output"].read_bytes(),
    ]
    hashes = [
        hashlib.sha256(b"dataset source").hexdigest(),
        *[hashlib.sha256(raw).hexdigest() for raw in evidence],
    ]
    stages = [
        {
            "stage_role": role[0],
            "input_digests": [hashes[i]],
            "output_digests": [hashes[i + 1]],
        }
        for i, role in enumerate(ROLES)
    ]
    ledger = build_custody_chain(stages, private, chain_id="native-release")
    assert verify_custody_chain(ledger, public_keys=[public], keyring=release["ring"])[
        "verification_passed"
    ]
