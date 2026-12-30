"""Rotation blast radius over native signatures, thresholds and offline bundles."""

from __future__ import annotations

import copy
import json

import pytest

from aegismark.airgap_bundle import pack_airgap_bundle
from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.crypto.statements import sign_statement
from aegismark.custody_chain import ROLES, build_custody_chain
from aegismark.trust import Keyring, key_id
from aegismark.trust.transparency import TransparencyLog
from aegismark.trust_rotation_sim import (
    render_rotation_html,
    render_rotation_json,
    render_rotation_markdown,
    render_rotation_sarif,
    rotation_exit_code,
    simulate_rotation,
)


@pytest.fixture
def corpus(governance_release, tmp_path):
    fixture = governance_release
    private, public = fixture["pairs"][0]
    ring = fixture["ring"]
    receipt = sign_statement(
        {"kind": "stream", "timestamp": 0}, "stream", signing_key=private
    )
    (tmp_path / "log.jsonl").write_bytes(b"")
    checkpoint = (
        TransparencyLog(tmp_path / "log.jsonl")
        .checkpoint(signing_key=private, timestamp=0)
        .to_dict()
    )
    ledger = build_custody_chain(
        [
            {
                "stage_role": r[0],
                "input_digests": ["a" * 64],
                "output_digests": ["a" * 64],
            }
            for r in ROLES
        ],
        private,
        chain_id="fixture",
    )
    pack_airgap_bundle(
        fixture["source"], fixture["output"], signing_key=private, keyring=ring
    )
    entries = [
        {"artifact_id": "receipt", "kind": "receipt", "document": receipt},
        {"artifact_id": "checkpoint", "kind": "checkpoint", "document": checkpoint},
        {
            "artifact_id": "quorum",
            "kind": "quorum",
            "document": fixture["dsse"],
            "quorum_policy": {"threshold": 2, "distinct_owners": True},
        },
        {"artifact_id": "custody", "kind": "custody-chain", "document": ledger},
        {
            "artifact_id": "bundle",
            "kind": "airgap-bundle",
            "path": str(fixture["output"]),
        },
    ]
    return fixture, entries


def candidate(fixture, tmp_path):
    path = tmp_path / "candidate.json"
    path.write_bytes(canonical_json(fixture["ring"].to_dict()))
    return Keyring(path)


def test_native_corpus_unaffected_reproducible_and_read_only(corpus, tmp_path):
    fixture, entries = corpus
    after = candidate(fixture, tmp_path)
    snapshots = (
        fixture["ring"].path.read_bytes(),
        after.path.read_bytes(),
        copy.deepcopy(entries),
    )
    result = simulate_rotation(fixture["ring"], after, entries)
    assert result["summary"]["unaffected"] == 5
    assert result["candidate_all_valid"]
    assert result == simulate_rotation(fixture["ring"], after, list(reversed(entries)))
    assert snapshots == (
        fixture["ring"].path.read_bytes(),
        after.path.read_bytes(),
        entries,
    )


@pytest.mark.parametrize("number", [0, 1, 2])
def test_revocation_blast_radius_and_pins(corpus, tmp_path, number):
    fixture, entries = corpus
    after = candidate(fixture, tmp_path)
    after.revoke_key(fixture["pairs"][number][1], "withdrawal", timestamp=1)
    result = simulate_rotation(
        fixture["ring"], after, entries, public_keys=[p for _, p in fixture["pairs"]]
    )
    rows = {r["artifact_id"]: r for r in result["artifacts"]}
    if number < 2:
        assert rows["quorum"]["classification"] == "quorum_below_threshold"
        assert rows["bundle"]["classification"] == "quorum_below_threshold"
        assert not rows["bundle"]["candidate_verification_passed"]
        assert rotation_exit_code(result, True) == 1
    else:
        assert result["summary"]["unaffected"] == 5
        assert rotation_exit_code(result, True) == 0
    if number == 0:
        assert rows["receipt"]["classification"] == "invalidated_by_revocation"
        assert rows["custody"]["classification"] == "invalidated_by_revocation"
        assert rows["checkpoint"]["classification"] == "invalidated_by_revocation"
    assert rotation_exit_code(result) == 0


def test_rotation_retains_historical_validity_and_recommends_new_attestations(
    corpus, tmp_path
):
    fixture, entries = corpus
    after = candidate(fixture, tmp_path)
    after.rotate_key(
        fixture["pairs"][0][1], generate_ed25519_keypair()[1], timestamp=10
    )
    result = simulate_rotation(fixture["ring"], after, entries)
    assert result["summary"]["re_attestation_recommended"] == 5
    assert result["candidate_all_valid"]
    assert rotation_exit_code(result, True) == 0


@pytest.mark.parametrize(
    "at_time,loss", [(0, False), (9, False), (10, True), (11, True)]
)
def test_key_sunset_half_open_cutoff(corpus, tmp_path, at_time, loss):
    fixture, entries = corpus
    after = candidate(fixture, tmp_path)
    kid = key_id(fixture["pairs"][1][1])
    result = simulate_rotation(
        fixture["ring"], after, entries, sunsets={kid: 10}, at_time=at_time
    )
    rows = {r["artifact_id"]: r for r in result["artifacts"]}
    assert rows["quorum"]["quorum_loss"] is loss
    assert rows["quorum"]["classification"] == (
        "quorum_below_threshold" if loss else "re_attestation_recommended"
    )
    assert rows["receipt"]["classification"] == "unaffected"
    assert rows["bundle"]["candidate_verification_passed"] is not loss


@pytest.mark.parametrize("kind", ["receipt", "checkpoint", "quorum", "custody-chain"])
def test_bad_baseline_is_an_input_error_not_unaffected(corpus, tmp_path, kind):
    fixture, entries = corpus
    after = candidate(fixture, tmp_path)
    entry = copy.deepcopy(next(r for r in entries if r["kind"] == kind))
    if kind == "receipt":
        entry["document"]["signature_b64"] = "A" * 86 + "=="
    elif kind == "checkpoint":
        entry["document"]["merkle_root"] = "f" * 64
    elif kind == "quorum":
        entry["document"]["signatures"][0]["sig"] = "A" * 86 + "=="
    else:
        entry["document"]["head_digest"] = "f" * 64
    with pytest.raises(ValueError, match="invalid baseline"):
        simulate_rotation(fixture["ring"], after, [entry])


def test_candidate_cannot_delete_history_rewrite_identity_or_resurrect(
    corpus, tmp_path
):
    fixture, entries = corpus
    raw = fixture["ring"].to_dict()
    for field, value in [("owner", "other"), ("label", "other"), ("created_at", 1)]:
        altered = copy.deepcopy(raw)
        altered["keys"][0][field] = value
        with pytest.raises(ValueError, match="historical"):
            simulate_rotation(
                fixture["ring"], Keyring.from_json(canonical_json(altered)), entries
            )
    altered = {**raw, "keys": raw["keys"][1:]}
    with pytest.raises(ValueError, match="retain"):
        simulate_rotation(
            fixture["ring"], Keyring.from_json(canonical_json(altered)), entries
        )
    after = candidate(fixture, tmp_path)
    after.revoke_key(fixture["pairs"][2][1], "withdrawal", timestamp=1)
    with pytest.raises(ValueError, match="resurrect"):
        simulate_rotation(after, fixture["ring"], entries)


@pytest.mark.parametrize(
    "renderer",
    [
        render_rotation_json,
        render_rotation_markdown,
        render_rotation_sarif,
        render_rotation_html,
    ],
)
def test_reports_are_deterministic_and_inert(corpus, renderer):
    fixture, entries = corpus
    report = simulate_rotation(fixture["ring"], fixture["ring"], entries)
    report["evidence_scope"] = '</pre><script>alert("x")</script>`\n```'
    rendered = renderer(report)
    assert rendered == renderer(report)
    if renderer == render_rotation_html:
        assert "<script" not in rendered and "&lt;script&gt;" in rendered
    if renderer == render_rotation_sarif:
        assert json.loads(rendered)["version"] == "2.1.0"


def test_unchanged_historical_rotation_is_unaffected(corpus, tmp_path):
    fixture, entries = corpus
    after = candidate(fixture, tmp_path)
    after.rotate_key(
        fixture["pairs"][0][1], generate_ed25519_keypair()[1], timestamp=10
    )
    result = simulate_rotation(after, after, entries)
    assert result["summary"]["unaffected"] == len(entries)
    assert result["candidate_all_valid"]


def test_cli_ci_exit_and_relative_corpus_paths(corpus, tmp_path, capsys):
    fixture, entries = corpus
    after = candidate(fixture, tmp_path)
    after.revoke_key(fixture["pairs"][1][1], "withdrawal", timestamp=1)
    source = tmp_path / "corpus.json"
    dsse = tmp_path / "dsse.json"
    dsse.write_bytes(canonical_json(entries[2]["document"]))
    source.write_text(
        json.dumps([{**entries[2], "document": "dsse.json"}]), encoding="utf-8"
    )
    args = [
        "trust",
        "simulate-rotation",
        "--keyring",
        str(fixture["ring"].path),
        "--candidate-keyring",
        str(after.path),
        "--input",
        str(source),
    ]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["quorum_loss_count"] == 1
    assert main([*args, "--fail-on-quorum-loss"]) == 1
    capsys.readouterr()
    original = dsse.read_bytes()
    assert main([*args, "--output", str(dsse)]) == 2
    capsys.readouterr()
    assert dsse.read_bytes() == original


@pytest.mark.parametrize("value", [True, False, -1, 2**32, 1.5, "10", None, [], {}])
def test_invalid_evaluation_epochs(corpus, value):
    fixture, entries = corpus
    with pytest.raises(ValueError):
        simulate_rotation(fixture["ring"], fixture["ring"], entries, at_time=value)
