"""Deterministic operational findings and authenticated offline proof coverage."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest

from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json
from aegismark.trust import Keyring, TransparencyLog, key_id
from aegismark.trust_audit import (
    audit_trust,
    render_trust_audit_html,
    render_trust_audit_json,
    render_trust_audit_markdown,
    render_trust_audit_sarif,
    trust_audit_exit_code,
    validate_audit_policy,
)


def rules(report):
    return {row["rule_id"] for row in report["findings"]}


def test_clean_hygiene_independent_owners_and_no_private_claims(
    governance_release, tmp_path
):
    release = governance_release
    log = TransparencyLog(tmp_path / "coverage.jsonl")
    log.append(
        artifact_path="release",
        modality="repository",
        receipt_sha256="a" * 64,
        owner="Publisher",
        asset_id="release",
        key_id=key_id(release["pairs"][0][1]),
        timestamp=0,
    )
    report = audit_trust(
        release["ring"],
        receipts=[release["dsse"]],
        redacted_proofs=[release["proof"]],
        checkpoints=[
            log.checkpoint(signing_key=release["pairs"][0][0], timestamp=0).to_dict()
        ],
        inclusion_proofs=[log.prove_inclusion(0)],
        at_time=100,
    )
    assert report["audit_passed"] and not report["findings"]
    assert len(report["evidence"]) == 4
    assert "never disclose this" not in render_trust_audit_json(report)
    assert report["evidence_scope"].endswith("artifact bytes not re-read")


@pytest.mark.parametrize("fail_on", ["none", "note", "warning", "error"])
@pytest.mark.parametrize("severity", ["note", "warning", "error"])
def test_severity_gates_are_ordered_and_none_disables(fail_on, severity):
    report = {"findings": [{"severity": severity}]}
    expected = fail_on != "none" and ["note", "warning", "error"].index(severity) >= [
        "note",
        "warning",
        "error",
    ].index(fail_on)
    assert trust_audit_exit_code(report, fail_on) == int(expected)


@pytest.mark.parametrize(
    "epoch,expired",
    [(0, False), (99, False), (100, True), (101, True), (2**32 - 1, True)],
)
def test_expiry_boundary_uses_explicit_epoch(governance_release, epoch, expired):
    report = audit_trust(
        governance_release["ring"], policy={"max_key_age_seconds": 100}, at_time=epoch
    )
    assert ("trust.expired_key_window" in rules(report)) == expired


def test_adjacent_rotation_windows_do_not_overlap(governance_release):
    release = governance_release
    # Build a separate same-label chain without an unrelated preexisting key.
    fresh = Keyring.init_keyring(release["source"].parent / "rotations.json")
    fresh.add_key(release["pairs"][0][1], "signer", "Owner", created_at=0)
    fresh.rotate_key(release["pairs"][0][1], release["pairs"][1][1], timestamp=100)
    assert "trust.overlapping_key_windows" not in rules(audit_trust(fresh, at_time=101))


def test_overlap_future_key_and_revoked_reference_are_reported(governance_release):
    release = governance_release
    raw = copy.deepcopy(release["ring"].to_dict())
    raw["keys"][0]["owner"] = raw["keys"][1]["owner"] = "same"
    raw["keys"][2]["created_at"] = 100
    ring = Keyring.from_json(canonical_json(raw))
    report = audit_trust(ring, at_time=0)
    assert {"trust.overlapping_key_windows", "trust.future_key_window"} <= rules(report)
    release["ring"].revoke_key(release["pairs"][1][1], "retired", timestamp=1)
    report = audit_trust(
        release["ring"],
        receipts=[release["dsse"]],
        redacted_proofs=[release["proof"]],
        public_keys=[p for _, p in release["pairs"]],
        at_time=2,
    )
    assert {"trust.revoked_reference", "trust.invalid_evidence"} <= rules(report)
    assert not report["audit_passed"]


def test_unknown_dsse_signer_and_single_owner_concentration(governance_release):
    release = governance_release
    raw = release["ring"].to_dict()
    for record in raw["keys"]:
        record["owner"] = "one owner"
    ring = Keyring.from_json(canonical_json(raw))
    report = audit_trust(ring, receipts=[release["dsse"]])
    assert "trust.quorum_owner_concentration" in rules(report)
    raw["keys"] = raw["keys"][:1]
    report = audit_trust(
        Keyring.from_json(canonical_json(raw)), receipts=[release["dsse"]]
    )
    assert "trust.unpinned_signer" in rules(report)


def test_signed_checkpoint_inclusion_and_successive_consistency(
    governance_release, tmp_path
):
    release = governance_release
    log = TransparencyLog(tmp_path / "log.jsonl")
    anchors, inclusions = [], []
    for number in range(2):
        log.append(
            artifact_path=f"release-{number}",
            modality="repository",
            receipt_sha256="a" * 64,
            owner="Owner",
            asset_id="release",
            key_id=key_id(release["pairs"][0][1]),
            timestamp=number,
        )
        anchors.append(
            log.checkpoint(
                signing_key=release["pairs"][0][0], timestamp=number
            ).to_dict()
        )
        inclusions.append(log.prove_inclusion(number))
    report = audit_trust(release["ring"], checkpoints=anchors, at_time=2)
    assert {"trust.missing_inclusion", "trust.missing_consistency"} <= rules(report)
    report = audit_trust(
        release["ring"],
        checkpoints=anchors,
        inclusion_proofs=inclusions,
        consistency_proofs=[log.prove_consistency(1)],
        at_time=2,
    )
    assert report["audit_passed"], report
    assert len(report["evidence"]) == 5
    bad = copy.deepcopy(inclusions[1])
    bad["merkle_root"] = "f" * 64
    assert "trust.invalid_evidence" in rules(
        audit_trust(release["ring"], checkpoints=anchors, inclusion_proofs=[bad])
    )


def test_external_checkpoint_pin_is_valid_with_an_empty_keyring(
    governance_release, tmp_path
):
    release = governance_release
    ring = Keyring.init_keyring(tmp_path / "empty.json")
    log = TransparencyLog(tmp_path / "pinned-log.jsonl")
    log.append(
        artifact_path="release",
        modality="repository",
        receipt_sha256="a" * 64,
        owner="Owner",
        asset_id="release",
        key_id=key_id(release["pairs"][0][1]),
        timestamp=0,
    )
    checkpoint = log.checkpoint(signing_key=release["pairs"][0][0], timestamp=0)
    report = audit_trust(
        ring,
        checkpoints=[checkpoint.to_dict()],
        inclusion_proofs=[log.prove_inclusion(0)],
        public_keys=[release["pairs"][0][1]],
        fail_on="error",
    )
    assert report["audit_passed"] and report["summary"]["error"] == 0


def test_capsule_dormant_revoked_policy_key_is_not_a_receipt_reference(
    governance_release, tmp_path
):
    from aegismark.capsule import pack_capsule
    from aegismark.stream import sign_stream

    release = governance_release
    release["ring"].revoke_key(release["pairs"][2][1], "unused", timestamp=1)
    directory = tmp_path / "capsule-input"
    directory.mkdir()
    artifact = directory / "model.bin"
    artifact.write_bytes(b"original model fixture")
    sign_stream(artifact, signing_key=release["pairs"][0][0], timestamp=0)
    capsule = tmp_path / "release.aegismark-capsule.zip"
    pack_capsule(
        directory,
        capsule,
        signing_key=release["pairs"][0][0],
        keyring=release["ring"],
        timestamp=0,
    )
    report = audit_trust(
        release["ring"], capsules=[capsule], at_time=2, fail_on="error"
    )
    assert report["audit_passed"], report
    assert "trust.revoked_reference" not in rules(report)


def test_input_order_does_not_change_report_and_inputs_unchanged(governance_release):
    release = governance_release
    invalid = {"algorithm": "HMAC-SHA256", "statement": {"profile": "legacy"}}
    before = copy.deepcopy(invalid)
    first = audit_trust(release["ring"], receipts=[release["dsse"], invalid])
    second = audit_trust(release["ring"], receipts=[invalid, release["dsse"]])
    assert render_trust_audit_json(first) == render_trust_audit_json(second)
    assert invalid == before
    assert "trust.legacy_profile" in rules(first)


@pytest.mark.parametrize(
    "value", [None, True, False, 0, -1, 1.5, "", " ", "\t", "\u2003", [], {}]
)
@pytest.mark.parametrize(
    "field",
    [
        "max_key_age_seconds",
        "minimum_quorum",
        "require_distinct_owners",
        "require_inclusion",
        "require_consistency",
        "profile",
    ],
)
def test_policy_rejects_wrong_types_and_invalid_values(field, value):
    valid = (field.startswith("require_") and type(value) is bool) or (
        field in {"max_key_age_seconds", "minimum_quorum"}
        and type(value) is int
        and value > 0
    )
    if valid:
        validate_audit_policy({field: value})
    else:
        with pytest.raises((ValueError, TypeError)):
            validate_audit_policy({field: value})


@pytest.mark.parametrize(
    "field",
    [
        "receipts",
        "checkpoints",
        "inclusion_proofs",
        "consistency_proofs",
        "redacted_proofs",
        "capsules",
        "public_keys",
    ],
)
@pytest.mark.parametrize("value", ["input.json", b"input", {}, None, 1, True])
def test_evidence_sequences_are_not_accidentally_iterated(
    governance_release, field, value
):
    with pytest.raises(ValueError, match="sequences"):
        audit_trust(governance_release["ring"], **{field: value})


@pytest.mark.parametrize(
    "renderer",
    [
        render_trust_audit_json,
        render_trust_audit_markdown,
        render_trust_audit_sarif,
        render_trust_audit_html,
    ],
)
def test_rendering_is_deterministic_and_sarif_conformant(governance_release, renderer):
    report = audit_trust(
        governance_release["ring"],
        receipts=[{"profile": "legacy", "owner": "</pre><script>alert(1)</script>```"}],
    )
    rendered = renderer(report)
    assert rendered == renderer(report)
    if renderer is render_trust_audit_html:
        assert "<script" not in rendered and "Content-Security-Policy" in rendered
    if renderer is render_trust_audit_sarif:
        schema = json.loads(
            (Path(__file__).parent / "fixtures/sarif-schema-2.1.0.json").read_bytes()
        )
        jsonschema.Draft7Validator(schema).validate(json.loads(rendered))


@pytest.mark.parametrize("format", ["json", "markdown", "sarif", "html"])
@pytest.mark.parametrize("gate", ["none", "warning", "error"])
def test_cli_reports_and_configurable_exit_codes(
    governance_release, tmp_path, capsys, format, gate
):
    release = governance_release
    destination = tmp_path / "audit.report"
    result = main(
        [
            "trust",
            "audit",
            "--keyring",
            str(release["ring"].path),
            "--receipt",
            str(release["source"] / "witnesses.json"),
            "--at-time",
            str(2**32 - 1),
            "--fail-on",
            gate,
            "--format",
            format,
            "--output",
            str(destination),
        ]
    )
    assert result == (0 if gate == "none" else 1)
    assert destination.read_text(encoding="utf-8") == capsys.readouterr().out


def test_cli_never_overwrites_keyring(governance_release, capsys):
    path = governance_release["ring"].path
    before = path.read_bytes()
    assert main(["trust", "audit", "--keyring", str(path), "--output", str(path)]) == 2
    assert path.read_bytes() == before
    assert "output" in capsys.readouterr().err
