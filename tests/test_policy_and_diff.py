"""Policy and forensic snapshot decisions, trust evidence and export formats."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest

from aegismark.attest import export_intoto
from aegismark.audit_diff import diff_audits, render_diff_json, render_diff_markdown
from aegismark.cli import main
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.dataset import sign_dataset
from aegismark.policy import (
    check_policy,
    render_policy_json,
    render_policy_markdown,
    render_policy_sarif,
)
from aegismark.stream import sign_stream
from aegismark.trust import Keyring, key_id


def row(path="asset.pdf", status="verified", **details):
    return {
        "path": path,
        "status": status,
        "modality": "pdf",
        "inspection": {
            "algorithm": "Ed25519",
            "key_id": "signer",
            "key_trusted": True,
            "trust_state": "trusted-active",
            "confidence": 0.99,
            **details,
        },
    }


def snapshot(*rows):
    return {"schema_version": 1, "files": list(rows)}


@pytest.mark.parametrize(
    "rule,value",
    [
        ("require_all_verified", True),
        ("allowed_algorithms", ["Ed25519"]),
        ("required_key_ids", ["signer"]),
        ("forbidden_key_ids", ["other"]),
        ("allowed_modalities", ["pdf"]),
        ("max_unsigned_count", 0),
        ("max_tampered_count", 0),
        ("require_keyring_trust", True),
        ("min_watermark_confidence", 0.95),
    ],
)
def test_all_policy_rules_pass(rule, value):
    result = check_policy({rule: value}, snapshot(row()))
    assert result["policy_passed"] and result["violations"] == []


@pytest.mark.parametrize(
    "rule,value,artifact",
    [
        ("require_all_verified", True, row(status="unverified")),
        ("allowed_algorithms", ["HMAC-SHA256"], row()),
        ("required_key_ids", ["other"], row()),
        ("forbidden_key_ids", ["signer"], row()),
        ("allowed_modalities", ["dataset"], row()),
        ("max_unsigned_count", 0, row(status="unsigned")),
        ("max_tampered_count", 0, row(status="tampered")),
        ("require_keyring_trust", True, row(trust_state="pinned")),
        ("require_keyring_trust", True, row(key_trusted=False)),
        ("min_watermark_confidence", 1.0, row()),
    ],
)
def test_each_policy_violation_has_deterministic_rule_and_severity(
    rule, value, artifact
):
    result = check_policy({rule: value}, snapshot(artifact))
    assert not result["policy_passed"]
    assert result["violations"][0]["rule_id"] == rule
    assert result["violations"][0]["severity"] == "error"


@pytest.mark.parametrize(
    "value", [None, True, -0.1, 1.1, "0.99", float("nan"), float("inf")]
)
def test_invalid_or_absent_confidence_fails_closed(value):
    result = check_policy(
        {"min_watermark_confidence": 0.5}, snapshot(row(confidence=value))
    )
    assert not result["policy_passed"]


@pytest.mark.parametrize(
    "policy",
    [
        {},
        {"typo_rule": True},
        {"schema_version": True, "require_all_verified": True},
        {"require_all_verified": 1},
        {"require_keyring_trust": "true"},
        {"allowed_algorithms": "Ed25519"},
        {"required_key_ids": ["x", "x"]},
        {"forbidden_key_ids": [None]},
        {"allowed_modalities": [""]},
        {"max_unsigned_count": True},
        {"max_tampered_count": -1},
        {"min_watermark_confidence": float("nan")},
    ],
)
def test_bad_policy_configuration_is_an_input_error(policy):
    with pytest.raises(ValueError):
        check_policy(policy, snapshot(row()))


@pytest.mark.parametrize(
    "path", ("../a.pdf", "/a.pdf", "C:/a.pdf", "a\\b.pdf", "a//b.pdf", "./a.pdf")
)
def test_noncanonical_snapshot_paths_rejected(path):
    with pytest.raises(ValueError):
        check_policy({"require_all_verified": True}, snapshot(row(path=path)))
    with pytest.raises(ValueError):
        diff_audits(snapshot(), snapshot(row(path=path)))


def test_policy_recomputes_counts_and_orders_findings():
    evidence = snapshot(row("b.pdf", "unsigned"), row("a.pdf", "tampered"))
    evidence["summary"] = {"status_counts": {"unsigned": 0, "tampered": 0}}
    policy = {
        "require_all_verified": True,
        "max_unsigned_count": 0,
        "max_tampered_count": 0,
    }
    one = check_policy(policy, evidence)
    two = check_policy(
        dict(reversed(list(policy.items()))), snapshot(*reversed(evidence["files"]))
    )
    assert render_policy_json(one) == render_policy_json(two)
    assert one["status_counts"]["unsigned"] == 1
    assert one["status_counts"]["tampered"] == 1
    assert not check_policy({"require_all_verified": True}, snapshot())["policy_passed"]
    with pytest.raises(ValueError, match="duplicate"):
        check_policy(policy, snapshot(row(), row()))


@pytest.mark.parametrize("kind", ("dataset", "stream", "dsse"))
def test_sidecars_and_dsse_use_live_pin_and_keyring(tmp_path, kind):
    private, public, _ = generate_ed25519_keypair()
    keyring = Keyring.init_keyring(tmp_path / "trust.json")
    keyring.add_key(public, "fixture", "owner", created_at=0)
    artifact = tmp_path / ("corpus.jsonl" if kind == "dataset" else "model.bin")
    artifact.write_bytes(b'{"text":"fixture"}\n')
    signed = (sign_dataset if kind == "dataset" else sign_stream)(
        artifact, signing_key=private, timestamp=1
    )
    evidence = Path(signed["output"])
    if kind == "dsse":
        envelope = export_intoto(evidence, private)
        evidence = tmp_path / "attestation.json"
        evidence.write_text(json.dumps(envelope), encoding="utf-8")
    policy = {
        "require_all_verified": True,
        "allowed_algorithms": ["Ed25519"],
        "required_key_ids": [key_id(public)],
        "require_keyring_trust": True,
    }
    assert check_policy(policy, evidence, keyring=keyring)["policy_passed"]
    assert not check_policy(policy, evidence)["policy_passed"]
    keyring.revoke_key(public, "revoked", timestamp=2)
    revoked = check_policy(policy, evidence, keyring=keyring, public_key=public)
    assert not revoked["policy_passed"]
    assert revoked["status_counts"]["unverified"] == 1
    assert revoked["status_counts"]["tampered"] == 0


@pytest.mark.parametrize("kind", ("dataset", "stream"))
def test_sidecar_without_artifact_never_claims_content_verified(tmp_path, kind):
    source = tmp_path / ("data.jsonl" if kind == "dataset" else "model.bin")
    source.write_bytes(b'{"text":"fixture"}\n')
    sidecar = (sign_dataset if kind == "dataset" else sign_stream)(
        source, "key", timestamp=0
    )["output"]
    assert check_policy({"require_all_verified": True}, sidecar, secret="key")[
        "policy_passed"
    ]
    source.unlink()
    result = check_policy({"require_all_verified": True}, sidecar, secret="key")
    assert not result["policy_passed"] and result["status_counts"]["unverified"] == 1


def test_sarif_schema_and_markdown_escape():
    report = check_policy(
        {"require_all_verified": True}, snapshot(row("<img>|`x`[a].pdf", "unsigned"))
    )
    markdown = render_policy_markdown(report)
    assert "<img>" not in markdown and "&#124;" in markdown
    sarif = json.loads(render_policy_sarif(report))
    schema = json.loads(
        (Path(__file__).parent / "fixtures/sarif-schema-2.1.0.json").read_bytes()
    )
    jsonschema.Draft7Validator(schema).validate(sarif)
    uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert "%3Cimg%3E" in uri


@pytest.mark.parametrize(
    "change,category",
    [
        ({"status": "tampered"}, "newly_tampered"),
        ({"status": "unsigned"}, "newly_unsigned"),
        ({"inspection": {"key_trusted": False}}, "trust_downgraded"),
        (
            {"inspection": {"key_trusted": True, "trust_state": "trusted-rotated"}},
            "trust_downgraded",
        ),
        ({"inspection": {"key_id": "other"}}, "signer_changed"),
        ({"inspection": {}}, "signer_changed"),
    ],
)
def test_regressions_are_classified(change, category):
    original = row()
    current = {**copy.deepcopy(original), **change}
    report = diff_audits(snapshot(original), snapshot(current))
    assert report["has_regressions"]
    assert report["regressions"][category] == ["asset.pdf"]


def test_added_removed_improvements_and_overlap():
    before = snapshot(row("removed.pdf"), row("improved.pdf", "unsigned"))
    after = snapshot(
        row("improved.pdf"), row("new.pdf", "tampered"), row("unsigned.pdf", "unsigned")
    )
    report = diff_audits(before, after)
    assert report["added"] == ["new.pdf", "unsigned.pdf"]
    assert report["removed"] == ["removed.pdf"]
    assert report["regressions"]["removed_verified"] == ["removed.pdf"]
    assert report["regressions"]["newly_tampered"] == ["new.pdf"]
    assert report["improvements"]["newly_verified"] == ["improved.pdf"]
    assert report["regression_count"] == 3
    assert not diff_audits(before, before)["has_regressions"]
    assert json.loads(render_diff_json(report)) == report
    assert "removed&#95;verified" in render_diff_markdown(report)


@pytest.mark.parametrize("format", ("json", "markdown", "sarif"))
def test_policy_cli_formats_and_ci_status(tmp_path, capsys, format):
    policy = tmp_path / "policy.json"
    evidence = tmp_path / "audit.json"
    output = tmp_path / "report.txt"
    policy.write_text(json.dumps({"require_all_verified": True}), encoding="utf-8")
    evidence.write_text(json.dumps(snapshot(row(status="unsigned"))), encoding="utf-8")
    assert (
        main(
            [
                "policy",
                "check",
                "--policy",
                str(policy),
                "--input",
                str(evidence),
                "--format",
                format,
                "--output",
                str(output),
            ]
        )
        == 1
    )
    assert capsys.readouterr().out == output.read_text(encoding="utf-8")


@pytest.mark.parametrize("fail", (False, True))
@pytest.mark.parametrize("format", ("json", "markdown"))
def test_diff_cli_regression_flag(tmp_path, capsys, fail, format):
    baseline, current = tmp_path / "baseline.json", tmp_path / "current.json"
    baseline.write_text(json.dumps(snapshot(row())), encoding="utf-8")
    current.write_text(json.dumps(snapshot(row(status="tampered"))), encoding="utf-8")
    assert main(
        [
            "audit-diff",
            str(baseline),
            str(current),
            "--format",
            format,
            *(["--fail-on-regression"] if fail else []),
        ]
    ) == int(fail)
    assert capsys.readouterr().out


@pytest.mark.parametrize("format", ("jsonl", "csv", "tsv"))
def test_dataset_cli_complete_workflow(tmp_path, capsys, format):
    source, marked = tmp_path / ("source." + format), tmp_path / ("marked." + format)
    source.write_text(
        '{"text":"fixture"}\n' if format == "jsonl" else "text\nfixture\n",
        encoding="utf-8",
    )
    for operation in ("sign", "verify", "watermark", "detect"):
        arguments = [
            "dataset",
            operation,
            "--input",
            str(marked if operation == "detect" else source),
            "--secret",
            "fixture",
        ]
        if operation == "watermark":
            arguments.extend(
                ["--columns", "text", "--output", str(marked), "--stealth"]
            )
        assert main(arguments) == 0
        assert json.loads(capsys.readouterr().out)


def test_bad_json_and_output_protection_are_cli_input_errors(tmp_path, capsys):
    policy, evidence = tmp_path / "policy.json", tmp_path / "audit.json"
    policy.write_text(
        '{"require_all_verified":true,"require_all_verified":false}', encoding="utf-8"
    )
    evidence.write_text(json.dumps(snapshot(row())), encoding="utf-8")
    assert (
        main(["policy", "check", "--policy", str(policy), "--input", str(evidence)])
        == 2
    )
    assert "duplicate JSON" in capsys.readouterr().err
    original = evidence.read_bytes()
    assert (
        main(["audit-diff", str(evidence), str(evidence), "--output", str(evidence)])
        == 2
    )
    assert evidence.read_bytes() == original
