"""Regression normalization, deterministic CI and authenticated waiver lifetimes."""

from __future__ import annotations

import copy
import json

import pytest

from aegismark.audit_diff import diff_audits
from aegismark.cli import main
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.gate_compare import (
    compare_gate_reports,
    gate_exit_code,
    normalize_findings,
    render_gate_html,
    render_gate_json,
    render_gate_markdown,
    render_gate_sarif,
    sign_gate_waiver,
)
from aegismark.policy_matrix import evaluate_policy_matrix, render_matrix_sarif
from aegismark.repro_check import compare_artifacts, render_repro_sarif
from aegismark.trust import Keyring
from aegismark.trust_audit import audit_trust, render_trust_audit_sarif


def finding(rule="trust.sample", severity="warning", path="model.bin", **changes):
    return {
        "rule_id": rule,
        "severity": severity,
        "path": path,
        "message": "observed finding",
        "key_id": "",
        **changes,
    }


def report(*rows):
    return {
        "kind": "aegismark-trust-audit",
        "audit_passed": not rows,
        "findings": list(rows),
    }


def waiver_for(candidate, **changes):
    return {
        "schema_version": 1,
        "kind": "aegismark-gate-waiver",
        "waiver_id": "SEC-001",
        "finding_fingerprint": normalize_findings(candidate)[0]["fingerprint"],
        "reason": "Approved migration period",
        "owner": "security",
        "reference": "SEC-001 approval",
        "issued_at": 10,
        "expires_at": 20,
        "max_severity": "warning",
        **changes,
    }


def test_classification_dedup_message_changes_and_order():
    baseline = report(finding("a"), finding("b"), finding("c", "note"))
    candidate = report(
        finding("a", message="wording changed"),
        finding("c", "warning"),
        finding("d"),
        finding("d"),
    )
    before = copy.deepcopy((baseline, candidate))
    result = compare_gate_reports(baseline, candidate)
    assert len(result["new_regressions"]) == 2
    assert {r["regression_kind"] for r in result["new_regressions"]} == {
        "new",
        "severity-increased",
    }
    assert [r["rule_id"] for r in result["resolved_findings"]] == ["b"]
    assert [r["rule_id"] for r in result["unchanged_findings"]] == ["a"]
    assert not result["gate_passed"] and gate_exit_code(result) == 1
    candidate["findings"].reverse()
    assert compare_gate_reports(baseline, candidate) == result
    candidate["findings"].reverse()
    assert (baseline, candidate) == before
    assert gate_exit_code(result, False) == 0


@pytest.mark.parametrize("old", ["note", "warning", "error"])
@pytest.mark.parametrize("new", ["note", "warning", "error"])
def test_severity_escalations(old, new):
    order = ["note", "warning", "error"]
    result = compare_gate_reports(
        report(finding(severity=old)), report(finding(severity=new))
    )
    assert bool(result["new_regressions"]) is (order.index(new) > order.index(old))
    assert bool(result["unchanged_findings"]) is (order.index(new) <= order.index(old))
    assert not result["resolved_findings"]


@pytest.mark.parametrize(
    "field", ["rule_id", "path", "key_id", "profile", "evidence", "tool"]
)
def test_identity_dimensions_are_distinct(field):
    first = finding()
    second = {**first, field: "different"}
    result = compare_gate_reports(report(first), report(second))
    assert len(result["new_regressions"]) == len(result["resolved_findings"]) == 1


@pytest.mark.parametrize(
    "when,valid",
    [(9, False), (10, True), (15, True), (19, True), (20, False), (21, False)],
)
@pytest.mark.parametrize("signed", [False, True])
def test_half_open_waiver_validity(when, valid, signed):
    candidate = report(finding())
    waiver = waiver_for(candidate)
    private, public, _ = generate_ed25519_keypair()
    if signed:
        waiver = sign_gate_waiver(waiver, private)
    if valid:
        result = compare_gate_reports(
            report(), candidate, waivers=[waiver], at_time=when, public_keys=[public]
        )
        assert result["gate_passed"] and len(result["waived_findings"]) == 1
        assert not result["unused_waiver_ids"]
        sarif = json.loads(render_gate_sarif(result))
        assert sarif["runs"][0]["results"][0]["suppressions"][0]["status"] == "accepted"
    else:
        with pytest.raises(ValueError, match="expired or not-yet-valid"):
            compare_gate_reports(
                report(),
                candidate,
                waivers=[waiver],
                at_time=when,
                public_keys=[public],
            )


def test_waiver_scope_severity_unused_and_signature_only():
    candidate = report(finding(severity="error"))
    waiver = waiver_for(candidate)
    result = compare_gate_reports(report(), candidate, waivers=[waiver], at_time=15)
    assert not result["gate_passed"] and result["unused_waiver_ids"] == ["SEC-001"]
    with pytest.raises(ValueError, match="requires an Ed25519 signature"):
        compare_gate_reports(
            report(),
            candidate,
            waivers=[waiver],
            at_time=15,
            require_signed_waivers=True,
        )
    with pytest.raises(ValueError, match="expired"):
        compare_gate_reports(report(), report(), waivers=[waiver], at_time=20)
    for changes in ({}, {"waiver_id": "SEC-002"}):
        with pytest.raises(ValueError, match="duplicate"):
            compare_gate_reports(
                report(), candidate, waivers=[waiver, {**waiver, **changes}], at_time=15
            )
    waiver["finding_fingerprint"] = "0" * 64
    result = compare_gate_reports(report(), candidate, waivers=[waiver], at_time=15)
    assert not result["gate_passed"] and result["unused_waiver_ids"] == ["SEC-001"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("reason", "changed"),
        ("owner", "other"),
        ("reference", "other"),
        ("expires_at", 21),
        ("issued_at", 9),
        ("waiver_id", "SEC-002"),
        ("max_severity", "error"),
        ("finding_fingerprint", "f" * 64),
        ("signer_key_id", "f" * 16),
        ("signature_b64", "invalid"),
    ],
)
def test_signed_waiver_tampering_rejects(field, value):
    candidate = report(finding())
    private, public, _ = generate_ed25519_keypair()
    waiver = sign_gate_waiver(waiver_for(candidate), private)
    waiver[field] = value
    with pytest.raises(ValueError):
        compare_gate_reports(
            report(), candidate, waivers=[waiver], at_time=15, public_keys=[public]
        )


def test_signed_waiver_trust_rotation_and_revocation(tmp_path):
    candidate = report(finding())
    private, public, _ = generate_ed25519_keypair()
    _, successor, _ = generate_ed25519_keypair()
    waiver = sign_gate_waiver(waiver_for(candidate), private)
    with pytest.raises(ValueError, match="external trust"):
        compare_gate_reports(report(), candidate, waivers=[waiver], at_time=15)
    ring = Keyring.init_keyring(tmp_path / "ring.json")
    ring.add_key(public, "approval", "security", created_at=0)
    ring.rotate_key(public, successor, timestamp=11)
    assert compare_gate_reports(
        report(),
        candidate,
        waivers=[waiver],
        at_time=15,
        keyring=ring,
        require_signed_waivers=True,
    )["gate_passed"]
    boundary = sign_gate_waiver(waiver_for(candidate, issued_at=11), private)
    with pytest.raises(ValueError, match="rotation window"):
        compare_gate_reports(
            report(),
            candidate,
            waivers=[boundary],
            at_time=15,
            keyring=ring,
            public_keys=[public],
        )
    ring.revoke_key(public, "withdraw approval", timestamp=12)
    with pytest.raises(ValueError, match="revoked"):
        compare_gate_reports(
            report(),
            candidate,
            waivers=[waiver],
            at_time=15,
            keyring=ring,
            public_keys=[public],
        )


@pytest.mark.parametrize("kind", ["trust", "matrix", "repro", "audit-diff"])
def test_native_reports_and_sarif_parity(kind, tmp_path):
    if kind == "trust":
        ring = Keyring.init_keyring(tmp_path / "ring.json")
        _, public, _ = generate_ed25519_keypair()
        ring.add_key(public, "publisher", "team", created_at=0)
        value = audit_trust(ring, at_time=100, policy={"max_key_age_seconds": 1})
        sarif = render_trust_audit_sarif(value)
    elif kind == "matrix":
        value = evaluate_policy_matrix(
            {"prod": {"max_unsigned_count": 0}},
            {
                "one": {"files": [{"path": "a b.bin", "status": "unsigned"}]},
                "two": {"files": [{"path": "other.bin", "status": "unsigned"}]},
            },
        )
        sarif = render_matrix_sarif(value)
    elif kind == "repro":
        value = compare_artifacts(
            {"digest": "a", "timestamp": 0}, {"digest": "b", "timestamp": 1}
        )
        sarif = render_repro_sarif(value)
    else:
        value = diff_audits(
            {"files": [{"path": "old", "status": "verified"}]},
            {"files": [{"path": "new", "status": "tampered"}]},
        )
        assert normalize_findings(value)
        assert not compare_gate_reports(report(), value)["gate_passed"]
        assert compare_gate_reports(value, value)["gate_passed"]
        return
    assert normalize_findings(value)
    assert normalize_findings(value) == normalize_findings(json.loads(sarif))
    assert compare_gate_reports(value, json.loads(sarif))["gate_passed"]


def sarif_run(tool="scanner", **row_changes):
    return {
        "tool": {"driver": {"name": tool}},
        "results": [
            {
                "ruleId": "R1",
                "message": {"text": "finding"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "file.py"},
                            "region": {"startLine": 5},
                        }
                    }
                ],
                **row_changes,
            }
        ],
    }


def test_multiple_sarif_runs_locations_and_untrusted_suppression():
    value = {"version": "2.1.0", "runs": [sarif_run(), sarif_run("other")]}
    assert len(normalize_findings(value)) == 2
    result = compare_gate_reports(report(), value)
    assert len(result["new_regressions"]) == 2
    value["runs"][0]["results"][0]["suppressions"] = [
        {"kind": "external", "status": "accepted"}
    ]
    assert compare_gate_reports(report(), value) == result
    value["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"][
        "startLine"
    ] = 6
    assert normalize_findings(value) != normalize_findings(
        {"version": "2.1.0", "runs": [sarif_run(), sarif_run("other")]}
    )


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"findings": []},
        {"kind": "unknown"},
        {"version": "2.1.0", "runs": []},
        {"kind": "aegismark-trust-audit", "findings": []},
        {"kind": "aegismark-trust-audit", "audit_passed": False, "findings": []},
        {
            "kind": "aegismark-repro-check",
            "equivalent": True,
            "differences": [],
            "differences_truncated": True,
            "difference_count": 0,
        },
        {
            "kind": "aegismark-repro-check",
            "equivalent": False,
            "differences": [],
            "differences_truncated": False,
            "difference_count": 0,
        },
        {"version": "2.1.0", "runs": [{"tool": None, "results": []}]},
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "scanner"}},
                    "results": [],
                    "invocations": [{"executionSuccessful": False}],
                }
            ],
        },
        report(finding(severity="critical")),
        report(finding(path=None)),
        report(finding(message=" ")),
    ],
)
def test_invalid_or_incomplete_report_never_passes(bad):
    with pytest.raises(ValueError):
        compare_gate_reports(report(), bad)


@pytest.mark.parametrize("format", ["json", "markdown", "sarif", "html"])
def test_gate_cli_exit_codes_outputs_expiry_and_protection(tmp_path, capsys, format):
    baseline, candidate, waivers, output = [
        tmp_path / n
        for n in ("baseline.json", "candidate.json", "waivers.json", "out." + format)
    ]
    candidate_report = report(finding())
    baseline.write_text(json.dumps(report()), encoding="utf-8")
    candidate.write_text(json.dumps(candidate_report), encoding="utf-8")
    command = [
        "gate",
        "compare",
        "--baseline",
        str(baseline),
        "--candidate",
        str(candidate),
        "--format",
        format,
        "--output",
        str(output),
    ]
    assert main(command) == 0
    assert capsys.readouterr().out == output.read_text(encoding="utf-8")
    assert main([*command, "--fail-on-regression"]) == 1
    capsys.readouterr()
    waivers.write_text(json.dumps([waiver_for(candidate_report)]), encoding="utf-8")
    assert (
        main(
            [
                *command,
                "--fail-on-regression",
                "--waivers",
                str(waivers),
                "--at-time",
                "15",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main([*command, "--waivers", str(waivers), "--at-time", "20"]) == 2
    capsys.readouterr()
    original = baseline.read_bytes()
    assert main([*command[:-1], str(baseline)]) == 2
    assert baseline.read_bytes() == original


def test_gate_renderers_are_inert_and_sarif_states_complete():
    old = report(finding("removed"), finding("same"))
    new = report(
        finding("same"), finding("new", message="</pre><script>evil()</script>```")
    )
    result = compare_gate_reports(old, new)
    html = render_gate_html(result)
    assert "<script" not in html and "&lt;script&gt;" in html
    assert "Content-Security-Policy" in html and "http-equiv" in html
    markdown = render_gate_markdown(result)
    assert "<script" not in markdown and markdown.count("```") == 2
    assert json.loads(render_gate_json(result)) == result
    sarif = json.loads(render_gate_sarif(result))
    assert {r["baselineState"] for r in sarif["runs"][0]["results"]} == {
        "new",
        "unchanged",
        "absent",
    }
    # SARIF absence denotes a resolved result, not an active candidate finding.
    assert len(normalize_findings(sarif)) == 2
