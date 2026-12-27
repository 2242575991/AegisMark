"""Schema-validated artifact findings, portable paths and CLI failure policies."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
from jsonschema import Draft4Validator, FormatChecker

from aegismark import __version__
from aegismark.audit import MODALITIES, audit_directory
from aegismark.cli import main
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.report.sarif import render_audit_sarif
from aegismark.trust import Keyring

SCHEMA_PATH = Path(__file__).parent / "fixtures/sarif-schema-2.1.0.json"
VALIDATOR = Draft4Validator(
    json.loads(SCHEMA_PATH.read_bytes()), format_checker=FormatChecker()
)
CASES = (
    ("tampered", None, "AEGIS-TAMPER-001", "error"),
    ("unverified", "revoked", "AEGIS-KEY-REVOKED-002", "error"),
    ("unverified", "untrusted-unknown", "AEGIS-KEY-UNTRUSTED-003", "warning"),
    ("unsigned", None, "AEGIS-UNSIGNED-004", "warning"),
    ("unverified", None, "AEGIS-KEY-UNTRUSTED-003", "note"),
    ("error", None, "AEGIS-ERROR-005", "error"),
    ("revoked", None, "AEGIS-KEY-REVOKED-002", "error"),
    ("untrusted", None, "AEGIS-KEY-UNTRUSTED-003", "warning"),
)
PATHS = (
    "asset.pdf",
    "nested/asset.docx",
    "folder with space/file.txt",
    "中文/图像.png",
    "café/naïve.svg",
    "asset#fragment.pdf",
    "asset?query.xlsx",
    "100%real.pptx",
    "a+b/asset.wav",
    "nested\\asset.py",
    "./asset.pdf",
    "colon:name.txt",
    '<unsafe>&".txt',
    "emoji-🛡.pdf",
)


def report_for(status="tampered", trust=None, path="asset.pdf", modality="pdf") -> dict:
    inspection = {
        "verification_scope": "exact-pdf-bytes",
        "owner": "Publisher",
        "asset_id": "release",
        "signature_valid": True,
        "content_matches": False,
        "receipt": {"private_key_pem": "DO-NOT-EXPORT", "secret": "DO-NOT-EXPORT"},
    }
    if trust is not None:
        inspection["trust_state"] = trust
    return {
        "schema_version": 1,
        "auditor_version": __version__,
        "path_base": "audit-directory",
        "summary": {"total_files": 1},
        "files": [
            {
                "path": path,
                "modality": modality,
                "format": modality,
                "status": status,
                "reason": "Observed provenance evidence",
                "inspection": inspection,
            }
        ],
    }


def sarif(report: dict) -> dict:
    text = render_audit_sarif(report)
    parsed = json.loads(text)
    VALIDATOR.validate(parsed)
    assert text.endswith("\n") and "DO-NOT-EXPORT" not in text
    return parsed["runs"][0]


@pytest.mark.parametrize("modality", MODALITIES)
@pytest.mark.parametrize("status,trust,rule,level", CASES)
def test_every_modality_and_finding_maps_to_valid_sarif(
    modality, status, trust, rule, level
) -> None:
    run = sarif(report_for(status, trust, modality=modality))
    (result,) = run["results"]
    assert result["ruleId"] == rule and result["level"] == level
    assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == rule
    assert result["properties"]["modality"] == modality
    assert result["properties"]["verification_scope"] == "exact-pdf-bytes"
    assert result["properties"]["signature_valid"] is True


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("status,trust,rule,level", CASES[:6])
def test_uri_encoding_and_fingerprints_for_portable_filenames(
    path, status, trust, rule, level
) -> None:
    report = report_for(status, trust, path)
    (result,) = sarif(report)["results"]
    location = result["locations"][0]["physicalLocation"]
    uri = location["artifactLocation"]["uri"]
    assert not urlsplit(uri).scheme and not urlsplit(uri).fragment
    assert not urlsplit(uri).query and "\\" not in uri and " " not in uri
    assert unquote(uri) == path.replace("\\", "/").removeprefix("./")
    assert "region" not in location
    assert result["level"] == level and result["ruleId"] == rule
    fingerprint = result["partialFingerprints"]["aegismark/v1"]
    assert len(bytes.fromhex(fingerprint)) == 32
    changed = copy.deepcopy(report)
    changed["files"][0]["reason"] = "Different error text"
    changed["files"][0]["inspection"]["owner"] = "Another publisher"
    assert (
        sarif(changed)["results"][0]["partialFingerprints"]["aegismark/v1"]
        == fingerprint
    )
    assert report["files"][0]["reason"] == "Observed provenance evidence"


@pytest.mark.parametrize(
    "path",
    [
        "",
        ".",
        "..",
        "../asset",
        "nested/../../asset",
        "/root/file",
        "C:\\asset.pdf",
        "C:asset.pdf",
        "\\\\host\\asset",
        "asset\n.pdf",
        "asset\x00.pdf",
    ],
)
def test_unsafe_paths_fail_without_touching_the_filesystem(path) -> None:
    with pytest.raises(ValueError, match="SARIF artifact path"):
        render_audit_sarif(report_for(path=path))


@pytest.mark.parametrize("status", ["verified", "unsupported", "skipped"])
def test_nonfindings_do_not_generate_alerts(status) -> None:
    run = sarif(report_for(status))
    assert run["results"] == [] and run["artifacts"] == []


def test_tampering_and_revocation_are_separate_findings_with_one_artifact() -> None:
    run = sarif(report_for("tampered", "revoked"))
    assert [r["ruleId"] for r in run["results"]] == [
        "AEGIS-TAMPER-001",
        "AEGIS-KEY-REVOKED-002",
    ]
    assert len(run["artifacts"]) == 1
    assert len({r["partialFingerprints"]["aegismark/v1"] for r in run["results"]}) == 2


def test_result_order_and_rule_catalog_are_deterministic() -> None:
    report = report_for()
    report["files"] += [
        report_for(path="a.pdf")["files"][0],
        report_for(path="z.pdf")["files"][0],
    ]
    first = render_audit_sarif(report)
    report["files"].reverse()
    assert render_audit_sarif(report) == first
    assert len(sarif(report)["tool"]["driver"]["rules"]) == 5


@pytest.mark.parametrize("state", ["active", "rotated", "revoked", "unknown"])
@pytest.mark.parametrize("output", [False, True])
def test_cli_uses_real_keyring_audit_evidence_and_preserves_exit_policy(
    tmp_path, capsys, state, output
) -> None:
    root = tmp_path / "assets"
    root.mkdir()
    private, public, _ = generate_ed25519_keypair()
    (root / "signed.pdf").write_bytes(
        embed_pdf(
            make_minimal_pdf(), owner="Publisher", signing_key=private, timestamp=0
        )
    )
    policy = Keyring.init_keyring(tmp_path / "trust.json")
    if state != "unknown":
        record = policy.add_key(public, "release", "Publisher", created_at=0)
        if state == "rotated":
            policy.rotate_key(record.key_id, generate_ed25519_keypair()[1], timestamp=1)
        elif state == "revoked":
            policy.revoke_key(record.key_id, "test revocation", timestamp=1)
    args = [
        "audit-dir",
        str(root),
        "--keyring",
        str(policy.path),
        "--format",
        "sarif",
        "--fail-on-unverified",
    ]
    destination = root / "results.sarif"
    if output:
        args += ["--output", str(destination)]
    trusted = state in {"active", "rotated"}
    assert main(args) == (0 if trusted else 1)
    stdout = capsys.readouterr().out
    document = json.loads(destination.read_bytes() if output else stdout)
    VALIDATOR.validate(document)
    results = document["runs"][0]["results"]
    assert len(results) == (0 if trusted else 1)
    if results:
        assert results[0]["ruleId"] == (
            "AEGIS-KEY-REVOKED-002" if state == "revoked" else "AEGIS-KEY-UNTRUSTED-003"
        )
        assert results[0]["properties"]["signature_valid"] is True
        assert results[0]["properties"]["provenance"]["owner"] == "Publisher"
        assert results[0]["properties"]["provenance"]["timestamp"] == 0
    assert (
        len(audit_directory(root, keyring=policy, excludes=("*.sarif",))["files"]) == 1
    )


def test_vendored_oasis_schema_matches_recorded_digest() -> None:
    assert (
        hashlib.sha256(SCHEMA_PATH.read_bytes()).hexdigest()
        == "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
    )
