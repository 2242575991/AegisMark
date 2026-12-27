"""JUnit parser interoperability, Markdown summaries and frozen CLI exit policy."""

from __future__ import annotations

import copy
import json
import xml.etree.ElementTree as ET

import pytest

from aegismark.audit import (
    MODALITIES,
    STATUSES,
    audit_directory,
    audit_exit_code,
    render_audit_json,
    render_audit_markdown,
)
from aegismark.cli import main
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.report.junit import render_audit_junit
from aegismark.report.sarif import render_audit_sarif
from aegismark.trust import Keyring


@pytest.fixture
def report(tmp_path):
    (tmp_path / "plain.pdf").write_bytes(make_minimal_pdf())
    return audit_directory(tmp_path)


@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("modality", MODALITIES)
def test_junit_cases_statuses_and_modalities_parse_with_standard_library(
    report, status, modality
):
    report["files"][0].update(status=status, modality=modality)
    before = copy.deepcopy(report)
    document = render_audit_junit(report)
    root = ET.fromstring(document)
    assert root.tag == "testsuites"
    suite = root.find("testsuite")
    assert suite is not None
    case = suite.find("testcase")
    assert case is not None and case.get("classname") == "aegismark." + modality
    fail = status not in {"verified", "unsupported", "skipped"}
    assert root.get("failures") == suite.get("failures") == str(int(fail))
    assert (case.find("failure") is not None) is fail
    assert (case.find("skipped") is not None) is (status in {"unsupported", "skipped"})
    assert root.get("tests") == "1" and root.get("errors") == "0"
    assert document == render_audit_junit(report)
    assert report == before


@pytest.mark.parametrize(
    "value",
    [
        '<file>&".pdf',
        "中文/凭证.pdf",
        "emoji-🛡.pdf",
        "bad\x00\x01\x0bname",
        "bad\ud800name",
    ],
)
def test_junit_escapes_text_and_xml10_forbidden_characters(report, value):
    report["files"][0].update(path=value, reason=value)
    rendered = render_audit_junit(report)
    root = ET.fromstring(rendered)
    assert root.find("testsuite/testcase/failure") is not None
    assert "<!DOCTYPE" not in rendered


def test_junit_mixed_counts_sorted_paths_no_private_receipts_or_fake_timings(report):
    row = report["files"][0]
    report["files"] = [
        {**copy.deepcopy(row), "path": f"{i}.pdf", "status": status}
        for i, status in reversed(list(enumerate(STATUSES)))
    ]
    report["files"][0]["inspection"]["receipt"] = {"secret": "do-not-publish"}
    root = ET.fromstring(render_audit_junit(report))
    assert root.attrib == {
        "name": "AegisMark",
        "tests": "7",
        "failures": "4",
        "errors": "0",
        "skipped": "2",
    }
    assert [c.get("name") for c in root.findall("testsuite/testcase")] == [
        f"{i}.pdf" for i in range(7)
    ]
    assert "do-not-publish" not in render_audit_junit(report)
    assert "timestamp=" not in render_audit_junit(
        report
    ) and "time=" not in render_audit_junit(report)


def test_empty_directory_exports_are_well_formed(tmp_path):
    report = audit_directory(tmp_path)
    root = ET.fromstring(render_audit_junit(report))
    assert root.get("tests") == "0" and root.get("failures") == "0"
    assert "No compliance failures found." in render_audit_markdown(report)


def test_markdown_badges_modality_totals_trust_and_untrusted_text(tmp_path):
    _, public, _ = generate_ed25519_keypair()
    store = Keyring.init_keyring(tmp_path / "trust.json")
    record = store.add_key(public, "publisher", "Publisher", created_at=0)
    store.revoke_key(record.key_id, "test", timestamp=1)
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "plain.pdf").write_bytes(make_minimal_pdf())
    report = audit_directory(assets, keyring=store)
    report["files"][0].update(
        path="[click](https://bad)|`*\n.pdf", reason="<script>bad()</script>"
    )
    rendered = render_audit_markdown(report)
    assert "⚠️ unsigned" in rendered
    assert "| pdf | 1 | 0 |" in rendered
    assert "keys: 1" in rendered and "revoked: 1" in rendered
    assert "Configured: **true**" in rendered
    assert "## Failure highlights" in rendered and "## Artifacts" in rendered
    assert "<script>" not in rendered and "[click](" not in rendered
    assert "&#124;" in rendered and "&#96;" in rendered and "&#42;" in rendered
    assert "public_key_pem" not in rendered
    root = ET.fromstring(render_audit_junit(report))
    props = {
        p.get("name"): p.get("value")
        for p in root.findall("testsuite/properties/property")
    }
    assert (
        props["trust_store.configured"] == "true"
        and props["trust_store.revoked"] == "1"
    )


@pytest.mark.parametrize("format", ["junit", "markdown", "json", "sarif"])
@pytest.mark.parametrize("output_file", [True, False])
@pytest.mark.parametrize("fail_flag", [False, True])
def test_exact_ci_command_shapes_write_reports_and_preserve_exit_codes(
    tmp_path, capsys, format, output_file, fail_flag
):
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "unsigned.pdf").write_bytes(make_minimal_pdf())
    output = tmp_path / (
        "audit."
        + {"junit": "xml", "markdown": "md", "sarif": "sarif", "json": "json"}[format]
    )
    args = ["audit-dir", str(assets), "--format", format]
    if output_file:
        args += ["--output", str(output)]
    if fail_flag:
        args += ["--fail-on-unsigned", "--fail-on-tampered", "--fail-on-unverified"]
    assert main(args) == int(fail_flag)
    captured = capsys.readouterr()
    document = output.read_text(encoding="utf-8") if output_file else captured.out
    if format == "junit":
        assert ET.fromstring(document).get("failures") == "1"
    elif format == "markdown":
        assert (
            document.startswith("# AegisMark directory audit")
            and "⚠️ unsigned" in document
        )
    elif format == "json":
        assert json.loads(document)["summary"]["status_counts"]["unsigned"] == 1
    else:
        assert json.loads(document)["version"] == "2.1.0"


def test_new_report_rendering_does_not_change_json_sarif_or_exit_policy(report):
    before_json = render_audit_json(report)
    before_sarif = render_audit_sarif(report)
    assert (
        audit_exit_code(report) == 0
        and audit_exit_code(report, fail_on_unsigned=True) == 1
    )
    render_audit_junit(report)
    render_audit_markdown(report)
    assert (
        render_audit_json(report) == before_json
        and render_audit_sarif(report) == before_sarif
    )


def test_junit_and_markdown_verified_artifact_pass_without_failure(tmp_path):
    (tmp_path / "signed.pdf").write_bytes(
        embed_pdf(make_minimal_pdf(), "test-key", "Publisher", timestamp=0)
    )
    report = audit_directory(tmp_path, "test-key")
    assert ET.fromstring(render_audit_junit(report)).get("failures") == "0"
    assert "✅ verified" in render_audit_markdown(report)
