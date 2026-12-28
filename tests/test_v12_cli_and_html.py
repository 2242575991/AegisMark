"""Additive command workflows, file protection and offline executive HTML."""

from __future__ import annotations

import html
import json
from html.parser import HTMLParser
from pathlib import Path

import pytest

from aegismark.audit import audit_directory, render_audit_html
from aegismark.cli import main
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.trust import Keyring


class Resources(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.loads = []
        self.scripts = []
        self.feed(source)

    def handle_starttag(self, tag, attributes):
        values = dict(attributes)
        if tag in {"script", "img", "iframe", "link", "audio", "video"}:
            self.loads.extend(
                values[field] for field in ("src", "href") if field in values
            )
        if tag == "script":
            self.scripts.append(values.get("type"))


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
@pytest.mark.parametrize("trust", ["pin", "keyring"])
def test_end_to_end_stream_and_dsse_cli(
    tmp_path, capsys, monkeypatch, algorithm, trust
):
    monkeypatch.delenv("AEGISMARK_SECRET", raising=False)
    artifact = tmp_path / "model.safetensors"
    artifact.write_bytes(b"synthetic weights" * 100)
    private, public, _ = generate_ed25519_keypair()
    private_path, public_path = tmp_path / "private.pem", tmp_path / "public.pem"
    private_path.write_bytes(private)
    public_path.write_bytes(public)
    policy = Keyring.init_keyring(tmp_path / "keys.json")
    policy.add_key(public, "fixture", "Publisher", created_at=0)
    signing = (
        ["--secret", "fixture-key"]
        if algorithm == "hmac"
        else ["--signing-key", str(private_path)]
    )
    verification = (
        ["--secret", "fixture-key"]
        if algorithm == "hmac"
        else (
            ["--public-key", str(public_path)]
            if trust == "pin"
            else ["--keyring", str(policy.path)]
        )
    )
    assert (
        main(
            ["stream", "sign", "--input", str(artifact), "--chunk-size", "32", *signing]
        )
        == 0
    )
    signed = json.loads(capsys.readouterr().out)
    assert Path(signed["output"]).is_file()
    assert main(["stream", "verify", "--input", str(artifact), *verification]) == 0
    assert json.loads(capsys.readouterr().out)["verification_passed"]
    output = tmp_path / "attestation.json"
    assert (
        main(
            [
                "attest",
                "export-intoto",
                "--input",
                signed["output"],
                "--signing-key",
                str(private_path),
                "--output",
                str(output),
                *(["--secret", "fixture-key"] if algorithm == "hmac" else []),
            ]
        )
        == 0
    )
    capsys.readouterr()
    trusted = (
        ["--public-key", str(public_path)]
        if trust == "pin"
        else ["--keyring", str(policy.path)]
    )
    assert main(["attest", "verify-intoto", "--input", str(output), *trusted]) == 0
    assert json.loads(capsys.readouterr().out)["verification_passed"]
    data = bytearray(artifact.read_bytes())
    data[70] ^= 1
    artifact.write_bytes(data)
    assert main(["stream", "verify", "--input", str(artifact), *verification]) == 1
    assert json.loads(capsys.readouterr().out)["tampered_chunks"] == [2]


@pytest.mark.parametrize("secret_source", ["file", "environment"])
def test_stream_secret_sources(tmp_path, capsys, monkeypatch, secret_source):
    path = tmp_path / "model"
    path.write_bytes(b"data")
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"fixture-secret\r\n")
    if secret_source == "environment":
        monkeypatch.setenv("AEGISMARK_SECRET", "fixture-secret")
        options = []
    else:
        options = ["--secret-file", str(secret)]
    assert main(["stream", "sign", "--input", str(path), *options]) == 0
    capsys.readouterr()
    assert (
        main(["stream", "verify", "--input", str(path), "--secret", "fixture-secret"])
        == 0
    )
    assert json.loads(capsys.readouterr().out)["verification_passed"]


@pytest.mark.parametrize("command", ["stream", "attest"])
@pytest.mark.parametrize("destination", ["input", "private", "secret"])
def test_new_cli_outputs_cannot_overwrite_inputs_or_keys(
    tmp_path, capsys, command, destination
):
    private, _, _ = generate_ed25519_keypair()
    paths = {name: tmp_path / name for name in ("input", "private", "secret")}
    for name, path in paths.items():
        path.write_bytes(private if name == "private" else b"preserve bytes")
    before = {name: path.read_bytes() for name, path in paths.items()}
    args = [
        command,
        "sign" if command == "stream" else "export-intoto",
        "--input",
        str(paths["input"]),
        "--signing-key",
        str(paths["private"]),
        "--secret-file",
        str(paths["secret"]),
        "--output",
        str(paths[destination]),
    ]
    assert main(args) == 2
    assert "overwrite" in json.loads(capsys.readouterr().err)["error"]
    assert all(path.read_bytes() == before[name] for name, path in paths.items())


def test_default_stream_sidecar_cannot_overwrite_secret_file(tmp_path, capsys):
    path = tmp_path / "model"
    path.write_bytes(b"bytes")
    secret = Path(str(path) + ".aegismark.json")
    secret.write_bytes(b"secret")
    assert (
        main(["stream", "sign", "--input", str(path), "--secret-file", str(secret)])
        == 2
    )
    capsys.readouterr()
    assert secret.read_bytes() == b"secret"


@pytest.mark.parametrize(
    "field",
    [
        "path",
        "modality",
        "status",
        "reason",
        "scope",
        "trust",
        "version",
        "policy",
        "modality-name",
    ],
)
@pytest.mark.parametrize(
    "payload",
    [
        "<img src=x onerror=alert(1)>",
        "</script><script>alert(1)</script>",
        "\"'><svg onload=alert(1)>",
    ],
)
def test_executive_html_escapes_all_display_fields(tmp_path, field, payload):
    (tmp_path / "plain.txt").write_text("plain text", encoding="utf-8")
    report = audit_directory(tmp_path)
    row = report["files"][0]
    if field in {"path", "modality", "status", "reason"}:
        row[field] = payload
    elif field in {"scope", "trust"}:
        row.setdefault("inspection", {})[
            "verification_scope" if field == "scope" else "trust_state"
        ] = payload
    elif field == "version":
        report["auditor_version"] = payload
    elif field == "policy":
        report["trust_store"]["key_count"] = payload
    else:
        report["summary"]["modalities"][payload] = {"files": 1, "verified": 0}
    document = render_audit_html(report)
    assert payload not in document and html.escape(payload, quote=True) in document
    resources = Resources(document)
    assert resources.loads == [] and resources.scripts == ["application/json"]
    evidence = document.split('<script id="audit-data" type="application/json">')[
        1
    ].split("</script>")[0]
    assert json.loads(evidence) == report


def test_html_report_kpis_modality_table_pills_and_trust_policy(tmp_path):
    private, public, _ = generate_ed25519_keypair()
    policy = Keyring.init_keyring(tmp_path / "policy.json")
    policy.add_key(public, "Publisher", "Publisher", created_at=0)
    (tmp_path / "signed.pdf").write_bytes(
        embed_pdf(
            make_minimal_pdf(), owner="Publisher", signing_key=private, timestamp=0
        )
    )
    report = audit_directory(tmp_path, keyring=policy, excludes=["policy.json"])
    document = render_audit_html(report)
    assert document.count('class="kpi"') == 4
    for value in (
        "100.00%",
        "Modality breakdown",
        "Trust / keyring summary",
        "Per-artifact verification",
        "PASS · verified",
        "trusted-active",
        "signed.pdf",
    ):
        assert value in document
    assert "default-src 'none'" in document and "@import" not in document
    assert "fetch(" not in document and "<script src=" not in document


def test_audit_html_stdout_and_file_keep_existing_exit_policy(tmp_path, capsys):
    (tmp_path / "unsigned.txt").write_text("plain words", encoding="utf-8")
    assert (
        main(
            [
                "audit-dir",
                str(tmp_path),
                "--format",
                "html",
                "--secret",
                "fixture",
                "--fail-on-unsigned",
            ]
        )
        == 1
    )
    assert capsys.readouterr().out.startswith("<!doctype html>")
    output = tmp_path / "audit.html"
    assert (
        main(
            [
                "audit-dir",
                str(tmp_path),
                "--format",
                "html",
                "--output",
                str(output),
                "--secret",
                "fixture",
                "--fail-on-unsigned",
            ]
        )
        == 1
    )
    report = json.loads(capsys.readouterr().out)
    assert report["files"][0]["path"] == "unsigned.txt"
    assert output.read_text(encoding="utf-8").startswith("<!doctype html>")
