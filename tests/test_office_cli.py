"""Office CLI signing, blind extraction, human/JSON/JSON-LD output and safety."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegismark.cli import main
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.office import OFFICE_FORMATS, make_minimal_office

KEY = "office-cli-functional-secret"


@pytest.mark.parametrize("format", OFFICE_FORMATS)
@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_office_cli_complete_flow(
    tmp_path, capsys, monkeypatch, format, algorithm
) -> None:
    monkeypatch.delenv("AEGISMARK_SECRET", raising=False)
    source, marked = tmp_path / ("source." + format), tmp_path / ("marked." + format)
    source.write_bytes(make_minimal_office(format))
    key, public = tmp_path / "private.pem", tmp_path / "public.pem"
    if algorithm == "hmac":
        key.write_text(KEY + "\n", encoding="utf-8")
        signing, verification = ["--secret-file", str(key)], ["--secret", KEY]
    else:
        private_pem, public_pem, _ = generate_ed25519_keypair()
        key.write_bytes(private_pem)
        public.write_bytes(public_pem)
        signing, verification = (
            ["--signing-key", str(key)],
            ["--public-key", str(public)],
        )
    assert (
        main(
            [
                "office",
                "embed",
                "--input",
                str(source),
                "--output",
                str(marked),
                "--owner",
                "梁子恒",
                "--timestamp",
                "0",
                *signing,
            ]
        )
        == 0
    )
    embedded = json.loads(capsys.readouterr().out)
    assert (
        embedded["document_parts_preserved"]
        and embedded["receipt"]["statement"]["format"] == format
    )
    for operation in ("extract", "verify"):
        assert main(["office", operation, "--input", str(marked), *verification]) == 0
        assert json.loads(capsys.readouterr().out)["verification_passed"]
    assert main(["office", "extract", "--input", str(marked)]) == 0
    assert not json.loads(capsys.readouterr().out)["key_trusted"]
    assert main(["office", "verify", "--input", str(marked), "--secret", "wrong"]) == 1
    assert not json.loads(capsys.readouterr().out)["verification_passed"]
    for option in ("", "--json", "--c2pa-jsonld"):
        assert (
            main(["inspect", str(marked), *verification, *([option] if option else [])])
            == 0
        )
        output = capsys.readouterr().out
        if option:
            parsed = json.loads(output)
            assert parsed["format"] == format
        else:
            assert format in output and "office-package-members" in output


@pytest.mark.parametrize("format", OFFICE_FORMATS)
@pytest.mark.parametrize("target", ["input", "secret", "signing"])
def test_office_cli_protects_originals_and_keys(
    tmp_path, capsys, format, target
) -> None:
    source = tmp_path / ("source." + format)
    source.write_bytes(make_minimal_office(format))
    key = tmp_path / "key.txt"
    key.write_text(KEY, encoding="utf-8")
    private = tmp_path / "private.pem"
    private.write_bytes(generate_ed25519_keypair()[0])
    output = {"input": source, "secret": key, "signing": private}[target]
    original = output.read_bytes()
    signing = (
        ["--signing-key", str(private)]
        if target == "signing"
        else ["--secret-file", str(key)]
    )
    assert (
        main(
            [
                "office",
                "embed",
                "--input",
                str(source),
                "--output",
                str(output),
                "--owner",
                "Publisher",
                *signing,
            ]
        )
        == 2
    )
    assert "must differ" in json.loads(capsys.readouterr().err)["error"]
    assert output.read_bytes() == original


@pytest.mark.parametrize("operation", ["embed", "extract", "verify"])
def test_office_cli_missing_inputs_are_json_errors(
    tmp_path: Path, capsys, operation
) -> None:
    args = ["office", operation, "--input", str(tmp_path / "missing.docx")]
    if operation == "embed":
        args += [
            "--output",
            str(tmp_path / "out.docx"),
            "--owner",
            "Publisher",
            "--secret",
            KEY,
        ]
    assert main(args) == 2
    assert json.loads(capsys.readouterr().err)["type"] == "FileNotFoundError"


def test_office_cli_environment_secret_and_invalid_upload(
    tmp_path, capsys, monkeypatch
) -> None:
    monkeypatch.setenv("AEGISMARK_SECRET", KEY)
    source, output = tmp_path / "source.docx", tmp_path / "output.docx"
    source.write_bytes(make_minimal_office())
    assert (
        main(
            [
                "office",
                "embed",
                "--input",
                str(source),
                "--output",
                str(output),
                "--owner",
                "Publisher",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["office", "verify", "--input", str(output)]) == 0
    assert json.loads(capsys.readouterr().out)["verification_passed"]
    source.write_bytes(b"invalid ZIP")
    assert (
        main(
            [
                "office",
                "embed",
                "--input",
                str(source),
                "--output",
                str(output),
                "--owner",
                "Publisher",
            ]
        )
        == 2
    )
    assert "ZIP" in json.loads(capsys.readouterr().err)["error"]
