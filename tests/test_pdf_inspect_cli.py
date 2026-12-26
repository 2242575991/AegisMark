"""PDF CLI release flows, output protection and all inspector output contracts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegismark.cli import main
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.pdf import embed_pdf, make_minimal_pdf

KEY = "pdf-cli-secret"


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_pdf_cli_complete_flow(tmp_path: Path, capsys, algorithm: str) -> None:
    source, output = tmp_path / "source.pdf", tmp_path / "output.pdf"
    source.write_bytes(make_minimal_pdf())
    if algorithm == "hmac":
        key = tmp_path / "secret.txt"
        key.write_text(KEY + "\n", encoding="utf-8")
        embed_keys, verify_keys = ["--secret-file", str(key)], ["--secret", KEY]
    else:
        private, public, _ = generate_ed25519_keypair()
        key, public_file = tmp_path / "private.pem", tmp_path / "public.pem"
        key.write_bytes(private)
        public_file.write_bytes(public)
        embed_keys, verify_keys = (
            ["--signing-key", str(key)],
            ["--public-key", str(public_file)],
        )
    assert (
        main(
            [
                "pdf",
                "embed",
                "--input",
                str(source),
                "--output",
                str(output),
                "--owner",
                "梁子恒",
                "--timestamp",
                "0",
                *embed_keys,
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["body_preserved"]
    assert output.read_bytes().startswith(source.read_bytes())
    for operation in ("extract", "verify"):
        assert main(["pdf", operation, "--input", str(output), *verify_keys]) == 0
        assert json.loads(capsys.readouterr().out)["verification_passed"]
    assert main(["pdf", "extract", "--input", str(output)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["receipt"] and not result["verification_passed"]
    assert main(["pdf", "verify", "--input", str(output), "--secret", "wrong"]) == 1
    assert not json.loads(capsys.readouterr().out)["verification_passed"]


@pytest.mark.parametrize("destination", ["input", "secret", "signing"])
def test_pdf_cli_never_overwrites_input_or_key(
    tmp_path: Path, capsys, destination: str
) -> None:
    source, secret, signing = (
        tmp_path / name for name in ("input.pdf", "secret.txt", "private.pem")
    )
    source.write_bytes(make_minimal_pdf())
    secret.write_text(KEY, encoding="utf-8")
    signing.write_bytes(generate_ed25519_keypair()[0])
    target = {"input": source, "secret": secret, "signing": signing}[destination]
    original = target.read_bytes()
    keys = (
        ["--signing-key", str(signing)]
        if destination == "signing"
        else ["--secret-file", str(secret)]
    )
    assert (
        main(
            [
                "pdf",
                "embed",
                "--input",
                str(source),
                "--output",
                str(target),
                "--owner",
                "owner",
                *keys,
            ]
        )
        == 2
    )
    assert "must differ" in json.loads(capsys.readouterr().err)["error"]
    assert target.read_bytes() == original


@pytest.mark.parametrize("mode", ["human", "json", "c2pa-jsonld"])
@pytest.mark.parametrize("secret", [KEY, "wrong"])
def test_inspect_cli_outputs_and_exit_status(
    tmp_path: Path, capsys, mode: str, secret: str
) -> None:
    path = tmp_path / "misleading.jpg"
    path.write_bytes(embed_pdf(make_minimal_pdf(), KEY, "owner", timestamp=0))
    args = ["inspect", str(path), "--secret", secret]
    if mode != "human":
        args.append("--" + mode)
    assert main(args) == (0 if secret == KEY else 1)
    output = capsys.readouterr().out
    if mode == "human":
        assert "pdf / pdf" in output and "exact-pdf-bytes" in output
    elif mode == "json":
        assert json.loads(output)["verification_passed"] is (secret == KEY)
    else:
        assert json.loads(output)["assertions"][0]["verification"][
            "verification_passed"
        ] is (secret == KEY)


def test_inspect_cli_environment_secret(tmp_path: Path, capsys, monkeypatch) -> None:
    path = tmp_path / "marked.pdf"
    path.write_bytes(embed_pdf(make_minimal_pdf(), KEY, "owner", timestamp=0))
    monkeypatch.setenv("AEGISMARK_SECRET", KEY)
    assert main(["inspect", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["authenticated"]


@pytest.mark.parametrize("operation", ["embed", "extract", "verify", "inspect"])
def test_cli_missing_files_are_json_input_errors(
    tmp_path: Path, capsys, operation: str
) -> None:
    missing = str(tmp_path / "missing.pdf")
    args = (
        ["inspect", missing, "--json"]
        if operation == "inspect"
        else ["pdf", operation, "--input", missing]
    )
    if operation == "embed":
        args += [
            "--output",
            str(tmp_path / "out.pdf"),
            "--owner",
            "owner",
            "--secret",
            KEY,
        ]
    assert main(args) == 2
    assert json.loads(capsys.readouterr().err)["type"] == "FileNotFoundError"


def test_inspector_cli_invalid_receipt_and_binary(tmp_path: Path, capsys) -> None:
    path, receipt = tmp_path / "unknown.bin", tmp_path / "receipt.json"
    path.write_bytes(b"\x00\xff")
    assert main(["inspect", str(path), "--json"]) == 2
    assert "binary" in json.loads(capsys.readouterr().err)["error"]
    receipt.write_text("[]", encoding="utf-8")
    assert main(["inspect", str(path), "--receipt", str(receipt)]) == 2
    assert "JSON object" in json.loads(capsys.readouterr().err)["error"]
