"""Exercise the real module entry point and JSON/exit-code contract."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest
from PIL import Image


def cli(
    *arguments: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "aegismark", *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
        timeout=60,
    )


def test_version_and_help() -> None:
    assert "0.5.0" in cli("--version").stdout
    assert "image-embed" in cli("--help").stdout


def test_image_cli_end_to_end(tmp_path: Path, samples: dict[str, Image.Image]) -> None:
    source, marked = tmp_path / "in.png", tmp_path / "out.png"
    samples["harbor"].save(source)
    embedded = cli(
        "image-embed",
        "--input",
        str(source),
        "--output",
        str(marked),
        "--secret",
        "test-key",
        "--owner",
        "SEU-CyberSec",
    )
    assert embedded.returncode == 0, embedded.stderr
    assert json.loads(embedded.stdout)["detected"]
    detected = cli("image-extract", "--input", str(marked), "--secret", "test-key")
    assert detected.returncode == 0 and json.loads(detected.stdout)["detected"]
    wrong = cli("image-extract", "--input", str(marked), "--secret", "wrong")
    assert wrong.returncode == 1 and not json.loads(wrong.stdout)["authenticated"]


def test_tamper_cli_end_to_end(tmp_path: Path, samples: dict[str, Image.Image]) -> None:
    source, protected = tmp_path / "in.png", tmp_path / "protected.png"
    samples["texture"].resize((128, 128)).save(source)
    result = cli(
        "tamper-protect",
        "--input",
        str(source),
        "--output",
        str(protected),
        "--secret",
        "test-key",
    )
    assert result.returncode == 0, result.stderr
    array = np.asarray(Image.open(protected)).copy()
    array[:32, :32] = 245
    Image.fromarray(array).save(protected)
    heatmap, mask = tmp_path / "heatmap.png", tmp_path / "mask.png"
    result = cli(
        "tamper-detect",
        "--input",
        str(protected),
        "--secret",
        "test-key",
        "--heatmap",
        str(heatmap),
        "--mask",
        str(mask),
    )
    assert result.returncode == 1 and json.loads(result.stdout)["tampered"]
    assert heatmap.exists() and mask.exists()


@pytest.mark.parametrize(
    "modality,content",
    [
        ("code", 'def greet():\n    return "hello"\n'),
        ("text", "\n\n".join(["Provenance belongs to its publisher. " * 15] * 5)),
    ],
)
def test_source_cli_end_to_end(tmp_path: Path, modality: str, content: str) -> None:
    source, output = tmp_path / "input.txt", tmp_path / "output.txt"
    source.write_text(content, encoding="utf-8")
    environment = os.environ.copy()
    environment["AEGISMARK_SECRET"] = "environment-test-key"
    result = cli(
        f"{modality}-embed",
        "--input",
        str(source),
        "--output",
        str(output),
        "--owner",
        "SEU",
        env=environment,
    )
    assert result.returncode == 0, result.stderr
    result = cli(f"{modality}-extract", "--input", str(output), env=environment)
    assert result.returncode == 0 and json.loads(result.stdout)["detected"]


def test_cli_key_file_and_input_errors(tmp_path: Path) -> None:
    source, output, key = tmp_path / "in.py", tmp_path / "out.py", tmp_path / "key.txt"
    source.write_text("x = 1\n", encoding="utf-8")
    key.write_bytes(b"file-test-key\n")
    result = cli(
        "code-embed",
        "--input",
        str(source),
        "--output",
        str(output),
        "--secret-file",
        str(key),
        "--owner",
        "owner",
    )
    assert result.returncode == 0
    clean_env = {k: v for k, v in os.environ.items() if k != "AEGISMARK_SECRET"}
    result = cli("code-extract", "--input", str(output), env=clean_env)
    assert result.returncode == 2 and "error" in json.loads(result.stderr)
    result = cli(
        "image-extract", "--input", str(tmp_path / "missing.png"), "--secret", "key"
    )
    assert result.returncode == 2


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_sbom_cli_generate_attest_verify_and_removal(
    tmp_path: Path, capsys, format: str, algorithm: str
) -> None:
    from aegismark.cli import main
    from aegismark.crypto.asymmetric import generate_ed25519_keypair

    root = tmp_path / "repo"
    root.mkdir()
    artifact = root / "marked.svg"
    artifact.write_text('<svg xmlns="http://www.w3.org/2000/svg"/>', encoding="utf-8")
    bom = root / "sbom.json"
    signed = root / "attested.json"
    assert (
        main(
            [
                "sbom",
                "generate",
                "--input-dir",
                str(root),
                "--output",
                str(bom),
                "--format",
                format,
                "--timestamp",
                "0",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["attested"] is False
    private, public, _ = generate_ed25519_keypair()
    private_path, public_path = tmp_path / "private.pem", tmp_path / "public.pem"
    private_path.write_bytes(private)
    public_path.write_bytes(public)
    signing = (
        ["--secret", "cli-test-key"]
        if algorithm == "hmac"
        else ["--signing-key", str(private_path)]
    )
    verifying = (
        ["--secret", "cli-test-key"]
        if algorithm == "hmac"
        else ["--public-key", str(public_path)]
    )
    assert (
        main(
            [
                "sbom",
                "attest",
                "--input-dir",
                str(root),
                "--input",
                str(bom),
                "--output",
                str(signed),
                "--issuer",
                "梁子恒",
                "--artifact",
                "marked.svg",
                "--timestamp",
                "0",
                *signing,
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["attested"]
    args = [
        "sbom",
        "verify",
        "--input-dir",
        str(root),
        "--input",
        str(signed),
        *verifying,
    ]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["verification_passed"]
    artifact.unlink()
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["missing_files"] == ["marked.svg"]


@pytest.mark.parametrize("structural", [True, False])
def test_svg_cli_end_to_end(tmp_path: Path, capsys, structural: bool) -> None:
    import xml.etree.ElementTree as ET

    from aegismark.cli import main

    source, marked = tmp_path / "source.svg", tmp_path / "marked.svg"
    points = " ".join(f"{i},{i}" for i in range(100))
    source.write_text(f'<svg><polygon points="{points}"/></svg>', encoding="utf-8")
    args = [
        "svg",
        "embed",
        "--input",
        str(source),
        "--output",
        str(marked),
        "--secret",
        "key",
        "--owner",
        "owner",
        "--timestamp",
        "0",
    ]
    assert main([*args, *(["--structural"] if structural else [])]) == 0
    assert json.loads(capsys.readouterr().out)["verification_passed"]
    for operation in ("extract", "verify"):
        assert main(["svg", operation, "--input", str(marked), "--secret", "key"]) == 0
        assert json.loads(capsys.readouterr().out)["authenticated"]
        assert (
            main(["svg", operation, "--input", str(marked), "--secret", "wrong"]) == 1
        )
        assert not json.loads(capsys.readouterr().out)["authenticated"]
    root = ET.fromstring(marked.read_text(encoding="utf-8"))
    for child in list(root):
        if child.tag == "metadata":
            root.remove(child)
    marked.write_text(ET.tostring(root, encoding="unicode"), encoding="utf-8")
    assert main(["svg", "verify", "--input", str(marked), "--secret", "key"]) == (
        0 if structural else 1
    )
    assert json.loads(capsys.readouterr().out)["content_matches"] is None


@pytest.mark.parametrize("modality", ["sbom", "svg"])
def test_new_command_help(modality: str) -> None:
    result = cli(modality, "--help")
    assert result.returncode == 0 and "verify" in result.stdout
