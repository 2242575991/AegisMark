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

from aegismark import __version__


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
    assert __version__ in cli("--version").stdout
    assert "image-embed" in cli("--help").stdout


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_audio_cli_full_roundtrip(
    tmp_path: Path, audio_wav: bytes, algorithm: str
) -> None:
    from aegismark.crypto import generate_ed25519_keypair

    source, output = tmp_path / "in.wav", tmp_path / "out.wav"
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"audio-cli-secret\n")
    source.write_bytes(audio_wav)
    sign_options: list[str] = []
    verify_options: list[str] = []
    if algorithm == "ed25519":
        private, public, _ = generate_ed25519_keypair()
        (tmp_path / "private.pem").write_bytes(private)
        (tmp_path / "public.pem").write_bytes(public)
        sign_options = ["--signing-key", str(tmp_path / "private.pem")]
        verify_options = ["--public-key", str(tmp_path / "public.pem")]
    embedded = cli(
        "audio",
        "embed",
        "--input",
        str(source),
        "--output",
        str(output),
        "--secret-file",
        str(secret),
        "--owner",
        "梁子恒",
        "--asset-id",
        "demo",
        "--timestamp",
        "1700000000",
        *sign_options,
    )
    assert embedded.returncode == 0, embedded.stderr
    metadata = json.loads(embedded.stdout)
    assert metadata["snr_db"] > 28 and Path(metadata["receipt"]).exists()
    for operation in ("extract", "verify"):
        verified = cli(
            "audio",
            operation,
            "--input",
            str(output),
            "--secret-file",
            str(secret),
            *verify_options,
        )
        assert verified.returncode == 0, verified.stderr
        result = json.loads(verified.stdout)
        assert result["authenticated"]
        if operation == "verify":
            assert (
                result["content_matches"]
                and result["verification_scope"] == "exact-pcm"
            )
    wrong = cli(
        "audio", "extract", "--input", str(output), "--secret", "wrong", *verify_options
    )
    assert wrong.returncode == 1 and not json.loads(wrong.stdout)["detected"]


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_bundle_cli_roundtrip_and_inventory_changes(
    tmp_path: Path, audio_wav: bytes, algorithm: str
) -> None:
    from aegismark.crypto import generate_ed25519_keypair

    root = tmp_path / "assets"
    root.mkdir()
    (root / "audio.wav").write_bytes(audio_wav)
    (root / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "graphic.svg").write_text("<svg/>", encoding="utf-8")
    key = root / "custom-credential.txt"
    verification: list[str]
    if algorithm == "hmac":
        key.write_text("bundle-cli-secret", encoding="utf-8")
        signing = ["--secret-file", str(key)]
        verification = signing
    else:
        private, public, _ = generate_ed25519_keypair()
        key.write_bytes(private)
        (tmp_path / "public.pem").write_bytes(public)
        signing = ["--signing-key", str(key)]
        verification = ["--public-key", str(tmp_path / "public.pem")]
    created = cli(
        "bundle",
        "create",
        "--input-dir",
        str(root),
        "--owner",
        "owner",
        "--timestamp",
        "1700000000",
        *signing,
    )
    assert created.returncode == 0, created.stderr
    assert json.loads(created.stdout)["total_files"] == 3
    verified = cli("bundle", "verify", "--input-dir", str(root), *verification)
    assert verified.returncode == 0 and json.loads(verified.stdout)["files_match"]
    (root / "graphic.svg").write_text("<svg>changed</svg>", encoding="utf-8")
    failed = cli("bundle", "verify", "--input-dir", str(root), *verification)
    assert failed.returncode == 1
    assert json.loads(failed.stdout)["modified_files"] == ["graphic.svg"]


@pytest.mark.parametrize("collision", ["source", "secret", "receipt-output"])
def test_audio_cli_output_collision_is_non_destructive(
    tmp_path: Path, audio_wav: bytes, collision: str
) -> None:
    source, secret = tmp_path / "source.wav", tmp_path / "secret.wav"
    source.write_bytes(audio_wav)
    secret.write_bytes(b"key-material")
    output = (
        source
        if collision == "source"
        else secret
        if collision == "secret"
        else tmp_path / "out.wav"
    )
    extra = ["--receipt", str(output)] if collision == "receipt-output" else []
    failed = cli(
        "audio",
        "embed",
        "--input",
        str(source),
        "--output",
        str(output),
        "--secret-file",
        str(secret),
        "--owner",
        "owner",
        *extra,
    )
    assert failed.returncode == 2 and "error" in json.loads(failed.stderr)
    assert source.read_bytes() == audio_wav and secret.read_bytes() == b"key-material"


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
