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
    assert "0.2.0" in cli("--version").stdout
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
