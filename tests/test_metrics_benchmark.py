"""Metrics have known invariants; benchmark integration emits real artifacts."""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from aegismark.benchmark.metrics import bit_metrics, psnr, ssim
from aegismark.benchmark.runner import run_benchmark


def test_quality_metric_invariants() -> None:
    image = Image.new("RGB", (64, 64), (100, 120, 140))
    assert math.isinf(psnr(image, image))
    assert abs(ssim(image, image) - 1) < 1e-10
    shifted = Image.fromarray(np.asarray(image) + np.uint8(1))
    assert psnr(image, shifted) == pytest.approx(20 * math.log10(255))
    assert ssim(image, shifted) < 1


def test_ber_nc_and_erasure_coverage() -> None:
    a = np.array([0, 1, 0, 1], dtype=np.uint8)
    b = np.array([0, 1, 1, 1], dtype=np.uint8)
    assert bit_metrics(a, b) == (0.25, 0.5, 1.0)
    assert bit_metrics(a, b, np.array([True, True, False, False])) == (0.0, 1.0, 0.5)


def test_full_benchmark_artifacts(tmp_path: Path) -> None:
    report = run_benchmark(tmp_path)
    assert report["summary"]["image_cases"] == 36
    assert report["summary"]["image_recovered"] == 36
    assert report["summary"]["minimum_embedding_psnr_db"] >= 38
    assert (
        report["summary"]["source_expectations_met"]
        == report["summary"]["source_cases"]
    )
    assert report["summary"]["control_false_positives"] == 0
    assert report["tamper"]["mask_iou"] == 1.0
    assert (
        json.loads((tmp_path / "benchmark.json").read_text(encoding="utf-8"))[
            "schema_version"
        ]
        == 1
    )
    assert (tmp_path / "fixtures" / "heatmap.png").exists()
    assert "unicode_sanitization" in (tmp_path / "benchmark_report.md").read_text(
        encoding="utf-8"
    )
