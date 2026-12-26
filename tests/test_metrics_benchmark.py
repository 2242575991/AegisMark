"""Metrics have known invariants; benchmark integration emits real artifacts."""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pytest
from PIL import Image

from aegismark.benchmark.attacks import (
    center_crop,
    gaussian_blur,
    image_attacks,
    rotate,
    salt_and_pepper,
)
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
    assert report["summary"]["image_cases"] == 60
    assert report["summary"]["image_recovered"] == sum(
        r["recovery_success"] for r in report["image_results"]
    )
    assert (
        sum(
            r["recovery_success"]
            for r in report["image_results"]
            if r["attack"] in LEGACY_ATTACKS
        )
        == 36
    )
    assert report["summary"]["rotation_cases"] == 9
    assert report["summary"]["vector_expectations_met"] == 5
    for row in report["image_results"]:
        if row["rotation_aware"]:
            assert row["rotation_degrees"] in {-2, 2, 5}
            assert isinstance(row["baseline_recovery_success"], bool)
            if row["recovery_success"]:
                assert row["rotation_error_degrees"] == 0
        else:
            assert row["baseline_recovery_success"] == row["recovery_success"]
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
        == 2
    )
    assert (tmp_path / "fixtures" / "heatmap.png").exists()
    assert "unicode_sanitization" in (tmp_path / "benchmark_report.md").read_text(
        encoding="utf-8"
    )


LEGACY_ATTACKS = {
    "identity",
    "jpeg_q85",
    "jpeg_q65",
    "jpeg_q50",
    "gaussian_sigma3",
    "gaussian_sigma6",
    "median_3x3",
    "resize_restore_075",
    "center_crop_area10",
    "edge_crop_area10",
    "brightness_110",
    "contrast_110",
}


@pytest.mark.parametrize("fraction", [0.10, 0.20])
def test_center_crop_removes_measured_area(fraction: float) -> None:
    image = Image.new("RGB", (512, 512))
    cropped = center_crop(image, fraction)
    assert cropped.width < 512 and cropped.height < 512
    assert 1 - cropped.width * cropped.height / (512**2) == pytest.approx(
        fraction, abs=0.004
    )


@pytest.mark.parametrize("radius", [0.0, 0.8, 1.2])
def test_blur_is_deterministic_and_reduces_impulse(radius: float) -> None:
    image = Image.new("RGB", (32, 32))
    image.putpixel((16, 16), (255, 255, 255))
    output = gaussian_blur(image, radius)
    assert output.tobytes() == gaussian_blur(image, radius).tobytes()
    assert output.size == image.size
    assert (output.getpixel((16, 16))[0] < 255) is (radius > 0)


@pytest.mark.parametrize("fraction", [0, 0.005, 0.01, 1])
def test_salt_pepper_exact_fraction_and_seed(fraction: float) -> None:
    source = Image.new("RGB", (100, 100), (128, 128, 128))
    output = salt_and_pepper(source, fraction)
    array = np.asarray(output)
    mask = np.any(array != 128, axis=2)
    assert int(mask.sum()) == round(fraction * 10_000)
    assert set(np.unique(array[mask])).issubset({0, 255})
    assert output.tobytes() == salt_and_pepper(source, fraction).tobytes()
    assert source.getpixel((50, 50)) == (128, 128, 128)


@pytest.mark.parametrize("degrees", [2, -2, 5])
def test_rotations_are_actual_same_canvas_transforms(degrees: float) -> None:
    source = Image.new("RGB", (100, 100), (255, 255, 255))
    source.putpixel((50, 10), (0, 0, 0))
    output = rotate(source, degrees)
    assert output.size == source.size and output.tobytes() != source.tobytes()
    assert output.tobytes() == rotate(source, degrees).tobytes()


@pytest.mark.parametrize(
    "operation,value",
    [
        (gaussian_blur, -1),
        (gaussian_blur, float("nan")),
        (gaussian_blur, float("inf")),
        (salt_and_pepper, -0.1),
        (salt_and_pepper, 1.1),
        (salt_and_pepper, float("nan")),
        (rotate, 46),
        (rotate, float("nan")),
        (rotate, float("inf")),
    ],
)
def test_degradation_validation(operation, value) -> None:
    with pytest.raises(ValueError):
        operation(Image.new("RGB", (16, 16)), value)


def test_attack_matrix_is_fixed_and_unique() -> None:
    attacks = image_attacks()
    names = [a.name for a in attacks]
    assert len(names) == len(set(names)) == 20
    assert {a.rotation_degrees for a in attacks if a.rotation_degrees is not None} == {
        -2,
        2,
        5,
    }
