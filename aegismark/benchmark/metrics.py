"""Explicit metric definitions used by tests and generated benchmark reports."""

from __future__ import annotations

import math

import numpy as np
from numpy.typing import NDArray
from PIL import Image
from scipy.ndimage import gaussian_filter

from aegismark.image.blind_watermark import luminance


def psnr(original: Image.Image, changed: Image.Image) -> float:
    """RGB PSNR in dB (8-bit peak 255), excluding alpha from both images."""
    if original.size != changed.size:
        raise ValueError("PSNR images must have equal dimensions")
    a = np.asarray(original.convert("RGB"), dtype=np.float64)
    b = np.asarray(changed.convert("RGB"), dtype=np.float64)
    mse = float(np.mean((a - b) ** 2))
    return math.inf if mse == 0 else 10 * math.log10(255**2 / mse)


def ssim(original: Image.Image, changed: Image.Image) -> float:
    """Single-scale luminance SSIM, Gaussian 11x11 window, sigma 1.5.

    Population variances, K1=.01, K2=.03, L=255; discard the five-pixel border.
    """
    if original.size != changed.size:
        raise ValueError("SSIM images must have equal dimensions")
    a, b = luminance(original), luminance(changed)
    mu_a = gaussian_filter(a, 1.5, truncate=3.5)
    mu_b = gaussian_filter(b, 1.5, truncate=3.5)
    var_a = np.maximum(0, gaussian_filter(a * a, 1.5, truncate=3.5) - mu_a**2)
    var_b = np.maximum(0, gaussian_filter(b * b, 1.5, truncate=3.5) - mu_b**2)
    covariance = gaussian_filter(a * b, 1.5, truncate=3.5) - mu_a * mu_b
    c1, c2 = (0.01 * 255) ** 2, (0.03 * 255) ** 2
    value = ((2 * mu_a * mu_b + c1) * (2 * covariance + c2)) / (
        (mu_a**2 + mu_b**2 + c1) * (var_a + var_b + c2)
    )
    return float(value[5:-5, 5:-5].mean() if min(a.shape) > 10 else value.mean())


def bit_metrics(
    expected: NDArray[np.uint8],
    observed: NDArray[np.uint8],
    valid: NDArray[np.bool_] | None = None,
) -> tuple[float | None, float | None, float]:
    """BER and bipolar normalized correlation on observed (non-erased) bits.

    NC is the mean product of {-1,+1} bits and equals 1 - 2*BER. Coverage is
    reported separately; an erased crop region never silently counts as correct.
    """
    if expected.shape != observed.shape or expected.ndim != 1:
        raise ValueError("bit arrays must be one-dimensional with equal shape")
    selected = np.ones(expected.shape, dtype=bool) if valid is None else valid
    if selected.shape != expected.shape:
        raise ValueError("valid mask shape must match the bit arrays")
    coverage = float(selected.mean()) if len(selected) else 0.0
    if not selected.any():
        return None, None, coverage
    ber = float(np.mean(expected[selected] != observed[selected]))
    return ber, 1 - 2 * ber, coverage
