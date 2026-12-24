"""Deterministic benign signal transformations for watermark robustness tests.

These operate only on local image/text fixtures. Crop transforms really remove
pixels; they do not conceal the operation by preserving an untouched canvas.
"""

from __future__ import annotations

import io
import math
import re
from collections.abc import Callable
from dataclasses import dataclass

import numpy as np
from PIL import Image, ImageEnhance, ImageFilter


@dataclass(frozen=True)
class ImageAttack:
    """A named, reproducible transformation."""

    name: str
    transform: Callable[[Image.Image], Image.Image]


def jpeg(image: Image.Image, quality: int = 85) -> Image.Image:
    """Re-encode RGB as JPEG with explicit quality and 4:2:0 subsampling."""
    if not 1 <= quality <= 100:
        raise ValueError("JPEG quality must be between 1 and 100")
    stream = io.BytesIO()
    image.convert("RGB").save(stream, format="JPEG", quality=quality, subsampling=2)
    stream.seek(0)
    with Image.open(stream) as result:
        return result.copy()


def gaussian_noise(
    image: Image.Image, sigma: float = 3, seed: int = 2027
) -> Image.Image:
    """Add independent seeded Gaussian noise to RGB channels in 8-bit units."""
    if not math.isfinite(sigma) or sigma < 0:
        raise ValueError("sigma must be finite and nonnegative")
    array = np.asarray(image.convert("RGB"), dtype=np.float64)
    noise = np.random.default_rng(seed).normal(0, sigma, array.shape)
    return Image.fromarray(np.clip(np.rint(array + noise), 0, 255).astype(np.uint8))


def resize_restore(image: Image.Image, factor: float = 0.75) -> Image.Image:
    """Downsample and restore with Lanczos in both directions."""
    if not 0 < factor < 1:
        raise ValueError("resize factor must lie in (0, 1)")
    smaller = (
        max(1, round(image.width * factor)),
        max(1, round(image.height * factor)),
    )
    return image.resize(smaller, Image.Resampling.LANCZOS).resize(
        image.size, Image.Resampling.LANCZOS
    )


def center_crop(image: Image.Image, removed_area: float = 0.10) -> Image.Image:
    """Remove approximately 10% of area by cropping all four edges equally."""
    if not 0 < removed_area < 0.5:
        raise ValueError("removed_area must lie in (0, .5)")
    keep = math.sqrt(1 - removed_area)
    dx = round(image.width * (1 - keep) / 2)
    dy = round(image.height * (1 - keep) / 2)
    return image.crop((dx, dy, image.width - dx, image.height - dy))


def edge_crop(image: Image.Image, removed_area: float = 0.10) -> Image.Image:
    """Remove 10% of width from the right; output geometry actually changes."""
    if not 0 < removed_area < 0.5:
        raise ValueError("removed_area must lie in (0, .5)")
    return image.crop((0, 0, round(image.width * (1 - removed_area)), image.height))


def image_attacks() -> list[ImageAttack]:
    """Return the fixed benchmark matrix; no adaptive attack selection."""
    return [
        ImageAttack("identity", lambda image: image.copy()),
        ImageAttack("jpeg_q85", lambda image: jpeg(image, 85)),
        ImageAttack("jpeg_q65", lambda image: jpeg(image, 65)),
        ImageAttack("jpeg_q50", lambda image: jpeg(image, 50)),
        ImageAttack("gaussian_sigma3", lambda image: gaussian_noise(image, 3)),
        ImageAttack("gaussian_sigma6", lambda image: gaussian_noise(image, 6)),
        ImageAttack(
            "median_3x3", lambda image: image.filter(ImageFilter.MedianFilter(3))
        ),
        ImageAttack("resize_restore_075", resize_restore),
        ImageAttack("center_crop_area10", center_crop),
        ImageAttack("edge_crop_area10", edge_crop),
        ImageAttack(
            "brightness_110", lambda image: ImageEnhance.Brightness(image).enhance(1.1)
        ),
        ImageAttack(
            "contrast_110", lambda image: ImageEnhance.Contrast(image).enhance(1.1)
        ),
    ]


def truncate_text(text: str, removed_fraction: float = 0.30) -> str:
    """Keep the first 70% of visible words and their intervening markers."""
    if not 0 <= removed_fraction < 1:
        raise ValueError("removed_fraction must lie in [0, 1)")
    words = list(re.finditer(r"\S+", text))
    if not words:
        return text
    kept = max(1, math.ceil(len(words) * (1 - removed_fraction)))
    return text[: words[kept - 1].end()]
