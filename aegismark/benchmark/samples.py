"""Original procedural fixtures; no downloaded or third-party image assets."""

from __future__ import annotations

import numpy as np
from PIL import Image, ImageDraw
from scipy.ndimage import gaussian_filter


def make_samples(size: int = 512, seed: int = 2027) -> dict[str, Image.Image]:
    """Generate a smooth scene, a textured surface and a sharp technical card."""
    if size < 176:
        raise ValueError("sample size must be >= 176")
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:size, 0:size] / size
    cloud = gaussian_filter(rng.normal(size=(size, size)), size / 45)
    cloud = cloud / max(float(cloud.std()), 1e-12)
    sea = np.stack(
        [
            70 + 85 * (1 - y) + 9 * cloud,
            110 + 65 * (1 - y) + 7 * cloud,
            145 + 55 * (1 - y) + 6 * cloud,
        ],
        axis=2,
    )
    waves = 9 * np.sin(110 * y + 7 * np.sin(12 * x)) * (y > 0.52)
    sea += waves[..., None]
    harbor = Image.fromarray(np.clip(sea, 15, 240).astype(np.uint8))
    draw = ImageDraw.Draw(harbor)
    draw.ellipse(
        (int(size * 0.72), int(size * 0.1), int(size * 0.84), int(size * 0.22)),
        fill=(236, 214, 151),
    )
    draw.polygon(
        [
            (0, int(size * 0.62)),
            (int(size * 0.22), int(size * 0.44)),
            (int(size * 0.4), int(size * 0.63)),
        ],
        fill=(54, 84, 91),
    )
    draw.polygon(
        [
            (int(size * 0.46), int(size * 0.7)),
            (int(size * 0.76), int(size * 0.7)),
            (int(size * 0.7), int(size * 0.76)),
            (int(size * 0.51), int(size * 0.76)),
        ],
        fill=(75, 64, 55),
    )
    draw.polygon(
        [
            (int(size * 0.61), int(size * 0.39)),
            (int(size * 0.61), int(size * 0.68)),
            (int(size * 0.46), int(size * 0.68)),
        ],
        fill=(222, 226, 214),
    )
    base = gaussian_filter(rng.normal(size=(size, size)), 1.1)
    base /= base.std()
    pattern = 12 * np.sin(55 * x) * np.cos(39 * y) + 20 * base
    texture = np.stack(
        [118 + pattern, 136 + 0.8 * pattern, 108 + 0.65 * pattern], axis=2
    )
    textured = Image.fromarray(np.clip(texture, 20, 235).astype(np.uint8))
    card = Image.new("RGB", (size, size), (220, 229, 234))
    draw = ImageDraw.Draw(card)
    for row in range(4):
        for col in range(4):
            x0, y0 = int(size * (0.06 + col * 0.23)), int(size * (0.12 + row * 0.21))
            draw.rounded_rectangle(
                (x0, y0, x0 + int(size * 0.18), y0 + int(size * 0.14)),
                radius=8,
                fill=(64 + row * 22, 98 + col * 18, 133),
            )
            draw.text(
                (x0 + 8, y0 + 8), f"NODE {row * 4 + col:02d}", fill=(231, 237, 241)
            )
    draw.text(
        (int(size * 0.06), int(size * 0.04)),
        "AegisMark / Provenance Graph",
        fill=(40, 60, 76),
    )
    return {"harbor": harbor, "texture": textured, "diagram": card}
