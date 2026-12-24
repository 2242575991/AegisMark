"""Reproduce the two-profile calibration without hiding any tested cases.

Run from the repository root: ``python examples/compare_strengths.py``.
This is an engineering comparison on synthetic fixtures, not a tuning claim
for unseen natural images. Both profiles keep the same payload and ECC budget.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aegismark.benchmark.attacks import image_attacks
from aegismark.benchmark.metrics import psnr, ssim
from aegismark.benchmark.runner import BENCHMARK_EPOCH, BENCHMARK_KEY
from aegismark.benchmark.samples import make_samples
from aegismark.image import BlindWatermarker
from aegismark.io_utils import atomic_write


def main() -> None:
    """Save all 72 comparison rows using fixed fixtures and payloads."""
    rows: list[dict[str, Any]] = []
    for strength in (28.0, 36.0):
        marker = BlindWatermarker(BENCHMARK_KEY, strength)
        for name, image in make_samples().items():
            marked = marker.embed(image, "SEU-CyberSec", name, BENCHMARK_EPOCH)
            for attack in image_attacks():
                result = marker.extract(attack.transform(marked))
                rows.append(
                    {
                        "strength": strength,
                        "sample": name,
                        "attack": attack.name,
                        "recovered": result.detected,
                        "embedding_psnr_db": psnr(image, marked),
                        "embedding_ssim": ssim(image, marked),
                        "p_value": result.p_value,
                    }
                )
    output = Path(__file__).with_name("strength_comparison.json")
    atomic_write(
        output, (json.dumps(rows, indent=2, allow_nan=False) + "\n").encode("utf-8")
    )
    print(f"Saved {len(rows)} measured cases to {output}")


if __name__ == "__main__":
    main()
