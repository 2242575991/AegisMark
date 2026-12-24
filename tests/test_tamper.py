"""Authentication masks include all edge blocks and preserve alpha."""

from __future__ import annotations

import numpy as np
import pytest
from PIL import Image

from aegismark.image import TamperGuard


@pytest.mark.parametrize("mode", ["RGB", "RGBA", "L", "LA"])
def test_guard_roundtrip_and_edge_coverage(
    samples: dict[str, Image.Image], mode: str
) -> None:
    image = samples["texture"].resize((139, 151)).convert(mode)
    guard = TamperGuard("guard-key")
    marked = guard.protect(image)
    assert not guard.detect(marked).mask.any()
    array = np.asarray(marked).copy()
    if mode == "L":
        array[-10:, -10:] = 245
    else:
        array[-10:, -10:, : 1 if mode == "LA" else 3] = 245
    assert guard.detect(Image.fromarray(array)).mask[-1, -1]
    if mode in {"LA", "RGBA"}:
        assert np.array_equal(np.asarray(marked)[..., -1], np.asarray(image)[..., -1])


def test_splice_localization_exact_aligned_blocks(
    samples: dict[str, Image.Image],
) -> None:
    image = samples["texture"].resize((256, 256))
    guard = TamperGuard("guard-key")
    marked = guard.protect(image)
    array = np.asarray(marked).copy()
    array[64:128, 96:160] = [235, 35, 65]
    result = guard.detect(Image.fromarray(array))
    expected = np.zeros((256, 256), dtype=bool)
    expected[64:128, 96:160] = True
    assert np.array_equal(result.mask, expected)
    assert result.boxes == [(96, 64, 160, 128)]
    assert result.tampered_ratio == 1 / 16
    assert result.heatmap(marked).size == marked.size


def test_guard_tolerates_small_feature_shift(samples: dict[str, Image.Image]) -> None:
    guard = TamperGuard("guard-key")
    marked = guard.protect(samples["texture"].resize((128, 128)))
    array = np.asarray(marked).astype(int) + 4  # LSBs unchanged, coarse features +1.
    assert not guard.detect(Image.fromarray(array.astype(np.uint8))).mask.any()


def test_guard_rejects_wrong_key(samples: dict[str, Image.Image]) -> None:
    image = samples["harbor"].resize((96, 96))
    marked = TamperGuard("key-one").protect(image)
    assert TamperGuard("key-two").detect(marked).tampered_ratio == 1.0


def test_guard_detects_foreign_nonce_transplant(
    samples: dict[str, Image.Image],
) -> None:
    guard = TamperGuard("guard-key")
    image = samples["texture"].resize((128, 128))
    a, b = np.asarray(guard.protect(image)).copy(), np.asarray(guard.protect(image))
    a[:32, :32] = b[:32, :32]
    result = guard.detect(Image.fromarray(a))
    assert result.invalid_blocks == 1
