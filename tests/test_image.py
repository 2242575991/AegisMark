"""Blind extraction on actual transformed, metadata-free images."""

from __future__ import annotations

import io

import numpy as np
import pytest
from PIL import Image

from aegismark.benchmark.attacks import ImageAttack, image_attacks
from aegismark.benchmark.metrics import psnr
from aegismark.errors import CapacityError
from aegismark.image import BlindWatermarker
from aegismark.image.blind_watermark import haar_ll

SECRET = "image-regression-key-2027"


@pytest.fixture(scope="module")
def marked_samples(samples: dict[str, Image.Image]) -> dict[str, Image.Image]:
    marker = BlindWatermarker(SECRET)
    return {
        name: marker.embed(image, "SEU-CyberSec", name, 2027)
        for name, image in samples.items()
    }


@pytest.mark.parametrize("name", ["harbor", "texture", "diagram"])
def test_image_psnr_and_metadata_independence(
    samples: dict[str, Image.Image],
    marked_samples: dict[str, Image.Image],
    name: str,
) -> None:
    assert psnr(samples[name], marked_samples[name]) >= 38
    stream = io.BytesIO()
    marked_samples[name].save(stream, format="PNG")
    stream.seek(0)
    with Image.open(stream) as reopened:
        reopened.info.clear()
        result = BlindWatermarker(SECRET).extract(reopened)
    assert result.detected and result.authenticated and result.p_value < 1e-6


@pytest.mark.parametrize("name", ["harbor", "texture", "diagram"])
@pytest.mark.parametrize("attack", image_attacks(), ids=lambda attack: attack.name)
def test_blind_standard_transform_matrix(
    marked_samples: dict[str, Image.Image],
    name: str,
    attack: ImageAttack,
) -> None:
    result = BlindWatermarker(SECRET).extract(
        attack.transform(marked_samples[name]),
        allow_rotation=attack.rotation_degrees is not None,
    )
    # Measured losses for this fixed test key/payload remain regression cases.
    # They do not assert a failure for all keys, images or payloads.
    expected_loss = attack.name == "salt_pepper_010" or (
        attack.name == "gaussian_blur_12" and name == "texture"
    )
    assert result.detected is not expected_loss, (name, attack.name, result.to_dict())
    if expected_loss:
        assert not result.authenticated or result.p_value >= 1e-6
        return


@pytest.mark.parametrize("mode", ["RGB", "RGBA", "L", "LA"])
def test_arbitrary_dimensions_and_modes(
    samples: dict[str, Image.Image], mode: str
) -> None:
    image = samples["harbor"].resize((317, 301)).convert(mode)
    marker = BlindWatermarker(SECRET)
    marked = marker.embed(image, "owner", "asset", 0)
    assert marked.size == image.size and marked.mode == image.mode
    if mode in {"RGBA", "LA"}:
        assert np.array_equal(np.asarray(image)[..., -1], np.asarray(marked)[..., -1])
    assert marker.extract(marked).detected


def test_wrong_key_and_unmarked_do_not_authenticate(
    samples: dict[str, Image.Image],
    marked_samples: dict[str, Image.Image],
) -> None:
    assert (
        not BlindWatermarker("different-key").extract(marked_samples["harbor"]).detected
    )
    assert not BlindWatermarker(SECRET).extract(samples["harbor"]).authenticated


def test_capacity_and_haar_validation() -> None:
    with pytest.raises(CapacityError):
        BlindWatermarker(SECRET).embed(Image.new("RGB", (80, 80)), "owner")
    with pytest.raises(ValueError):
        haar_ll(np.zeros((7, 8)))
