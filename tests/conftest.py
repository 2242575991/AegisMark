"""Original deterministic image fixtures shared across integration tests."""

from __future__ import annotations

import pytest
from PIL import Image

from aegismark.benchmark.samples import make_samples


@pytest.fixture(scope="session")
def samples() -> dict[str, Image.Image]:
    return make_samples()
