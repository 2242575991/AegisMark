"""Original deterministic image fixtures shared across integration tests."""

from __future__ import annotations

import io
import wave

import numpy as np
import pytest
from PIL import Image

from aegismark.benchmark.samples import make_samples


@pytest.fixture(scope="session")
def samples() -> dict[str, Image.Image]:
    return make_samples()


@pytest.fixture(scope="session")
def audio_wav() -> bytes:
    """Non-musical, seeded PCM test noise; no external recording is used."""
    from aegismark.audio.wav_watermark import MIN_SAMPLES

    values = np.random.default_rng(2027).normal(0, 2400, MIN_SAMPLES + 2048)
    stream = io.BytesIO()
    with wave.open(stream, "wb") as output:
        output.setparams((1, 2, 44100, 0, "NONE", "not compressed"))
        output.writeframes(np.rint(values).astype("<i2").tobytes())
    return stream.getvalue()
