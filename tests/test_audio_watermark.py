"""Real PCM transforms, pinned signatures, exact receipts and format boundaries."""

from __future__ import annotations

import copy
import hashlib
import io
import struct
import wave
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from aegismark.audio import audio_capacity, embed_audio, extract_audio, verify_audio
from aegismark.audio.wav_watermark import MAX_WAV_BYTES, MIN_SAMPLES, AudioEmbedding
from aegismark.crypto import generate_ed25519_keypair, verify_payload
from aegismark.errors import CapacityError

KEY = "audio-regression-key"
EPOCH = 1_700_000_000


def pcm_wav(samples: np.ndarray, rate: int = 44100, width: int = 2) -> bytes:
    values = np.asarray(samples)
    stream = io.BytesIO()
    with wave.open(stream, "wb") as output:
        channels = values.shape[1] if values.ndim == 2 else 1
        output.setparams((channels, width, rate, 0, "NONE", "not compressed"))
        output.writeframes(np.rint(values).astype("<i2").tobytes())
    return stream.getvalue()


def read_pcm(raw: bytes) -> tuple[np.ndarray, int]:
    with wave.open(io.BytesIO(raw), "rb") as source:
        values = np.frombuffer(source.readframes(source.getnframes()), dtype="<i2")
        return values.reshape(-1, source.getnchannels()).astype(
            float
        ), source.getframerate()


@pytest.fixture(scope="module", params=[(8000, 1), (22050, 2), (44100, 1), (48000, 2)])
def carrier(request) -> bytes:
    rate, channels = request.param
    values = np.random.default_rng(125).normal(0, 3000, (MIN_SAMPLES + 2048, channels))
    return pcm_wav(values, rate)


@pytest.fixture(scope="module", params=["hmac", "ed25519"])
def marked(request, carrier: bytes) -> tuple[bytes, AudioEmbedding, bytes | None]:
    keys = generate_ed25519_keypair() if request.param == "ed25519" else None
    result = embed_audio(
        carrier, KEY, "梁子恒", "audio", EPOCH, signing_key=keys[0] if keys else None
    )
    return carrier, result, keys[1] if keys else None


@pytest.mark.parametrize(
    "transform", ["none", "scale90", "scale110", "noise5", "noise15", "recontainer"]
)
def test_blind_recovery_and_exact_receipt(marked, transform: str) -> None:
    source, embedded, public = marked
    values, rate = read_pcm(embedded.wav_bytes)
    if transform.startswith("scale"):
        values *= int(transform[5:]) / 100
    elif transform.startswith("noise"):
        values += np.random.default_rng(18).normal(0, int(transform[5:]), values.shape)
    raw = pcm_wav(values, rate)
    if transform == "recontainer":
        # Unknown RIFF chunk changes the file hash, with PCM unchanged.
        chunk = b"JUNK" + struct.pack("<I", 4) + b"test"
        raw = (
            raw[:4]
            + struct.pack("<I", len(raw) - 8 + len(chunk))
            + raw[8:12]
            + chunk
            + raw[12:]
        )
        assert (
            hashlib.sha256(raw).digest() != hashlib.sha256(embedded.wav_bytes).digest()
        )
    result = extract_audio(raw, KEY, public_key=public)
    assert result.detected and result.authenticated and result.provenance
    assert (
        result.provenance.owner_id == hashlib.sha256("梁子恒".encode()).hexdigest()[:8]
    )
    assert result.provenance.timestamp == EPOCH
    assert result.to_dict()["content_matches"] is None
    exact = verify_audio(raw, KEY, embedded.receipt, public_key=public)
    unchanged = transform in {"none", "recontainer"}
    assert exact["verification_passed"] is unchanged
    assert exact["content_matches"] is unchanged
    assert embedded.snr_db > 28
    assert audio_capacity(raw)["sample_count"] == audio_capacity(source)["sample_count"]


@pytest.mark.parametrize(
    "damage",
    [
        "wrong-secret",
        "wrong-strength",
        "silence",
        "random-replacement",
        "trim",
        "rate-change",
    ],
)
def test_negative_controls(marked, damage: str) -> None:
    _, embedded, public = marked
    raw = embedded.wav_bytes
    values, rate = read_pcm(raw)
    secret, strength = KEY, 0.18
    if damage == "wrong-secret":
        secret = "wrong-secret"
    elif damage == "wrong-strength":
        strength = 0.25
    elif damage == "silence":
        values[:] = 0
    elif damage == "random-replacement":
        values = np.random.default_rng(2).normal(0, 3000, values.shape)
    elif damage == "trim":
        values = values[4096:]
    else:
        rate = 16000 if rate != 16000 else 44100
    raw = pcm_wav(values, rate)
    result = extract_audio(raw, secret, strength=strength, public_key=public)
    assert not result.detected and not result.authenticated and result.reason
    assert not verify_audio(
        raw, secret, embedded.receipt, strength=strength, public_key=public
    )["verification_passed"]


def test_determinism_quality_and_tail_preservation(
    audio_wav: bytes, tmp_path: Path
) -> None:
    first = embed_audio(audio_wav, KEY, "owner", "asset", EPOCH)
    second = embed_audio(audio_wav, KEY, "owner", "asset", EPOCH)
    assert first == second
    source, _ = read_pcm(audio_wav)
    output, _ = read_pcm(first.wav_bytes)
    assert np.array_equal(source[MIN_SAMPLES:], output[MIN_SAMPLES:])
    measured = 10 * np.log10(np.mean(source**2) / np.mean((source - output) ** 2))
    assert first.snr_db == pytest.approx(measured)
    path = tmp_path / "audio.wav"
    path.write_bytes(first.wav_bytes)
    assert extract_audio(path, KEY).detected
    scope = verify_audio(str(path), KEY)
    assert (
        scope["verification_scope"] == "provenance" and scope["content_matches"] is None
    )
    assert first.to_dict()["snr_db"] == first.snr_db


@pytest.mark.parametrize("strength", [0.02, 0.08, 0.3, 0.6])
def test_configurable_strength(audio_wav: bytes, strength: float) -> None:
    result = embed_audio(audio_wav, KEY, "owner", "asset", EPOCH, strength=strength)
    assert extract_audio(result.wav_bytes, KEY, strength=strength).detected


@pytest.mark.parametrize("strength", [0, -1, 0.61, float("nan"), float("inf"), True])
def test_invalid_strength(audio_wav: bytes, strength: float) -> None:
    for operation in (embed_audio, extract_audio):
        with pytest.raises(ValueError, match="strength"):
            if operation is embed_audio:
                operation(audio_wav, KEY, "owner", strength=strength)
            else:
                operation(audio_wav, KEY, strength=strength)


@pytest.mark.parametrize(
    "raw", [b"", b"not a WAV", b"RIFF\x00\x00\x00\x00WAVE", b"RIFF" + bytes(24)]
)
def test_invalid_wav(raw: bytes) -> None:
    with pytest.raises(ValueError):
        extract_audio(raw, KEY)


@pytest.mark.parametrize(
    "width,channels,rate",
    [(1, 1, 44100), (3, 1, 44100), (2, 3, 44100), (2, 1, 7999), (2, 1, 192001)],
)
def test_unsupported_pcm(width: int, channels: int, rate: int) -> None:
    raw = pcm_wav(np.zeros((100, channels)), rate, width)
    with pytest.raises(ValueError, match="PCM|sample rate"):
        audio_capacity(raw)


def test_capacity_silence_clipping_and_truncation(audio_wav: bytes) -> None:
    short = pcm_wav(np.zeros(MIN_SAMPLES - 1))
    assert not audio_capacity(short)["available"]
    assert not extract_audio(short, KEY).detected
    with pytest.raises(CapacityError):
        embed_audio(short, KEY, "owner")
    with pytest.raises(ValueError, match="silent"):
        embed_audio(pcm_wav(np.zeros(MIN_SAMPLES)), KEY, "owner")
    values, _ = read_pcm(audio_wav)
    values[100, 0] = 32767
    # Saturated positive DC ensures a positive watermark increment clips.
    with pytest.raises(ValueError, match="clip"):
        embed_audio(pcm_wav(np.full(MIN_SAMPLES, 32767)), KEY, "owner")
    with pytest.raises(ValueError, match="truncated"):
        audio_capacity(audio_wav[:-8])


def test_input_byte_cap_and_declared_frame_cap(
    audio_wav: bytes, tmp_path: Path
) -> None:
    with pytest.raises(ValueError, match="exceeds"):
        audio_capacity(bytes(MAX_WAV_BYTES + 1))
    path = tmp_path / "oversize.wav"
    with path.open("wb") as output:
        output.truncate(MAX_WAV_BYTES + 1)
    with pytest.raises(ValueError, match="exceeds"):
        audio_capacity(path)
    forged = bytearray(audio_wav)
    forged[40:44] = struct.pack("<I", MAX_WAV_BYTES + 2)
    with pytest.raises(ValueError, match="declares"):
        audio_capacity(bytes(forged))


@pytest.mark.parametrize(
    "field",
    [
        "owner",
        "pcm_sha256",
        "packet_hex",
        "sample_rate",
        "channels",
        "sample_count",
        "strength",
        "kind",
    ],
)
def test_receipt_metadata_tamper(audio_wav: bytes, field: str) -> None:
    embedded = embed_audio(audio_wav, KEY, "owner", "asset", EPOCH)
    receipt = copy.deepcopy(embedded.receipt)
    receipt["statement"][field] = "forged"
    result = verify_audio(embedded.wav_bytes, KEY, receipt)
    assert not result["verification_passed"] and not result["signature_valid"]


def test_ed25519_requires_pinned_key(audio_wav: bytes) -> None:
    private, public, _ = generate_ed25519_keypair()
    embedded = embed_audio(audio_wav, KEY, "owner", "asset", EPOCH, signing_key=private)
    for key in (None, generate_ed25519_keypair()[1], b"invalid PEM"):
        result = extract_audio(embedded.wav_bytes, KEY, public_key=key)
        assert not result.detected and result.reason
    assert verify_audio(embedded.wav_bytes, KEY, embedded.receipt, public_key=public)[
        "key_trusted"
    ]
    assert verify_payload(
        extract_audio(embedded.wav_bytes, KEY, public_key=public).packet[4:25], KEY
    )


@pytest.mark.parametrize("timestamp", [-1, 2**32, True, 0.5])
def test_invalid_epoch(audio_wav: bytes, timestamp: Any) -> None:
    with pytest.raises(ValueError, match="timestamp"):
        embed_audio(audio_wav, KEY, "owner", timestamp=timestamp)
