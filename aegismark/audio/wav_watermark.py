"""Keyed FFT spread-projection QIM for PCM WAV; no original audio is needed.

Sixteen interleaved ECC bits occupy disjoint groups of sixteen mid-band bins
per 1024-sample frame. Each group uses a keyed bipolar spreading sequence.
The QIM step is normalized by the energy of *unmodified* frequency bins, so
gentle amplitude scaling does not move the decision lattice. This is an
engineering watermark, not an inaudibility or arbitrary-edit survival guarantee.
Ed25519 authenticates the embedded packet against a caller-pinned public key;
HMAC uses a full 256-bit outer tag in addition to the existing compact payload.
Detached receipts bind exact PCM, independent of RIFF metadata/chunk layout.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import math
import struct
import wave
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from numpy.typing import NDArray

from aegismark.crypto import Provenance, create_payload, derive_key, verify_payload
from aegismark.crypto.payload import Secret, keyed_bits, keyed_permutation
from aegismark.crypto.statements import sign_statement, verify_statement
from aegismark.ecc import WatermarkCodec
from aegismark.errors import CapacityError

FRAME_SIZE = 1024
BITS_PER_FRAME = 16
PACKET_BYTES = 89
REPETITION = 3
DEFAULT_STRENGTH = 0.18
MAX_WAV_BYTES = 32 * 1024 * 1024
_CODEC = WatermarkCodec(REPETITION)
_BIT_COUNT = _CODEC.encoded_size(PACKET_BYTES)
MIN_SAMPLES = math.ceil(_BIT_COUNT / BITS_PER_FRAME) * FRAME_SIZE
_DOMAIN = b"AegisMark/audio-packet/v1\0"


@dataclass(frozen=True)
class _PCM:
    samples: NDArray[np.float64]
    rate: int
    channels: int
    raw: bytes


def _read(source: bytes | str | Path) -> _PCM:
    if isinstance(source, bytes):
        raw = source
    else:
        path = Path(source)
        if path.stat().st_size > MAX_WAV_BYTES:
            raise ValueError(f"WAV exceeds {MAX_WAV_BYTES} bytes")
        raw = path.read_bytes()
    if len(raw) > MAX_WAV_BYTES:
        raise ValueError(f"WAV exceeds {MAX_WAV_BYTES} bytes")
    try:
        with wave.open(io.BytesIO(raw), "rb") as stream:
            channels, width, rate, frames, compression, _ = stream.getparams()
            if width != 2 or channels not in {1, 2} or compression != "NONE":
                raise ValueError("WAV must be uncompressed 16-bit PCM mono or stereo")
            if not 8000 <= rate <= 192000 or frames < 1:
                raise ValueError(
                    "WAV sample rate must be 8000..192000 Hz, with samples"
                )
            if frames * channels * width > MAX_WAV_BYTES:
                raise ValueError("WAV declares too many PCM samples")
            pcm = stream.readframes(frames)
            if len(pcm) != frames * channels * width:
                raise ValueError("truncated WAV PCM data")
    except (wave.Error, EOFError, struct.error) as exc:
        raise ValueError("invalid or unsupported PCM WAV") from exc
    samples = np.frombuffer(pcm, dtype="<i2").reshape(-1, channels)
    return _PCM(samples.astype(np.float64), rate, channels, pcm)


def _write(samples: NDArray[np.float64], pcm: _PCM) -> bytes:
    stream = io.BytesIO()
    with wave.open(stream, "wb") as output:
        output.setparams((pcm.channels, 2, pcm.rate, 0, "NONE", "not compressed"))
        output.writeframes(np.rint(samples).astype("<i2").tobytes())
    return stream.getvalue()


def _strength(value: float) -> float:
    if isinstance(value, bool) or not math.isfinite(value) or not 0.02 <= value <= 0.6:
        raise ValueError("strength must be finite and between 0.02 and 0.6")
    return float(value)


def _format(pcm: _PCM, strength: float) -> bytes:
    return struct.pack("!IHId", pcm.rate, pcm.channels, len(pcm.samples), strength)


def _layout(secret: Secret) -> tuple[NDArray[np.int64], NDArray[np.float64]]:
    pool = np.arange(80, 432, dtype=np.int64)
    indices = pool[keyed_permutation(len(pool), secret, "audio-bins/v1")[:256]]
    signs = np.asarray(keyed_bits(256, secret, "audio-spreading/v1"), dtype=float)
    return indices.reshape(16, 16), (signs * 2 - 1).reshape(16, 16) / 4


def _projections(
    pcm: _PCM, secret: Secret, strength: float
) -> tuple[
    NDArray[np.complex128],
    NDArray[np.int64],
    NDArray[np.float64],
    NDArray[np.float64],
    NDArray[np.float64],
]:
    if len(pcm.samples) < MIN_SAMPLES:
        raise CapacityError(f"audio needs at least {MIN_SAMPLES} samples per channel")
    indices, signs = _layout(secret)
    frames = pcm.samples[:MIN_SAMPLES].reshape(-1, FRAME_SIZE, pcm.channels)
    spectrum = np.fft.rfft(frames, axis=1)
    unused = np.ones(FRAME_SIZE // 2 + 1, dtype=bool)
    unused[indices.ravel()] = False
    # DC and Nyquist are real, and excluded from the scale estimator.
    unused[[0, -1]] = False
    reference = np.sqrt(np.mean(abs(spectrum[:, unused, :]) ** 2, axis=1))
    step = strength * np.maximum(reference, 1.0)
    projection = np.sum(spectrum[:, indices, :].real * signs[None, :, :, None], axis=2)
    return spectrum, indices, signs, step, projection


def _statement(pcm: _PCM, packet: bytes, owner: str, strength: float) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "kind": "aegismark-audio-receipt",
        "owner": owner,
        "sample_rate": pcm.rate,
        "channels": pcm.channels,
        "sample_count": len(pcm.samples),
        "strength": strength,
        "pcm_sha256": hashlib.sha256(pcm.raw).hexdigest(),
        "packet_hex": packet.hex(),
    }


@dataclass(frozen=True)
class AudioDetection:
    """Authenticated provenance; content integrity requires a separate receipt."""

    detected: bool
    authenticated: bool
    provenance: Provenance | None = None
    algorithm: str | None = None
    corrected_words: int = 0
    reason: str = ""
    packet: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "detected": self.detected,
            "authenticated": self.authenticated,
            "provenance": self.provenance.to_dict() if self.provenance else None,
            "algorithm": self.algorithm,
            "corrected_words": self.corrected_words,
            "content_matches": None,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class AudioEmbedding:
    """Serialized WAV and detached exact-PCM receipt, with measured SNR."""

    wav_bytes: bytes
    receipt: dict[str, Any]
    snr_db: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "snr_db": self.snr_db,
            "receipt": self.receipt,
            "size_bytes": len(self.wav_bytes),
        }


def audio_capacity(source: bytes | str | Path) -> dict[str, Any]:
    """Describe the fixed v1 profile without attempting to decode a packet."""
    pcm = _read(source)
    return {
        "sample_rate": pcm.rate,
        "channels": pcm.channels,
        "sample_count": len(pcm.samples),
        "duration_seconds": len(pcm.samples) / pcm.rate,
        "minimum_samples": MIN_SAMPLES,
        "minimum_duration_seconds": MIN_SAMPLES / pcm.rate,
        "available": len(pcm.samples) >= MIN_SAMPLES,
        "packet_bytes": PACKET_BYTES,
    }


def embed_audio(
    source: bytes | str | Path,
    secret: Secret,
    owner: str,
    asset_id: str | None = None,
    timestamp: int | None = None,
    *,
    strength: float = DEFAULT_STRENGTH,
    signing_key: bytes | None = None,
) -> AudioEmbedding:
    """Embed a deterministic packet when asset_id and timestamp are explicit.

    Output preserves sample count, rate and channels; ancillary RIFF chunks are
    not copied. Silent carriers and clipping are rejected before returning bytes.
    """
    strength = _strength(strength)
    pcm = _read(source)
    payload = create_payload(secret, owner, asset_id, timestamp)
    prefix = b"AW\x01" + (b"E" if signing_key is not None else b"H") + payload
    message = _DOMAIN + _format(pcm, strength) + prefix
    public_key = None
    if signing_key is not None:
        key = serialization.load_pem_private_key(signing_key, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("signing key must be Ed25519")
        signature = key.sign(message)
        public_key = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    else:
        signature = hmac.digest(
            derive_key(secret, "audio-packet/v1"), message, "sha256"
        ) + bytes(32)
    packet = prefix + signature
    bits = _CODEC.encode(packet)
    spectrum, indices, signs, step, projection = _projections(pcm, secret, strength)
    if np.any(
        np.mean(
            pcm.samples[:MIN_SAMPLES].reshape(-1, FRAME_SIZE, pcm.channels) ** 2, axis=1
        )
        < 16
    ):
        raise ValueError("audio carrier contains silent or near-silent frames")
    padded = np.pad(bits, (0, spectrum.shape[0] * 16 - len(bits)))
    symbols = padded.reshape(-1, 16, 1)
    scaled = projection / step[:, None, :]
    target = 2 * np.rint((scaled - symbols) / 2) + symbols
    delta = (target - scaled) * step[:, None, :]
    spectrum[:, indices, :] += delta[:, :, None, :] * signs[None, :, :, None]
    marked = pcm.samples.copy()
    marked[:MIN_SAMPLES] = np.fft.irfft(spectrum, n=FRAME_SIZE, axis=1).reshape(
        -1, pcm.channels
    )
    if np.any(marked < -32768) or np.any(marked > 32767):
        raise ValueError(
            "audio watermark would clip PCM; reduce input amplitude or strength"
        )
    raw = _write(marked, pcm)
    detection = extract_audio(raw, secret, strength=strength, public_key=public_key)
    if not detection.detected:
        raise ValueError(
            "PCM quantization prevented reliable embedding; increase strength"
        )
    output = _read(raw)
    noise = float(np.mean((pcm.samples - output.samples) ** 2))
    power = float(np.mean(pcm.samples**2))
    snr_db = 10 * math.log10(power / noise) if noise else 300.0
    receipt = sign_statement(
        _statement(output, packet, owner, strength),
        "audio-receipt",
        secret=secret if signing_key is None else None,
        signing_key=signing_key,
    )
    return AudioEmbedding(raw, receipt, snr_db)


def extract_audio(
    source: bytes | str | Path,
    secret: Secret,
    *,
    strength: float = DEFAULT_STRENGTH,
    public_key: bytes | None = None,
) -> AudioDetection:
    """Blind extraction; malformed WAV/profile raises, absent evidence fails cleanly."""
    strength = _strength(strength)
    pcm = _read(source)
    if len(pcm.samples) < MIN_SAMPLES:
        return AudioDetection(False, False, reason="insufficient audio capacity")
    _, _, _, step, projection = _projections(pcm, secret, strength)
    scaled = projection / step[:, None, :]
    rounded = np.rint(scaled)
    votes = (rounded.astype(np.int64) % 2).astype(np.uint8)
    confidence = np.maximum(0, 1 - 2 * abs(scaled - rounded))
    # Independent stereo observations vote together before the existing ECC.
    weighted = np.sum((votes.astype(float) * 2 - 1) * confidence, axis=2)
    bits = (weighted.ravel()[:_BIT_COUNT] > 0).astype(np.uint8)
    try:
        decoded = _CODEC.decode(bits, abs(weighted.ravel()[:_BIT_COUNT]))
        packet = decoded.data
        if packet[:3] != b"AW\x01" or packet[3:4] not in {b"H", b"E"}:
            raise ValueError("no authenticated audio watermark for this key/profile")
        prefix, signature = packet[:25], packet[25:]
        message = _DOMAIN + _format(pcm, strength) + prefix
        if packet[3:4] == b"E":
            if public_key is None:
                raise ValueError(
                    "provide a trusted Ed25519 public key for audio extraction"
                )
            key = serialization.load_pem_public_key(public_key)
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError("public key must be Ed25519")
            key.verify(signature, message)
            algorithm = "Ed25519"
        else:
            expected = hmac.digest(
                derive_key(secret, "audio-packet/v1"), message, "sha256"
            ) + bytes(32)
            if not hmac.compare_digest(signature, expected):
                raise ValueError("audio HMAC-SHA256 authentication failed")
            algorithm = "HMAC-SHA256"
        provenance = verify_payload(packet[4:25], secret)
        return AudioDetection(
            True, True, provenance, algorithm, decoded.corrected_words, packet=packet
        )
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm) as exc:
        return AudioDetection(
            False, False, reason=str(exc) or "audio signature verification failed"
        )


def verify_audio(
    source: bytes | str | Path,
    secret: Secret,
    receipt: Mapping[str, Any] | None = None,
    *,
    strength: float = DEFAULT_STRENGTH,
    public_key: bytes | None = None,
) -> dict[str, Any]:
    """Authenticate provenance and optionally check a signed exact-PCM receipt."""
    detection = extract_audio(source, secret, strength=strength, public_key=public_key)
    result = {
        **detection.to_dict(),
        "verification_passed": detection.detected,
        "verification_scope": "provenance",
        "signature_valid": None,
        "key_trusted": None,
    }
    if receipt is None:
        return result
    result.update(
        verification_passed=False, content_matches=False, verification_scope="exact-pcm"
    )
    trust = verify_statement(
        receipt, "audio-receipt", secret=secret, public_key=public_key
    )
    result.update(trust)
    result["verification_passed"] = False
    if not trust["verification_passed"] or not detection.detected:
        result["reason"] = trust["reason"] or detection.reason
        return result
    statement = receipt["statement"]
    pcm = _read(source)
    owner = statement.get("owner")
    if not isinstance(owner, str) or not owner.strip() or detection.packet is None:
        result["reason"] = "invalid audio receipt owner"
        return result
    expected = _statement(pcm, detection.packet, owner, _strength(strength))
    if (
        dict(statement) != expected
        or hashlib.sha256(owner.encode()).digest()[:4] != detection.packet[11:15]
    ):
        result["reason"] = "audio PCM or provenance does not match the receipt"
        return result
    result.update(verification_passed=True, content_matches=True, reason="")
    return result
