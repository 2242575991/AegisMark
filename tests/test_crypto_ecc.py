"""Protocol and ECC invariants independent of the watermark carriers."""

from __future__ import annotations

import itertools

import numpy as np
import pytest

from aegismark.crypto import PAYLOAD_SIZE, binomial_tail, create_payload, derive_key
from aegismark.crypto.payload import keyed_bits, keyed_permutation, verify_payload
from aegismark.ecc import (
    WatermarkCodec,
    deinterleave,
    hamming_decode,
    hamming_encode,
    interleave,
)
from aegismark.errors import AuthenticationError, DecodeError


def test_payload_roundtrip() -> None:
    payload = create_payload("test-secret", "SEU-CyberSec", "asset", timestamp=2027)
    assert len(payload) == PAYLOAD_SIZE == 21
    result = verify_payload(payload, "test-secret")
    assert result.timestamp == 2027 and len(result.owner_id) == 8


def test_payload_rejects_wrong_key() -> None:
    with pytest.raises(AuthenticationError):
        verify_payload(create_payload("secret", "owner"), "other")


def test_every_single_bit_payload_edit_rejected() -> None:
    payload = create_payload("secret", "owner", "id", 0)
    for i in range(len(payload) * 8):
        changed = bytearray(payload)
        changed[i // 8] ^= 1 << (i % 8)
        with pytest.raises(AuthenticationError):
            verify_payload(bytes(changed), "secret")


@pytest.mark.parametrize("value", [b"", b"x", b"x" * 22])
def test_payload_lengths(value: bytes) -> None:
    with pytest.raises(AuthenticationError):
        verify_payload(value, "key")


def test_key_separation_and_permutation() -> None:
    assert derive_key("key", "payload") != derive_key("key", "embedding")
    assert derive_key("key", "embedding", 64)[:32] == derive_key("key", "embedding")
    assert sorted(keyed_permutation(100, "key", "test")) == list(range(100))
    assert keyed_bits(97, "key", "test") == keyed_bits(97, "key", "test")
    with pytest.raises(ValueError):
        derive_key("", "embedding")


def test_exact_binomial_tail() -> None:
    assert binomial_tail(20, 20) == 2**-20
    assert binomial_tail(0, 96) == 1.0
    assert binomial_tail(88, 96) < 1e-12
    with pytest.raises(ValueError):
        binomial_tail(3, 2)


def test_all_hamming_words_and_single_bit_errors() -> None:
    for nibble in itertools.product([0, 1], repeat=4):
        original = np.array(nibble, dtype=np.uint8)
        encoded = hamming_encode(original)
        assert np.array_equal(hamming_decode(encoded)[0], original)
        for i in range(8):
            changed = encoded.copy()
            changed[i] ^= 1
            decoded, corrected = hamming_decode(changed)
            assert np.array_equal(decoded, original) and corrected == 1


def test_all_hamming_double_errors_detected() -> None:
    encoded = hamming_encode(np.array([1, 0, 1, 0], dtype=np.uint8))
    for a, b in itertools.combinations(range(8), 2):
        changed = encoded.copy()
        changed[[a, b]] ^= 1
        with pytest.raises(DecodeError):
            hamming_decode(changed)


def test_interleaver_inverse() -> None:
    bits = np.random.default_rng(14).integers(0, 2, 336 * 9, dtype=np.uint8)
    assert np.array_equal(deinterleave(interleave(bits)), bits)


@pytest.mark.parametrize("error_rate", [0.0, 0.15, 0.20, 0.25])
def test_repetition_random_error_stress(error_rate: float) -> None:
    codec = WatermarkCodec(repetition=31)
    payload = create_payload("key", "owner", "id", 0)
    bits = codec.encode(payload)
    flip = np.random.default_rng(2718).choice(
        len(bits), int(len(bits) * error_rate), replace=False
    )
    bits[flip] ^= 1
    assert codec.decode(bits).data == payload


@pytest.mark.parametrize("repeat", [0, 2, -1, 33])
def test_invalid_repetition(repeat: int) -> None:
    with pytest.raises(ValueError):
        WatermarkCodec(repeat)


@pytest.mark.parametrize("values", [[0, 1, 256, 257], [0, 1, 0.5, 1], [0, -1, 1, 0]])
def test_nonbinary_data_is_rejected_before_uint8_conversion(
    values: list[float],
) -> None:
    with pytest.raises(ValueError):
        hamming_encode(np.asarray(values))
