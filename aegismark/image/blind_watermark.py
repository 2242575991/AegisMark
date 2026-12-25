"""Blind Haar-LL / 8x8 DCT / scalar QIM watermarking of luminance.

Each Haar coefficient is the orthonormal sum of a 2x2 pixel cell. Four
mid-band coefficients per 8x8 LL block carry binary QIM cosets. Secret-keyed
carrier ordering disperses repeated SEC-DED bits and a separate 96-bit pilot.
Extraction uses the image and key only; no original image or PNG metadata.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from numpy.typing import NDArray
from PIL import Image
from scipy.fft import dctn, idctn

from aegismark.crypto import PAYLOAD_SIZE, Provenance, binomial_tail
from aegismark.crypto.payload import (
    Secret,
    create_payload,
    keyed_bits,
    keyed_permutation,
    secret_bytes,
    verify_payload,
)
from aegismark.ecc import WatermarkCodec
from aegismark.errors import AuthenticationError, CapacityError, DecodeError

ImageSource = Image.Image | str | Path
FloatArray = NDArray[np.float64]
PILOT_SIZE = 96
_U = np.array([1, 2, 2, 1])
_V = np.array([2, 1, 2, 3])


def load_image(source: ImageSource) -> Image.Image:
    """Load without retaining an open file, preserving supported alpha modes."""
    if isinstance(source, Image.Image):
        image = source.copy()
    else:
        with Image.open(source) as opened:
            image = opened.copy()
    if image.mode not in {"RGB", "RGBA", "L", "LA"}:
        image = image.convert("RGBA" if "transparency" in image.info else "RGB")
    return image


def luminance(image: Image.Image) -> FloatArray:
    """Compute the Y component, leaving chrominance and alpha out of detection."""
    array = np.asarray(image, dtype=np.float64)
    if image.mode in {"L", "LA"}:
        return array if array.ndim == 2 else array[..., 0]
    return array[..., :3] @ np.array([0.299, 0.587, 0.114])


def haar_ll(y: FloatArray) -> FloatArray:
    """Orthonormal 2D Haar low-low band; the dimensions must be even."""
    if y.ndim != 2 or y.shape[0] % 2 or y.shape[1] % 2:
        raise ValueError("Haar LL expects a two-dimensional, even-sized array")
    return (y[::2, ::2] + y[1::2, ::2] + y[::2, 1::2] + y[1::2, 1::2]) / 2


def _transform(y: FloatArray) -> FloatArray:
    ll = haar_ll(y)
    rows, columns = ll.shape[0] // 8, ll.shape[1] // 8
    blocks = ll.reshape(rows, 8, columns, 8).transpose(0, 2, 1, 3)
    return dctn(blocks, axes=(-2, -1), norm="ortho")


def _inverse(coefficients: FloatArray) -> FloatArray:
    blocks = idctn(coefficients, axes=(-2, -1), norm="ortho")
    rows, columns = blocks.shape[:2]
    return blocks.transpose(0, 2, 1, 3).reshape(rows * 8, columns * 8)


@dataclass
class ImageDetection:
    """Authentication and pilot evidence, plus raw bits for reproducible BER."""

    authenticated: bool
    provenance: Provenance | None
    p_value: float
    pilot_matches: int
    pilot_trials: int
    repetition: int
    corrected_words: int = 0
    attempts: int = 1
    canvas_size: tuple[int, int] = (0, 0)
    offset: tuple[int, int] = (0, 0)
    reason: str = ""
    watermark_payload: bytes | None = field(default=None, repr=False)
    raw_bits: NDArray[np.uint8] = field(
        default_factory=lambda: np.empty(0, dtype=np.uint8), repr=False
    )
    raw_weights: FloatArray = field(
        default_factory=lambda: np.empty(0, dtype=np.float64), repr=False
    )

    @property
    def detected(self) -> bool:
        """Require both a valid MAC and the corrected pilot threshold."""
        return self.authenticated and self.p_value < 1e-6

    def to_dict(self) -> dict[str, object]:
        """Return public evidence without dumping raw bit arrays or secrets."""
        return {
            "detected": self.detected,
            "authenticated": self.authenticated,
            "provenance": self.provenance.to_dict() if self.provenance else None,
            "p_value": self.p_value,
            "pilot_matches": self.pilot_matches,
            "pilot_trials": self.pilot_trials,
            "repetition": self.repetition,
            "corrected_words": self.corrected_words,
            "attempts": self.attempts,
            "canvas_size": list(self.canvas_size),
            "offset": list(self.offset),
            "reason": self.reason,
        }


class BlindWatermarker:
    """A blind, deterministic profile with configurable QIM spacing.

    ``strength`` is the distance between adjacent integer QIM levels in the
    orthonormal DCT of Haar LL. Embed and extract must use the same strength.
    Standard center/edge crops can be registered by a bounded canvas search;
    arbitrary rotations, perspective changes and unknown resampling are not
    guaranteed. The profile needs at least 432 coefficient slots.
    """

    def __init__(self, secret: Secret, strength: float = 28.0) -> None:
        self._secret = secret_bytes(secret)
        if not math.isfinite(strength) or not 8 <= strength <= 120:
            raise ValueError("strength must be finite and between 8 and 120")
        self.strength = float(strength)
        self._layouts: dict[tuple[int, int], tuple[NDArray[np.intp], int]] = {}
        self._pilot = np.asarray(
            keyed_bits(PILOT_SIZE, self._secret, "image/v1"), dtype=np.uint8
        )

    def _layout(self, rows: int, columns: int) -> tuple[NDArray[np.intp], int]:
        shape = rows, columns
        if shape not in self._layouts:
            capacity = rows * columns * 4
            repetition = min(11, (capacity - PILOT_SIZE) // (PAYLOAD_SIZE * 16))
            repetition -= 1 - repetition % 2
            if repetition < 1:
                raise CapacityError(
                    "image is too small: at least 432 DWT-DCT slots are required "
                    "(for example 176x176); 512x512 or larger is recommended"
                )
            count = PILOT_SIZE + WatermarkCodec(repetition).encoded_size(PAYLOAD_SIZE)
            order = keyed_permutation(
                capacity, self._secret, f"image/v1/{rows}/{columns}"
            )
            self._layouts[shape] = np.asarray(order[:count], dtype=np.intp), repetition
        return self._layouts[shape]

    def capacity(self, size: tuple[int, int]) -> dict[str, int]:
        """Report the automatically selected repetition and coefficient budget."""
        width, height = size
        order, repetition = self._layout(height // 16, width // 16)
        return {
            "coefficient_slots": (width // 16) * (height // 16) * 4,
            "used_slots": len(order),
            "payload_bytes": PAYLOAD_SIZE,
            "repetition": repetition,
        }

    def embed(
        self,
        source: ImageSource,
        owner: str,
        asset_id: str | None = None,
        timestamp: int | None = None,
    ) -> Image.Image:
        """Embed provenance, preserving size, alpha and unused edge pixels.

        Quantization projection is repeated to compensate for 8-bit rounding
        and clipping. An image whose dynamic range cannot carry the profile
        fails explicitly instead of returning an unverifiable watermark.
        """
        image = load_image(source)
        width, height = image.size
        cropped_width, cropped_height = width // 16 * 16, height // 16 * 16
        order, repetition = self._layout(height // 16, width // 16)
        payload = create_payload(self._secret, owner, asset_id, timestamp)
        encoded = WatermarkCodec(repetition).encode(payload)
        bits = np.concatenate((self._pilot, encoded))
        current = image
        for _ in range(4):
            y = luminance(current)[:cropped_height, :cropped_width]
            coefficients = _transform(y)
            slots = coefficients[..., _U, _V].reshape(-1).copy()
            normalized = slots[order] / self.strength
            # Even and odd lattice indices represent zero and one respectively.
            targets = 2 * np.rint((normalized - bits) / 2) + bits
            slots[order] = targets * self.strength
            coefficients[..., _U, _V] = slots.reshape(*coefficients.shape[:2], 4)
            delta_ll = _inverse(coefficients) - haar_ll(y)
            # Changing only LL adds delta_LL/2 to all four pixels in a Haar cell.
            delta = np.repeat(np.repeat(delta_ll / 2, 2, axis=0), 2, axis=1)
            pixels = np.asarray(current, dtype=np.float64).copy()
            if current.mode in {"L", "LA"}:
                if pixels.ndim == 2:
                    pixels[:cropped_height, :cropped_width] += delta
                else:
                    pixels[:cropped_height, :cropped_width, 0] += delta
            else:
                pixels[:cropped_height, :cropped_width, :3] += delta[..., None]
            current = Image.fromarray(np.clip(np.rint(pixels), 0, 255).astype(np.uint8))
            result = self._read_candidate(current, (0, 0, width, height))
            if result.detected:
                # Never rely on input metadata for subsequent blind extraction.
                current.info.clear()
                return current
        raise CapacityError("8-bit clipping prevented verification; try another image")

    def _read_candidate(
        self,
        source: Image.Image,
        geometry: tuple[int, int, int, int],
    ) -> ImageDetection:
        left, top, width, height = geometry
        cropped_width, cropped_height = width // 16 * 16, height // 16 * 16
        rows, columns = height // 16, width // 16
        order, repetition = self._layout(rows, columns)
        y = np.full((height, width), 128.0, dtype=np.float64)
        source_y = luminance(source)
        source_h, source_w = source_y.shape
        y[top : top + source_h, left : left + source_w] = source_y
        coefficients = _transform(y[:cropped_height, :cropped_width])
        values = coefficients[..., _U, _V].reshape(-1)[order] / self.strength
        nearest = np.rint(values)
        bits = (nearest.astype(np.int64) % 2).astype(np.uint8)
        # Confidence is distance from the QIM decision boundary, in [0, 1].
        weights = np.maximum(0.0, 1 - 2 * np.abs(values - nearest))
        row_valid = (np.arange(rows) * 16 >= top) & (
            np.arange(rows) * 16 + 16 <= top + source_h
        )
        col_valid = (np.arange(columns) * 16 >= left) & (
            np.arange(columns) * 16 + 16 <= left + source_w
        )
        valid = np.repeat((row_valid[:, None] & col_valid).ravel(), 4)[order]
        weights *= valid
        pilot_valid = valid[:PILOT_SIZE]
        trials = int(pilot_valid.sum())
        matches = int(np.sum((bits[:PILOT_SIZE] == self._pilot) & pilot_valid))
        result = ImageDetection(
            False,
            None,
            binomial_tail(matches, trials),
            matches,
            trials,
            repetition,
            canvas_size=(width, height),
            offset=(left, top),
            raw_bits=bits[PILOT_SIZE:].copy(),
            raw_weights=weights[PILOT_SIZE:].copy(),
        )
        try:
            decoded = WatermarkCodec(repetition).decode(
                result.raw_bits, result.raw_weights
            )
            result.provenance = verify_payload(decoded.data, self._secret)
            result.watermark_payload = decoded.data
            result.authenticated = True
            result.corrected_words = decoded.corrected_words
        except (AuthenticationError, DecodeError) as exc:
            result.reason = str(exc)
        return result

    @staticmethod
    def _geometries(
        size: tuple[int, int], reference_size: tuple[int, int] | None
    ) -> list[tuple[int, int, int, int]]:
        width, height = size
        if reference_size is not None:
            rw, rh = reference_size
            if rw < width or rh < height or rw > width * 1.5 or rh > height * 1.5:
                raise ValueError(
                    "reference_size must enclose input with at most 50% padding"
                )
            widths, heights = [rw], [rh]
        else:
            # Standard canvas sizes keep synchronization bounded and reviewable.
            widths = sorted(
                {width}
                | {
                    math.ceil(width / n) * n
                    for n in (16, 64, 128, 256, 512)
                    if math.ceil(width / n) * n <= width * 1.25
                }
            )
            heights = sorted(
                {height}
                | {
                    math.ceil(height / n) * n
                    for n in (16, 64, 128, 256, 512)
                    if math.ceil(height / n) * n <= height * 1.25
                }
            )
        geometries = [(0, 0, width, height)]
        for w in widths:
            for h in heights:
                for x in sorted({0, (w - width) // 2, w - width}):
                    for y in sorted({0, (h - height) // 2, h - height}):
                        entry = (x, y, w, h)
                        if entry not in geometries:
                            geometries.append(entry)
        return geometries

    def extract(
        self,
        source: ImageSource,
        *,
        search_crops: bool = True,
        reference_size: tuple[int, int] | None = None,
    ) -> ImageDetection:
        """Blindly extract with optional crop registration using size hints.

        A size hint contains no original pixels. Without a hint, the bounded
        search tries nearby standard canvases with center and edge placement.
        Bonferroni adjustment covers all planned pilot comparisons, including
        early stopping. ``raw_bits`` are observations, not re-encoded payloads.
        """
        image = load_image(source)
        geometries = (
            self._geometries(image.size, reference_size)
            if search_crops
            else [(0, 0, *image.size)]
        )
        candidates: list[ImageDetection] = []
        for attempt, geometry in enumerate(geometries, 1):
            try:
                result = self._read_candidate(image, geometry)
            except CapacityError:
                continue
            result.p_value = min(1.0, result.p_value * len(geometries))
            result.attempts = attempt
            candidates.append(result)
            if result.detected:
                return result
        if not candidates:
            raise CapacityError("image is too small for this watermark profile")
        best = min(candidates, key=lambda item: item.p_value)
        best.attempts = len(geometries)
        return best
