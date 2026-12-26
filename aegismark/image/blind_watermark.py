"""Blind Haar-LL / 8x8 DCT / scalar QIM watermarking of luminance.

Each Haar coefficient is the orthonormal sum of a 2x2 pixel cell. Four
mid-band coefficients per 8x8 LL block carry binary QIM cosets. Secret-keyed
carrier ordering disperses repeated SEC-DED bits and a separate 96-bit pilot.
Extraction uses the image and key only; no original image or PNG metadata.
"""

from __future__ import annotations

import math
from collections.abc import Callable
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
DEFAULT_ROTATION_ANGLES: tuple[float, ...] = (
    -5.0,
    -3.0,
    -2.0,
    -1.0,
    1.0,
    2.0,
    3.0,
    5.0,
)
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


def _angle_label(angle: float) -> str:
    text = f"{angle:+.3f}".rstrip("0")
    if text.endswith("."):
        text += "0"
    return f"angle_{text}deg"


def _neutral_fill(
    mode: str,
) -> int | tuple[int, int] | tuple[int, int, int] | tuple[int, int, int, int]:
    if mode == "L":
        return 128
    if mode == "LA":
        return (128, 255)
    if mode == "RGBA":
        return (128, 128, 128, 255)
    return (128, 128, 128)


def _unexpanded_size(size: tuple[int, int], angle: float) -> tuple[int, int] | None:
    """Estimate original dimensions prior to an expand=True small-angle rotation.

    Matching parity with the expanded canvas aligns the center crop to zero
    half-pixel offset, preserving 2x2 Haar cell phase without original pixels.
    """
    width, height = size
    radians = abs(math.radians(angle))
    cos_a, sin_a = math.cos(radians), math.sin(radians)
    denominator = cos_a * cos_a - sin_a * sin_a
    if denominator <= 0.1:
        return None
    est_w = (cos_a * (width - 1.0) - sin_a * (height - 1.0)) / denominator
    est_h = (cos_a * (height - 1.0) - sin_a * (width - 1.0)) / denominator
    unexp_w = int(round((est_w - (width % 2)) / 2.0)) * 2 + (width % 2)
    unexp_h = int(round((est_h - (height % 2)) / 2.0)) * 2 + (height % 2)
    if unexp_w < 16 or unexp_h < 16 or unexp_w >= width or unexp_h >= height:
        return None
    return unexp_w, unexp_h


def _center_crop(image: Image.Image, target_size: tuple[int, int]) -> Image.Image:
    target_w, target_h = target_size
    left = (image.width - target_w) // 2
    top = (image.height - target_h) // 2
    return image.crop((left, top, left + target_w, top + target_h))


def _unrotate_builder(
    image: Image.Image,
    angle: float,
    fill: int | tuple[int, int] | tuple[int, int, int] | tuple[int, int, int, int],
) -> Callable[[], Image.Image]:
    cached: list[Image.Image] = []

    def _build() -> Image.Image:
        if not cached:
            cached.append(
                image.rotate(
                    -angle,
                    resample=Image.Resampling.BICUBIC,
                    expand=False,
                    fillcolor=fill,
                )
            )
        return cached[0]

    return _build


def _crop_builder(
    fn: Callable[[], Image.Image],
    target_size: tuple[int, int],
) -> Callable[[], Image.Image]:
    return lambda: _center_crop(fn(), target_size)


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
    recovered_transform: str = "identity"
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
            "recovered_transform": self.recovered_transform,
            "reason": self.reason,
        }


class BlindWatermarker:
    """A blind, deterministic profile with configurable QIM spacing.

    ``strength`` is the distance between adjacent integer QIM levels in the
    orthonormal DCT of Haar LL. Embed and extract must use the same strength.
    Standard center/edge crops and optional orthogonal/flip/small-angle
    rotations can be registered with exact Bonferroni multiple-testing control.
    The profile needs at least 432 coefficient slots.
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
        transform_name: str = "identity",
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
            recovered_transform=transform_name,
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

    @staticmethod
    def _normalize_angles(rotation_angles: tuple[float, ...]) -> list[float]:
        angles: list[float] = []
        for raw_angle in rotation_angles:
            if isinstance(raw_angle, bool) or not isinstance(raw_angle, (int, float)):
                raise ValueError("rotation_angles must contain finite numbers")
            angle = float(raw_angle)
            if not math.isfinite(angle) or abs(angle) > 45.0:
                raise ValueError(
                    "rotation_angles must be finite and within [-45, 45] degrees"
                )
            if angle != 0.0 and angle not in angles:
                angles.append(angle)
        return angles

    def _candidate_plan(
        self,
        image: Image.Image,
        *,
        search_crops: bool,
        reference_size: tuple[int, int] | None,
        allow_rotation: bool,
        angles: list[float],
    ) -> list[tuple[str, Callable[[], Image.Image], list[tuple[int, int, int, int]]]]:
        width, height = image.size
        if not allow_rotation:
            geoms = (
                self._geometries(image.size, reference_size)
                if search_crops
                else [(0, 0, width, height)]
            )
            return [("identity", lambda: image, geoms)]

        if reference_size is not None and (
            reference_size[0] <= 0 or reference_size[1] <= 0
        ):
            raise ValueError(
                "reference_size must enclose input with at most 50% padding"
            )

        plan: list[
            tuple[str, Callable[[], Image.Image], list[tuple[int, int, int, int]]]
        ] = []
        orthogonal: list[tuple[str, tuple[int, int], Callable[[], Image.Image]]] = [
            ("identity", (width, height), lambda: image),
            (
                "rot90",
                (height, width),
                lambda: image.transpose(Image.Transpose.ROTATE_270),
            ),
            (
                "rot180",
                (width, height),
                lambda: image.transpose(Image.Transpose.ROTATE_180),
            ),
            (
                "rot270",
                (height, width),
                lambda: image.transpose(Image.Transpose.ROTATE_90),
            ),
            (
                "flip_h",
                (width, height),
                lambda: image.transpose(Image.Transpose.FLIP_LEFT_RIGHT),
            ),
        ]
        for label, cand_size, builder in orthogonal:
            cw, ch = cand_size
            if not search_crops:
                if reference_size is not None and reference_size != cand_size:
                    continue
                plan.append((label, builder, [(0, 0, cw, ch)]))
            elif reference_size is None:
                plan.append((label, builder, self._geometries(cand_size, None)))
            else:
                rw, rh = reference_size
                if cw <= rw <= cw * 1.5 and ch <= rh <= ch * 1.5:
                    plan.append(
                        (label, builder, self._geometries(cand_size, reference_size))
                    )

        fill = _neutral_fill(image.mode)
        for angle in angles:
            label = _angle_label(angle)
            unrotate = _unrotate_builder(image, angle, fill)
            if reference_size is None:
                plan.append((label, unrotate, [(0, 0, width, height)]))
                if search_crops:
                    unexp = _unexpanded_size((width, height), angle)
                    if unexp is not None and unexp != (width, height):
                        plan.append(
                            (
                                label,
                                _crop_builder(unrotate, unexp),
                                [(0, 0, unexp[0], unexp[1])],
                            )
                        )
            else:
                rw, rh = reference_size
                if width <= rw <= width * 1.5 and height <= rh <= height * 1.5:
                    geoms = (
                        self._geometries((width, height), reference_size)
                        if search_crops
                        else [(0, 0, width, height)]
                    )
                    plan.append((label, unrotate, geoms))
                elif rw < width <= rw * 1.5 and rh < height <= rh * 1.5:
                    plan.append(
                        (
                            label,
                            _crop_builder(unrotate, reference_size),
                            [(0, 0, rw, rh)],
                        )
                    )

        if reference_size is not None and not plan:
            raise ValueError(
                "reference_size must enclose input with at most 50% padding"
            )
        return plan

    def extract(
        self,
        source: ImageSource,
        *,
        search_crops: bool = True,
        reference_size: tuple[int, int] | None = None,
        allow_rotation: bool = False,
        rotation_angles: tuple[float, ...] = DEFAULT_ROTATION_ANGLES,
    ) -> ImageDetection:
        """Blindly extract with optional crop and geometric orientation search.

        A size hint contains no original pixels. Without a hint, the bounded
        search tries nearby standard canvases with center and edge placement.
        When ``allow_rotation`` is enabled, exact 90/180/270-degree rotations,
        horizontal flips, and ``rotation_angles`` inverse rotations are tested.
        Bonferroni adjustment multiplies every pilot p-value by the total
        planned candidate hypothesis count, preserving the < 1e-6 guarantee.
        """
        angles = self._normalize_angles(rotation_angles)
        image = load_image(source)
        plan = self._candidate_plan(
            image,
            search_crops=search_crops,
            reference_size=reference_size,
            allow_rotation=allow_rotation,
            angles=angles,
        )
        total_hypotheses = sum(len(geoms) for _, _, geoms in plan)
        candidates: list[ImageDetection] = []
        attempt = 0
        for transform_name, builder, geometries in plan:
            transformed: Image.Image | None = None
            for geometry in geometries:
                attempt += 1
                if transformed is None:
                    transformed = builder()
                try:
                    result = self._read_candidate(transformed, geometry, transform_name)
                except CapacityError:
                    continue
                result.p_value = min(1.0, result.p_value * total_hypotheses)
                result.attempts = attempt
                candidates.append(result)
                if result.detected:
                    return result
        if not candidates:
            raise CapacityError("image is too small for this watermark profile")
        best = min(candidates, key=lambda item: item.p_value)
        best.attempts = total_hypotheses
        return best
