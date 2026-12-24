"""Block authentication with embedded, signed coarse luminance features.

The independent lossless-image channel stores a nonce, sixteen quantized
cell means and a 48-bit HMAC in repeated LSB carriers in each balanced block.
Feature tolerance makes this semi-fragile: small mean shifts can pass, while
splicing that changes the coarse features is localized. It does not guarantee
detection of mean-preserving edits and is not robust to JPEG recompression.
"""

from __future__ import annotations

import hmac
import secrets
import struct
from collections import Counter
from dataclasses import dataclass

import numpy as np
from numpy.typing import NDArray
from PIL import Image
from scipy.ndimage import label

from aegismark.crypto.payload import Secret, derive_key, keyed_permutation, secret_bytes
from aegismark.errors import CapacityError
from aegismark.image.blind_watermark import ImageSource, load_image

_FEATURES = 16
_PACKET_BYTES = 4 + _FEATURES + 6
_PACKET_BITS = _PACKET_BYTES * 8


@dataclass
class TamperResult:
    """Pixel mask, half-open (x0, y0, x1, y1) boxes and masked-area fraction."""

    mask: NDArray[np.bool_]
    boxes: list[tuple[int, int, int, int]]
    tampered_ratio: float
    invalid_blocks: int
    total_blocks: int

    def to_dict(self) -> dict[str, object]:
        """Represent the summary without embedding the potentially large mask."""
        return {
            "tampered": self.invalid_blocks > 0,
            "tampered_ratio": self.tampered_ratio,
            "boxes": [list(box) for box in self.boxes],
            "invalid_blocks": self.invalid_blocks,
            "total_blocks": self.total_blocks,
        }

    def heatmap(self, source: ImageSource, opacity: float = 0.55) -> Image.Image:
        """Blend red into the authenticated block mask, returning an RGB image."""
        if not 0 <= opacity <= 1:
            raise ValueError("opacity must lie in [0, 1]")
        image = load_image(source).convert("RGB")
        array = np.asarray(image, dtype=np.float64).copy()
        if self.mask.shape != array.shape[:2]:
            raise ValueError("image and tamper mask dimensions differ")
        array[self.mask] = (1 - opacity) * array[self.mask] + opacity * np.array(
            [255, 32, 32]
        )
        return Image.fromarray(np.rint(array).astype(np.uint8))


class TamperGuard:
    """Authenticate coarse block content, coordinates, image size and a nonce.

    The default 32-pixel block target is balanced across the whole image,
    including all edge pixels. A tolerance of one permits a feature difference
    of one quantization unit (four luminance levels). The same block size and
    tolerance must be used at protection and detection time.
    """

    def __init__(
        self, secret: Secret, block_size: int = 32, tolerance: int = 1
    ) -> None:
        self._secret = secret_bytes(secret)
        if not 24 <= block_size <= 256:
            raise ValueError("block_size must be between 24 and 256")
        if not 0 <= tolerance <= 4:
            raise ValueError("tolerance must be between 0 and 4")
        self.block_size = block_size
        self.tolerance = tolerance
        self._auth_key = derive_key(self._secret, "tamper-auth/v1")

    def _bounds(
        self, size: tuple[int, int]
    ) -> tuple[NDArray[np.int64], NDArray[np.int64]]:
        width, height = size
        if min(size) < 24:
            raise CapacityError("tamper protection needs both dimensions >= 24")
        xs = np.linspace(0, width, max(1, width // self.block_size) + 1, dtype=np.int64)
        ys = np.linspace(
            0, height, max(1, height // self.block_size) + 1, dtype=np.int64
        )
        return xs, ys

    @staticmethod
    def _features(block: NDArray[np.uint8]) -> bytes:
        # Clearing two low bits removes any dependency on the embedded LSBs.
        high = np.bitwise_and(block, 0xFC).astype(np.float64)
        if high.ndim == 3:
            y = (
                high[..., 0]
                if high.shape[2] == 1
                else high[..., :3] @ np.array([0.299, 0.587, 0.114])
            )
        else:
            y = high
        cells = [np.array_split(row, 4, axis=1) for row in np.array_split(y, 4)]
        return bytes(
            int(np.clip(np.rint(cell.mean() / 4), 0, 63))
            for row in cells
            for cell in row
        )

    @staticmethod
    def _channel(array: NDArray[np.uint8], mode: str) -> NDArray[np.uint8]:
        if mode == "L":
            return array
        return array[..., 0 if mode == "LA" else 2]

    def _positions(
        self, count: int, size: tuple[int, int], row: int, column: int
    ) -> tuple[NDArray[np.intp], int]:
        repeat = min(3, count // _PACKET_BITS)
        repeat -= 1 - repeat % 2
        if repeat < 1:
            raise CapacityError("block is too small to hold authenticated features")
        order = keyed_permutation(
            count, self._secret, f"tamper/v1/{size}/{row}/{column}/{self.block_size}"
        )
        return np.asarray(order[: _PACKET_BITS * repeat], dtype=np.intp), repeat

    def _tag(self, body: bytes, size: tuple[int, int], row: int, column: int) -> bytes:
        context = struct.pack("!IIIII", *size, row, column, self.block_size)
        return hmac.digest(self._auth_key, context + body, "sha256")[:6]

    def protect(self, source: ImageSource) -> Image.Image:
        """Embed block packets; save the result as lossless PNG or TIFF."""
        image = load_image(source)
        array = np.asarray(image, dtype=np.uint8).copy()
        channel = self._channel(array, image.mode)
        xs, ys = self._bounds(image.size)
        nonce = secrets.token_bytes(4)
        for row, (y0, y1) in enumerate(zip(ys[:-1], ys[1:], strict=True)):
            for col, (x0, x1) in enumerate(zip(xs[:-1], xs[1:], strict=True)):
                block = array[y0:y1, x0:x1]
                content = block[..., :1] if image.mode == "LA" else block
                body = nonce + self._features(content)
                packet = body + self._tag(body, image.size, row, col)
                region = channel[y0:y1, x0:x1].copy()
                order, repeat = self._positions(region.size, image.size, row, col)
                bits = np.repeat(
                    np.unpackbits(np.frombuffer(packet, dtype=np.uint8)), repeat
                )
                flat = region.ravel()
                flat[order] = (flat[order] & 0xFE) | bits
                channel[y0:y1, x0:x1] = flat.reshape(region.shape)
        result = Image.fromarray(array)
        result.info.clear()
        return result

    def detect(self, source: ImageSource) -> TamperResult:
        """Authenticate every block, marking invalid packets and feature changes."""
        image = load_image(source)
        array = np.asarray(image, dtype=np.uint8)
        channel = self._channel(array, image.mode)
        xs, ys = self._bounds(image.size)
        bad = np.zeros((len(ys) - 1, len(xs) - 1), dtype=bool)
        nonces: dict[tuple[int, int], bytes] = {}
        for row, (y0, y1) in enumerate(zip(ys[:-1], ys[1:], strict=True)):
            for col, (x0, x1) in enumerate(zip(xs[:-1], xs[1:], strict=True)):
                region = channel[y0:y1, x0:x1]
                order, repeat = self._positions(region.size, image.size, row, col)
                repeated = (region.ravel()[order] & 1).reshape(-1, repeat)
                bits = (repeated.sum(axis=1) > repeat // 2).astype(np.uint8)
                packet = np.packbits(bits).tobytes()
                body, tag = packet[:-6], packet[-6:]
                valid = hmac.compare_digest(tag, self._tag(body, image.size, row, col))
                block = array[y0:y1, x0:x1]
                content = block[..., :1] if image.mode == "LA" else block
                observed = np.frombuffer(
                    self._features(content), dtype=np.uint8
                ).astype(int)
                expected = np.frombuffer(body[4:], dtype=np.uint8).astype(int)
                bad[row, col] = not valid or bool(
                    np.any(np.abs(observed - expected) > self.tolerance)
                )
                if valid:
                    nonces[row, col] = body[:4]
        if nonces:
            common_nonce = Counter(nonces.values()).most_common(1)[0][0]
            for index, nonce in nonces.items():
                bad[index] |= nonce != common_nonce
        mask = np.zeros((image.height, image.width), dtype=bool)
        for row, col in np.argwhere(bad):
            mask[ys[row] : ys[row + 1], xs[col] : xs[col + 1]] = True
        components, count = label(bad)
        boxes = []
        for component in range(1, count + 1):
            rr, cc = np.where(components == component)
            boxes.append(
                (
                    int(xs[cc.min()]),
                    int(ys[rr.min()]),
                    int(xs[cc.max() + 1]),
                    int(ys[rr.max() + 1]),
                )
            )
        return TamperResult(mask, boxes, float(mask.mean()), int(bad.sum()), bad.size)
