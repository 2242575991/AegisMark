"""Atomic local writes for CLI and benchmark artifacts."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from PIL import Image


def atomic_write(path: str | Path, data: bytes) -> None:
    """Write in the destination directory and atomically replace the target."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".aegismark-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def save_png(path: str | Path, image: Image.Image) -> None:
    """Serialize PNG before replacing a file; no format inference or metadata."""
    import io

    if Path(path).suffix.lower() != ".png":
        raise ValueError("watermark image output must use a .png extension")
    stream = io.BytesIO()
    image.save(stream, format="PNG")
    atomic_write(path, stream.getvalue())
