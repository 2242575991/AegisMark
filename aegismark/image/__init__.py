"""Blind image provenance, batch media manifests and block authentication."""

from aegismark.image.batch_media import (
    MEDIA_EXTENSIONS,
    MEDIA_MANIFEST_NAME,
    embed_media_directory,
    verify_media_directory,
)
from aegismark.image.blind_watermark import (
    DEFAULT_ROTATION_ANGLES,
    BlindWatermarker,
    ImageDetection,
)
from aegismark.image.tamper_guard import TamperGuard, TamperResult

__all__ = [
    "BlindWatermarker",
    "DEFAULT_ROTATION_ANGLES",
    "ImageDetection",
    "MEDIA_EXTENSIONS",
    "MEDIA_MANIFEST_NAME",
    "TamperGuard",
    "TamperResult",
    "embed_media_directory",
    "verify_media_directory",
]
