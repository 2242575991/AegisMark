"""SVG metadata and optional decimal-coordinate provenance channels."""

from aegismark.vector.svg_watermark import (
    SVGDetection,
    embed_svg,
    extract_svg,
    svg_capacity,
    verify_svg,
)

__all__ = ["SVGDetection", "embed_svg", "extract_svg", "svg_capacity", "verify_svg"]
