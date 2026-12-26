"""Append-only, byte-bound PDF provenance without a PDF dependency."""

from aegismark.pdf.pdf_watermark import (
    MAX_PDF_BYTES,
    PROVENANCE_MARKER,
    embed_pdf,
    extract_pdf,
    make_minimal_pdf,
    verify_pdf,
)

__all__ = [
    "MAX_PDF_BYTES",
    "PROVENANCE_MARKER",
    "embed_pdf",
    "extract_pdf",
    "make_minimal_pdf",
    "verify_pdf",
]
