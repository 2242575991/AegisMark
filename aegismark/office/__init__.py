"""Member-bound provenance for DOCX, XLSX and PPTX OPC packages."""

from aegismark.office.ooxml_watermark import (
    MAX_OFFICE_BYTES,
    OFFICE_FORMATS,
    PROVENANCE_PART,
    detect_office_format,
    embed_office,
    extract_office,
    make_minimal_docx,
    make_minimal_office,
    make_minimal_pptx,
    make_minimal_xlsx,
    verify_office,
)

__all__ = [
    "MAX_OFFICE_BYTES",
    "OFFICE_FORMATS",
    "PROVENANCE_PART",
    "detect_office_format",
    "embed_office",
    "extract_office",
    "make_minimal_docx",
    "make_minimal_office",
    "make_minimal_pptx",
    "make_minimal_xlsx",
    "verify_office",
]
