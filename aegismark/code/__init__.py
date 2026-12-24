"""AST-checked Python and redundant invisible Markdown provenance."""

from aegismark.code.ast_watermark import code_capacity, embed_code, extract_code
from aegismark.code.common import SourceDetection
from aegismark.code.text_watermark import embed_text, extract_text, strip_invisible

__all__ = [
    "code_capacity",
    "embed_code",
    "extract_code",
    "SourceDetection",
    "embed_text",
    "extract_text",
    "strip_invisible",
]
