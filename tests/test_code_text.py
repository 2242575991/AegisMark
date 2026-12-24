"""Controlled execution equivalence and document deletion recovery."""

from __future__ import annotations

import ast
import re

import pytest

from aegismark.benchmark.attacks import truncate_text
from aegismark.code import (
    code_capacity,
    embed_code,
    embed_text,
    extract_code,
    extract_text,
    strip_invisible,
)

SOURCE = '''#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Sample module docstring."""
from __future__ import annotations

def describe(value: int) -> str:
    """Return a label without side effects."""
    prefix = "status: "
    return prefix + ('ok' if value > 0 else 'retry')

RESULT = [describe(i) for i in [-2, 0, 3]]
'''
DOCUMENT = "\n\n".join(
    f"## Section {i}\nAegisMark verifies provenance for technical documents. "
    "Every complete frame has an authenticated identifier and redundant bits. "
    "Visible content can be read without access to the verification key."
    for i in range(9)
)


def test_code_ast_and_controlled_execution_equivalence() -> None:
    marked = embed_code(SOURCE, "key", "owner", "asset", 0)
    assert ast.dump(ast.parse(SOURCE)) == ast.dump(ast.parse(marked))
    original_scope: dict[str, object] = {}
    marked_scope: dict[str, object] = {}
    exec(compile(SOURCE, "original", "exec"), original_scope)
    exec(compile(marked, "marked", "exec"), marked_scope)
    assert original_scope["RESULT"] == marked_scope["RESULT"]
    assert marked.startswith("#!/usr/bin/env python\n# -*- coding: utf-8 -*-\n")
    assert extract_code(marked, "key").detected


def test_code_complete_structural_channel_survives_comment_removal() -> None:
    source = (
        "LABELS = [\n" + "\n".join(f"    'value-{i}'," for i in range(400)) + "\n]\n"
    )
    marked = embed_code(source, "key", "owner", "asset", 0)
    stripped = "\n".join(
        line for line in marked.splitlines() if not line.lstrip().startswith("#")
    )
    assert code_capacity(source)["structural_complete"]
    result = extract_code(stripped, "key")
    assert result.detected and result.channel == "structural-quotes"
    assert ast.dump(ast.parse(source)) == ast.dump(ast.parse(stripped))


def test_short_code_reports_partial_structural_capacity() -> None:
    assert not code_capacity(SOURCE)["structural_complete"]
    marked = embed_code(SOURCE, "key", "owner")
    assert not extract_code(marked, "wrong-key").detected
    assert not extract_code("print('plain')", "key").detected


@pytest.mark.parametrize(
    "source",
    ["", "# comment only", "x = r'a\\b'\ny = '\"quoted\"'\n", "x = '东南大学'\n"],
)
def test_code_edge_cases(source: str) -> None:
    marked = embed_code(source, "key", "owner")
    assert ast.dump(ast.parse(source)) == ast.dump(ast.parse(marked))
    assert extract_code(marked, "key").detected


def test_code_invalid_syntax_rejected_and_never_executed() -> None:
    with pytest.raises(SyntaxError):
        embed_code("def broken(:", "key", "owner")
    marked = embed_code("raise RuntimeError('must not execute')", "key", "owner")
    assert extract_code(marked, "key").detected


def test_code_reembedding_does_not_accumulate_headers() -> None:
    marked = embed_code(embed_code(SOURCE, "old", "old-owner"), "new", "new-owner")
    assert marked.count("# AegisMark:v1:") == 1
    assert extract_code(marked, "new").detected


def test_text_visible_content_roundtrip_and_wrong_key() -> None:
    marked = embed_text(DOCUMENT, "key", "owner", "asset", 0)
    assert strip_invisible(marked) == DOCUMENT
    assert extract_text(marked, "key").detected
    assert not extract_text(marked, "wrong").detected


def test_text_tail_truncation_30_percent() -> None:
    marked = embed_text(DOCUMENT, "key", "owner")
    assert extract_text(truncate_text(marked), "key").detected


def test_text_partial_paragraph_deletion() -> None:
    marked = embed_text(DOCUMENT, "key", "owner")
    paragraphs = re.split(r"\n\s*\n", marked)
    remaining = "\n\n".join(p for i, p in enumerate(paragraphs) if i not in {0, 3, 7})
    assert extract_text(remaining, "key").detected


def test_text_single_paragraph_and_sanitization_loss() -> None:
    source = " ".join(["watermark"] * 90)
    marked = embed_text(source, "key", "owner")
    assert extract_text(truncate_text(marked), "key").detected
    assert not extract_text(strip_invisible(marked), "key").detected


def test_text_empty_rejected() -> None:
    with pytest.raises(ValueError):
        embed_text("  ", "key", "owner")
