"""Native SVG geometry, independent stripped recovery and honest integrity."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from decimal import Decimal
from typing import Any

import pytest

from aegismark.crypto import create_payload, verify_payload
from aegismark.errors import CapacityError
from aegismark.vector import embed_svg, extract_svg, svg_capacity, verify_svg
from aegismark.vector.svg_watermark import AM_NS, MAX_SVG_BYTES, SVG_NS

KEY = "svg-test-secret"
EPOCH = 1_700_000_000


def fixture(kind: str = "polygon", namespace: bool = True) -> str:
    if kind == "polygon":
        element = (
            '<polygon points="'
            + " ".join(f"{i % 32},{i * 7 % 32}" for i in range(100))
            + '" fill="none" stroke="black"/>'
        )
    elif kind == "path":
        element = (
            '<path d="M0 0 '
            + " ".join(f"L{i % 32} {i * 7 % 32}" for i in range(100))
            + ' Z"/>'
        )
    elif kind == "arc":
        element = (
            '<path d="M0 0 '
            + " ".join(f"A2 3 45 0 1 {i % 32} {i * 7 % 32}" for i in range(100))
            + '"/>'
        )
    else:
        element = "".join(
            f'<rect x="{i}" y="{i}" width="2" height="3"/>' for i in range(50)
        )
    ns = f' xmlns="{SVG_NS}"' if namespace else ""
    return f'<svg{ns} viewBox="0 0 64 64">{element}</svg>'


def strip_metadata(source: str) -> str:
    root = ET.fromstring(source)
    for parent in root.iter():
        for child in list(parent):
            if child.tag.rsplit("}", 1)[-1] == "metadata":
                parent.remove(child)
    return ET.tostring(root, encoding="unicode")


@pytest.mark.parametrize("kind", ["polygon", "path", "rect", "arc"])
@pytest.mark.parametrize("namespace", [True, False])
@pytest.mark.parametrize("structural", [True, False])
def test_svg_roundtrip_channels(kind: str, namespace: bool, structural: bool) -> None:
    source = fixture(kind, namespace)
    marked = embed_svg(source, KEY, "梁子恒", "demo", EPOCH, structural=structural)
    result = extract_svg(marked, KEY)
    assert result.detected and result.channel == "svg-metadata"
    assert result.content_matches and result.issuer == "梁子恒"
    assert result.provenance == verify_payload(
        create_payload(KEY, "梁子恒", "demo", EPOCH), KEY
    )
    assert verify_svg(marked, KEY)["verification_passed"]
    stripped = strip_metadata(marked)
    recovered = extract_svg(stripped, KEY)
    assert recovered.detected is structural
    if structural:
        assert recovered.channel == "svg-structural"
        assert recovered.provenance == result.provenance
        assert recovered.content_matches is None and recovered.issuer is None
    assert not extract_svg(marked, "wrong").authenticated
    assert not extract_svg(stripped, "wrong").authenticated


@pytest.mark.parametrize("kind", ["polygon", "path", "rect", "arc"])
def test_xml_reformatting_attribute_order_and_numeric_serialization(kind: str) -> None:
    marked = embed_svg(fixture(kind), KEY, "owner", "asset", EPOCH, structural=True)
    root = ET.fromstring(marked)
    ET.indent(root)
    for element in root.iter():
        items = list(element.attrib.items())
        element.attrib.clear()
        element.attrib.update(reversed(items))
    formatted = ET.tostring(root, encoding="unicode")
    assert verify_svg(formatted, KEY)["verification_passed"]
    assert extract_svg(strip_metadata(formatted), KEY).detected


def test_microencoding_perturbation_bound_and_arc_flags() -> None:
    from aegismark.vector.svg_watermark import _attributes, _parse

    for kind in ("polygon", "path", "rect", "arc"):
        source = fixture(kind)
        marked = embed_svg(source, KEY, "owner", "asset", EPOCH, structural=True)
        before, after = _attributes(_parse(source)), _attributes(_parse(marked))
        deltas = []
        for a, b in zip(before, after, strict=True):
            for index in a.indices:
                deltas.append(abs(Decimal(a.tokens[index]) - Decimal(b.tokens[index])))
            if kind == "arc":
                # Every non-coordinate token (including flags) is identical.
                assert all(
                    a.tokens[i] == b.tokens[i]
                    for i in range(len(a.tokens))
                    if i not in a.indices
                )
        assert deltas and max(deltas) <= Decimal("0.0000015")


@pytest.mark.parametrize("edit", ["geometry", "fill", "text"])
def test_artwork_edits_preserve_identity_but_fail_integrity(edit: str) -> None:
    marked = embed_svg(fixture(), KEY, "owner", "asset", EPOCH)
    if edit == "geometry":
        marked = marked.replace('viewBox="0 0 64 64"', 'viewBox="0 0 32 32"')
    elif edit == "fill":
        marked = marked.replace('fill="none"', 'fill="red"')
    else:
        marked = marked.replace("</svg>", "<text>added</text></svg>")
    result = verify_svg(marked, KEY)
    assert result["authenticated"] and result["content_matches"] is False
    assert not result["verification_passed"]


@pytest.mark.parametrize(
    "field", ["issuer", "artwork_sha256", "watermark_payload_hex", "structural"]
)
def test_metadata_tampering_never_downgrades(field: str) -> None:
    marked = embed_svg(fixture(), KEY, "owner", "asset", EPOCH, structural=True)
    root = ET.fromstring(marked)
    metadata = root.find(".//{" + AM_NS + "}provenance")
    assert metadata is not None
    envelope = json.loads(metadata.text or "")
    envelope["statement"][field] = "changed"
    metadata.text = json.dumps(envelope)
    result = extract_svg(ET.tostring(root, encoding="unicode"), KEY)
    assert not result.detected and result.channel == "svg-metadata"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "<svg>",
        "<html/>",
        '<x:svg xmlns:x="urn:other"/>',
        "<!DOCTYPE svg><svg/>",
        '<!DOCTYPE svg [<!ENTITY example "text">]><svg/>',
    ],
)
def test_invalid_or_unsupported_xml_rejected(bad: str) -> None:
    with pytest.raises(ValueError):
        embed_svg(bad, KEY, "owner")
    with pytest.raises(ValueError):
        extract_svg(bad, KEY)


@pytest.mark.parametrize(
    "source",
    [
        "<svg/>",
        '<svg><rect width="10px" height="20%"/></svg>',
        '<svg><defs><polygon points="0,0 1,1"/></defs></svg>',
    ],
)
def test_small_svg_metadata_capacity_and_explicit_structural_failure(
    source: str,
) -> None:
    assert not svg_capacity(source)["structural_available"]
    assert extract_svg(embed_svg(source, KEY, "owner"), KEY).detected
    with pytest.raises(CapacityError):
        embed_svg(source, KEY, "owner", structural=True)


@pytest.mark.parametrize("epoch", [-1, 2**32, True, 1.5])
def test_svg_invalid_epoch(epoch: Any) -> None:
    with pytest.raises(ValueError, match="timestamp"):
        embed_svg(fixture(), KEY, "owner", timestamp=epoch)


def test_oversized_svg_and_blank_owner() -> None:
    with pytest.raises(ValueError, match="at most"):
        svg_capacity(" " * (MAX_SVG_BYTES + 1))
    with pytest.raises(ValueError, match="owner"):
        embed_svg(fixture(), KEY, " ")


def test_foreign_metadata_and_reembedding() -> None:
    source = fixture().replace(">", "><metadata>Original credit</metadata>", 1)
    first = embed_svg(source, KEY, "owner", "asset", EPOCH, structural=True)
    assert "Original credit" in first
    second = embed_svg(first, KEY, "owner2", "asset2", EPOCH, structural=True)
    assert second.count("<am:provenance>") == 1
    assert verify_svg(second, KEY)["issuer"] == "owner2"
    assert extract_svg(strip_metadata(second), KEY).provenance == verify_payload(
        create_payload(KEY, "owner2", "asset2", EPOCH), KEY
    )


def test_duplicate_metadata_rejected() -> None:
    source = embed_svg(fixture(), KEY, "owner")
    root = ET.fromstring(source)
    metadata = list(root)[-1]
    import copy

    root.append(copy.deepcopy(metadata))
    assert not extract_svg(ET.tostring(root, encoding="unicode"), KEY).detected


@pytest.mark.parametrize("tail", ["different", " "])
def test_svg_text_tails_are_bound(tail: str) -> None:
    source = '<svg><text xml:space="preserve">A<tspan>B</tspan>C</text></svg>'
    marked = embed_svg(source, KEY, "owner")
    changed = marked.replace("</tspan>C", "</tspan>" + tail)
    assert not verify_svg(changed, KEY)["verification_passed"]
