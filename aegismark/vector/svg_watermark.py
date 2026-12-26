"""Authenticated SVG metadata and optional one-micro-unit coordinate encoding.

The structural channel uses the parity of coordinates rounded to six decimal
places. It survives XML indentation, attribute reordering and metadata removal,
but not coordinate rounding, optimization, rescaling or geometric edits. It
authenticates compact identifiers, not artwork integrity. Full metadata uses a
256-bit HMAC binding issuer, asset and a normalized artwork digest.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from typing import Any

from aegismark.code.common import SourceDetection
from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import (
    PAYLOAD_SIZE,
    Secret,
    create_payload,
    verify_payload,
)
from aegismark.crypto.statements import sign_statement, verify_statement
from aegismark.errors import CapacityError

SVG_NS = "http://www.w3.org/2000/svg"
AM_NS = "https://aegismark.example/ns/svg/v1"
RDF_NS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
MAX_SVG_BYTES = 256 * 1024
_NUMBER = r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?"
_TOKEN = re.compile(_NUMBER + r"|[MmZzLlHhVvCcSsQqTtAa]")
_NUMERIC = re.compile(_NUMBER)
_SCALE = Decimal(1_000_000)
_BITS = PAYLOAD_SIZE * 8
ET.register_namespace("", SVG_NS)
ET.register_namespace("rdf", RDF_NS)
ET.register_namespace("am", AM_NS)


@dataclass(frozen=True)
class SVGDetection(SourceDetection):
    """Keep provenance authentication separate from exact artwork binding."""

    content_matches: bool | None = None
    issuer: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            **super().to_dict(),
            "content_matches": self.content_matches,
            "issuer": self.issuer,
            "verification_passed": self.detected and self.content_matches is not False,
        }


def _parse(source: str) -> ET.Element:
    if not isinstance(source, str) or len(source.encode("utf-8")) > MAX_SVG_BYTES:
        raise ValueError(f"SVG source must be at most {MAX_SVG_BYTES} UTF-8 bytes")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", source, re.IGNORECASE):
        raise ValueError("SVG DTDs and entities are unsupported")
    try:
        root = ET.fromstring(source)
    except ET.ParseError as exc:
        raise ValueError("invalid SVG XML") from exc
    if root.tag not in {"svg", "{" + SVG_NS + "}svg"}:
        raise ValueError("expected an SVG root element")
    return root


def _tag(element: ET.Element) -> str:
    if element.tag.startswith("{" + SVG_NS + "}"):
        return element.tag.split("}", 1)[1]
    return element.tag if "}" not in element.tag else ""


def _tokens(value: str, path: bool) -> list[str]:
    pattern = _TOKEN if path else _NUMERIC
    matches = list(pattern.finditer(value))
    if re.sub(r"[\s,]", "", pattern.sub("", value)):
        return []
    return [m.group() for m in matches]


def _path_indices(tokens: list[str]) -> list[int]:
    indices: list[int] = []
    counts = {"M": 2, "L": 2, "H": 1, "V": 1, "C": 6, "S": 4, "Q": 4, "T": 2, "A": 7}
    i, command = 0, ""
    while i < len(tokens):
        if tokens[i].isalpha():
            command = tokens[i].upper()
            i += 1
            if command == "Z":
                command = ""
                continue
        count = counts.get(command, 0)
        if (
            not count
            or i + count > len(tokens)
            or any(t.isalpha() for t in tokens[i : i + count])
        ):
            return []
        # Arc radii, angle and boolean flags are never perturbed.
        indices.extend(range(i + 5, i + 7) if command == "A" else range(i, i + count))
        i += count
    return indices


@dataclass
class _Attribute:
    element: ET.Element
    name: str
    tokens: list[str]
    indices: list[int]


def _attributes(root: ET.Element) -> list[_Attribute]:
    result = []

    # Metadata and definitions may contain SVG snippets; only visible-tree
    # geometry is eligible, and traversal order is independent of attributes.
    def visit(element: ET.Element) -> None:
        tag = _tag(element)
        if tag in {"metadata", "defs", "clipPath", "mask", "symbol"}:
            return
        names = {
            "path": ("d",),
            "polygon": ("points",),
            "rect": ("x", "y", "width", "height"),
        }.get(tag, ())
        for name in names:
            value = element.get(name)
            if value is None:
                continue
            tokens = _tokens(value, tag == "path")
            indices = (
                _path_indices(tokens) if tag == "path" else list(range(len(tokens)))
            )
            if tag == "polygon" and len(tokens) % 2:
                indices = []
            if tag == "rect" and len(tokens) != 1:
                indices = []  # Unit-bearing CSS lengths are left untouched.
            eligible = []
            for index in indices:
                try:
                    number = Decimal(tokens[index])
                    if abs(number) <= Decimal("1e9") and (
                        name not in {"width", "height"} or number > Decimal("0.000002")
                    ):
                        eligible.append(index)
                except InvalidOperation:
                    continue
            if eligible:
                result.append(_Attribute(element, name, tokens, eligible))
        for child in element:
            visit(child)

    visit(root)
    return result


def svg_capacity(source: str) -> dict[str, int | bool]:
    """Return available eligible scalar coordinates and fixed payload needs."""
    slots = sum(len(a.indices) for a in _attributes(_parse(source)))
    return {
        "coordinate_slots": slots,
        "required_slots": _BITS,
        "structural_available": slots >= _BITS,
    }


def _digest(root: ET.Element) -> str:
    def record(element: ET.Element, preserve: bool = False) -> dict[str, Any] | None:
        if _tag(element) == "metadata":
            return None
        preserve = preserve or _tag(element) in {"text", "tspan", "textPath"}
        preserve = (
            preserve
            or element.get("{http://www.w3.org/XML/1998/namespace}space") == "preserve"
        )
        attrs = dict(element.attrib)
        for key in ("d", "points", "x", "y", "width", "height"):
            if key in attrs:
                tokens = _tokens(attrs[key], key == "d")
                if tokens:
                    attrs[key] = " ".join(
                        t if t.isalpha() else str(Decimal(t).normalize())
                        for t in tokens
                    )
        return {
            "tag": element.tag,
            "attributes": attrs,
            "text": element.text
            if element.text and (preserve or element.text.strip())
            else "",
            "children": [
                value
                for child in element
                if (value := record(child, preserve)) is not None
            ],
            "tails": [
                child.tail if child.tail and (preserve or child.tail.strip()) else ""
                for child in element
                if _tag(child) != "metadata"
            ],
        }

    return hashlib.sha256(canonical_json(record(root) or {})).hexdigest()


def _remove_own_metadata(root: ET.Element) -> None:
    for parent in root.iter():
        for child in list(parent):
            if (
                _tag(child) == "metadata"
                and child.find(".//{" + AM_NS + "}provenance") is not None
            ):
                parent.remove(child)


def embed_svg(
    source: str,
    secret: Secret,
    owner: str,
    asset_id: str | None = None,
    timestamp: int | None = None,
    *,
    structural: bool = False,
) -> str:
    """Embed non-rendering RDF/JSON provenance and optional coordinate bits.

    Structural encoding needs 168 eligible coordinates and changes each used
    scalar by at most 1.5e-6 SVG user units; SVG transforms may magnify this.
    """
    root = _parse(source)
    if not isinstance(structural, bool):
        raise ValueError("structural must be a boolean")
    payload = create_payload(secret, owner, asset_id, timestamp)
    _remove_own_metadata(root)
    if structural:
        attributes = _attributes(root)
        if sum(len(a.indices) for a in attributes) < _BITS:
            raise CapacityError(
                f"SVG structural channel needs {_BITS} coordinate slots"
            )
        bits = [(byte >> shift) & 1 for byte in payload for shift in range(7, -1, -1)]
        offset = 0
        for attribute in attributes:
            changed = False
            for index in attribute.indices:
                if offset == _BITS:
                    break
                integer = int(
                    (Decimal(attribute.tokens[index]) * _SCALE).to_integral_value(
                        rounding=ROUND_HALF_EVEN
                    )
                )
                integer += (bits[offset] - integer) % 2
                attribute.tokens[index] = format(Decimal(integer) / _SCALE, ".6f")
                offset += 1
                changed = True
            if changed:
                attribute.element.set(attribute.name, " ".join(attribute.tokens))
    statement = {
        "schema_version": 1,
        "kind": "svg",
        "issuer": owner,
        "watermark_payload_hex": payload.hex(),
        "artwork_sha256": _digest(root),
        "structural": structural,
    }
    envelope = sign_statement(statement, "svg", secret=secret)
    namespace = "{" + SVG_NS + "}" if root.tag.startswith("{") else ""
    metadata = ET.SubElement(root, namespace + "metadata")
    rdf = ET.SubElement(metadata, "{" + RDF_NS + "}RDF")
    description = ET.SubElement(rdf, "{" + RDF_NS + "}Description")
    provenance = ET.SubElement(description, "{" + AM_NS + "}provenance")
    provenance.text = canonical_json(envelope).decode("utf-8")
    return ET.tostring(root, encoding="unicode")


def extract_svg(source: str, secret: Secret) -> SVGDetection:
    """Authenticate metadata when present; otherwise attempt structural recovery.

    Damaged metadata never silently downgrades to a surviving structural mark.
    Structural-only success has content_matches=None, not an integrity claim.
    """
    import json

    root = _parse(source)
    metadata = root.findall(".//{" + AM_NS + "}provenance")
    try:
        if metadata:
            if len(metadata) != 1:
                raise ValueError("duplicate SVG provenance blocks")
            envelope = json.loads(metadata[0].text or "")
            if not isinstance(envelope, dict):
                raise ValueError("SVG provenance must be a JSON object")
            result = verify_statement(envelope, "svg", secret=secret)
            if not result["verification_passed"]:
                raise ValueError(result["reason"])
            statement = envelope["statement"]
            if statement["kind"] != "svg" or statement["schema_version"] != 1:
                raise ValueError("unsupported SVG provenance schema")
            payload = bytes.fromhex(statement["watermark_payload_hex"])
            provenance = verify_payload(payload, secret)
            matches = statement["artwork_sha256"] == _digest(root)
            return SVGDetection(
                True,
                provenance,
                "svg-metadata",
                reason="" if matches else "artwork digest mismatch",
                watermark_payload=payload,
                content_matches=matches,
                issuer=statement["issuer"],
            )
        bits = []
        for attribute in _attributes(root):
            for index in attribute.indices:
                integer = int(
                    (Decimal(attribute.tokens[index]) * _SCALE).to_integral_value(
                        rounding=ROUND_HALF_EVEN
                    )
                )
                bits.append(integer % 2)
                if len(bits) == _BITS:
                    break
            if len(bits) == _BITS:
                break
        if len(bits) < _BITS:
            raise ValueError("no metadata and insufficient structural coordinates")
        payload = bytes(
            sum(bits[i + j] << (7 - j) for j in range(8)) for i in range(0, _BITS, 8)
        )
        return SVGDetection(
            True,
            verify_payload(payload, secret),
            "svg-structural",
            watermark_payload=payload,
        )
    except (ValueError, TypeError, KeyError, AttributeError, InvalidOperation) as exc:
        return SVGDetection(
            False,
            None,
            "svg-metadata" if metadata else "svg-structural",
            reason=str(exc),
        )


def verify_svg(source: str, secret: Secret) -> dict[str, object]:
    """Return authentication plus artwork binding where metadata is available."""
    return extract_svg(source, secret).to_dict()
