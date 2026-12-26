"""Stdlib OPC provenance without rewriting document XML or media members.

The signed, sorted inventory hashes every original member's uncompressed bytes.
Only [Content_Types].xml changes: its original bytes travel inside the signed
statement, and verification requires the exact deterministic augmented version.
ZIP compression, ordering, timestamps and comments are outside the binding.
Office save/optimization can invalidate provenance. Existing OPC digital
signatures may be invalidated by changing content types. This is packaging
validation, not full OOXML schema validation, and no relationships are followed.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import sign_statement, verify_statement

OFFICE_FORMATS = ("docx", "xlsx", "pptx")
PROVENANCE_PART = "aegismark/provenance.json"
CONTENT_TYPES_PART = "[Content_Types].xml"
PROVENANCE_CONTENT_TYPE = "application/vnd.aegismark.provenance+json"
MAX_OFFICE_BYTES = 64 * 1024 * 1024
MAX_EXPANDED_BYTES = 128 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_MEMBERS = 4096
MAX_CONTENT_TYPES_BYTES = 1024 * 1024
MAX_RECEIPT_BYTES = 2 * 1024 * 1024
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE_REL = (
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
)
_MAIN_TYPES = {
    (
        "application/vnd.openxmlformats-officedocument."
        "wordprocessingml.document.main+xml"
    ): "docx",
    (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
    ): "xlsx",
    (
        "application/vnd.openxmlformats-officedocument."
        "presentationml.presentation.main+xml"
    ): "pptx",
}
_FIELDS = {
    "schema_version",
    "kind",
    "format",
    "owner",
    "asset_id",
    "timestamp",
    "members",
    "inventory_sha256",
    "original_content_types_b64",
}
_ZIP_ERRORS = (
    zipfile.BadZipFile,
    RuntimeError,
    NotImplementedError,
    EOFError,
    zlib.error,
)


def _read(source: bytes | str | Path) -> bytes:
    if isinstance(source, bytes):
        raw = source
    else:
        path = Path(source)
        if path.stat().st_size > MAX_OFFICE_BYTES:
            raise ValueError(f"Office package exceeds {MAX_OFFICE_BYTES} bytes")
        raw = path.read_bytes()
    if len(raw) > MAX_OFFICE_BYTES:
        raise ValueError(f"Office package exceeds {MAX_OFFICE_BYTES} bytes")
    return raw


def _name(name: str) -> bool:
    if (
        not name
        or len(name.encode("utf-8")) > 1024
        or name.startswith("/")
        or any(c in name for c in ("\\", ":", "#", "?"))
        or any(ord(c) < 32 for c in name)
    ):
        return False
    return all(
        part not in {"", ".", ".."}
        and unquote(part) not in {".", ".."}
        and not any(c in unquote(part) for c in ("/", "\\", "\0"))
        for part in (name[:-1] if name.endswith("/") else name).split("/")
    )


def _unpack(raw: bytes) -> tuple[dict[str, bytes], list[zipfile.ZipInfo], bytes]:
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_MEMBERS:
                raise ValueError(f"Office package exceeds {MAX_MEMBERS} members")
            parts: dict[str, bytes] = {}
            names: set[str] = set()
            expanded = 0
            for entry in entries:
                if not _name(entry.filename) or entry.orig_filename != entry.filename:
                    raise ValueError("invalid OPC member name")
                folded = entry.filename.casefold()
                if folded in names:
                    raise ValueError("duplicate or case-aliased OPC member")
                names.add(folded)
                if entry.flag_bits & 1:
                    raise ValueError("encrypted ZIP members are unsupported")
                if (entry.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError("OPC symbolic links are unsupported")
                if entry.compress_type not in {
                    zipfile.ZIP_STORED,
                    zipfile.ZIP_DEFLATED,
                }:
                    raise ValueError(
                        "OPC members require stored or deflate compression"
                    )
                expanded += entry.file_size
                if entry.file_size > MAX_MEMBER_BYTES or expanded > MAX_EXPANDED_BYTES:
                    raise ValueError(
                        "Office package exceeds expanded member size limits"
                    )
                with archive.open(entry) as stream:
                    data = stream.read(MAX_MEMBER_BYTES + 1)
                if len(data) != entry.file_size or len(data) > MAX_MEMBER_BYTES:
                    raise ValueError("invalid OPC member size")
                parts[entry.filename] = data
            return parts, entries, archive.comment
    except _ZIP_ERRORS as exc:
        raise ValueError(f"invalid Office ZIP package: {exc}") from exc


def _xml(raw: bytes) -> ET.Element:
    # Removing NULs also catches declarations in UTF-16/32 encodings before ET.
    if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", raw.replace(b"\0", b""), re.I):
        raise ValueError("OPC XML DTDs and entities are unsupported")
    try:
        return ET.fromstring(raw)
    except (ET.ParseError, LookupError) as exc:
        raise ValueError("invalid OPC XML") from exc


def _types(raw: bytes) -> ET.Element:
    if len(raw) > MAX_CONTENT_TYPES_BYTES:
        raise ValueError("OPC content types exceeds 1 MiB")
    root = _xml(raw)
    if root.tag != f"{{{CT_NS}}}Types" or root.attrib:
        raise ValueError("invalid OPC content types root")
    seen: set[tuple[str, str]] = set()
    for child in root:
        local = child.tag.removeprefix("{" + CT_NS + "}")
        key = "PartName" if local == "Override" else "Extension"
        if (
            local not in {"Default", "Override"}
            or child.tag != f"{{{CT_NS}}}{local}"
            or set(child.attrib) != {key, "ContentType"}
            or not child.get(key)
            or not child.get("ContentType")
            or len(child)
        ):
            raise ValueError("invalid OPC content type entry")
        value = child.attrib[key]
        if local == "Override" and (
            not value.startswith("/") or not _name(value[1:]) or value.endswith("/")
        ):
            raise ValueError("invalid OPC content type part name")
        identity = (local, value.casefold())
        if identity in seen:
            raise ValueError("duplicate OPC content type entry")
        seen.add(identity)
    return root


def _augment_types(raw: bytes) -> bytes:
    root = _types(raw)
    target = "/" + PROVENANCE_PART
    if any(child.get("PartName", "").casefold() == target for child in root):
        raise ValueError("Office package already declares AegisMark provenance")
    # Literal namespace declaration avoids dependence on ET's global prefix map.
    result = ET.Element("Types", {"xmlns": CT_NS})
    for child in root:
        ET.SubElement(result, child.tag.rsplit("}", 1)[-1], dict(child.attrib))
    ET.SubElement(
        result,
        "Override",
        {"PartName": target, "ContentType": PROVENANCE_CONTENT_TYPE},
    )
    return ET.tostring(result, encoding="utf-8", xml_declaration=True)


def _identify(parts: dict[str, bytes]) -> str:
    if CONTENT_TYPES_PART not in parts or "_rels/.rels" not in parts:
        raise ValueError("Office OPC content types or package relationships missing")
    types = _types(parts[CONTENT_TYPES_PART])
    relationships = _xml(parts["_rels/.rels"])
    if relationships.tag != f"{{{REL_NS}}}Relationships":
        raise ValueError("invalid OPC package relationships root")
    main = [
        node
        for node in relationships
        if node.tag == f"{{{REL_NS}}}Relationship"
        and node.get("Type")
        in {
            OFFICE_REL,
            "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument",
        }
    ]
    if len(main) != 1 or main[0].get("TargetMode", "Internal") != "Internal":
        raise ValueError(
            "Office package needs one internal officeDocument relationship"
        )
    target = main[0].get("Target", "").removeprefix("/")
    if not _name(target) or target not in parts:
        raise ValueError("Office main document part missing or invalid")
    content_type = next(
        (
            node.get("ContentType")
            for node in types
            if node.get("PartName") == "/" + target
        ),
        None,
    )
    if content_type not in _MAIN_TYPES:
        raise ValueError("unsupported Office main document content type")
    return _MAIN_TYPES[content_type]


def detect_office_format(source: bytes | str | Path) -> str:
    """Detect Office content; damaged marked packages retain a claimed format.

    A well-shaped receipt is a detection hint only. Verification still requires
    authenticating it and checking all package members, including missing roots.
    """
    parts = _unpack(_read(source))[0]
    try:
        return _identify(parts)
    except ValueError:
        if (
            PROVENANCE_PART not in parts
            or len(parts[PROVENANCE_PART]) > MAX_RECEIPT_BYTES
        ):
            raise
        try:
            receipt = _json(parts[PROVENANCE_PART])
            if not isinstance(receipt, dict):
                raise ValueError("invalid Office provenance detection hint")
            _statement(receipt.get("statement"))
            return str(receipt["statement"]["format"])
        except (RecursionError, TypeError, KeyError) as exc:
            raise ValueError("invalid Office provenance detection hint") from exc


def _inventory(parts: dict[str, bytes]) -> list[dict[str, Any]]:
    return [
        {
            "name": name,
            "size": len(parts[name]),
            "sha256": hashlib.sha256(parts[name]).hexdigest(),
        }
        for name in sorted(parts)
    ]


def _inventory_hash(members: list[dict[str, Any]]) -> str:
    return hashlib.sha256(canonical_json({"members": members})).hexdigest()


def _identity_field(name: str, value: Any) -> None:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.encode("utf-8")) > 1024
    ):
        raise ValueError(f"{name} must be nonempty and at most 1024 UTF-8 bytes")


def embed_office(
    source: bytes | str | Path,
    secret: Secret | None = None,
    owner: str = "",
    asset_id: str | None = None,
    timestamp: int | None = None,
    *,
    signing_key: bytes | None = None,
) -> bytes:
    """Add a signed provenance part, preserving every other original XML/media part.

    Already marked packages are rejected rather than silently discarding history.
    Exactly one HMAC secret or Ed25519 private PEM is required.
    """
    parts, entries, comment = _unpack(_read(source))
    format = _identify(parts)
    if any(name.casefold() == PROVENANCE_PART for name in parts):
        raise ValueError("Office package already contains AegisMark provenance")
    if len(parts) >= MAX_MEMBERS:
        raise ValueError("Office package has no room for a provenance member")
    types = _augment_types(parts[CONTENT_TYPES_PART])
    _types(types)
    members = _inventory(parts)
    digest = _inventory_hash(members)
    asset_id = digest if asset_id is None else asset_id
    _identity_field("owner", owner)
    _identity_field("asset_id", asset_id)
    epoch = int(time.time()) if timestamp is None else timestamp
    if type(epoch) is not int or not 0 <= epoch < 2**32:
        raise ValueError("timestamp must be an unsigned 32-bit UNIX epoch")
    receipt = sign_statement(
        {
            "schema_version": 1,
            "kind": "office",
            "format": format,
            "owner": owner,
            "asset_id": asset_id,
            "timestamp": epoch,
            "members": members,
            "inventory_sha256": digest,
            "original_content_types_b64": base64.b64encode(
                parts[CONTENT_TYPES_PART]
            ).decode("ascii"),
        },
        "office",
        secret=secret,
        signing_key=signing_key,
    )
    encoded = canonical_json(receipt)
    if len(encoded) > MAX_RECEIPT_BYTES:
        raise ValueError("Office provenance exceeds 2 MiB")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.comment = comment
        for entry in entries:
            archive.writestr(
                entry,
                types
                if entry.filename == CONTENT_TYPES_PART
                else parts[entry.filename],
            )
        info = zipfile.ZipInfo(PROVENANCE_PART, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, encoded)
    marked = buffer.getvalue()
    if len(marked) > MAX_OFFICE_BYTES:
        raise ValueError(f"marked Office package exceeds {MAX_OFFICE_BYTES} bytes")
    if (
        sum(len(data) for data in parts.values())
        - len(parts[CONTENT_TYPES_PART])
        + len(types)
        + len(encoded)
        > MAX_EXPANDED_BYTES
    ):
        raise ValueError("marked Office package exceeds expanded member size limits")
    return marked


def _json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate Office provenance JSON field")
            result[key] = value
        return result

    def reject(value: str) -> None:
        raise ValueError(f"nonfinite Office provenance value: {value}")

    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject
    )


def _statement(statement: Any) -> tuple[list[dict[str, Any]], bytes]:
    if (
        not isinstance(statement, dict)
        or set(statement) != _FIELDS
        or type(statement["schema_version"]) is not int
        or statement["schema_version"] != 1
        or statement["kind"] != "office"
        or statement["format"] not in OFFICE_FORMATS
        or type(statement["timestamp"]) is not int
        or not 0 <= statement["timestamp"] < 2**32
    ):
        raise ValueError("invalid Office provenance schema")
    _identity_field("owner", statement["owner"])
    _identity_field("asset_id", statement["asset_id"])
    members = statement["members"]
    if not isinstance(members, list) or not 1 <= len(members) < MAX_MEMBERS:
        raise ValueError("invalid Office provenance member inventory")
    names = []
    for member in members:
        if (
            not isinstance(member, dict)
            or set(member) != {"name", "size", "sha256"}
            or not isinstance(member["name"], str)
            or not _name(member["name"])
            or member["name"].casefold() == PROVENANCE_PART
            or type(member["size"]) is not int
            or not 0 <= member["size"] <= MAX_MEMBER_BYTES
            or not isinstance(member["sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", member["sha256"]) is None
        ):
            raise ValueError("invalid Office provenance member record")
        names.append(member["name"])
    if (
        names != sorted(names)
        or len({name.casefold() for name in names}) != len(names)
        or CONTENT_TYPES_PART not in names
        or statement["inventory_sha256"] != _inventory_hash(members)
    ):
        raise ValueError("Office inventory is unsorted, duplicated or inconsistent")
    encoded = statement["original_content_types_b64"]
    if not isinstance(encoded, str) or len(encoded) > MAX_CONTENT_TYPES_BYTES * 2:
        raise ValueError("invalid original OPC content types encoding")
    original = base64.b64decode(encoded, validate=True)
    if base64.b64encode(original).decode("ascii") != encoded:
        raise ValueError("original OPC content types is not canonical Base64")
    _types(original)
    return members, original


def extract_office(
    source: bytes | str | Path,
    secret: Secret | None = None,
    *,
    public_key: bytes | None = None,
) -> dict[str, Any]:
    """Blindly recover provenance; signature consistency and pinned trust differ."""
    raw = _read(source)
    result: dict[str, Any] = {
        "detected": False,
        "authenticated": False,
        "signature_valid": False,
        "key_trusted": False,
        "content_matches": False,
        "verification_passed": False,
        "channel": "office-opc-provenance",
        "verification_scope": "office-package-members",
        "receipt": None,
        "provenance": None,
        "malformed": False,
        "reason": "Office provenance missing or stripped",
    }
    try:
        parts, _, _ = _unpack(raw)
        result["detected"] = PROVENANCE_PART in parts
        if not result["detected"]:
            result["format"] = _identify(parts)
            return result
        if len(parts[PROVENANCE_PART]) > MAX_RECEIPT_BYTES:
            raise ValueError("Office provenance exceeds 2 MiB")
        receipt = _json(parts.pop(PROVENANCE_PART))
        if not isinstance(receipt, dict):
            raise ValueError("Office provenance must be a JSON object")
        result["receipt"] = receipt
        members, original_types = _statement(receipt.get("statement"))
        statement = receipt["statement"]
        result.update(
            provenance=statement,
            algorithm=receipt.get("algorithm"),
            format=statement["format"],
        )
        trust = verify_statement(
            receipt, "office", secret=secret, public_key=public_key
        )
        result.update(trust, authenticated=trust["verification_passed"])
        signature = receipt.get("signature_b64")
        if (
            not isinstance(signature, str)
            or base64.b64encode(base64.b64decode(signature, validate=True)).decode(
                "ascii"
            )
            != signature
        ):
            raise ValueError("Office signature encoding is not canonical Base64")
        current_types = parts.get(CONTENT_TYPES_PART)
        augmented = _augment_types(original_types)
        normalized = dict(parts)
        if CONTENT_TYPES_PART in normalized:
            normalized[CONTENT_TYPES_PART] = original_types
        actual = {row["name"]: row for row in _inventory(normalized)}
        expected = {row["name"]: row for row in members}
        added = sorted(actual.keys() - expected.keys())
        missing = sorted(expected.keys() - actual.keys())
        modified = sorted(
            name
            for name in actual.keys() & expected.keys()
            if actual[name] != expected[name]
        )
        if current_types != augmented and CONTENT_TYPES_PART not in modified:
            modified.append(CONTENT_TYPES_PART)
        result.update(
            added_parts=added, missing_parts=missing, modified_parts=sorted(modified)
        )
        format = _identify(parts)
        matches = not (added or missing or modified) and format == statement["format"]
        result.update(
            format=format,
            content_matches=matches,
            verification_passed=bool(trust["verification_passed"] and matches),
        )
        if not matches:
            result["reason"] = (
                "Office package member inventory or content types mismatch"
            )
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        UnicodeError,
    ) as exc:
        result.update(
            verification_passed=False,
            content_matches=False,
            malformed=True,
            reason=str(exc),
        )
    return result


def verify_office(
    source: bytes | str | Path,
    secret: Secret | None = None,
    *,
    public_key: bytes | None = None,
) -> dict[str, Any]:
    """Require a trusted signature, all original members and exact content types."""
    return extract_office(source, secret, public_key=public_key)


def _presentation_support(
    parts: dict[str, bytes],
    extra: list[tuple[str, str]],
    rels: Callable[[list[tuple[str, str, str]]], bytes],
) -> None:
    """Supply the slide-layout-master-theme relationships of a valid fixture."""
    namespaces = (
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
    )
    tree = (
        '<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/>'
        "<p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>"
        "</p:spTree></p:cSld>"
    )
    parts["ppt/slideLayouts/slideLayout1.xml"] = (
        "<p:sldLayout "
        + namespaces
        + ' type="blank" preserve="1">'
        + tree
        + "<p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>"
    ).encode()
    parts["ppt/slideMasters/slideMaster1.xml"] = (
        "<p:sldMaster "
        + namespaces
        + ">"
        + tree
        + '<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" '
        'accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" '
        'accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>'
        '<p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/>'
        "</p:sldLayoutIdLst></p:sldMaster>"
    ).encode()
    parts["ppt/slides/_rels/slide1.xml.rels"] = rels(
        [("rId1", "slideLayout", "../slideLayouts/slideLayout1.xml")]
    )
    parts["ppt/slideLayouts/_rels/slideLayout1.xml.rels"] = rels(
        [("rId1", "slideMaster", "../slideMasters/slideMaster1.xml")]
    )
    parts["ppt/slideMasters/_rels/slideMaster1.xml.rels"] = rels(
        [
            ("rId1", "slideLayout", "../slideLayouts/slideLayout1.xml"),
            ("rId2", "theme", "../theme/theme1.xml"),
        ]
    )
    theme = ET.Element(
        "a:theme",
        {
            "xmlns:a": "http://schemas.openxmlformats.org/drawingml/2006/main",
            "name": "AegisMark fixture",
        },
    )
    elements = ET.SubElement(theme, "a:themeElements")
    colors = ET.SubElement(elements, "a:clrScheme", {"name": "Fixture"})
    for name, color in zip(
        (
            "dk1",
            "lt1",
            "dk2",
            "lt2",
            "accent1",
            "accent2",
            "accent3",
            "accent4",
            "accent5",
            "accent6",
            "hlink",
            "folHlink",
        ),
        (
            "173431",
            "FFFFFF",
            "536A67",
            "F3F6F3",
            "087E68",
            "2274A5",
            "AB6855",
            "8765A0",
            "648F42",
            "D1AA39",
            "0055AA",
            "755088",
        ),
        strict=True,
    ):
        ET.SubElement(ET.SubElement(colors, "a:" + name), "a:srgbClr", {"val": color})
    fonts = ET.SubElement(elements, "a:fontScheme", {"name": "Fixture"})
    for kind in ("majorFont", "minorFont"):
        font = ET.SubElement(fonts, "a:" + kind)
        for script, typeface in (("latin", "Arial"), ("ea", ""), ("cs", "")):
            ET.SubElement(font, "a:" + script, {"typeface": typeface})
    styles = ET.SubElement(elements, "a:fmtScheme", {"name": "Fixture"})
    for kind in ("fillStyleLst", "lnStyleLst", "effectStyleLst", "bgFillStyleLst"):
        group = ET.SubElement(styles, "a:" + kind)
        for _ in range(3):
            if kind == "effectStyleLst":
                ET.SubElement(ET.SubElement(group, "a:effectStyle"), "a:effectLst")
            else:
                parent = (
                    ET.SubElement(group, "a:ln", {"w": "9525"})
                    if kind == "lnStyleLst"
                    else group
                )
                fill = ET.SubElement(parent, "a:solidFill")
                ET.SubElement(fill, "a:schemeClr", {"val": "phClr"})
    parts["ppt/theme/theme1.xml"] = ET.tostring(
        theme, encoding="utf-8", xml_declaration=True
    )
    for name, kind in (
        ("slideLayouts/slideLayout1.xml", "slideLayout"),
        ("slideMasters/slideMaster1.xml", "slideMaster"),
        ("theme/theme1.xml", "theme"),
    ):
        content_type = "application/vnd.openxmlformats-officedocument."
        content_type += (
            "theme+xml" if kind == "theme" else "presentationml." + kind + "+xml"
        )
        extra.append(("ppt/" + name, content_type))


def make_minimal_office(format: str = "docx", text: str = "AegisMark fixture") -> bytes:
    """Create deterministic, minimal OPC fixtures with valid document structures."""
    if format not in OFFICE_FORMATS:
        raise ValueError("Office fixture format must be docx, xlsx or pptx")
    if (
        not isinstance(text, str)
        or len(text) > 4096
        or any(
            not (
                c in "\t\r\n"
                or 32 <= ord(c) <= 0xD7FF
                or 0xE000 <= ord(c) <= 0xFFFD
                or 0x10000 <= ord(c) <= 0x10FFFF
            )
            for c in text
        )
    ):
        raise ValueError("fixture text must contain at most 4096 XML characters")
    # ET escapes user fixture text without depending on any global namespace map.
    text_node = ET.Element("t")
    text_node.text = text
    escaped = ET.tostring(text_node, encoding="unicode")[3:-4] if text else ""
    relationship_base = OFFICE_REL.rsplit("/", 1)[0] + "/"

    def rels(items: list[tuple[str, str, str]]) -> bytes:
        root = ET.Element("Relationships", {"xmlns": REL_NS})
        for id, kind, target in items:
            ET.SubElement(
                root,
                "Relationship",
                {"Id": id, "Type": relationship_base + kind, "Target": target},
            )
        return ET.tostring(root, encoding="utf-8", xml_declaration=True)

    if format == "docx":
        main = "word/document.xml"
        parts = {
            main: (
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                '<w:body><w:p><w:r><w:t xml:space="preserve">'
                + escaped
                + "</w:t></w:r></w:p>"
                '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/>'
                "</w:sectPr></w:body></w:document>"
            ).encode("utf-8")
        }
        extra: list[tuple[str, str]] = []
    elif format == "xlsx":
        main = "xl/workbook.xml"
        parts = {
            main: (
                b'<workbook xmlns="http://schemas.openxmlformats.org/'
                b'spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/'
                b'officeDocument/2006/relationships"><sheets>'
                b'<sheet name="Sheet1" sheetId="1" r:id="rId1"/>'
                b"</sheets></workbook>"
            ),
            "xl/_rels/workbook.xml.rels": rels(
                [("rId1", "worksheet", "worksheets/sheet1.xml")]
            ),
            "xl/worksheets/sheet1.xml": (
                '<worksheet xmlns="http://schemas.openxmlformats.org/'
                'spreadsheetml/2006/main"><sheetData><row r="1">'
                '<c r="A1" t="inlineStr"><is><t xml:space="preserve">'
                + escaped
                + "</t></is></c></row></sheetData></worksheet>"
            ).encode("utf-8"),
        }
        extra = [
            (
                "xl/worksheets/sheet1.xml",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml",
            )
        ]
    else:
        main = "ppt/presentation.xml"
        parts = {
            main: (
                b'<p:presentation xmlns:p="http://schemas.openxmlformats.org/'
                b'presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/'
                b'officeDocument/2006/relationships">'
                b'<p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId2"/>'
                b'</p:sldMasterIdLst><p:sldIdLst><p:sldId id="256" r:id="rId1"/>'
                b'</p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/>'
                b'<p:notesSz cx="6858000" cy="9144000"/></p:presentation>'
            ),
            "ppt/_rels/presentation.xml.rels": rels(
                [
                    ("rId1", "slide", "slides/slide1.xml"),
                    ("rId2", "slideMaster", "slideMasters/slideMaster1.xml"),
                ]
            ),
            "ppt/slides/slide1.xml": (
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/'
                'presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                '<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/>'
                "<p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>"
                '<p:sp><p:nvSpPr><p:cNvPr id="2" name="Fixture"/>'
                '<p:cNvSpPr txBox="1"/><p:nvPr/></p:nvSpPr>'
                '<p:spPr><a:xfrm><a:off x="914400" y="914400"/>'
                '<a:ext cx="7315200" cy="914400"/></a:xfrm>'
                '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr>'
                "<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>"
                + escaped
                + "</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
            ).encode("utf-8"),
        }
        extra = [
            (
                "ppt/slides/slide1.xml",
                "application/vnd.openxmlformats-officedocument.presentationml.slide+xml",
            )
        ]
        _presentation_support(parts, extra, rels)
    types = ET.Element("Types", {"xmlns": CT_NS})
    ET.SubElement(
        types,
        "Default",
        {
            "Extension": "rels",
            "ContentType": "application/vnd.openxmlformats-package.relationships+xml",
        },
    )
    ET.SubElement(
        types, "Default", {"Extension": "xml", "ContentType": "application/xml"}
    )
    main_type = next(key for key, value in _MAIN_TYPES.items() if value == format)
    for name, content_type in [(main, main_type), *extra]:
        ET.SubElement(
            types, "Override", {"PartName": "/" + name, "ContentType": content_type}
        )
    parts[CONTENT_TYPES_PART] = ET.tostring(
        types, encoding="utf-8", xml_declaration=True
    )
    parts["_rels/.rels"] = rels([("rId1", "officeDocument", main)])
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name in sorted(parts):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, parts[name])
    return stream.getvalue()


def make_minimal_docx(text: str = "AegisMark fixture") -> bytes:
    """Create a deterministic one-paragraph Word document."""
    return make_minimal_office("docx", text)


def make_minimal_xlsx(text: str = "AegisMark fixture") -> bytes:
    """Create a deterministic one-cell workbook."""
    return make_minimal_office("xlsx", text)


def make_minimal_pptx(text: str = "AegisMark fixture") -> bytes:
    """Create a deterministic one-slide presentation."""
    return make_minimal_office("pptx", text)
