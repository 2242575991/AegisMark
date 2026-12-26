"""OPC round trips, complete member binding, malformed inputs and trust states."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import posixpath
import warnings
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.crypto.statements import sign_statement
from aegismark.office import (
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
from aegismark.office import ooxml_watermark as office

KEY = "office-functional-test-key"
EPOCH = 1_700_000_000
DOCUMENTS = {
    "docx": "word/document.xml",
    "xlsx": "xl/worksheets/sheet1.xml",
    "pptx": "ppt/slides/slide1.xml",
}


def unpack(raw: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def pack(parts: dict[str, bytes], *, comment: bytes = b"") -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.comment = comment
        for name, data in parts.items():
            archive.writestr(name, data)
    return stream.getvalue()


@pytest.fixture(scope="module", params=["hmac", "ed25519"])
def keys(request) -> tuple[dict, dict]:
    if request.param == "hmac":
        return {"secret": KEY}, {"secret": KEY}
    private, public, _ = generate_ed25519_keypair()
    return {"signing_key": private}, {"public_key": public}


@pytest.mark.parametrize("format", OFFICE_FORMATS)
def test_office_roundtrip_member_inventory_and_non_destructive_edit(
    format, keys
) -> None:
    signing, verification = keys
    parts = unpack(make_minimal_office(format, "  梁子恒 & < > 😀\n"))
    parts.update(
        {
            "custom/unrelated.bin": b"\x00\xfforiginal media",
            "docProps/core.xml": b"<core>original</core>",
        }
    )
    original = pack(parts, comment=b"retained ZIP comment")
    marked = embed_office(
        original, owner="梁子恒", asset_id="asset", timestamp=EPOCH, **signing
    )
    assert marked == embed_office(
        original, owner="梁子恒", asset_id="asset", timestamp=EPOCH, **signing
    )
    current = unpack(marked)
    assert set(current) == set(parts) | {PROVENANCE_PART}
    for name in parts:
        if name != office.CONTENT_TYPES_PART:
            assert current[name] == parts[name]
    receipt = json.loads(current[PROVENANCE_PART])
    statement = receipt["statement"]
    assert [member["name"] for member in statement["members"]] == sorted(parts)
    for member in statement["members"]:
        data = parts[member["name"]]
        assert member["sha256"] == hashlib.sha256(data).hexdigest()
        assert member["size"] == len(data)
    assert (
        base64.b64decode(statement["original_content_types_b64"])
        == parts[office.CONTENT_TYPES_PART]
    )
    assert statement["format"] == format
    types = ET.fromstring(current[office.CONTENT_TYPES_PART])
    overrides = [
        node for node in types if node.get("PartName") == "/" + PROVENANCE_PART
    ]
    assert (
        len(overrides) == 1
        and overrides[0].get("ContentType") == office.PROVENANCE_CONTENT_TYPE
    )
    with zipfile.ZipFile(io.BytesIO(marked)) as archive:
        assert archive.comment == b"retained ZIP comment"
        assert archive.namelist()[:-1] == list(parts)
    result = verify_office(marked, **verification)
    assert result["verification_passed"] and result["authenticated"]
    assert result["content_matches"] and result["key_trusted"]
    assert result["receipt"] == receipt and result["provenance"] == statement
    assert result["verification_scope"] == "office-package-members"


@pytest.mark.parametrize("format", OFFICE_FORMATS)
@pytest.mark.parametrize("kind", ["bytes", "path", "str"])
def test_office_input_forms_and_default_asset_id(tmp_path, format, kind, keys) -> None:
    signing, verification = keys
    raw = make_minimal_office(format)
    path = tmp_path / "misleading.pdf"
    path.write_bytes(raw)
    source = {"bytes": raw, "path": path, "str": str(path)}[kind]
    assert detect_office_format(source) == format
    marked = embed_office(source, owner="Publisher", timestamp=0, **signing)
    path.write_bytes(marked)
    recovered = extract_office(
        {"bytes": marked, "path": path, "str": str(path)}[kind], **verification
    )
    assert recovered["verification_passed"]
    assert (
        recovered["provenance"]["asset_id"]
        == recovered["provenance"]["inventory_sha256"]
    )


@pytest.mark.parametrize("format", OFFICE_FORMATS)
def test_every_document_xml_byte_is_bound(format, keys) -> None:
    signing, verification = keys
    marked = embed_office(
        make_minimal_office(format), owner="Publisher", timestamp=0, **signing
    )
    parts = unpack(marked)
    name, original = DOCUMENTS[format], parts[DOCUMENTS[format]]
    for offset in range(len(original)):
        parts[name] = (
            original[:offset] + bytes([original[offset] ^ 1]) + original[offset + 1 :]
        )
        result = verify_office(pack(parts), **verification)
        assert not result["verification_passed"], (format, offset)
        assert result["authenticated"] and not result["content_matches"]
        assert name in result["modified_parts"]


@pytest.mark.parametrize("format", OFFICE_FORMATS)
@pytest.mark.parametrize(
    "change", ["add", "remove", "rename", "types", "relationships", "media"]
)
def test_office_inventory_detects_changes_to_all_parts(format, change, keys) -> None:
    signing, verification = keys
    original = unpack(make_minimal_office(format))
    original["custom/media.bin"] = b"unchanged binary member"
    marked = embed_office(pack(original), owner="Publisher", timestamp=0, **signing)
    parts = unpack(marked)
    if change == "add":
        parts["custom/new.bin"] = b"new"
    elif change == "remove":
        del parts[DOCUMENTS[format]]
    elif change == "rename":
        parts["custom/renamed.bin"] = parts.pop("custom/media.bin")
    elif change == "types":
        parts[office.CONTENT_TYPES_PART] += b" "
    elif change == "relationships":
        parts["_rels/.rels"] += b" "
    else:
        parts["custom/media.bin"] = b"changed binary member"
    result = verify_office(pack(parts), **verification)
    assert result["detected"] and result["authenticated"]
    assert not result["verification_passed"] and not result["content_matches"]
    assert result["added_parts"] or result["missing_parts"] or result["modified_parts"]


@pytest.mark.parametrize("format", OFFICE_FORMATS)
def test_missing_stripped_wrong_and_untrusted_keys(format, keys) -> None:
    signing, verification = keys
    original = make_minimal_office(format)
    marked = embed_office(original, owner="Publisher", timestamp=0, **signing)
    absent = verify_office(original, **verification)
    assert not absent["detected"] and not absent["verification_passed"]
    blind = extract_office(marked)
    assert blind["detected"] and blind["content_matches"]
    assert (
        blind["receipt"]
        and not blind["key_trusted"]
        and not blind["verification_passed"]
    )
    assert blind["signature_valid"] is ("public_key" in verification)
    wrong = (
        {"secret": "wrong"}
        if "secret" in verification
        else {"public_key": generate_ed25519_keypair()[1]}
    )
    failed = verify_office(marked, **wrong)
    assert failed["content_matches"] and not failed["verification_passed"]
    assert not failed["authenticated"]
    stripped = unpack(marked)
    del stripped[PROVENANCE_PART]
    stripped[office.CONTENT_TYPES_PART] = unpack(original)[office.CONTENT_TYPES_PART]
    assert not verify_office(pack(stripped), **verification)["detected"]


@pytest.mark.parametrize("format", OFFICE_FORMATS)
@pytest.mark.parametrize(
    "field,value",
    [
        ("owner", "forged"),
        ("asset_id", "other"),
        ("timestamp", 1),
        ("kind", "pdf"),
        ("schema_version", True),
        ("schema_version", 2),
        ("format", "svg"),
        ("timestamp", -1),
        ("timestamp", True),
        ("owner", ""),
        ("owner", None),
        ("asset_id", " " * 10),
        ("members", []),
        ("members", {}),
        ("inventory_sha256", "0" * 64),
        ("original_content_types_b64", "%%%"),
        ("extra", "unexpected"),
    ],
)
def test_forged_or_malformed_statement_fields(format, field, value, keys) -> None:
    signing, verification = keys
    parts = unpack(
        embed_office(
            make_minimal_office(format), owner="Publisher", timestamp=0, **signing
        )
    )
    receipt = json.loads(parts[PROVENANCE_PART])
    receipt["statement"][field] = value
    parts[PROVENANCE_PART] = canonical_json(receipt)
    result = verify_office(pack(parts), **verification)
    assert result["detected"] and not result["verification_passed"]


@pytest.mark.parametrize("format", OFFICE_FORMATS)
@pytest.mark.parametrize(
    "change",
    [
        "signature",
        "algorithm",
        "envelope-extra",
        "json-list",
        "invalid-json",
        "duplicate-json",
        "nonfinite",
        "inventory-order",
    ],
)
def test_office_invalid_receipt_envelopes(format, change, keys) -> None:
    signing, verification = keys
    parts = unpack(
        embed_office(
            make_minimal_office(format), owner="Publisher", timestamp=0, **signing
        )
    )
    receipt = json.loads(parts[PROVENANCE_PART])
    if change == "signature":
        receipt["signature_b64"] = base64.b64encode(b"\0" * 64).decode()
    elif change == "algorithm":
        receipt["algorithm"] = "unsupported"
    elif change == "envelope-extra":
        receipt["extra"] = True
    elif change == "inventory-order":
        receipt["statement"]["members"].reverse()
    raw = canonical_json(receipt)
    raw = {
        "json-list": b"[]",
        "invalid-json": b"{broken",
        "duplicate-json": b'{"statement":{},"statement":{}}',
        "nonfinite": b'{"statement":NaN}',
    }.get(change, raw)
    parts[PROVENANCE_PART] = raw
    assert not verify_office(pack(parts), **verification)["verification_passed"]


@pytest.mark.parametrize(
    "change",
    [
        "duplicate",
        "unsorted",
        "bad-size",
        "bad-digest",
        "bad-name",
        "self-member",
        "missing-types",
    ],
)
def test_signed_invalid_member_schemas_still_fail_closed(change) -> None:
    parts = unpack(embed_office(make_minimal_docx(), KEY, "Publisher", timestamp=0))
    statement = json.loads(parts[PROVENANCE_PART])["statement"]
    members = statement["members"]
    if change == "duplicate":
        members.insert(0, members[0])
    elif change == "unsorted":
        members.reverse()
    elif change == "bad-size":
        members[0]["size"] = True
    elif change == "bad-digest":
        members[0]["sha256"] = "A" * 64
    elif change == "bad-name":
        members[0]["name"] = "../invalid"
    elif change == "self-member":
        members[0]["name"] = PROVENANCE_PART
    else:
        statement["members"] = [
            row for row in members if row["name"] != office.CONTENT_TYPES_PART
        ]
    statement["inventory_sha256"] = office._inventory_hash(statement["members"])
    parts[PROVENANCE_PART] = canonical_json(
        sign_statement(statement, "office", secret=KEY)
    )
    assert not verify_office(pack(parts), KEY)["verification_passed"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("owner", ""),
        ("owner", "  "),
        ("owner", None),
        ("owner", "😀" * 257),
        ("asset_id", ""),
        ("asset_id", 1),
        ("timestamp", -1),
        ("timestamp", 2**32),
        ("timestamp", True),
        ("timestamp", 1.5),
    ],
)
def test_office_embed_metadata_validation(field, value) -> None:
    arguments = {"secret": KEY, "owner": "Publisher", "timestamp": 0, field: value}
    with pytest.raises((ValueError, TypeError)):
        embed_office(make_minimal_docx(), **arguments)


@pytest.mark.parametrize("format", OFFICE_FORMATS)
def test_office_reembedding_and_cross_document_receipts(format) -> None:
    marked = embed_office(make_minimal_office(format), KEY, "Publisher", timestamp=0)
    with pytest.raises(ValueError, match="already"):
        embed_office(marked, KEY, "Other", timestamp=0)
    parts = unpack(
        embed_office(
            make_minimal_office(format, "different"), KEY, "Publisher", timestamp=0
        )
    )
    parts[PROVENANCE_PART] = unpack(marked)[PROVENANCE_PART]
    failed = verify_office(pack(parts), KEY)
    assert failed["authenticated"] and not failed["content_matches"]
    with pytest.raises(ValueError, match="exactly one"):
        embed_office(make_minimal_office(format), owner="Publisher")
    with pytest.raises(ValueError, match="exactly one"):
        embed_office(
            make_minimal_office(format),
            KEY,
            "Publisher",
            signing_key=generate_ed25519_keypair()[0],
        )


@pytest.mark.parametrize(
    "name",
    [
        "../outside",
        "/absolute",
        "a/../b",
        "a//b",
        "a//",
        "a?b",
        "a#b",
        "C:/part",
        "a\\b",
        "a/./b",
        "%2e%2e/part",
        "a/%2fb",
        "a\x00b",
    ],
)
def test_invalid_opc_member_names_are_rejected(name) -> None:
    parts = unpack(make_minimal_docx())
    # ZipInfo normalizes Windows separators and NULs when writing; insert these
    # bytes into both stored names to exercise the reader's original-name check.
    stored_name = "a!b" if name in {"a\\b", "a\x00b"} else name
    parts[stored_name] = b"invalid"
    raw = pack(parts)
    if stored_name != name:
        raw = raw.replace(stored_name.encode(), name.encode())
    with pytest.raises(ValueError, match="member name"):
        embed_office(raw, KEY, "Publisher")


@pytest.mark.parametrize(
    "change",
    [
        "not-zip",
        "empty-zip",
        "missing-types",
        "missing-rels",
        "missing-main",
        "bad-types",
        "bad-rels",
        "external-main",
        "duplicate-main",
        "macro-main",
        "dtd",
        "utf16-dtd",
        "duplicate-types",
        "duplicate-members",
        "case-alias",
        "symlink",
    ],
)
def test_malformed_or_unsupported_packages(change) -> None:
    parts = unpack(make_minimal_docx())
    raw = None
    if change == "not-zip":
        raw = b"not a ZIP archive"
    elif change == "empty-zip":
        raw = pack({})
    elif change.startswith("missing-"):
        del parts[
            {
                "missing-types": office.CONTENT_TYPES_PART,
                "missing-rels": "_rels/.rels",
                "missing-main": "word/document.xml",
            }[change]
        ]
    elif change == "bad-types":
        parts[office.CONTENT_TYPES_PART] = b"<invalid/>"
    elif change == "bad-rels":
        parts["_rels/.rels"] = b"<invalid/>"
    elif change == "external-main":
        parts["_rels/.rels"] = parts["_rels/.rels"].replace(
            b'Target="', b'TargetMode="External" Target="'
        )
    elif change == "duplicate-main":
        root = ET.fromstring(parts["_rels/.rels"])
        root.append(root[0])
        parts["_rels/.rels"] = ET.tostring(root)
    elif change == "macro-main":
        parts[office.CONTENT_TYPES_PART] = parts[office.CONTENT_TYPES_PART].replace(
            b"wordprocessingml.document.main+xml", b"wordprocessingml.template.main+xml"
        )
    elif change in {"dtd", "utf16-dtd"}:
        text = (
            '<!DOCTYPE Types [<!ENTITY fixture "text">]><Types xmlns="'
            + office.CT_NS
            + '"/>'
        )
        parts[office.CONTENT_TYPES_PART] = text.encode(
            "utf-16" if change == "utf16-dtd" else "utf-8"
        )
    elif change == "duplicate-types":
        root = ET.fromstring(parts[office.CONTENT_TYPES_PART])
        root.append(root[0])
        parts[office.CONTENT_TYPES_PART] = ET.tostring(root)
    elif change == "case-alias":
        parts["WORD/document.xml"] = parts["word/document.xml"]
    elif change in {"duplicate-members", "symlink"}:
        stream = io.BytesIO(pack(parts))
        with warnings.catch_warnings(), zipfile.ZipFile(stream, "a") as archive:
            warnings.simplefilter("ignore", UserWarning)
            info = zipfile.ZipInfo(
                "word/document.xml" if change == "duplicate-members" else "custom/link"
            )
            if change == "symlink":
                info.create_system = 3
                info.external_attr = 0o120777 << 16
            archive.writestr(info, b"link")
        raw = stream.getvalue()
    raw = pack(parts) if raw is None else raw
    with pytest.raises(ValueError):
        embed_office(raw, KEY, "Publisher")
    assert not verify_office(raw, KEY)["verification_passed"]


@pytest.mark.parametrize(
    "format,factory",
    [
        ("docx", make_minimal_docx),
        ("xlsx", make_minimal_xlsx),
        ("pptx", make_minimal_pptx),
    ],
)
@pytest.mark.parametrize("text", ["", "  spaced  ", "& < > \" ' 梁子恒 😀", "a\nb\tc"])
def test_fixture_generators_are_deterministic_and_escape_xml(
    format, factory, text
) -> None:
    raw = factory(text)
    assert raw == factory(text) == make_minimal_office(format, text)
    assert detect_office_format(raw) == format
    for name, data in unpack(raw).items():
        if name.endswith((".xml", ".rels")):
            ET.fromstring(data)
    node = ET.fromstring(unpack(raw)[DOCUMENTS[format]])
    assert text in "".join(node.itertext()) or text == ""


@pytest.mark.parametrize("text", [None, 1, "a" * 4097, "\0", "\ud800", "\ufffe"])
def test_fixture_rejects_invalid_xml_text(text) -> None:
    with pytest.raises(ValueError):
        make_minimal_office(text=text)


@pytest.mark.parametrize(
    "limit", ["archive", "member", "expanded", "members", "content-types", "receipt"]
)
def test_office_resource_limits(monkeypatch, limit) -> None:
    raw = make_minimal_docx()
    marked = embed_office(raw, KEY, "Publisher", timestamp=0)
    constant = {
        "archive": "MAX_OFFICE_BYTES",
        "member": "MAX_MEMBER_BYTES",
        "expanded": "MAX_EXPANDED_BYTES",
        "members": "MAX_MEMBERS",
        "content-types": "MAX_CONTENT_TYPES_BYTES",
        "receipt": "MAX_RECEIPT_BYTES",
    }[limit]
    monkeypatch.setattr(office, constant, 1)
    with pytest.raises(ValueError):
        embed_office(raw, KEY, "Publisher")
    if limit == "archive":
        with pytest.raises(ValueError):
            extract_office(marked, KEY)
    else:
        assert not verify_office(marked, KEY)["verification_passed"]


def test_office_missing_path_and_zip_metadata_scope(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        embed_office(tmp_path / "missing.docx", KEY, "Publisher")
    marked = embed_office(make_minimal_docx(), KEY, "Publisher", timestamp=0)
    # Recompression/reordering is permitted; uncompressed member bytes are bound.
    reordered = pack(
        dict(reversed(list(unpack(marked).items()))), comment=b"new ZIP comment"
    )
    assert verify_office(reordered, KEY)["verification_passed"]


@pytest.mark.parametrize("format", OFFICE_FORMATS)
def test_minimal_fixture_internal_relationships_and_content_types_resolve(
    format,
) -> None:
    parts = unpack(make_minimal_office(format))
    types = ET.fromstring(parts[office.CONTENT_TYPES_PART])
    overrides = {
        node.get("PartName"): node.get("ContentType")
        for node in types
        if node.tag.endswith("}Override")
    }
    defaults = {
        node.get("Extension"): node.get("ContentType")
        for node in types
        if node.tag.endswith("}Default")
    }
    for name, data in parts.items():
        if name != office.CONTENT_TYPES_PART:
            assert overrides.get("/" + name) or defaults.get(name.rsplit(".", 1)[-1])
        if not name.endswith(".rels"):
            continue
        base = (
            "" if name == "_rels/.rels" else posixpath.dirname(posixpath.dirname(name))
        )
        root = ET.fromstring(data)
        ids = [node.get("Id") for node in root]
        assert len(ids) == len(set(ids))
        for relation in root:
            assert (
                posixpath.normpath(posixpath.join(base, relation.attrib["Target"]))
                in parts
            )


def test_zip_directory_members_are_bound_and_deep_receipts_fail_closed() -> None:
    parts = unpack(make_minimal_docx())
    parts["custom/"] = b""
    marked = embed_office(pack(parts), KEY, "Publisher", timestamp=0)
    assert verify_office(marked, KEY)["verification_passed"]
    parts = unpack(marked)
    del parts["custom/"]
    assert verify_office(pack(parts), KEY)["missing_parts"] == ["custom/"]
    del parts["word/document.xml"]
    parts[PROVENANCE_PART] = b"[" * 2000 + b"0" + b"]" * 2000
    assert not extract_office(pack(parts), KEY)["verification_passed"]
    with pytest.raises(ValueError, match="detection hint"):
        detect_office_format(pack(parts))
