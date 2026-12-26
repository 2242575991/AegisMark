"""Ten-modality content detection, verification scopes and Linked Data receipts."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import pytest

from aegismark.audio import embed_audio
from aegismark.bundle import create_bundle
from aegismark.code import embed_code, embed_text
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.image import BlindWatermarker
from aegismark.inspect import (
    detect_format,
    detect_modality,
    format_summary,
    inspect_artifact,
    to_c2pa_jsonld,
)
from aegismark.office import OFFICE_FORMATS, embed_office, make_minimal_office
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.sbom import attest_sbom, generate_sbom
from aegismark.vector import embed_svg

KEY = "inspector-test-secret"
EPOCH = 1_700_000_000


@pytest.fixture(scope="module")
def artifacts(tmp_path_factory, samples, audio_wav) -> dict:
    root = tmp_path_factory.mktemp("inspect")
    paths = {}
    image = BlindWatermarker(KEY).embed(samples["harbor"], "Publisher", "image", EPOCH)
    for format in ("png", "jpeg"):
        stream = io.BytesIO()
        image.save(stream, format="PNG" if format == "png" else "JPEG", quality=85)
        paths[format] = root / (format + ".bin")
        paths[format].write_bytes(stream.getvalue())
    text = " ".join("word" + str(i) for i in range(100))
    for format, value in (
        (
            "python",
            embed_code("VALUES = ['one', 'two']\n", KEY, "Publisher", timestamp=EPOCH),
        ),
        ("text", embed_text(text, KEY, "Publisher", timestamp=EPOCH)),
        (
            "svg",
            embed_svg(
                '<svg xmlns="http://www.w3.org/2000/svg">'
                '<rect width="10" height="10"/></svg>',
                KEY,
                "Publisher",
                timestamp=EPOCH,
            ),
        ),
    ):
        paths[format] = root / (format + ".bin")
        paths[format].write_text(value, encoding="utf-8")
    paths["pdf"] = root / "pdf.bin"
    paths["pdf"].write_bytes(
        embed_pdf(make_minimal_pdf(), KEY, "Publisher", timestamp=EPOCH)
    )
    audio = embed_audio(audio_wav, KEY, "Publisher", timestamp=EPOCH)
    paths["wav"] = root / "wav.bin"
    paths["wav"].write_bytes(audio.wav_bytes)
    Path(str(paths["wav"]) + ".aegismark.json").write_text(
        json.dumps(audio.receipt), encoding="utf-8"
    )
    inventory = root / "sbom-files"
    inventory.mkdir()
    (inventory / "source.txt").write_text("release artifact", encoding="utf-8")
    for format in ("cyclonedx", "spdx"):
        document = attest_sbom(
            generate_sbom(inventory, format, timestamp=EPOCH),
            inventory,
            "Publisher",
            secret=KEY,
            timestamp=EPOCH,
        )
        paths[format] = root / (format + ".bin")
        paths[format].write_text(json.dumps(document), encoding="utf-8")
    for format in OFFICE_FORMATS:
        paths[format] = root / (format + ".bin")
        paths[format].write_bytes(
            embed_office(make_minimal_office(format), KEY, "Publisher", timestamp=EPOCH)
        )
    bundle = root / "bundle"
    bundle.mkdir()
    (bundle / "artifact.pdf").write_bytes(paths["pdf"].read_bytes())
    paths["bundle"] = bundle / "renamed.bin"
    create_bundle(
        bundle, "Publisher", secret=KEY, timestamp=EPOCH, output=paths["bundle"]
    )
    return {"paths": paths, "inventory": inventory}


@pytest.mark.parametrize(
    "format,modality",
    [
        ("png", "image"),
        ("jpeg", "image"),
        ("svg", "svg"),
        ("wav", "audio"),
        ("pdf", "pdf"),
        ("python", "source"),
        ("text", "source"),
        ("cyclonedx", "sbom"),
        ("spdx", "sbom"),
        ("bundle", "bundle"),
        ("docx", "docx"),
        ("xlsx", "xlsx"),
        ("pptx", "pptx"),
    ],
)
def test_every_format_detects_and_verifies_without_extension(
    artifacts, format, modality
) -> None:
    path = artifacts["paths"][format]
    assert detect_modality(path.read_bytes()) == modality
    result = inspect_artifact(path, KEY)
    assert result["modality"] == modality and result["format"] == format
    assert result["verification_passed"], result
    assert result["authenticated"]
    assert result["artifact_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert result["size_bytes"] == path.stat().st_size
    if format in {"png", "jpeg", "python", "text"}:
        assert result["content_matches"] is None
        assert result["verification_scope"] == "watermark-identity"
    else:
        assert result["content_matches"] is True


@pytest.mark.parametrize(
    "format",
    [
        "png",
        "jpeg",
        "svg",
        "wav",
        "pdf",
        "python",
        "text",
        "cyclonedx",
        "spdx",
        "bundle",
        "docx",
        "xlsx",
        "pptx",
    ],
)
@pytest.mark.parametrize("secret", [None, "wrong-secret"])
def test_absent_or_wrong_secret_cannot_authenticate(artifacts, format, secret) -> None:
    result = inspect_artifact(artifacts["paths"][format], secret)
    assert not result["verification_passed"] and not result["authenticated"]
    assert not result["key_trusted"]


@pytest.mark.parametrize(
    "format",
    [
        "png",
        "jpeg",
        "svg",
        "wav",
        "pdf",
        "python",
        "text",
        "cyclonedx",
        "spdx",
        "bundle",
        "docx",
        "xlsx",
        "pptx",
    ],
)
def test_jsonld_preserves_raw_receipts_and_verification(artifacts, format) -> None:
    report = inspect_artifact(artifacts["paths"][format], KEY)
    before = json.dumps(report, sort_keys=True)
    document = to_c2pa_jsonld(report)
    assert json.dumps(report, sort_keys=True) == before
    assert document["@id"] == "urn:sha256:" + report["artifact_sha256"]
    assert isinstance(document["@context"], dict)
    assert document["@context"]["receipt"]["@type"] == "@json"
    assert document["assertions"][0]["receipt"] == report["receipt"]
    assert document["assertions"][0]["verification"]["verification_passed"] is True
    assert "not a C2PA manifest" in document["conformance"]
    assert KEY not in json.dumps(document)
    assert json.loads(json.dumps(document)) == document
    assert "scope:" in format_summary(report)


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
def test_sbom_document_and_inventory_scopes(artifacts, format, tmp_path: Path) -> None:
    path = artifacts["paths"][format]
    result = inspect_artifact(path, KEY, input_dir=artifacts["inventory"])
    assert (
        result["verification_passed"]
        and result["verification_scope"] == "sbom-inventory"
    )
    result = inspect_artifact(path, KEY, input_dir=tmp_path)
    assert not result["verification_passed"] and result["missing_files"] == [
        "source.txt"
    ]
    document = json.loads(path.read_bytes())
    document["name"] = "changed"
    altered = tmp_path / "altered.json"
    altered.write_text(json.dumps(document), encoding="utf-8")
    result = inspect_artifact(altered, KEY)
    assert result["authenticated"] and not result["content_matches"]
    assert not result["verification_passed"]


@pytest.mark.parametrize("change", ["modified", "added", "removed"])
def test_bundle_inventory_changes_are_visible(tmp_path: Path, change: str) -> None:
    asset = tmp_path / "one.txt"
    asset.write_text("one", encoding="utf-8")
    create_bundle(tmp_path, "Publisher", secret=KEY, timestamp=EPOCH)
    if change == "modified":
        asset.write_text("different", encoding="utf-8")
    elif change == "added":
        (tmp_path / "extra.txt").write_text("extra", encoding="utf-8")
    else:
        asset.unlink()
    report = inspect_artifact(tmp_path / "aegismark-bundle.json", KEY)
    assert report["authenticated"] and not report["verification_passed"]
    assert not report["content_matches"]


@pytest.mark.parametrize("pinned", ["correct", "wrong", "absent"])
@pytest.mark.parametrize("format", ["pdf", *OFFICE_FORMATS])
def test_ed25519_inspection_requires_pinned_key(
    tmp_path: Path, pinned: str, format: str
) -> None:
    private, public, _ = generate_ed25519_keypair()
    path = tmp_path / "signed.weird"
    path.write_bytes(
        (embed_pdf if format == "pdf" else embed_office)(
            make_minimal_pdf() if format == "pdf" else make_minimal_office(format),
            owner="Publisher",
            timestamp=0,
            signing_key=private,
        )
    )
    key = (
        public
        if pinned == "correct"
        else generate_ed25519_keypair()[1]
        if pinned == "wrong"
        else None
    )
    report = inspect_artifact(path, public_key=key)
    assert report["signature_valid"] and report["content_matches"]
    assert report["key_trusted"] is (pinned == "correct")
    assert report["verification_passed"] is (pinned == "correct")
    assert to_c2pa_jsonld(report)["assertions"][0]["verification"]["key_trusted"] is (
        pinned == "correct"
    )


@pytest.mark.parametrize("format", OFFICE_FORMATS)
def test_office_inspector_jsonld_inventory_scope(artifacts, format) -> None:
    report = inspect_artifact(artifacts["paths"][format], KEY)
    claim = to_c2pa_jsonld(report)["assertions"][0]["claim"]
    assert report["verification_scope"] == "office-package-members"
    assert claim["digestScope"] == "inventory_sha256"
    assert claim["assertedDigest"] == report["provenance"]["inventory_sha256"]


@pytest.mark.parametrize("format", OFFICE_FORMATS)
def test_office_inspector_reports_removed_main_parts(tmp_path, format) -> None:
    import zipfile

    from aegismark.office import ooxml_watermark as office

    raw = embed_office(make_minimal_office(format), KEY, "Publisher", timestamp=0)
    parts, _, _ = office._unpack(raw)
    del parts[
        {
            "docx": "word/document.xml",
            "xlsx": "xl/workbook.xml",
            "pptx": "ppt/presentation.xml",
        }[format]
    ]
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, data in parts.items():
            archive.writestr(name, data)
    path = tmp_path / "removed.bin"
    path.write_bytes(stream.getvalue())
    report = inspect_artifact(path, KEY)
    assert report["modality"] == format and report["detected"]
    assert report["authenticated"] and not report["verification_passed"]
    assert report["missing_parts"]


@pytest.mark.parametrize(
    "raw,format",
    [
        (b"ordinary prose", "text"),
        (b"VALUE = 3\n", "python"),
        (b'{"value":1}', "json"),
        (b"[]", "json"),
        (b"\xef\xbb\xbf# Title\n", "text"),
        (b'<?xml version="1.0"?><!--comment--><svg/>', "svg"),
        (b'<s:svg xmlns:s="http://www.w3.org/2000/svg"/>', "svg"),
        (b'{"statement":false}', "json"),
        (b'{"spdxVersion":null}', "json"),
        (b'{"bomFormat":"other"}', "json"),
    ],
)
def test_structural_detection_and_false_positive_controls(
    raw: bytes, format: str
) -> None:
    assert detect_format(raw)["format"] == format


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff\x00",
        b"PK\x03\x04\x00",
        b"\x00",
        b"text\x01",
        b'<!DOCTYPE svg [<!ENTITY e "x">]><svg/>',
    ],
)
def test_unsupported_binary_and_entity_documents(raw: bytes) -> None:
    with pytest.raises(ValueError):
        detect_format(raw)


@pytest.mark.parametrize(
    "raw",
    [b"unmarked text", make_minimal_pdf(), b"<svg/>", b'{"bomFormat":"CycloneDX"}'],
)
def test_unmarked_artifacts_do_not_claim_provenance(tmp_path: Path, raw: bytes) -> None:
    path = tmp_path / "unmarked.jpg"
    path.write_bytes(raw)
    report = inspect_artifact(path, KEY)
    assert not report["verification_passed"]
    assert "NOT VERIFIED" in format_summary(report)


def test_audio_without_receipt_has_only_identity_scope(
    artifacts, tmp_path: Path
) -> None:
    path = tmp_path / "noise.wav"
    path.write_bytes(artifacts["paths"]["wav"].read_bytes())
    report = inspect_artifact(path, KEY)
    assert report["verification_passed"] and report["content_matches"] is None
    assert report["verification_scope"] == "provenance"


def test_size_and_missing_path_validation(monkeypatch, tmp_path: Path) -> None:
    path = tmp_path / "large.bin"
    path.write_bytes(b"abcd")
    monkeypatch.setattr("aegismark.inspect.MAX_INSPECT_BYTES", 3)
    with pytest.raises(ValueError, match="exceeds"):
        inspect_artifact(path)
    with pytest.raises(ValueError, match="at most"):
        detect_format(b"abcd")
    with pytest.raises(FileNotFoundError):
        inspect_artifact(tmp_path / "missing")


@pytest.mark.parametrize("pinned", ["correct", "wrong", "absent"])
@pytest.mark.parametrize("secret", [None, KEY])
def test_existing_ed25519_artifact_receipts_map_without_trust_upgrades(
    artifacts, tmp_path: Path, pinned: str, secret
) -> None:
    from aegismark.crypto.asymmetric import sign_artifact_receipt

    path = tmp_path / "source.py"
    path.write_bytes(artifacts["paths"]["python"].read_bytes())
    private, public, _ = generate_ed25519_keypair()
    receipt = sign_artifact_receipt(path, KEY, private, "Publisher")
    key = (
        public
        if pinned == "correct"
        else generate_ed25519_keypair()[1]
        if pinned == "wrong"
        else None
    )
    report = inspect_artifact(path, secret, receipt=receipt, public_key=key)
    assert report["verification_passed"] is (pinned == "correct")
    assert report["receipt"] == receipt
    assert report["verification_scope"] == "exact-artifact-receipt"
    claim = to_c2pa_jsonld(report)["assertions"][0]["claim"]
    assert claim["issuer"] == "Publisher" and claim["signatureAlgorithm"] == "Ed25519"
    assert claim["assertedDigest"] == report["artifact_sha256"]


def test_pdf_claim_has_linked_identity_timestamp_and_digest(artifacts) -> None:
    report = inspect_artifact(artifacts["paths"]["pdf"], KEY)
    document = to_c2pa_jsonld(report)
    claim = document["assertions"][0]["claim"]
    assert (
        claim["issuer"] == "Publisher" and claim["issuedAt"] == "2023-11-14T22:13:20Z"
    )
    assert claim["assetId"] == report["receipt"]["statement"]["asset_id"]
    assert claim["assertedDigest"] == report["receipt"]["statement"]["body_sha256"]
    assert document["@context"]["issuedAt"]["@type"] == "xsd:dateTime"


@pytest.mark.parametrize(
    "receipt",
    [
        [],
        {"statement": []},
        {"statement": True},
        {"statement": {"timestamp": {}, "owner": [], "body_sha256": False}},
    ],
)
def test_jsonld_tolerates_malformed_untrusted_claims(artifacts, receipt) -> None:
    report = inspect_artifact(artifacts["paths"]["pdf"])
    report["receipt"] = receipt
    report["verification_passed"] = False
    document = to_c2pa_jsonld(report)
    assert document["assertions"][0]["receipt"] == receipt
    assert document["assertions"][0]["verification"]["verification_passed"] is False


def test_audio_blind_inspection_retains_sidecar_without_secret(artifacts) -> None:
    report = inspect_artifact(artifacts["paths"]["wav"])
    assert report["receipt"]["algorithm"] == "HMAC-SHA256"
    assert not report["verification_passed"]
    assert to_c2pa_jsonld(report)["assertions"][0]["receipt"] == report["receipt"]


def test_inspection_never_executes_uploaded_source(tmp_path: Path) -> None:
    path = tmp_path / "source.bin"
    path.write_text(
        embed_code("raise RuntimeError('must never execute')\n", KEY, "Publisher"),
        encoding="utf-8",
    )
    assert inspect_artifact(path, KEY)["verification_passed"]
