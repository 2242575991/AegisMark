"""Signed mixed-asset inventories, trusted verification and portable releases."""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from PIL import Image

from aegismark.bundle import BUNDLE_NAME, create_bundle, verify_bundle
from aegismark.crypto import generate_ed25519_keypair
from aegismark.crypto.statements import sign_statement

KEY = "bundle-test-secret"
EPOCH = 1_700_000_000


@pytest.fixture
def assets(tmp_path: Path, audio_wav: bytes) -> Path:
    root = tmp_path / "release"
    root.mkdir()
    (root / "src").mkdir()
    (root / "src/app.py").write_text("VALUE = '1.0'\n", encoding="utf-8")
    (root / "说明.md").write_text("Release notes\n", encoding="utf-8")
    (root / "diagram.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg"/>', encoding="utf-8"
    )
    Image.new("RGB", (4, 4), "navy").save(root / "image.png")
    Image.new("RGB", (4, 4), "green").save(root / "photo.jpg")
    (root / "audio.wav").write_bytes(audio_wav)
    (root / "report.pdf").write_bytes(
        b"%PDF-1.4\n% Opaque document inventory fixture\n%%EOF\n"
    )
    (root / "bom.cdx.json").write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5"}), encoding="utf-8"
    )
    (root / "bom.spdx.json").write_text(
        json.dumps({"spdxVersion": "SPDX-2.3"}), encoding="utf-8"
    )
    (root / "opaque.bin").write_bytes(bytes(range(256)))
    return root


@pytest.fixture(params=["hmac", "ed25519"])
def credentials(request) -> tuple[dict[str, Any], dict[str, Any]]:
    if request.param == "hmac":
        return {"secret": KEY}, {"secret": KEY}
    private, public, _ = generate_ed25519_keypair()
    return {"signing_key": private}, {"public_key": public}


def test_cross_modal_roundtrip_and_determinism(assets: Path, credentials) -> None:
    signing, verification = credentials
    document = create_bundle(assets, "梁子恒", timestamp=EPOCH, **signing)
    assert (assets / BUNDLE_NAME).is_file()
    statement = document["statement"]
    modalities = {row["modality"] for row in statement["files"]}
    assert modalities == {
        "source",
        "document",
        "svg",
        "image",
        "audio",
        "sbom-cyclonedx",
        "sbom-spdx",
        "artifact",
    }
    assert len(statement["files"]) == 10
    result = verify_bundle(assets, **verification)
    assert (
        result["verification_passed"]
        and result["files_match"]
        and result["key_trusted"]
    )
    assert result["owner"] == "梁子恒" and result["timestamp"] == "2023-11-14T22:13:20Z"
    assert document == create_bundle(assets, "梁子恒", timestamp=EPOCH, **signing)
    assert str(assets) not in json.dumps(document)
    assert KEY not in json.dumps(document)


@pytest.mark.parametrize(
    "filename",
    [
        "src/app.py",
        "说明.md",
        "image.png",
        "photo.jpg",
        "diagram.svg",
        "audio.wav",
        "report.pdf",
        "bom.cdx.json",
        "bom.spdx.json",
        "opaque.bin",
    ],
)
@pytest.mark.parametrize("operation", ["modify", "remove"])
def test_each_asset_is_integrity_bound(
    assets: Path, credentials, filename: str, operation: str
) -> None:
    signing, verification = credentials
    create_bundle(assets, "owner", timestamp=EPOCH, **signing)
    target = assets / filename
    if operation == "modify":
        target.write_bytes(target.read_bytes() + b"changed")
    else:
        target.unlink()
    result = verify_bundle(assets, **verification)
    assert result["signature_valid"] and not result["verification_passed"]
    field = "modified_files" if operation == "modify" else "missing_files"
    assert result[field] == [filename]


def test_additions_relocation_reformatting_and_custom_output(
    assets: Path, credentials, tmp_path: Path
) -> None:
    signing, verification = credentials
    output = assets / "proofs/provenance.json"
    document = create_bundle(assets, "owner", output=output, timestamp=EPOCH, **signing)
    output.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")
    clone = tmp_path / "clone"
    shutil.copytree(assets, clone)
    assert verify_bundle(clone, clone / "proofs/provenance.json", **verification)[
        "verification_passed"
    ]
    assert verify_bundle(clone, document, **verification)["verification_passed"]
    (clone / "new.js").write_text("const value = 1;", encoding="utf-8")
    result = verify_bundle(clone, document, **verification)
    assert not result["verification_passed"] and result["added_files"] == ["new.js"]


@pytest.mark.parametrize(
    "field",
    [
        "owner",
        "timestamp",
        "files",
        "excludes",
        "manifest_path",
        "inventory_policy",
        "schema_version",
        "kind",
    ],
)
def test_manifest_fields_are_signed(assets: Path, credentials, field: str) -> None:
    signing, verification = credentials
    document = create_bundle(assets, "owner", timestamp=EPOCH, **signing)
    document["statement"][field] = "tampered"
    result = verify_bundle(assets, document, **verification)
    assert not result["verification_passed"] and not result["signature_valid"]


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate",
        "traversal",
        "absolute",
        "backslash",
        "digest",
        "size",
        "modality",
        "extra",
        "empty",
        "schema",
        "exclusions",
        "date",
    ],
)
def test_signed_malformed_inventory_is_rejected(assets: Path, mutation: str) -> None:
    original = create_bundle(assets, "owner", secret=KEY, timestamp=EPOCH)
    statement = copy.deepcopy(original["statement"])
    row = statement["files"][0]
    if mutation == "duplicate":
        statement["files"].append(copy.deepcopy(row))
    elif mutation in {"traversal", "absolute", "backslash"}:
        row["path"] = {
            "traversal": "../outside",
            "absolute": "/outside",
            "backslash": "src\\app.py",
        }[mutation]
    elif mutation == "digest":
        row["sha256"] = "G" * 64
    elif mutation == "size":
        row["size"] = True
    elif mutation == "modality":
        row["modality"] = ["source"]
    elif mutation == "extra":
        row["url"] = "outside"
    elif mutation == "empty":
        statement["files"] = []
    elif mutation == "schema":
        statement["schema_version"] = True
    elif mutation == "exclusions":
        statement["excludes"] = "*"
    else:
        statement["timestamp"] = "2026-99-01T00:00:00Z"
    malformed = sign_statement(statement, "bundle", secret=KEY)
    result = verify_bundle(assets, malformed, secret=KEY)
    assert (
        not result["verification_passed"]
        and result["signature_valid"]
        and result["reason"]
    )


def test_wrong_missing_and_unpinned_keys(assets: Path) -> None:
    create_bundle(assets, "owner", secret=KEY)
    for options in ({}, {"secret": "wrong"}):
        assert not verify_bundle(assets, **options)["verification_passed"]
    private, public, _ = generate_ed25519_keypair()
    create_bundle(assets, "owner", signing_key=private)
    unpinned = verify_bundle(assets)
    assert unpinned["signature_valid"] and not unpinned["key_trusted"]
    assert not unpinned["verification_passed"]
    assert not verify_bundle(assets, public_key=generate_ed25519_keypair()[1])[
        "verification_passed"
    ]
    assert verify_bundle(assets, public_key=public)["verification_passed"]


@pytest.mark.parametrize(
    "ignored",
    [
        ".git/config",
        ".venv/seed",
        ".secrets/key",
        ".env",
        ".env.local",
        "private.pem",
        "private.key",
        "private-key.txt",
        "dist/wheel.whl",
        "__pycache__/source.pyc",
    ],
)
def test_release_inventory_secret_and_build_exclusions(
    assets: Path, ignored: str
) -> None:
    before = create_bundle(assets, "owner", secret=KEY, timestamp=EPOCH)
    target = assets / ignored
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("excluded", encoding="utf-8")
    assert verify_bundle(assets, secret=KEY)["verification_passed"]
    assert before == create_bundle(assets, "owner", secret=KEY, timestamp=EPOCH)


def test_explicit_signed_globs_and_no_context_reuse(assets: Path) -> None:
    (assets / "runtime.log").write_text("one", encoding="utf-8")
    document = create_bundle(
        assets, "owner", secret=KEY, exclude=["*.log"], timestamp=EPOCH
    )
    (assets / "runtime.log").write_text("two", encoding="utf-8")
    assert verify_bundle(assets, secret=KEY)["verification_passed"]
    assert document["statement"]["excludes"] == ["*.log"]
    wrong_context = sign_statement(document["statement"], "sbom", secret=KEY)
    assert not verify_bundle(assets, wrong_context, secret=KEY)["verification_passed"]


@pytest.mark.parametrize("timestamp", [-1, 2**32, True, 0.5])
def test_invalid_timestamp(assets: Path, timestamp: Any) -> None:
    with pytest.raises(ValueError, match="timestamp"):
        create_bundle(assets, "owner", secret=KEY, timestamp=timestamp)


@pytest.mark.parametrize(
    "exclude", ["*.log", ["../outside"], ["/absolute"], ["src\\file"], [""]]
)
def test_invalid_exclusions(assets: Path, exclude: Any) -> None:
    with pytest.raises(ValueError, match="exclude"):
        create_bundle(assets, "owner", secret=KEY, exclude=exclude)


def test_no_key_blank_owner_empty_root_and_output_protection(
    assets: Path, tmp_path: Path
) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        create_bundle(assets, "owner")
    with pytest.raises(ValueError, match="owner"):
        create_bundle(assets, " ", secret=KEY)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match="at least one"):
        create_bundle(empty, "owner", secret=KEY)
    for path in (tmp_path / "outside.json", assets / "src/app.py"):
        with pytest.raises(ValueError, match="inside|overwrite"):
            create_bundle(assets, "owner", secret=KEY, output=path)
    assert (assets / "src/app.py").read_text(encoding="utf-8") == "VALUE = '1.0'\n"


def test_scan_refuses_symlink_entries(assets: Path, monkeypatch) -> None:
    original = Path.is_symlink
    monkeypatch.setattr(
        Path, "is_symlink", lambda path: path.name == "app.py" or original(path)
    )
    with pytest.raises(ValueError, match="symlinks"):
        create_bundle(assets, "owner", secret=KEY)
    assert not (assets / BUNDLE_NAME).exists()


@pytest.mark.parametrize("raw", ["[]", "null", "not JSON", '{"statement": []}'])
def test_invalid_manifest_file_fails_cleanly(assets: Path, raw: str) -> None:
    (assets / BUNDLE_NAME).write_text(raw, encoding="utf-8")
    result = verify_bundle(assets, secret=KEY)
    assert not result["verification_passed"] and result["reason"]
