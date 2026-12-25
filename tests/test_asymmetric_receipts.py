"""Public receipts bind real watermark payloads and exact release content."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from PIL import Image

from aegismark.cli import main
from aegismark.code import embed_code, embed_text
from aegismark.code.repo_scanner import embed_repository, verify_repository
from aegismark.crypto import create_payload
from aegismark.crypto.asymmetric import (
    DOMAIN,
    canonical_json,
    generate_ed25519_keypair,
    sign_artifact_receipt,
    sign_provenance_receipt,
    verify_artifact_receipt,
    verify_provenance_receipt,
)
from aegismark.image import BlindWatermarker

KEY = "receipt-test-embedding-secret"
OWNER = "梁子恒 / SEU"


def test_keygen_canonical_signature_and_public_trust() -> None:
    private, public, fingerprint = generate_ed25519_keypair()
    assert len(fingerprint) == 8 and private.startswith(b"-----BEGIN PRIVATE KEY")
    receipt = sign_provenance_receipt(
        private,
        modality="python",
        owner=OWNER,
        artifact_sha256="ab" * 32,
        watermark_payload=create_payload(KEY, OWNER, "demo", 1800000000),
        secret=KEY,
    )
    assert receipt["public_key_fingerprint"] == fingerprint
    key = serialization.load_pem_public_key(public)
    assert isinstance(key, Ed25519PublicKey)
    body = {k: v for k, v in receipt.items() if k != "ed25519_signature_b64"}
    # Check interoperability directly with cryptography, including the domain bytes.
    key.verify(
        base64.b64decode(receipt["ed25519_signature_b64"]),
        DOMAIN + canonical_json(body),
    )
    result = verify_provenance_receipt(receipt, "ab" * 32, public, KEY)
    assert result["verification_passed"] and result["key_trusted"]
    assert result["watermark_authenticated"]
    assert verify_provenance_receipt(dict(reversed(list(receipt.items()))))[
        "signature_valid"
    ]
    assert not verify_provenance_receipt(receipt)["key_trusted"]
    wrong_public = generate_ed25519_keypair()[1]
    assert not verify_provenance_receipt(receipt, public_key_pem=wrong_public)[
        "verification_passed"
    ]
    assert not verify_provenance_receipt(receipt, secret="wrong")["verification_passed"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("owner", "changed"),
        ("asset_id", "00000000"),
        ("artifact_sha256", "cd" * 32),
        ("ed25519_signature_b64", "invalid"),
        ("schema_version", True),
        ("timestamp_utc", "2099-01-01T00:00:00Z"),
        ("modality", "repository"),
        ("public_key_pem", "invalid"),
        ("watermark_payload_hex", "00" * 21),
        ("public_key_fingerprint", "00000000"),
    ],
)
def test_receipt_field_tampering_is_rejected(field: str, value: object) -> None:
    private, public, _ = generate_ed25519_keypair()
    receipt = sign_provenance_receipt(
        private,
        modality="python",
        owner=OWNER,
        artifact_sha256="ab" * 32,
        watermark_payload=create_payload(KEY, OWNER),
        secret=KEY,
    )
    receipt[field] = value
    assert not verify_provenance_receipt(receipt, "ab" * 32, public)[
        "verification_passed"
    ]


@pytest.mark.parametrize("modality", ["python", "markdown", "image"])
def test_actual_artifact_roundtrip_and_byte_integrity(
    tmp_path: Path,
    samples: dict[str, Image.Image],
    modality: str,
) -> None:
    private, public, _ = generate_ed25519_keypair()
    path = tmp_path / {"python": "a.py", "markdown": "a.md", "image": "a.png"}[modality]
    if modality == "image":
        BlindWatermarker(KEY).embed(samples["harbor"], OWNER, "asset").save(path)
    else:
        embed = embed_code if modality == "python" else embed_text
        source = (
            'VALUE = "你好"\n' if modality == "python" else "技术文档 demo words. " * 50
        )
        path.write_text(
            embed(source, KEY, OWNER, "asset"), encoding="utf-8", newline="\n"
        )
    original = path.read_bytes()
    receipt = sign_artifact_receipt(path, KEY, private, OWNER)
    assert receipt["modality"] == modality
    assert len(bytes.fromhex(receipt["watermark_payload_hex"])) == 21
    assert receipt["artifact_sha256"] == hashlib.sha256(original).hexdigest()
    assert verify_artifact_receipt(path, receipt, public)["verification_passed"]
    assert verify_artifact_receipt(path, receipt, public, KEY)["watermark_matches"]
    assert not verify_artifact_receipt(path, receipt, public, "wrong")[
        "verification_passed"
    ]
    assert path.read_bytes() == original
    path.write_bytes(original + b"\n")
    result = verify_artifact_receipt(path, receipt, public)
    assert result["signature_valid"] and result["artifact_matches"] is False
    assert not result["verification_passed"]


def test_sign_rejects_absent_watermark_and_mismatched_owner(tmp_path: Path) -> None:
    private, _, _ = generate_ed25519_keypair()
    path = tmp_path / "a.py"
    path.write_text('VALUE = "hello"\n', encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="no authenticated watermark"):
        sign_artifact_receipt(path, KEY, private, OWNER)
    with pytest.raises(ValueError, match="owner"):
        sign_provenance_receipt(
            private,
            modality="python",
            owner="another owner",
            artifact_sha256="ab" * 32,
            watermark_payload=create_payload(KEY, OWNER),
            secret=KEY,
        )


def _signed_repo(tmp_path: Path) -> tuple[Path, bytes, bytes]:
    private, public, _ = generate_ed25519_keypair()
    source, release = tmp_path / "source", tmp_path / "release"
    source.mkdir()
    (source / "module.py").write_text(
        'VALUE = "你好"\n', encoding="utf-8", newline="\n"
    )
    (source / "brief.md").write_text("# Brief\n", encoding="utf-8", newline="\n")
    (source / "asset.bin").write_bytes(bytes(range(256)))
    embed_repository(source, release, KEY, OWNER, signing_key=private)
    return release, private, public


def test_public_only_dual_and_legacy_signed_repository(tmp_path: Path) -> None:
    release, _, public = _signed_repo(tmp_path)
    public_result = verify_repository(release, public_key=public)
    assert public_result["signature_verified"] and public_result["verification_passed"]
    assert public_result["verified_artifacts"] == 3
    assert public_result["verified_watermarks"] == 0
    assert public_result["hmac_verified"] is None
    assert verify_repository(release, KEY)["verification_passed"]
    dual = verify_repository(release, KEY, public_key=public)
    assert dual["verification_passed"] and dual["verified_watermarks"] == 1
    assert dual["hmac_verified"] and dual["signature_verified"]
    assert not verify_repository(release, "wrong", public_key=public)[
        "verification_passed"
    ]
    assert not verify_repository(release, public_key=generate_ed25519_keypair()[1])[
        "verification_passed"
    ]
    manifest_path = release / "provenance_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    changed = copy.deepcopy(manifest)
    changed["owner"] = "changed"
    manifest_path.write_text(json.dumps(changed), encoding="utf-8", newline="\n")
    assert not verify_repository(release, public_key=public)["verification_passed"]


@pytest.mark.parametrize("operation", ["binary", "missing", "extra", "source"])
def test_public_verification_rejects_any_release_change(
    tmp_path: Path,
    operation: str,
) -> None:
    release, _, public = _signed_repo(tmp_path)
    if operation == "binary":
        (release / "asset.bin").write_bytes(b"changed")
    elif operation == "missing":
        (release / "asset.bin").unlink()
    elif operation == "extra":
        (release / "extra.txt").write_text("new", encoding="utf-8", newline="\n")
    else:
        path = release / "module.py"
        path.write_text(
            path.read_text(encoding="utf-8") + "X = 2\n", encoding="utf-8", newline="\n"
        )
    assert not verify_repository(release, public_key=public)["verification_passed"]
    assert not verify_repository(release, KEY, public_key=public)["verification_passed"]


def test_public_verification_requires_manifest_even_for_empty_repo(
    tmp_path: Path,
) -> None:
    public = generate_ed25519_keypair()[1]
    assert not verify_repository(tmp_path, public_key=public)["verification_passed"]
    with pytest.raises(ValueError, match="secret or"):
        verify_repository(tmp_path)


def test_receipt_and_repository_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    assert (
        main(["keygen", "--private-key", str(private), "--public-key", str(public)])
        == 0
    )
    assert len(json.loads(capsys.readouterr().out)["key_id"]) == 8
    before = private.read_bytes()
    assert (
        main(["keygen", "--private-key", str(private), "--public-key", str(public)])
        == 2
    )
    capsys.readouterr()
    assert private.read_bytes() == before
    source = tmp_path / "source"
    source.mkdir()
    (source / "a.py").write_text('X = "hello"\n', encoding="utf-8", newline="\n")
    release = tmp_path / "release"
    assert (
        main(
            [
                "repo-embed",
                "--input-dir",
                str(source),
                "--output-dir",
                str(release),
                "--owner",
                OWNER,
                "--secret",
                KEY,
                "--signing-key",
                str(private),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(["repo-verify", "--input-dir", str(release), "--public-key", str(public)])
        == 0
    )
    capsys.readouterr()
    artifact, receipt = release / "a.py", tmp_path / "receipt.json"
    assert (
        main(
            [
                "receipt-sign",
                "--input",
                str(artifact),
                "--secret",
                KEY,
                "--signing-key",
                str(private),
                "--owner",
                OWNER,
                "--output",
                str(receipt),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "receipt-verify",
                "--input",
                str(artifact),
                "--receipt",
                str(receipt),
                "--public-key",
                str(public),
                "--secret",
                KEY,
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["watermark_matches"]
    artifact.write_text("X = 3\n", encoding="utf-8", newline="\n")
    assert (
        main(
            [
                "receipt-verify",
                "--input",
                str(artifact),
                "--receipt",
                str(receipt),
                "--public-key",
                str(public),
            ]
        )
        == 1
    )
