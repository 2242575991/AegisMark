"""Geometric orientation/small-angle recovery and batch media directory tests."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from PIL import Image

from aegismark.benchmark.attacks import jpeg
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.image import (
    MEDIA_MANIFEST_NAME,
    BlindWatermarker,
    embed_media_directory,
    verify_media_directory,
)

SECRET = "v040-rotation-and-batch-secret"
OWNER = "梁子恒 / SEU-CyberSec"


def _cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "aegismark", *arguments],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=90,
    )


@pytest.fixture(scope="module")
def marked_harbor(samples: dict[str, Image.Image]) -> Image.Image:
    return BlindWatermarker(SECRET).embed(
        samples["harbor"], OWNER, "harbor-rot-001", 1_800_000_000
    )


@pytest.mark.parametrize(
    "transform_label,attack_fn",
    [
        ("identity", lambda img: img.copy()),
        ("rot90", lambda img: img.transpose(Image.Transpose.ROTATE_90)),
        ("rot180", lambda img: img.transpose(Image.Transpose.ROTATE_180)),
        ("rot270", lambda img: img.transpose(Image.Transpose.ROTATE_270)),
        ("flip_h", lambda img: img.transpose(Image.Transpose.FLIP_LEFT_RIGHT)),
    ],
)
def test_orthogonal_rotations_and_horizontal_flip_recovery(
    marked_harbor: Image.Image,
    transform_label: str,
    attack_fn: object,
) -> None:
    marker = BlindWatermarker(SECRET)
    attacked = attack_fn(marked_harbor)  # type: ignore[operator]
    if transform_label != "identity":
        without_rot = marker.extract(attacked, allow_rotation=False)
        assert not without_rot.detected
    recovered = marker.extract(attacked, allow_rotation=True)
    assert recovered.detected and recovered.authenticated
    assert recovered.p_value < 1e-6
    assert recovered.recovered_transform == transform_label
    assert recovered.to_dict()["recovered_transform"] == transform_label


def test_rectangular_nonsquare_rot90_and_rot270_recovery(
    samples: dict[str, Image.Image],
) -> None:
    rect = samples["diagram"].resize((480, 320))
    marker = BlindWatermarker(SECRET)
    marked = marker.embed(rect, OWNER, "rect-asset", 2027)
    for op, expected in [
        (Image.Transpose.ROTATE_90, "rot90"),
        (Image.Transpose.ROTATE_270, "rot270"),
    ]:
        rotated = marked.transpose(op)
        assert rotated.size == (320, 480)
        evidence = marker.extract(rotated, allow_rotation=True)
        assert evidence.detected and evidence.recovered_transform == expected
        assert evidence.canvas_size == (480, 320)


@pytest.mark.parametrize("angle", [-2.0, 2.0])
@pytest.mark.parametrize("expand", [False, True])
def test_small_angle_rotation_recovery_and_jpeg_combo(
    marked_harbor: Image.Image,
    angle: float,
    expand: bool,
) -> None:
    marker = BlindWatermarker(SECRET)
    rotated = marked_harbor.rotate(
        angle,
        resample=Image.Resampling.BICUBIC,
        expand=expand,
        fillcolor=(128, 128, 128),
    )
    assert not marker.extract(rotated, allow_rotation=False).detected
    evidence = marker.extract(rotated, allow_rotation=True)
    expected_label = f"angle_{angle:+.1f}deg"
    assert evidence.detected and evidence.authenticated
    assert evidence.p_value < 1e-6
    assert evidence.recovered_transform == expected_label
    if not expand:
        recompressed = jpeg(rotated, 75)
        combo = marker.extract(recompressed, allow_rotation=True)
        assert combo.detected and combo.recovered_transform == expected_label


def test_exact_bonferroni_multiple_testing_pvalue_scaling(
    marked_harbor: Image.Image,
) -> None:
    # Perturb slightly so raw binomial_tail is nonzero and finite for ratio check.
    noisy = jpeg(marked_harbor, 50)
    marker = BlindWatermarker(SECRET)
    base = marker.extract(noisy, search_crops=False, allow_rotation=False)
    # With search_crops=False and 2 angles, total planned hypotheses = 5 + 2 = 7.
    rot = marker.extract(
        noisy,
        search_crops=False,
        allow_rotation=True,
        rotation_angles=(-2.0, 2.0),
    )
    assert base.detected and rot.detected
    assert base.p_value > 0
    assert rot.p_value == pytest.approx(min(1.0, base.p_value * 7), rel=1e-12)


def test_unmarked_and_wrong_key_rotated_controls_have_zero_false_positives(
    samples: dict[str, Image.Image],
    marked_harbor: Image.Image,
) -> None:
    marker = BlindWatermarker(SECRET)
    for name in ("harbor", "texture", "diagram"):
        cover = samples[name]
        for candidate in (
            cover,
            cover.transpose(Image.Transpose.ROTATE_90),
            cover.transpose(Image.Transpose.FLIP_LEFT_RIGHT),
            cover.rotate(2.0, resample=Image.Resampling.BICUBIC, expand=False),
        ):
            res = marker.extract(candidate, allow_rotation=True)
            assert res.detected is False
            assert res.authenticated is False
    wrong = BlindWatermarker("different-secret").extract(
        marked_harbor.transpose(Image.Transpose.ROTATE_180),
        allow_rotation=True,
    )
    assert wrong.detected is False and wrong.authenticated is False


@pytest.mark.parametrize(
    "bad_angles",
    [
        (float("nan"),),
        (60.0,),
        (-46.0,),
        (True,),  # type: ignore[arg-type]
    ],
)
def test_invalid_rotation_angles_rejected(
    samples: dict[str, Image.Image],
    bad_angles: tuple[float, ...],
) -> None:
    marker = BlindWatermarker(SECRET)
    with pytest.raises(ValueError, match="rotation_angles"):
        marker.extract(
            samples["harbor"], allow_rotation=True, rotation_angles=bad_angles
        )


def test_cli_image_extract_allow_rotation(
    tmp_path: Path, marked_harbor: Image.Image
) -> None:
    rotated_path = tmp_path / "rotated.png"
    marked_harbor.rotate(-2.0, resample=Image.Resampling.BICUBIC, expand=False).save(
        rotated_path, format="PNG"
    )
    without_flag = _cli(
        "image-extract", "--input", str(rotated_path), "--secret", SECRET
    )
    assert without_flag.returncode == 1
    assert not json.loads(without_flag.stdout)["detected"]

    with_flag = _cli(
        "image-extract",
        "--input",
        str(rotated_path),
        "--secret",
        SECRET,
        "--allow-rotation",
    )
    assert with_flag.returncode == 0, with_flag.stderr
    payload = json.loads(with_flag.stdout)
    assert payload["detected"] and payload["recovered_transform"] == "angle_-2.0deg"


def test_batch_media_embed_ed25519_manifest_and_forensic_verify(
    tmp_path: Path,
    samples: dict[str, Image.Image],
) -> None:
    private_pem, public_pem, _ = generate_ed25519_keypair()
    raw_dir = tmp_path / "raw_media"
    nested = raw_dir / "nested"
    nested.mkdir(parents=True)

    # Save .png, .jpg, .jpeg, .webp, plus a tiny 48x48 icon (skipped_small).
    samples["harbor"].save(raw_dir / "harbor.png", format="PNG")
    samples["texture"].save(raw_dir / "texture.jpg", format="JPEG", quality=92)
    samples["diagram"].save(nested / "diagram.webp", format="WEBP", quality=92)
    samples["harbor"].resize((256, 256)).save(
        nested / "thumb.jpeg", format="JPEG", quality=90
    )
    Image.new("RGB", (48, 48), (60, 100, 140)).save(
        raw_dir / "tiny_icon.png", format="PNG"
    )

    out_dir = tmp_path / "signed_media"
    manifest = embed_media_directory(
        raw_dir,
        out_dir,
        SECRET,
        OWNER,
        asset_prefix="media-v0.4",
        signing_key=private_pem,
    )
    manifest_file = out_dir / MEDIA_MANIFEST_NAME
    assert manifest_file.exists()
    assert "ed25519_attestation" in manifest
    assert len(manifest["files"]) == 5

    embedded_entries = [e for e in manifest["files"] if e["status"] == "embedded"]
    skipped_entries = [e for e in manifest["files"] if e["status"] == "skipped_small"]
    assert len(embedded_entries) == 4 and len(skipped_entries) == 1
    for entry in embedded_entries:
        out_file = out_dir / entry["path"]
        assert out_file.suffix == ".png" and out_file.exists()
        assert entry["psnr_db"] > 38.0 and 0.90 < entry["ssim"] <= 1.0
        assert (
            hashlib.sha256(out_file.read_bytes()).hexdigest() == entry["sha256_after"]
        )

    # 1. Public-key-only exact release check (no secret required).
    pub_report = verify_media_directory(out_dir, public_key=public_pem)
    assert pub_report["verification_passed"]
    assert pub_report["signature_verified"] and pub_report["hmac_verified"] is None
    assert pub_report["verified_artifacts"] == 5

    # 2. Dual check (Ed25519 + HMAC + blind watermark recovery).
    dual_report = verify_media_directory(out_dir, SECRET, public_key=public_pem)
    assert dual_report["verification_passed"]
    assert dual_report["verified_watermarks"] == 4
    assert dual_report["skipped_files"] == 1
    assert dual_report["rotated_or_recompressed_survivors"] == 0
    assert dual_report["unmarked_or_forged"] == 0

    # 3. Wrong public key or tampered manifest fails verification.
    wrong_pub = generate_ed25519_keypair()[1]
    assert not verify_media_directory(out_dir, public_key=wrong_pub)[
        "verification_passed"
    ]
    tampered_manifest = tmp_path / "tampered_manifest.json"
    tampered_body = copy.deepcopy(manifest)
    tampered_body["owner"] = "attacker"
    tampered_manifest.write_text(
        json.dumps(tampered_body, ensure_ascii=False), encoding="utf-8", newline="\n"
    )
    assert not verify_media_directory(out_dir, SECRET, manifest_path=tampered_manifest)[
        "verification_passed"
    ]


def test_batch_media_cli_rotated_recompressed_and_forged_audit(
    tmp_path: Path,
    samples: dict[str, Image.Image],
) -> None:
    priv_path, pub_path = tmp_path / "ed_priv.pem", tmp_path / "ed_pub.pem"
    assert (
        _cli(
            "keygen", "--private-key", str(priv_path), "--public-key", str(pub_path)
        ).returncode
        == 0
    )

    in_dir = tmp_path / "in_assets"
    out_dir = tmp_path / "out_assets"
    in_dir.mkdir()
    samples["harbor"].save(in_dir / "harbor.jpg", format="JPEG", quality=92)
    samples["texture"].save(in_dir / "texture.webp", format="WEBP", quality=92)
    samples["diagram"].save(in_dir / "diagram.png", format="PNG")

    embed_res = _cli(
        "image-batch-embed",
        "--input-dir",
        str(in_dir),
        "--output-dir",
        str(out_dir),
        "--secret",
        SECRET,
        "--owner",
        OWNER,
        "--signing-key",
        str(priv_path),
    )
    assert embed_res.returncode == 0, embed_res.stderr
    embed_json = json.loads(embed_res.stdout)
    assert embed_json["embedded_files"] == 3 and embed_json["signed"] is True

    # Public-key CLI verification passes on untouched output directory.
    pub_res = _cli(
        "image-batch-verify",
        "--input-dir",
        str(out_dir),
        "--public-key",
        str(pub_path),
    )
    assert pub_res.returncode == 0, pub_res.stderr
    assert json.loads(pub_res.stdout)["verification_passed"]

    # Create an audited folder simulating real-world redistribution:
    # - diagram.png untouched
    # - harbor.png rotated 90 degrees
    # - texture.jpg rotated +2 degrees AND recompressed as JPEG
    audit_dir = tmp_path / "redistributed"
    audit_dir.mkdir()
    (audit_dir / "diagram.png").write_bytes((out_dir / "diagram.png").read_bytes())
    with Image.open(out_dir / "harbor.png") as harbor_marked:
        harbor_marked.transpose(Image.Transpose.ROTATE_90).save(
            audit_dir / "harbor.png", format="PNG"
        )
    with Image.open(out_dir / "texture.png") as texture_marked:
        texture_marked.rotate(
            2.0,
            resample=Image.Resampling.BICUBIC,
            expand=False,
            fillcolor=(128, 128, 128),
        ).save(audit_dir / "texture.jpg", format="JPEG", quality=82)

    survivors_res = _cli(
        "image-batch-verify",
        "--input-dir",
        str(audit_dir),
        "--secret",
        SECRET,
        "--allow-rotation",
    )
    assert survivors_res.returncode == 0, survivors_res.stderr
    survivors_data = json.loads(survivors_res.stdout)
    assert survivors_data["verification_passed"] is True
    assert survivors_data["verified_watermarks"] == 3
    assert survivors_data["exact_verified_files"] == 1
    assert survivors_data["rotated_or_recompressed_survivors"] == 2
    assert survivors_data["unmarked_or_forged"] == 0

    # Add an unmarked forged image -> exit status 1 and unmarked_or_forged == 1.
    samples["harbor"].save(audit_dir / "forged_unmarked.png", format="PNG")
    forged_res = _cli(
        "image-batch-verify",
        "--input-dir",
        str(audit_dir),
        "--secret",
        SECRET,
        "--allow-rotation",
    )
    assert forged_res.returncode == 1
    forged_data = json.loads(forged_res.stdout)
    assert forged_data["verification_passed"] is False
    assert forged_data["verified_watermarks"] == 3
    assert forged_data["unmarked_or_forged"] == 1
