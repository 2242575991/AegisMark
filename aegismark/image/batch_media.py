"""Batch media directory blind provenance watermarking and manifest auditing.

Eligible PNG, JPEG and WebP assets are watermarked into lossless PNG releases
with per-asset PSNR/SSIM and SHA-256 measurements, domain-separated HMAC-SHA256
manifest authentication, and optional Ed25519 public-key attestation.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import io
import json
import math
import os
import re
from collections.abc import Iterator, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from PIL import Image, UnidentifiedImageError

from aegismark import __version__
from aegismark.code.repo_scanner import EXCLUDED_DIRS
from aegismark.crypto.asymmetric import (
    sign_provenance_receipt,
    verify_provenance_receipt,
)
from aegismark.crypto.payload import Secret, create_payload, derive_key
from aegismark.errors import AegisMarkError, CapacityError
from aegismark.image.blind_watermark import (
    DEFAULT_ROTATION_ANGLES,
    BlindWatermarker,
    ImageDetection,
    load_image,
)
from aegismark.io_utils import atomic_write

MEDIA_MANIFEST_NAME = "media_provenance_manifest.json"
MEDIA_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp"})


def _canonical(data: dict[str, Any]) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _tag(data: dict[str, Any], secret: Secret) -> str:
    return hmac.new(
        derive_key(secret, "media-manifest/v1"), _canonical(data), hashlib.sha256
    ).hexdigest()


def _excluded(path: Path, patterns: Sequence[str]) -> bool:
    return bool(EXCLUDED_DIRS.intersection(path.parts)) or any(
        fnmatch.fnmatchcase(path.as_posix(), pattern) or path.match(pattern)
        for pattern in patterns
    )


def _media_files(root: Path, exclude: Sequence[str]) -> Iterator[Path]:
    for directory, dirs, names in os.walk(root, followlinks=False):
        parent = Path(directory)
        dirs[:] = sorted(
            name
            for name in dirs
            if not (parent / name).is_symlink()
            and not _excluded((parent / name).relative_to(root), exclude)
        )
        for name in sorted(names):
            path = parent / name
            if (
                not path.is_symlink()
                and path.suffix.lower() in MEDIA_EXTENSIONS
                and not _excluded(path.relative_to(root), exclude)
            ):
                yield path


def _root(path: str | Path) -> Path:
    resolved = Path(path).resolve()
    if not resolved.is_dir():
        raise ValueError(f"input directory does not exist: {path}")
    return resolved


def _png_bytes(image: Image.Image) -> bytes:
    stream = io.BytesIO()
    image.save(stream, format="PNG")
    return stream.getvalue()


def _embed_media_file(
    path: Path,
    source_rel: str,
    target_rel: str,
    marker: BlindWatermarker,
    owner: str,
    asset_prefix: str,
) -> tuple[dict[str, Any], bytes]:
    raw_before = path.read_bytes()
    sha256_before = hashlib.sha256(raw_before).hexdigest()
    source_image = load_image(path)
    width, height = source_image.size
    asset_name = (
        f"{asset_prefix.rstrip('/')}/{target_rel}" if asset_prefix else target_rel
    )
    owner_id = hashlib.sha256(owner.encode("utf-8")).hexdigest()[:8]
    asset_id = hashlib.sha256(asset_name.encode("utf-8")).hexdigest()[:8]
    entry: dict[str, Any] = {
        "path": target_rel,
        "source_path": source_rel,
        "source_format": path.suffix.lower(),
        "modality": "image",
        "width": width,
        "height": height,
        "owner_id": owner_id,
        "asset_id": asset_id,
        "asset_name": asset_name,
        "strength": marker.strength,
        "sha256_before": sha256_before,
        "status": "embedded",
    }
    try:
        marked = marker.embed(source_image, owner, asset_name)
    except CapacityError as exc:
        encoded = _png_bytes(source_image)
        entry.update(
            {
                "status": "skipped_small",
                "skip_reason": str(exc),
                "sha256_after": hashlib.sha256(encoded).hexdigest(),
                "psnr_db": None,
                "psnr_infinite": True,
                "ssim": None,
                "repetition": 0,
                "pilot_matches": 0,
                "pilot_trials": 0,
                "p_value": None,
                "watermark_payload_hex": None,
            }
        )
        return entry, encoded

    encoded = _png_bytes(marked)
    with Image.open(io.BytesIO(encoded)) as reopened:
        result = marker.extract(reopened, search_crops=False)
    if (
        not result.detected
        or result.provenance is None
        or result.watermark_payload is None
    ):
        raise AegisMarkError(
            f"embedded image provenance failed verification: {target_rel}"
        )
    if (result.provenance.owner_id, result.provenance.asset_id) != (
        owner_id,
        asset_id,
    ):
        raise AegisMarkError(f"embedded identifiers do not match: {target_rel}")
    from aegismark.benchmark.metrics import psnr, ssim

    quality_psnr = psnr(source_image, marked)
    quality_ssim = ssim(source_image, marked)
    entry.update(
        {
            "sha256_after": hashlib.sha256(encoded).hexdigest(),
            "psnr_db": quality_psnr if math.isfinite(quality_psnr) else None,
            "psnr_infinite": math.isinf(quality_psnr),
            "ssim": quality_ssim,
            "repetition": result.repetition,
            "pilot_matches": result.pilot_matches,
            "pilot_trials": result.pilot_trials,
            "p_value": result.p_value,
            "watermark_payload_hex": result.watermark_payload.hex(),
        }
    )
    return entry, encoded


def embed_media_directory(
    input_dir: str | Path,
    output_dir: str | Path,
    secret: Secret,
    owner: str,
    *,
    strength: float = 28.0,
    asset_prefix: str = "",
    manifest_path: str | Path | None = None,
    exclude: Sequence[str] = (),
    signing_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Recursively embed blind watermarks into eligible images as lossless PNGs.

    Output must be absent or empty and disjoint from input. Every watermarked
    PNG is verified in memory before writing any output file. Manifests carry
    domain-separated HMAC-SHA256 tags and optional Ed25519 attestations.
    """
    root, output = _root(input_dir), Path(output_dir).resolve()
    if root == output or output.is_relative_to(root) or root.is_relative_to(output):
        raise ValueError("input and output directories must be disjoint")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("output directory must be absent or empty")
    if not owner.strip():
        raise ValueError("owner must not be blank")
    derive_key(secret, "media-manifest/v1")
    marker = BlindWatermarker(secret, strength)
    manifest = (
        Path(manifest_path).resolve() if manifest_path else output / MEDIA_MANIFEST_NAME
    )
    if manifest.is_relative_to(root):
        raise ValueError("manifest must not overwrite the input directory")
    if manifest.exists():
        raise ValueError("manifest destination already exists")

    plans: list[tuple[Path, bytes]] = []
    entries: list[dict[str, Any]] = []
    seen_targets: dict[str, str] = {}
    for path in _media_files(root, exclude):
        relative = path.relative_to(root)
        target_rel = relative.with_suffix(".png").as_posix()
        if target_rel in seen_targets:
            raise ValueError(
                f"output PNG path collision for {target_rel}: "
                f"{seen_targets[target_rel]} and {relative.as_posix()}"
            )
        seen_targets[target_rel] = relative.as_posix()
        target = output / relative.with_suffix(".png")
        if target == manifest:
            raise ValueError("manifest path collides with an output image")
        entry, data = _embed_media_file(
            path, relative.as_posix(), target_rel, marker, owner, asset_prefix
        )
        entries.append(entry)
        plans.append((target, data))

    body: dict[str, Any] = {
        "schema_version": 1,
        "manifest_type": "media_batch",
        "aegismark_version": __version__,
        "owner": owner,
        "asset_prefix": asset_prefix,
        "strength": marker.strength,
        "files": entries,
    }
    if signing_key is not None:
        body["artifacts"] = [
            {"path": entry["path"], "sha256_after": entry["sha256_after"]}
            for entry in entries
        ]
    body["authentication"] = {"algorithm": "HMAC-SHA256", "tag": _tag(body, secret)}
    if signing_key is not None:
        body["ed25519_attestation"] = sign_provenance_receipt(
            signing_key,
            modality="media_batch",
            owner=owner,
            artifact_sha256=hashlib.sha256(_canonical(body)).hexdigest(),
            watermark_payload=create_payload(
                secret, owner, asset_prefix or "media-batch"
            ),
            secret=secret,
        )

    output.mkdir(parents=True, exist_ok=True)
    for target, data in plans:
        atomic_write(target, data)
    atomic_write(
        manifest,
        (json.dumps(body, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode(
            "utf-8"
        ),
    )
    return body


def _load_manifest(
    path: Path,
    secret: Secret | None,
    public_key: str | bytes | None,
) -> tuple[dict[str, Any] | None, str | None, dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    unsigned = {k: v for k, v in data.items() if k != "ed25519_attestation"}
    body = {k: v for k, v in unsigned.items() if k != "authentication"}
    evidence: dict[str, Any] = {"hmac_verified": None, "signature_verified": None}
    errors: list[str] = []
    if secret is not None:
        authentication = data.get("authentication", {})
        valid = (
            isinstance(authentication, dict)
            and authentication.get("algorithm") == "HMAC-SHA256"
            and isinstance(authentication.get("tag"), str)
            and re.fullmatch(r"[0-9a-f]{64}", authentication["tag"]) is not None
            and hmac.compare_digest(authentication["tag"], _tag(body, secret))
        )
        evidence["hmac_verified"] = valid
        if not valid:
            errors.append("manifest authentication failed; baseline not trusted")
    if public_key is not None:
        attestation = data.get("ed25519_attestation")
        checked = verify_provenance_receipt(
            attestation if isinstance(attestation, dict) else {},
            hashlib.sha256(_canonical(unsigned)).hexdigest(),
            public_key,
        )
        valid = checked["verification_passed"] and (
            isinstance(attestation, dict)
            and attestation.get("modality") == "media_batch"
            and attestation.get("owner") == body.get("owner")
        )
        evidence["signature_verified"] = bool(valid)
        if not valid:
            errors.append("manifest Ed25519 verification failed: " + checked["reason"])
        if "artifacts" not in body:
            errors.append("signed manifest is missing its complete artifact index")
    if errors:
        return None, "; ".join(errors), evidence

    if (
        body.get("schema_version") != 1
        or body.get("manifest_type") != "media_batch"
        or not isinstance(body.get("files"), list)
    ):
        raise ValueError("unsupported media manifest schema")
    strength = body.get("strength")
    if (
        isinstance(strength, bool)
        or not isinstance(strength, (int, float))
        or not math.isfinite(strength)
        or not 8 <= float(strength) <= 120
    ):
        raise ValueError("invalid manifest strength")

    seen: set[str] = set()
    for entry in body["files"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ValueError("invalid manifest file entry")
        name = entry["path"]
        relative = PurePosixPath(name)
        if (
            relative.is_absolute()
            or not relative.parts
            or ".." in relative.parts
            or "\\" in name
            or ":" in name
            or name != relative.as_posix()
            or name in seen
            or relative.suffix.lower() not in MEDIA_EXTENSIONS
            or entry.get("modality") != "image"
        ):
            raise ValueError("manifest paths must be unique relative image paths")
        for digest_field in ("sha256_before", "sha256_after"):
            if not isinstance(entry.get(digest_field), str) or not re.fullmatch(
                r"[0-9a-f]{64}", entry[digest_field]
            ):
                raise ValueError("manifest file hash must be a SHA-256 hex digest")
        if entry.get("status") not in {"embedded", "skipped_small"}:
            raise ValueError("invalid manifest embedding status")
        if any(
            not isinstance(entry.get(id_field), str)
            for id_field in ("owner_id", "asset_id")
        ):
            raise ValueError("manifest entry is missing provenance identifiers")
        seen.add(name)

    if "artifacts" in body:
        if not isinstance(body["artifacts"], list):
            raise ValueError("manifest artifacts must be a list")
        indexed: dict[str, str] = {}
        for artifact in body["artifacts"]:
            if not isinstance(artifact, dict):
                raise ValueError("invalid artifact index entry")
            name_val, digest = artifact.get("path"), artifact.get("sha256_after")
            if not isinstance(name_val, str) or not isinstance(digest, str):
                raise ValueError("invalid artifact index path/hash")
            relative = PurePosixPath(name_val)
            if (
                relative.is_absolute()
                or not relative.parts
                or ".." in relative.parts
                or "\\" in name_val
                or ":" in name_val
                or name_val != relative.as_posix()
                or name_val in indexed
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
            ):
                raise ValueError("invalid or duplicate relative artifact path/hash")
            indexed[name_val] = digest
        if any(indexed.get(e["path"]) != e["sha256_after"] for e in body["files"]):
            raise ValueError("watermark file hashes disagree with the artifact index")
    return body, None, evidence


def _empty_detection(reason: str) -> ImageDetection:
    return ImageDetection(
        authenticated=False,
        provenance=None,
        p_value=1.0,
        pilot_matches=0,
        pilot_trials=0,
        repetition=0,
        reason=reason,
    )


def _verify_media_file(
    relative: str,
    path: Path | None,
    baseline: dict[str, Any] | None,
    marker: BlindWatermarker | None,
    *,
    allow_rotation: bool,
    rotation_angles: tuple[float, ...],
) -> dict[str, Any]:
    current_hash = None
    if path is None:
        result = _empty_detection("file is missing")
    else:
        raw = path.read_bytes()
        current_hash = hashlib.sha256(raw).hexdigest()
        if marker is None:
            result = _empty_detection("not-checked")
        else:
            try:
                result = marker.extract(
                    path,
                    allow_rotation=allow_rotation,
                    rotation_angles=rotation_angles,
                )
            except (CapacityError, UnidentifiedImageError, OSError, ValueError) as exc:
                result = _empty_detection(str(exc))

    hash_matches = current_hash == baseline["sha256_after"] if baseline else None
    provenance_matches = (
        (
            result.provenance is not None
            and result.provenance.owner_id == baseline["owner_id"]
            and result.provenance.asset_id == baseline["asset_id"]
        )
        if baseline and baseline["status"] == "embedded"
        else None
    )
    verified = (
        bool(hash_matches)
        if marker is None
        else result.detected and provenance_matches is not False
    )
    is_lossy_container = Path(relative).suffix.lower() in {".jpg", ".jpeg", ".webp"}
    if path is None:
        status = "missing"
    elif baseline and baseline["status"] == "skipped_small" and hash_matches:
        status = "skipped_small"
    elif marker is None:
        if baseline is None:
            status = "unlisted_or_forged"
        else:
            status = "signed_hash_verified" if verified else "hash_mismatch"
    elif not verified:
        status = "provenance_mismatch" if result.detected else "unmarked_or_forged"
    elif (
        hash_matches is False
        or result.recovered_transform != "identity"
        or (baseline is None and is_lossy_container)
    ):
        status = "modified_provenance_intact"
    else:
        status = "verified"

    return {
        "path": relative,
        "modality": "image",
        "status": status,
        **result.to_dict(),
        "verified": verified,
        "sha256_current": current_hash,
        "sha256_expected": baseline["sha256_after"] if baseline else None,
        "hash_matches": hash_matches,
        "provenance_matches_manifest": provenance_matches,
        "manifest_listed": baseline is not None,
    }


def verify_media_directory(
    input_dir: str | Path,
    secret: Secret | None = None,
    manifest_path: str | Path | None = None,
    exclude: Sequence[str] = (),
    public_key: str | bytes | None = None,
    *,
    strength: float | None = None,
    allow_rotation: bool = False,
    rotation_angles: tuple[float, ...] = DEFAULT_ROTATION_ANGLES,
) -> dict[str, Any]:
    """Audit a media directory for exact release integrity and watermark survival.

    With a symmetric secret, blind extraction distinguishes untouched PNGs,
    rotated or recompressed survivors, and unmarked or forged images. With an
    Ed25519 public key, signed manifests enforce exact SHA-256 release hashes.
    """
    root = _root(input_dir)
    if secret is None and public_key is None:
        raise ValueError("provide a secret or a trusted Ed25519 public key")
    if secret is not None:
        derive_key(secret, "media-manifest/v1")
    BlindWatermarker._normalize_angles(rotation_angles)

    manifest = (
        Path(manifest_path).resolve() if manifest_path else root / MEDIA_MANIFEST_NAME
    )
    body = None
    error = None
    evidence: dict[str, Any] = {"hmac_verified": None, "signature_verified": None}
    if manifest_path is not None or manifest.exists():
        body, error, evidence = _load_manifest(manifest, secret, public_key)
    elif public_key is not None:
        error = "public-key verification requires a signed media provenance manifest"
        evidence["signature_verified"] = False

    effective_strength = (
        float(strength)
        if strength is not None
        else float(body["strength"])
        if body is not None
        else 28.0
    )
    marker = (
        BlindWatermarker(secret, effective_strength) if secret is not None else None
    )

    expected = {entry["path"]: entry for entry in body["files"]} if body else {}
    expected = {
        name: entry
        for name, entry in expected.items()
        if not _excluded(Path(name), exclude)
    }
    actual = {
        path.relative_to(root).as_posix(): path
        for path in _media_files(root, exclude)
        if path.resolve() != manifest
    }

    integrity: list[dict[str, Any]] = []
    if body and "artifacts" in body:
        index = {
            a["path"]: a["sha256_after"]
            for a in body["artifacts"]
            if not _excluded(Path(a["path"]), exclude)
        }
        for name in sorted(index.keys() | actual.keys()):
            current = (
                hashlib.sha256(actual[name].read_bytes()).hexdigest()
                if name in actual
                else None
            )
            integrity.append(
                {
                    "path": name,
                    "sha256_expected": index.get(name),
                    "sha256_current": current,
                    "hash_matches": current is not None and current == index.get(name),
                }
            )
    exact_passed = bool(body is not None) and all(a["hash_matches"] for a in integrity)

    rows = [
        _verify_media_file(
            name,
            actual.get(name),
            expected.get(name),
            marker,
            allow_rotation=allow_rotation,
            rotation_angles=rotation_angles,
        )
        for name in sorted(actual.keys() | expected.keys())
    ]
    failures = sum(
        not row["verified"] and row["status"] != "skipped_small" for row in rows
    )
    survivors = sum(row["status"] == "modified_provenance_intact" for row in rows)
    return {
        "total_files": len(rows),
        "verified_watermarks": sum(row["verified"] and row["detected"] for row in rows),
        "exact_verified_files": sum(
            row["status"] in {"verified", "signed_hash_verified"} for row in rows
        ),
        "rotated_or_recompressed_survivors": survivors,
        "modified_but_provenance_intact": survivors,
        "unmarked_or_forged": failures,
        "skipped_files": sum(row["status"] == "skipped_small" for row in rows),
        "missing_files": sum(row["status"] == "missing" for row in rows),
        "allow_rotation": allow_rotation,
        "strength": effective_strength,
        "manifest_authenticated": body is not None if manifest.exists() else None,
        "manifest_error": error,
        "manifest": str(manifest) if manifest.exists() else None,
        **evidence,
        "verification_method": "dual"
        if public_key is not None and secret is not None
        else "ed25519-sha256"
        if public_key is not None
        else "hmac-watermark",
        "artifact_integrity": integrity,
        "verified_artifacts": sum(a["hash_matches"] for a in integrity),
        "release_integrity_passed": exact_passed if integrity or public_key else None,
        "verification_passed": error is None
        and failures == 0
        and (public_key is None or exact_passed),
        "files": rows,
    }
