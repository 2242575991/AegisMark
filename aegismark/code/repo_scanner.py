"""Batch provenance with a separately authenticated release manifest.

Source is parsed, never executed. The manifest authenticates full release hashes;
watermarks independently identify the publisher after incidental file edits.
"""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import hmac
import json
import os
import re
import shutil
from collections.abc import Iterator, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from aegismark import __version__
from aegismark.code.ast_watermark import code_capacity, embed_code, extract_code
from aegismark.code.common import SourceDetection
from aegismark.code.text_watermark import embed_text, extract_text
from aegismark.crypto.asymmetric import (
    sign_provenance_receipt,
    verify_provenance_receipt,
)
from aegismark.crypto.payload import Secret, create_payload, derive_key
from aegismark.errors import AegisMarkError
from aegismark.io_utils import atomic_write

MANIFEST_NAME = "provenance_manifest.json"
MIN_MARKDOWN_WORDS = 24
EXCLUDED_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)
_MODALITIES = {".py": "python", ".md": "markdown"}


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
        derive_key(secret, "repo-manifest/v1"), _canonical(data), hashlib.sha256
    ).hexdigest()


def _excluded(path: Path, patterns: Sequence[str]) -> bool:
    return bool(EXCLUDED_DIRS.intersection(path.parts)) or any(
        fnmatch.fnmatchcase(path.as_posix(), pattern) or path.match(pattern)
        for pattern in patterns
    )


def _files(root: Path, exclude: Sequence[str]) -> Iterator[Path]:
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
            if not path.is_symlink() and not _excluded(path.relative_to(root), exclude):
                yield path


def _root(path: str | Path) -> Path:
    resolved = Path(path).resolve()
    if not resolved.is_dir():
        raise ValueError(f"input directory does not exist: {path}")
    return resolved


def _ast_hash(source: str) -> str:
    tree = ast.dump(ast.parse(source.removeprefix("\ufeff")), include_attributes=False)
    return hashlib.sha256(tree.encode("utf-8")).hexdigest()


def _embed_file(
    path: Path,
    relative: str,
    secret: Secret,
    owner: str,
    asset_prefix: str,
) -> tuple[dict[str, Any], bytes]:
    raw = path.read_bytes()
    source = raw.decode("utf-8")
    modality = _MODALITIES[path.suffix.lower()]
    asset_name = f"{asset_prefix.rstrip('/')}/{relative}" if asset_prefix else relative
    entry: dict[str, Any] = {
        "path": relative,
        "modality": modality,
        "owner_id": hashlib.sha256(owner.encode("utf-8")).hexdigest()[:8],
        "asset_id": hashlib.sha256(asset_name.encode("utf-8")).hexdigest()[:8],
        "asset_name": asset_name,
        "sha256_before": hashlib.sha256(raw).hexdigest(),
        "channels_embedded": [],
        "ast_equivalent": None,
        "status": "embedded",
    }
    if modality == "python":
        marked = embed_code(source, secret, owner, asset_name)
        before, after = _ast_hash(source), _ast_hash(marked)
        if before != after:
            raise AegisMarkError(f"AST equivalence failed: {relative}")
        capacity = code_capacity(marked)
        entry.update(
            {
                "ast_equivalent": True,
                "ast_sha256_before": before,
                "ast_sha256_after": after,
                "structural_complete": capacity["structural_complete"],
                "channels_embedded": ["comment-header"]
                + (["structural-quotes"] if capacity["structural_bits"] else []),
            }
        )
        result = extract_code(marked, secret)
    elif len(re.findall(r"\S+", source)) < MIN_MARKDOWN_WORDS:
        entry.update(
            {
                "status": "skipped_short",
                "skip_reason": (
                    f"Markdown needs at least {MIN_MARKDOWN_WORDS} visible words"
                ),
                "sha256_after": entry["sha256_before"],
            }
        )
        return entry, raw
    else:
        marked = embed_text(source, secret, owner, asset_name)
        entry["channels_embedded"] = ["zero-width-frames"]
        result = extract_text(marked, secret)
    if not result.detected or result.provenance is None:
        raise AegisMarkError(f"embedded provenance failed verification: {relative}")
    if (result.provenance.owner_id, result.provenance.asset_id) != (
        entry["owner_id"],
        entry["asset_id"],
    ):
        raise AegisMarkError(f"embedded identifiers do not match: {relative}")
    encoded = marked.encode("utf-8")
    entry["sha256_after"] = hashlib.sha256(encoded).hexdigest()
    return entry, encoded


def embed_repository(
    input_dir: str | Path,
    output_dir: str | Path,
    secret: Secret,
    owner: str,
    asset_prefix: str = "",
    manifest_path: str | Path | None = None,
    exclude: Sequence[str] = (),
    signing_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Copy a release, watermark UTF-8 Python/Markdown, and authenticate its index.

    Output must be absent or empty and disjoint from input. Other regular files
    are copied unchanged; symlinks and excluded directories are never followed.
    All marked files are prepared and verified before creating output files.
    """
    root, output = _root(input_dir), Path(output_dir).resolve()
    if root == output or output.is_relative_to(root) or root.is_relative_to(output):
        raise ValueError("input and output directories must be disjoint")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("output directory must be absent or empty")
    if not owner.strip():
        raise ValueError("owner must not be blank")
    derive_key(secret, "repo-manifest/v1")  # Validate even for an empty repository.
    manifest = (
        Path(manifest_path).resolve() if manifest_path else output / MANIFEST_NAME
    )
    if manifest.is_relative_to(root):
        raise ValueError("manifest must not overwrite the input repository")
    if manifest.exists():
        raise ValueError("manifest destination already exists")
    plans: list[tuple[Path, Path, bytes | None]] = []
    entries: list[dict[str, Any]] = []
    artifacts: list[dict[str, str]] = []
    for path in _files(root, exclude):
        relative = path.relative_to(root)
        if relative.as_posix() == MANIFEST_NAME:
            continue  # A new release must not copy a stale release manifest.
        target = output / relative
        if target == manifest:
            raise ValueError("manifest path collides with a repository file")
        data = None
        if path.suffix.lower() in _MODALITIES:
            entry, data = _embed_file(
                path, relative.as_posix(), secret, owner, asset_prefix
            )
            entries.append(entry)
        if signing_key is not None:
            data = path.read_bytes() if data is None else data
            artifacts.append(
                {
                    "path": relative.as_posix(),
                    "sha256_after": hashlib.sha256(data).hexdigest(),
                }
            )
        plans.append((path, target, data))
    body: dict[str, Any] = {
        "schema_version": 1,
        "aegismark_version": __version__,
        "owner": owner,
        "asset_prefix": asset_prefix,
        "files": entries,
    }
    if signing_key is not None:
        body["artifacts"] = artifacts
    body["authentication"] = {"algorithm": "HMAC-SHA256", "tag": _tag(body, secret)}
    if signing_key is not None:
        body["ed25519_attestation"] = sign_provenance_receipt(
            signing_key,
            modality="repository",
            owner=owner,
            artifact_sha256=hashlib.sha256(_canonical(body)).hexdigest(),
            watermark_payload=create_payload(
                secret, owner, asset_prefix or "repository"
            ),
            secret=secret,
        )
    output.mkdir(parents=True, exist_ok=True)
    for source, target, data in plans:
        target.parent.mkdir(parents=True, exist_ok=True)
        if data is None:
            shutil.copy2(source, target)
        else:
            atomic_write(target, data)
            shutil.copystat(source, target)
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
    errors = []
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
            and attestation.get("modality") == "repository"
            and attestation.get("owner") == body.get("owner")
        )
        evidence["signature_verified"] = bool(valid)
        if not valid:
            errors.append("manifest Ed25519 verification failed: " + checked["reason"])
        if "artifacts" not in body:
            errors.append("signed manifest is missing its complete artifact index")
    if errors:
        return None, "; ".join(errors), evidence
    if body.get("schema_version") != 1 or not isinstance(body.get("files"), list):
        raise ValueError("unsupported manifest schema")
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
            or _MODALITIES.get(relative.suffix.lower()) != entry.get("modality")
        ):
            raise ValueError(
                "manifest paths must be unique relative Python/Markdown paths"
            )
        for field in ("sha256_before", "sha256_after"):
            if not isinstance(entry.get(field), str) or not re.fullmatch(
                r"[0-9a-f]{64}", entry[field]
            ):
                raise ValueError("manifest file hash must be a SHA-256 hex digest")
        if entry.get("status") not in {"embedded", "skipped_short"}:
            raise ValueError("invalid manifest embedding status")
        if any(
            not isinstance(entry.get(field), str) for field in ("owner_id", "asset_id")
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
            name, digest = artifact.get("path"), artifact.get("sha256_after")
            if not isinstance(name, str) or not isinstance(digest, str):
                raise ValueError("invalid artifact index path/hash")
            relative = PurePosixPath(name)
            if (
                relative.is_absolute()
                or not relative.parts
                or ".." in relative.parts
                or "\\" in name
                or ":" in name
                or name != relative.as_posix()
                or name in indexed
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
            ):
                raise ValueError("invalid or duplicate relative artifact path/hash")
            indexed[name] = digest
        if any(indexed.get(e["path"]) != e["sha256_after"] for e in body["files"]):
            raise ValueError("watermark file hashes disagree with the artifact index")
    return body, None, evidence


def _verify_file(
    relative: str,
    path: Path | None,
    baseline: dict[str, Any] | None,
    secret: Secret | None,
) -> dict[str, Any]:
    modality = _MODALITIES[Path(relative).suffix.lower()]
    result = SourceDetection(False, None, "none", reason="file is missing")
    current_hash = None
    ast_matches = None
    if path is not None:
        raw = path.read_bytes()
        current_hash = hashlib.sha256(raw).hexdigest()
        try:
            source = raw.decode("utf-8")
            result = (
                SourceDetection(False, None, "not-checked")
                if secret is None
                else extract_code(source, secret)
                if modality == "python"
                else extract_text(source, secret)
            )
            if modality == "python" and baseline and baseline.get("ast_sha256_after"):
                try:
                    ast_matches = _ast_hash(source) == baseline["ast_sha256_after"]
                except SyntaxError:
                    ast_matches = False
        except UnicodeError:
            result = SourceDetection(False, None, "none", reason="file is not UTF-8")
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
        if secret is None
        else result.detected and provenance_matches is not False
    )
    if path is None:
        status = "missing"
    elif baseline and baseline["status"] == "skipped_short" and hash_matches:
        status = "skipped_short"
    elif secret is None:
        status = "signed_hash_verified" if verified else "hash_mismatch"
    elif not verified:
        status = "provenance_mismatch" if result.detected else "unmarked_or_stripped"
    elif hash_matches is False:
        status = "modified_provenance_intact"
    else:
        status = "verified"
    return {
        "path": relative,
        "modality": modality,
        "status": status,
        **result.to_dict(),
        "verified": verified,
        "sha256_current": current_hash,
        "sha256_expected": baseline["sha256_after"] if baseline else None,
        "hash_matches": hash_matches,
        "provenance_matches_manifest": provenance_matches,
        "ast_matches_manifest": ast_matches,
        "manifest_listed": baseline is not None,
    }


def verify_repository(
    input_dir: str | Path,
    secret: Secret | None = None,
    manifest_path: str | Path | None = None,
    exclude: Sequence[str] = (),
    public_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Report exact release integrity and independent authenticated provenance.

    Discover the default manifest if present. Failed authentication makes its
    entire baseline untrusted; verification still reports local watermark results.
    Missing listed files and mismatched authenticated identifiers fail verification.
    """
    root = _root(input_dir)
    if secret is None and public_key is None:
        raise ValueError("provide a secret or a trusted Ed25519 public key")
    if secret is not None:
        derive_key(secret, "repo-manifest/v1")
    manifest = Path(manifest_path).resolve() if manifest_path else root / MANIFEST_NAME
    body = None
    error = None
    evidence: dict[str, Any] = {"hmac_verified": None, "signature_verified": None}
    if manifest_path is not None or manifest.exists():
        body, error, evidence = _load_manifest(manifest, secret, public_key)
    elif public_key is not None:
        error = "public-key verification requires a signed provenance manifest"
        evidence["signature_verified"] = False
    expected = {entry["path"]: entry for entry in body["files"]} if body else {}
    expected = {
        name: entry
        for name, entry in expected.items()
        if not _excluded(Path(name), exclude)
    }
    all_files = {
        path.relative_to(root).as_posix(): path
        for path in _files(root, exclude)
        if path.resolve() != manifest
    }
    actual = {
        name: path
        for name, path in all_files.items()
        if path.suffix.lower() in _MODALITIES
    }
    integrity = []
    if body and "artifacts" in body:
        index = {
            a["path"]: a["sha256_after"]
            for a in body["artifacts"]
            if not _excluded(Path(a["path"]), exclude)
        }
        for name in sorted(index.keys() | all_files.keys()):
            current = (
                hashlib.sha256(all_files[name].read_bytes()).hexdigest()
                if name in all_files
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
        _verify_file(name, actual.get(name), expected.get(name), secret)
        for name in sorted(actual.keys() | expected.keys())
    ]
    failures = sum(
        not row["verified"] and row["status"] != "skipped_short" for row in rows
    )
    return {
        "total_files": len(rows),
        "verified_watermarks": sum(row["verified"] and row["detected"] for row in rows),
        "modified_but_provenance_intact": sum(
            row["status"] == "modified_provenance_intact" for row in rows
        ),
        "unmarked_or_stripped": sum(not row["verified"] for row in rows),
        "skipped_files": sum(row["status"] == "skipped_short" for row in rows),
        "missing_files": sum(row["status"] == "missing" for row in rows),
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
