"""Cross-modal release manifests using the existing statement signature protocol.

Every included regular file is hashed, including unrecognized binary artifacts.
Exclusions and the manifest's own relative path are signed. Inventories are
checked only after authentication; entries never drive filesystem reads.
Signer assertions establish provenance, not legal ownership or the authenticity
of embedded watermarks/third-party SBOM claims.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import sign_statement, verify_statement
from aegismark.io_utils import atomic_write

BUNDLE_NAME = "aegismark-bundle.json"
_SKIP = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".secrets",
    }
)
_MODALITIES = frozenset(
    {
        "source",
        "image",
        "svg",
        "audio",
        "document",
        "sbom-cyclonedx",
        "sbom-spdx",
        "artifact",
    }
)


def _portable(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and "\\" not in value
        and not any(ord(c) < 32 or c in ':<>"|?*' for c in value)
        and not value.startswith("/")
        and all(
            part not in {"", ".", ".."} and not part.endswith((" ", "."))
            for part in value.split("/")
        )
        and PurePosixPath(value).as_posix() == value
    )


def _root(directory: str | Path) -> Path:
    path = Path(directory)
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        raise ValueError("bundle root must not be a symlink/junction")
    root = path.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("bundle input must be a directory")
    return root


def _modality(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in {
        ".py",
        ".js",
        ".ts",
        ".java",
        ".c",
        ".cpp",
        ".h",
        ".rs",
        ".go",
        ".php",
        ".sh",
    }:
        return "source"
    if suffix in {".png", ".jpg", ".jpeg", ".webp", ".tif", ".tiff"}:
        return "image"
    if suffix == ".svg":
        return "svg"
    if suffix == ".wav":
        return "audio"
    if suffix in {".pdf", ".md", ".markdown", ".txt", ".docx"}:
        return "document"
    if suffix == ".json" and path.stat().st_size <= 4 * 1024 * 1024:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(document, dict):
                if document.get("bomFormat") == "CycloneDX":
                    return "sbom-cyclonedx"
                if str(document.get("spdxVersion", "")).startswith("SPDX-"):
                    return "sbom-spdx"
        except (ValueError, UnicodeError):
            pass
    return "artifact"


def _inventory(root: Path, excludes: list[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    def fail(error: OSError) -> None:
        raise error

    for current, directories, filenames in os.walk(
        root, followlinks=False, onerror=fail
    ):
        for name in sorted(directories + filenames):
            path = Path(current) / name
            relative = path.relative_to(root).as_posix()
            ignored = (
                name in _SKIP
                or name.endswith(".egg-info")
                or name.startswith(".env")
                or name == "private-key.txt"
                or path.suffix.lower() in {".pem", ".key", ".pyc"}
                or any(fnmatch.fnmatchcase(relative, pattern) for pattern in excludes)
            )
            if ignored:
                if name in directories:
                    directories.remove(name)
                continue
            if not _portable(relative):
                raise ValueError(f"bundle file path is not portable: {relative}")
            if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
                raise ValueError(
                    f"bundle does not follow symlinks/junctions: {relative}"
                )
            if name in directories:
                continue
            if not path.is_file():
                raise ValueError(f"bundle supports regular files only: {relative}")
            digest = hashlib.sha256()
            size = 0
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                    size += len(chunk)
            rows.append(
                {
                    "path": relative,
                    "sha256": digest.hexdigest(),
                    "size": size,
                    "modality": _modality(path),
                }
            )
    return sorted(rows, key=lambda row: row["path"])


def _patterns(exclude: Iterable[str]) -> list[str]:
    if isinstance(exclude, (str, bytes)):
        raise ValueError("exclude must be a sequence of relative glob strings")
    values = list(exclude)
    if any(
        not isinstance(p, str)
        or not p
        or "\\" in p
        or p.startswith("/")
        or ".." in p.split("/")
        for p in values
    ):
        raise ValueError("exclude must contain nonempty relative POSIX glob strings")
    return sorted(set(values))


def create_bundle(
    directory: str | Path,
    owner: str,
    *,
    secret: Secret | None = None,
    signing_key: bytes | None = None,
    timestamp: int | None = None,
    exclude: Iterable[str] = (),
    output: str | Path | None = None,
) -> dict[str, Any]:
    """Hash all included artifacts and atomically emit a signed manifest.

    The default output is directory/aegismark-bundle.json. Custom output must
    remain inside the directory, so its exact self-exclusion is portable.
    Explicit timestamp and identical files/keys yield reproducible manifests.
    """
    root = _root(directory)
    if not isinstance(owner, str) or not owner.strip():
        raise ValueError("owner must not be blank")
    if timestamp is not None and (
        type(timestamp) is not int or not 0 <= timestamp < 2**32
    ):
        raise ValueError("timestamp must be an unsigned 32-bit UNIX epoch")
    destination = Path(output) if output is not None else root / BUNDLE_NAME
    if destination.is_symlink() or getattr(destination, "is_junction", lambda: False)():
        raise ValueError("bundle output must not be a symlink/junction")
    destination = destination.resolve()
    if not destination.is_relative_to(root) or not _portable(
        destination.relative_to(root).as_posix()
    ):
        raise ValueError(
            "bundle output must have a portable path inside the input directory"
        )
    if destination.exists():
        try:
            previous = json.loads(destination.read_text(encoding="utf-8"))
            if (
                not isinstance(previous, dict)
                or previous.get("statement", {}).get("kind") != "aegismark-bundle"
            ):
                raise ValueError("not a bundle")
        except (ValueError, AttributeError) as exc:
            raise ValueError(
                "bundle output would overwrite an existing artifact"
            ) from exc
    excludes = _patterns(exclude)
    self_path = destination.relative_to(root).as_posix()
    rows = _inventory(root, sorted(set([*excludes, self_path])))
    if not rows:
        raise ValueError("bundle must contain at least one included artifact")
    epoch = (
        int(datetime.now(timezone.utc).timestamp()) if timestamp is None else timestamp
    )
    statement = {
        "schema_version": 1,
        "kind": "aegismark-bundle",
        "owner": owner,
        "timestamp": datetime.fromtimestamp(epoch, timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "inventory_policy": "aegismark-release-v1",
        "manifest_path": self_path,
        "excludes": excludes,
        "files": rows,
    }
    envelope = sign_statement(
        statement, "bundle", secret=secret, signing_key=signing_key
    )
    atomic_write(
        destination,
        (
            json.dumps(envelope, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        ).encode("utf-8"),
    )
    return envelope


def _validate(statement: Any) -> None:
    fields = {
        "schema_version",
        "kind",
        "owner",
        "timestamp",
        "inventory_policy",
        "manifest_path",
        "excludes",
        "files",
    }
    if (
        not isinstance(statement, dict)
        or set(statement) != fields
        or type(statement["schema_version"]) is not int
        or statement["schema_version"] != 1
        or statement["kind"] != "aegismark-bundle"
    ):
        raise ValueError("invalid bundle schema")
    if statement["inventory_policy"] != "aegismark-release-v1" or not _portable(
        statement["manifest_path"]
    ):
        raise ValueError("invalid bundle inventory policy or manifest path")
    if not isinstance(statement["owner"], str) or not statement["owner"].strip():
        raise ValueError("invalid bundle owner")
    if not isinstance(statement["timestamp"], str):
        raise ValueError("invalid bundle timestamp")
    parsed = datetime.strptime(statement["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=timezone.utc
    )
    if (
        not 0 <= parsed.timestamp() < 2**32
        or parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != statement["timestamp"]
    ):
        raise ValueError("invalid bundle timestamp")
    if (
        not isinstance(statement["excludes"], list)
        or _patterns(statement["excludes"]) != statement["excludes"]
    ):
        raise ValueError("invalid bundle exclusions")
    rows = statement["files"]
    if not isinstance(rows, list) or not rows:
        raise ValueError("bundle files must be a nonempty array")
    paths = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
            "path",
            "sha256",
            "size",
            "modality",
        }:
            raise ValueError("invalid bundle file entry")
        if (
            not _portable(row["path"])
            or not isinstance(row["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
        ):
            raise ValueError("invalid bundle path or digest")
        if (
            type(row["size"]) is not int
            or row["size"] < 0
            or not isinstance(row["modality"], str)
            or row["modality"] not in _MODALITIES
        ):
            raise ValueError("invalid bundle size or modality")
        paths.append(row["path"])
    if paths != sorted(set(paths)):
        raise ValueError("bundle paths must be sorted and unique")


def verify_bundle(
    directory: str | Path,
    manifest: Mapping[str, Any] | str | Path | None = None,
    *,
    secret: Secret | None = None,
    public_key: bytes | None = None,
) -> dict[str, Any]:
    """Authenticate the manifest, then compare a fresh complete inventory."""
    result: dict[str, Any] = {
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "files_match": False,
        "missing_files": [],
        "modified_files": [],
        "added_files": [],
        "reason": "",
    }
    try:
        root = _root(directory)
        if manifest is None or isinstance(manifest, (str, Path)):
            path = root / BUNDLE_NAME if manifest is None else Path(manifest)
            document = json.loads(path.read_text(encoding="utf-8"))
        else:
            document = dict(manifest)
        if not isinstance(document, dict):
            raise ValueError("bundle manifest must be a JSON object")
        trust = verify_statement(
            document, "bundle", secret=secret, public_key=public_key
        )
        result.update(trust)
        result["verification_passed"] = False
        if not trust["verification_passed"]:
            return result
        statement = document["statement"]
        _validate(statement)
        actual = _inventory(
            root, sorted(set([*statement["excludes"], statement["manifest_path"]]))
        )
        expected_by_path = {r["path"]: r for r in statement["files"]}
        actual_by_path = {r["path"]: r for r in actual}
        expected_paths, actual_paths = set(expected_by_path), set(actual_by_path)
        missing = sorted(expected_paths - actual_paths)
        added = sorted(actual_paths - expected_paths)
        modified = sorted(
            p
            for p in expected_paths & actual_paths
            if expected_by_path[p] != actual_by_path[p]
        )
        matches = not (missing or added or modified)
        result.update(
            verification_passed=matches,
            files_match=matches,
            missing_files=missing,
            added_files=added,
            modified_files=modified,
            owner=statement["owner"],
            timestamp=statement["timestamp"],
            total_files=len(statement["files"]),
            reason=""
            if matches
            else "bundle inventory does not match the signed release",
        )
    except (
        ValueError,
        TypeError,
        OSError,
        KeyError,
        AttributeError,
        OverflowError,
    ) as exc:
        result["verification_passed"] = False
        result["reason"] = str(exc) or "bundle verification failed"
    return result
