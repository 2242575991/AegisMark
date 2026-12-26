"""CycloneDX 1.5 / SPDX 2.3 inventory generation and enveloped attestations.

This is a source-file inventory, not a dependency resolver or license detector.
Existing third-party SBOM component/dependency fields are preserved and signed.
No repository code is executed, and symlinks are never followed.
"""

from __future__ import annotations

import copy
import fnmatch
import hashlib
import json
import os
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from aegismark import __version__
from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import sign_statement, verify_statement

ATTESTATION = "aegismark:attestation"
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


def _timestamp(epoch: int | None) -> str:
    if epoch is not None and (type(epoch) is not int or not 0 <= epoch < 2**32):
        raise ValueError("timestamp must be an unsigned 32-bit UNIX epoch")
    return datetime.fromtimestamp(
        int(datetime.now(timezone.utc).timestamp()) if epoch is None else epoch,
        timezone.utc,
    ).strftime("%Y-%m-%dT%H:%M:%SZ")


def _root(directory: str | Path) -> Path:
    root = Path(directory).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("input directory must be a repository directory")
    return root


def _inventory(root: Path, exclude: Iterable[str]) -> list[dict[str, Any]]:
    patterns = tuple(exclude)
    rows = []

    def fail(error: OSError) -> None:
        raise error

    for current, directories, filenames in os.walk(
        root, followlinks=False, onerror=fail
    ):
        base = Path(current)
        for name in sorted(directories + filenames):
            path = base / name
            relative = path.relative_to(root).as_posix()
            if (
                name in _SKIP
                or name.endswith(".egg-info")
                or any(fnmatch.fnmatchcase(relative, p) for p in patterns)
            ):
                if name in directories:
                    directories.remove(name)
                continue
            if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
                raise ValueError(f"symlinks/junctions are unsupported: {relative}")
            if name in directories:
                continue
            if name == ".env" or path.suffix.lower() in {".key", ".pem", ".pyc"}:
                continue
            raw = path.read_bytes()
            rows.append(
                {
                    "path": relative,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "size": len(raw),
                }
            )
    return sorted(rows, key=lambda row: row["path"])


def generate_sbom(
    directory: str | Path,
    format: str = "cyclonedx",
    *,
    name: str | None = None,
    version: str = "NOASSERTION",
    timestamp: int | None = None,
    exclude: Iterable[str] = (),
) -> dict[str, Any]:
    """Generate deterministic standards-shaped JSON from sorted file hashes.

    With an explicit timestamp and identical name/version/files, output is
    reproducible across machines; absolute checkout paths are not recorded.
    """
    root = _root(directory)
    name = root.name if name is None else name
    if not isinstance(name, str) or not name.strip() or not version.strip():
        raise ValueError("component name and version must not be blank")
    created = _timestamp(timestamp)
    rows = _inventory(root, exclude)
    identity = hashlib.sha256(
        canonical_json(
            {
                "name": name,
                "version": version,
                "files": rows,
                "created": created,
            }
        )
    ).hexdigest()
    if format == "cyclonedx":
        return {
            "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, identity)),
            "metadata": {
                "timestamp": created,
                "tools": [
                    {"vendor": "AegisMark", "name": "aegismark", "version": __version__}
                ],
                "component": {"type": "application", "name": name, "version": version},
            },
            "components": [
                {
                    "type": "file",
                    "bom-ref": "file:" + row["path"],
                    "name": row["path"],
                    "hashes": [{"alg": "SHA-256", "content": row["sha256"]}],
                }
                for row in rows
            ],
        }
    if format != "spdx":
        raise ValueError("format must be cyclonedx or spdx")
    file_ids = [
        "SPDXRef-File-" + hashlib.sha256(r["path"].encode()).hexdigest() for r in rows
    ]
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": "https://aegismark.example/sbom/" + identity,
        "creationInfo": {
            "created": created,
            "creators": [f"Tool: AegisMark-{__version__}"],
        },
        "packages": [
            {
                "SPDXID": "SPDXRef-Repository",
                "name": name,
                "versionInfo": version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
            }
        ],
        "files": [
            {
                "SPDXID": ref,
                "fileName": "./" + row["path"],
                "checksums": [{"algorithm": "SHA256", "checksumValue": row["sha256"]}],
                "licenseConcluded": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
            for ref, row in zip(file_ids, rows, strict=True)
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-Repository",
            }
        ]
        + [
            {
                "spdxElementId": "SPDXRef-Repository",
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": ref,
            }
            for ref in file_ids
        ],
    }


def _split(document: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    body = copy.deepcopy(dict(document))
    if body.get("bomFormat") == "CycloneDX" and body.get("specVersion") == "1.5":
        field, key = "properties", "name"
    elif body.get("spdxVersion") == "SPDX-2.3":
        field, key = "annotations", "comment"
    else:
        raise ValueError("expected CycloneDX 1.5 or SPDX 2.3 JSON")
    found = []
    kept = []
    entries = body.get(field, [])
    if not isinstance(entries, list):
        raise ValueError(f"{field} must be an array")
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(f"{field} entries must be objects")
        value = entry.get(key, "")
        match = (
            value == ATTESTATION
            if key == "name"
            else (isinstance(value, str) and value.startswith(ATTESTATION + ":"))
        )
        if match:
            required_fields = (
                {"name", "value"}
                if key == "name"
                else {"annotator", "annotationDate", "annotationType", "comment"}
            )
            if set(entry) != required_fields:
                raise ValueError("invalid attestation container fields")
            raw = entry["value"] if key == "name" else value[len(ATTESTATION) + 1 :]
            envelope = json.loads(raw)
            if not isinstance(envelope, dict):
                raise ValueError("attestation must be a JSON object")
            # Bind the standard annotation wrapper as well as the statement.
            if key == "comment" and (
                entry.get("annotationType") != "OTHER"
                or entry.get("annotator") != "Tool: AegisMark"
                or entry.get("annotationDate")
                != envelope.get("statement", {}).get("timestamp")
            ):
                raise ValueError("invalid attestation annotation")
            found.append(envelope)
        else:
            kept.append(entry)
    if len(found) > 1:
        raise ValueError("duplicate AegisMark attestations")
    if kept:
        body[field] = kept
    else:
        body.pop(field, None)
    return body, found[0] if found else None


def attest_sbom(
    document: Mapping[str, Any],
    directory: str | Path,
    issuer: str,
    *,
    secret: Secret | None = None,
    signing_key: bytes | None = None,
    timestamp: int | None = None,
    exclude: Iterable[str] = (),
    artifacts: Iterable[str] = (),
) -> dict[str, Any]:
    """Augment either standard using its native extension container.

    Explicit watermarked artifacts must exist in the inventory. Their exact
    digests are bound; this assertion does not certify watermark recoverability.
    """
    if not isinstance(issuer, str) or not issuer.strip():
        raise ValueError("issuer must not be blank")
    body, _ = _split(document)
    patterns = sorted(set(exclude))
    files = _inventory(_root(directory), patterns)
    by_path = {row["path"]: row for row in files}
    _check_local_hashes(body, by_path)
    selected = sorted(set(artifacts))
    if any(path not in by_path for path in selected):
        raise ValueError(
            "watermarked artifacts must be relative paths in the inventory"
        )
    statement = {
        "schema_version": 1,
        "kind": "sbom",
        "issuer": issuer,
        "timestamp": _timestamp(timestamp),
        "excludes": patterns,
        "document_sha256": hashlib.sha256(canonical_json(body)).hexdigest(),
        "files": files,
        "watermarked_artifacts": [by_path[p] for p in selected],
    }
    envelope = sign_statement(statement, "sbom", secret=secret, signing_key=signing_key)
    value = canonical_json(envelope).decode("utf-8")
    if body.get("bomFormat") == "CycloneDX":
        body.setdefault("properties", []).append({"name": ATTESTATION, "value": value})
    else:
        body.setdefault("annotations", []).append(
            {
                "annotationDate": statement["timestamp"],
                "annotationType": "OTHER",
                "annotator": "Tool: AegisMark",
                "comment": ATTESTATION + ":" + value,
            }
        )
    return body


def _check_local_hashes(body: dict[str, Any], inventory: dict[str, Any]) -> None:
    """Reject stale local file entries before certifying an existing SBOM."""
    if body.get("bomFormat") == "CycloneDX":
        entries = [c for c in body.get("components", []) if c.get("type") == "file"]
        for entry in entries:
            path = entry.get("name", "").removeprefix("./")
            hashes = {
                h["content"]
                for h in entry.get("hashes", [])
                if h.get("alg") == "SHA-256"
            }
            if path not in inventory or inventory[path]["sha256"] not in hashes:
                raise ValueError(f"SBOM local file digest mismatch: {path}")
    else:
        for entry in body.get("files", []):
            path = entry.get("fileName", "").removeprefix("./")
            hashes = {
                h["checksumValue"]
                for h in entry.get("checksums", [])
                if h.get("algorithm") == "SHA256"
            }
            if path not in inventory or inventory[path]["sha256"] not in hashes:
                raise ValueError(f"SBOM local file digest mismatch: {path}")


def verify_sbom(
    document: Mapping[str, Any],
    directory: str | Path,
    *,
    secret: Secret | None = None,
    public_key: bytes | None = None,
) -> dict[str, Any]:
    """Verify the signed SBOM and actual file set, including removal/addition."""
    result: dict[str, Any] = {
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "document_matches": False,
        "files_match": False,
        "missing_files": [],
        "modified_files": [],
        "added_files": [],
        "reason": "",
    }
    try:
        body, envelope = _split(document)
        if envelope is None:
            raise ValueError("SBOM has no AegisMark attestation")
        trust = verify_statement(envelope, "sbom", secret=secret, public_key=public_key)
        result.update(trust)
        result["verification_passed"] = False
        if not trust["verification_passed"]:
            return result
        statement = envelope["statement"]
        if statement["schema_version"] != 1 or statement["kind"] != "sbom":
            raise ValueError("unsupported SBOM attestation schema")
        result["issuer"] = statement["issuer"]
        result["timestamp"] = statement["timestamp"]
        result["document_matches"] = (
            hashlib.sha256(canonical_json(body)).hexdigest()
            == statement["document_sha256"]
        )
        if not result["document_matches"]:
            raise ValueError("SBOM content digest mismatch")
        expected = {r["path"]: r for r in statement["files"]}
        for path in expected:
            pure = PurePosixPath(path)
            if pure.is_absolute() or ".." in pure.parts or "\\" in path or ":" in path:
                raise ValueError("invalid attested file path")
        actual = {
            r["path"]: r for r in _inventory(_root(directory), statement["excludes"])
        }
        result["missing_files"] = sorted(expected.keys() - actual.keys())
        result["added_files"] = sorted(actual.keys() - expected.keys())
        result["modified_files"] = sorted(
            p for p in expected.keys() & actual.keys() if expected[p] != actual[p]
        )
        result["files_match"] = expected == actual
        result["verification_passed"] = result["files_match"]
        if not result["files_match"]:
            result["reason"] = "repository inventory mismatch"
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        result["verification_passed"] = False
        result["reason"] = str(exc)
    return result
