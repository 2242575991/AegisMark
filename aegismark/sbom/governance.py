"""Deterministic CycloneDX/SPDX drift and offline in-toto endorsements."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from aegismark.attest import export_intoto
from aegismark.crypto.payload import Secret
from aegismark.sbom.attestation import _split
from aegismark.trust._validation import strict_json

__all__ = [
    "normalize_sbom",
    "diff_sboms",
    "attest_intoto",
    "render_sbom_diff_json",
    "render_sbom_diff_markdown",
]


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be nonblank text")
    return value


def _document(value: Mapping[str, Any] | str | Path) -> dict[str, Any]:
    if isinstance(value, (str, Path)):
        path = Path(value)
        with path.open("rb") as source:
            raw = source.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError("SBOM exceeds 16 MiB")
        value = strict_json(raw)
    if not isinstance(value, Mapping):
        raise ValueError("SBOM must be a JSON object")
    return dict(value)


def _array(value: Any, name: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or any(not isinstance(v, dict) for v in value):
        raise ValueError(f"{name} must be an array of objects")
    return value


def _purl(value: Any) -> str:
    purl = _text(value, "purl")
    if not purl.startswith("pkg:") or "/" not in purl:
        raise ValueError("invalid package URL")
    # Versions occur after the final slash; scoped package namespaces may use @.
    base, _, fragment = purl.partition("#")
    base, _, query = base.partition("?")
    head, slash, tail = base.rpartition("/")
    tail = tail.split("@", 1)[0]
    return (
        head
        + slash
        + tail
        + ("?" + query if query else "")
        + ("#" + fragment if fragment else "")
    )


def _hashes(entries: Any, *, spdx: bool) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in _array(entries, "hashes"):
        algorithm = _text(item.get("algorithm" if spdx else "alg"), "hash algorithm")
        algorithm = algorithm.upper().replace("-", "")
        value = _text(item.get("checksumValue" if spdx else "content"), "hash")
        if not re.fullmatch(r"[0-9a-fA-F]+", value):
            raise ValueError("hash must be hexadecimal")
        size = {"SHA256": 64, "SHA384": 96, "SHA512": 128, "SHA1": 40, "MD5": 32}
        if algorithm in size and len(value) != size[algorithm]:
            raise ValueError("hash length does not match algorithm")
        value = value.lower()
        if algorithm in result and result[algorithm] != value:
            raise ValueError("conflicting component hashes")
        result[algorithm] = value
    return dict(sorted(result.items()))


def normalize_sbom(document: Mapping[str, Any] | str | Path) -> list[dict[str, Any]]:
    """Normalize components by versionless purl or group/name (files separately).

    Duplicate identities are rejected rather than silently merging parallel
    versions. No dependency resolution or license inference is performed.
    """
    body = _document(document)
    cyclonedx = (
        body.get("bomFormat") == "CycloneDX" and body.get("specVersion") == "1.5"
    )
    if not cyclonedx and body.get("spdxVersion") != "SPDX-2.3":
        raise ValueError("expected CycloneDX 1.5 or SPDX 2.3 JSON")
    rows: list[dict[str, Any]] = []

    def add(item: dict[str, Any], *, file: bool = False, depth: int = 0) -> None:
        if depth > 64:
            raise ValueError("SBOM component nesting exceeds 64")
        name = _text(item.get("name" if not file else "fileName"), "component name")
        name = name.removeprefix("./") if file else name
        group = item.get("group", "") if cyclonedx else ""
        if not isinstance(group, str):
            raise ValueError("component group must be text")
        purl = item.get("purl") if cyclonedx else None
        if not cyclonedx:
            urls = [
                ref.get("referenceLocator")
                for ref in _array(item.get("externalRefs", []), "externalRefs")
                if ref.get("referenceType") == "purl"
            ]
            if len(urls) > 1:
                raise ValueError("component has multiple package URLs")
            purl = urls[0] if urls else None
        is_file = file or (cyclonedx and item.get("type") == "file")
        identity = (
            _purl(purl)
            if purl is not None
            else (
                ("file:" if is_file else "component:")
                + (group + "/" if group else "")
                + name
            )
        )
        version = item.get("version" if cyclonedx else "versionInfo")
        if version is not None:
            _text(version, "component version")
        licenses: list[str] = []
        if cyclonedx:
            for entry in _array(item.get("licenses", []), "licenses"):
                license = entry.get("license", {})
                if not isinstance(license, dict):
                    raise ValueError("license must be an object")
                licenses.append(
                    _text(
                        entry.get("expression", license.get("id", license.get("name"))),
                        "license",
                    )
                )
        else:
            license_value = item.get("licenseDeclared", item.get("licenseConcluded"))
            if license_value is not None:
                licenses.append(_text(license_value, "license"))
        rows.append(
            {
                "id": identity,
                "name": name,
                "version": version,
                "licenses": sorted(set(licenses)),
                "hashes": _hashes(
                    item.get("hashes" if cyclonedx else "checksums", []),
                    spdx=not cyclonedx,
                ),
            }
        )
        if cyclonedx:
            for child in _array(item.get("components", []), "components"):
                add(child, depth=depth + 1)

    for item in _array(
        body.get("components" if cyclonedx else "packages", []), "components"
    ):
        add(item)
    if not cyclonedx:
        for item in _array(body.get("files", []), "files"):
            add(item, file=True)
    identities = [r["id"] for r in rows]
    if len(identities) != len(set(identities)):
        raise ValueError("ambiguous duplicate component identity")
    return sorted(rows, key=lambda row: row["id"])


def diff_sboms(
    baseline: Mapping[str, Any] | str | Path,
    current: Mapping[str, Any] | str | Path,
) -> dict[str, Any]:
    """Compare normalized identities; signatures/metadata ordering are not drift."""
    old = {r["id"]: r for r in normalize_sbom(baseline)}
    new = {r["id"]: r for r in normalize_sbom(current)}
    result: dict[str, Any] = {
        "schema_version": 1,
        "kind": "aegismark-sbom-diff",
        "added_components": [new[k] for k in sorted(new.keys() - old.keys())],
        "removed_components": [old[k] for k in sorted(old.keys() - new.keys())],
    }
    for field, output in (
        ("version", "version_changes"),
        ("licenses", "license_changes"),
        ("hashes", "hash_changes"),
    ):
        result[output] = [
            {"id": k, "before": old[k][field], "after": new[k][field]}
            for k in sorted(old.keys() & new.keys())
            if old[k][field] != new[k][field]
        ]
    result["has_drift"] = any(
        result[k]
        for k in (
            "added_components",
            "removed_components",
            "version_changes",
            "license_changes",
            "hash_changes",
        )
    )
    return result


def attest_intoto(
    document: Mapping[str, Any] | str | Path,
    signing_key: bytes,
    *,
    secret: Secret | None = None,
    subject_name: str | None = None,
) -> dict[str, Any]:
    """Endorse an already signed SBOM as Statement v1 + Ed25519 DSSE PAE.

    The subject is canonical unattested SBOM JSON, not the serialized file.
    The existing AegisMark predicate makes no SLSA assurance-level claim.
    """
    body, receipt = _split(_document(document))
    if receipt is None:
        raise ValueError("SBOM must contain an AegisMark signed attestation")
    import hashlib

    from aegismark.crypto.asymmetric import canonical_json

    if (
        receipt.get("statement", {}).get("document_sha256")
        != hashlib.sha256(canonical_json(body)).hexdigest()
    ):
        raise ValueError("SBOM content digest mismatch")
    return export_intoto(receipt, signing_key, secret=secret, subject_name=subject_name)


def render_sbom_diff_json(result: Mapping[str, Any]) -> str:
    return (
        json.dumps(
            dict(result), ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False
        )
        + "\n"
    )


def render_sbom_diff_markdown(result: Mapping[str, Any]) -> str:
    lines = [
        "# SBOM drift",
        "",
        "Drift: " + ("yes" if result["has_drift"] else "no"),
        "",
    ]
    for field in (
        "added_components",
        "removed_components",
        "version_changes",
        "license_changes",
        "hash_changes",
    ):
        lines.extend(
            [
                "## " + field,
                "",
                "```json",
                json.dumps(
                    result[field], ensure_ascii=True, sort_keys=True, indent=2
                ).replace("`", "\\u0060"),
                "```",
                "",
            ]
        )
    return "\n".join(lines)
