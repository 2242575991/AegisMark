"""Bounded air-gap archive wire format; no archive paths are extracted."""

from __future__ import annotations

import io
import stat
import unicodedata
import zipfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from aegismark._provenance_input import (
    MAX_BYTES,
    MAX_ITEMS,
    MAX_JSON_BYTES,
    _member_name,
    archive_members,
    bounded_read,
    json_copy,
)
from aegismark.quorum import validate_quorum_policy
from aegismark.trust._validation import digest, integer, strict_json

INVENTORY = "airgap_inventory.json"
ROOT_RECEIPT = "airgap_receipt.json"
KEYRING = "airgap_keyring.json"
RESERVED = {INVENTORY, ROOT_RECEIPT, KEYRING}
ROLES = (
    "artifact",
    "sbom",
    "attestation",
    "redacted-proof",
    "repro-check",
    "receipt",
    "sidecar",
    "capsule",
    "keyring",
)
BOUND_ROLES = ("attestation", "redacted-proof", "repro-check", "receipt", "sidecar")
REQUIRED = ("sbom", "attestation", "redacted-proof", "repro-check")


def safe_name(value: Any) -> str:
    if not isinstance(value, str) or value.endswith("/"):
        raise ValueError("air-gap members must be regular file paths")
    return _member_name(value, False)


def object_json(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_JSON_BYTES:
        raise ValueError("air-gap JSON exceeds 16 MiB")
    value = json_copy(strict_json(raw))
    if not isinstance(value, dict):
        raise ValueError("air-gap evidence must be a JSON object")
    return value


def validate_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(policy, Mapping) or set(policy) - {
        "quorum",
        "redacted_threshold",
        "required_evidence",
        "require_watermarks",
    }:
        raise ValueError("unknown air-gap policy fields")
    value = json_copy(policy)
    quorum = validate_quorum_policy(
        value.get(
            "quorum",
            {"threshold": 2, "distinct_owners": True, "fail_on_revoked_cosigner": True},
        )
    )
    # A signed policy may never permit a revoked witness to remain in a bundle.
    if not quorum["fail_on_revoked_cosigner"]:
        raise ValueError("air-gap policy must reject revoked cosigners")
    threshold = value.get("redacted_threshold", 1)
    integer(threshold, "redacted_threshold", 128)
    if threshold < 1:
        raise ValueError("redacted_threshold must be positive")
    required = value.get("required_evidence", list(REQUIRED))
    if (
        not isinstance(required, list)
        or any(not isinstance(r, str) or r not in REQUIRED for r in required)
        or len(set(required)) != len(required)
    ):
        raise ValueError(
            "required_evidence must contain unique supported evidence roles"
        )
    watermarks = value.get("require_watermarks", False)
    if type(watermarks) is not bool:
        raise ValueError("require_watermarks must be boolean")
    return {
        "quorum": quorum,
        "redacted_threshold": threshold,
        "required_evidence": sorted(required),
        "require_watermarks": watermarks,
    }


def role(name: str, raw: bytes) -> str:
    if name == KEYRING:
        return "keyring"
    if raw.startswith(b"PK\x03\x04"):
        # Only identify capsules here; actual nested verification stays bounded.
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            if "capsule_manifest.json" in archive.namelist():
                return "capsule"
    if not name.lower().endswith(".json"):
        return "artifact"
    value = json_copy(strict_json(raw))
    if not isinstance(value, dict):
        return "artifact"
    if "payloadType" in value:
        return "attestation"
    if value.get("kind") == "aegismark-redacted-proof":
        return "redacted-proof"
    if value.get("kind") == "aegismark-repro-check":
        return "repro-check"
    if value.get("bomFormat") == "CycloneDX" or "spdxVersion" in value:
        return "sbom"
    if "provenance" in value:
        return "sidecar"
    if "statement" in value or "ed25519_signature_b64" in value or "receipt" in value:
        return "receipt"
    return "artifact"


def validate_inventory(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "schema_version",
        "kind",
        "timestamp",
        "members",
        "bindings",
        "keyring",
        "policy",
    }:
        raise ValueError("invalid air-gap inventory fields")
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or value["kind"] != "aegismark-airgap-inventory"
    ):
        raise ValueError("unsupported air-gap inventory schema")
    integer(value["timestamp"], "timestamp", 2**32 - 1)
    if validate_policy(value["policy"]) != value["policy"]:
        raise ValueError("inventory policy must be normalized")
    members = value["members"]
    if not isinstance(members, list) or not 1 <= len(members) <= MAX_ITEMS - 2:
        raise ValueError("air-gap inventory requires 1 to 4094 members")
    indexed = {}
    identities: set[str] = set()
    for row in members:
        if not isinstance(row, dict) or set(row) != {"path", "size", "sha256", "role"}:
            raise ValueError("invalid air-gap member fields")
        name = safe_name(row["path"])
        identity = unicodedata.normalize("NFC", name).casefold()
        if (
            identity in identities
            or name in {INVENTORY, ROOT_RECEIPT}
            or row["role"] not in ROLES
            or (name == KEYRING) != (row["role"] == "keyring")
        ):
            raise ValueError("duplicate, reserved or invalid air-gap member")
        identities.add(identity)
        indexed[name] = row
        digest(row["sha256"])
        integer(row["size"], "member size", MAX_JSON_BYTES)
    if list(indexed) != sorted(indexed) or sum(r["size"] for r in members) > MAX_BYTES:
        raise ValueError("unsorted or oversized air-gap inventory")
    for name in indexed:
        if any(
            unicodedata.normalize("NFC", str(p)).casefold() in identities
            for p in PurePosixPath(name).parents
            if str(p) != "."
        ):
            raise ValueError("air-gap file/directory prefix collision")
    if value["keyring"] != (KEYRING if KEYRING in indexed else None):
        raise ValueError("air-gap keyring reference mismatch")
    bindings = value["bindings"]
    if not isinstance(bindings, list) or len(bindings) > MAX_ITEMS:
        raise ValueError("invalid air-gap bindings")
    seen = []
    for binding in bindings:
        if not isinstance(binding, dict) or set(binding) != {"evidence", "subjects"}:
            raise ValueError("invalid air-gap binding fields")
        source = safe_name(binding["evidence"])
        if source not in indexed or indexed[source]["role"] not in BOUND_ROLES:
            raise ValueError("binding must reference bundled evidence")
        subjects = binding["subjects"]
        if (
            not isinstance(subjects, list)
            or not 1 <= len(subjects) <= MAX_ITEMS
            or any(not isinstance(n, str) for n in subjects)
        ):
            raise ValueError("binding subjects must be nonempty member paths")
        if (
            len(set(subjects)) != len(subjects)
            and indexed[source]["role"] != "repro-check"
        ):
            raise ValueError("duplicate binding subjects")
        if any(
            s not in indexed or s == source or indexed[s]["role"] == "keyring"
            for s in subjects
        ):
            raise ValueError("binding subject is missing or invalid")
        if indexed[source]["role"] == "repro-check" and len(subjects) != 2:
            raise ValueError(
                "repro-check binding requires ordered left and right subjects"
            )
        seen.append(source)
    if seen != sorted(n for n, r in indexed.items() if r["role"] in BOUND_ROLES):
        raise ValueError("every evidence member requires exactly one sorted binding")
    return value


def read_archive(path: Path) -> dict[str, bytes]:
    raw = bounded_read(path)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if not 3 <= len(entries) <= MAX_ITEMS:
            raise ValueError("invalid air-gap archive member count")
        total = 0
        for info in entries:
            safe_name(info.orig_filename)
            mode = stat.S_IFMT(info.external_attr >> 16)
            total += info.file_size
            if (
                info.is_dir()
                or mode not in {0, stat.S_IFREG}
                or info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                or info.flag_bits & 1
                or info.file_size > MAX_JSON_BYTES
                or total > MAX_BYTES
            ):
                raise ValueError("unsafe, encrypted or oversized air-gap archive")
            if (
                info.file_size > 1024 * 1024
                and info.file_size > max(1, info.compress_size) * 1000
            ):
                raise ValueError("air-gap expansion ratio exceeds zip-bomb limit")
    return {name: row["data"] for name, row in archive_members(raw, "zip").items()}
