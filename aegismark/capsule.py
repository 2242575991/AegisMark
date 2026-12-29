"""Signed deterministic offline capsules; archive paths never control extraction.

The manifest must be authenticated using an external pin/secret before a bundled
keyring can be used. All archive members are bounded and checked before staging
verified bytes in a private temporary directory for existing content verifiers.
"""

from __future__ import annotations

import hashlib
import html
import io
import json
import os
import re
import stat
import zipfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from aegismark.crypto.asymmetric import canonical_json, verify_provenance_receipt
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import sign_statement
from aegismark.dataset import _trust
from aegismark.io_utils import atomic_write
from aegismark.trust._validation import digest, integer, strict_json
from aegismark.trust.keyring import Keyring, load_keyring, receipt_public_key

__all__ = [
    "pack_capsule",
    "verify_capsule",
    "render_capsule_report",
    "inspect_capsule_metadata",
    "render_capsule_inspection",
]

MANIFEST = "capsule_manifest.json"
MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_CAPSULE_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 4096
ROLES = (
    "artifact",
    "receipt",
    "sidecar",
    "envelope",
    "proof",
    "checkpoint",
    "keyring",
    "policy",
)
_RESERVED = {MANIFEST, "capsule_keyring.json", "capsule_policy.json"}
_CONTEXTS = {
    "stream": "stream",
    "dataset": "dataset",
    "dataset-stream": "dataset-stream",
    "pdf": "pdf",
    "office": "office",
    "svg": "svg",
    "aegismark-audio-receipt": "audio-receipt",
    "aegismark-bundle": "bundle",
    "sbom": "sbom",
}


def _safe_name(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 1024:
        raise ValueError(
            "capsule path must be nonblank text of at most 1024 characters"
        )
    parts = value.split("/")
    if (
        "\\" in value
        or ":" in value
        or any(ord(c) < 32 or ord(c) == 127 for c in value)
        or any(p in {"", ".", ".."} or p.endswith((".", " ")) for p in parts)
        or any(
            re.fullmatch(r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", p)
            for p in parts
        )
    ):
        raise ValueError("unsafe capsule member path")
    return value


def _object(raw: bytes) -> dict[str, Any]:
    value = strict_json(raw)
    if not isinstance(value, dict):
        raise ValueError("capsule evidence must be a JSON object")
    return value


def _role(raw: bytes, name: str) -> str:
    if not name.lower().endswith(".json"):
        return "artifact"
    data = strict_json(raw)
    if not isinstance(data, dict):
        return "artifact"
    if "payloadType" in data:
        return "envelope"
    if "provenance" in data:
        return "sidecar"
    if "proof_type" in data or {"entry_hash", "tree_size", "proof"} <= data.keys():
        return "proof"
    if {"tree_size", "merkle_root", "timestamp"} <= data.keys():
        return "checkpoint"
    if "statement" in data or "ed25519_signature_b64" in data or "receipt" in data:
        return "receipt"
    return "artifact"


def _validate_manifest(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "schema_version",
        "kind",
        "timestamp",
        "members",
        "keyring",
        "policy",
    }:
        raise ValueError("invalid capsule manifest fields")
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or value["kind"] != "aegismark-capsule"
    ):
        raise ValueError("unsupported capsule manifest schema")
    integer(value["timestamp"], "timestamp", 2**32 - 1)
    members = value["members"]
    if not isinstance(members, list) or not 1 <= len(members) <= MAX_MEMBERS:
        raise ValueError("capsule must contain 1 to 4096 members")
    names = []
    for row in members:
        if not isinstance(row, dict) or set(row) != {"path", "sha256", "size", "role"}:
            raise ValueError("invalid capsule member fields")
        names.append(_safe_name(row["path"]))
        digest(row["sha256"])
        integer(row["size"], "member size", MAX_MEMBER_BYTES)
        if row["role"] not in ROLES or row["path"] == MANIFEST:
            raise ValueError("invalid capsule member role or reserved path")
    if names != sorted(names) or len({n.casefold() for n in names}) != len(names):
        raise ValueError("capsule paths must be sorted and unique ignoring case")
    if sum(r["size"] for r in members) > MAX_CAPSULE_BYTES:
        raise ValueError("capsule exceeds total member size limit")
    # Files cannot also serve as directory prefixes, even on casefolding systems.
    folded = {n.casefold() for n in names}
    for name in names:
        if any(
            str(p).casefold() in folded
            for p in PurePosixPath(name).parents
            if str(p) != "."
        ):
            raise ValueError("capsule file/directory path collision")
    for field in ("keyring", "policy"):
        path = value[field]
        matches = [r["path"] for r in members if r["role"] == field]
        if path is not None:
            _safe_name(path)
        if matches != ([] if path is None else [path]):
            raise ValueError(f"capsule {field} role must match manifest reference")
    return value


def pack_capsule(
    directory: str | Path,
    output: str | Path,
    *,
    secret: Secret | None = None,
    signing_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
    policy: Mapping[str, Any] | str | Path | None = None,
    timestamp: int = 0,
) -> dict[str, Any]:
    """Package a directory with fixed ZIP metadata and a signed member inventory.

    Signing/private key files must be kept outside the input directory. Existing
    provenance bytes are preserved; pack does not endorse their verification.
    """
    source = Path(directory)
    if source.is_symlink() or getattr(source, "is_junction", lambda: False)():
        raise ValueError("capsule input cannot be a symlink or junction")
    root = source.resolve(strict=True)
    destination = Path(output).resolve()
    if not root.is_dir() or destination.is_relative_to(root):
        raise ValueError("capsule output must be outside the input directory")
    if not destination.name.endswith(".aegismark-capsule.zip"):
        raise ValueError("capsule output must end with .aegismark-capsule.zip")
    content: dict[str, bytes] = {}
    roles: dict[str, str] = {}

    def add(name: str, raw: bytes, role: str) -> None:
        _safe_name(name)
        if len(raw) > MAX_MEMBER_BYTES:
            raise ValueError("capsule member exceeds size limit")
        content[name], roles[name] = raw, role
        if (
            len(content) > MAX_MEMBERS
            or sum(map(len, content.values())) > MAX_CAPSULE_BYTES
        ):
            raise ValueError("capsule exceeds size or member count limit")

    def fail(error: OSError) -> None:
        raise error

    for current, directories, files in os.walk(root, followlinks=False, onerror=fail):
        for name in sorted(directories + files):
            path = Path(current) / name
            relative = path.relative_to(root).as_posix()
            _safe_name(relative)
            if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
                raise ValueError("capsules reject symlinks and junctions")
            if name in directories:
                continue
            if not path.is_file() or path.stat().st_size > MAX_MEMBER_BYTES:
                raise ValueError("capsule input must contain bounded regular files")
            if (
                relative.casefold() in _RESERVED
                or path.suffix.lower() in {".pem", ".key"}
                or name == ".env"
            ):
                raise ValueError("reserved capsule name or key file in input directory")
            with path.open("rb") as stream:
                raw = stream.read(MAX_MEMBER_BYTES + 1)
            add(relative, raw, _role(raw, relative))
    ring = load_keyring(keyring)
    if ring is not None:
        add("capsule_keyring.json", canonical_json(ring.to_dict()), "keyring")
    if policy is not None:
        from aegismark.policy import _object as policy_object
        from aegismark.policy import _validate_policy

        policy_data = policy_object(policy)
        _validate_policy(policy_data)
        add("capsule_policy.json", canonical_json(policy_data), "policy")
    manifest = _validate_manifest(
        {
            "schema_version": 1,
            "kind": "aegismark-capsule",
            "timestamp": timestamp,
            "members": [
                {
                    "path": n,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "size": len(raw),
                    "role": roles[n],
                }
                for n, raw in sorted(content.items())
            ],
            "keyring": "capsule_keyring.json" if ring is not None else None,
            "policy": "capsule_policy.json" if policy is not None else None,
        }
    )
    signed = sign_statement(manifest, "capsule", secret=secret, signing_key=signing_key)
    content[MANIFEST] = canonical_json(signed) + b"\n"
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, raw in sorted(content.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, raw)
    atomic_write(destination, target.getvalue())
    return {
        "schema_version": 1,
        "output": str(destination),
        "manifest": signed,
        "member_count": len(manifest["members"]),
    }


def _archive(path: Path) -> dict[str, bytes]:
    if path.stat().st_size > MAX_CAPSULE_BYTES + 16 * 1024 * 1024:
        raise ValueError("capsule archive exceeds size limit")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if not 2 <= len(entries) <= MAX_MEMBERS + 1:
            raise ValueError("invalid capsule member count")
        names = []
        total = 0
        for info in entries:
            name = _safe_name(info.orig_filename)
            mode = info.external_attr >> 16
            if (
                info.is_dir()
                or stat.S_IFMT(mode) not in {0, stat.S_IFREG}
                or info.flag_bits & 1
            ):
                raise ValueError(
                    "capsules reject symlink, directory, special or encrypted members"
                )
            if name != info.filename or info.file_size > MAX_MEMBER_BYTES:
                raise ValueError("invalid capsule member size or name")
            total += info.file_size
            names.append(name)
        if total > MAX_CAPSULE_BYTES or len({n.casefold() for n in names}) != len(
            names
        ):
            raise ValueError("oversized capsule or duplicate member name")
        result = {}
        for info in entries:
            with archive.open(info) as stream:
                raw = stream.read(MAX_MEMBER_BYTES + 1)
            if len(raw) != info.file_size or len(raw) > MAX_MEMBER_BYTES:
                raise ValueError("capsule uncompressed size mismatch")
            result[info.filename] = raw
        return result


def _receipt_trust(
    receipt: dict[str, Any],
    secret: Secret | None,
    public_key: bytes | None,
    keyring: Keyring | None,
) -> dict[str, Any]:
    if "ed25519_signature_b64" in receipt:
        result = verify_provenance_receipt(
            receipt,
            public_key_pem=receipt_public_key(receipt, public_key, keyring),
            secret=secret,
        )
        if not result["key_trusted"]:
            result["verification_passed"] = False
        if keyring is not None:
            verdict = keyring.evaluate_trust(receipt["public_key_pem"])
            result["verification_passed"] &= verdict["key_trusted"]
            result.update(verdict)
        return result
    kind = receipt.get("statement", {}).get("kind")
    if kind not in _CONTEXTS:
        raise ValueError("unsupported embedded receipt kind")
    return _trust(receipt, _CONTEXTS[kind], secret, public_key, keyring)


def _linked_artifact(name: str, data: dict[str, Any], names: set[str]) -> str:
    statement = data.get("provenance", {}).get("statement", data.get("statement", {}))
    filename = statement.get("file_name")
    candidates = [name.removesuffix(".aegismark.json")]
    if isinstance(filename, str):
        _safe_name(filename)
        candidates.append(str(PurePosixPath(name).parent / filename))
    matches = {c for c in candidates if c in names and c != name}
    if len(matches) != 1:
        raise ValueError("sidecar requires exactly one bundled artifact")
    return matches.pop()


def _verify_contents(
    root: Path,
    manifest: dict[str, Any],
    content: dict[str, bytes],
    secret: Secret | None,
    public_key: bytes | None,
    ring: Keyring | None,
) -> list[dict[str, Any]]:
    from aegismark.attest import verify_intoto
    from aegismark.dataset import verify_dataset
    from aegismark.inspect import inspect_artifact
    from aegismark.stream import verify_stream
    from aegismark.trust.proofs import (
        _authenticate,
        verify_consistency_export,
        verify_inclusion_export,
    )
    from aegismark.trust.transparency import Checkpoint

    rows = []
    checkpoints = {
        row["path"]: _object(content[row["path"]])
        for row in manifest["members"]
        if row["role"] == "checkpoint"
    }
    for row in manifest["members"]:
        name, role = row["path"], row["role"]
        if role in {"keyring", "policy"}:
            continue
        verdict: dict[str, Any] = {
            "verification_passed": True,
            "verification_scope": "capsule-member-bytes",
        }
        data = _object(content[name]) if role != "artifact" else {}
        if role == "envelope":
            verdict = verify_intoto(data, public_key=public_key, keyring=ring)
        elif role == "receipt":
            receipt = data.get("receipt", data)
            verdict = _receipt_trust(receipt, secret, public_key, ring)
            expected = receipt.get("artifact_sha256")
            if expected is not None:
                if not any(
                    hashlib.sha256(raw).hexdigest() == expected
                    for n, raw in content.items()
                    if n != name and n != MANIFEST
                ):
                    verdict.update(
                        verification_passed=False,
                        reason="receipt artifact is missing from capsule",
                    )
            verdict["receipt"] = receipt
        elif role == "sidecar":
            artifact = _linked_artifact(name, data, set(content))
            kind = data.get("provenance", {}).get("statement", {}).get("kind")
            if kind not in {"stream", "dataset", "dataset-stream"}:
                raise ValueError("unsupported capsule sidecar kind")
            if kind == "stream":
                verdict = verify_stream(
                    root / artifact,
                    secret,
                    sidecar=root / name,
                    public_key=public_key,
                    keyring=ring,
                )
            elif kind == "dataset-stream":
                from aegismark.dataset_stream import stream_verify_jsonl

                verdict = stream_verify_jsonl(
                    root / artifact,
                    secret,
                    sidecar=root / name,
                    public_key=public_key,
                    keyring=ring,
                    max_line_bytes=data["provenance"]["statement"]["max_line_bytes"],
                )
            else:
                verdict = verify_dataset(
                    root / artifact,
                    secret,
                    sidecar=root / name,
                    public_key=public_key,
                    keyring=ring,
                )
            verdict["receipt"] = data["provenance"]
        elif role == "proof":
            if data.get("proof_type") == "consistency":
                verdict = verify_consistency_export(data)
                if verdict["verification_passed"]:
                    for prefix in ("from", "to"):
                        if not any(
                            c.get("tree_size") == data[prefix + "_size"]
                            and c.get("merkle_root") == data[prefix + "_root"]
                            for c in checkpoints.values()
                        ):
                            raise ValueError(
                                "consistency proof requires both bundled checkpoints"
                            )
            else:
                anchors = [
                    c
                    for c in checkpoints.values()
                    if c.get("tree_size") == data.get("tree_size")
                    and c.get("merkle_root") == data.get("merkle_root")
                ]
                if len(anchors) != 1:
                    raise ValueError(
                        "inclusion proof requires one matching bundled checkpoint"
                    )
                verdict = verify_inclusion_export(
                    data,
                    checkpoint=anchors[0],
                    public_key=public_key if ring is None else None,
                    keyring=ring,
                )
        elif role == "checkpoint":
            anchor = Checkpoint.from_dict(data)
            _authenticate(anchor, public_key if ring is None else None, ring, verdict)
            verdict["checkpoint"] = data
        else:
            try:
                inspection = inspect_artifact(
                    root / name, secret, public_key=public_key, keyring=ring
                )
            except ValueError as exc:
                # Opaque model/archive bytes have manifest integrity, without
                # claiming an embedded watermark or document receipt.
                if str(exc) != "unsupported binary artifact format":
                    raise
                inspection = {}
            if (
                inspection.get("receipt") is not None
                or inspection.get("detected")
                or inspection.get("inspection_error")
            ):
                verdict = inspection
        rows.append(
            {
                "path": name,
                "role": role,
                "status": "verified"
                if verdict["verification_passed"]
                else "unverified",
                "inspection": verdict,
            }
        )
    return rows


def verify_capsule(
    capsule: str | Path,
    *,
    secret: Secret | None = None,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
    policy: Mapping[str, Any] | str | Path | None = None,
) -> dict[str, Any]:
    """Verify an offline capsule with external trust and optional stricter policy.

    Unsigned raw artifacts get manifest-byte integrity. Receipt/DSSE endorsements
    retain their original scope; no network, key discovery or code execution.
    """
    result: dict[str, Any] = {
        "schema_version": 1,
        "kind": "aegismark-capsule-verification",
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "members_valid": False,
        "files": [],
        "reason": "",
    }
    try:
        content = _archive(Path(capsule))
        if MANIFEST not in content:
            raise ValueError("capsule manifest is missing")
        signed = _object(content[MANIFEST])
        manifest = _validate_manifest(signed.get("statement"))
        external = load_keyring(keyring)
        trust = _trust(signed, "capsule", secret, public_key, external)
        result.update(trust, verification_passed=False)
        if not trust["verification_passed"]:
            return result
        expected = {row["path"] for row in manifest["members"]} | {MANIFEST}
        if set(content) != expected:
            raise ValueError("capsule has extra or missing members")
        for row in manifest["members"]:
            raw = content[row["path"]]
            if (
                len(raw) != row["size"]
                or hashlib.sha256(raw).hexdigest() != row["sha256"]
            ):
                raise ValueError("capsule member digest/size mismatch: " + row["path"])
            if (
                row["role"] not in {"keyring", "policy"}
                and _role(raw, row["path"]) != row["role"]
            ):
                raise ValueError("capsule member role does not match content")
        bundled = (
            Keyring.from_json(content[manifest["keyring"]])
            if manifest["keyring"]
            else None
        )
        if bundled is not None and signed.get("algorithm") == "Ed25519":
            verdict = bundled.evaluate_trust(signed["public_key_pem"])
            if not verdict["key_trusted"]:
                raise ValueError(
                    "bundled keyring rejects manifest signer: " + verdict["trust_state"]
                )
        result.update(members_valid=True, manifest=manifest, manifest_signature=signed)
        with TemporaryDirectory(prefix="aegismark-capsule-") as temporary:
            root = Path(temporary)
            for name, raw in content.items():
                target = root.joinpath(*name.split("/"))
                atomic_write(target, raw)
            # Both trust policies must pass independently; the bundled snapshot
            # can narrow but cannot replace a caller's external revocations.
            rings: list[Keyring | None] = [
                r for r in (external, bundled) if r is not None
            ] or [None]
            rows: list[dict[str, Any]] = []
            for ring in rings:
                checked = _verify_contents(
                    root, manifest, content, secret, public_key, ring
                )
                if rows:
                    for previous, current in zip(rows, checked, strict=True):
                        if current["status"] != "verified":
                            previous.update(current)
                else:
                    rows = checked

            def portable(value: Any) -> Any:
                if isinstance(value, dict):
                    return {k: portable(v) for k, v in value.items()}
                if isinstance(value, list):
                    return [portable(v) for v in value]
                if isinstance(value, str):
                    return value.replace(str(root) + os.sep, "").replace(
                        root.as_posix() + "/", ""
                    )
                return value

            rows = portable(rows)
            for row in rows:
                row["inspection"]["capsule_manifest_receipt"] = signed
            result["files"] = rows
            policies = [policy] if policy is not None else []
            if manifest["policy"]:
                policies.insert(0, _object(content[manifest["policy"]]))
            if policies:
                from aegismark.policy import check_policy

                result["policy_results"] = [
                    check_policy(p, {"files": rows}) for p in policies
                ]
            result["verification_passed"] = all(
                r["status"] == "verified" for r in rows
            ) and all(p["policy_passed"] for p in result.get("policy_results", []))
            if not result["verification_passed"]:
                result["reason"] = (
                    "embedded evidence verification or policy gate failed"
                )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        zipfile.BadZipFile,
        NotImplementedError,
        RuntimeError,
        InvalidSignature,
        UnsupportedAlgorithm,
    ) as exc:
        result.update(
            verification_passed=False, reason=str(exc) or "capsule verification failed"
        )
    return result


def render_capsule_report(result: Mapping[str, Any], format: str = "json") -> str:
    """Render portable escaped JSON, Markdown or self-contained HTML evidence."""
    raw = json.dumps(
        dict(result), ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False
    )
    if format == "json":
        return raw + "\n"
    if format == "markdown":
        return (
            "# Offline capsule verification\n\n```json\n"
            + raw.replace("`", "\\u0060")
            + "\n```\n"
        )
    if format == "html":
        return (
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            "<title>Offline capsule verification</title>"
            "<h1>Offline capsule verification</h1><pre>"
            + html.escape(raw)
            + "</pre></html>\n"
        )
    raise ValueError("format must be json, markdown or html")


def _inspection_entries(archive: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    entries = archive.infolist()
    if not 2 <= len(entries) <= MAX_MEMBERS + 1:
        raise ValueError("invalid capsule member count")
    result = {}
    folded: set[str] = set()
    total = 0
    for info in entries:
        name = _safe_name(info.orig_filename)
        mode = info.external_attr >> 16
        if (
            info.is_dir()
            or stat.S_IFMT(mode) not in {0, stat.S_IFREG}
            or info.flag_bits & 1
            or name != info.filename
            or info.file_size < 0
            or info.file_size > MAX_MEMBER_BYTES
            or name.casefold() in folded
        ):
            raise ValueError("unsafe, duplicate, encrypted or oversized capsule member")
        if info.compress_type not in {
            zipfile.ZIP_STORED,
            zipfile.ZIP_DEFLATED,
            zipfile.ZIP_BZIP2,
            zipfile.ZIP_LZMA,
        }:
            raise ValueError("unsupported capsule compression")
        total += info.file_size
        folded.add(name.casefold())
        result[name] = info
    if total > MAX_CAPSULE_BYTES:
        raise ValueError("capsule exceeds total member size limit")
    for name in result:
        if any(
            str(p).casefold() in folded
            for p in PurePosixPath(name).parents
            if str(p) != "."
        ):
            raise ValueError("capsule file/directory path collision")
    if MANIFEST not in result:
        raise ValueError("capsule manifest is missing")
    return result


def _inspection_json(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> dict[str, Any]:
    # The inventory has at most 4096 paths of at most 1024 characters each.
    limit = min(MAX_MEMBER_BYTES, 32 * 1024 * 1024)
    with archive.open(info) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or len(raw) != info.file_size:
        raise ValueError("capsule metadata exceeds size bound or has invalid size")
    return _object(raw)


def inspect_capsule_metadata(
    capsule: str | Path,
    *,
    secret: Secret | None = None,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Inventory ZIP structure without extraction; optionally authenticate bytes.

    No key: read only the manifest and central directory, explicitly unverified.
    External key: verify manifest trust and stream every member digest/CRC.
    This is inventory integrity, not re-verification of embedded watermark,
    receipt, checkpoint or policy semantics (use verify_capsule for that).
    Bundled keyrings can restrict, never bootstrap, external manifest trust.
    """
    supplied = secret is not None or public_key is not None or keyring is not None
    result: dict[str, Any] = {
        "schema_version": 1,
        "kind": "aegismark-capsule-inspection",
        "structure_valid": False,
        "verification_performed": supplied,
        "signature_status": "failed" if supplied else "unverified",
        "signature_valid": False,
        "key_trusted": False,
        "verification_passed": False,
        "members_valid": False,
        "member_count": 0,
        "total_uncompressed_bytes": 0,
        "role_counts": {role: 0 for role in ROLES},
        "members": [],
        "reason": "",
        "verification_scope": (
            "manifest-and-member-bytes; embedded evidence semantics not reverified"
        ),
    }
    try:
        from aegismark.stream import _regular

        path = Path(capsule)
        _regular(path)
        if path.stat().st_size > MAX_CAPSULE_BYTES + 16 * 1024 * 1024:
            raise ValueError("capsule archive exceeds size limit")
        with zipfile.ZipFile(path) as archive:
            entries = _inspection_entries(archive)
            signed = _inspection_json(archive, entries[MANIFEST])
            manifest = _validate_manifest(signed.get("statement"))
            algorithm = signed.get("algorithm")
            fields = {"statement", "algorithm", "signature_b64"}
            if algorithm == "Ed25519":
                fields.add("public_key_pem")
            if algorithm not in {"Ed25519", "HMAC-SHA256"} or set(signed) != fields:
                raise ValueError("invalid capsule signature envelope")
            expected = {row["path"] for row in manifest["members"]} | {MANIFEST}
            if set(entries) != expected:
                raise ValueError("capsule members do not match manifest inventory")
            for row in manifest["members"]:
                if entries[row["path"]].file_size != row["size"]:
                    raise ValueError("capsule member size differs from manifest")
                result["role_counts"][row["role"]] += 1
                result["members"].append(
                    {
                        **row,
                        "compressed_size": entries[row["path"]].compress_size,
                        "digest_matches": None,
                    }
                )
            result.update(
                structure_valid=True,
                algorithm=algorithm,
                member_count=len(manifest["members"]),
                total_uncompressed_bytes=sum(
                    row["size"] for row in manifest["members"]
                ),
                manifest=manifest,
            )
            if not supplied:
                result["reason"] = "signature unverified: no external trust supplied"
                return result
            trust = _trust(signed, "capsule", secret, public_key, keyring)
            result.update(trust, verification_passed=False)
            if not trust["verification_passed"]:
                return result
            result["signature_status"] = "verified"
            for row in result["members"]:
                hasher, size = hashlib.sha256(), 0
                with archive.open(entries[row["path"]]) as stream:
                    while block := stream.read(65536):
                        size += len(block)
                        if size > row["size"] or size > MAX_MEMBER_BYTES:
                            raise ValueError("capsule uncompressed size exceeds bound")
                        hasher.update(block)
                row["digest_matches"] = (
                    size == row["size"] and hasher.hexdigest() == row["sha256"]
                )
                if not row["digest_matches"]:
                    raise ValueError(
                        "capsule member digest/size mismatch: " + row["path"]
                    )
            if manifest["keyring"] and algorithm == "Ed25519":
                bundled = Keyring.from_json(
                    canonical_json(
                        _inspection_json(archive, entries[manifest["keyring"]])
                    )
                )
                verdict = bundled.evaluate_trust(signed["public_key_pem"])
                if not verdict["key_trusted"]:
                    result.update(key_trusted=False, trust_state=verdict["trust_state"])
                    raise ValueError(
                        "bundled keyring rejects manifest signer: "
                        + verdict["trust_state"]
                    )
            result.update(members_valid=True, verification_passed=True, reason="")
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        zipfile.BadZipFile,
        NotImplementedError,
        RuntimeError,
        InvalidSignature,
        UnsupportedAlgorithm,
    ) as exc:
        result.update(
            verification_passed=False, reason=str(exc) or "capsule inspection failed"
        )
    return result


def render_capsule_inspection(result: Mapping[str, Any], format: str = "json") -> str:
    """Render an inventory as JSON, Markdown or a searchable offline HTML explorer."""
    if format in {"json", "markdown"}:
        raw = json.dumps(
            dict(result), ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False
        )
        if format == "json":
            return raw + "\n"
        fence = chr(96) * 3
        return (
            "# Capsule inspection\n\n"
            + fence
            + "json\n"
            + raw.replace(chr(96), "\\u0060")
            + "\n"
            + fence
            + "\n"
        )
    if format != "html":
        raise ValueError("format must be json, markdown or html")
    from aegismark._offline_html import _detail, _document, _escape, _json, _toolbar

    body = [
        "<p><strong>Signature status: "
        f"{_escape(result['signature_status'])}</strong> · "
        f"{_escape(result['member_count'])} members · "
        f"{_escape(result['total_uncompressed_bytes'])} bytes</p>",
        f"<p>{_escape(result['reason'])}</p>",
        "<details open><summary>Role breakdown</summary><pre>"
        + _escape(_json(result["role_counts"]))
        + "</pre></details>",
        _toolbar(list(ROLES)),
        '<div class="cards">',
    ]
    details = []
    for number, row in enumerate(sorted(result["members"], key=lambda r: r["path"])):
        identity = "member-" + str(number)
        body.append(
            f'<article class="card" data-item="{identity}" '
            f'data-kind="{_escape(row["role"])}" '
            f'data-search="{_escape(_json(row))}"><button data-node="{identity}">'
            f"{_escape(row['path'])}</button><p>{_escape(row['role'])} · "
            f"{_escape(row['size'])} bytes</p></article>"
        )
        details.append(_detail(identity, row["path"], row))
    body.append("</div>")
    body.extend(details)
    scope = (
        str(result["verification_scope"])
        + "; signature "
        + str(result["signature_status"])
    )
    return _document("Offline capsule inspection", scope, "".join(body), dict(result))
