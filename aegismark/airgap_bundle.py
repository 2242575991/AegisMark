"""Canonical Ed25519 release inventories with replayed, cross-bound proofs.

No network or executable content is used. External trust authenticates the root
before evidence is checked; a bundled keyring can narrow that trust. Reports
keep byte integrity, endorsement, selective disclosure and watermark scopes
separate. Reproducibility claims are replayed on the actual bundled inputs.
"""

from __future__ import annotations

import html
import io
import json
import os
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from aegismark._airgap_format import (
    BOUND_ROLES,
    INVENTORY,
    KEYRING,
    RESERVED,
    ROOT_RECEIPT,
    object_json,
    read_archive,
    role,
    safe_name,
    validate_inventory,
    validate_policy,
)
from aegismark._provenance_input import (
    MAX_BYTES,
    MAX_ITEMS,
    MAX_JSON_BYTES,
    bounded_read,
    json_copy,
    sha256,
)
from aegismark.attest import _decode, _subject_data, _validate_intoto
from aegismark.audit import _is_link
from aegismark.capsule import _linked_artifact, _receipt_trust, verify_capsule
from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import sign_statement, verify_statement
from aegismark.inspect import inspect_artifact
from aegismark.io_utils import atomic_write
from aegismark.quorum import verify_quorum
from aegismark.redacted_proof import verify_redacted_proof
from aegismark.repro_check import compare_artifacts
from aegismark.sbom.attestation import _check_local_hashes, _split
from aegismark.stream import _regular
from aegismark.trust._validation import integer
from aegismark.trust.keyring import (
    Keyring,
    canonical_public_key,
    key_id,
    load_keyring,
)

__all__ = [
    "pack_airgap_bundle",
    "verify_airgap_bundle",
    "validate_airgap_policy",
    "render_airgap_report",
]

SCOPE = (
    "authenticated inventory bytes and offline evidence links; "
    "watermark checks reported separately"
)


def validate_airgap_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize quorum, disclosure and required evidence policy."""
    return validate_policy(policy)


def _pins(public_keys: Sequence[bytes]) -> dict[str, bytes]:
    if isinstance(public_keys, (str, bytes)) or len(public_keys) > 128:
        raise ValueError("public_keys must contain at most 128 external PEM pins")
    result: dict[str, bytes] = {}
    for pem in public_keys:
        canonical = canonical_public_key(pem)
        kid = key_id(canonical)
        if kid in result and result[kid] != canonical:
            raise ValueError("colliding public-key IDs")
        result[kid] = canonical
    return result


def _pin(
    receipt: Mapping[str, Any], pins: dict[str, bytes], ring: Keyring | None
) -> bytes | None:
    pem = receipt.get("public_key_pem")
    if not isinstance(pem, str):
        return None
    canonical = canonical_public_key(pem)
    record = ring.resolve_key(canonical) if ring else None
    if record and record.status == "revoked":
        raise ValueError("signer is revoked")
    pinned = pins.get(key_id(canonical))
    if pinned is not None and pinned != canonical:
        raise ValueError("colliding full public keys")
    return pinned or (canonical if record else None)


def _root_trust(
    receipt: dict[str, Any], pins: dict[str, bytes], ring: Keyring | None
) -> dict[str, Any]:
    if receipt.get("algorithm") != "Ed25519":
        raise ValueError("air-gap root receipt must use Ed25519")
    result = verify_statement(
        receipt, "airgap-bundle", public_key=_pin(receipt, pins, ring)
    )
    if not result["verification_passed"]:
        raise ValueError("air-gap root receipt: " + result["reason"])
    return result


def _receipt(
    receipt: dict[str, Any],
    pins: dict[str, bytes],
    ring: Keyring | None,
    secret: Secret | None,
) -> None:
    result = _receipt_trust(receipt, secret, _pin(receipt, pins, ring), ring)
    if not result["verification_passed"]:
        raise ValueError("source receipt verification failed: " + result["reason"])


def _inspect_member(
    path: Path,
    secret: Secret | None,
    pins: dict[str, bytes],
    ring: Keyring | None,
) -> dict[str, Any]:
    inspected = inspect_artifact(path, secret, keyring=ring)
    receipt = inspected.get("receipt")
    if not inspected["verification_passed"] and isinstance(receipt, dict):
        pinned = _pin(receipt, pins, ring)
        if pinned is not None:
            inspected = inspect_artifact(path, secret, public_key=pinned, keyring=ring)
    return inspected


def _disclosed_hashes(document: dict[str, Any]) -> list[str]:
    import re

    hashes = []
    for leaf in document["leaves"]:
        disclosure = leaf["disclosure"]
        if disclosure is not None and (
            disclosure["path"] == "/artifact_sha256"
            or re.fullmatch(
                r"/subject/(?:0|[1-9][0-9]*)/digest/sha256", disclosure["path"]
            )
        ):
            value = disclosure["value"]
            if (
                not isinstance(value, str)
                or re.fullmatch("[0-9a-f]{64}", value) is None
            ):
                raise ValueError("disclosed subject digest must be SHA-256")
            hashes.append(value)
    if not hashes:
        raise ValueError(
            "redacted proof must disclose /artifact_sha256 or /subject/N/digest/sha256"
        )
    return sorted(set(hashes))


def _scoped_hash(
    name: str,
    scope: str,
    content: dict[str, bytes],
    root: Path,
    pins: dict[str, bytes],
    ring: Keyring | None,
    secret: Secret | None,
    receipt: dict[str, Any],
) -> str:
    if scope in {"exact-artifact-bytes", "exact-file-bytes", "bundle-file-bytes"}:
        return sha256(content[name])
    if scope == "canonical-unattested-sbom":
        return sha256(canonical_json(_split(object_json(content[name]))[0]))
    if scope == "canonical-receipt-bytes":
        return sha256(canonical_json(object_json(content[name])))
    # Native PDF/Office/SVG/audio digests cover their documented content scopes,
    # not the serialized file. Delegate to the existing native verifier.
    inspected = inspect_artifact(
        root / name, secret, public_key=_pin(receipt, pins, ring), keyring=ring
    )
    native = inspected.get("receipt")
    if not inspected["verification_passed"] or not isinstance(native, dict):
        raise ValueError("subject cannot satisfy scoped native content verification")
    subjects, _, native_scope = _subject_data(native)
    if native_scope != scope or len(subjects) != 1:
        raise ValueError("subject evidence scope mismatch")
    return subjects[0]["digest"]["sha256"]


def _attestation(
    document: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], str]:
    statement = _validate_intoto(object_json(_decode(document.get("payload"))))
    predicate = statement["predicate"]
    return statement, predicate["receipt"], predicate["verification_scope"]


def _subject_matches(
    name: str,
    document: dict[str, Any],
    kind: str,
    subjects: list[str],
    content: dict[str, bytes],
    root: Path,
    pins: dict[str, bytes],
    ring: Keyring | None,
    secret: Secret | None,
) -> None:
    if kind == "attestation":
        statement, receipt, scope = _attestation(document)
        expected = sorted(s["digest"]["sha256"] for s in statement["subject"])
    elif kind == "redacted-proof":
        expected = _disclosed_hashes(document)
        receipt, scope = {}, "exact-artifact-bytes"
    else:
        receipt = document.get("receipt", document)
        entries, _, scope = _subject_data(receipt)
        expected = sorted(s["digest"]["sha256"] for s in entries)
    actual = sorted(
        _scoped_hash(s, scope, content, root, pins, ring, secret, receipt)
        for s in subjects
    )
    if expected != actual:
        raise ValueError("cross-artifact subject digest mismatch: " + name)


def _infer_bindings(
    content: dict[str, bytes],
    members: list[dict[str, Any]],
    supplied: Mapping[str, Sequence[str]] | None,
    root: Path,
    pins: dict[str, bytes],
    ring: Keyring | None,
    secret: Secret | None,
) -> list[dict[str, Any]]:
    if supplied is not None and not isinstance(supplied, Mapping):
        raise ValueError("bindings must map evidence paths to ordered subject paths")
    provided = {} if supplied is None else json_copy(supplied)
    indexed = {r["path"]: r for r in members}
    sources = {n for n, r in indexed.items() if r["role"] in BOUND_ROLES}
    if set(provided) - sources:
        raise ValueError("bindings name missing or non-evidence members")
    result = []
    for name in sorted(sources):
        kind = indexed[name]["role"]
        document = object_json(content[name])
        if name in provided:
            subjects = provided[name]
        elif kind == "sidecar":
            subjects = [_linked_artifact(name, document, set(content))]
        else:
            candidates = [
                n
                for n, r in indexed.items()
                if n != name and r["role"] in {"artifact", "sbom", "capsule"}
            ]
            if kind == "repro-check":
                hashes = [
                    document.get(side, {}).get("sha256") for side in ("left", "right")
                ]
                matches = [
                    [n for n in candidates if sha256(content[n]) == h] for h in hashes
                ]
            else:
                if kind == "attestation":
                    statement, receipt, scope = _attestation(document)
                    hashes = [s["digest"]["sha256"] for s in statement["subject"]]
                elif kind == "redacted-proof":
                    hashes = _disclosed_hashes(document)
                    receipt, scope = {}, "exact-artifact-bytes"
                else:
                    receipt = document.get("receipt", document)
                    entries, _, scope = _subject_data(receipt)
                    hashes = [s["digest"]["sha256"] for s in entries]
                matches = []
                for expected in hashes:
                    found = []
                    for candidate in candidates:
                        try:
                            actual = _scoped_hash(
                                candidate,
                                scope,
                                content,
                                root,
                                pins,
                                ring,
                                secret,
                                receipt,
                            )
                        except (ValueError, KeyError, TypeError):
                            continue
                        if actual == expected:
                            found.append(candidate)
                    matches.append(found)
            if any(len(m) != 1 for m in matches) or not matches:
                raise ValueError(
                    "missing or ambiguous evidence subjects; supply explicit bindings: "
                    + name
                )
            subjects = [m[0] for m in matches]
        result.append({"evidence": name, "subjects": subjects})
    return result


def _sbom(
    name: str,
    document: dict[str, Any],
    content: dict[str, bytes],
    members: dict[str, dict[str, Any]],
    pins: dict[str, bytes],
    ring: Keyring | None,
    secret: Secret | None,
) -> None:
    body, receipt = _split(document)
    if receipt is None:
        raise ValueError("SBOM requires an authenticated source attestation: " + name)
    _receipt(receipt, pins, ring, secret)
    statement = receipt["statement"]
    if (
        type(statement.get("schema_version")) is not int
        or statement["schema_version"] != 1
        or statement.get("kind") != "sbom"
    ):
        raise ValueError("unsupported signed SBOM schema")
    if statement.get("document_sha256") != sha256(canonical_json(body)):
        raise ValueError("SBOM document digest mismatch")
    files = statement.get("files")
    if not isinstance(files, list) or not files or len(files) > MAX_ITEMS:
        raise ValueError("SBOM must inventory bundled release artifacts")
    expected = {}
    for row in files:
        if not isinstance(row, dict) or set(row) != {"path", "size", "sha256"}:
            raise ValueError("invalid SBOM file inventory row")
        path = safe_name(row["path"])
        if (
            path in expected
            or path not in members
            or members[path]["role"] != "artifact"
            or type(row["size"]) is not int
            or row["size"] != len(content[path])
            or row["sha256"] != sha256(content[path])
        ):
            raise ValueError("SBOM cross-artifact digest/size mismatch: " + path)
        expected[path] = row
    _check_local_hashes(body, expected)


def _sidecar(
    name: str,
    document: dict[str, Any],
    subjects: list[str],
    root: Path,
    pins: dict[str, bytes],
    ring: Keyring | None,
    secret: Secret | None,
) -> dict[str, Any]:
    from aegismark.dataset import verify_dataset
    from aegismark.dataset_stream import stream_verify_jsonl
    from aegismark.stream import verify_stream

    if len(subjects) != 1:
        raise ValueError("sidecar requires exactly one artifact")
    receipt = document.get("provenance", {})
    statement = receipt.get("statement", {})
    options: dict[str, Any] = {
        "sidecar": root / name,
        "public_key": _pin(receipt, pins, ring),
        "keyring": ring,
    }
    kind = statement.get("kind")
    if kind == "stream":
        return verify_stream(root / subjects[0], secret, **options)
    if kind == "dataset":
        return verify_dataset(root / subjects[0], secret, **options)
    if kind == "dataset-stream":
        return stream_verify_jsonl(
            root / subjects[0],
            secret,
            max_line_bytes=statement["max_line_bytes"],
            **options,
        )
    raise ValueError("unsupported sidecar evidence kind")


def _verify_contents(
    content: dict[str, bytes],
    inventory: dict[str, Any],
    root: Path,
    pins: dict[str, bytes],
    ring: Keyring | None,
    secret: Secret | None,
    policy: dict[str, Any],
) -> list[dict[str, Any]]:
    members = {r["path"]: r for r in inventory["members"]}
    bindings = {r["evidence"]: r["subjects"] for r in inventory["bindings"]}
    kinds = {r["role"] for r in members.values()}
    if set(policy["required_evidence"]) - kinds:
        raise ValueError("required air-gap evidence is missing")
    attested_sboms = {
        s
        for name, subjects in bindings.items()
        if members[name]["role"] == "attestation"
        for s in subjects
        if members[s]["role"] == "sbom"
    }
    if "sbom" in policy["required_evidence"] and not attested_sboms:
        raise ValueError("required SBOM must be bound by a quorum DSSE attestation")
    rows = []
    for name, member in sorted(members.items()):
        kind = member["role"]
        result: dict[str, Any] = {"verification_passed": True, "reason": ""}
        scope = "authenticated-member-bytes"
        document = (
            object_json(content[name]) if kind not in {"artifact", "capsule"} else {}
        )
        if kind == "attestation":
            result = verify_quorum(
                document,
                public_keys=list(pins.values()),
                keyring=ring,
                **policy["quorum"],
            )
            if any(not r["counted"] for r in result["signers"]):
                raise ValueError(
                    "every bundled witness must be valid, pinned and non-revoked"
                )
            _, receipt, _ = _attestation(document)
            _receipt(receipt, pins, ring, secret)
            _subject_matches(
                name, document, kind, bindings[name], content, root, pins, ring, secret
            )
            scope = "dsse-quorum-and-bundled-subject-content"
        elif kind == "redacted-proof":
            result = verify_redacted_proof(
                document,
                public_keys=list(pins.values()),
                keyring=ring,
                threshold=policy["redacted_threshold"],
            )
            _subject_matches(
                name, document, kind, bindings[name], content, root, pins, ring, secret
            )
            scope = "issuer-disclosed-subject-digests-and-merkle-commitment"
        elif kind == "repro-check":
            subjects = bindings[name]
            replayed = compare_artifacts(
                root / subjects[0], root / subjects[1], policy=document.get("policy")
            )
            if not replayed["equivalent"] or canonical_json(replayed) != canonical_json(
                document
            ):
                raise ValueError(
                    "repro-check receipt does not match replayed subject equivalence"
                )
            scope = "replayed-equivalence-under-explicit-policy"
        elif kind == "sbom":
            _sbom(name, document, content, members, pins, ring, secret)
            scope = "signed-sbom-and-bundled-file-inventory"
        elif kind == "receipt":
            _receipt(document.get("receipt", document), pins, ring, secret)
            _subject_matches(
                name, document, kind, bindings[name], content, root, pins, ring, secret
            )
            scope = "signed-receipt-and-bundled-subject-content"
        elif kind == "sidecar":
            result = _sidecar(name, document, bindings[name], root, pins, ring, secret)
            scope = "signed-sidecar-and-recomputed-content"
        elif kind == "capsule":
            result = verify_capsule(root / name, secret=secret, keyring=ring)
            scope = "nested-capsule-verification"
        elif kind == "artifact":
            try:
                inspected = _inspect_member(root / name, secret, pins, ring)
            except ValueError as exc:
                if str(exc) != "unsupported binary artifact format":
                    raise
                inspected = {}
            detected = bool(
                inspected.get("detected")
                or inspected.get("receipt")
                or inspected.get("provenance")
            )
            if detected or policy["require_watermarks"]:
                result = inspected or {
                    "verification_passed": False,
                    "reason": "Artifact has no verifiable watermark.",
                }
                scope = str(inspected.get("verification_scope", "watermark-identity"))
            if inspected.get("inspection_error"):
                result = inspected
        if not result.get("verification_passed"):
            raise ValueError(
                name
                + ": "
                + str(result.get("reason") or "embedded evidence verification failed")
            )
        rows.append(
            {
                "path": name,
                "role": kind,
                "verification_passed": True,
                "evidence_scope": scope,
                "reason": "",
            }
        )
    return rows


def _verify(
    content: dict[str, bytes],
    *,
    public_keys: Sequence[bytes],
    keyring: Keyring | str | Path | None,
    secret: Secret | None,
    policy: Mapping[str, Any] | None,
) -> dict[str, Any]:
    pins, external = _pins(public_keys), load_keyring(keyring)
    if INVENTORY not in content or ROOT_RECEIPT not in content:
        raise ValueError("air-gap inventory or root receipt is missing")
    receipt = object_json(content[ROOT_RECEIPT])
    root_trust = _root_trust(receipt, pins, external)
    inventory = validate_inventory(object_json(content[INVENTORY]))
    canonical = canonical_json(inventory)
    if content[INVENTORY] != canonical + b"\n":
        raise ValueError("air-gap inventory must use canonical UTF-8 JSON plus LF")
    expected_root = {
        "schema_version": 1,
        "kind": "aegismark-airgap-root",
        "inventory_sha256": sha256(canonical),
    }
    if (
        type(receipt["statement"].get("schema_version")) is not int
        or receipt["statement"] != expected_root
    ):
        raise ValueError("air-gap root inventory digest mismatch")
    expected = {r["path"] for r in inventory["members"]} | {INVENTORY, ROOT_RECEIPT}
    if set(content) != expected:
        raise ValueError("air-gap archive has extra or missing inventory members")
    for row in inventory["members"]:
        raw = content[row["path"]]
        if len(raw) != row["size"] or sha256(raw) != row["sha256"]:
            raise ValueError("air-gap member digest/size mismatch: " + row["path"])
        if role(row["path"], raw) != row["role"]:
            raise ValueError("air-gap member role does not match content")
    bundled = Keyring.from_json(content[KEYRING]) if inventory["keyring"] else None
    if bundled is not None:
        _root_trust(receipt, {}, bundled)
    rings: list[Keyring | None] = [r for r in (external, bundled) if r is not None] or [
        None
    ]
    policies = [inventory["policy"]]
    if policy is not None:
        policies.append(validate_policy(policy))
    with TemporaryDirectory(prefix="aegismark-airgap-") as temporary:
        root = Path(temporary)
        # Names and prefix collisions are validated before any staging write.
        for name, raw in content.items():
            atomic_write(root.joinpath(*name.split("/")), raw)
        rows = []
        for ring in rings:
            for config in policies:
                rows = _verify_contents(
                    content, inventory, root, pins, ring, secret, config
                )
    return {
        **root_trust,
        "verification_passed": True,
        "members_valid": True,
        "evidence_valid": True,
        "inventory_sha256": sha256(canonical),
        "member_count": len(inventory["members"]),
        "files": rows,
        "reason": "",
    }


def pack_airgap_bundle(
    directory: str | Path,
    output: str | Path,
    *,
    signing_key: bytes,
    keyring: Keyring | str | Path | None = None,
    public_keys: Sequence[bytes] = (),
    secret: Secret | None = None,
    policy: Mapping[str, Any] | None = None,
    bindings: Mapping[str, Sequence[str]] | None = None,
    timestamp: int = 0,
) -> dict[str, Any]:
    """Assemble and verify before atomically publishing a deterministic archive.

    Source contains public artifacts/evidence only; private keys, symlinks,
    junctions and reserved metadata paths reject. Ambiguous digest links require
    explicit bindings. A repro binding preserves left/right order. Caller-owned
    inputs and policy are never modified, and a failed pack preserves output.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    root = Path(directory).resolve(strict=True)
    destination = Path(output)
    if (
        not root.is_dir()
        or _is_link(Path(directory))
        or destination.resolve().is_relative_to(root)
    ):
        raise ValueError(
            "source must be a regular directory and output must be outside it"
        )
    integer(timestamp, "timestamp", 2**32 - 1)
    config = validate_policy({} if policy is None else policy)
    ring = load_keyring(keyring)
    if (
        ring is not None
        and ring.path is not None
        and (
            destination.resolve() == ring.path.resolve()
            or (destination.exists() and destination.samefile(ring.path))
        )
    ):
        raise ValueError("air-gap output must not overwrite the trust keyring")
    private = serialization.load_pem_private_key(signing_key, password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("air-gap signing key must be Ed25519")
    public = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pins = _pins([public, *public_keys])
    content: dict[str, bytes] = {}
    total = 0

    def fail(error: OSError) -> None:
        raise error

    for current, directories, filenames in os.walk(
        root, followlinks=False, onerror=fail
    ):
        base = Path(current)
        for entry in sorted(directories + filenames):
            path = base / entry
            if _is_link(path):
                raise ValueError("air-gap source rejects links and junctions")
            if entry in directories:
                continue
            _regular(path)
            name = safe_name(path.relative_to(root).as_posix())
            if (
                name.casefold() in {r.casefold() for r in RESERVED}
                or path.suffix.lower() in {".key", ".pem"}
                or entry == ".env"
            ):
                raise ValueError(
                    "reserved path or potential key material in air-gap source"
                )
            raw = bounded_read(path, MAX_JSON_BYTES)
            if b"PRIVATE KEY-----" in raw:
                raise ValueError("private key material cannot enter an air-gap bundle")
            total += len(raw)
            if total > MAX_BYTES or len(content) >= MAX_ITEMS - 3:
                raise ValueError("air-gap source exceeds member or expanded size limit")
            content[name] = raw
    if not content:
        raise ValueError("air-gap source is empty")
    if ring is not None:
        content[KEYRING] = canonical_json(ring.to_dict()) + b"\n"
    members = [
        {"path": n, "size": len(raw), "sha256": sha256(raw), "role": role(n, raw)}
        for n, raw in sorted(content.items())
    ]
    # Native scoped hashes and repro snapshots operate on the same staged bytes.
    with TemporaryDirectory(prefix="aegismark-airgap-pack-") as temporary:
        stage = Path(temporary)
        for name, raw in content.items():
            atomic_write(stage.joinpath(*name.split("/")), raw)
        links = _infer_bindings(content, members, bindings, stage, pins, ring, secret)
    inventory = validate_inventory(
        {
            "schema_version": 1,
            "kind": "aegismark-airgap-inventory",
            "timestamp": timestamp,
            "members": members,
            "bindings": links,
            "keyring": KEYRING if ring is not None else None,
            "policy": config,
        }
    )
    encoded = canonical_json(inventory)
    receipt = sign_statement(
        {
            "schema_version": 1,
            "kind": "aegismark-airgap-root",
            "inventory_sha256": sha256(encoded),
        },
        "airgap-bundle",
        signing_key=signing_key,
    )
    content[INVENTORY] = encoded + b"\n"
    content[ROOT_RECEIPT] = canonical_json(receipt) + b"\n"
    if sum(map(len, content.values())) > MAX_BYTES:
        raise ValueError("air-gap archive exceeds total expanded size limit")
    checked = _verify(
        content,
        public_keys=list(pins.values()),
        keyring=ring,
        secret=secret,
        policy=None,
    )
    checked.update(
        schema_version=1,
        kind="aegismark-airgap-verification",
        evidence_scope=SCOPE,
    )
    output_bytes = io.BytesIO()
    with zipfile.ZipFile(output_bytes, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, raw in sorted(content.items()):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, raw)
    if output_bytes.tell() > MAX_BYTES:
        raise ValueError("air-gap archive exceeds compressed size limit")
    atomic_write(destination, output_bytes.getvalue())
    return {
        "output": str(destination),
        "inventory": inventory,
        "root_receipt": receipt,
        "verification": checked,
    }


def verify_airgap_bundle(
    bundle: str | Path,
    *,
    public_keys: Sequence[bytes] = (),
    keyring: Keyring | str | Path | None = None,
    secret: Secret | None = None,
    policy: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify offline with external root trust and optional stricter policy.

    Every bundled witness must verify and be non-revoked, even above threshold.
    Bundled/external policies and keyrings are checked independently so neither
    can weaken the other. Malformed archives produce a closed failure report.
    """
    result: dict[str, Any] = {
        "schema_version": 1,
        "kind": "aegismark-airgap-verification",
        "verification_passed": False,
        "signature_valid": False,
        "key_trusted": False,
        "members_valid": False,
        "evidence_valid": False,
        "inventory_sha256": None,
        "member_count": 0,
        "files": [],
        "reason": "",
        "evidence_scope": SCOPE,
    }
    try:
        path = Path(bundle)
        _regular(path)
        result.update(
            _verify(
                read_archive(path),
                public_keys=public_keys,
                keyring=keyring,
                secret=secret,
                policy=policy,
            )
        )
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        UnicodeError,
        zipfile.BadZipFile,
        RuntimeError,
        NotImplementedError,
        InvalidSignature,
        UnsupportedAlgorithm,
    ) as exc:
        result["reason"] = str(exc) or "air-gap bundle verification failed"
    return result


def render_airgap_report(report: Mapping[str, Any], format: str = "json") -> str:
    """Render deterministic JSON, escaped Markdown or script-free offline HTML."""
    raw = json.dumps(
        dict(report), ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False
    )
    if format == "json":
        return raw + "\n"
    if format == "markdown":
        return (
            "# Air-gap bundle verification\n\n```json\n"
            + raw.replace("`", "\\u0060")
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            + "\n```\n"
        )
    if format == "html":
        return (
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" '
            'content="default-src &#39;none&#39;; base-uri &#39;none&#39;; '
            'form-action &#39;none&#39;"><title>Air-gap bundle verification</title>'
            "<h1>Air-gap bundle verification</h1><pre>"
            + html.escape(raw)
            + "</pre></html>\n"
        )
    raise ValueError("format must be json, markdown or html")
