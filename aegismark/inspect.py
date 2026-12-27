"""Content-driven forensic inspection and C2PA-inspired Linked Data export.

JSON-LD is an AegisMark assertion vocabulary, not a C2PA/JUMBF manifest or a
claim of C2PA validation. Verification scopes preserve the distinction between
watermark identity, exact content binding and complete directory inventories.
No uploaded source is imported or executed and no network access is performed.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aegismark import __version__
from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.crypto.statements import verify_statement
from aegismark.trust.keyring import Keyring, load_keyring, receipt_public_key

MAX_INSPECT_BYTES = 64 * 1024 * 1024
_MEDIA = {
    "png": "image/png",
    "jpeg": "image/jpeg",
    "svg": "image/svg+xml",
    "wav": "audio/wav",
    "pdf": "application/pdf",
    "python": "text/x-python",
    "text": "text/plain",
    "json": "application/json",
    "cyclonedx": "application/vnd.cyclonedx+json",
    "spdx": "application/spdx+json",
    "bundle": "application/json",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}


def _json(raw: bytes) -> Any:
    def reject(value: str) -> None:
        raise ValueError(f"nonfinite JSON value: {value}")

    try:
        return json.loads(raw.decode("utf-8-sig"), parse_constant=reject)
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds the parser limit") from exc


def _python(source: str) -> bool:
    if re.search(r"(?m)^# AegisMark:v1:", source) or source.startswith(
        "#!/usr/bin/env python"
    ):
        return True
    try:
        tree = ast.parse(source)
    except (ValueError, SyntaxError):
        return False
    return any(not isinstance(node, ast.Expr) for node in tree.body)


def detect_format(raw: bytes) -> dict[str, str]:
    """Identify ten modalities from magic or parsed structure, never suffixes."""
    if not isinstance(raw, bytes) or len(raw) > MAX_INSPECT_BYTES:
        raise ValueError(f"artifact must be bytes, at most {MAX_INSPECT_BYTES} bytes")
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        modality, format = "image", "png"
    elif raw.startswith(b"\xff\xd8\xff"):
        modality, format = "image", "jpeg"
    elif raw[:4] == b"RIFF" and raw[8:12] == b"WAVE":
        modality, format = "audio", "wav"
    elif raw.startswith(b"%PDF-"):
        modality, format = "pdf", "pdf"
    elif raw.startswith(b"PK\x03\x04"):
        from aegismark.office import detect_office_format

        modality = format = detect_office_format(raw)
    else:
        try:
            source = raw.decode("utf-8-sig")
        except UnicodeError as exc:
            raise ValueError("unsupported binary artifact format") from exc
        if any(ord(c) < 32 and c not in "\t\r\n\f" for c in source):
            raise ValueError("unsupported binary artifact format")
        stripped = source.lstrip()
        if stripped.startswith("<"):
            if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", source, re.I):
                raise ValueError("XML DTDs and entities are unsupported")
            try:
                element = ET.fromstring(source)
            except ET.ParseError:
                element = None
            if element is not None and element.tag in {
                "svg",
                "{http://www.w3.org/2000/svg}svg",
            }:
                return {"modality": "svg", "format": "svg", "media_type": _MEDIA["svg"]}
        document = None
        if stripped.startswith(("{", "[")):
            try:
                document = _json(raw)
            except ValueError:
                pass
        modality, format = "source", "json" if document is not None else "text"
        if isinstance(document, dict):
            if document.get("bomFormat") == "CycloneDX":
                modality, format = "sbom", "cyclonedx"
            elif isinstance(document.get("spdxVersion"), str) and document[
                "spdxVersion"
            ].startswith("SPDX-"):
                modality, format = "sbom", "spdx"
            elif (
                isinstance(document.get("statement"), dict)
                and document["statement"].get("kind") == "aegismark-bundle"
            ):
                modality, format = "bundle", "bundle"
        if modality == "source" and format != "json" and _python(source):
            format = "python"
    return {"modality": modality, "format": format, "media_type": _MEDIA[format]}


def detect_modality(raw: bytes) -> str:
    """Return the ten-format modality name for a byte stream."""
    return detect_format(raw)["modality"]


def _structured(
    raw: bytes,
    modality: str,
    path: Path,
    secret: Secret | None,
    public_key: bytes | None,
    input_dir: str | Path | None,
    keyring: Keyring | None,
) -> dict[str, Any]:
    document = _json(raw)
    if modality == "bundle":
        from aegismark.bundle import verify_bundle

        public_key = receipt_public_key(document, public_key, keyring)
        result = verify_bundle(
            input_dir or path.parent, path, secret=secret, public_key=public_key
        )
        return {
            **result,
            "detected": True,
            "authenticated": bool(result["signature_valid"] and result["key_trusted"]),
            "content_matches": result["files_match"],
            "receipt": document,
            "provenance": document.get("statement"),
            "verification_scope": "bundle-inventory",
        }
    from aegismark.sbom.attestation import _split, verify_sbom

    body, receipt = _split(document)
    public_key = receipt_public_key(receipt, public_key, keyring)
    if input_dir is not None:
        result = verify_sbom(document, input_dir, secret=secret, public_key=public_key)
        return {
            **result,
            "detected": receipt is not None,
            "authenticated": bool(result["signature_valid"] and result["key_trusted"]),
            "content_matches": bool(
                result["document_matches"] and result["files_match"]
            ),
            "receipt": receipt,
            "provenance": receipt.get("statement") if receipt else None,
            "verification_scope": "sbom-inventory",
        }
    if receipt is None:
        return {"detected": False, "reason": "SBOM has no AegisMark attestation"}
    trust = verify_statement(receipt, "sbom", secret=secret, public_key=public_key)
    statement = receipt.get("statement", {})
    matches = (
        statement.get("kind") == "sbom"
        and type(statement.get("schema_version")) is int
        and statement["schema_version"] == 1
        and statement.get("document_sha256")
        == hashlib.sha256(canonical_json(body)).hexdigest()
    )
    return {
        **trust,
        "detected": True,
        "authenticated": trust["verification_passed"],
        "content_matches": matches,
        "verification_passed": bool(trust["verification_passed"] and matches),
        "receipt": receipt,
        "provenance": statement,
        "verification_scope": "sbom-document",
        "reason": trust["reason"] if matches else "SBOM content digest mismatch",
    }


def inspect_artifact(
    path: str | Path,
    secret: Secret | None = None,
    *,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
    input_dir: str | Path | None = None,
    receipt: dict[str, Any] | None = None,
    strength: float = 28,
    audio_strength: float = 0.18,
) -> dict[str, Any]:
    """Inspect one local artifact, retaining raw receipts and honest trust states.

    Bundles verify their parent directory by default; --input-dir overrides it.
    SBOMs bind their JSON by default; --input-dir also checks inventory files.
    Image/source channels authenticate identity only. Audio needs a detached
    receipt for exact PCM integrity; sibling OUTPUT.aegismark.json is discovered.
    """
    policy = load_keyring(keyring)
    artifact = Path(path)
    if artifact.stat().st_size > MAX_INSPECT_BYTES:
        raise ValueError(f"artifact exceeds {MAX_INSPECT_BYTES} bytes")
    raw = artifact.read_bytes()
    identity = detect_format(raw)
    result: dict[str, Any] = {
        "schema_version": 1,
        "inspector_version": __version__,
        "path": str(artifact),
        "size_bytes": len(raw),
        "artifact_sha256": hashlib.sha256(raw).hexdigest(),
        **identity,
        "detected": False,
        "authenticated": False,
        "signature_valid": None,
        "key_trusted": False,
        "content_matches": None,
        "verification_passed": False,
        "verification_scope": "watermark-identity",
        "receipt": None,
        "provenance": None,
        "reason": "provide a secret to inspect this watermark channel",
    }
    modality = identity["modality"]
    try:
        if modality in {"docx", "xlsx", "pptx"}:
            from aegismark.office import verify_office

            evidence = verify_office(raw, secret, public_key=public_key)
            resolved = receipt_public_key(evidence.get("receipt"), public_key, policy)
            if resolved is not public_key:
                evidence = verify_office(raw, secret, public_key=resolved)
            result.update(evidence)
        elif modality == "pdf":
            from aegismark.pdf import verify_pdf

            evidence = verify_pdf(raw, secret, public_key=public_key)
            resolved = receipt_public_key(evidence.get("receipt"), public_key, policy)
            if resolved is not public_key:
                evidence = verify_pdf(raw, secret, public_key=resolved)
            result.update(evidence, verification_scope="exact-pdf-bytes")
        elif modality in {"sbom", "bundle"}:
            result.update(
                _structured(
                    raw, modality, artifact, secret, public_key, input_dir, policy
                )
            )
        elif modality == "svg":
            from aegismark.vector import extract_svg
            from aegismark.vector.svg_watermark import AM_NS

            source = raw.decode("utf-8-sig")
            nodes = ET.fromstring(source).findall(".//{" + AM_NS + "}provenance")
            if len(nodes) == 1:
                result["receipt"] = _json((nodes[0].text or "").encode())
            if secret is not None:
                result.update(extract_svg(source, secret).to_dict())
                result["verification_scope"] = (
                    "svg-artwork" if nodes else "watermark-identity"
                )
        elif modality == "audio":
            from aegismark.audio import verify_audio

            sidecar = Path(str(artifact) + ".aegismark.json")
            if receipt is None and sidecar.exists():
                if sidecar.stat().st_size > 65536:
                    raise ValueError("audio receipt exceeds 64 KiB")
                receipt = _json(sidecar.read_bytes())
                if not isinstance(receipt, dict):
                    raise ValueError("audio receipt must be a JSON object")
            result["receipt"] = receipt
            audio_public = receipt_public_key(receipt, public_key, policy)
            if secret is not None:
                result.update(
                    verify_audio(
                        raw,
                        secret,
                        receipt,
                        strength=audio_strength,
                        public_key=audio_public,
                    )
                )
                if receipt is None:
                    result["key_trusted"] = result["authenticated"]
            elif receipt is not None:
                trust = verify_statement(
                    receipt, "audio-receipt", public_key=audio_public
                )
                result.update(
                    signature_valid=trust["signature_valid"],
                    key_trusted=trust["key_trusted"],
                )
                result["reason"] = "provide a secret to recover the audio watermark"
        elif modality == "image" and secret is not None:
            from PIL import Image

            from aegismark.image import BlindWatermarker

            with Image.open(io.BytesIO(raw)) as image:
                if image.width * image.height > 16 * 1024 * 1024:
                    raise ValueError("image exceeds 16777216 pixels")
                result.update(
                    BlindWatermarker(secret, strength).extract(image).to_dict()
                )
        elif modality == "source" and secret is not None:
            from aegismark.code import extract_code, extract_text

            source = raw.decode("utf-8-sig")
            source_evidence = (
                extract_code(source, secret)
                if identity["format"] == "python"
                else extract_text(source, secret)
            )
            result.update(source_evidence.to_dict())
        if modality in {"image", "source", "svg"} and secret is not None:
            result["key_trusted"] = result["authenticated"]
            result["verification_passed"] = bool(
                result["authenticated"] and result["content_matches"] is not False
            )
            if result["receipt"] is not None:
                result["signature_valid"] = result["authenticated"]
        if receipt is not None and modality in {"image", "source"}:
            from aegismark.crypto.asymmetric import verify_provenance_receipt

            watermark_ok = result["authenticated"]
            trust = verify_provenance_receipt(
                receipt,
                result["artifact_sha256"],
                receipt_public_key(receipt, public_key, policy),
                secret,
            )
            result.update(
                trust,
                receipt=receipt,
                content_matches=trust["artifact_matches"],
                verification_scope="exact-artifact-receipt",
                detected=True,
            )
            passed = bool(trust["verification_passed"] and trust["key_trusted"])
            if secret is not None:
                passed = passed and watermark_ok
            result["authenticated"] = bool(
                trust["signature_valid"] and trust["key_trusted"]
            )
            result["verification_passed"] = passed
            if not trust["key_trusted"] and not result["reason"]:
                result["reason"] = "provide a trusted Ed25519 public key"
        raw_receipt = result.get("receipt")
        if (
            policy is not None
            and isinstance(raw_receipt, dict)
            and (
                raw_receipt.get("algorithm") == "Ed25519"
                or "ed25519_signature_b64" in raw_receipt
            )
        ):
            try:
                receipt_pem = raw_receipt.get("public_key_pem")
                if not isinstance(receipt_pem, (str, bytes)):
                    raise ValueError("receipt public key must be PEM text")
                verdict = policy.evaluate_trust(receipt_pem)
            except ValueError as exc:
                verdict = {
                    "key_id": None,
                    "key_trusted": False,
                    "trust_state": "untrusted-unknown",
                    "trust_warning": "",
                    "trust_reason": str(exc),
                }
            pinned_trust = result["key_trusted"]
            result.update(verdict)
            result["key_trusted"] = bool(pinned_trust and verdict["key_trusted"])
            if not result["key_trusted"]:
                result.update(authenticated=False, verification_passed=False)
                if not verdict["key_trusted"]:
                    result["reason"] = (
                        f"keyring policy: {verdict['trust_state']}; "
                        f"{verdict['trust_reason']}"
                    )
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        SyntaxError,
        OSError,
        RecursionError,
    ) as exc:
        result.update(verification_passed=False, inspection_error=True, reason=str(exc))
    return result


def to_c2pa_jsonld(report: dict[str, Any]) -> dict[str, Any]:
    """Export self-contained JSON-LD while retaining the original trust states."""
    raw_receipt = report.get("receipt")
    receipt = raw_receipt if isinstance(raw_receipt, dict) else {}
    candidate = receipt.get("statement") or receipt or report.get("provenance")
    statement = candidate if isinstance(candidate, dict) else {}
    epoch = statement.get("timestamp", statement.get("timestamp_utc"))
    issued_at = (
        datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if type(epoch) is int and 0 <= epoch < 2**32
        else epoch
        if isinstance(epoch, str)
        and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", epoch)
        else None
    )
    claim = {
        key: value
        for key, value in {
            "issuer": statement.get("owner", statement.get("issuer")),
            "issuerId": statement.get("owner_id"),
            "assetId": statement.get("asset_id"),
            "issuedAt": issued_at,
            "signatureAlgorithm": receipt.get(
                "algorithm", "Ed25519" if "ed25519_signature_b64" in receipt else None
            ),
            "signatureValue": receipt.get(
                "signature_b64", receipt.get("ed25519_signature_b64")
            ),
        }.items()
        if isinstance(value, str)
    }
    for field in (
        "body_sha256",
        "artwork_sha256",
        "pcm_sha256",
        "document_sha256",
        "artifact_sha256",
        "inventory_sha256",
    ):
        if isinstance(statement.get(field), str) and re.fullmatch(
            r"[0-9a-f]{64}", statement[field]
        ):
            claim.update(assertedDigest=statement[field], digestScope=field)
            break
    verification = {
        key: report.get(key)
        for key in (
            "detected",
            "authenticated",
            "signature_valid",
            "key_trusted",
            "content_matches",
            "verification_passed",
            "verification_scope",
            "reason",
        )
    }
    for key in ("key_id", "trust_state", "trust_warning", "trust_reason"):
        if key in report:
            verification[key] = report[key]
    return {
        "@context": {
            "@version": 1.1,
            "am": "https://aegismark.example/ns/provenance/v1#",
            "schema": "https://schema.org/",
            "prov": "http://www.w3.org/ns/prov#",
            "xsd": "http://www.w3.org/2001/XMLSchema#",
            "name": "schema:name",
            "encodingFormat": "schema:encodingFormat",
            "sha256": "am:sha256",
            "modality": "am:modality",
            "format": "am:format",
            "conformance": "am:conformance",
            "generator": "prov:wasAttributedTo",
            "claim": "am:claim",
            "issuer": "am:issuer",
            "issuerId": "am:issuerId",
            "assetId": "schema:identifier",
            "issuedAt": {"@id": "prov:generatedAtTime", "@type": "xsd:dateTime"},
            "signatureAlgorithm": "am:signatureAlgorithm",
            "signatureValue": "am:signatureValue",
            "assertedDigest": "am:assertedDigest",
            "digestScope": "am:digestScope",
            "assertions": {"@id": "am:assertions", "@container": "@set"},
            "receipt": {"@id": "am:receipt", "@type": "@json"},
            "provenance": {"@id": "am:provenance", "@type": "@json"},
            "verification": {"@id": "am:verification", "@type": "@json"},
        },
        "@id": "urn:sha256:" + report["artifact_sha256"],
        "@type": ["schema:CreativeWork", "prov:Entity"],
        "name": Path(report["path"]).name,
        "encodingFormat": report["media_type"],
        "sha256": report["artifact_sha256"],
        "modality": report["modality"],
        "format": report["format"],
        "conformance": "C2PA-inspired JSON-LD; not a C2PA manifest",
        "generator": {
            "@type": "prov:SoftwareAgent",
            "name": "AegisMark " + report["inspector_version"],
        },
        "assertions": [
            {
                "@type": "am:ProvenanceAssertion",
                "receipt": report.get("receipt"),
                "claim": claim,
                "provenance": report.get("provenance"),
                "verification": verification,
            }
        ],
    }


def format_summary(report: dict[str, Any]) -> str:
    """Render a human-readable summary with explicit verification scope."""
    status = "VERIFIED" if report["verification_passed"] else "NOT VERIFIED"
    return (
        f"AegisMark {report['inspector_version']} — {report['path']}\n"
        f"Format: {report['modality']} / {report['format']} ({report['media_type']})\n"
        f"SHA-256: {report['artifact_sha256']}\n"
        f"Provenance: {status}; scope: {report['verification_scope']}\n"
        f"Signature valid: {report['signature_valid']}; "
        f"trusted: {report['key_trusted']}; "
        f"content matches: {report['content_matches']}\n"
        + (f"Trust state: {report['trust_state']}\n" if "trust_state" in report else "")
        + (
            f"Warning: {report['trust_warning']}\n"
            if report.get("trust_warning")
            else ""
        )
        + (f"Reason: {report['reason']}\n" if report.get("reason") else "")
    )
