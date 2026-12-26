"""Live PDF and universal inspection evidence from disposable local fixtures."""

from __future__ import annotations

import io
import json
import wave
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import numpy as np

from aegismark.audio import embed_audio
from aegismark.audio.wav_watermark import MIN_SAMPLES
from aegismark.audit import audit_directory, audit_exit_code, render_audit_json
from aegismark.bundle import create_bundle
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.crypto.payload import Secret, secret_bytes
from aegismark.inspect import inspect_artifact, to_c2pa_jsonld
from aegismark.office import (
    OFFICE_FORMATS,
    PROVENANCE_PART,
    embed_office,
    make_minimal_office,
    verify_office,
)
from aegismark.pdf import embed_pdf, make_minimal_pdf, verify_pdf
from aegismark.sbom import attest_sbom, generate_sbom


def _office_change(raw: bytes, format: str, change: str) -> bytes:
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        parts = {name: archive.read(name) for name in archive.namelist()}
    document = {
        "docx": "word/document.xml",
        "xlsx": "xl/worksheets/sheet1.xml",
        "pptx": "ppt/slides/slide1.xml",
    }[format]
    if change == "document-byte-edit":
        parts[document] = parts[document].replace(b"fixture", b"fixturz")
    elif change == "content-types-edit":
        parts["[Content_Types].xml"] += b" "
    elif change == "member-added":
        parts["custom/new.bin"] = b"additional member"
    elif change == "member-removed":
        del parts[document]
    elif change == "forged-signature":
        receipt = json.loads(parts[PROVENANCE_PART])
        receipt["statement"]["owner"] += "/forged"
        parts[PROVENANCE_PART] = json.dumps(receipt).encode("utf-8")
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in parts.items():
            archive.writestr(name, data)
    return stream.getvalue()


def _measure_office(secret: Secret, owner: str) -> list[dict[str, Any]]:
    rows = []
    private, public, _ = generate_ed25519_keypair()
    for format in OFFICE_FORMATS:
        original = make_minimal_office(format)
        for algorithm in ("HMAC-SHA256", "Ed25519"):
            signing = (
                {"secret": secret}
                if algorithm == "HMAC-SHA256"
                else {"signing_key": private}
            )
            keys = (
                {"secret": secret}
                if algorithm == "HMAC-SHA256"
                else {"public_key": public}
            )
            wrong = (
                {"secret": secret_bytes(secret) + b"/wrong"}
                if algorithm == "HMAC-SHA256"
                else {"public_key": generate_ed25519_keypair()[1]}
            )
            marked = embed_office(
                original, owner=owner, timestamp=1_700_000_000, **signing
            )
            with (
                zipfile.ZipFile(io.BytesIO(original)) as before,
                zipfile.ZipFile(io.BytesIO(marked)) as after,
            ):
                preserved = all(
                    before.read(name) == after.read(name)
                    for name in before.namelist()
                    if name != "[Content_Types].xml"
                )
            for change in (
                "unchanged",
                "document-byte-edit",
                "content-types-edit",
                "member-added",
                "member-removed",
                "forged-signature",
                "stripped",
                "wrong-key",
            ):
                raw = (
                    original
                    if change == "stripped"
                    else _office_change(marked, format, change)
                )
                result = verify_office(
                    raw, **(wrong if change == "wrong-key" else keys)
                )
                rows.append(
                    {
                        "format": format,
                        "algorithm": algorithm,
                        "change": change,
                        "verification_passed": result["verification_passed"],
                        "expected_verification": change == "unchanged",
                        "content_matches": result["content_matches"],
                        "document_parts_preserved": preserved,
                    }
                )
    return rows


def measure_documents(output: Path, secret: Secret, owner: str) -> dict[str, Any]:
    """Compute real positive/negative checks; no private keys or temp files persist."""
    epoch = 1_700_000_000
    private, public, _ = generate_ed25519_keypair()
    body = make_minimal_pdf()
    pdf_rows = []
    office_rows = _measure_office(secret, owner)
    for algorithm in ("HMAC-SHA256", "Ed25519"):
        signing = (
            {"secret": secret}
            if algorithm == "HMAC-SHA256"
            else {"signing_key": private}
        )
        keys = (
            {"secret": secret} if algorithm == "HMAC-SHA256" else {"public_key": public}
        )
        wrong = (
            {"secret": secret_bytes(secret) + b"/wrong"}
            if algorithm == "HMAC-SHA256"
            else {"public_key": generate_ed25519_keypair()[1]}
        )
        marked = embed_pdf(body, owner=owner, timestamp=epoch, **signing)
        for change, data, verification, expected in (
            ("unchanged", marked, keys, True),
            (
                "body-byte-edit",
                marked.replace(b"/Helvetica", b"/Helveticz"),
                keys,
                False,
            ),
            ("trailer-byte-edit", marked[:-1] + b" ", keys, False),
            ("provenance-stripped", body, keys, False),
            ("appended-bytes", marked + b"%additional comment\n", keys, False),
            ("wrong-key", marked, wrong, False),
        ):
            result = verify_pdf(data, **verification)
            pdf_rows.append(
                {
                    "algorithm": algorithm,
                    "change": change,
                    "verification_passed": result["verification_passed"],
                    "expected_verification": expected,
                    "content_matches": result["content_matches"],
                    "body_preserved": marked.startswith(body),
                }
            )
    with TemporaryDirectory(prefix=".document-evidence-", dir=output) as temporary:
        directory = Path(temporary)
        fixtures = output / "fixtures"
        for source, target in (
            ("harbor_marked.png", "image.bin"),
            ("literal_catalog_marked.py", "source.bin"),
            ("vector_marked.svg", "vector.bin"),
        ):
            (directory / target).write_bytes((fixtures / source).read_bytes())
        (directory / "document.bin").write_bytes(
            embed_pdf(body, secret, owner, timestamp=epoch)
        )
        values = np.random.default_rng(2027).normal(0, 2400, MIN_SAMPLES + 1024)
        stream = io.BytesIO()
        with wave.open(stream, "wb") as wav:
            wav.setparams((1, 2, 44100, 0, "NONE", "not compressed"))
            wav.writeframes(np.rint(values).astype("<i2").tobytes())
        audio = embed_audio(stream.getvalue(), secret, owner, timestamp=epoch)
        (directory / "audio.bin").write_bytes(audio.wav_bytes)
        (directory / "audio.bin.aegismark.json").write_text(
            json.dumps(audio.receipt), encoding="utf-8"
        )
        inventory = directory / "inventory"
        inventory.mkdir()
        (inventory / "asset.txt").write_text(
            "original procedural fixture", encoding="utf-8"
        )
        document = attest_sbom(
            generate_sbom(inventory, timestamp=epoch),
            inventory,
            owner,
            secret=secret,
            timestamp=epoch,
        )
        (directory / "sbom.bin").write_text(json.dumps(document), encoding="utf-8")
        for format in OFFICE_FORMATS:
            (directory / (format + ".bin")).write_bytes(
                embed_office(
                    make_minimal_office(format), secret, owner, timestamp=epoch
                )
            )
        manifest = directory / "bundle.bin"
        create_bundle(directory, owner, secret=secret, timestamp=epoch, output=manifest)
        inspect_rows = []
        for name in (
            "image",
            "source",
            "vector",
            "document",
            "audio",
            "sbom",
            "bundle",
            *OFFICE_FORMATS,
        ):
            report = inspect_artifact(directory / (name + ".bin"), secret)
            linked = to_c2pa_jsonld(report)
            inspect_rows.append(
                {
                    "modality": report["modality"],
                    "format": report["format"],
                    "verification_passed": report["verification_passed"],
                    "verification_scope": report["verification_scope"],
                    "jsonld_receipt_preserved": linked["assertions"][0]["receipt"]
                    == report["receipt"],
                    "jsonld_trust_preserved": linked["assertions"][0]["verification"][
                        "verification_passed"
                    ]
                    == report["verification_passed"],
                }
            )
        baseline = audit_directory(
            directory, secret, workers=1, excludes=("inventory/**",)
        )
        parallel = audit_directory(
            directory, secret, workers=4, excludes=("inventory/**",)
        )
        audit_rows = []

        def audit_row(
            change: str, report: dict[str, Any], flag: str, expected: int
        ) -> None:
            audit_rows.append(
                {
                    "change": change,
                    **report["summary"]["status_counts"],
                    "exit_code": audit_exit_code(report, **{flag: True}),
                    "expected_exit_code": expected,
                    "serial_parallel_identical": render_audit_json(baseline)
                    == render_audit_json(parallel),
                }
            )

        audit_row("unchanged", baseline, "fail_on_tampered", 0)
        docx = directory / "docx.bin"
        good_docx = docx.read_bytes()
        docx.write_bytes(_office_change(good_docx, "docx", "document-byte-edit"))
        audit_row(
            "office-and-bundle-tampered",
            audit_directory(directory, secret, excludes=("inventory/**",)),
            "fail_on_tampered",
            1,
        )
        docx.write_bytes(good_docx)
        (directory / "unsigned.xlsx").write_bytes(make_minimal_office("xlsx"))
        audit_row(
            "unsigned-office-added",
            audit_directory(directory, secret, excludes=("inventory/**",)),
            "fail_on_unsigned",
            1,
        )
    return {
        "pdf_results": pdf_rows,
        "office_results": office_rows,
        "inspect_results": inspect_rows,
        "audit_results": audit_rows,
        "audit_sample": baseline,
    }
