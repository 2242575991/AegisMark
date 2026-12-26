"""Live PDF and universal inspection evidence from disposable local fixtures."""

from __future__ import annotations

import io
import json
import wave
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import numpy as np

from aegismark.audio import embed_audio
from aegismark.audio.wav_watermark import MIN_SAMPLES
from aegismark.bundle import create_bundle
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.crypto.payload import Secret, secret_bytes
from aegismark.inspect import inspect_artifact, to_c2pa_jsonld
from aegismark.pdf import embed_pdf, make_minimal_pdf, verify_pdf
from aegismark.sbom import attest_sbom, generate_sbom


def measure_documents(output: Path, secret: Secret, owner: str) -> dict[str, Any]:
    """Compute real positive/negative checks; no private keys or temp files persist."""
    epoch = 1_700_000_000
    private, public, _ = generate_ed25519_keypair()
    body = make_minimal_pdf()
    pdf_rows = []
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
    return {"pdf_results": pdf_rows, "inspect_results": inspect_rows}
