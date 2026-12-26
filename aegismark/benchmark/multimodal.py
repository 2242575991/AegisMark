"""Measured non-musical audio and cross-modal manifest demonstration cases."""

from __future__ import annotations

import io
import json
import struct
import wave
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import numpy as np
from PIL import Image

from aegismark.audio import embed_audio, extract_audio, verify_audio
from aegismark.audio.wav_watermark import MIN_SAMPLES
from aegismark.bundle import create_bundle, verify_bundle
from aegismark.crypto import generate_ed25519_keypair
from aegismark.crypto.payload import Secret


def _wav(samples: np.ndarray) -> bytes:
    stream = io.BytesIO()
    with wave.open(stream, "wb") as output:
        output.setparams((1, 2, 44100, 0, "NONE", "not compressed"))
        output.writeframes(np.rint(samples).astype("<i2").tobytes())
    return stream.getvalue()


def measure_multimodal(output: Path, secret: Secret, owner: str) -> dict[str, Any]:
    """Execute live cases; clean every temporary PCM/key/bundle artifact."""
    rng = np.random.default_rng(2027)
    source = _wav(rng.normal(0, 2400, MIN_SAMPLES + 2048))
    private, public, _ = generate_ed25519_keypair()
    audio_rows, bundle_rows = [], []
    for algorithm in ("HMAC-SHA256", "Ed25519"):
        asymmetric = algorithm == "Ed25519"
        embedded = embed_audio(
            source,
            secret,
            owner,
            "benchmark-audio",
            1_700_000_000,
            signing_key=private if asymmetric else None,
        )
        with wave.open(io.BytesIO(embedded.wav_bytes), "rb") as stream:
            values = np.frombuffer(
                stream.readframes(stream.getnframes()), dtype="<i2"
            ).astype(float)
        junk = b"JUNK" + struct.pack("<I", 4) + b"demo"
        raw = embedded.wav_bytes
        recontainer = (
            raw[:4]
            + struct.pack("<I", len(raw) - 8 + len(junk))
            + raw[8:12]
            + junk
            + raw[12:]
        )
        variants = {
            "none": raw,
            "amplitude_90": _wav(values * 0.9),
            "amplitude_110": _wav(values * 1.1),
            "noise_sigma5_pcm": _wav(values + rng.normal(0, 5, values.shape)),
            "riff_recontainer": recontainer,
            "replacement": _wav(rng.normal(0, 2400, values.shape)),
        }
        for attack, audio in variants.items():
            key = public if asymmetric else None
            detection = extract_audio(audio, secret, public_key=key)
            exact = verify_audio(audio, secret, embedded.receipt, public_key=key)
            audio_rows.append(
                {
                    "algorithm": algorithm,
                    "attack": attack,
                    "recovery_success": detection.detected,
                    "expected_recovery": attack != "replacement",
                    "content_matches": exact["content_matches"],
                    "snr_db": embedded.snr_db,
                    "wrong_key_rejected": not extract_audio(
                        audio, b"different-audio-key", public_key=key
                    ).detected,
                }
            )
        with TemporaryDirectory(prefix=".bundle-evidence-", dir=output) as temporary:
            root = Path(temporary)
            (root / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "notes.md").write_text(
                "Original provenance fixture\n", encoding="utf-8"
            )
            (root / "diagram.svg").write_text("<svg/>", encoding="utf-8")
            Image.new("RGB", (8, 8), "navy").save(root / "image.png")
            Image.new("RGB", (8, 8), "green").save(root / "photo.jpg")
            (root / "audio.wav").write_bytes(embedded.wav_bytes)
            (root / "report.pdf").write_bytes(b"%PDF-1.4\n%%EOF\n")
            for name, sbom_document in (
                ("cyclonedx", {"bomFormat": "CycloneDX", "specVersion": "1.5"}),
                ("spdx", {"spdxVersion": "SPDX-2.3"}),
            ):
                (root / (name + ".json")).write_text(
                    json.dumps(sbom_document), encoding="utf-8"
                )
            signing = {"signing_key": private} if asymmetric else {"secret": secret}
            verification = {"public_key": public} if asymmetric else {"secret": secret}
            manifest = create_bundle(root, owner, timestamp=1_700_000_000, **signing)
            target = root / "app.py"
            original = target.read_bytes()
            for change in ("none", "modified", "missing", "added"):
                if change == "modified":
                    target.write_bytes(original + b"# changed\n")
                elif change == "missing":
                    target.unlink()
                elif change == "added":
                    (root / "extra.txt").write_text("extra", encoding="utf-8")
                result = verify_bundle(root, **verification)
                bundle_rows.append(
                    {
                        "algorithm": algorithm,
                        "change": change,
                        "verification_passed": result["verification_passed"],
                        "expected_verification": change == "none",
                        "signature_valid": result["signature_valid"],
                        "total_files": len(manifest["statement"]["files"]),
                        "modalities": sorted(
                            {r["modality"] for r in manifest["statement"]["files"]}
                        ),
                    }
                )
                target.write_bytes(original)
    return {"audio_results": audio_rows, "bundle_results": bundle_rows}
