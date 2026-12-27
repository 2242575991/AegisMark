"""Local environment and functional readiness checks, independent of user keys."""

from __future__ import annotations

import io
import platform
import sys
import wave
from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from aegismark import __version__


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def _runtime() -> dict[str, Any]:
    _require(sys.version_info >= (3, 10), "Python 3.10 or newer is required")
    return {
        "version": platform.python_version(),
        "implementation": platform.python_implementation(),
    }


def _package() -> dict[str, Any]:
    installed = version("aegismark")
    _require(
        installed == __version__,
        "installed distribution and package versions differ; reinstall AegisMark",
    )
    return {"installed_version": installed, "package_version": __version__}


def _ed25519() -> dict[str, Any]:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    message = b"AegisMark doctor functional self-test v1"
    signature = private.sign(message)
    private.public_key().verify(signature, message)
    try:
        private.public_key().verify(signature, message + b" changed")
    except InvalidSignature:
        return {
            "algorithm": "Ed25519",
            "round_trip": True,
            "modified_message_rejected": True,
        }
    raise RuntimeError("Ed25519 accepted a modified message")


def _image() -> dict[str, Any]:
    from aegismark.benchmark.samples import make_samples
    from aegismark.ecc import WatermarkCodec
    from aegismark.image import BlindWatermarker

    codec = WatermarkCodec()
    payload = b"doctor ECC"
    encoded = codec.encode(payload)
    encoded[0] ^= 1
    _require(codec.decode(encoded).data == payload, "ECC round-trip failed")
    marker = BlindWatermarker(b"public-doctor-test-key")
    marked = marker.embed(make_samples()["harbor"], "doctor", "readiness", 0)
    recovered = marker.extract(marked)
    _require(
        recovered.authenticated and recovered.detected,
        "image DCT/ECC round-trip failed",
    )
    return {
        "profile": "Haar/DCT/QIM + ECC",
        "authenticated": True,
        "ecc_round_trip": True,
    }


def _modalities() -> dict[str, Any]:
    import json

    import numpy as np

    from aegismark.audio import embed_audio
    from aegismark.audio.wav_watermark import MIN_SAMPLES
    from aegismark.audit import MODALITIES
    from aegismark.benchmark.samples import make_samples
    from aegismark.bundle import create_bundle
    from aegismark.code import embed_code
    from aegismark.image import BlindWatermarker
    from aegismark.inspect import inspect_artifact
    from aegismark.office import OFFICE_FORMATS, embed_office, make_minimal_office
    from aegismark.pdf import embed_pdf, make_minimal_pdf
    from aegismark.sbom import attest_sbom, generate_sbom
    from aegismark.vector import embed_svg

    secret = b"public-doctor-test-key"
    png = io.BytesIO()
    BlindWatermarker(secret).embed(
        make_samples()["harbor"], "doctor", timestamp=0
    ).save(png, format="PNG")
    wav = io.BytesIO()
    with wave.open(wav, "wb") as stream:
        stream.setparams((1, 2, 44100, 0, "NONE", "not compressed"))
        # Procedural non-musical test noise; never played or externally fetched.
        pcm = np.random.default_rng(2027).normal(0, 2400, MIN_SAMPLES + 2048)
        stream.writeframes(np.rint(pcm).astype("<i2").tobytes())
    audio = embed_audio(wav.getvalue(), secret, "doctor", timestamp=0)
    fixtures = {
        "image": png.getvalue(),
        "audio": audio.wav_bytes,
        "svg": embed_svg(
            '<svg><rect width="10" height="10"/></svg>',
            secret,
            "doctor",
            timestamp=0,
        ).encode("utf-8"),
        "pdf": embed_pdf(make_minimal_pdf(), secret, "doctor", timestamp=0),
        "source": embed_code(
            "VALUE = ['doctor']\n", secret, "doctor", timestamp=0
        ).encode("utf-8"),
        **{
            kind: embed_office(make_minimal_office(kind), secret, "doctor", timestamp=0)
            for kind in OFFICE_FORMATS
        },
    }
    handlers = {}
    with TemporaryDirectory(prefix="aegismark-doctor-handlers-") as temporary:
        root = Path(temporary)
        inventory = root / "inventory"
        inventory.mkdir()
        (inventory / "asset.txt").write_bytes(b"doctor original fixture")
        fixtures["sbom"] = json.dumps(
            attest_sbom(
                generate_sbom(inventory, timestamp=0),
                inventory,
                "doctor",
                secret=secret,
                timestamp=0,
            )
        ).encode()
        bundle_root = root / "bundle-assets"
        bundle_root.mkdir()
        (bundle_root / "asset.txt").write_bytes(b"doctor bundle fixture")
        bundle = bundle_root / "bundle.json"
        create_bundle(bundle_root, "doctor", secret=secret, timestamp=0, output=bundle)
        fixtures["bundle"] = bundle.read_bytes()
        for kind in MODALITIES:
            artifact = bundle if kind == "bundle" else root / (kind + ".bin")
            artifact.write_bytes(fixtures[kind])
            if kind == "audio":
                Path(str(artifact) + ".aegismark.json").write_text(
                    json.dumps(audio.receipt), encoding="utf-8"
                )
            result = inspect_artifact(
                artifact, secret, input_dir=inventory if kind == "sbom" else None
            )
            _require(
                result["modality"] == kind and result["verification_passed"],
                f"{kind} handler failed",
            )
            handlers[kind] = {
                "available": True,
                "verification_passed": True,
                "format": result["format"],
            }
    return {"count": len(handlers), "handlers": handlers}


def _trust() -> dict[str, Any]:
    from aegismark.crypto.asymmetric import generate_ed25519_keypair
    from aegismark.trust import (
        Keyring,
        TransparencyLog,
        verify_inclusion_proof,
        verify_log,
    )

    private, public, _ = generate_ed25519_keypair()
    with TemporaryDirectory(prefix="aegismark-doctor-trust-") as temporary:
        root = Path(temporary)
        policy = Keyring.init_keyring(root / "keyring.json")
        first = policy.add_key(public, "doctor", "doctor", created_at=0)
        policy.rotate_key(first.key_id, generate_ed25519_keypair()[1], timestamp=1)
        _require(
            policy.evaluate_trust(public)["trust_state"] == "trusted-rotated",
            "key rotation check failed",
        )
        log = TransparencyLog(root / "log.jsonl")
        for index in range(3):
            log.append(
                artifact_path=f"asset-{index}.pdf",
                modality="pdf",
                receipt_sha256="a" * 64,
                owner="doctor",
                asset_id="readiness",
                key_id=first.key_id,
                timestamp=index,
            )
        log.checkpoint(signing_key=private, timestamp=3)
        _require(
            verify_log(log.path, keyring=policy)["verification_passed"],
            "signed checkpoint verification failed",
        )
        proof = log.prove(1)
        _require(
            verify_inclusion_proof(
                proof["entry_hash"],
                proof["index"],
                proof["tree_size"],
                proof["proof"],
                proof["merkle_root"],
            ),
            "Merkle inclusion proof failed",
        )
        policy.revoke_key(first.key_id, "doctor lifecycle test", timestamp=4)
        _require(
            not verify_log(log.path, keyring=policy)["verification_passed"],
            "revoked checkpoint signer was accepted",
        )
    return {
        "rotation": True,
        "revocation": True,
        "signed_checkpoint": True,
        "merkle_inclusion": True,
    }


def run_diagnostics() -> dict[str, Any]:
    """Run all checks independently and return schema v1; never expose test keys."""
    probes: tuple[tuple[str, Callable[[], dict[str, Any]]], ...] = (
        ("python_runtime", _runtime),
        ("package_version", _package),
        ("ed25519", _ed25519),
        ("image_dct_ecc", _image),
        ("modality_handlers", _modalities),
        ("trust_transparency", _trust),
    )
    checks = []
    for name, probe in probes:
        try:
            checks.append({"name": name, "status": "passed", "details": probe()})
        except Exception as exc:
            # A failed optional backend must not hide the remaining diagnostics.
            checks.append(
                {
                    "name": name,
                    "status": "failed",
                    "error": str(exc) or type(exc).__name__,
                    "error_type": type(exc).__name__,
                }
            )
    return {
        "schema_version": 1,
        "version": __version__,
        "ready": all(check["status"] == "passed" for check in checks),
        "checks": checks,
    }


def format_diagnostics(report: dict[str, Any]) -> str:
    """Render a compact human-readable checklist; JSON is available via --json."""
    lines = [
        f"AegisMark {report['version']} readiness: "
        f"{'ready' if report['ready'] else 'failed'}"
    ]
    for check in report["checks"]:
        detail = check.get("error") or json_detail(check.get("details", {}))
        lines.append(f"{check['status'].upper()} {check['name']}: {detail}")
    return "\n".join(lines) + "\n"


def json_detail(value: dict[str, Any]) -> str:
    import json

    return json.dumps(value, ensure_ascii=True, sort_keys=True)
