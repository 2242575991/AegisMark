"""Original deterministic image fixtures shared across integration tests."""

from __future__ import annotations

import io
import wave

import numpy as np
import pytest
from PIL import Image

from aegismark.benchmark.samples import make_samples


@pytest.fixture(scope="session")
def samples() -> dict[str, Image.Image]:
    return make_samples()


@pytest.fixture(scope="session")
def audio_wav() -> bytes:
    """Non-musical, seeded PCM test noise; no external recording is used."""
    from aegismark.audio.wav_watermark import MIN_SAMPLES

    values = np.random.default_rng(2027).normal(0, 2400, MIN_SAMPLES + 2048)
    stream = io.BytesIO()
    with wave.open(stream, "wb") as output:
        output.setparams((1, 2, 44100, 0, "NONE", "not compressed"))
        output.writeframes(np.rint(values).astype("<i2").tobytes())
    return stream.getvalue()


@pytest.fixture
def governance_release(tmp_path):
    """Independent owners, watermarked PDF, signed SBOM and replayable proofs."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from aegismark._provenance_input import sha256
    from aegismark.crypto.asymmetric import canonical_json
    from aegismark.pdf import embed_pdf, make_minimal_pdf
    from aegismark.quorum import cosign_intoto
    from aegismark.redacted_proof import cosign_redacted_proof, create_redacted_proof
    from aegismark.repro_check import compare_artifacts
    from aegismark.sbom import attest_intoto, attest_sbom, generate_sbom
    from aegismark.trust import Keyring

    pairs = []
    for number in (31, 32, 33):
        key = Ed25519PrivateKey.from_private_bytes(bytes([number]) * 32)
        pairs.append(
            (
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ),
                key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                ),
            )
        )
    ring = Keyring.init_keyring(tmp_path / "release-trust.json")
    for number, (_, public) in enumerate(pairs):
        ring.add_key(public, "release", "Owner " + str(number), created_at=0)
    source = tmp_path / "release"
    source.mkdir()
    pdf = embed_pdf(
        make_minimal_pdf(), owner="Publisher", timestamp=0, signing_key=pairs[0][0]
    )
    (source / "manual.pdf").write_bytes(pdf)
    (source / "linux.json").write_bytes(
        canonical_json({"timestamp": 1, "payload": "same"})
    )
    (source / "windows.json").write_bytes(
        canonical_json({"timestamp": 2, "payload": "same"})
    )
    sbom = attest_sbom(
        generate_sbom(source, name="Release", timestamp=0),
        source,
        "Publisher",
        signing_key=pairs[0][0],
        timestamp=0,
    )
    (source / "sbom.json").write_bytes(canonical_json(sbom))
    dsse = attest_intoto(sbom, pairs[0][0])
    dsse = cosign_intoto(dsse, pairs[1][0], keyring=ring)
    (source / "witnesses.json").write_bytes(canonical_json(dsse))
    proof = create_redacted_proof(
        {"artifact_sha256": sha256(pdf), "private": "never disclose this"},
        pairs[0][0],
        disclose=["/artifact_sha256"],
    )
    proof = cosign_redacted_proof(proof, pairs[1][0], keyring=ring)
    (source / "redacted.json").write_bytes(canonical_json(proof))
    repro = compare_artifacts(
        source / "linux.json",
        source / "windows.json",
        policy={"volatile_timestamps": ["/timestamp"]},
    )
    (source / "repro.json").write_bytes(canonical_json(repro))
    return {
        "source": source,
        "pairs": pairs,
        "ring": ring,
        "dsse": dsse,
        "proof": proof,
        "repro": repro,
        "output": tmp_path / "release.airgap.zip",
    }
