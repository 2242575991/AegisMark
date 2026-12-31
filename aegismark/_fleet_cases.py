"""Deterministic, original local carriers and measured fleet cases."""

from __future__ import annotations

import io
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import numpy as np

from aegismark.benchmark.attacks import center_crop, gaussian_noise, rotate
from aegismark.benchmark.samples import make_samples
from aegismark.crypto import create_payload
from aegismark.crypto.payload import Secret
from aegismark.ecc import WatermarkCodec

MODALITIES = (
    "image",
    "audio",
    "svg",
    "pdf",
    "office",
    "python",
    "markdown",
    "sbom",
    "dataset",
    "bundle",
)
EPOCH = 1_700_000_000
OWNER = "fleet-fixture"
ASSET = "fleet-v1"


def _row(
    modality: str,
    case: str,
    recovered: bool,
    *,
    rejected: bool | None = None,
    expected: bytes | None = None,
    observed: bytes | None = None,
    raw: tuple[Any, Any, Any] | None = None,
) -> dict[str, Any]:
    errors, count, coverage = None, 0, 0.0
    scope = "not-a-bit-carrier"
    if expected is not None:
        scope = "authenticated-payload"
        count = len(expected) * 8
        if observed is not None and len(expected) == len(observed):
            errors = sum(
                (a ^ b).bit_count() for a, b in zip(expected, observed, strict=True)
            )
            coverage = 1.0
    if raw is not None:
        a, b, valid = raw
        scope = "raw-carrier"
        count = len(a)
        coverage = float(np.mean(valid))
        errors = int(np.count_nonzero(a[valid] != b[valid])) if valid.any() else None
    observed_count = round(count * coverage)
    return {
        "modality": modality,
        "case": case,
        "recovery_success": bool(recovered),
        "tamper_rejected": rejected,
        "bit_errors": errors,
        "bit_count": count,
        "observed_bits": observed_count,
        "ber": errors / observed_count
        if errors is not None and observed_count
        else None,
        "coverage": coverage,
        "ber_scope": scope,
    }


def image_cases(seed: int, secret: Secret) -> list[dict[str, Any]]:
    from aegismark.image import BlindWatermarker

    engine = BlindWatermarker(secret)
    source = make_samples(512, seed)["harbor"]
    marked = engine.embed(source, OWNER, ASSET, EPOCH)
    payload = create_payload(secret, OWNER, ASSET, EPOCH)
    repetition = engine.capacity(marked.size)["repetition"]
    # ImageDetection exposes the coded payload slots, excluding the pilot.
    expected = WatermarkCodec(repetition).encode(payload)
    rows = []
    for name, changed, rotation in (
        ("identity", marked, False),
        ("crop-area10", center_crop(marked), False),
        ("rotation-plus2", rotate(marked, 2), True),
        ("noise-sigma3", gaussian_noise(marked, 3, seed), False),
    ):
        result = engine.extract(
            changed,
            reference_size=marked.size,
            allow_rotation=rotation,
            rotation_angles=(2,) if rotation else (),
        )
        raw = None
        if len(result.raw_bits) == len(expected):
            raw = (expected, result.raw_bits, result.raw_weights > 0)
        row = _row("image", name, result.detected, raw=raw)
        if raw is None:
            row.update(ber_scope="raw-carrier", bit_count=len(expected))
        rows.append(row)
    rows.append(
        _row(
            "image",
            "wrong-key",
            False,
            rejected=not BlindWatermarker(b"fleet-wrong-key")
            .extract(marked, search_crops=False)
            .detected,
        )
    )
    return rows


def measure(
    seed: int, secret: Secret, signing_key: bytes, public: bytes
) -> list[dict[str, Any]]:
    """Run native verifiers; no fixed success values or fabricated error rates."""
    from aegismark.audio import embed_audio, extract_audio, verify_audio
    from aegismark.audio.wav_watermark import MIN_SAMPLES
    from aegismark.benchmark.documents import _office_change
    from aegismark.benchmark.multimodal import _wav
    from aegismark.bundle import create_bundle, verify_bundle
    from aegismark.code import (
        embed_code,
        embed_text,
        extract_code,
        extract_text,
        strip_invisible,
    )
    from aegismark.dataset import detect_dataset, watermark_dataset
    from aegismark.office import embed_office, make_minimal_office, verify_office
    from aegismark.pdf import embed_pdf, make_minimal_pdf, verify_pdf
    from aegismark.sbom import attest_sbom, generate_sbom, verify_sbom
    from aegismark.vector import embed_svg, extract_svg

    rows = image_cases(seed, secret)
    payload = create_payload(secret, OWNER, ASSET, EPOCH)
    source = _wav(np.random.default_rng(seed).normal(0, 2400, MIN_SAMPLES + 2048))
    audio = embed_audio(source, secret, OWNER, ASSET, EPOCH)
    clean = extract_audio(audio.wav_bytes, secret)
    import wave

    with wave.open(io.BytesIO(audio.wav_bytes), "rb") as stream:
        values = np.frombuffer(stream.readframes(stream.getnframes()), dtype="<i2")
    for name, raw in (
        ("identity", audio.wav_bytes),
        ("amplitude90", _wav(values * 0.9)),
    ):
        result = extract_audio(raw, secret)
        rows.append(
            _row(
                "audio",
                name,
                result.detected,
                expected=clean.packet,
                observed=result.packet,
            )
        )
    rows.append(
        _row(
            "audio",
            "replacement",
            False,
            rejected=not verify_audio(source, secret, audio.receipt)[
                "verification_passed"
            ],
        )
    )
    points = " ".join(f"{i % 32},{i * 7 % 32}" for i in range(100))
    svg = f'<svg xmlns="http://www.w3.org/2000/svg"><polygon points="{points}"/></svg>'
    vector = embed_svg(svg, secret, OWNER, ASSET, EPOCH, structural=True)
    for name, svg_text in (("identity", vector), ("whitespace", vector + "\n")):
        vector_result = extract_svg(svg_text, secret)
        rows.append(
            _row(
                "svg",
                name,
                vector_result.detected,
                expected=payload,
                observed=vector_result.watermark_payload,
            )
        )
    rows.append(
        _row(
            "svg",
            "wrong-key",
            False,
            rejected=not extract_svg(vector, b"wrong").detected,
        )
    )
    for modality, source_text, embed, extract, changed in (
        (
            "python",
            "\n".join(f'v{i} = "fixture {i}"' for i in range(500)),
            embed_code,
            extract_code,
            "\n# benign comment\n",
        ),
        (
            "markdown",
            "\n\n".join(f"Original paragraph {i}." for i in range(12)),
            embed_text,
            extract_text,
            "\n\nAdditional paragraph.",
        ),
    ):
        marked = embed(source_text, secret, OWNER, ASSET, EPOCH)
        for name, text in (("identity", marked), ("append", marked + changed)):
            source_result = extract(text, secret)
            rows.append(
                _row(
                    modality,
                    name,
                    source_result.detected,
                    expected=payload,
                    observed=source_result.watermark_payload,
                )
            )
        stripped = strip_invisible(marked) if modality == "markdown" else source_text
        rows.append(
            _row(
                modality,
                "stripped",
                False,
                rejected=not extract(stripped, secret).detected,
            )
        )
    pdf = embed_pdf(
        make_minimal_pdf(), owner=OWNER, signing_key=signing_key, timestamp=EPOCH
    )
    rows.append(
        _row(
            "pdf", "identity", verify_pdf(pdf, public_key=public)["verification_passed"]
        )
    )
    rows.append(
        _row(
            "pdf",
            "body-edit",
            False,
            rejected=not verify_pdf(
                pdf.replace(b"/Helvetica", b"/Helveticz"), public_key=public
            )["verification_passed"],
        )
    )
    for fmt in ("docx", "xlsx", "pptx"):
        office = embed_office(
            make_minimal_office(fmt),
            owner=OWNER,
            signing_key=signing_key,
            timestamp=EPOCH,
        )
        rows.append(
            _row(
                "office",
                fmt + "/identity",
                verify_office(office, public_key=public)["verification_passed"],
            )
        )
        rows.append(
            _row(
                "office",
                fmt + "/body-edit",
                False,
                rejected=not verify_office(
                    _office_change(office, fmt, "document-byte-edit"), public_key=public
                )["verification_passed"],
            )
        )
    with TemporaryDirectory(prefix=".fleet-", dir=Path.cwd()) as temporary:
        root = Path(temporary)
        inventory = root / "inventory"
        inventory.mkdir()
        asset = inventory / "asset.txt"
        asset.write_bytes(b"original fleet fixture\n")
        for fmt in ("cyclonedx", "spdx"):
            sbom = attest_sbom(
                generate_sbom(inventory, format=fmt, timestamp=EPOCH),
                inventory,
                OWNER,
                signing_key=signing_key,
                timestamp=EPOCH,
            )
            rows.append(
                _row(
                    "sbom",
                    fmt + "/identity",
                    verify_sbom(sbom, inventory, public_key=public)[
                        "verification_passed"
                    ],
                )
            )
            asset.write_bytes(b"changed\n")
            rows.append(
                _row(
                    "sbom",
                    fmt + "/file-edit",
                    False,
                    rejected=not verify_sbom(sbom, inventory, public_key=public)[
                        "verification_passed"
                    ],
                )
            )
            asset.write_bytes(b"original fleet fixture\n")
        original = root / "source.csv"
        original.write_bytes(b"text\noriginal row\nsecond row\n")
        marked_path = root / "marked.csv"
        watermark_dataset(
            original,
            signing_key=signing_key,
            output=marked_path,
            columns=["text"],
            owner=OWNER,
            asset_id=ASSET,
            timestamp=EPOCH,
        )
        rows.append(
            _row(
                "dataset",
                "identity",
                detect_dataset(marked_path, public_key=public)["verification_passed"],
            )
        )
        marked_path.write_bytes(
            marked_path.read_bytes().replace(b"original row", b"modified row")
        )
        rows.append(
            _row(
                "dataset",
                "row-edit",
                False,
                rejected=not detect_dataset(marked_path, public_key=public)[
                    "verification_passed"
                ],
            )
        )
        (inventory / "document.pdf").write_bytes(pdf)
        (inventory / "audio.wav").write_bytes(audio.wav_bytes)
        (inventory / "notes.md").write_bytes(b"original notes\n")
        create_bundle(inventory, OWNER, signing_key=signing_key, timestamp=EPOCH)
        rows.append(
            _row(
                "bundle",
                "identity",
                verify_bundle(inventory, public_key=public)["verification_passed"],
            )
        )
        asset.write_bytes(b"changed\n")
        rows.append(
            _row(
                "bundle",
                "file-edit",
                False,
                rejected=not verify_bundle(inventory, public_key=public)[
                    "verification_passed"
                ],
            )
        )
    return sorted(rows, key=lambda row: (row["modality"], row["case"]))
