"""Generate actual artifacts, strict JSON and a standalone Markdown report."""

from __future__ import annotations

import ast
import hashlib
import json
import math
import platform
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import PIL
import scipy
from PIL import Image

from aegismark import __version__
from aegismark.benchmark.attacks import image_attacks, truncate_text
from aegismark.benchmark.documents import measure_documents
from aegismark.benchmark.metrics import bit_metrics, psnr, ssim
from aegismark.benchmark.multimodal import measure_multimodal
from aegismark.benchmark.samples import make_samples
from aegismark.benchmark.trust import measure_trust
from aegismark.code import (
    embed_code,
    embed_text,
    extract_code,
    extract_text,
    strip_invisible,
)
from aegismark.crypto import create_payload, verify_payload
from aegismark.crypto.payload import Secret, secret_bytes
from aegismark.ecc import WatermarkCodec
from aegismark.image import DEFAULT_ROTATION_ANGLES, BlindWatermarker, TamperGuard
from aegismark.io_utils import atomic_write, save_png
from aegismark.vector import embed_svg, extract_svg

BENCHMARK_KEY = "aegismark-public-benchmark-key-v1"
BENCHMARK_EPOCH = 1_700_000_000


def _vector_cases(output: Path, secret: Secret, owner: str) -> list[dict[str, Any]]:
    points = " ".join(f"{i % 32},{(i * 7) % 32}" for i in range(100))
    source = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        f'<polygon points="{points}" fill="none" stroke="black"/></svg>'
    )
    metadata = embed_svg(source, secret, owner, "svg-demo", BENCHMARK_EPOCH)
    structural = embed_svg(
        source, secret, owner, "svg-demo", BENCHMARK_EPOCH, structural=True
    )
    root = ET.fromstring(structural)
    for child in list(root):
        if child.tag.endswith("}metadata"):
            root.remove(child)
    stripped = ET.tostring(root, encoding="unicode")
    ET.indent(root)
    reformatted = ET.tostring(root, encoding="unicode")
    for name, content in (
        ("vector_source.svg", source),
        ("vector_marked.svg", structural),
        ("vector_stripped.svg", stripped),
    ):
        atomic_write(output / name, content.encode("utf-8"))
    rows = []
    for attack, content, key, expected in (
        ("metadata_identity", metadata, secret, True),
        ("structural_identity", structural, secret, True),
        ("metadata_stripped", stripped, secret, True),
        ("xml_reformatted_stripped", reformatted, secret, True),
        ("wrong_key", structural, secret_bytes(secret) + b"/wrong", False),
    ):
        result = extract_svg(content, key)
        rows.append(
            {
                "attack": attack,
                "expected_recovery": expected,
                "recovery_success": result.detected,
                **result.to_dict(),
            }
        )
    return rows


def _finite(value: float) -> float | None:
    return value if math.isfinite(value) else None


def _source_cases(
    output: Path,
    secret: Secret = BENCHMARK_KEY,
    owner: str = "SEU-CyberSec",
) -> list[dict[str, Any]]:
    small = (
        '"""Original controlled demo: no imports or side effects."""\n'
        "def classify(value: int) -> str:\n"
        '    return "positive" if value > 0 else "nonpositive"\n\n'
        "RESULT = [classify(x) for x in [-2, 0, 3]]\n"
    )
    large = (
        "LABELS = [\n" + "\n".join(f"    'item-{i:03d}'," for i in range(400)) + "\n]\n"
    )
    markdown = "\n\n".join(
        f"## Provenance section {i}\n"
        "Authenticated frames identify a publisher and asset. "
        "Error correction helps recover the identifier after incidental editing. "
        "The visible document remains readable. Keep the verification key private."
        for i in range(9)
    )
    marked_small = embed_code(small, secret, owner, "small-demo", BENCHMARK_EPOCH)
    marked_large = embed_code(large, secret, owner, "large-demo", BENCHMARK_EPOCH)
    marked_text = embed_text(markdown, secret, owner, "text-demo", BENCHMARK_EPOCH)
    for name, content in [
        ("demo_source.py", small),
        ("demo_marked.py", marked_small),
        ("literal_catalog_source.py", large),
        ("literal_catalog_marked.py", marked_large),
        ("document.md", markdown),
        ("document_marked.md", marked_text),
    ]:
        atomic_write(output / name, content.encode("utf-8"))

    def strip_comments(code: str) -> str:
        return "\n".join(
            line for line in code.splitlines() if not line.lstrip().startswith("#")
        )

    source_inputs = [
        ("code_small", "identity", marked_small, small, True),
        (
            "code_small",
            "whitespace_trailing",
            "\n".join(line + "  " for line in marked_small.splitlines()),
            small,
            True,
        ),
        ("code_small", "comments_removed", strip_comments(marked_small), small, False),
        (
            "code_400_literals",
            "comments_removed",
            strip_comments(marked_large),
            large,
            True,
        ),
    ]
    rows: list[dict[str, Any]] = []
    for modality, attack, content, original, expected in source_inputs:
        result = extract_code(content, secret)
        before = ast.dump(ast.parse(original), include_attributes=False)
        after = ast.dump(ast.parse(content), include_attributes=False)
        rows.append(
            {
                "modality": modality,
                "attack": attack,
                "recovery_success": result.detected,
                "expected_recovery": expected,
                "ast_equal": before == after,
                "ast_sha256_before": hashlib.sha256(before.encode("utf-8")).hexdigest(),
                "ast_sha256_after": hashlib.sha256(after.encode("utf-8")).hexdigest(),
                **result.to_dict(),
            }
        )
    paragraphs = re.split(r"\n\s*\n", marked_text)
    for attack, content, expected in [
        ("identity", marked_text, True),
        ("tail_truncate30", truncate_text(marked_text), True),
        (
            "paragraph_delete_3_of_9",
            "\n\n".join(p for i, p in enumerate(paragraphs) if i not in {0, 3, 7}),
            True,
        ),
        ("unicode_sanitization", strip_invisible(marked_text), False),
    ]:
        result = extract_text(content, secret)
        rows.append(
            {
                "modality": "text",
                "attack": attack,
                "recovery_success": result.detected,
                "expected_recovery": expected,
                **result.to_dict(),
            }
        )
    return rows


def _tamper_case(
    image: Image.Image,
    output: Path,
    secret: Secret = BENCHMARK_KEY,
) -> dict[str, Any]:
    guard = TamperGuard(secret)
    protected = guard.protect(image)
    array = np.asarray(protected).copy()
    # Snap the splice to balanced block boundaries for an exact localization test.
    n = max(1, image.width // 32)
    boundaries = np.linspace(0, image.width, n + 1, dtype=int)
    low, high = boundaries[n // 3], boundaries[min(n, n // 3 + max(1, n // 4))]
    array[low:high, low:high] = [224, 42, 64]
    tampered = Image.fromarray(array)
    result = guard.detect(tampered)
    expected = np.zeros(array.shape[:2], dtype=bool)
    expected[low:high, low:high] = True
    intersection = int(np.sum(expected & result.mask))
    union = int(np.sum(expected | result.mask))
    for name, content in [
        ("protected.png", protected),
        ("tampered.png", tampered),
        ("heatmap.png", result.heatmap(tampered)),
        ("tamper_mask.png", Image.fromarray(result.mask.astype(np.uint8) * 255)),
    ]:
        save_png(output / name, content)
    return {
        **result.to_dict(),
        "mask_iou": intersection / union if union else 1.0,
        "false_positive_pixels": int(np.sum(result.mask & ~expected)),
        "clean_invalid_blocks": guard.detect(protected).invalid_blocks,
        "protection_psnr_db": psnr(image, protected),
    }


def _format(value: float | None, digits: int = 4) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def render_report(report: dict[str, Any]) -> str:
    """Build a publication-ready table with explicit protocol and limitations."""
    config = report["config"]
    summary = report["summary"]
    lines = [
        "# AegisMark — Reproducible Multimodal Benchmark",
        "",
        f"Generated: {report['generated_utc']}. AegisMark {__version__}.",
        "",
        "## Protocol",
        "",
        f"Three original procedural fixtures, {config['size']}×{config['size']} RGB; "
        f"seed {config['seed']}, Haar-LL / 8×8 DCT, QIM spacing {config['strength']}, "
        "96 pilot bits, extended Hamming(8,4), adaptive odd repetition up to 11.",
        "",
        "The fixed payload epoch is in `aegismark/benchmark/runner.py`; "
        f"the key profile is {config['key_profile']}. "
        "No original pixels, image metadata, or reference-size hint are "
        "given to extraction. "
        "Center cropping removes approximately 10% or 20% of area; edge cropping"
        " removes 10% of width. "
        "A bounded center/edge canvas search performs registration and "
        "all planned pilot tests "
        "receive Bonferroni correction. JPEG uses Pillow quality and "
        "explicit 4:2:0 subsampling.",
        "Rotation cases (+2°, −2°, +5°) record ordinary extraction first, then "
        "a fixed bounded rotation search without the true-angle hint. The same "
        f"candidate list {config['rotation_angles']} is used for every rotation. "
        "BER/coverage refer to recovered registration, with baseline metrics "
        "and angle errors retained in JSON/CSV. Blur radii are 0.8/1.2 pixels; "
        "seeded salt-and-pepper noise replaces 0.5%/1.0% of distinct pixels.",
        "",
        "Embedding PSNR compares source with marked RGB; attacked "
        "PSNR/SSIM compare the marked "
        "image with the transformed image only when dimensions agree. "
        "SSIM uses luminance, an "
        "11×11 Gaussian window, σ=1.5, population variance and the valid interior. "
        "BER is measured on raw extracted coded bits before "
        "repetition/SEC-DED, excluding "
        "geometric erasures; coverage reports the observed fraction. "
        "Bipolar NC = 1 − 2 BER. "
        "Recovery requires a verified MAC, the expected identifiers and "
        "corrected pilot p < 10⁻⁶.",
        "",
        "## Embedding quality",
        "",
        "| Fixture | PSNR (dB) | SSIM | Repetition | Payload bytes |",
        "|:--|--:|--:|--:|--:|",
    ]
    for sample in report["samples"]:
        lines.append(
            f"| {sample['name']} | {sample['embedding_psnr_db']:.3f} | "
            f"{sample['embedding_ssim']:.5f} | {sample['repetition']} | 21 |"
        )
    lines += [
        "",
        "## Image robustness",
        "",
        "| Fixture | Transformation | Raw BER | NC | Coverage | Recovery "
        "| Corrected p | Attack PSNR | Attack SSIM |",
        "|:--|:--|--:|--:|--:|:--:|--:|--:|--:|",
    ]
    for row in report["image_results"]:
        attack_psnr_text = (
            "∞" if row["attack_psnr_infinite"] else _format(row["attack_psnr_db"], 2)
        )
        lines.append(
            f"| {row['sample']} | {row['attack']} | "
            f"{_format(row['ber'])} | {_format(row['nc'])} | "
            f"{row['coverage']:.3f} | {'yes' if row['recovery_success'] else 'no'} | "
            f"{row['p_value']:.3e} | "
            f"{attack_psnr_text} | "
            f"{_format(row['attack_ssim'])} |"
        )
    lines += [
        "",
        f"Image recovery: **{summary['image_recovered']}/{summary['image_cases']}**. "
        f"Minimum embedding PSNR: **{summary['minimum_embedding_psnr_db']:.3f} dB**.",
        f"Rotation-aware recovery: **{summary['rotation_recovered']}/"
        f"{summary['rotation_cases']}**; ordinary extraction on those rotations: "
        f"**{summary['rotation_baseline_recovered']}/{summary['rotation_cases']}**.",
        "",
        "## SVG provenance",
        "",
        "| Transformation | Recovery | Expected | Channel | Artwork matches |",
        "|:--|:--:|:--:|:--|:--:|",
    ]
    for row in report["vector_results"]:
        lines.append(
            f"| {row['attack']} | {row['recovery_success']} | "
            f"{row['expected_recovery']} | {row['channel']} | "
            f"{row['content_matches']} |"
        )
    lines += [
        "",
        "Structural SVG recovery authenticates compact identifiers; absent metadata "
        "means artwork integrity is unknown. Coordinate optimization/rounding can "
        "erase this optional channel. These are separate from image measurements.",
        "",
        "## Python and Markdown",
        "",
        "| Carrier | Transformation | Recovery | Expected | Channel | AST equal |",
        "|:--|:--|:--:|:--:|:--|:--:|",
    ]
    for row in report["source_results"]:
        lines.append(
            f"| {row['modality']} | {row['attack']} | {row['recovery_success']} | "
            f"{row['expected_recovery']} | {row['channel']} | "
            f"{row.get('ast_equal', 'n/a')} |"
        )
    lines += [
        "",
        "## WAV audio and multimodal bundles",
        "",
        "Audio uses non-musical seeded PCM noise. SNR measures signal error, "
        "not perceptual inaudibility. Provenance survival and exact PCM "
        "integrity are independent checks.",
        "",
        "| Authentication | Transformation | Recovered | Exact PCM | SNR dB |",
        "|:--|:--|:--:|:--:|--:|",
    ]
    for row in report.get("audio_results", []):
        lines.append(
            f"| {row['algorithm']} | {row['attack']} | {row['recovery_success']} | "
            f"{row['content_matches']} | {row['snr_db']:.2f} |"
        )
    lines += [
        "",
        "| Authentication | Bundle change | Passed | Expected | Assets |",
        "|:--|:--|:--:|:--:|--:|",
    ]
    for row in report.get("bundle_results", []):
        lines.append(
            f"| {row['algorithm']} | {row['change']} | "
            f"{row['verification_passed']} | {row['expected_verification']} | "
            f"{row['total_files']} |"
        )
    lines += [
        "",
        "## Office packages and directory auditing",
        "",
        "Office checks bind uncompressed package members and preserve document XML. "
        "ZIP metadata and compression are outside the binding. Expected rejections "
        "remain visible below.",
        "",
        "| Format | Authentication | Change | Passed | Expected | Parts preserved |",
        "|:--|:--|:--|:--:|:--:|:--:|",
    ]
    for row in report.get("office_results", []):
        lines.append(
            f"| {row['format']} | {row['algorithm']} | {row['change']} | "
            f"{row['verification_passed']} | {row['expected_verification']} | "
            f"{row['document_parts_preserved']} |"
        )
    lines += [
        "",
        "| Directory change | Verified | Tampered | Unsigned | Exit | Expected |",
        "|:--|--:|--:|--:|--:|--:|",
    ]
    for row in report.get("audit_results", []):
        lines.append(
            f"| {row['change']} | {row['verified']} | {row['tampered']} | "
            f"{row['unsigned']} | {row['exit_code']} | {row['expected_exit_code']} |"
        )
    lines += [
        "",
        "Each audit row retains its verification scope. Identity-only watermark "
        "evidence does not establish exact content integrity. Full per-file "
        "evidence and serial/parallel equivalence are recorded in benchmark.json.",
    ]
    lines += [
        "",
        "## Trust policy and checkpointed transparency",
        "",
        "Live acceptance and expected rejections. A retained authenticated checkpoint "
        "anchors a prefix; an unanchored chain cannot detect complete-tail deletion.",
        "",
        "| Case | Passed | Expected | Trust state |",
        "|:--|:--:|:--:|:--|",
    ]
    for row in report.get("trust_results", []):
        lines.append(
            f"| {row['case']} | {row['verification_passed']} | "
            f"{row['expected_verification']} | {row.get('trust_state', 'n/a')} |"
        )
    tamper = report["tamper"]
    lines += [
        "",
        "## Tamper localization",
        "",
        f"Block mask IoU: **{tamper['mask_iou']:.4f}**; false-positive pixels: "
        f"**{tamper['false_positive_pixels']}**; clean invalid blocks: "
        f"**{tamper['clean_invalid_blocks']}**; protected-image PSNR: "
        f"**{tamper['protection_psnr_db']:.2f} dB**. "
        "The aligned block-splice example is saved with its pixel mask "
        "and red overlay.",
        "",
        "## Controls and interpretation",
        "",
        f"Authenticated positives among unmarked/wrong-key controls: "
        f"**{summary['control_false_positives']}/{summary['control_cases']}**. "
        "This small control set does not empirically establish a 10⁻⁶ "
        "population false-positive rate. "
        "The exact binomial tail assumes independent fair pilot bits; its"
        " p-value is statistical "
        "evidence, not a probability that authorship is true. "
        "Authentication is a separate HMAC check.",
        "",
        "These are synthetic engineering fixtures, not a representative "
        "natural-image corpus. "
        "The measured successes do not establish robustness to arbitrary rotation, "
        "arbitrary crop offsets, "
        "geometric resampling, or deliberate watermark removal. Crop "
        "registration recognizes "
        "nearby standard canvases; arbitrary original dimensions may "
        "require a size hint. "
        "Small/flat/clipped images can have less redundancy or fail embedding. "
        "The source header can be stripped; only sufficiently large "
        "literal channels survive. "
        "Unicode sanitization removes text provenance. TamperGuard needs "
        "lossless storage and "
        "can miss edits preserving its coarse features. It is independent"
        " of the robust image channel.",
        "",
        "## Reproduction",
        "",
        "```powershell",
        "python -m pip install -e '.[dev]'",
        "python -m pip install -r requirements-benchmark.txt",
        "aegismark benchmark --output-dir examples/benchmark_results "
        f"--size {config['size']} "
        f"--seed {config['seed']} --strength {config['strength']}",
        "python -m pytest -q",
        "```",
        "",
        "Environment: "
        + "; ".join(f"{key}={value}" for key, value in report["environment"].items())
        + ".",
        "",
        "Artifact integrity (SHA-256 of source pixel bytes) and full "
        "detection evidence are in "
        "`benchmark.json`; `benchmark.csv` provides machine-readable "
        "per-image metrics.",
        "",
    ]
    return "\n".join(lines)


def render_verified_metrics(report: dict[str, Any], language: str = "en") -> str:
    """Render README metrics directly from a completed benchmark record."""
    summary = report["summary"]
    samples = report["samples"]
    psnrs = [row["embedding_psnr_db"] for row in samples]
    ssims = [row["embedding_ssim"] for row in samples]
    rows = report["image_results"]
    ber = max(row["ber"] for row in rows if row["ber"] is not None) * 100
    nc = min(row["nc"] for row in rows if row["nc"] is not None)
    p = max(row["p_value"] for row in rows if row["recovery_success"])
    quality = (
        f"PSNR **{min(psnrs):.2f}–{max(psnrs):.2f} dB**; "
        f"SSIM **{min(ssims):.4f}–{max(ssims):.4f}**."
    )
    recovery = f"**{summary['image_recovered']}/{summary['image_cases']}**"
    controls = f"**{summary['control_false_positives']}/{summary['control_cases']}**"
    source = f"**{summary['source_expectations_met']}/{summary['source_cases']}**"
    tamper = report["tamper"]
    if language == "zh":
        lines = [
            f"- 图像载荷恢复：{recovery}（{len(samples)} 幅图 × "
            f"{len(rows) // len(samples)} 种变换）。",
            f"- 嵌入质量：{quality}",
            f"- 最大原始 BER：**{ber:.2f}%**；最小 NC：**{nc:.4f}**；"
            f"成功恢复案例的最大校正导频 p 值：**{p:.3e}**（阈值 p < 10⁻⁶）。",
            f"- 对齐块拼接定位 IoU：**{tamper['mask_iou']:.2f}**；"
            f"误报像素：**{tamper['false_positive_pixels']}**。",
            f"- 负对照认证阳性：{controls}；代码/文本预期符合：{source}，"
            "含两个预期证据丢失案例。",
        ]
    elif language == "en":
        lines = [
            f"- Image payload recovery: {recovery} ({len(samples)} fixtures × "
            f"{len(rows) // len(samples)} transformations).",
            f"- Embedding quality: {quality}",
            f"- Maximum raw BER: **{ber:.2f}%**; minimum NC: **{nc:.4f}**; "
            f"maximum corrected pilot p among recovered cases: **{p:.3e}** "
            "(threshold p < 10⁻⁶).",
            f"- Aligned block-splice mask IoU: **{tamper['mask_iou']:.2f}**; "
            f"false-positive pixels: **{tamper['false_positive_pixels']}**.",
            f"- Authenticated control positives: {controls}; "
            f"code/text expectations met: {source}, including two expected "
            "evidence-loss cases.",
        ]
    else:
        raise ValueError("language must be en or zh")
    return "\n".join(lines)


def run_benchmark(
    output_dir: str | Path,
    size: int = 512,
    seed: int = 2027,
    strength: float = 28,
    *,
    secret: Secret = BENCHMARK_KEY,
    owner: str = "SEU-CyberSec",
) -> dict[str, Any]:
    """Run the complete matrix and atomically write every report artifact."""
    import csv
    import io

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    fixtures = output / "fixtures"
    fixtures.mkdir(exist_ok=True)
    marker = BlindWatermarker(secret, strength)
    samples = make_samples(size, seed)
    sample_rows: list[dict[str, Any]] = []
    image_rows: list[dict[str, Any]] = []
    controls: list[dict[str, Any]] = []
    for name, image in samples.items():
        marked = marker.embed(image, owner, name, BENCHMARK_EPOCH)
        expected_payload = create_payload(secret, owner, name, BENCHMARK_EPOCH)
        expected_provenance = verify_payload(expected_payload, secret)
        save_png(fixtures / f"{name}_source.png", image)
        save_png(fixtures / f"{name}_marked.png", marked)
        sample_rows.append(
            {
                "name": name,
                "embedding_psnr_db": psnr(image, marked),
                "embedding_ssim": ssim(image, marked),
                "source_sha256": hashlib.sha256(image.tobytes()).hexdigest(),
                **marker.capacity(image.size),
            }
        )
        for attack in image_attacks():
            attacked = attack.transform(marked)
            start = time.perf_counter()
            baseline = marker.extract(attacked)
            result = (
                marker.extract(attacked, allow_rotation=True)
                if attack.rotation_degrees is not None
                else baseline
            )
            elapsed = time.perf_counter() - start
            expected = WatermarkCodec(result.repetition).encode(expected_payload)
            ber, nc, coverage = bit_metrics(
                expected, result.raw_bits, result.raw_weights > 0
            )
            base_ber, base_nc, base_coverage = bit_metrics(
                WatermarkCodec(baseline.repetition).encode(expected_payload),
                baseline.raw_bits,
                baseline.raw_weights > 0,
            )
            angle_match = re.fullmatch(
                r"angle_([+-][\d.]+)deg", result.recovered_transform
            )
            recovered_angle = (
                float(angle_match.group(1)) if angle_match and result.detected else None
            )
            same_size = marked.size == attacked.size
            attack_psnr = psnr(marked, attacked) if same_size else None
            image_rows.append(
                {
                    "sample": name,
                    "attack": attack.name,
                    "rotation_degrees": attack.rotation_degrees,
                    "rotation_aware": attack.rotation_degrees is not None,
                    "rotation_error_degrees": abs(
                        recovered_angle - attack.rotation_degrees
                    )
                    if recovered_angle is not None
                    and attack.rotation_degrees is not None
                    else None,
                    "baseline_recovery_success": baseline.detected
                    and baseline.provenance == expected_provenance,
                    "baseline_ber": base_ber,
                    "baseline_nc": base_nc,
                    "baseline_coverage": base_coverage,
                    "baseline_p_value": baseline.p_value,
                    "ber": ber,
                    "nc": nc,
                    "coverage": coverage,
                    "recovery_success": result.detected
                    and result.provenance == expected_provenance,
                    "attack_psnr_db": _finite(attack_psnr)
                    if attack_psnr is not None
                    else None,
                    "attack_psnr_infinite": attack_psnr is not None
                    and math.isinf(attack_psnr),
                    "attack_ssim": ssim(marked, attacked) if same_size else None,
                    "extraction_ms": elapsed * 1000,
                    **result.to_dict(),
                }
            )
        for kind, control in [
            ("unmarked", marker.extract(image)),
            (
                "wrong_key",
                BlindWatermarker(
                    secret_bytes(secret) + b"/wrong-key-control", strength
                ).extract(marked),
            ),
        ]:
            controls.append({"sample": name, "control": kind, **control.to_dict()})
    source_rows = _source_cases(fixtures, secret, owner)
    vector_rows = _vector_cases(fixtures, secret, owner)
    tamper = _tamper_case(samples["harbor"], fixtures, secret)
    summary = {
        "image_cases": len(image_rows),
        "image_recovered": sum(row["recovery_success"] for row in image_rows),
        "rotation_cases": sum(row["rotation_aware"] for row in image_rows),
        "rotation_recovered": sum(
            row["rotation_aware"] and row["recovery_success"] for row in image_rows
        ),
        "rotation_baseline_recovered": sum(
            row["rotation_aware"] and row["baseline_recovery_success"]
            for row in image_rows
        ),
        "vector_cases": len(vector_rows),
        "vector_expectations_met": sum(
            row["recovery_success"] == row["expected_recovery"] for row in vector_rows
        ),
        "minimum_embedding_psnr_db": min(
            row["embedding_psnr_db"] for row in sample_rows
        ),
        "mean_embedding_psnr_db": float(
            np.mean([row["embedding_psnr_db"] for row in sample_rows])
        ),
        "source_expectations_met": sum(
            row["recovery_success"] == row["expected_recovery"] for row in source_rows
        ),
        "source_cases": len(source_rows),
        "control_false_positives": sum(row["authenticated"] for row in controls),
        "control_cases": len(controls),
        "tamper_mask_iou": tamper["mask_iou"],
    }
    report: dict[str, Any] = {
        "schema_version": 2,
        "package_version": __version__,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "os": platform.system(),
            "numpy": np.__version__,
            "scipy": scipy.__version__,
            "pillow": PIL.__version__,
        },
        "config": {
            "size": size,
            "seed": seed,
            "strength": strength,
            "key_profile": "PUBLIC_DEMO_ONLY"
            if secret == BENCHMARK_KEY
            else "CALLER_SUPPLIED",
            "owner": owner,
            "rotation_angles": list(DEFAULT_ROTATION_ANGLES),
            "noise_seed": 2027,
        },
        "summary": summary,
        "samples": sample_rows,
        "image_results": image_rows,
        "source_results": source_rows,
        "vector_results": vector_rows,
        "controls": controls,
        "tamper": tamper,
    }
    report.update(measure_multimodal(output, secret, owner))
    report.update(measure_documents(output, secret, owner))
    report.update(measure_trust(output, owner))
    summary.update(
        audio_cases=len(report["audio_results"]),
        audio_expectations_met=sum(
            row["recovery_success"] == row["expected_recovery"]
            for row in report["audio_results"]
        ),
        bundle_cases=len(report["bundle_results"]),
        bundle_expectations_met=sum(
            row["verification_passed"] == row["expected_verification"]
            for row in report["bundle_results"]
        ),
        pdf_cases=len(report["pdf_results"]),
        pdf_expectations_met=sum(
            row["verification_passed"] == row["expected_verification"]
            for row in report["pdf_results"]
        ),
        inspect_cases=len(report["inspect_results"]),
        inspect_verified=sum(
            row["verification_passed"] for row in report["inspect_results"]
        ),
        jsonld_receipts_preserved=sum(
            row["jsonld_receipt_preserved"] and row["jsonld_trust_preserved"]
            for row in report["inspect_results"]
        ),
        office_cases=len(report["office_results"]),
        office_expectations_met=sum(
            row["verification_passed"] == row["expected_verification"]
            for row in report["office_results"]
        ),
        audit_cases=len(report["audit_results"]),
        audit_expectations_met=sum(
            row["exit_code"] == row["expected_exit_code"]
            and row["serial_parallel_identical"]
            for row in report["audit_results"]
        ),
        trust_cases=len(report["trust_results"]),
        trust_expectations_met=sum(
            row["verification_passed"] == row["expected_verification"]
            for row in report["trust_results"]
        ),
    )
    atomic_write(
        output / "benchmark.json",
        (json.dumps(report, indent=2, allow_nan=False) + "\n").encode("utf-8"),
    )
    markdown_report = render_report(report)
    atomic_write(output / "benchmark_report.md", markdown_report.encode("utf-8"))
    csv_stream = io.StringIO(newline="")
    fields = [
        "sample",
        "attack",
        "ber",
        "nc",
        "coverage",
        "recovery_success",
        "p_value",
        "attack_psnr_db",
        "attack_ssim",
        "extraction_ms",
        "rotation_degrees",
        "rotation_aware",
        "recovered_transform",
        "rotation_error_degrees",
        "baseline_recovery_success",
        "baseline_ber",
        "baseline_nc",
        "baseline_coverage",
        "baseline_p_value",
    ]
    writer = csv.DictWriter(
        csv_stream, fieldnames=fields, extrasaction="ignore", lineterminator="\n"
    )
    writer.writeheader()
    writer.writerows(image_rows)
    atomic_write(output / "benchmark.csv", csv_stream.getvalue().encode("utf-8"))
    return report
