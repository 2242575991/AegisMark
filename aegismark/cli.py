"""JSON-speaking command line interface with stable exit status semantics."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from aegismark import __version__
from aegismark.code import (
    code_capacity,
    embed_code,
    embed_text,
    extract_code,
    extract_text,
)
from aegismark.crypto.payload import Secret
from aegismark.errors import AegisMarkError
from aegismark.image import (
    DEFAULT_ROTATION_ANGLES,
    MEDIA_MANIFEST_NAME,
    BlindWatermarker,
    TamperGuard,
)
from aegismark.io_utils import atomic_write, save_png


def _optional_secret(args: argparse.Namespace) -> Secret | None:
    if args.secret_file is not None:
        value = Path(args.secret_file).read_bytes().rstrip(b"\r\n")
    elif args.secret is not None:
        value = args.secret.encode("utf-8")
    else:
        value = os.environ.get("AEGISMARK_SECRET", "").encode("utf-8")
    return value or None


def _secret(args: argparse.Namespace) -> Secret:
    value = _optional_secret(args)
    if value is None:
        raise ValueError("provide --secret, --secret-file or AEGISMARK_SECRET")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegismark",
        description="Authenticated image, Python and Markdown provenance",
    )
    parser.add_argument(
        "--version", action="version", version=f"AegisMark {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    names = [
        "image-embed",
        "image-extract",
        "tamper-protect",
        "tamper-detect",
        "code-embed",
        "code-extract",
        "text-embed",
        "text-extract",
    ]
    for name in names:
        sub = commands.add_parser(name)
        sub.add_argument("--input", required=True, type=Path)
        keys = sub.add_mutually_exclusive_group()
        keys.add_argument("--secret", help="demo use; prefer env var or --secret-file")
        keys.add_argument("--secret-file", type=Path, help="binary/UTF-8 key file")
        if name.endswith("embed") or name == "tamper-protect":
            sub.add_argument("--output", required=True, type=Path)
        if name.endswith("embed"):
            sub.add_argument("--owner", required=True)
            sub.add_argument("--asset-id")
            sub.add_argument("--timestamp", type=int)
        if name in {"image-embed", "image-extract"}:
            sub.add_argument("--strength", type=float, default=28)
        if name == "image-extract":
            sub.add_argument("--no-crop-search", action="store_true")
            sub.add_argument(
                "--reference-size", type=int, nargs=2, metavar=("WIDTH", "HEIGHT")
            )
            sub.add_argument(
                "--allow-rotation",
                action="store_true",
                help="search orthogonal orientations, horizontal flip and small angles",
            )
            sub.add_argument(
                "--rotation-angles",
                type=float,
                nargs="+",
                metavar="DEG",
                help="custom small-angle candidates in degrees",
            )
        if name.startswith("tamper-"):
            sub.add_argument("--block-size", type=int, default=32)
            sub.add_argument("--tolerance", type=int, default=1)
        if name == "tamper-detect":
            sub.add_argument("--heatmap", type=Path)
            sub.add_argument("--mask", type=Path)
    for name in ("image-batch-embed", "image-batch-verify"):
        sub = commands.add_parser(name, help="batch media directory provenance")
        sub.add_argument("--input-dir", required=True, type=Path)
        keys = sub.add_mutually_exclusive_group()
        keys.add_argument("--secret", help="demo use; prefer env var or --secret-file")
        keys.add_argument("--secret-file", type=Path)
        sub.add_argument("--manifest", type=Path)
        sub.add_argument("--exclude", action="append", default=[], metavar="GLOB")
        if name == "image-batch-embed":
            sub.add_argument("--output-dir", required=True, type=Path)
            sub.add_argument("--owner", required=True)
            sub.add_argument("--asset-prefix", default="")
            sub.add_argument("--strength", type=float, default=28)
            sub.add_argument("--signing-key", type=Path)
        else:
            sub.add_argument("--public-key", type=Path)
            sub.add_argument("--strength", type=float, default=None)
            sub.add_argument(
                "--allow-rotation",
                action="store_true",
                help="recover rotated or flipped media assets during verification",
            )
            sub.add_argument(
                "--rotation-angles",
                type=float,
                nargs="+",
                metavar="DEG",
            )
    for name in ("repo-embed", "repo-verify"):
        sub = commands.add_parser(name, help="batch repository provenance")
        sub.add_argument("--input-dir", required=True, type=Path)
        keys = sub.add_mutually_exclusive_group()
        keys.add_argument("--secret", help="demo use; prefer env var or --secret-file")
        keys.add_argument("--secret-file", type=Path)
        sub.add_argument("--manifest", type=Path)
        sub.add_argument("--exclude", action="append", default=[], metavar="GLOB")
        if name == "repo-embed":
            sub.add_argument("--output-dir", required=True, type=Path)
            sub.add_argument("--owner", required=True)
            sub.add_argument("--asset-prefix", default="")
            sub.add_argument("--signing-key", type=Path)
        else:
            sub.add_argument("--public-key", type=Path)
    dashboard = commands.add_parser(
        "html-report", help="generate an offline visual audit"
    )
    dashboard.add_argument("--output", required=True, type=Path)
    keys = dashboard.add_mutually_exclusive_group()
    keys.add_argument("--secret", help="demo use; prefer env var or --secret-file")
    keys.add_argument("--secret-file", type=Path)
    dashboard.add_argument("--owner", default="SEU-CyberSec")
    dashboard.add_argument("--strength", type=float, default=28)
    benchmark = commands.add_parser(
        "benchmark", help="run original deterministic fixtures"
    )
    benchmark.add_argument(
        "--output-dir", type=Path, default=Path("examples/benchmark_results")
    )
    benchmark.add_argument("--size", type=int, default=512)
    benchmark.add_argument("--seed", type=int, default=2027)
    benchmark.add_argument("--strength", type=float, default=28)
    benchmark.add_argument(
        "--report", type=Path, help="also write a standalone Markdown report"
    )
    keygen = commands.add_parser("keygen", help="generate an Ed25519 PEM key pair")
    keygen.add_argument("--private-key", type=Path, required=True)
    keygen.add_argument("--public-key", type=Path, required=True)
    for name in ("receipt-sign", "receipt-verify"):
        sub = commands.add_parser(name, help="detached public-key provenance receipts")
        sub.add_argument("--input", required=True, type=Path)
        keys = sub.add_mutually_exclusive_group()
        keys.add_argument("--secret")
        keys.add_argument("--secret-file", type=Path)
        sub.add_argument("--strength", type=float, default=28)
        if name == "receipt-sign":
            sub.add_argument("--signing-key", type=Path, required=True)
            sub.add_argument("--owner", required=True)
            sub.add_argument("--output", type=Path, required=True)
        else:
            sub.add_argument("--public-key", type=Path)
            sub.add_argument("--receipt", type=Path, required=True)
    studio = commands.add_parser("studio", help="open the local bilingual Web Studio")
    studio.add_argument("--host", default="127.0.0.1")
    studio.add_argument("--port", type=int, default=8765)
    studio.add_argument("--open-browser", action="store_true")
    return parser


def _run(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    command = args.command
    if command == "studio":
        from aegismark.web.studio import serve_studio

        serve_studio(args.host, args.port, args.open_browser)
        return {"status": "stopped"}, 0
    if command == "benchmark":
        from aegismark.benchmark.runner import run_benchmark

        report = run_benchmark(args.output_dir, args.size, args.seed, args.strength)
        if args.report:
            from aegismark.benchmark.runner import render_report

            atomic_write(args.report, render_report(report).encode("utf-8"))
        return {"output_dir": str(args.output_dir), "summary": report["summary"]}, 0
    if command == "keygen":
        from aegismark.crypto.asymmetric import generate_ed25519_keypair

        if args.private_key.resolve() == args.public_key.resolve():
            raise ValueError("private and public key destinations must differ")
        if args.private_key.exists() or args.public_key.exists():
            raise ValueError(
                "key destination already exists; keys are never overwritten"
            )
        private, public, key_id = generate_ed25519_keypair()
        atomic_write(args.private_key, private)
        atomic_write(args.public_key, public)
        return {
            "key_id": key_id,
            "private_key": str(args.private_key),
            "public_key": str(args.public_key),
        }, 0
    if command.startswith("receipt-"):
        from aegismark.crypto.asymmetric import (
            sign_artifact_receipt,
            verify_artifact_receipt,
        )

        if command == "receipt-sign":
            if args.output.resolve() in {
                args.input.resolve(),
                args.signing_key.resolve(),
            }:
                raise ValueError("receipt output must not overwrite artifact or key")
            receipt = sign_artifact_receipt(
                args.input,
                _secret(args),
                args.signing_key.read_bytes(),
                args.owner,
                args.strength,
            )
            atomic_write(
                args.output,
                (json.dumps(receipt, ensure_ascii=False, indent=2) + "\n").encode(
                    "utf-8"
                ),
            )
            return {"output": str(args.output), **receipt}, 0
        receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
        if not isinstance(receipt, dict):
            raise ValueError("receipt must be a JSON object")
        receipt_result = verify_artifact_receipt(
            args.input,
            receipt,
            args.public_key.read_bytes() if args.public_key else None,
            _optional_secret(args),
            args.strength,
        )
        return receipt_result, 0 if receipt_result["verification_passed"] else 1
    if command == "image-batch-verify":
        from aegismark.image.batch_media import verify_media_directory

        angles = (
            tuple(args.rotation_angles)
            if args.rotation_angles is not None
            else DEFAULT_ROTATION_ANGLES
        )
        report = verify_media_directory(
            args.input_dir,
            _optional_secret(args),
            args.manifest,
            args.exclude,
            args.public_key.read_bytes() if args.public_key else None,
            strength=args.strength,
            allow_rotation=args.allow_rotation,
            rotation_angles=angles,
        )
        return report, 0 if report["verification_passed"] else 1
    if command == "repo-verify":
        from aegismark.code.repo_scanner import verify_repository

        report = verify_repository(
            args.input_dir,
            _optional_secret(args),
            args.manifest,
            args.exclude,
            args.public_key.read_bytes() if args.public_key else None,
        )
        return report, 0 if report["verification_passed"] else 1
    secret = _secret(args)
    if command == "html-report":
        from aegismark.report import generate_html_report

        return generate_html_report(args.output, secret, args.owner, args.strength), 0
    if command == "image-batch-embed":
        from aegismark.image.batch_media import embed_media_directory

        manifest = embed_media_directory(
            args.input_dir,
            args.output_dir,
            secret,
            args.owner,
            strength=args.strength,
            asset_prefix=args.asset_prefix,
            manifest_path=args.manifest,
            exclude=args.exclude,
            signing_key=args.signing_key.read_bytes() if args.signing_key else None,
        )
        embedded_rows = [
            row for row in manifest["files"] if row["status"] == "embedded"
        ]
        psnrs = [row["psnr_db"] for row in embedded_rows if row["psnr_db"] is not None]
        ssims = [row["ssim"] for row in embedded_rows if row["ssim"] is not None]
        return {
            "output_dir": str(args.output_dir),
            "manifest": str(args.manifest or args.output_dir / MEDIA_MANIFEST_NAME),
            "total_files": len(manifest["files"]),
            "embedded_files": len(embedded_rows),
            "skipped_files": sum(
                row["status"] == "skipped_small" for row in manifest["files"]
            ),
            "signed": "ed25519_attestation" in manifest,
            "minimum_psnr_db": min(psnrs) if psnrs else None,
            "mean_ssim": sum(ssims) / len(ssims) if ssims else None,
        }, 0
    if command.startswith("repo-"):
        from aegismark.code.repo_scanner import embed_repository, verify_repository

        if command == "repo-embed":
            manifest = embed_repository(
                args.input_dir,
                args.output_dir,
                secret,
                args.owner,
                args.asset_prefix,
                args.manifest,
                args.exclude,
                signing_key=args.signing_key.read_bytes() if args.signing_key else None,
            )
            return {
                "output_dir": str(args.output_dir),
                "manifest": str(
                    args.manifest or args.output_dir / "provenance_manifest.json"
                ),
                "total_files": len(manifest["files"]),
                "embedded_files": sum(
                    row["status"] == "embedded" for row in manifest["files"]
                ),
                "skipped_files": sum(
                    row["status"] == "skipped_short" for row in manifest["files"]
                ),
            }, 0
        report = verify_repository(args.input_dir, secret, args.manifest, args.exclude)
        return report, 0 if report["verification_passed"] else 1
    if command in {"image-embed", "image-extract"}:
        marker = BlindWatermarker(secret, args.strength)
        if command == "image-embed":
            marked = marker.embed(args.input, args.owner, args.asset_id, args.timestamp)
            save_png(args.output, marked)
            result = marker.extract(args.output)
            return {"output": str(args.output), **result.to_dict()}, 0
        size_hint = tuple(args.reference_size) if args.reference_size else None
        angles = (
            tuple(args.rotation_angles)
            if args.rotation_angles is not None
            else DEFAULT_ROTATION_ANGLES
        )
        result = marker.extract(
            args.input,
            search_crops=not args.no_crop_search,
            reference_size=size_hint,
            allow_rotation=args.allow_rotation,
            rotation_angles=angles,
        )
        return result.to_dict(), 0 if result.detected else 1
    if command.startswith("tamper-"):
        guard = TamperGuard(secret, args.block_size, args.tolerance)
        if command == "tamper-protect":
            protected = guard.protect(args.input)
            save_png(args.output, protected)
            return {"output": str(args.output), **guard.detect(protected).to_dict()}, 0
        tamper = guard.detect(args.input)
        if args.heatmap:
            save_png(args.heatmap, tamper.heatmap(args.input))
        if args.mask:
            import numpy as np
            from PIL import Image

            save_png(args.mask, Image.fromarray(tamper.mask.astype(np.uint8) * 255))
        return tamper.to_dict(), 1 if tamper.invalid_blocks else 0
    source = args.input.read_text(encoding="utf-8")
    if command == "code-embed":
        marked_source = embed_code(
            source, secret, args.owner, args.asset_id, args.timestamp
        )
        atomic_write(args.output, marked_source.encode("utf-8"))
        return {
            "output": str(args.output),
            **code_capacity(marked_source),
            **extract_code(marked_source, secret).to_dict(),
        }, 0
    if command == "text-embed":
        marked_text = embed_text(
            source, secret, args.owner, args.asset_id, args.timestamp
        )
        atomic_write(args.output, marked_text.encode("utf-8"))
        return {
            "output": str(args.output),
            **extract_text(marked_text, secret).to_dict(),
        }, 0
    detection = (
        extract_code(source, secret)
        if command == "code-extract"
        else extract_text(source, secret)
    )
    return detection.to_dict(), 0 if detection.detected else 1


def main(argv: list[str] | None = None) -> int:
    """Return 0 for success, 1 for absent/tampered evidence, 2 for input errors."""
    args = _parser().parse_args(argv)
    try:
        data, status = _run(args)
        print(json.dumps(data, ensure_ascii=True, allow_nan=False))
        return status
    except (AegisMarkError, OSError, ValueError, SyntaxError) as exc:
        print(
            json.dumps(
                {"error": str(exc), "type": type(exc).__name__}, ensure_ascii=True
            ),
            file=sys.stderr,
        )
        return 2
