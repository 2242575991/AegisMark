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
from aegismark.image import BlindWatermarker, TamperGuard
from aegismark.io_utils import atomic_write, save_png


def _secret(args: argparse.Namespace) -> Secret:
    if args.secret_file is not None:
        value = Path(args.secret_file).read_bytes().rstrip(b"\r\n")
    elif args.secret is not None:
        value = args.secret.encode("utf-8")
    else:
        value = os.environ.get("AEGISMARK_SECRET", "").encode("utf-8")
    if not value:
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
        if name.startswith("image-"):
            sub.add_argument("--strength", type=float, default=28)
        if name == "image-extract":
            sub.add_argument("--no-crop-search", action="store_true")
            sub.add_argument(
                "--reference-size", type=int, nargs=2, metavar=("WIDTH", "HEIGHT")
            )
        if name.startswith("tamper-"):
            sub.add_argument("--block-size", type=int, default=32)
            sub.add_argument("--tolerance", type=int, default=1)
        if name == "tamper-detect":
            sub.add_argument("--heatmap", type=Path)
            sub.add_argument("--mask", type=Path)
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
    return parser


def _run(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    command = args.command
    if command == "benchmark":
        from aegismark.benchmark.runner import run_benchmark

        report = run_benchmark(args.output_dir, args.size, args.seed, args.strength)
        if args.report:
            from aegismark.benchmark.runner import render_report

            atomic_write(args.report, render_report(report).encode("utf-8"))
        return {"output_dir": str(args.output_dir), "summary": report["summary"]}, 0
    secret = _secret(args)
    if command == "html-report":
        from aegismark.report import generate_html_report

        return generate_html_report(args.output, secret, args.owner, args.strength), 0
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
    if command.startswith("image-"):
        marker = BlindWatermarker(secret, args.strength)
        if command == "image-embed":
            marked = marker.embed(args.input, args.owner, args.asset_id, args.timestamp)
            save_png(args.output, marked)
            result = marker.extract(args.output)
            return {"output": str(args.output), **result.to_dict()}, 0
        size_hint = tuple(args.reference_size) if args.reference_size else None
        result = marker.extract(
            args.input, search_crops=not args.no_crop_search, reference_size=size_hint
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
