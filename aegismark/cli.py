"""JSON-speaking command line interface with stable exit status semantics."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from aegismark import __version__
from aegismark.errors import AegisMarkError
from aegismark.io_utils import atomic_write, save_png

if TYPE_CHECKING:
    from aegismark.crypto.payload import Secret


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


def _parser(*, doctor_only: bool = False) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegismark",
        description="Authenticated image, SVG, WAV, PDF, Office, source, "
        "SBOM and bundles",
    )
    parser.add_argument(
        "--version", action="version", version=f"AegisMark {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    doctor = commands.add_parser(
        "doctor", help="check local environment and crypto readiness"
    )
    doctor.add_argument(
        "--json", action="store_true", help="emit a structured readiness report"
    )
    if doctor_only:
        return parser
    _add_provenance_commands(commands)
    _add_multimodal_commands(commands)
    _add_document_commands(commands)
    _add_audit_command(commands)
    from aegismark.provenance_cli import add_commands as add_provenance_commands

    add_provenance_commands(commands)
    from aegismark.governance_cli import add_commands as add_governance_commands

    add_governance_commands(commands)
    from aegismark.capsule_cli import add_commands as add_capsule_commands

    add_capsule_commands(commands)
    from aegismark.disclosure_cli import add_commands as add_disclosure_commands

    add_disclosure_commands(commands)
    from aegismark.custody_cli import add_commands as add_custody_commands

    add_custody_commands(commands)
    from aegismark.release_graph_cli import add_commands as add_release_graph_commands

    add_release_graph_commands(commands)
    from aegismark.fleet_incident_cli import add_commands as add_fleet_commands

    add_fleet_commands(commands)
    from aegismark.trust.cli import add_commands

    add_commands(commands)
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
    if command in {"fleet-benchmark", "incident"}:
        from aegismark.fleet_incident_cli import run as run_fleet_incident

        return run_fleet_incident(args)
    if command == "release-graph":
        from aegismark.release_graph_cli import run as run_release_graph

        return run_release_graph(args)
    if command in {"chain", "gate"}:
        from aegismark.custody_cli import run as run_custody

        return run_custody(args)
    if command in {"redact-proof", "repro-check"}:
        from aegismark.disclosure_cli import run as run_disclosure

        return run_disclosure(args)
    if command in {"capsule", "graph"} or (
        command == "sbom" and args.operation in {"diff", "attest-intoto"}
    ):
        from aegismark.capsule_cli import run as run_capsule

        return run_capsule(
            args,
            _optional_secret(args)
            if not (command == "sbom" and args.operation == "diff")
            else None,
        )
    if command in {"dataset", "policy", "audit-diff"}:
        from aegismark.governance_cli import run as run_governance

        return run_governance(
            args, _optional_secret(args) if command != "audit-diff" else None
        )
    if command in {"stream", "attest"}:
        from aegismark.provenance_cli import run as run_provenance

        return run_provenance(args, _optional_secret(args))
    if command == "doctor":
        from aegismark.doctor import run_diagnostics

        diagnostic_report = run_diagnostics()
        return diagnostic_report, 0 if diagnostic_report["ready"] else 1
    from aegismark.code import (
        code_capacity,
        embed_code,
        embed_text,
        extract_code,
        extract_text,
    )
    from aegismark.image import (
        DEFAULT_ROTATION_ANGLES,
        MEDIA_MANIFEST_NAME,
        BlindWatermarker,
        TamperGuard,
    )

    if command in {"trust", "log"}:
        from aegismark.trust.cli import run

        return run(args)
    if command in {"pdf", "office", "inspect"}:
        return _run_document(args)
    if command == "audit-dir":
        return _run_audit(args)
    if command in {"audio", "bundle"}:
        return _run_multimodal(args)
    if command in {"svg", "sbom"}:
        return _run_provenance(args)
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
    arguments = sys.argv[1:] if argv is None else argv
    # Diagnostics must start even when a runtime dependency cannot be imported.
    doctor_only = bool(arguments and arguments[0] in {"doctor", "--version"})
    args = _parser(doctor_only=doctor_only).parse_args(arguments)
    try:
        data, status = _run(args)
        if "rendered_report" in data and args.command != "audit-dir":
            print(data.pop("rendered_report"), end="")
        elif args.command == "audit-dir":
            from aegismark.audit import render_audit_json

            print(data.pop("rendered_report", "") or render_audit_json(data), end="")
        elif args.command == "doctor" and not args.json:
            from aegismark.doctor import format_diagnostics

            print(format_diagnostics(data), end="")
        elif args.command == "inspect" and not args.json and not args.c2pa_jsonld:
            from aegismark.inspect import format_summary

            print(format_summary(data), end="")
        else:
            if args.command == "inspect" and args.c2pa_jsonld:
                from aegismark.inspect import to_c2pa_jsonld

                data = to_c2pa_jsonld(data)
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


def _add_document_commands(commands: Any) -> None:
    inspector = commands.add_parser(
        "inspect", help="auto-detect and inspect ten artifact modalities"
    )
    inspector.add_argument("path", type=Path)
    keys = inspector.add_mutually_exclusive_group()
    keys.add_argument("--secret")
    keys.add_argument("--secret-file", type=Path)
    inspector.add_argument("--public-key", type=Path)
    inspector.add_argument("--keyring", type=Path)
    inspector.add_argument(
        "--input-dir", type=Path, help="root for SBOM or bundle inventory verification"
    )
    inspector.add_argument(
        "--receipt", type=Path, help="optional audio or Ed25519 artifact receipt"
    )
    inspector.add_argument("--strength", type=float, default=28)
    inspector.add_argument("--audio-strength", type=float, default=0.18)
    output = inspector.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true")
    output.add_argument("--c2pa-jsonld", action="store_true")
    for name, help_text in (
        ("pdf", "append-only PDF provenance"),
        ("office", "DOCX/XLSX/PPTX member-bound OPC provenance"),
    ):
        group = commands.add_parser(name, help=help_text)
        operations = group.add_subparsers(dest="operation", required=True)
        for operation in ("embed", "extract", "verify"):
            sub = operations.add_parser(operation)
            sub.add_argument("--input", type=Path, required=True)
            keys = sub.add_mutually_exclusive_group()
            keys.add_argument("--secret")
            keys.add_argument("--secret-file", type=Path)
            if operation == "embed":
                keys.add_argument("--signing-key", type=Path)
                sub.add_argument("--output", type=Path, required=True)
                sub.add_argument("--owner", required=True)
                sub.add_argument("--asset-id")
                sub.add_argument("--timestamp", type=int)
            else:
                sub.add_argument("--public-key", type=Path)


def _run_document(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    public_path = getattr(args, "public_key", None)
    public = public_path.read_bytes() if public_path else None
    if args.command == "inspect":
        from aegismark.inspect import inspect_artifact

        receipt = None
        if args.receipt:
            if args.receipt.stat().st_size > 65536:
                raise ValueError("audio receipt exceeds 64 KiB")
            receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
            if not isinstance(receipt, dict):
                raise ValueError("audio receipt must be a JSON object")
        result = inspect_artifact(
            args.path,
            _optional_secret(args),
            public_key=public,
            keyring=args.keyring,
            input_dir=args.input_dir,
            receipt=receipt,
            strength=args.strength,
            audio_strength=args.audio_strength,
        )
        return result, 0 if result["verification_passed"] else 1
    if args.command == "office":
        from aegismark.office import embed_office, extract_office, verify_office

        embed, extract, verify = embed_office, extract_office, verify_office
    else:
        from aegismark.pdf import embed_pdf, extract_pdf, verify_pdf

        embed, extract, verify = embed_pdf, extract_pdf, verify_pdf

    if args.operation == "embed":
        protected = {args.input.resolve()}
        for key_path in (args.secret_file, args.signing_key):
            if key_path:
                protected.add(key_path.resolve())
        if args.output.resolve() in protected:
            raise ValueError(
                f"{args.command.upper()} output must differ from input and key files"
            )
        secret = None if args.signing_key else _secret(args)
        marked = embed(
            args.input,
            secret,
            args.owner,
            args.asset_id,
            args.timestamp,
            signing_key=args.signing_key.read_bytes() if args.signing_key else None,
        )
        evidence = extract(marked, secret)
        atomic_write(args.output, marked)
        return {
            "output": str(args.output),
            "algorithm": evidence.get("algorithm"),
            "body_preserved"
            if args.command == "pdf"
            else "document_parts_preserved": True,
            "receipt": evidence["receipt"],
        }, 0
    secret = _optional_secret(args)
    result = (verify if args.operation == "verify" else extract)(
        args.input, secret, public_key=public
    )
    passed = result["verification_passed"]
    if args.operation == "extract" and secret is None and public is None:
        passed = result["receipt"] is not None
    return result, 0 if passed else 1


def _add_audit_command(commands: Any) -> None:
    auditor = commands.add_parser(
        "audit-dir", help="parallel ten-modality forensic directory audit"
    )
    auditor.add_argument("directory", type=Path)
    keys = auditor.add_mutually_exclusive_group()
    keys.add_argument("--secret")
    keys.add_argument("--secret-file", type=Path)
    auditor.add_argument("--public-key", type=Path)
    auditor.add_argument("--keyring", type=Path)
    auditor.add_argument("--workers", type=int, default=4)
    auditor.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    auditor.add_argument(
        "--format",
        choices=("json", "html", "markdown", "sarif", "junit"),
        default="json",
    )
    auditor.add_argument("--output", type=Path)
    auditor.add_argument("--strength", type=float, default=28)
    auditor.add_argument("--audio-strength", type=float, default=0.18)
    auditor.add_argument("--fail-on-tampered", action="store_true")
    auditor.add_argument("--fail-on-unsigned", action="store_true")
    auditor.add_argument("--fail-on-unverified", action="store_true")


def _run_audit(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    from aegismark.audit import (
        audit_directory,
        audit_exit_code,
        render_audit_html,
        render_audit_json,
        render_audit_markdown,
    )
    from aegismark.report.junit import render_audit_junit
    from aegismark.report.sarif import render_audit_sarif

    excludes = list(args.exclude)
    if args.output:
        protected = {
            path.resolve()
            for path in (args.secret_file, args.public_key, args.keyring)
            if path
        }
        if args.output.resolve() in protected:
            raise ValueError("audit output must differ from key files")
        if args.output.resolve().is_relative_to(args.directory.resolve()):
            excludes.append(
                args.output.resolve().relative_to(args.directory.resolve()).as_posix()
            )
    result = audit_directory(
        args.directory,
        _optional_secret(args),
        public_key=args.public_key.read_bytes() if args.public_key else None,
        keyring=args.keyring,
        workers=args.workers,
        excludes=excludes,
        strength=args.strength,
        audio_strength=args.audio_strength,
    )
    render = {
        "json": render_audit_json,
        "html": render_audit_html,
        "markdown": render_audit_markdown,
        "sarif": render_audit_sarif,
        "junit": render_audit_junit,
    }[args.format]
    if args.output:
        atomic_write(args.output, render(result).encode("utf-8"))
    elif args.format != "json":
        # main() handles textual formats so stdout remains one complete report.
        result = {**result, "rendered_report": render(result)}
    return result, audit_exit_code(
        result,
        fail_on_tampered=args.fail_on_tampered,
        fail_on_unsigned=args.fail_on_unsigned,
        fail_on_unverified=args.fail_on_unverified,
    )


def _add_provenance_commands(commands: Any) -> None:
    for modality, operations in (
        ("svg", ("embed", "extract", "verify")),
        ("sbom", ("generate", "attest", "verify")),
    ):
        group = commands.add_parser(modality, help=f"{modality.upper()} provenance")
        subs = group.add_subparsers(dest="operation", required=True)
        if modality == "sbom":
            from aegismark.capsule_cli import add_sbom_commands

            add_sbom_commands(subs)
        for operation in operations:
            sub = subs.add_parser(operation)
            keys = sub.add_mutually_exclusive_group()
            keys.add_argument("--secret")
            keys.add_argument("--secret-file", type=Path)
            if modality == "sbom":
                sub.add_argument("--input-dir", type=Path, required=True)
                if operation != "verify":
                    sub.add_argument(
                        "--exclude", action="append", default=[], metavar="GLOB"
                    )
            if operation != "generate":
                sub.add_argument("--input", type=Path, required=True)
            if operation in {"generate", "attest", "embed"}:
                sub.add_argument("--output", type=Path, required=True)
                sub.add_argument("--timestamp", type=int)
            if modality == "svg" and operation == "embed":
                sub.add_argument("--owner", required=True)
                sub.add_argument("--asset-id")
                sub.add_argument("--structural", action="store_true")
            if modality == "sbom" and operation == "generate":
                sub.add_argument(
                    "--format", choices=("cyclonedx", "spdx"), default="cyclonedx"
                )
                sub.add_argument("--name")
                sub.add_argument("--component-version", default="NOASSERTION")
            if modality == "sbom" and operation == "attest":
                sub.add_argument("--issuer", required=True)
                keys.add_argument("--signing-key", type=Path)
                sub.add_argument(
                    "--artifact", action="append", default=[], metavar="RELATIVE_PATH"
                )
            if modality == "sbom" and operation == "verify":
                sub.add_argument("--public-key", type=Path)


def _add_multimodal_commands(commands: Any) -> None:
    from aegismark.audio.wav_watermark import DEFAULT_STRENGTH

    for modality, operations in (
        ("audio", ("embed", "extract", "verify")),
        ("bundle", ("create", "verify")),
    ):
        group = commands.add_parser(modality, help=f"{modality} provenance")
        subs = group.add_subparsers(dest="operation", required=True)
        if modality == "bundle":
            from aegismark.release_governance_cli import add_bundle_commands

            add_bundle_commands(subs)
        for operation in operations:
            sub = subs.add_parser(operation)
            keys = sub.add_mutually_exclusive_group()
            keys.add_argument("--secret")
            keys.add_argument("--secret-file", type=Path)
            if modality == "audio":
                sub.add_argument("--input", type=Path, required=True)
                sub.add_argument("--strength", type=float, default=DEFAULT_STRENGTH)
                if operation == "embed":
                    sub.add_argument("--output", type=Path, required=True)
                    sub.add_argument("--owner", required=True)
                    sub.add_argument("--asset-id")
                    sub.add_argument("--timestamp", type=int)
                    sub.add_argument("--signing-key", type=Path)
                else:
                    sub.add_argument("--public-key", type=Path)
                if operation != "extract":
                    sub.add_argument(
                        "--receipt",
                        type=Path,
                        help="exact PCM receipt; embed default: OUTPUT.aegismark.json",
                    )
            else:
                sub.add_argument("--input-dir", type=Path, required=True)
                if operation == "create":
                    sub.add_argument("--output", "--manifest", dest="output", type=Path)
                    sub.add_argument("--owner", required=True)
                    sub.add_argument("--timestamp", type=int)
                    sub.add_argument(
                        "--exclude", action="append", default=[], metavar="GLOB"
                    )
                    keys.add_argument("--signing-key", type=Path)
                else:
                    sub.add_argument(
                        "--manifest", "--input", dest="manifest", type=Path
                    )
                    sub.add_argument("--public-key", type=Path)


def _run_multimodal(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    if args.command == "bundle" and args.operation in {"pack-airgap", "verify-airgap"}:
        from aegismark.release_governance_cli import run as run_release_governance

        return run_release_governance(args)
    if args.command == "bundle":
        from aegismark.bundle import BUNDLE_NAME, create_bundle, verify_bundle

        if args.operation == "verify":
            result = verify_bundle(
                args.input_dir,
                args.manifest,
                secret=_optional_secret(args),
                public_key=args.public_key.read_bytes() if args.public_key else None,
            )
            return result, 0 if result["verification_passed"] else 1
        output = args.output or args.input_dir / BUNDLE_NAME
        excludes = list(args.exclude)
        root = args.input_dir.resolve()
        for field in ("secret_file", "signing_key"):
            key_path = getattr(args, field, None)
            if key_path is not None:
                if output.resolve() == key_path.resolve():
                    raise ValueError("bundle output must not overwrite a key file")
                if key_path.resolve().is_relative_to(root):
                    excludes.append(key_path.resolve().relative_to(root).as_posix())
        document = create_bundle(
            args.input_dir,
            args.owner,
            secret=None if args.signing_key else _secret(args),
            signing_key=args.signing_key.read_bytes() if args.signing_key else None,
            timestamp=args.timestamp,
            exclude=excludes,
            output=output,
        )
        return {
            "output": str(output),
            "algorithm": document["algorithm"],
            "total_files": len(document["statement"]["files"]),
        }, 0
    from aegismark.audio import audio_capacity, embed_audio, extract_audio, verify_audio

    secret = _secret(args)
    if args.operation == "embed":
        receipt_path = args.receipt or Path(str(args.output) + ".aegismark.json")
        if args.output.suffix.lower() != ".wav":
            raise ValueError("audio output must use a .wav extension")
        protected = {args.input.resolve()}
        for path in (args.secret_file, args.signing_key):
            if path:
                protected.add(path.resolve())
        if (
            args.output.resolve() in protected
            or receipt_path.resolve() in protected
            or args.output.resolve() == receipt_path.resolve()
        ):
            raise ValueError(
                "audio output and receipt must differ from input and key files"
            )
        embedded = embed_audio(
            args.input,
            secret,
            args.owner,
            args.asset_id,
            args.timestamp,
            strength=args.strength,
            signing_key=args.signing_key.read_bytes() if args.signing_key else None,
        )
        atomic_write(
            receipt_path,
            (json.dumps(embedded.receipt, ensure_ascii=False, indent=2) + "\n").encode(
                "utf-8"
            ),
        )
        atomic_write(args.output, embedded.wav_bytes)
        return {
            "output": str(args.output),
            "receipt": str(receipt_path),
            "snr_db": embedded.snr_db,
            "authenticated": True,
            "algorithm": embedded.receipt["algorithm"],
            **audio_capacity(embedded.wav_bytes),
        }, 0
    public_key = args.public_key.read_bytes() if args.public_key else None
    if args.operation == "extract":
        detection = extract_audio(
            args.input, secret, strength=args.strength, public_key=public_key
        )
        return detection.to_dict(), 0 if detection.detected else 1
    receipt_path = args.receipt or Path(str(args.input) + ".aegismark.json")
    receipt = None
    if args.receipt is not None or receipt_path.exists():
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        if not isinstance(receipt, dict):
            raise ValueError("audio receipt must be a JSON object")
    result = verify_audio(
        args.input, secret, receipt, strength=args.strength, public_key=public_key
    )
    return result, 0 if result["verification_passed"] else 1


def _run_provenance(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    operation = args.operation
    if args.command == "svg":
        from aegismark.vector import embed_svg, extract_svg, svg_capacity, verify_svg

        source = args.input.read_text(encoding="utf-8")
        secret = _secret(args)
        if operation == "embed":
            if args.secret_file and args.output.resolve() == args.secret_file.resolve():
                raise ValueError("SVG output must not overwrite the secret file")
            marked = embed_svg(
                source,
                secret,
                args.owner,
                args.asset_id,
                args.timestamp,
                structural=args.structural,
            )
            atomic_write(args.output, marked.encode("utf-8"))
            return {
                "output": str(args.output),
                **svg_capacity(marked),
                **verify_svg(marked, secret),
            }, 0
        result = (
            verify_svg(source, secret)
            if operation == "verify"
            else extract_svg(source, secret).to_dict()
        )
        passed = (
            result["verification_passed"]
            if operation == "verify"
            else result["detected"]
        )
        return result, 0 if passed else 1
    from aegismark.sbom import attest_sbom, generate_sbom, verify_sbom

    if operation == "verify":
        document = json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("SBOM must be a JSON object")
        result = verify_sbom(
            document,
            args.input_dir,
            secret=_optional_secret(args),
            public_key=args.public_key.read_bytes() if args.public_key else None,
        )
        return result, 0 if result["verification_passed"] else 1
    excludes = list(args.exclude)
    root = args.input_dir.resolve()
    for field in ("input", "output", "secret_file", "signing_key"):
        path = getattr(args, field, None)
        if path is None:
            continue
        if (
            field in {"secret_file", "signing_key"}
            and path.resolve() == args.output.resolve()
        ):
            raise ValueError("SBOM output must not overwrite a key file")
        if path.resolve().is_relative_to(root):
            excludes.append(path.resolve().relative_to(root).as_posix())
    if operation == "generate":
        document = generate_sbom(
            args.input_dir,
            args.format,
            name=args.name,
            version=args.component_version,
            timestamp=args.timestamp,
            exclude=excludes,
        )
    else:
        document = json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("SBOM must be a JSON object")
        signing_secret = None if args.signing_key else _secret(args)
        document = attest_sbom(
            document,
            args.input_dir,
            args.issuer,
            secret=signing_secret,
            signing_key=args.signing_key.read_bytes() if args.signing_key else None,
            timestamp=args.timestamp,
            exclude=excludes,
            artifacts=args.artifact,
        )
    atomic_write(
        args.output,
        (
            json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        ).encode("utf-8"),
    )
    return {
        "output": str(args.output),
        "format": document.get("bomFormat", document.get("spdxVersion")),
        "attested": operation == "attest",
    }, 0
