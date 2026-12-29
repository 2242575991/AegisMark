"""Additive capsule, SBOM governance and lineage command implementations."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.governance_cli import _keys
from aegismark.io_utils import atomic_write
from aegismark.provenance_cli import _protect_output


def add_commands(commands: Any) -> None:
    capsule = commands.add_parser(
        "capsule", help="air-gapped signed verification archives"
    )
    operations = capsule.add_subparsers(dest="operation", required=True)
    pack = operations.add_parser("pack")
    pack.add_argument("--input-dir", required=True, type=Path)
    pack.add_argument("--output", required=True, type=Path)
    pack.add_argument("--timestamp", type=int, default=0)
    _keys(pack, signing=True)
    pack.add_argument("--keyring", type=Path)
    pack.add_argument("--policy", type=Path)
    verify = operations.add_parser("verify")
    verify.add_argument("--input", required=True, type=Path)
    verify.add_argument("--policy", type=Path)
    verify.add_argument(
        "--format", choices=("json", "markdown", "html"), default="json"
    )
    verify.add_argument("--output", type=Path)
    _keys(verify)
    inspect = operations.add_parser("inspect", help="read-only archive inventory")
    inspect.add_argument("--input", required=True, type=Path)
    inspect.add_argument(
        "--format", choices=("json", "markdown", "html"), default="json"
    )
    inspect.add_argument("--output", type=Path)
    _keys(inspect)
    graph = commands.add_parser("graph", help="offline provenance lineage")
    export = graph.add_subparsers(dest="operation", required=True).add_parser("export")
    export.add_argument("--input", required=True, type=Path)
    export.add_argument(
        "--format", choices=("json", "mermaid", "dot", "html"), default="json"
    )
    export.add_argument("--output", type=Path)
    _keys(export)


def add_sbom_commands(operations: Any) -> None:
    diff = operations.add_parser("diff", help="compare CycloneDX/SPDX components")
    diff.add_argument("baseline", type=Path)
    diff.add_argument("current", type=Path)
    diff.add_argument("--fail-on-drift", action="store_true")
    diff.add_argument("--format", choices=("json", "markdown"), default="json")
    diff.add_argument("--output", type=Path)
    attest = operations.add_parser("attest-intoto", help="endorse signed SBOM as DSSE")
    attest.add_argument("--input", type=Path, required=True)
    attest.add_argument("--output", type=Path, required=True)
    attest.add_argument("--subject-name")
    _keys(attest, signing=True)
    next(a for a in attest._actions if a.dest == "signing_key").required = True


def run(args: argparse.Namespace, secret: Secret | None) -> tuple[dict[str, Any], int]:
    if args.command == "capsule":
        from aegismark.capsule import (
            inspect_capsule_metadata,
            pack_capsule,
            render_capsule_inspection,
            render_capsule_report,
            verify_capsule,
        )

        if args.operation == "pack":
            _protect_output(
                args.output,
                [args.signing_key, args.secret_file, args.keyring, args.policy],
            )
            for key in (args.signing_key, args.secret_file):
                if key is not None and key.resolve().is_relative_to(
                    args.input_dir.resolve()
                ):
                    raise ValueError(
                        "signing secrets must be outside the capsule input directory"
                    )
            return pack_capsule(
                args.input_dir,
                args.output,
                secret=secret,
                signing_key=args.signing_key.read_bytes() if args.signing_key else None,
                keyring=args.keyring,
                policy=args.policy,
                timestamp=args.timestamp,
            ), 0
        if args.output:
            _protect_output(
                args.output,
                [
                    args.input,
                    args.public_key,
                    args.secret_file,
                    args.keyring,
                    getattr(args, "policy", None),
                ],
            )
        if args.operation == "inspect":
            result = inspect_capsule_metadata(
                args.input,
                secret=secret,
                public_key=args.public_key.read_bytes() if args.public_key else None,
                keyring=args.keyring,
            )
            rendered = render_capsule_inspection(result, args.format)
            passed = (
                result["verification_passed"]
                if result["verification_performed"]
                else result["structure_valid"]
            )
        else:
            result = verify_capsule(
                args.input,
                secret=secret,
                public_key=args.public_key.read_bytes() if args.public_key else None,
                keyring=args.keyring,
                policy=args.policy,
            )
            rendered = render_capsule_report(result, args.format)
            passed = result["verification_passed"]
        status = 0 if passed else 1
    elif args.command == "graph":
        from aegismark.graph import build_lineage_graph, render_lineage_graph

        if args.output:
            _protect_output(
                args.output,
                [args.input, args.public_key, args.secret_file, args.keyring],
            )
        result = build_lineage_graph(
            args.input,
            secret=secret,
            public_key=args.public_key.read_bytes() if args.public_key else None,
            keyring=args.keyring,
        )
        rendered = render_lineage_graph(result, args.format)
        status = 0
    else:
        from aegismark.sbom import (
            attest_intoto,
            diff_sboms,
            render_sbom_diff_json,
            render_sbom_diff_markdown,
        )

        if args.operation == "attest-intoto":
            _protect_output(
                args.output, [args.input, args.signing_key, args.secret_file]
            )
            result = attest_intoto(
                args.input,
                args.signing_key.read_bytes(),
                secret=secret,
                subject_name=args.subject_name,
            )
            atomic_write(args.output, canonical_json(result) + b"\n")
            return {"output": str(args.output), **result}, 0
        if args.output:
            _protect_output(args.output, [args.baseline, args.current])
        result = diff_sboms(args.baseline, args.current)
        rendered = (
            render_sbom_diff_json
            if args.format == "json"
            else render_sbom_diff_markdown
        )(result)
        status = int(args.fail_on_drift and result["has_drift"])
    if args.output:
        atomic_write(args.output, rendered.encode("utf-8"))
    return {**result, "rendered_report": rendered}, status
