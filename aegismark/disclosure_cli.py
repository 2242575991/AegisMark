"""Additive CLI wiring for selective disclosure and reproducibility."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark._provenance_input import encode, read_json
from aegismark.io_utils import atomic_write
from aegismark.provenance_cli import _protect_output


def add_commands(commands: Any) -> None:
    group = commands.add_parser(
        "redact-proof", help="salted selective-disclosure provenance"
    )
    operations = group.add_subparsers(dest="operation", required=True)
    for operation in ("create", "verify", "cosign"):
        sub = operations.add_parser(operation)
        sub.add_argument("--input", type=Path, required=True)
        sub.add_argument("--output", type=Path, required=operation != "verify")
        sub.add_argument("--keyring", type=Path)
        if operation != "verify":
            sub.add_argument("--signing-key", type=Path, required=True)
        if operation == "create":
            sub.add_argument("--disclose", action="append", default=[])
        else:
            sub.add_argument("--public-key", action="append", type=Path, default=[])
        if operation == "verify":
            sub.add_argument("--threshold", type=int, default=1)
            sub.add_argument("--required-path", action="append", default=[])
    repro = commands.add_parser(
        "repro-check", help="cross-environment content/provenance equivalence"
    )
    repro.add_argument("--left", type=Path, required=True)
    repro.add_argument("--right", type=Path, required=True)
    repro.add_argument("--policy", type=Path)
    repro.add_argument(
        "--format", choices=("json", "markdown", "sarif", "html"), default="json"
    )
    repro.add_argument("--output", type=Path)


def run(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    if args.command == "repro-check":
        from aegismark.repro_check import (
            compare_artifacts,
            render_repro_html,
            render_repro_json,
            render_repro_markdown,
            render_repro_sarif,
        )

        if args.output:
            _protect_output(args.output, [args.left, args.right, args.policy])
        result = compare_artifacts(
            args.left,
            args.right,
            policy=read_json(args.policy) if args.policy else None,
        )
        rendered = {
            "json": render_repro_json,
            "markdown": render_repro_markdown,
            "sarif": render_repro_sarif,
            "html": render_repro_html,
        }[args.format](result)
        if args.output:
            atomic_write(args.output, rendered.encode("utf-8"))
        return {**result, "rendered_report": rendered}, int(not result["equivalent"])
    from aegismark.redacted_proof import (
        cosign_redacted_proof,
        create_redacted_proof,
        verify_redacted_proof,
    )

    protected = [
        args.input,
        args.keyring,
        getattr(args, "signing_key", None),
        *getattr(args, "public_key", []),
    ]
    if args.output:
        _protect_output(args.output, protected)
    if args.operation == "create":
        result = create_redacted_proof(
            args.input,
            args.signing_key.read_bytes(),
            disclose=args.disclose,
            keyring=args.keyring,
        )
    elif args.operation == "cosign":
        result = cosign_redacted_proof(
            args.input,
            args.signing_key.read_bytes(),
            public_keys=[p.read_bytes() for p in args.public_key],
            keyring=args.keyring,
        )
    else:
        result = verify_redacted_proof(
            args.input,
            public_keys=[p.read_bytes() for p in args.public_key],
            keyring=args.keyring,
            threshold=args.threshold,
            required_paths=args.required_path,
        )
    if args.output:
        atomic_write(args.output, encode(result) + b"\n")
    return result, int(not result.get("verification_passed", True))
