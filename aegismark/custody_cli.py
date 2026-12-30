"""CLI adapters for custody ledgers and deterministic CI regression gates."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark._custody_format import document
from aegismark._provenance_input import bounded_read, read_json
from aegismark.io_utils import atomic_write
from aegismark.provenance_cli import _protect_output


def add_commands(commands: Any) -> None:
    for group, operations in (("chain", ("build", "verify")), ("gate", ("compare",))):
        subs = commands.add_parser(group).add_subparsers(
            dest="operation", required=True
        )
        for operation in operations:
            parser = subs.add_parser(operation)
            parser.add_argument("--output", type=Path, required=operation == "build")
            parser.add_argument("--keyring", type=Path)
            parser.add_argument("--public-key", type=Path, action="append", default=[])
            parser.add_argument(
                "--format",
                choices=("json", "markdown", "sarif", "html"),
                default="json",
            )
            if group == "chain":
                parser.add_argument("--input", type=Path, required=True)
                if operation == "build":
                    parser.add_argument("--signing-key", type=Path, required=True)
                    parser.add_argument("--chain-id", required=True)
                    parser.add_argument("--timestamp", type=int, default=0)
                else:
                    parser.add_argument("--expected-head-digest")
                    parser.add_argument("--expected-chain-id")
            else:
                parser.add_argument("--baseline", type=Path, required=True)
                parser.add_argument("--candidate", type=Path, required=True)
                parser.add_argument("--waivers", type=Path)
                parser.add_argument("--at-time", type=int, default=0)
                parser.add_argument("--require-signed-waivers", action="store_true")
                parser.add_argument("--fail-on-regression", action="store_true")


def run(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    paths: list[Path | None] = [
        v for k, v in vars(args).items() if k != "output" and isinstance(v, Path)
    ]
    paths.extend(args.public_key)
    if args.output:
        _protect_output(args.output, paths)
    pins = [bounded_read(path, 4096) for path in args.public_key]
    if args.command == "chain":
        from aegismark import custody_chain as module

        if args.operation == "build":
            stages = read_json(args.input)
            result = module.build_custody_chain(
                stages,
                bounded_read(args.signing_key, 4096),
                chain_id=args.chain_id,
                timestamp=args.timestamp,
                keyring=args.keyring,
            )
            # The requested output is always the reusable signed JSON ledger.
            atomic_write(args.output, module.render_chain_json(result).encode("utf-8"))
            rendered = getattr(module, "render_chain_" + args.format)(result)
            return {**result, "rendered_report": rendered}, 0
        result = module.verify_custody_chain(
            args.input,
            public_keys=pins,
            keyring=args.keyring,
            expected_head_digest=args.expected_head_digest,
            expected_chain_id=args.expected_chain_id,
        )
        rendered = getattr(module, "render_chain_" + args.format)(result)
        status = 0 if result["verification_passed"] else 1
    else:
        from aegismark import gate_compare as gate

        waivers = read_json(args.waivers) if args.waivers else []
        result = gate.compare_gate_reports(
            document(args.baseline),
            document(args.candidate),
            waivers=waivers,
            at_time=args.at_time,
            public_keys=pins,
            keyring=args.keyring,
            require_signed_waivers=args.require_signed_waivers,
        )
        rendered = getattr(gate, "render_gate_" + args.format)(result)
        status = gate.gate_exit_code(result, args.fail_on_regression)
    if args.output:
        atomic_write(args.output, rendered.encode("utf-8"))
    return {**result, "rendered_report": rendered}, status
