"""Additive dataset, policy and forensic snapshot CLI commands."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark.crypto.payload import Secret
from aegismark.io_utils import atomic_write
from aegismark.provenance_cli import _protect_output


def _keys(parser: Any, *, signing: bool = False) -> None:
    keys = parser.add_mutually_exclusive_group()
    keys.add_argument("--secret")
    keys.add_argument("--secret-file", type=Path)
    if signing:
        parser.add_argument("--signing-key", type=Path)
    else:
        parser.add_argument("--public-key", type=Path)
        parser.add_argument("--keyring", type=Path)


def add_commands(commands: Any) -> None:
    dataset = commands.add_parser("dataset", help="AI/RAG canonical row provenance")
    operations = dataset.add_subparsers(dest="operation", required=True)
    for name in ("sign", "verify", "watermark", "detect"):
        sub = operations.add_parser(name)
        sub.add_argument("--input", required=True, type=Path)
        sub.add_argument("--format", choices=("jsonl", "ndjson", "csv", "tsv"))
        signing = name in {"sign", "watermark"}
        _keys(sub, signing=signing)
        if signing:
            sub.add_argument("--output", type=Path, required=name == "watermark")
            sub.add_argument("--owner", default="")
            sub.add_argument("--timestamp", type=int)
        if name == "verify":
            sub.add_argument("--sidecar", "--receipt", dest="sidecar", type=Path)
        if name in {"watermark", "detect"}:
            sub.add_argument(
                "--columns", "--column", nargs="+", required=name == "watermark"
            )
        if name == "watermark":
            sub.add_argument("--asset-id", default="")
            sub.add_argument("--density", type=float, default=1.0)
            sub.add_argument("--stealth", action="store_true")
    from aegismark.dataset_stream_cli import add_commands as add_stream_commands

    add_stream_commands(operations)
    policy = commands.add_parser("policy", help="declarative provenance compliance")
    policies = policy.add_subparsers(dest="operation", required=True)
    from aegismark.quorum_cli import add_matrix

    add_matrix(policies)
    sub = policies.add_parser("check")
    sub.add_argument("--policy", required=True, type=Path)
    sub.add_argument("--input", "--evidence", dest="input", required=True, type=Path)
    sub.add_argument("--format", choices=("json", "markdown", "sarif"), default="json")
    sub.add_argument("--output", type=Path)
    _keys(sub)
    diff = commands.add_parser("audit-diff", help="compare forensic audit snapshots")
    diff.add_argument("baseline", type=Path)
    diff.add_argument("current", type=Path)
    diff.add_argument("--fail-on-regression", action="store_true")
    diff.add_argument("--format", choices=("json", "markdown"), default="json")
    diff.add_argument("--output", type=Path)


def run(args: argparse.Namespace, secret: Secret | None) -> tuple[dict[str, Any], int]:
    if args.command == "policy" and args.operation == "matrix":
        from aegismark.quorum_cli import run_matrix

        return run_matrix(args, secret)
    if args.command == "dataset":
        if args.operation in {"stream-sign", "stream-verify", "profile"}:
            from aegismark.dataset_stream_cli import run as run_stream_dataset

            return run_stream_dataset(args, secret)
        from aegismark.dataset import (
            detect_dataset,
            sign_dataset,
            verify_dataset,
            watermark_dataset,
        )

        signing = args.operation in {"sign", "watermark"}
        options: dict[str, Any] = {"format": args.format}
        if signing:
            if args.signing_key is not None and secret is not None:
                raise ValueError("provide exactly one secret or Ed25519 signing key")
            destination = args.output or Path(str(args.input) + ".aegismark.json")
            _protect_output(
                destination, [args.input, args.signing_key, args.secret_file]
            )
            options.update(
                output=destination,
                signing_key=args.signing_key.read_bytes() if args.signing_key else None,
                owner=args.owner,
                timestamp=args.timestamp,
            )
        else:
            options.update(
                public_key=args.public_key.read_bytes() if args.public_key else None,
                keyring=args.keyring,
            )
        if args.operation == "sign":
            return sign_dataset(args.input, secret, **options), 0
        if args.operation == "watermark":
            return watermark_dataset(
                args.input,
                secret,
                columns=args.columns,
                density=args.density,
                stealth=args.stealth,
                asset_id=args.asset_id,
                **options,
            ), 0
        if args.operation == "verify":
            result = verify_dataset(args.input, secret, sidecar=args.sidecar, **options)
        else:
            result = detect_dataset(args.input, secret, columns=args.columns, **options)
        return result, 0 if result["verification_passed"] else 1
    if args.command == "policy":
        from aegismark.policy import (
            check_policy,
            render_policy_json,
            render_policy_markdown,
            render_policy_sarif,
        )

        if args.output:
            _protect_output(
                args.output,
                [
                    args.input,
                    args.policy,
                    args.public_key,
                    args.keyring,
                    args.secret_file,
                ],
            )
        result = check_policy(
            args.policy,
            args.input,
            secret=secret,
            public_key=args.public_key.read_bytes() if args.public_key else None,
            keyring=args.keyring,
        )
        renderer = {
            "json": render_policy_json,
            "markdown": render_policy_markdown,
            "sarif": render_policy_sarif,
        }[args.format]
        status = 0 if result["policy_passed"] else 1
    else:
        from aegismark.audit_diff import (
            diff_audits,
            render_diff_json,
            render_diff_markdown,
        )

        if args.output:
            _protect_output(args.output, [args.baseline, args.current])
        result = diff_audits(args.baseline, args.current)
        renderer = render_diff_json if args.format == "json" else render_diff_markdown
        status = int(args.fail_on_regression and result["has_regressions"])
    rendered = renderer(result)
    if args.output:
        atomic_write(args.output, rendered.encode("utf-8"))
    return {**result, "rendered_report": rendered}, status
