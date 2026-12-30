"""CLI adapters for deterministic trust audits and offline release bundles."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark._airgap_format import object_json
from aegismark._provenance_input import MAX_JSON_BYTES, bounded_read
from aegismark.io_utils import atomic_write
from aegismark.provenance_cli import _protect_output


def _keys(parser: Any) -> None:
    parser.add_argument("--keyring", type=Path)
    parser.add_argument("--public-key", type=Path, action="append", default=[])
    keys = parser.add_mutually_exclusive_group()
    keys.add_argument("--secret")
    keys.add_argument("--secret-file", type=Path)


def add_trust_command(operations: Any) -> None:
    parser = operations.add_parser("audit", help="offline key and receipt hygiene")
    parser.add_argument("--keyring", type=Path, required=True)
    for field in (
        "receipt",
        "checkpoint",
        "inclusion-proof",
        "consistency-proof",
        "capsule",
        "redacted-proof",
        "public-key",
    ):
        parser.add_argument("--" + field, type=Path, action="append", default=[])
    keys = parser.add_mutually_exclusive_group()
    keys.add_argument("--secret")
    keys.add_argument("--secret-file", type=Path)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--at-time", type=int, default=0)
    parser.add_argument(
        "--fail-on", choices=("none", "note", "warning", "error"), default="warning"
    )
    parser.add_argument(
        "--format", choices=("json", "markdown", "sarif", "html"), default="json"
    )
    parser.add_argument("--output", type=Path)


def add_bundle_commands(operations: Any) -> None:
    for operation in ("pack-airgap", "verify-airgap"):
        parser = operations.add_parser(
            operation, help="authenticated multi-proof release archive"
        )
        _keys(parser)
        parser.add_argument("--policy", type=Path)
        parser.add_argument("--output", type=Path, required=operation == "pack-airgap")
        if operation == "pack-airgap":
            parser.add_argument("--input-dir", type=Path, required=True)
            parser.add_argument("--signing-key", type=Path, required=True)
            parser.add_argument("--bindings", type=Path)
            parser.add_argument("--timestamp", type=int, default=0)
        else:
            parser.add_argument("--input", type=Path, required=True)
            parser.add_argument(
                "--format", choices=("json", "markdown", "html"), default="json"
            )


def _read(path: Path | None) -> dict[str, Any] | None:
    return None if path is None else object_json(bounded_read(path, MAX_JSON_BYTES))


def run(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    from aegismark.cli import _optional_secret

    paths: list[Path | None] = []
    for value in vars(args).values():
        if isinstance(value, Path) and value is not args.output:
            paths.append(value)
        elif isinstance(value, list):
            paths.extend(p for p in value if isinstance(p, Path))
    if args.output:
        _protect_output(args.output, paths)
    secret = _optional_secret(args)
    pins = [bounded_read(path, 4096) for path in args.public_key]
    if args.command == "trust":
        from aegismark.trust_audit import (
            audit_trust,
            render_trust_audit_html,
            render_trust_audit_json,
            render_trust_audit_markdown,
            render_trust_audit_sarif,
            trust_audit_exit_code,
        )

        result = audit_trust(
            args.keyring,
            receipts=args.receipt,
            checkpoints=args.checkpoint,
            inclusion_proofs=args.inclusion_proof,
            consistency_proofs=args.consistency_proof,
            capsules=args.capsule,
            redacted_proofs=args.redacted_proof,
            public_keys=pins,
            secret=secret,
            policy=_read(args.policy),
            at_time=args.at_time,
            fail_on=args.fail_on,
        )
        renderer = {
            "json": render_trust_audit_json,
            "markdown": render_trust_audit_markdown,
            "sarif": render_trust_audit_sarif,
            "html": render_trust_audit_html,
        }[args.format]
        rendered = renderer(result)
        status = trust_audit_exit_code(result, args.fail_on)
    else:
        from aegismark.airgap_bundle import (
            pack_airgap_bundle,
            render_airgap_report,
            verify_airgap_bundle,
        )

        if args.operation == "pack-airgap":
            return pack_airgap_bundle(
                args.input_dir,
                args.output,
                signing_key=bounded_read(args.signing_key, 4096),
                keyring=args.keyring,
                public_keys=pins,
                secret=secret,
                policy=_read(args.policy),
                bindings=_read(args.bindings),
                timestamp=args.timestamp,
            ), 0
        result = verify_airgap_bundle(
            args.input,
            public_keys=pins,
            keyring=args.keyring,
            secret=secret,
            policy=_read(args.policy),
        )
        rendered = render_airgap_report(result, args.format)
        status = 0 if result["verification_passed"] else 1
    if args.output:
        atomic_write(args.output, rendered.encode("utf-8"))
    return {**result, "rendered_report": rendered}, status
