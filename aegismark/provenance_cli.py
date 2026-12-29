"""Additive streaming and in-toto command groups for the stable v1 CLI."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.io_utils import atomic_write
from aegismark.stream import DEFAULT_CHUNK_SIZE


def add_commands(commands: Any) -> None:
    for group, operations in (
        ("stream", ("sign", "verify")),
        ("attest", ("export-intoto", "verify-intoto", "cosign", "verify-quorum")),
    ):
        parent = commands.add_parser(
            group,
            help="stream large files"
            if group == "stream"
            else "offline in-toto / DSSE",
        )
        subcommands = parent.add_subparsers(dest="operation", required=True)
        for operation in operations:
            sub = subcommands.add_parser(operation)
            if operation in {"cosign", "verify-quorum"}:
                from aegismark.quorum_cli import configure_attest

                configure_attest(sub, operation)
                continue
            sub.add_argument("--input", required=True, type=Path)
            keys = sub.add_mutually_exclusive_group()
            keys.add_argument("--secret")
            keys.add_argument("--secret-file", type=Path)
            if operation in {"sign", "export-intoto"}:
                sub.add_argument("--signing-key", type=Path, required=group == "attest")
                sub.add_argument("--output", type=Path, required=group == "attest")
            else:
                sub.add_argument("--public-key", type=Path)
                sub.add_argument("--keyring", type=Path)
            if group == "stream":
                sub.add_argument(
                    "--chunk-size",
                    type=int,
                    default=DEFAULT_CHUNK_SIZE if operation == "sign" else None,
                    help="chunk bytes; verification defaults to the signed chunk size",
                )
                if operation == "sign":
                    sub.add_argument("--owner", default="")
                    sub.add_argument("--timestamp", type=int)
                else:
                    sub.add_argument(
                        "--sidecar", "--receipt", dest="sidecar", type=Path
                    )
                    sub.add_argument("--max-reported-chunks", type=int, default=1024)
            elif operation == "export-intoto":
                sub.add_argument("--subject-name")


def _protect_output(path: Path, protected: list[Path | None]) -> None:
    for source in protected:
        if source is not None and (
            path.resolve() == source.resolve()
            or (path.exists() and source.exists() and path.samefile(source))
        ):
            raise ValueError(
                "output must not overwrite an input artifact, receipt or key file"
            )


def run(args: argparse.Namespace, secret: Secret | None) -> tuple[dict[str, Any], int]:
    if args.command == "attest" and args.operation in {"cosign", "verify-quorum"}:
        from aegismark.quorum_cli import run_attest

        return run_attest(args)
    if args.command == "stream":
        from aegismark.stream import sign_stream, verify_stream

        if args.operation == "sign":
            destination = args.output or Path(str(args.input) + ".aegismark.json")
            _protect_output(
                destination, [args.input, args.signing_key, args.secret_file]
            )
            return sign_stream(
                args.input,
                secret if args.signing_key is None else None,
                signing_key=args.signing_key.read_bytes() if args.signing_key else None,
                chunk_size=args.chunk_size,
                output=destination,
                owner=args.owner,
                timestamp=args.timestamp,
            ), 0
        result = verify_stream(
            args.input,
            secret,
            sidecar=args.sidecar,
            public_key=args.public_key.read_bytes() if args.public_key else None,
            keyring=args.keyring,
            chunk_size=args.chunk_size,
            max_reported_chunks=args.max_reported_chunks,
        )
    else:
        from aegismark.attest import export_intoto, read_intoto, verify_intoto

        if args.operation == "export-intoto":
            _protect_output(
                args.output, [args.input, args.signing_key, args.secret_file]
            )
            envelope = export_intoto(
                args.input,
                args.signing_key.read_bytes(),
                secret=secret,
                subject_name=args.subject_name,
            )
            atomic_write(args.output, canonical_json(envelope) + b"\n")
            return {"output": str(args.output), **envelope}, 0
        envelope = read_intoto(args.input)
        # Accept the JSON returned by export-intoto as well as its output file.
        result = verify_intoto(
            envelope,
            public_key=args.public_key.read_bytes() if args.public_key else None,
            keyring=args.keyring,
        )
    return result, 0 if result["verification_passed"] else 1
