"""Additive bounded-memory dataset CLI operations."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark.crypto.payload import Secret
from aegismark.dataset_stream import (
    DEFAULT_MAX_LINE_BYTES,
    profile_jsonl_corpus,
    render_corpus_profile,
    stream_sign_jsonl,
    stream_verify_jsonl,
)
from aegismark.io_utils import atomic_write
from aegismark.provenance_cli import _protect_output


def add_commands(operations: Any) -> None:
    from aegismark.governance_cli import _keys

    for name in ("stream-sign", "stream-verify", "profile"):
        sub = operations.add_parser(name, help="bounded-memory JSONL " + name)
        sub.add_argument("--input", required=True, type=Path)
        sub.add_argument("--max-line-bytes", type=int, default=DEFAULT_MAX_LINE_BYTES)
        if name == "profile":
            sub.set_defaults(secret=None, secret_file=None)
            sub.add_argument("--format", choices=("json", "markdown"), default="json")
            sub.add_argument("--output", type=Path)
        else:
            _keys(sub, signing=name == "stream-sign")
            if name == "stream-sign":
                sub.add_argument("--output", type=Path)
                sub.add_argument("--owner", default="")
                sub.add_argument("--timestamp", type=int)
            else:
                sub.add_argument("--sidecar", "--receipt", dest="sidecar", type=Path)
                sub.add_argument("--max-reported-rows", type=int, default=1024)


def run(args: argparse.Namespace, secret: Secret | None) -> tuple[dict[str, Any], int]:
    if args.operation == "stream-sign":
        output = args.output or Path(str(args.input) + ".aegismark-dataset-stream.json")
        _protect_output(output, [args.input, args.signing_key, args.secret_file])
        return stream_sign_jsonl(
            args.input,
            secret,
            signing_key=args.signing_key.read_bytes() if args.signing_key else None,
            max_line_bytes=args.max_line_bytes,
            output=output,
            owner=args.owner,
            timestamp=args.timestamp,
        ), 0
    if args.operation == "stream-verify":
        result = stream_verify_jsonl(
            args.input,
            secret,
            sidecar=args.sidecar,
            public_key=args.public_key.read_bytes() if args.public_key else None,
            keyring=args.keyring,
            max_line_bytes=args.max_line_bytes,
            max_reported_rows=args.max_reported_rows,
        )
        return result, 0 if result["verification_passed"] else 1
    if args.output:
        _protect_output(args.output, [args.input])
    result = profile_jsonl_corpus(args.input, max_line_bytes=args.max_line_bytes)
    rendered = render_corpus_profile(result, args.format)
    if args.output:
        atomic_write(args.output, rendered.encode("utf-8"))
    return {**result, "rendered_report": rendered}, 0
