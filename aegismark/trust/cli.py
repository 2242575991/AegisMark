"""Argument and JSON adapters for local trust and transparency workflows."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
from typing import Any

from aegismark.crypto.asymmetric import canonical_json
from aegismark.io_utils import atomic_write
from aegismark.trust._validation import strict_json, text
from aegismark.trust.keyring import Keyring, key_id
from aegismark.trust.proofs import (
    read_proof,
    verify_consistency_export,
    verify_inclusion_export,
)
from aegismark.trust.transparency import (
    TransparencyLog,
    verify_log,
)

MAX_RECEIPT_BYTES = 2 * 1024 * 1024


def add_commands(commands: Any) -> None:
    trust = commands.add_parser("trust", help="manage a local Ed25519 trust policy")
    operations = trust.add_subparsers(dest="operation", required=True)
    for operation in ("init", "add", "rotate", "revoke", "list"):
        sub = operations.add_parser(operation)
        sub.add_argument("--keyring", type=Path, required=True)
        if operation in {"add", "rotate"}:
            sub.add_argument("--public-key", type=Path, required=True)
            sub.add_argument("--label", required=operation == "add")
            sub.add_argument("--owner", required=operation == "add")
        if operation in {"rotate", "revoke"}:
            sub.add_argument("--key-id", required=True)
        if operation == "revoke":
            sub.add_argument("--reason", required=True)
        if operation in {"add", "rotate", "revoke"}:
            sub.add_argument("--timestamp", type=int)
    from aegismark.release_governance_cli import add_trust_command

    add_trust_command(operations)
    from aegismark.release_graph_cli import add_rotation_command

    add_rotation_command(operations)
    log = commands.add_parser("log", help="checkpointed receipt transparency evidence")
    operations = log.add_subparsers(dest="operation", required=True)
    for operation in ("append", "verify", "prove", "checkpoint"):
        sub = operations.add_parser(operation)
        sub.add_argument("--log", type=Path, required=True)
        if operation == "append":
            sub.add_argument("--artifact", type=Path, required=True)
            sub.add_argument("--receipt", type=Path, required=True)
            for field in ("modality", "owner", "asset-id", "key-id"):
                sub.add_argument("--" + field)
        if operation == "verify":
            sub.add_argument("--checkpoint", type=Path)
            sub.add_argument("--public-key", type=Path)
            sub.add_argument("--keyring", type=Path)
        if operation == "prove":
            sub.add_argument("--index", type=int, required=True)
        if operation in {"append", "checkpoint"}:
            sub.add_argument("--timestamp", type=int)
        if operation == "checkpoint":
            sub.add_argument("--signing-key", type=Path)
        if operation in {"prove", "checkpoint"}:
            sub.add_argument("--output", type=Path)
    for operation in (
        "prove-inclusion",
        "verify-inclusion",
        "prove-consistency",
        "verify-consistency",
    ):
        sub = operations.add_parser(operation)
        sub.add_argument("path", type=Path)
        if operation.startswith("prove-"):
            sub.add_argument("--output", type=Path)
        if operation == "prove-inclusion":
            sub.add_argument("--index", type=int, required=True)
        if operation == "prove-consistency":
            sub.add_argument("--from-size", type=int, required=True)
            sub.add_argument("--to-size", type=int)
        if operation == "verify-inclusion":
            sub.add_argument("--checkpoint", type=Path)
            sub.add_argument(
                "--trust-store", "--keyring", dest="trust_store", type=Path
            )
            sub.add_argument("--public-key", type=Path)


def _protect(output: Path, *inputs: Path | None) -> None:
    if output.resolve() in {p.resolve() for p in inputs if p is not None}:
        raise ValueError(
            "output must differ from artifacts, receipts, logs and key files"
        )


def run(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    if args.command == "trust" and args.operation == "simulate-rotation":
        from aegismark.release_graph_cli import run as run_rotation

        return run_rotation(args)
    if args.command == "trust" and args.operation == "audit":
        from aegismark.release_governance_cli import run as run_release_governance

        return run_release_governance(args)
    if args.command == "trust":
        if args.operation == "init":
            return Keyring.init_keyring(args.keyring).to_dict(), 0
        policy = Keyring(args.keyring)
        if args.operation in {"add", "rotate"}:
            _protect(args.keyring, args.public_key)
            public = args.public_key.read_bytes()
            if args.operation == "add":
                record = policy.add_key(
                    public, args.label, args.owner, created_at=args.timestamp
                )
            else:
                record = policy.rotate_key(
                    args.key_id,
                    public,
                    label=args.label,
                    owner=args.owner,
                    timestamp=args.timestamp,
                )
            return record.to_dict(), 0
        if args.operation == "revoke":
            return policy.revoke_key(
                args.key_id, args.reason, timestamp=args.timestamp
            ).to_dict(), 0
        return policy.to_dict(), 0

    if args.operation in {"verify-inclusion", "verify-consistency"}:
        document = read_proof(args.path)
        if args.operation == "verify-inclusion":
            result = verify_inclusion_export(
                document,
                checkpoint=args.checkpoint,
                keyring=args.trust_store,
                public_key=args.public_key.read_bytes() if args.public_key else None,
            )
        else:
            result = verify_consistency_export(document)
        return result, 0 if result["verification_passed"] else 1
    if args.operation in {"prove-inclusion", "prove-consistency"}:
        log = TransparencyLog(args.path)
        result = (
            log.prove_inclusion(args.index)
            if args.operation == "prove-inclusion"
            else log.prove_consistency(args.from_size, to_size=args.to_size)
        )
        if args.output:
            _protect(args.output, args.path, Path(str(args.path) + ".checkpoint.json"))
            atomic_write(args.output, canonical_json(result) + b"\n")
        return result, 0

    log = TransparencyLog(args.log)
    if args.operation == "verify":
        result = verify_log(
            args.log,
            checkpoint=args.checkpoint,
            public_key=args.public_key.read_bytes() if args.public_key else None,
            keyring=args.keyring,
        )
        return result, 0 if result["verification_passed"] else 1
    if args.operation == "prove":
        result = log.prove(args.index)
        if args.output:
            _protect(args.output, args.log, Path(str(args.log) + ".checkpoint.json"))
            atomic_write(args.output, canonical_json(result) + b"\n")
        return result, 0
    if args.operation == "checkpoint":
        output = args.output or Path(str(args.log) + ".checkpoint.json")
        _protect(output, args.log, args.signing_key)
        checkpoint = log.checkpoint(
            signing_key=args.signing_key.read_bytes() if args.signing_key else None,
            timestamp=args.timestamp,
            output=output,
        )
        return checkpoint.to_dict(), 0

    _protect(args.log, args.artifact, args.receipt)
    if args.receipt.stat().st_size > MAX_RECEIPT_BYTES:
        raise ValueError("receipt exceeds 2 MiB")
    raw = args.receipt.read_bytes()
    receipt = strict_json(raw)
    if not isinstance(receipt, dict):
        raise ValueError("receipt must be a JSON object")
    statement = receipt.get("statement", receipt)
    if not isinstance(statement, dict):
        raise ValueError("receipt statement must be a JSON object")
    pem = receipt.get("public_key_pem")
    signer = key_id(pem) if pem is not None else args.key_id
    if args.key_id is not None and signer != args.key_id:
        raise ValueError("key_id does not match the receipt's full public key")
    from aegismark.inspect import MAX_INSPECT_BYTES, detect_modality

    if args.artifact.stat().st_size > MAX_INSPECT_BYTES:
        raise ValueError("artifact exceeds the inspection size limit")
    result = log.append(
        artifact_path=args.artifact.as_posix(),
        modality=args.modality or detect_modality(args.artifact.read_bytes()),
        receipt_sha256=hashlib.sha256(raw).hexdigest(),
        owner=text(
            args.owner or statement.get("owner", statement.get("issuer")), "owner"
        ),
        asset_id=text(
            args.asset_id
            or statement.get("asset_id", statement.get("inventory_sha256")),
            "asset_id",
        ),
        key_id=text(signer, "key_id"),
        timestamp=args.timestamp,
    )
    return result, 0
