"""Additive CLI wiring for witness signatures and release policy matrices."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.io_utils import atomic_write
from aegismark.provenance_cli import _protect_output


def configure_attest(sub: Any, operation: str) -> None:
    sub.set_defaults(secret=None, secret_file=None)
    sub.add_argument("--input", required=True, type=Path)
    sub.add_argument("--public-key", action="append", type=Path, default=[])
    sub.add_argument("--keyring", type=Path)
    sub.add_argument("--output", type=Path, required=operation == "cosign")
    if operation == "cosign":
        sub.add_argument("--signing-key", type=Path, required=True)
        return
    sub.add_argument("--threshold", "--min-signers", type=int)
    sub.add_argument("--distinct-owners", action="store_true", default=None)
    sub.add_argument("--required-role", action="append")
    sub.add_argument("--signer-metadata", type=Path)
    sub.add_argument("--policy", "--quorum-policy", type=Path)
    sub.add_argument("--fail-on-revoked-cosigner", action="store_true", default=None)
    sub.add_argument("--format", choices=("json", "markdown", "sarif"), default="json")


def add_matrix(operations: Any) -> None:
    sub = operations.add_parser("matrix", help="multi-environment release readiness")
    profiles = sub.add_mutually_exclusive_group(required=True)
    profiles.add_argument("--profiles", type=Path)
    profiles.add_argument("--profile", action="append", metavar="NAME=POLICY.json")
    inputs = sub.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--input", "--evidence", action="append", metavar="NAME=PATH")
    inputs.add_argument("--evidence-manifest", type=Path)
    sub.add_argument(
        "--format", choices=("json", "markdown", "sarif", "html"), default="json"
    )
    sub.add_argument("--output", type=Path)
    keys = sub.add_mutually_exclusive_group()
    keys.add_argument("--secret")
    keys.add_argument("--secret-file", type=Path)
    sub.add_argument("--public-key", type=Path)
    sub.add_argument("--keyring", type=Path)


def _pairs(values: list[str]) -> dict[str, Path]:
    result = {}
    for value in values:
        name, separator, path = value.partition("=")
        if not separator or not name.strip() or not path.strip():
            raise ValueError("use a nonblank NAME=PATH for each named input")
        if name in result:
            raise ValueError("duplicate named input: " + name)
        result[name] = Path(path)
    return result


def run_attest(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    from aegismark.policy_matrix import _object
    from aegismark.quorum import (
        cosign_intoto,
        render_quorum_json,
        render_quorum_markdown,
        render_quorum_sarif,
        validate_quorum_policy,
        verify_quorum,
    )

    protected = [args.input, args.keyring, *args.public_key]
    if args.operation == "cosign":
        protected.append(args.signing_key)
        _protect_output(args.output, protected)
        result = cosign_intoto(
            args.input,
            args.signing_key.read_bytes(),
            public_keys=[p.read_bytes() for p in args.public_key],
            keyring=args.keyring,
        )
        atomic_write(args.output, canonical_json(result) + b"\n")
        return {"output": str(args.output), **result}, 0
    protected.extend([args.policy, args.signer_metadata])
    if args.output:
        _protect_output(args.output, protected)
    policy = _object(args.policy) if args.policy else {}
    for name in ("threshold", "distinct_owners", "fail_on_revoked_cosigner"):
        if getattr(args, name) is not None:
            policy[name] = getattr(args, name)
    if args.required_role is not None:
        policy["required_roles"] = args.required_role
    if args.signer_metadata:
        policy["signer_metadata"] = _object(args.signer_metadata)
    config = validate_quorum_policy(policy)
    result = verify_quorum(
        args.input,
        public_keys=[p.read_bytes() for p in args.public_key],
        keyring=args.keyring,
        **config,
    )
    rendered = {
        "json": render_quorum_json,
        "markdown": render_quorum_markdown,
        "sarif": render_quorum_sarif,
    }[args.format](result)
    if args.output:
        atomic_write(args.output, rendered.encode("utf-8"))
    return {**result, "rendered_report": rendered}, int(
        not result["verification_passed"]
    )


def run_matrix(
    args: argparse.Namespace,
    secret: Secret | None,
) -> tuple[dict[str, Any], int]:
    from aegismark.policy_matrix import (
        _object,
        evaluate_policy_matrix,
        render_matrix_html,
        render_matrix_json,
        render_matrix_markdown,
        render_matrix_sarif,
    )

    protected = [
        args.profiles,
        args.evidence_manifest,
        args.public_key,
        args.keyring,
        args.secret_file,
    ]
    if args.profiles:
        profiles = _object(args.profiles)
    else:
        profile_paths = _pairs(args.profile)
        protected.extend(profile_paths.values())
        profiles = {name: _object(path) for name, path in profile_paths.items()}
    if args.evidence_manifest:
        evidence = _object(args.evidence_manifest)
        evidence = {
            name: args.evidence_manifest.parent / value
            if isinstance(value, str)
            else value
            for name, value in evidence.items()
        }
    else:
        evidence = _pairs(args.input)
    for value in evidence.values():
        if isinstance(value, (str, Path)):
            path = Path(value)
            protected.extend(
                [
                    path,
                    Path(str(path) + ".aegismark.json"),
                    Path(str(path) + ".aegismark-dataset-stream.json"),
                ]
            )
            if path.name.endswith(".aegismark-dataset-stream.json"):
                protected.append(
                    Path(str(path)[: -len(".aegismark-dataset-stream.json")])
                )
            if path.name.endswith(".aegismark.json"):
                protected.append(Path(str(path)[: -len(".aegismark.json")]))
            if (
                args.output
                and path.is_dir()
                and args.output.resolve().is_relative_to(path.resolve())
            ):
                raise ValueError("matrix output must be outside evidence directories")
    if args.output:
        _protect_output(args.output, protected)
    result = evaluate_policy_matrix(
        profiles,
        evidence,
        secret=secret,
        public_key=args.public_key.read_bytes() if args.public_key else None,
        keyring=args.keyring,
    )
    rendered = {
        "json": render_matrix_json,
        "markdown": render_matrix_markdown,
        "sarif": render_matrix_sarif,
        "html": render_matrix_html,
    }[args.format](result)
    if args.output:
        atomic_write(args.output, rendered.encode("utf-8"))
    return {**result, "rendered_report": rendered}, int(not result["matrix_passed"])
