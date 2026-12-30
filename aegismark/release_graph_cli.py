"""CLI adapters for release DAGs and read-only key rotation simulation."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark._custody_format import document, nonblank
from aegismark._provenance_input import bounded_read, read_json
from aegismark.io_utils import atomic_write
from aegismark.provenance_cli import _protect_output


def _reports(parser: Any) -> None:
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--format", choices=("json", "markdown", "sarif", "html"), default="json"
    )
    parser.add_argument("--public-key", type=Path, action="append", default=[])


def add_commands(commands: Any) -> None:
    operations = commands.add_parser(
        "release-graph", help="signed multi-artifact release DAG"
    ).add_subparsers(dest="operation", required=True)
    for name in ("build", "verify"):
        parser = operations.add_parser(name)
        _reports(parser)
        parser.add_argument("--input", type=Path, required=True)
        parser.add_argument("--keyring", type=Path)
        if name == "build":
            parser.add_argument("--signing-key", type=Path, required=True)
            parser.add_argument("--graph-id", required=True)
            parser.add_argument("--timestamp", type=int, default=0)
        else:
            parser.add_argument("--expected-graph-digest")
            parser.add_argument("--expected-graph-id")
            parser.add_argument("--expected-artifacts", type=Path)
            parser.add_argument("--artifact-paths", type=Path)


def add_rotation_command(operations: Any) -> None:
    parser = operations.add_parser(
        "simulate-rotation", help="dry-run candidate trust policy"
    )
    _reports(parser)
    parser.add_argument(
        "--keyring", "--baseline-keyring", dest="keyring", type=Path, required=True
    )
    parser.add_argument("--candidate-keyring", type=Path, required=True)
    parser.add_argument("--input", "--corpus", dest="input", type=Path, required=True)
    parser.add_argument("--at-time", type=int, default=0)
    parser.add_argument("--sunsets", type=Path)
    parser.add_argument("--fail-on-quorum-loss", action="store_true")


def run(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    paths: list[Path | None] = [
        v for k, v in vars(args).items() if k != "output" and isinstance(v, Path)
    ]
    paths.extend(args.public_key)
    pins = [bounded_read(path, 4096) for path in args.public_key]
    if args.command == "trust":
        from aegismark import trust_rotation_sim as module

        corpus = read_json(args.input)
        if not isinstance(corpus, list):
            raise ValueError("corpus must be an array")
        # Manifest paths are relative to the manifest, not the process cwd.
        for row in corpus:
            if isinstance(row, dict):
                for field in ("path", "document"):
                    if isinstance(row.get(field), str):
                        resolved = args.input.parent / row[field]
                        row[field] = str(resolved)
                        paths.append(resolved)
        if args.output:
            _protect_output(args.output, paths)
        result = module.simulate_rotation(
            args.keyring,
            args.candidate_keyring,
            corpus,
            at_time=args.at_time,
            sunsets=document(args.sunsets) if args.sunsets else None,
            public_keys=pins,
        )
        rendered = getattr(module, "render_rotation_" + args.format)(result)
        status = module.rotation_exit_code(result, args.fail_on_quorum_loss)
    else:
        from aegismark import release_graph as graph

        artifact_paths = (
            document(args.artifact_paths)
            if args.operation == "verify" and args.artifact_paths
            else None
        )
        if artifact_paths is not None:
            artifact_paths = {
                nid: str(args.artifact_paths.parent / nonblank(path, "artifact path"))
                for nid, path in artifact_paths.items()
            }
            paths.extend(Path(p) for p in artifact_paths.values())
        if args.output:
            _protect_output(args.output, paths)
        if args.operation == "build":
            manifest = document(args.input)
            if set(manifest) != {"nodes", "deliverables"}:
                raise ValueError("graph manifest requires nodes and deliverables")
            result = graph.build_release_graph(
                manifest["nodes"],
                bounded_read(args.signing_key, 4096),
                graph_id=args.graph_id,
                deliverables=manifest["deliverables"],
                timestamp=args.timestamp,
                keyring=args.keyring,
            )
            if args.output:
                atomic_write(
                    args.output, graph.render_release_graph_json(result).encode("utf-8")
                )
            return {
                **result,
                "rendered_report": getattr(
                    graph, "render_release_graph_" + args.format
                )(result),
            }, 0
        result = graph.verify_release_graph(
            args.input,
            public_keys=pins,
            keyring=args.keyring,
            expected_graph_digest=args.expected_graph_digest,
            expected_graph_id=args.expected_graph_id,
            expected_artifacts=document(args.expected_artifacts)
            if args.expected_artifacts
            else None,
            artifact_paths=artifact_paths,
        )
        rendered = getattr(graph, "render_release_graph_" + args.format)(result)
        status = 0 if result["verification_passed"] else 1
    if args.output:
        atomic_write(args.output, rendered.encode("utf-8"))
    return {**result, "rendered_report": rendered}, status
