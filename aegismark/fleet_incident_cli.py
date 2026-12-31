"""CLI adapters for fleet regression and read-only incident tracing."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from aegismark._custody_format import nonblank
from aegismark._provenance_input import bounded_read, read_json
from aegismark.io_utils import atomic_write
from aegismark.provenance_cli import _protect_output


def _report(parser: Any) -> None:
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--format", choices=("json", "markdown", "sarif", "html"), default="json"
    )


def add_commands(commands: Any) -> None:
    fleet = commands.add_parser(
        "fleet-benchmark", help="signed ten-modality regression matrix"
    ).add_subparsers(dest="operation", required=True)
    run = fleet.add_parser("run")
    _report(run)
    run.add_argument("--signing-key", type=Path, required=True)
    run.add_argument("--seed", type=int, default=2027)
    run.add_argument("--timestamp", type=int, default=0)
    compare = fleet.add_parser("compare")
    _report(compare)
    compare.add_argument("--baseline", type=Path, required=True)
    compare.add_argument("--candidate", type=Path, required=True)
    compare.add_argument("--keyring", type=Path)
    compare.add_argument("--public-key", type=Path, action="append", default=[])
    compare.add_argument("--ber-tolerance", type=float, default=0.0)
    compare.add_argument("--fail-on-ber-regression", action="store_true")
    trace = (
        commands.add_parser(
            "incident", help="authenticated incident blast-radius trace"
        )
        .add_subparsers(dest="operation", required=True)
        .add_parser("trace")
    )
    _report(trace)
    trace.add_argument("--input", "--corpus", dest="input", type=Path, required=True)
    trace.add_argument("--keyring", type=Path, required=True)
    trace.add_argument("--public-key", type=Path, action="append", default=[])
    trace.add_argument("--indicators", type=Path)
    for field in ("artifact-sha256", "key-id", "dataset-digest", "component"):
        trace.add_argument("--" + field, action="append", default=[])
    trace.add_argument("--fail-on-impact", action="store_true")


def run(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    paths: list[Path | None] = [
        v for k, v in vars(args).items() if k != "output" and isinstance(v, Path)
    ]
    paths.extend(getattr(args, "public_key", []))
    pins = [bounded_read(path, 4096) for path in getattr(args, "public_key", [])]
    if args.command == "incident":
        from aegismark import incident_trace as incident

        corpus = read_json(args.input)
        if not isinstance(corpus, list):
            raise ValueError("incident corpus must be an array")
        for row in corpus:
            if isinstance(row, dict):
                for field in ("document", "path"):
                    if isinstance(row.get(field), str):
                        resolved = args.input.parent / nonblank(row[field], field)
                        row[field] = str(resolved)
                        paths.append(resolved)
        indicators = read_json(args.indicators) if args.indicators else []
        if not isinstance(indicators, list):
            raise ValueError("indicators must be an array")
        for field in ("artifact_sha256", "key_id", "dataset_digest", "component"):
            indicators.extend(
                {"kind": field, "value": value} for value in getattr(args, field)
            )
        if args.output:
            _protect_output(args.output, paths)
        result = incident.trace_incident(
            corpus, indicators, keyring=args.keyring, public_keys=pins
        )
        rendered = getattr(incident, "render_incident_" + args.format)(result)
        status = incident.incident_exit_code(result, args.fail_on_impact)
    else:
        from aegismark import fleet_benchmark as fleet

        if args.output:
            _protect_output(args.output, paths)
        if args.operation == "run":
            result = fleet.run_fleet_benchmark(
                bounded_read(args.signing_key, 4096),
                seed=args.seed,
                timestamp=args.timestamp,
            )
            status = 0
        else:
            result = fleet.compare_fleet_benchmarks(
                args.baseline,
                args.candidate,
                public_keys=pins,
                keyring=args.keyring,
                ber_tolerance=args.ber_tolerance,
            )
            status = fleet.fleet_benchmark_exit_code(
                result, args.fail_on_ber_regression
            )
        rendered = getattr(fleet, "render_fleet_" + args.format)(result)
    if args.output:
        atomic_write(args.output, rendered.encode("utf-8"))
    return {**result, "rendered_report": rendered}, status
