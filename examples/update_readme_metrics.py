"""Refresh bilingual verified metrics from measured JSON, always as UTF-8."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from aegismark.benchmark.runner import render_verified_metrics

START = "<!-- VERIFIED_METRICS_START -->"
END = "<!-- VERIFIED_METRICS_END -->"


def main() -> None:
    """Update only the delimited metric blocks in the repository READMEs."""
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report",
        type=Path,
        default=root / "examples/benchmark_results/benchmark.json",
    )
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    for name, language in (("README.md", "zh"), ("README_EN.md", "en")):
        path = root / name
        text = path.read_text(encoding="utf-8")
        if text.count(START) != 1 or text.count(END) != 1:
            raise ValueError(f"{name}: expected exactly one verified metrics block")
        before, rest = text.split(START)
        _, after = rest.split(END)
        metrics = render_verified_metrics(report, language)
        path.write_text(
            before + START + "\n" + metrics + "\n" + END + after,
            encoding="utf-8",
            newline="\n",
        )


if __name__ == "__main__":
    main()
