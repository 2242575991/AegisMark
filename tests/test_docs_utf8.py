"""Publication metadata and generated metrics remain valid UTF-8."""

from __future__ import annotations

import json
from pathlib import Path

from aegismark import __version__
from aegismark.benchmark.runner import render_verified_metrics

ROOT = Path(__file__).resolve().parents[1]
IGNORED = {
    ".git",
    ".venv",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "build",
    "dist",
    "dist_check",
}


def test_repository_text_is_utf8_without_placeholder_corruption() -> None:
    paths = [
        path
        for path in ROOT.rglob("*")
        if path.is_file()
        and not IGNORED.intersection(path.relative_to(ROOT).parts)
        and (
            path.suffix in {".md", ".toml", ".py", ".yml", ".cff"}
            or path.name == "NOTICE"
        )
    ]
    assert paths and ROOT / "CITATION.cff" in paths
    for path in paths:
        text = path.read_text(encoding="utf-8")
        assert "?" * 4 not in text, str(path)
        for marker in ("\ufffd", "\u00ef\u00bf\u00bd", "\u951f\u65a4\u62f7"):
            assert marker not in text, str(path)


def test_readme_metrics_match_measured_benchmark() -> None:
    report = json.loads(
        (ROOT / "examples/benchmark_results/benchmark.json").read_text(encoding="utf-8")
    )
    start, end = "<!-- VERIFIED_METRICS_START -->", "<!-- VERIFIED_METRICS_END -->"
    for name, language in (("README.md", "zh"), ("README_EN.md", "en")):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert text.count(start) == text.count(end) == 1
        block = text.split(start)[1].split(end)[0].strip()
        assert block == render_verified_metrics(report, language)
        assert "**36/36**" in block and "10⁻⁶" in block


def test_verified_author_metadata_and_release_version() -> None:
    for name in (
        "AUTHORS.md",
        "README.md",
        "README_EN.md",
        "docs/COMPETITION_CHECKLIST.md",
        "CITATION.cff",
        "NOTICE",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        for value in (
            "梁子恒",
            "Ziheng Liang",
            "2242575991@qq.com",
            "陈立全",
            "Liquan Chen",
            "Lqchen@seu.edu.cn",
            "开源安全奖励计划",
        ):
            assert value in text, (name, value)
        assert "garbled" not in text and "pending author confirmation" not in text
    assert __version__ == "0.3.0"
    assert 'version = "' + __version__ + '"' in (ROOT / "pyproject.toml").read_text(
        encoding="utf-8"
    )
    assert "version: " + __version__ in (ROOT / "CITATION.cff").read_text(
        encoding="utf-8"
    )
