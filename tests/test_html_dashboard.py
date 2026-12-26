"""Live dashboard evidence stays portable, measured and independently inspectable."""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import io
import json
import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from PIL import Image

from aegismark import __version__
from aegismark.benchmark.runner import run_benchmark
from aegismark.report.html_dashboard import render_dashboard, residual_heatmap

KEY = "aegismark-benchmark-demo-key"


class DashboardParser(HTMLParser):
    """Inventory resources and interactive controls without browser dependencies."""

    def __init__(self, document: str) -> None:
        super().__init__()
        self.images: list[str] = []
        self.resources: list[str] = []
        self.ids: set[str] = set()
        self.matrix_rows: list[dict[str, str | None]] = []
        self.chart_rows: list[dict[str, str | None]] = []
        self.feed(document)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if values.get("id"):
            self.ids.add(str(values["id"]))
        for field in ("src", "href"):
            if values.get(field):
                self.resources.append(str(values[field]))
        if tag == "img":
            self.images.append(str(values["src"]))
        if tag == "tr" and values.get("class") == "matrix-row":
            self.matrix_rows.append(values)
        if tag == "g" and "chart-row" in str(values.get("class", "")).split():
            self.chart_rows.append(values)


def _embedded_record(document: str) -> dict[str, Any]:
    match = re.search(
        r'<script\s+id="audit-data"\s+type="application/json">(.*?)</script>',
        document,
        re.DOTALL,
    )
    assert match is not None
    return json.loads(match.group(1))


@pytest.fixture(scope="module")
def live_dashboard(
    tmp_path_factory: pytest.TempPathFactory,
) -> tuple[str, dict[str, Any], Path]:
    directory = tmp_path_factory.mktemp("live-audit")
    report = run_benchmark(directory, secret=KEY, owner="SEU-CyberSec")
    document = render_dashboard(report, directory / "fixtures")
    return document, report, directory


def test_dashboard_uses_all_live_metrics_and_protocol(
    live_dashboard: tuple[str, dict[str, Any], Path],
) -> None:
    document, report, _ = live_dashboard
    assert _embedded_record(document) == report
    assert report["config"]["owner"] == "SEU-CyberSec"
    assert report["config"]["key_profile"] == "CALLER_SUPPLIED"
    assert report["summary"]["image_cases"] == 60
    assert report["summary"]["source_expectations_met"] == 8
    assert KEY not in document
    for value in (
        __version__,
        "21-byte payload",
        "48-bit HMAC-SHA256",
        "Hamming(8,4)",
        "rectangular interleaving",
        "96-bit pilot",
        "Bonferroni",
        "p &lt; 1e-6",
    ):
        assert value in re.sub(r"\s+", " ", document)
    total = report["summary"]["image_recovered"]
    assert f'<strong id="recovery-total">{total}/60</strong>' in document
    for sample in report["samples"]:
        assert f"{sample['embedding_psnr_db']:.2f} dB" in document
        assert f"{sample['embedding_ssim']:.4f}" in document
    assert report["tamper"]["mask_iou"] == 1.0
    assert "Pixel IoU 1.00" in document


def test_portable_pngs_svg_matrix_and_size(
    live_dashboard: tuple[str, dict[str, Any], Path],
) -> None:
    document, report, _ = live_dashboard
    parser = DashboardParser(document)
    assert len(document.encode("utf-8")) < 2_500_000
    assert len(parser.images) == 13
    assert all(resource.startswith(("data:", "#")) for resource in parser.resources)
    assert "fetch(" not in document and "@import" not in document
    for uri in parser.images:
        prefix, encoded = uri.split(",", 1)
        assert prefix == "data:image/png;base64"
        data = base64.b64decode(encoded, validate=True)
        with Image.open(io.BytesIO(data)) as image:
            assert image.format == "PNG" and image.size == (256, 256)
            image.verify()
    assert len(parser.matrix_rows) == len(parser.chart_rows) == 60
    expected = {(row["sample"], row["attack"]) for row in report["image_results"]}
    for rows in (parser.matrix_rows, parser.chart_rows):
        assert {(row["data-sample"], row["data-attack"]) for row in rows} == expected
    assert "<svg " in document and "Raw bit accuracy" in document
    assert "∞" in document and "Geometry-changing crops are n/a" in document
    assert {
        "sample-filter",
        "attack-filter",
        "verdict-filter",
        "case-search",
        "reset-filters",
        "case-count",
        "download-json",
    }.issubset(parser.ids)
    assert "addEventListener('change', applyFilters)" in document
    assert "addEventListener('input', applyFilters)" in document
    assert "aria-sort" in document and "rows.sort" in document


def test_source_ast_hashes_and_tamper_mask_are_real(
    live_dashboard: tuple[str, dict[str, Any], Path],
) -> None:
    document, report, directory = live_dashboard
    fixture = directory / "fixtures"
    hashes = []
    for name in ("literal_catalog_source.py", "literal_catalog_marked.py"):
        tree = ast.dump(
            ast.parse((fixture / name).read_text(encoding="utf-8")),
            include_attributes=False,
        )
        hashes.append(hashlib.sha256(tree.encode("utf-8")).hexdigest())
    assert hashes[0] == hashes[1] and hashes[0] in document
    code = next(
        row
        for row in report["source_results"]
        if row["modality"] == "code_400_literals"
    )
    assert code["ast_sha256_before"] == hashes[0] == code["ast_sha256_after"]
    assert code["channel"] == "structural-quotes" and code["recovery_success"]
    truncated = next(
        row for row in report["source_results"] if row["attack"] == "tail_truncate30"
    )
    assert truncated["recovery_success"] and truncated["authenticated"]
    assert sum(not row["recovery_success"] for row in report["source_results"]) == 2
    with Image.open(fixture / "tamper_mask.png") as image:
        mask = np.asarray(image) > 0
    assert float(mask.mean()) == report["tamper"]["tampered_ratio"]
    assert json.dumps(report["tamper"]["boxes"]) in document
    assert "evidence lost" in document


def test_failed_measurements_are_not_replaced_with_success(
    live_dashboard: tuple[str, dict[str, Any], Path],
) -> None:
    _, report, directory = live_dashboard
    failed = copy.deepcopy(report)
    failed["summary"]["image_recovered"] = 0
    for row in failed["image_results"]:
        row["recovery_success"] = False
        row["authenticated"] = False
        row["p_value"] = 1.0
    document = render_dashboard(failed, directory / "fixtures")
    assert '<strong id="recovery-total">0/60</strong>' in document
    assert document.count('class="chart-row failed"') == 60
    assert _embedded_record(document)["summary"]["image_recovered"] == 0


def test_audio_and_bundle_evidence_is_measured(live_dashboard) -> None:
    document, report, directory = live_dashboard
    assert report["summary"]["audio_expectations_met"] == 12
    assert report["summary"]["bundle_expectations_met"] == 8
    assert len(report["audio_results"]) == 12 and len(report["bundle_results"]) == 8
    assert all(row["wrong_key_rejected"] for row in report["audio_results"])
    assert all(row["snr_db"] > 28 for row in report["audio_results"])
    for row in report["audio_results"]:
        assert row["recovery_success"] == row["expected_recovery"]
        assert row["content_matches"] is (row["attack"] in {"none", "riff_recontainer"})
    assert 'id="audio-provenance"' in document
    assert 'id="multimodal-bundle"' in document
    assert not list(directory.glob(".bundle-evidence-*"))
    assert not list(directory.rglob("*.pem"))
    assert not list(directory.rglob("*.wav"))


def test_owner_is_escaped_and_json_roundtrips(
    live_dashboard: tuple[str, dict[str, Any], Path],
) -> None:
    _, report, directory = live_dashboard
    changed = copy.deepcopy(report)
    owner = "<publisher>&梁子恒"
    changed["config"]["owner"] = owner
    document = render_dashboard(changed, directory / "fixtures")
    assert owner not in document
    assert "&lt;publisher&gt;&amp;梁子恒" in document
    assert _embedded_record(document)["config"]["owner"] == owner


def test_residual_heatmap_zero_and_clipping() -> None:
    source = Image.new("RGB", (16, 16), (100, 100, 100))
    assert residual_heatmap(source, source).getpixel((0, 0)) == (20, 34, 53)
    changed = Image.new("RGB", (16, 16), (120, 120, 120))
    assert residual_heatmap(source, changed).getpixel((0, 0)) == (255, 239, 208)
    with pytest.raises(ValueError, match="equal dimensions"):
        residual_heatmap(source, source.resize((8, 8)))


def test_html_report_cli_key_file_and_utf8_output(tmp_path: Path) -> None:
    output, key = tmp_path / "审计报告/dashboard.html", tmp_path / "key.txt"
    key.write_text(KEY + "\n", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "aegismark",
            "html-report",
            "--output",
            str(output),
            "--secret-file",
            str(key),
            "--strength",
            "28",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    metadata = json.loads(result.stdout)
    assert metadata["size_bytes"] == output.stat().st_size < 2_500_000
    assert metadata["summary"]["image_cases"] == 60
    document = output.read_text(encoding="utf-8")
    assert "神盾印" in document and KEY not in document
    assert _embedded_record(document)["config"]["owner"] == "SEU-CyberSec"


def test_html_report_cli_invalid_strength_leaves_no_output(tmp_path: Path) -> None:
    output = tmp_path / "invalid.html"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "aegismark",
            "html-report",
            "--output",
            str(output),
            "--secret",
            KEY,
            "--strength",
            "nan",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=30,
    )
    assert result.returncode == 2
    assert "error" in json.loads(result.stderr) and not output.exists()


@pytest.mark.parametrize("section", ["pdf-provenance", "universal-inspector"])
def test_pdf_and_inspector_sections_contain_live_evidence(
    live_dashboard, section
) -> None:
    document, report, directory = live_dashboard
    assert section in DashboardParser(document).ids
    assert (
        report["summary"]["pdf_cases"]
        == report["summary"]["pdf_expectations_met"]
        == 12
    )
    assert (
        report["summary"]["inspect_cases"]
        == report["summary"]["inspect_verified"]
        == 10
    )
    assert report["summary"]["jsonld_receipts_preserved"] == 10
    assert {r["modality"] for r in report["inspect_results"]} == {
        "image",
        "svg",
        "audio",
        "pdf",
        "source",
        "sbom",
        "bundle",
        "docx",
        "xlsx",
        "pptx",
    }
    assert all(
        r["verification_passed"] == r["expected_verification"]
        for r in report["pdf_results"]
    )
    assert "C2PA-inspired JSON-LD" in document and "not a C2PA manifest" in document
    assert not list(directory.glob(".document-evidence-*"))


def test_pdf_dashboard_does_not_hide_failed_expectations(live_dashboard) -> None:
    _, report, directory = live_dashboard
    changed = copy.deepcopy(report)
    changed["pdf_results"][0]["verification_passed"] = False
    changed["summary"]["pdf_expectations_met"] = 11
    changed["inspect_results"][0]["verification_passed"] = False
    changed["summary"]["inspect_verified"] = 6
    document = render_dashboard(changed, directory / "fixtures")
    assert (
        "Measured expectations 11/12" in document
        and "Measured verified 6/10" in document
    )
    assert _embedded_record(document)["pdf_results"][0]["verification_passed"] is False


def test_legacy_dashboard_has_no_fabricated_pdf_measurements(live_dashboard) -> None:
    _, report, directory = live_dashboard
    changed = copy.deepcopy(report)
    changed.pop("pdf_results")
    changed.pop("inspect_results")
    for field in (
        "pdf_cases",
        "pdf_expectations_met",
        "inspect_cases",
        "inspect_verified",
    ):
        changed["summary"].pop(field)
    document = render_dashboard(changed, directory / "fixtures")
    assert "Measured expectations n/a/n/a" in document
    assert "Measured verified n/a/n/a" in document


@pytest.mark.parametrize("section", ["office-provenance", "directory-auditor"])
def test_office_and_directory_audit_live_evidence(live_dashboard, section) -> None:
    document, report, _ = live_dashboard
    assert section in DashboardParser(document).ids
    assert (
        report["summary"]["office_cases"]
        == report["summary"]["office_expectations_met"]
        == 48
    )
    assert (
        report["summary"]["audit_cases"]
        == report["summary"]["audit_expectations_met"]
        == 3
    )
    assert all(row["document_parts_preserved"] for row in report["office_results"])
    assert all(
        row["exit_code"] == row["expected_exit_code"] for row in report["audit_results"]
    )
    assert report["audit_sample"]["summary"]["status_counts"]["verified"] == 10
    assert set(report["audit_sample"]["summary"]["modalities"]) == {
        "image",
        "source",
        "svg",
        "audio",
        "pdf",
        "sbom",
        "bundle",
        "docx",
        "xlsx",
        "pptx",
    }


def test_office_dashboard_retains_failed_and_missing_measurements(
    live_dashboard,
) -> None:
    _, report, directory = live_dashboard
    changed = copy.deepcopy(report)
    changed["office_results"][0]["verification_passed"] = False
    changed["summary"]["office_expectations_met"] = 47
    changed["summary"]["audit_expectations_met"] = 2
    document = render_dashboard(changed, directory / "fixtures")
    assert "Measured Office expectations 47/48" in document
    assert "Measured audit expectations 2/3" in document
    assert not _embedded_record(document)["office_results"][0]["verification_passed"]
    for key in (
        "office_cases",
        "office_expectations_met",
        "audit_cases",
        "audit_expectations_met",
    ):
        changed["summary"].pop(key)
    document = render_dashboard(changed, directory / "fixtures")
    assert "Measured Office expectations n/a/n/a" in document
    assert "Measured audit expectations n/a/n/a" in document
