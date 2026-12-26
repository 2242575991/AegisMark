"""Unit tests for the zero-CDN bilingual GitHub Pages static portal builder."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from aegismark import __version__
from scripts.build_pages_site import (
    PAGES_URL,
    REPO_URL,
    ROOT,
    build_pages_site,
    extract_audit_record,
    render_portal_index,
)


class StaticResourceParser(HTMLParser):
    """Collect external resource attributes and key DOM landmarks."""

    def __init__(self, document: str) -> None:
        super().__init__()
        self.external_loads: list[tuple[str, str]] = []
        self.iframes: list[str] = []
        self.links: list[str] = []
        self.lang_modes: set[str] = set()
        self.ids: set[str] = set()
        self.feed(document)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if values.get("id"):
            self.ids.add(str(values["id"]))
        if values.get("data-set-mode"):
            self.lang_modes.add(str(values["data-set-mode"]))
        if tag == "a" and values.get("href"):
            self.links.append(str(values["href"]))
        if tag == "iframe" and values.get("src"):
            self.iframes.append(str(values["src"]))
        if tag in {"script", "img", "iframe"} and values.get("src"):
            self.external_loads.append((tag, str(values["src"])))
        if tag == "link" and values.get("href"):
            self.external_loads.append((tag, str(values["href"])))


def _synthetic_dashboard_html() -> str:
    payload = {
        "package_version": __version__,
        "generated_utc": "2026-12-25T09:00:00Z",
        "summary": {
            "image_recovered": 36,
            "image_cases": 36,
            "max_raw_ber": 0.0657,
            "max_recovered_pilot_p_value": 1.837e-18,
            "source_expectations_met": 8,
            "source_cases": 8,
            "control_false_positives": 0,
            "control_cases": 6,
        },
        "samples": [
            {"name": "harbor", "embedding_psnr_db": 41.35, "embedding_ssim": 0.9554},
            {"name": "diagram", "embedding_psnr_db": 42.22, "embedding_ssim": 0.9928},
        ],
        "tamper": {"mask_iou": 1.0, "tampered_ratio": 0.0625},
    }
    encoded = json.dumps(payload, ensure_ascii=False)
    return (
        "<!doctype html><html><body><h1>Offline Dashboard</h1>"
        f'<script id="audit-data" type="application/json">{encoded}</script>'
        "</body></html>\n"
    )


def test_build_pages_site_zero_cdn_bilingual_and_manifest(tmp_path: Path) -> None:
    dashboard = tmp_path / "source_dashboard.html"
    dashboard.write_text(_synthetic_dashboard_html(), encoding="utf-8", newline="\n")
    site_dir = tmp_path / "_site"

    result = build_pages_site(site_dir, dashboard_source=dashboard)
    assert result["version"] == __version__
    assert (site_dir / ".nojekyll").is_file()
    assert (site_dir / "visual_audit_dashboard.html").read_bytes() == (
        dashboard.read_bytes()
    )

    index_html = (site_dir / "index.html").read_text(encoding="utf-8")
    parser = StaticResourceParser(index_html)
    assert parser.iframes == ["visual_audit_dashboard.html"]
    for tag, url in parser.external_loads:
        assert not url.startswith(("http://", "https://", "//")), (tag, url)
    assert "@import" not in index_html and "fetch(" not in index_html
    assert parser.lang_modes == {"bilingual", "zh", "en"}
    assert {"metrics", "architecture", "quickstart", "live-audit", "citation"} <= (
        parser.ids
    )
    assert REPO_URL in parser.links
    assert "visual_audit_dashboard.html" in parser.links

    for expected in (
        f"v{__version__}",
        "36/36",
        "41.35–42.22 dB",
        "0.9554–0.9928",
        "梁子恒",
        "Ziheng Liang",
        "陈立全 教授",
        "Prof. Liquan Chen",
        "<svg ",
    ):
        assert expected in index_html

    manifest = json.loads((site_dir / "site_manifest.json").read_text(encoding="utf-8"))
    assert manifest["version"] == __version__
    assert manifest["live_url"] == PAGES_URL
    for filename in ("index.html", "visual_audit_dashboard.html", ".nojekyll"):
        raw = (site_dir / filename).read_bytes()
        assert manifest["files"][filename] == {
            "size_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }


def test_build_pages_site_cli_with_checked_in_dashboard(tmp_path: Path) -> None:
    site_dir = tmp_path / "pages_bundle"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/build_pages_site.py"),
            "--output-dir",
            str(site_dir),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    summary = json.loads(proc.stdout)
    assert summary["version"] == __version__
    assert (site_dir / "index.html").is_file()
    assert (site_dir / "visual_audit_dashboard.html").is_file()


def test_build_pages_site_rejects_invalid_inputs(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="dedicated static site directory"):
        build_pages_site(ROOT)
    with pytest.raises(FileNotFoundError):
        build_pages_site(
            tmp_path / "site",
            dashboard_source=tmp_path / "missing_dashboard.html",
        )
    with pytest.raises(ValueError, match="audit-data"):
        extract_audit_record("<html><body>no audit script</body></html>")


def test_portal_uses_actual_failed_case_metrics_and_matrix_size() -> None:
    record = extract_audit_record(_synthetic_dashboard_html())
    record["summary"].update(image_cases=60, image_recovered=57)
    record["image_results"] = [
        {"ber": 0.30, "p_value": 1.0, "recovery_success": False},
        {"ber": 0.01, "p_value": 2e-12, "recovery_success": True},
    ]
    page = render_portal_index(record)
    assert "57/60" in page and "Max BER 30.00%" in page
    assert "2.00e-12" in page and "60-case matrix" in page
    assert "CycloneDX 1.5" in page and "SVG Provenance" in page


def test_portal_missing_quality_measurements_are_explicit() -> None:
    record = extract_audit_record(_synthetic_dashboard_html())
    record["samples"] = []
    record["summary"].pop("max_raw_ber")
    record["summary"].pop("max_recovered_pilot_p_value")
    page = render_portal_index(record)
    assert "Max BER n/a" in page
    assert "41.10–42.27 dB" not in page and "0.9550–0.9928" not in page


def test_portal_audio_bundle_commands_and_measured_status() -> None:
    record = extract_audit_record(_synthetic_dashboard_html())
    record["summary"].update(
        audio_cases=12,
        audio_expectations_met=11,
        bundle_cases=8,
        bundle_expectations_met=7,
    )
    page = render_portal_index(record)
    for value in (
        "Audio Watermarks",
        "音频盲水印",
        "11/12",
        "7/8",
        "audio embed",
        "audio verify",
        "bundle create",
        "bundle verify",
        "exact PCM receipts",
        "opaque PDF bytes",
    ):
        assert value in page
    assert "audio-bundle-features" in StaticResourceParser(page).ids


def test_portal_missing_audio_bundle_evidence_has_no_invented_results() -> None:
    page = render_portal_index(extract_audit_record(_synthetic_dashboard_html()))
    assert "Measured audio expectations n/a" in page
    assert "expectations n/a" in page
    assert "12/12" not in page


@pytest.mark.parametrize("pdf_ok,inspect_ok", [(12, 7), (11, 6), (0, 0)])
def test_portal_pdf_inspector_commands_and_actual_metrics(
    pdf_ok: int, inspect_ok: int
) -> None:
    record = extract_audit_record(_synthetic_dashboard_html())
    record["summary"].update(
        pdf_cases=12,
        pdf_expectations_met=pdf_ok,
        inspect_cases=7,
        inspect_verified=inspect_ok,
    )
    page = render_portal_index(record)
    for value in (
        "PDF Provenance",
        "Universal Inspector",
        "pdf embed",
        "pdf verify",
        "aegismark inspect",
        "--c2pa-jsonld",
        "not a C2PA manifest",
        f"{pdf_ok}/12",
        f"{inspect_ok}/7",
    ):
        assert value in page
    assert "pdf-inspector-features" in StaticResourceParser(page).ids


@pytest.mark.parametrize("summary", [{}, {"pdf_cases": 12}, {"inspect_cases": 7}])
def test_portal_partial_document_evidence_remains_unmeasured(summary: dict) -> None:
    record = extract_audit_record(_synthetic_dashboard_html())
    record["summary"].update(summary)
    page = render_portal_index(record)
    assert "Measured PDF expectations n/a" in page
    assert "verified n/a" in page
    assert "12/12" not in page and "7/7" not in page


@pytest.mark.parametrize("office_ok,audit_ok", [(48, 3), (47, 2), (0, 0)])
def test_portal_office_directory_commands_and_measured_evidence(
    office_ok, audit_ok
) -> None:
    record = extract_audit_record(_synthetic_dashboard_html())
    record["summary"].update(
        office_cases=48,
        office_expectations_met=office_ok,
        audit_cases=3,
        audit_expectations_met=audit_ok,
    )
    page = render_portal_index(record)
    assert "office-audit-features" in StaticResourceParser(page).ids
    for value in (
        "Office Provenance",
        "Office 包级溯源",
        "DOCX / XLSX / PPTX",
        "office embed",
        "office extract",
        "office verify",
        "audit-dir assets",
        "--fail-on-tampered",
        "--fail-on-unsigned",
        "--workers 4",
        f"{office_ok}/48",
        f"{audit_ok}/3",
        "JSON / HTML / Markdown",
    ):
        assert value in page


@pytest.mark.parametrize("summary", [{}, {"office_cases": 48}, {"audit_cases": 3}])
def test_portal_missing_office_directory_evidence_is_explicit(summary) -> None:
    record = extract_audit_record(_synthetic_dashboard_html())
    record["summary"].update(summary)
    page = render_portal_index(record)
    assert "Measured Office expectations n/a" in page
    assert "directory audit expectations n/a" in page
    assert "48/48" not in page and "3/3" not in page
