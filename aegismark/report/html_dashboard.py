"""Offline HTML visual audit: live measurements, inline SVG and PNG data URIs.

No plotting, templating, JavaScript packages or network services are needed.
Measurements use the existing benchmark pipeline at full fixture resolution;
only the embedded gallery thumbnails are reduced to 256 pixels.
"""

from __future__ import annotations

import base64
import html
import io
import json
from collections.abc import Iterable
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import numpy as np
from PIL import Image, ImageDraw

from aegismark import __version__
from aegismark.benchmark.runner import run_benchmark
from aegismark.crypto import PAYLOAD_SIZE
from aegismark.crypto.payload import TAG_SIZE, Secret
from aegismark.image.blind_watermark import PILOT_SIZE, luminance
from aegismark.io_utils import atomic_write

MAX_HTML_BYTES = 2_500_000

_STYLES = """
:root{color-scheme:light;
--ink:#172d3b;
--muted:#536874;
--paper:#f4f5f0;

--card:#fff;
--line:#dbe3e2;
--green:#14765e;
--amber:#96620b;
--red:#ba3c42}

*{box-sizing:border-box}
body{margin:0;
background:var(--paper);
color:var(--ink);

font:15px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}

header{background:#142d3c;
color:#f6fcfa;
padding:44px max(24px,calc((100vw - 1180px)/2))}

.eyebrow{letter-spacing:.17em;
text-transform:uppercase;
font-size:12px;
color:#9ce1c6}

h1{font-size:clamp(28px,4vw,46px);
line-height:1.15;
margin:12px 0}

h2{font-size:25px;
margin:0 0 10px}
h3{font-size:18px;
margin:0 0 12px}

p{margin:9px 0}
header p{color:#cededc;
max-width:850px}

nav{display:flex;
gap:18px;
flex-wrap:wrap;
margin-top:22px}
a{color:inherit}

main{max-width:1228px;
margin:auto;
padding:28px 24px 50px}

section{margin:0 0 30px}
.panel{padding:25px;
background:var(--card);

border:1px solid var(--line);
border-radius:15px;
box-shadow:0 2px 12px #183d4910}

.stats{display:grid;
grid-template-columns:repeat(4,minmax(0,1fr));
gap:12px;
margin:24px 0}

.stat{padding:16px;
border:1px solid #41606b;
border-radius:10px;
background:#203e4b}

.stat strong{font-size:25px;
display:block;
color:#a8efd1}
.stat span{font-size:13px;
color:#d2e1df}

.protocol{font-size:13px;
border-top:1px solid #41606b;
padding-top:18px}

.muted{color:var(--muted);
font-size:13px}
.row-heading{display:flex;
gap:12px;

justify-content:space-between;
align-items:center;
flex-wrap:wrap}
.badge{display:inline-block;

border-radius:6px;
background:#e6f4ee;
color:var(--green);
padding:3px 9px;
font-size:12px}

.badge.fail{background:#fbe9e8;
color:var(--red)}
.badge.loss{background:#fff3dc;
color:var(--amber)}

.gallery{display:grid;
grid-template-columns:repeat(3,minmax(0,1fr));
gap:20px}

.tamper-gallery{display:grid;
grid-template-columns:repeat(4,minmax(0,1fr));
gap:16px}

figure{margin:0;
min-width:0}
figure img{display:block;
width:100%;
max-width:256px;

height:auto;
aspect-ratio:1;
border-radius:8px;
border:1px solid var(--line);
margin:auto}

figcaption{font-size:13px;
margin:9px 0 0}
figcaption strong{display:block}

.sample{padding:20px 0;
border-top:1px solid var(--line)}
.sample:first-of-type{border-top:0}

.legend{height:10px;
width:200px;
max-width:100%;
border-radius:5px;

background:linear-gradient(90deg,#142235,#5346a6,#f69038,#ffefd0)}

.legend-labels{display:flex;
justify-content:space-between;
max-width:200px;
font-size:11px}

.filters{display:flex;
gap:14px;
flex-wrap:wrap;
margin:18px 0;
align-items:end}

label{font-size:12px;
color:var(--muted)}
select,input,button{font:inherit;
color:var(--ink)}

select,input{display:block;
background:#fff;
border:1px solid #b7cac9;
border-radius:7px;

padding:8px;
max-width:100%}
button{cursor:pointer;
border:1px solid #b7cac9;

border-radius:7px;
padding:8px 13px;
background:#f3f8f6}

button:hover,button:focus-visible{background:#dceee6;
outline:2px solid #87bca9}

.chart-wrap,.table-wrap{overflow:auto}
.chart-wrap{background:#f7faf8;
border-radius:9px}

svg{display:block;
width:100%;
min-width:720px}
svg text{fill:var(--ink);

font:12px system-ui,sans-serif}
.chart-grid line{stroke:#d3dfdc;
stroke-dasharray:3 4}

.chart-row rect{fill:#2c9476}
.chart-row.failed rect{fill:#c3575b}

table{width:100%;
border-collapse:collapse;
font-size:12px;
margin:16px 0}

th,td{padding:9px 10px;
border-bottom:1px solid var(--line);
text-align:left;
white-space:nowrap}

th{background:#f0f5f2}
th button{border:0;
padding:0;
background:transparent;
font-size:12px}

.num{font-variant-numeric:tabular-nums}
td code,code{font-size:12px}

.source-grid{display:grid;
grid-template-columns:repeat(3,minmax(0,1fr));
gap:18px}

.evidence{background:#f5f8f5;
border:1px solid var(--line);
border-radius:10px;
padding:17px}

.hash{display:block;
word-break:break-all;
white-space:normal;
color:#415e68;
margin-top:6px}

footer{font-size:12px;
color:var(--muted);
margin-top:24px}
details{margin:12px 0}

[hidden]{display:none!important}
@media(max-width:760px){.stats{grid-template-columns:1fr 1fr}

.tamper-gallery{grid-template-columns:1fr 1fr}
.source-grid{grid-template-columns:1fr}

.gallery{gap:9px}
.panel{padding:17px}
main{padding:18px 12px}
header{padding:30px 20px}
}

@media print{header{background:white;
color:#172d3b}
.stats .stat{background:white}

header p,.stat span{color:#172d3b}
.stat strong{color:#14765e}
.filters,nav,#download-json{display:none}

.panel{box-shadow:none}
section{break-inside:avoid}
.chart-wrap,.table-wrap{overflow:visible}
}

"""

_SCRIPT = """
(() => {
  'use strict';
  const table = document.getElementById('robustness-table');
  const body = table.tBodies[0];
  const chart = document.getElementById('robustness-chart');
  const rows = Array.from(body.querySelectorAll('.matrix-row'));
  const bars = Array.from(chart.querySelectorAll('.chart-row'));
  const sample = document.getElementById('sample-filter');
  const attack = document.getElementById('attack-filter');
  const verdict = document.getElementById('verdict-filter');
  const search = document.getElementById('case-search');
  const matches = row => (!sample.value || row.dataset.sample === sample.value)
    && (!attack.value || row.dataset.attack === attack.value)
    && (!verdict.value || row.dataset.verdict === verdict.value)
    && row.dataset.search.includes(search.value.trim().toLowerCase());
  function applyFilters() {
    let shown = 0;
    rows.forEach(row => { row.hidden = !matches(row); if (!row.hidden) shown++; });
    let position = 0;
    bars.forEach(bar => {
      const visible = matches(bar);
      bar.style.display = visible ? '' : 'none';
      if (visible) {
        bar.setAttribute('transform', `translate(0 ${52 + 28 * position++})`);
      }
    });
    const height = Math.max(100, 80 + 28 * position);
    chart.setAttribute('viewBox', `0 0 1000 ${height}`);
    chart.querySelectorAll('.chart-grid line').forEach(line => {
      line.setAttribute('y2', height - 22);
    });
    document.getElementById('case-count').textContent =
      `${shown} / ${rows.length} cases shown`;
  }
  [sample, attack, verdict].forEach(control => {
    control.addEventListener('change', applyFilters);
  });
  search.addEventListener('input', applyFilters);
  document.getElementById('reset-filters').addEventListener('click', () => {
    sample.value = ''; attack.value = ''; verdict.value = '';
    search.value = ''; applyFilters();
  });
  table.querySelectorAll('th button').forEach(button => {
    button.addEventListener('click', () => {
      const column = Number(button.dataset.column);
      const header = button.parentElement;
      const ascending = header.getAttribute('aria-sort') !== 'ascending';
      table.querySelectorAll('th').forEach(th => th.setAttribute('aria-sort', 'none'));
      header.setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
      const numeric = button.dataset.kind === 'number';
      rows.sort((a, b) => {
        const av = a.cells[column].dataset.value;
        const bv = b.cells[column].dataset.value;
        if (av === '' || bv === '') return av === bv ? 0 : (av === '' ? 1 : -1);
        const order = numeric ? Number(av) - Number(bv) : av.localeCompare(bv);
        return ascending ? order : -order;
      }).forEach(row => body.appendChild(row));
    });
  });
  document.getElementById('download-json').addEventListener('click', () => {
    const data = document.getElementById('audit-data').textContent;
    const url = URL.createObjectURL(new Blob([data], {type: 'application/json'}));
    const link = document.createElement('a');
    link.href = url; link.download = 'aegismark-visual-audit.json'; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  applyFilters();
})();
"""


def _escape(value: object) -> str:
    return html.escape(str(value), quote=True)


def _number(value: float | None, digits: int = 4) -> str:
    return "n/a" if value is None else f"{value:.{digits}f}"


def _badge(success: bool, label: str, expected_loss: bool = False) -> str:
    style = "" if success else " loss" if expected_loss else " fail"
    return f'<span class="badge{style}">{_escape(label)}</span>'


def _options(values: Iterable[str]) -> str:
    return "".join(
        f'<option value="{_escape(value)}">{_escape(value)}</option>'
        for value in sorted(set(values))
    )


def _png_uri(image: Image.Image, *, binary: bool = False) -> str:
    thumbnail = image.convert("RGB")
    thumbnail.thumbnail(
        (256, 256), Image.Resampling.NEAREST if binary else Image.Resampling.LANCZOS
    )
    buffer = io.BytesIO()
    thumbnail.save(buffer, format="PNG", optimize=True, compress_level=9)
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode(
        "ascii"
    )


def residual_heatmap(original: Image.Image, marked: Image.Image) -> Image.Image:
    """Colorize clip(abs(Y_marked - Y_original) * 20, 0, 255) before resizing."""
    if original.size != marked.size:
        raise ValueError("residual images must have equal dimensions")
    residual = np.clip(np.abs(luminance(marked) - luminance(original)) * 20, 0, 255)
    anchors = np.array([[20, 34, 53], [83, 70, 166], [246, 144, 56], [255, 239, 208]])
    knots = np.linspace(0, 255, len(anchors))
    colors = np.stack(
        [np.interp(residual, knots, anchors[:, channel]) for channel in range(3)],
        axis=-1,
    )
    return Image.fromarray(np.rint(colors).astype(np.uint8))


def _image_card(
    image: Image.Image, title: str, caption: str, *, binary: bool = False
) -> str:
    return (
        f'<figure><img width="256" height="256" alt="{_escape(title)}" '
        f'src="{_png_uri(image, binary=binary)}"><figcaption>'
        f"<strong>{_escape(title)}</strong>{_escape(caption)}</figcaption></figure>"
    )


def _gallery(report: dict[str, Any], fixtures: Path) -> str:
    samples = {sample["name"]: sample for sample in report["samples"]}
    cards = []
    for name in ("harbor", "diagram", "texture"):
        row = samples[name]
        with Image.open(fixtures / f"{name}_source.png") as source:
            original = source.copy()
        with Image.open(fixtures / f"{name}_marked.png") as source:
            marked = source.copy()
        cards.append(
            '<article class="sample"><div class="row-heading">'
            f'<h3>{_escape(name.title())}</h3><span class="badge num">'
            f"PSNR {row['embedding_psnr_db']:.2f} dB · SSIM {row['embedding_ssim']:.4f}"
            '</span></div><div class="gallery">'
            + _image_card(
                original,
                "Original cover",
                "Procedural source · full-resolution metrics",
            )
            + _image_card(
                marked,
                "Blind DWT-DCT-QIM watermark",
                "Authenticated publisher and asset payload",
            )
            + _image_card(
                residual_heatmap(original, marked),
                "20× luminance residual",
                "Colorized absolute luminance difference",
            )
            + "</div></article>"
        )
    return "".join(cards)


def _tamper_gallery(report: dict[str, Any], fixtures: Path) -> str:
    tamper = report["tamper"]
    cards = []
    for name, title, caption in (
        (
            "protected.png",
            "Protected image",
            "Independent semi-fragile block authentication",
        ),
        (
            "tampered.png",
            "Tampered image",
            "Aligned block splice with known ground truth",
        ),
        (
            "tamper_mask.png",
            "Binary tamper mask",
            "White pixels identify invalid blocks",
        ),
        (
            "heatmap.png",
            "Red overlay + detected boxes",
            "Boxes use half-open original pixel coordinates",
        ),
    ):
        with Image.open(fixtures / name) as source:
            image = source.convert("RGB")
        if name == "heatmap.png":
            draw = ImageDraw.Draw(image)
            for x0, y0, x1, y1 in tamper["boxes"]:
                draw.rectangle(
                    (x0, y0, x1 - 1, y1 - 1), outline=(120, 255, 224), width=3
                )
        cards.append(
            _image_card(image, title, caption, binary=name == "tamper_mask.png")
        )
    return '<div class="tamper-gallery">' + "".join(cards) + "</div>"


def _case_attributes(row: dict[str, Any]) -> str:
    verdict = "recovered" if row["recovery_success"] else "failed"
    search = f"{row['sample']} {row['attack']} {verdict}".lower()
    return (
        f'data-sample="{_escape(row["sample"])}" '
        f'data-attack="{_escape(row["attack"])}" '
        f'data-verdict="{verdict}" data-search="{_escape(search)}"'
    )


def _chart(rows: list[dict[str, Any]]) -> str:
    height = 80 + 28 * len(rows)
    parts = [
        '<svg id="robustness-chart" role="img" '
        'aria-labelledby="chart-title chart-desc" '
        f'viewBox="0 0 1000 {height}" xmlns="http://www.w3.org/2000/svg">',
        '<title id="chart-title">Raw bit accuracy across all image '
        "transformations</title>",
        '<desc id="chart-desc">Horizontal bars show 100 × (1 − raw BER). '
        "Green indicates authenticated recovery; red indicates failure. "
        'Filters apply to the chart and table together.</desc><g class="chart-grid">',
    ]
    for tick in range(0, 101, 25):
        x = 326 + tick * 5.6
        parts.append(
            f'<line x1="{x}" x2="{x}" y1="40" y2="{height - 22}"/>'
            f'<text x="{x}" y="25" text-anchor="middle">{tick}%</text>'
        )
    parts.append("</g>")
    for index, row in enumerate(rows):
        accuracy = (1 - row["ber"]) * 100 if row["ber"] is not None else 0.0
        failed = "" if row["recovery_success"] else " failed"
        label = f"{row['sample']} · {row['attack']}"
        parts.append(
            f'<g class="chart-row{failed}" {_case_attributes(row)} '
            f'transform="translate(0 {52 + 28 * index})">'
            f"<title>{_escape(label)}: {accuracy:.2f}% raw bit accuracy</title>"
            f'<text x="16" y="13">{_escape(label)}</text>'
            f'<rect x="326" y="0" width="{accuracy * 5.6:.3f}" height="16" rx="3"/>'
            f'<text x="900" y="13">{accuracy:.2f}%</text></g>'
        )
    return "".join(parts) + "</svg>"


def _cell(label: str, value: object | None) -> str:
    value_text = _escape(value) if value is not None else ""
    return f'<td class="num" data-value="{value_text}">{label}</td>'


def _matrix(rows: list[dict[str, Any]]) -> str:
    headers = [
        ("Fixture", "text"),
        ("Transformation", "text"),
        ("PSNR dB", "number"),
        ("SSIM", "number"),
        ("Raw BER %", "number"),
        ("NC", "number"),
        ("Coverage %", "number"),
        ("Pilot p-value", "number"),
        ("MAC", "number"),
        ("Recovery", "number"),
    ]
    parts = [
        '<table id="robustness-table"><caption>Live image robustness matrix'
        "</caption><thead><tr>"
    ]
    for index, (label, kind) in enumerate(headers):
        parts.append(
            '<th scope="col" aria-sort="none"><button type="button" '
            f'data-column="{index}" '
            f'data-kind="{kind}" title="Sort by {_escape(label)}">'
            f"{_escape(label)} ↕</button></th>"
        )
    parts.append("</tr></thead><tbody>")
    for row in rows:
        ber = row["ber"] * 100 if row["ber"] is not None else None
        psnr = "∞" if row["attack_psnr_infinite"] else _number(row["attack_psnr_db"], 2)
        psnr_sort = "Infinity" if row["attack_psnr_infinite"] else row["attack_psnr_db"]
        parts.append(
            f'<tr class="matrix-row" {_case_attributes(row)}>'
            + _cell(_escape(row["sample"]), row["sample"])
            + _cell(_escape(row["attack"]), row["attack"])
            + _cell(psnr, psnr_sort)
            + _cell(_number(row["attack_ssim"]), row["attack_ssim"])
            + _cell(_number(ber, 2), ber)
            + _cell(_number(row["nc"]), row["nc"])
            + _cell(f"{row['coverage'] * 100:.1f}", row["coverage"] * 100)
            + _cell(f"{row['p_value']:.3e}", row["p_value"])
            + _cell(
                _badge(
                    row["authenticated"], "valid" if row["authenticated"] else "invalid"
                ),
                int(row["authenticated"]),
            )
            + _cell(
                _badge(
                    row["recovery_success"],
                    "recovered" if row["recovery_success"] else "failed",
                ),
                int(row["recovery_success"]),
            )
            + "</tr>"
        )
    return "".join(parts) + "</tbody></table>"


def _source_evidence(report: dict[str, Any]) -> str:
    rows = report["source_results"]
    code = next(row for row in rows if row["modality"] == "code_400_literals")
    text = next(row for row in rows if row["attack"] == "tail_truncate30")
    ast_rows = [row for row in rows if "ast_equal" in row]
    parts = [
        '<div class="source-grid"><article class="evidence"><h3>AST equivalence</h3>',
        f"<p>{sum(row['ast_equal'] for row in ast_rows)}/{len(ast_rows)} Python cases "
        "preserve the parsed execution structure.</p>",
        "<details><summary>SHA-256 of ast.dump before / after</summary>",
        f'<code class="hash">Before: {_escape(code["ast_sha256_before"])}</code>',
        f'<code class="hash">After: {_escape(code["ast_sha256_after"])}</code>',
        '</details></article><article class="evidence">'
        "<h3>Comment-stripping survival</h3>",
        _badge(
            code["recovery_success"],
            "recovered" if code["recovery_success"] else "failed",
        ),
        f"<p>400-literal Python module · {_escape(code['channel'])}</p>",
        '<p class="muted">The independent quote carrier needs at least '
        "336 eligible literals.</p>",
        '</article><article class="evidence"><h3>Markdown 30% truncation</h3>',
        _badge(
            text["recovery_success"],
            "recovered" if text["recovery_success"] else "failed",
        ),
        f"<p>Tail truncation · {_escape(text['channel'])}</p>",
        '<p class="muted">Recovery authenticates identifiers; file hashes record '
        "exact visible content.</p>",
        '</article></div><div class="table-wrap"><table>'
        "<caption>Source-channel contracts</caption>",
        "<thead><tr><th>Carrier</th><th>Transformation</th><th>Observed</th><th>Expected</th><th>Channel</th></tr></thead><tbody>",
    ]
    for row in rows:
        label = "recovered" if row["recovery_success"] else "evidence lost"
        expected_loss = not row["expected_recovery"]
        parts.append(
            f"<tr><td>{_escape(row['modality'])}</td><td>{_escape(row['attack'])}</td><td>"
            + _badge(row["recovery_success"], label, expected_loss)
            + f"</td><td>{'evidence lost' if expected_loss else 'recovered'}</td>"
            + f"<td>{_escape(row['channel'])}</td></tr>"
        )
    return "".join(parts) + "</tbody></table></div>"


def render_dashboard(report: dict[str, Any], fixtures: str | Path) -> str:
    """Render a completed live record and its images without external resources."""
    fixtures = Path(fixtures)
    summary, config, tamper = report["summary"], report["config"], report["tamper"]
    samples, rows = report["samples"], report["image_results"]
    psnrs = [sample["embedding_psnr_db"] for sample in samples]
    ssims = [sample["embedding_ssim"] for sample in samples]
    recovery = f"{summary['image_recovered']}/{summary['image_cases']}"
    rate = summary["image_recovered"] / summary["image_cases"] * 100
    pmax = max(row["p_value"] for row in rows)
    data = (
        json.dumps(report, ensure_ascii=True, allow_nan=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    environment = " · ".join(
        f"{key} {value}" for key, value in report["environment"].items()
    )
    boxes = json.dumps(tamper["boxes"])
    vector_evidence = "".join(
        f"<tr><td>{_escape(row['attack'])}</td><td>{_escape(row['channel'])}</td>"
        f"<td>{_escape(row['recovery_success'])}</td><td>{_escape(row['content_matches'])}</td></tr>"
        for row in report.get("vector_results", [])
    )
    audio_evidence = "".join(
        f"<tr><td>{_escape(row['algorithm'])}</td><td>{_escape(row['attack'])}</td>"
        f"<td>{_escape(row['recovery_success'])}</td>"
        f"<td>{_escape(row['content_matches'])}</td><td>{row['snr_db']:.2f}</td></tr>"
        for row in report.get("audio_results", [])
    )
    bundle_evidence = "".join(
        f"<tr><td>{_escape(row['algorithm'])}</td><td>{_escape(row['change'])}</td>"
        f"<td>{_escape(row['verification_passed'])}</td>"
        f"<td>{_escape(row['expected_verification'])}</td>"
        f"<td>{_escape(row['total_files'])}</td></tr>"
        for row in report.get("bundle_results", [])
    )
    pdf_evidence = "".join(
        f"<tr><td>{_escape(row['algorithm'])}</td><td>{_escape(row['change'])}</td>"
        f"<td>{_escape(row['verification_passed'])}</td>"
        f"<td>{_escape(row['expected_verification'])}</td></tr>"
        for row in report.get("pdf_results", [])
    )
    inspect_evidence = "".join(
        f"<tr><td>{_escape(row['modality'])}</td><td>{_escape(row['format'])}</td>"
        f"<td>{_escape(row['verification_scope'])}</td>"
        f"<td>{_escape(row['verification_passed'])}</td>"
        f"<td>{_escape(row['jsonld_receipt_preserved'])}</td></tr>"
        for row in report.get("inspect_results", [])
    )
    office_evidence = "".join(
        f"<tr><td>{_escape(row['format'])}</td><td>{_escape(row['algorithm'])}</td>"
        f"<td>{_escape(row['change'])}</td>"
        f"<td>{_escape(row['verification_passed'])}</td>"
        f"<td>{_escape(row['expected_verification'])}</td>"
        f"<td>{_escape(row['document_parts_preserved'])}</td></tr>"
        for row in report.get("office_results", [])
    )
    audit_evidence = "".join(
        f"<tr><td>{_escape(row['change'])}</td><td>{row['verified']}</td>"
        f"<td>{row['tampered']}</td><td>{row['unsigned']}</td>"
        f"<td>{row['exit_code']}</td><td>{row['expected_exit_code']}</td>"
        f"<td>{_escape(row['serial_parallel_identical'])}</td></tr>"
        for row in report.get("audit_results", [])
    )
    trust_evidence = "".join(
        f"<tr><td>{_escape(row['case'])}</td>"
        f"<td>{_escape(row['verification_passed'])}</td>"
        f"<td>{_escape(row['expected_verification'])}</td>"
        f"<td>{_escape(row.get('trust_state', 'n/a'))}</td></tr>"
        for row in report.get("trust_results", [])
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src
data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none';
form-action 'none'">
<title>AegisMark {_escape(__version__)} · Visual Audit Dashboard</title>
<style>{_STYLES}</style></head><body>
<header><div class="eyebrow">AegisMark · 神盾印 · v{_escape(__version__)}</div>
<h1>Visual audit &amp; robustness dashboard</h1>
<p>Live multimodal provenance measurements for publisher
<strong>{_escape(config["owner"])}</strong>.
Original procedural fixtures, authenticated extraction and measured localization,
in one offline file.</p>
<div class="stats">
<div class="stat"><strong id="recovery-total">{recovery}</strong><span>image
recoveries · {rate:.1f}%</span></div>
<div
class="stat"><strong>{min(psnrs):.2f}–{max(psnrs):.2f}</strong><span>embedding
PSNR range · dB</span></div>
<div
class="stat"><strong>{min(ssims):.4f}–{max(ssims):.4f}</strong><span>embedding
SSIM range</span></div>
<div class="stat"><strong>{tamper["mask_iou"]:.2f}</strong><span>tamper
localization · pixel IoU</span></div>
</div>
<p class="protocol">Protocol: {PAYLOAD_SIZE}-byte payload · {TAG_SIZE * 8}-bit
HMAC-SHA256 tag ·
SEC-DED Hamming(8,4) + rectangular interleaving · adaptive odd repetition ≤ 11 ·
{PILOT_SIZE}-bit pilot binomial tail test · Bonferroni threshold p &lt; 1e-6.
QIM strength {_escape(config["strength"])}; fixture seed
{_escape(config["seed"])}.</p>
<nav aria-label="Report sections"><a href="#gallery">Imperceptibility</a><a
href="#tamper">Tamper proof</a>
<a href="#robustness">Robustness matrix</a><a href="#provenance">Code &amp;
Markdown</a><a href="#trust-transparency">Trust &amp; transparency</a></nav></header>
<main>
<section class="panel" id="gallery"><h2>01 · Visual imperceptibility</h2>
<p class="muted">Each comparison uses the same {config["size"]}×{config["size"]}
source. Metrics are computed before
thumbnailing; displayed PNGs are at most 256×256. Residual = clip(|Y_marked −
Y_original| × 20, 0, 255).
The amplified spatial residual shows the footprint of changes to mid-band
frequency coefficients.</p>
<div class="legend" aria-label="Residual intensity color scale"></div><div
class="legend-labels"><span>0</span><span>255 · amplified Y</span></div>
{_gallery(report, fixtures)}</section>
<section class="panel" id="tamper"><div class="row-heading"><h2>02 · Semi-fragile
tamper localization</h2>
<span class="badge num">Pixel IoU {tamper["mask_iou"]:.2f}</span></div>
<p class="muted">Protected image → tampered image → binary mask → red heatmap
overlay.
Detected boxes (x0, y0, x1, y1): <code id="tamper-boxes">{_escape(boxes)}</code>.
Detected area: <strong>{tamper["tampered_ratio"] * 100:.2f}%</strong>;
invalid blocks {tamper["invalid_blocks"]}/{tamper["total_blocks"]};
false-positive pixels {tamper["false_positive_pixels"]}; clean invalid blocks
{tamper["clean_invalid_blocks"]}.</p>
{_tamper_gallery(report, fixtures)}
<p class="muted">The splice is aligned to balanced 32-pixel blocks. IoU compares
the detected mask with the known
splice pixels. This lossless authentication channel is independent of robust image
provenance.</p></section>
<section class="panel" id="robustness"><div class="row-heading"><h2>03 · Image
robustness matrix</h2>
<span id="case-count" class="badge">{len(rows)} / {len(rows)} cases
shown</span></div>
<p class="muted">{len(samples)} fixtures × {len(rows) // len(samples)}
transformations. Filter both views, or select a table heading to sort.
Bars show raw bit accuracy, 100 × (1 − BER); color records authenticated
recovery.</p>
<div class="filters">
<label>Fixture<select id="sample-filter"><option value="">All
fixtures</option>{_options(row["sample"] for row in rows)}</select></label>
<label>Transformation<select id="attack-filter"><option value="">All
transformations</option>{_options(row["attack"] for row in rows)}</select></label>
<label>Recovery<select id="verdict-filter"><option value="">All
verdicts</option><option value="recovered">Recovered</option><option
value="failed">Failed</option></select></label>
<label>Search cases<input id="case-search" type="search" placeholder="e.g.
jpeg_q50"></label>
<button id="reset-filters" type="button">Reset filters</button></div>
<div class="chart-wrap">{_chart(rows)}</div><div
class="table-wrap">{_matrix(rows)}</div>
<p class="muted">Attack PSNR/SSIM compare each marked image with its
transformation. Geometry-changing crops are n/a;
identity PSNR is ∞. Raw BER excludes geometric erasures, shown separately as
coverage. NC = 1 − 2 BER.
MAC authentication and the Bonferroni-corrected pilot test are separate
requirements.
Largest observed corrected pilot p: {pmax:.3e}.</p></section>
<section class="panel" id="provenance"><div class="row-heading"><h2>04 ·
Open-source supply-chain provenance</h2>
<span class="badge">{summary["source_expectations_met"]}/{summary["source_cases"]}
source expectations met</span></div>
<p class="muted">Live AST-hash equality, comment-stripping survival and Markdown
30% truncation evidence.
Expected losses remain visible in the source
matrix.</p>{_source_evidence(report)}</section>
<section class="panel" id="svg-provenance"><h2>05 · SVG vector provenance</h2>
<p class="muted">Live metadata and decimal-coordinate recovery, including XML
reformatting and metadata stripping. Structural-only evidence authenticates compact
identifiers; artwork integrity is unknown when metadata is absent.</p>
<div class="table-wrap"><table><thead><tr><th>Transformation</th><th>Channel</th>
<th>Authenticated recovery</th><th>Artwork matches</th></tr></thead>
<tbody>{vector_evidence}</tbody></table></div></section>
<section class="panel" id="audio-provenance"><h2>06 · WAV audio provenance</h2>
<p class="muted">Non-musical synthetic PCM test noise, 44.1 kHz mono. Keyed
mid-band FFT spread QIM, Hamming(8,4) and full HMAC-SHA256 or pinned Ed25519.
Mild noise and ±10% amplitude scaling can preserve provenance while exact PCM
receipts reject changed samples. RIFF metadata changes preserve exact PCM.
SNR measures signal error; it is not a listening test or an inaudibility claim.</p>
<div class="table-wrap"><table><thead><tr><th>Authentication</th><th>Transformation</th>
<th>Provenance recovered</th><th>Exact PCM matches</th><th>Embedding SNR dB</th>
</tr></thead><tbody>{audio_evidence}</tbody></table></div></section>
<section class="panel" id="multimodal-bundle"><h2>07 · Unified provenance bundle</h2>
<p class="muted">One trusted signature binds source, images, SVG, WAV, opaque PDF
bytes and CycloneDX/SPDX SBOM files. Changed, missing and added assets fail exact
inventory verification. Standard secret/build exclusions and custom globs are
declared by the signed inventory policy. No claim of legal ownership is made.</p>
<div class="table-wrap"><table><thead><tr><th>Authentication</th>
<th>Inventory change</th>
<th>Verification passed</th><th>Expected</th><th>Assets</th></tr></thead>
<tbody>{bundle_evidence}</tbody></table></div></section>
<section class="panel" id="pdf-provenance"><h2>08 · PDF structural provenance</h2>
<p class="muted">Append-only PDF comments with linked cross-reference revisions.
The signed SHA-256 binds every original byte, owner, asset and timestamp; strict
revision encoding also rejects modified trailers. No external PDF dependency.
Measured expectations {summary.get("pdf_expectations_met", "n/a")}/\
{summary.get("pdf_cases", "n/a")}.
Missing and completely stripped provenance both fail verification.</p>
<div class="table-wrap"><table><thead><tr><th>Authentication</th><th>Change</th>
<th>Verification passed</th><th>Expected</th></tr></thead>
<tbody>{pdf_evidence}</tbody></table></div></section>
<section class="panel" id="universal-inspector">
<h2>09 · Universal forensic inspector</h2>
<p class="muted">Ten content-detected modalities, independent of file extensions.
Each row states its verification scope. C2PA-inspired JSON-LD preserves receipts
and trust states; this export is not a C2PA manifest.
Measured verified {summary.get("inspect_verified", "n/a")}/\
{summary.get("inspect_cases", "n/a")}.</p>
<div class="table-wrap"><table><thead><tr><th>Modality</th><th>Format</th>
<th>Scope</th><th>Verified</th><th>JSON-LD receipt preserved</th></tr></thead>
<tbody>{inspect_evidence}</tbody></table></div></section>
<section class="panel" id="office-provenance"><h2>10 · OOXML Office provenance</h2>
<p class="muted">DOCX, XLSX and PPTX use a signed, sorted SHA-256 inventory of
every original package member. Document XML and media bytes are preserved;
only content types is augmented and its original bytes are signed.
Measured Office expectations {summary.get("office_expectations_met", "n/a")}/\
{summary.get("office_cases", "n/a")}.
ZIP compression and metadata are outside this member-level binding.</p>
<div class="table-wrap"><table><thead><tr><th>Format</th><th>Authentication</th>
<th>Change</th><th>Verified</th><th>Expected</th><th>Document parts preserved</th>
</tr></thead><tbody>{office_evidence}</tbody></table></div></section>
<section class="panel" id="directory-auditor"><h2>11 · Parallel directory audit</h2>
<p class="muted">Recursive inspection of all ten modalities produces deterministic
JSON, HTML and Markdown compliance reports. Unsigned, tampered, unverified and
unreadable artifacts remain distinct. CI flags select failure policies.
Measured audit expectations {summary.get("audit_expectations_met", "n/a")}/\
{summary.get("audit_cases", "n/a")}. Each file retains its verification scope;
identity-only provenance does not establish exact content integrity.</p>
<div class="table-wrap"><table><thead><tr><th>Directory change</th><th>Verified</th>
<th>Tampered</th><th>Unsigned</th><th>CI exit</th><th>Expected exit</th>
<th>Serial/parallel identical</th></tr></thead><tbody>{audit_evidence}</tbody>
</table></div></section>
<section class="panel" id="trust-transparency"><h2>12 · Trust &amp; transparency</h2>
<p class="muted">Live Ed25519 key rotation, revocation and unknown-key policy,
CI exits, binary Merkle inclusion proofs and signed checkpoint verification.
Measured expectations {summary.get("trust_expectations_met", "n/a")}/\
{summary.get("trust_cases", "n/a")}.
Retain an authenticated checkpoint independently: an unanchored hash chain cannot
detect removal of a complete tail or a full rewrite. Rotated keys remain trusted
for historical verification; use an active key for new signing.</p>
<div class="table-wrap"><table><thead><tr><th>Case</th><th>Passed</th>
<th>Expected</th><th>Trust state</th></tr></thead><tbody>{trust_evidence}</tbody>
</table></div></section>
<section class="panel"><div class="row-heading"><h2>Reproduction
record</h2><button id="download-json" type="button">Download run
JSON</button></div>
<p class="muted">Generated {_escape(report["generated_utc"])} · AegisMark
{_escape(__version__)} · {_escape(environment)}.</p>
<p class="muted">Authenticated control positives:
{summary["control_false_positives"]}/{summary["control_cases"]}.
These three synthetic fixtures measure this profile; they do not represent a
natural-image corpus or establish a population false-positive rate.
A watermark authenticates compact identifiers. Exact content integrity requires a
trusted release manifest.</p>
<p class="muted">Author / maintainer: 梁子恒 (Ziheng Liang), Southeast University ·
2242575991@qq.com.
Academic advisor: 陈立全 教授 (Prof. Liquan Chen) · Lqchen@seu.edu.cn.</p></section>
<footer>Single-file HTML · inline SVG · optimized PNG data URIs · inline controls
· no network requests.</footer>
</main><script id="audit-data"
type="application/json">{data}</script><script>{_SCRIPT}</script></body></html>
"""


def generate_html_report(
    output: str | Path,
    secret: Secret,
    owner: str = "SEU-CyberSec",
    strength: float = 28,
) -> dict[str, Any]:
    """Run the complete benchmark and atomically write a portable visual audit.

    The secret is used only for live embedding/verification and never serialized.
    Temporary full-resolution artifacts are removed after rendering.
    """
    with TemporaryDirectory(prefix="aegismark-visual-audit-") as temporary:
        directory = Path(temporary)
        report = run_benchmark(directory, strength=strength, secret=secret, owner=owner)
        document = render_dashboard(report, directory / "fixtures")
    data = document.encode("utf-8")
    if len(data) >= MAX_HTML_BYTES:
        raise ValueError(
            f"HTML exceeds the {MAX_HTML_BYTES}-byte standalone size limit"
        )
    atomic_write(output, data)
    return {
        "output": str(output),
        "version": __version__,
        "size_bytes": len(data),
        "summary": report["summary"],
    }
