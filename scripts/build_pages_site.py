"""Build a zero-external-CDN bilingual static showcase site for GitHub Pages.

Produces an offline-capable static directory containing:
- index.html: bilingual (Chinese / English) architecture & benchmark portal
  embedding the interactive visual audit report.
- visual_audit_dashboard.html: self-contained live-measured audit dashboard.
- .nojekyll: bypasses Jekyll processing on GitHub/Gitee/GitCode Pages.
- site_manifest.json: SHA-256 checksums and byte sizes of generated files.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegismark import __version__  # noqa: E402
from aegismark.io_utils import atomic_write  # noqa: E402
from aegismark.report import generate_html_report  # noqa: E402

DEFAULT_DASHBOARD = ROOT / "examples/visual_audit_dashboard.html"
DEFAULT_DEMO_SECRET = "aegismark-benchmark-demo-key"
REPO_URL = "https://github.com/2242575991/AegisMark"
PAGES_URL = "https://2242575991.github.io/AegisMark/"

_AUDIT_DATA_RE = re.compile(
    r'<script\s+id="audit-data"\s+type="application/json">(.*?)</script>',
    re.DOTALL,
)

_STYLES = """
:root{color-scheme:light;--ink:#132836;--muted:#4f6573;--bg:#f3f6f5;
--card:#ffffff;--line:#d5e0df;--brand:#0f6b58;--brand-dark:#0d2533;
--accent:#9ce1c6;--chip:#e7f4f0;--code-bg:#102330;--code-ink:#e9f5f2}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.65 system-ui,-apple-system,"Segoe UI","PingFang SC",sans-serif}
body[data-mode="zh"] [data-lang="en"]{display:none}
body[data-mode="en"] [data-lang="zh"]{display:none}
a{color:var(--brand);text-decoration:none}
a:hover{text-decoration:underline}
.hero{background:linear-gradient(135deg,#0d2533 0%,#153b4d 62%,#11594a 100%);
color:#f5fbf9;padding:38px max(22px,calc((100vw - 1200px)/2)) 44px}
.topbar{display:flex;justify-content:space-between;align-items:center;
gap:14px;flex-wrap:wrap;margin-bottom:20px}
.eyebrow{letter-spacing:.14em;text-transform:uppercase;font-size:12px;
color:var(--accent);font-weight:600}
.lang-switch{display:inline-flex;background:#0a1d28;border:1px solid #2b5466;
border-radius:999px;padding:3px;gap:3px}
.lang-switch button{border:0;background:transparent;color:#cbe0dd;
padding:5px 13px;border-radius:999px;font-size:13px;cursor:pointer}
.lang-switch button[aria-pressed="true"]{background:var(--accent);
color:#0b232f;font-weight:700}
h1{font-size:clamp(28px,4vw,44px);line-height:1.15;margin:8px 0 12px}
.lead{color:#d5e7e4;max-width:900px;font-size:16px;margin:6px 0}
.badges{display:flex;flex-wrap:wrap;gap:8px;margin:18px 0 22px}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 12px;
border-radius:999px;font-size:12.5px;font-weight:600;
background:#173d4e;border:1px solid #2f6578;color:#e7faf4}
.pill strong{color:var(--accent)}
.cta-row{display:flex;flex-wrap:wrap;gap:12px;margin-top:18px}
.btn{display:inline-flex;align-items:center;gap:8px;padding:10px 18px;
border-radius:10px;font-weight:600;font-size:14px;text-decoration:none;
border:1px solid transparent}
.btn:hover{text-decoration:none;opacity:.95}
.btn-primary{background:var(--accent);color:#0b232f}
.btn-outline{background:#123243;border-color:#3a6f82;color:#f1fbf8}
main{max-width:1240px;margin:0 auto;padding:28px 22px 56px}
section{margin:0 0 28px}
.panel{background:var(--card);border:1px solid var(--line);
border-radius:16px;padding:24px;box-shadow:0 3px 14px #102a380d}
.section-head{display:flex;justify-content:space-between;align-items:baseline;
gap:14px;flex-wrap:wrap;margin-bottom:14px}
h2{font-size:22px;margin:0}
h3{font-size:16.5px;margin:0 0 8px}
.muted{color:var(--muted);margin:4px 0}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));
gap:14px;margin-top:14px}
.kpi{background:#f8fbfa;border:1px solid var(--line);border-radius:12px;
padding:15px}
.kpi .value{font-size:24px;font-weight:800;color:var(--brand);
display:block;margin:4px 0}
.kpi .label{font-size:12.5px;color:var(--muted)}
.arch-wrap{overflow-x:auto;margin:14px 0 6px;padding:6px 0}
.feature-grid{display:grid;
grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px}
.feature{border:1px solid var(--line);border-radius:12px;padding:16px;
background:#fbfdfd}
.tag{display:inline-block;background:var(--chip);color:var(--brand);
font-size:12px;font-weight:700;padding:2px 9px;border-radius:999px;
margin-bottom:8px}
pre{background:var(--code-bg);color:var(--code-ink);padding:16px;
border-radius:12px;overflow-x:auto;font:13px/1.55 ui-monospace,Consolas,monospace;
margin:10px 0 0}
.code-box{position:relative}
.copy-btn{border:1px solid #355f72;background:#183b4c;color:#e6f7f3;
border-radius:8px;padding:5px 11px;font-size:12px;cursor:pointer}
.frame-shell{border:1px solid var(--line);border-radius:14px;overflow:hidden;
background:#fff;margin-top:14px}
iframe{width:100%;height:860px;border:0;display:block}
footer{text-align:center;color:var(--muted);font-size:13px;padding:14px 0 4px}
"""

_SCRIPT = """
(function(){
  const buttons = document.querySelectorAll('[data-set-mode]');
  function setMode(mode){
    document.body.setAttribute('data-mode', mode);
    buttons.forEach(function(btn){
      const active = btn.getAttribute('data-set-mode') === mode;
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
  }
  buttons.forEach(function(btn){
    btn.addEventListener('click', function(){
      setMode(btn.getAttribute('data-set-mode') || 'bilingual');
    });
  });
  document.querySelectorAll('[data-copy-target]').forEach(function(btn){
    btn.addEventListener('click', function(){
      const id = btn.getAttribute('data-copy-target');
      const target = id ? document.getElementById(id) : null;
      if (!target || !navigator.clipboard) return;
      navigator.clipboard.writeText(target.textContent || '').then(function(){
        const prev = btn.textContent;
        btn.textContent = 'Copied / 已复制';
        setTimeout(function(){ btn.textContent = prev; }, 1600);
      });
    });
  });
})();
"""


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def extract_audit_record(dashboard_html: str) -> dict[str, Any]:
    """Extract and validate the embedded live benchmark JSON from dashboard HTML."""
    match = _AUDIT_DATA_RE.search(dashboard_html)
    if match is None:
        raise ValueError("dashboard HTML is missing <script id='audit-data'> JSON")
    record = json.loads(match.group(1))
    if not isinstance(record, dict) or "summary" not in record:
        raise ValueError("dashboard audit-data JSON does not contain summary metrics")
    return record


def _architecture_svg() -> str:
    return """<svg viewBox="0 0 960 220" width="100%" role="img"
aria-label="AegisMark Multimodal Provenance Architecture">
<defs>
  <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5"
    markerWidth="7" markerHeight="7" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#0f6b58"/>
  </marker>
</defs>
<rect x="8" y="20" width="185" height="180" rx="12"
  fill="#edf7f4" stroke="#0f6b58" stroke-width="1.5"/>
<text x="100" y="54" text-anchor="middle" font-weight="700"
  font-size="13" fill="#132836">1. Authenticated Payload</text>
<text x="100" y="76" text-anchor="middle" font-size="11.5"
  fill="#355261">21-Byte AM v1 Wire Frame</text>
<text x="100" y="98" text-anchor="middle" font-size="11.5"
  fill="#355261">HKDF-SHA256 Key Separation</text>
<text x="100" y="120" text-anchor="middle" font-size="11.5"
  fill="#355261">48-bit HMAC-SHA256 Tag</text>
<text x="100" y="144" text-anchor="middle" font-size="11.5"
  fill="#0f6b58" font-weight="600">96-bit Keyed Pilot Stream</text>
<text x="100" y="168" text-anchor="middle" font-size="11"
  fill="#4f6573">紧凑发布者/资产指纹</text>

<rect x="225" y="42" width="175" height="136" rx="12"
  fill="#f7faf9" stroke="#2c6f82" stroke-width="1.5"/>
<text x="312" y="74" text-anchor="middle" font-weight="700"
  font-size="13" fill="#132836">2. ECC &amp; Interleaver</text>
<text x="312" y="98" text-anchor="middle" font-size="11.5"
  fill="#355261">Extended Hamming(8,4)</text>
<text x="312" y="120" text-anchor="middle" font-size="11.5"
  fill="#355261">SEC-DED + Odd Repetition</text>
<text x="312" y="142" text-anchor="middle" font-size="11.5"
  fill="#355261">16-Row Rectangular Matrix</text>
<text x="312" y="162" text-anchor="middle" font-size="11"
  fill="#4f6573">软判决加权投票解码</text>

<rect x="434" y="12" width="242" height="196" rx="12"
  fill="#edf7f4" stroke="#0f6b58" stroke-width="1.5"/>
<text x="555" y="38" text-anchor="middle" font-weight="700"
  font-size="13" fill="#132836">3. Multimodal Carriers</text>
<text x="555" y="64" text-anchor="middle" font-size="11.5"
  fill="#0f6b58" font-weight="600">Image: Haar-LL + 8x8 DCT + QIM</text>
<text x="555" y="84" text-anchor="middle" font-size="11"
  fill="#355261">Crop &amp; Orthogonal/Small-Angle Search</text>
<text x="555" y="110" text-anchor="middle" font-size="11.5"
  fill="#0f6b58" font-weight="600">TamperGuard: Fragile Block Auth</text>
<text x="555" y="136" text-anchor="middle" font-size="11.5"
  fill="#0f6b58" font-weight="600">Python: Header + AST Quote Channel</text>
<text x="555" y="160" text-anchor="middle" font-size="11.5"
  fill="#0f6b58" font-weight="600">Markdown: Zero-Width ECC Frames</text>
<text x="555" y="184" text-anchor="middle" font-size="11"
  fill="#4f6573">图像 / 源码 / 文档多模态盲载体</text>

<rect x="710" y="20" width="240" height="180" rx="12"
  fill="#f7faf9" stroke="#2c6f82" stroke-width="1.5"/>
<text x="830" y="52" text-anchor="middle" font-weight="700"
  font-size="13" fill="#132836">4. Supply-Chain Audit</text>
<text x="830" y="76" text-anchor="middle" font-size="11.5"
  fill="#355261">Bonferroni Pilot p &lt; 1e-6</text>
<text x="830" y="98" text-anchor="middle" font-size="11.5"
  fill="#355261">Ed25519 Detached Receipts</text>
<text x="830" y="120" text-anchor="middle" font-size="11.5"
  fill="#355261">Repo &amp; Media Batch Manifests</text>
<text x="830" y="142" text-anchor="middle" font-size="11.5"
  fill="#355261">GitHub Action &amp; Offline HTML</text>
<text x="830" y="168" text-anchor="middle" font-size="11"
  fill="#0f6b58" font-weight="600">公开公钥验签与供应链取证</text>

<line x1="193" y1="110" x2="221" y2="110"
  stroke="#0f6b58" stroke-width="2" marker-end="url(#arrow)"/>
<line x1="400" y1="110" x2="430" y2="110"
  stroke="#0f6b58" stroke-width="2" marker-end="url(#arrow)"/>
<line x1="676" y1="110" x2="706" y2="110"
  stroke="#0f6b58" stroke-width="2" marker-end="url(#arrow)"/>
</svg>"""


def render_portal_index(record: dict[str, Any]) -> str:
    """Render the zero-CDN bilingual portal page from measured audit metrics."""
    summary = record["summary"]
    samples = record.get("samples", [])
    tamper = record.get("tamper", {})
    psnrs = [float(item["embedding_psnr_db"]) for item in samples]
    ssims = [float(item["embedding_ssim"]) for item in samples]
    psnr_span = f"{min(psnrs):.2f}–{max(psnrs):.2f} dB" if psnrs else "n/a"
    ssim_span = f"{min(ssims):.4f}–{max(ssims):.4f}" if ssims else "n/a"
    img_ok = int(summary["image_recovered"])
    img_total = int(summary["image_cases"])
    rows = record.get("image_results", [])
    bers = [r["ber"] for r in rows if r.get("ber") is not None]
    recovered_p = [r["p_value"] for r in rows if r.get("recovery_success")]
    max_ber = max(bers) if bers else summary.get("max_raw_ber")
    max_p = (
        max(recovered_p) if recovered_p else summary.get("max_recovered_pilot_p_value")
    )
    ber_text = f"{max_ber * 100:.2f}%" if max_ber is not None else "n/a"
    p_text = f"{max_p:.2e}" if max_p is not None else "n/a"
    iou = float(tamper.get("mask_iou", summary.get("tamper_mask_iou", 1.0)))
    src_ok = int(summary["source_expectations_met"])
    src_total = int(summary["source_cases"])
    ctrl_fp = int(summary["control_false_positives"])
    ctrl_total = int(summary["control_cases"])
    attack_count = img_total // len(samples) if samples else 0
    version_text = _escape(__version__)
    audio_cases = summary.get("audio_cases")
    bundle_cases = summary.get("bundle_cases")
    audio_status = (
        f"{summary['audio_expectations_met']}/{audio_cases}"
        if audio_cases is not None
        else "n/a"
    )
    bundle_status = (
        f"{summary['bundle_expectations_met']}/{bundle_cases}"
        if bundle_cases is not None
        else "n/a"
    )
    pdf_status = (
        f"{summary['pdf_expectations_met']}/{summary['pdf_cases']}"
        if "pdf_expectations_met" in summary and "pdf_cases" in summary
        else "n/a"
    )
    inspect_status = (
        f"{summary['inspect_verified']}/{summary['inspect_cases']}"
        if "inspect_verified" in summary and "inspect_cases" in summary
        else "n/a"
    )
    office_status = (
        f"{summary['office_expectations_met']}/{summary['office_cases']}"
        if "office_expectations_met" in summary and "office_cases" in summary
        else "n/a"
    )
    audit_status = (
        f"{summary['audit_expectations_met']}/{summary['audit_cases']}"
        if "audit_expectations_met" in summary and "audit_cases" in summary
        else "n/a"
    )

    quickstart = (
        "pip install -e '.[dev]'\n"
        "aegismark image-embed --input in.png --output out.png "
        '--secret-file key.txt --owner "SEU-CyberSec"\n'
        "aegismark image-extract --input out.png "
        "--secret-file key.txt --allow-rotation\n"
        "aegismark keygen --private-key ed25519_priv.pem "
        "--public-key ed25519_pub.pem\n"
        "aegismark receipt-verify --input SHA256SUMS.txt "
        "--receipt RELEASE_PROVENANCE_RECEIPT.json --public-key ed25519_pub.pem\n"
        "aegismark audio embed --input input.wav --output marked.wav "
        '--secret-file key.txt --owner "SEU-CyberSec"\n'
        "aegismark audio verify --input marked.wav --secret-file key.txt\n"
        "aegismark bundle create --input-dir assets "
        '--owner "SEU-CyberSec" --signing-key ed25519_priv.pem\n'
        "aegismark bundle verify --input-dir assets --public-key ed25519_pub.pem\n"
        "aegismark pdf embed --input input.pdf --output marked.pdf "
        '--secret-file key.txt --owner "SEU-CyberSec"\n'
        "aegismark pdf verify --input marked.pdf --secret-file key.txt\n"
        "aegismark inspect marked.pdf --secret-file key.txt --json\n"
        "aegismark inspect marked.pdf --secret-file key.txt --c2pa-jsonld\n"
        "aegismark office embed --input input.docx --output marked.docx "
        '--secret-file key.txt --owner "SEU-CyberSec"\n'
        "aegismark office extract --input marked.docx\n"
        "aegismark office verify --input marked.docx --secret-file key.txt\n"
        "aegismark audit-dir assets --secret-file key.txt --workers 4 "
        "--fail-on-tampered --fail-on-unsigned --output audit.json\n"
        "aegismark audit-dir assets --secret-file key.txt "
        "--format html --output audit.html\n"
        "aegismark audit-dir . --format sarif --output audit.sarif\n"
        "aegismark doctor --json\n"
        "aegismark trust init --keyring trust.json\n"
        "aegismark trust add --keyring trust.json --public-key ed25519_pub.pem "
        '--label release --owner "SEU-CyberSec"\n'
        "aegismark inspect signed.pdf --keyring trust.json --json\n"
        "aegismark audit-dir assets --keyring trust.json --fail-on-unverified\n"
        "aegismark log append --log receipts.jsonl --artifact signed.pdf "
        "--receipt receipt.json\n"
        "aegismark log checkpoint --log receipts.jsonl "
        "--signing-key ed25519_priv.pem\n"
        "aegismark log verify --log receipts.jsonl --keyring trust.json\n"
        "aegismark log prove --log receipts.jsonl --index 0\n"
        "aegismark log prove-inclusion receipts.jsonl --index 0 --output proof.json\n"
        "aegismark log verify-inclusion proof.json "
        "--checkpoint receipts.jsonl.checkpoint.json --trust-store trust.json\n"
        "aegismark log prove-consistency receipts.jsonl "
        "--from-size 1 --output consistency.json\n"
        "aegismark log verify-consistency consistency.json\n"
        "aegismark audit-dir assets --format junit --output audit.xml\n"
        "aegismark audit-dir assets --format markdown --output audit.md"
    )
    action_snippet = (
        "permissions:\n  contents: read\n  security-events: write\n"
        "steps:\n  - uses: actions/checkout@v7\n"
        f"  - uses: 2242575991/AegisMark@v{version_text}\n"
        "    with:\n      audit-dir: assets\n      trust-store: trust.json\n"
        "      upload-sarif: 'true'\n      fail-on-unverified: 'true'"
    )
    hook_snippet = (
        "repos:\n  - repo: https://github.com/2242575991/AegisMark\n"
        f"    rev: v{version_text}\n    hooks: [{{id: aegismark-audit-dir}}, "
        "{id: aegismark-doctor}]"
    )
    bibtex = (
        f"@software{{liang2026aegismark,\n"
        f"  author    = {{Liang, Ziheng}},\n"
        f"  title     = {{AegisMark: Open-Source Multimodal Digital Watermarking "
        f"& Supply-Chain Provenance Security Toolkit}},\n"
        f"  version   = {{{version_text}}},\n"
        f"  year      = {{2026}},\n"
        f"  publisher = {{School of Cyber Science and Engineering, "
        f"Southeast University}},\n"
        f"  url       = {{{REPO_URL}}}\n"
        f"}}"
    )

    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AegisMark（神盾印）v{version_text} · Multimodal Provenance Portal</title>
<style>{_STYLES}</style>
</head>
<body data-mode="bilingual">
<header class="hero">
  <div class="topbar">
    <span class="eyebrow">
      AegisMark（神盾印）v{version_text} · Open-Source Security
    </span>
    <div class="lang-switch" role="group" aria-label="Language switch">
      <button type="button" data-set-mode="bilingual" aria-pressed="true">双语</button>
      <button type="button" data-set-mode="zh" aria-pressed="false">中文</button>
      <button type="button" data-set-mode="en" aria-pressed="false">English</button>
    </div>
  </div>
  <h1>AegisMark（神盾印）</h1>
  <p class="lead" data-lang="zh">
    多模态数字水印与开源软件供应链溯源鉴权工具箱 —— 为图像、Python 源码与技术
    Markdown 提供带密码学认证的盲溯源水印、无损块级篡改定位与 Ed25519 公开验签回执。
  </p>
  <p class="lead" data-lang="en">
    Open-Source Multimodal Digital Watermarking &amp; Supply-Chain Provenance
    Security Toolkit — authenticated blind provenance for images, Python and
    Markdown, lossless image tamper localization, and Ed25519 release receipts.
  </p>
  <div class="badges">
    <span class="pill">Release <strong>v{version_text}</strong></span>
    <span class="pill">License <strong>Apache-2.0</strong></span>
    <span class="pill">Python <strong>3.10 | 3.11 | 3.12</strong></span>
    <span class="pill">Blind Image Matrix <strong>{img_ok}/{img_total}</strong></span>
    <span class="pill">Tamper IoU <strong>{iou:.2f}</strong></span>
    <span class="pill">Zero External CDN <strong>100% Offline-Ready</strong></span>
  </div>
  <div class="cta-row">
    <a class="btn btn-primary" href="#live-audit">
      浏览内嵌交互式审计报告 / Interactive Visual Audit
    </a>
    <a class="btn btn-outline" href="visual_audit_dashboard.html">
      全屏打开独立审计仪表盘 / Open Standalone Dashboard
    </a>
    <a class="btn btn-outline" href="{REPO_URL}">GitHub Repository</a>
    <a class="btn btn-outline" href="{REPO_URL}/releases">
      Signed Releases (Ed25519)
    </a>
  </div>
</header>

<main>
  <section class="panel" id="metrics">
    <div class="section-head">
      <h2>
        <span data-lang="zh">01 · 实测基准指标概览</span>
        <span data-lang="en">01 · Live Measured Benchmark Summary</span>
      </h2>
      <span class="muted">AegisMark v{version_text} · Strength 28 · Seed 2027</span>
    </div>
    <p class="muted" data-lang="zh">
      全部指标直接提取自内嵌离线视觉审计报告的真实运行记录（3 幅 512×512 原创程序生成图
      × {attack_count} 种攻击变换、源码/文档通道与负对照实验），保留全部失败项。
    </p>
    <p class="muted" data-lang="en">
      Metrics below are parsed directly from the live-measured audit payload embedded
      in <code>visual_audit_dashboard.html</code> across {img_total} image
      transformations, source-channel checks, and negative controls.
    </p>
    <div class="kpi-grid">
      <div class="kpi">
        <span class="label">图像盲提取恢复 / Image Recovery</span>
        <span class="value" id="portal-recovery">{img_ok}/{img_total}</span>
        <span class="label">{len(samples)} fixtures × {attack_count} attacks</span>
      </div>
      <div class="kpi">
        <span class="label">嵌入画质 / Embedding PSNR</span>
        <span class="value">{_escape(psnr_span)}</span>
        <span class="label">SSIM {_escape(ssim_span)}</span>
      </div>
      <div class="kpi">
        <span class="label">恢复案例最大导频 p / Max Recovered Pilot p</span>
        <span class="value">{p_text}</span>
        <span class="label">Bonferroni p &lt; 10⁻⁶ · Max BER {ber_text}</span>
      </div>
      <div class="kpi">
        <span class="label">篡改定位精度 / Splice Pixel IoU</span>
        <span class="value">{iou:.2f}</span>
        <span class="label">0 false-positive pixels on clean image</span>
      </div>
      <div class="kpi">
        <span class="label">代码与文档溯源 / Source Matrix</span>
        <span class="value">{src_ok}/{src_total}</span>
        <span class="label">Negative controls: {ctrl_fp}/{ctrl_total} FP</span>
      </div>
      <div class="kpi">
        <span class="label">供应链公开验签 / Release Signing</span>
        <span class="value">Ed25519</span>
        <span class="label">Detached receipts &amp; SHA-256 manifests</span>
      </div>
    </div>
  </section>

  <section class="panel" id="architecture">
    <div class="section-head">
      <h2>
        <span data-lang="zh">02 · 多模态密码学溯源架构</span>
        <span data-lang="en">02 · Multimodal Cryptographic Architecture</span>
      </h2>
      <span class="muted">HKDF-SHA256 · Hamming(8,4) · DWT-DCT-QIM · Ed25519</span>
    </div>
    <div class="arch-wrap">{_architecture_svg()}</div>
    <div class="feature-grid">
      <article class="feature">
        <span class="tag">Image DWT-DCT-QIM</span>
        <h3 data-lang="zh">盲图像水印与几何旋转恢复</h3>
        <h3 data-lang="en">Blind Image Watermark &amp; Rotation Search</h3>
        <p class="muted" data-lang="zh">
          Y 亮度正交 Haar LL 子带 8×8 DCT 中频四系数 QIM 调制；支持裁剪对齐、正交
          90°/180°/270°、水平翻转与 ±1°/±2°/±3°/±5° 小角度搜索，采用 Bonferroni 校正。
        </p>
        <p class="muted" data-lang="en">
          Orthonormal Haar-LL 8×8 DCT mid-band QIM with crop registration and
          optional orthogonal/flip/small-angle search under exact Bonferroni bounds.
        </p>
      </article>
      <article class="feature">
        <span class="tag">TamperGuard</span>
        <h3 data-lang="zh">无损图像块级脆弱认证与热图</h3>
        <h3 data-lang="en">Lossless Block Tamper Localization</h3>
        <p class="muted" data-lang="zh">
          独立分块特征与每图随机盐认证标签，平衡覆盖全部边缘像素，直接输出二值篡改掩膜、
          边界框与红色叠加定位热图。
        </p>
        <p class="muted" data-lang="en">
          Independent per-block authenticated coarse luminance features producing
          pixel masks, bounding boxes, tampered ratios, and red localization overlays.
        </p>
      </article>
      <article class="feature">
        <span class="tag">Python &amp; Markdown</span>
        <h3 data-lang="zh">AST 等价源码双通道与零宽文档帧</h3>
        <h3 data-lang="en">AST-Verified Python &amp; Zero-Width Markdown</h3>
        <p class="muted" data-lang="zh">
          Python 同时嵌入 ECC 注释头与安全字符串引号通道，强制执行 AST
          抽象语法树等价校验且永不执行用户代码；Markdown 跨词边界分散冗余零宽帧，
          耐受 30% 截断。
        </p>
        <p class="muted" data-lang="en">
          Dual-channel Python provenance with mandatory AST equivalence verification,
          plus paragraph-redundant zero-width Unicode ECC frames for technical docs.
        </p>
      </article>
      <article class="feature">
        <span class="tag">Ed25519 Supply Chain</span>
        <h3 data-lang="zh">自举签名发布与批量资产清单</h3>
        <h3 data-lang="en">Self-Attested Releases &amp; Batch Manifests</h3>
        <p class="muted" data-lang="zh">
          支持单文件脱离式 Ed25519 溯源回执、代码仓库与媒体目录批量签名清单、复合 GitHub
          Action，以及在 GitHub Release 中使用自身 CLI 对发布包进行自举签名校验。
        </p>
        <p class="muted" data-lang="en">
          Detached Ed25519 receipts, signed repository/media manifests, reusable CI
          Action, and self-bootstrapped Ed25519 release artifact verification.
        </p>
      </article>
      <article class="feature"><span class="tag">SBOM &amp; SVG</span>
        <h3 data-lang="zh">供应链 SBOM 与矢量水印</h3>
        <h3 data-lang="en">SBOM Attestation &amp; SVG Provenance</h3>
        <p class="muted" data-lang="zh">CycloneDX 1.5 / SPDX 2.3 文件清单认证；
        SVG 元数据与可选坐标微编码，在元数据移除后恢复认证标识。</p>
        <p class="muted" data-lang="en">CycloneDX 1.5 / SPDX 2.3 attested inventories;
        SVG metadata and optional coordinate provenance after metadata stripping.
        Structural identifiers alone do not establish artwork integrity.</p>
      </article>
      <article class="feature" id="audio-bundle-features">
        <span class="tag">WAV Audio &amp; Unified Bundle · v{version_text}</span>
        <h3 data-lang="zh">音频盲水印与跨模态签名清单</h3>
        <h3 data-lang="en">Audio Watermarks &amp; Multimodal Bundles</h3>
        <p class="muted" data-lang="zh">16 位 PCM WAV 中频 FFT 扩频 QIM，
        认证溯源与精确 PCM 回执分别校验；统一清单绑定源码、图像、SVG、WAV、PDF
        文件与 CycloneDX/SPDX SBOM。实测音频预期 {audio_status}，清单预期
        {bundle_status}。静态门户展示实测证据，交互处理请启动本机 Studio。</p>
        <p class="muted" data-lang="en">Mid-band FFT spread QIM for 16-bit PCM WAV;
        blind authenticated provenance and exact PCM receipts have separate scopes.
        One signed inventory binds source, images, SVG, WAV, opaque PDF bytes and
        CycloneDX/SPDX SBOM. Measured audio expectations {audio_status}; bundle
        expectations {bundle_status}. Run local Studio for interactive processing.</p>
      </article>
      <article class="feature" id="pdf-inspector-features">
        <span class="tag">PDF &amp; Universal Inspector · v{version_text}</span>
        <h3 data-lang="zh">PDF 结构溯源与通用取证</h3>
        <h3 data-lang="en">PDF Provenance &amp; Universal Inspector</h3>
        <p class="muted" data-lang="zh">PDF 追加签名修订保留原始字节，以 SHA-256
        绑定完整文档。实测 PDF 预期 {_escape(pdf_status)}，十模态检验
        {_escape(inspect_status)}。JSON-LD 保留原始回执与信任状态，
        不属于 C2PA 清单。</p>
        <p class="muted" data-lang="en">Append-only signed PDF revisions preserve
        original bytes. Measured PDF expectations {_escape(pdf_status)}; inspector
        verified {_escape(inspect_status)}. Content detection covers image, SVG,
        WAV, PDF, source/text, SBOM, bundles, DOCX, XLSX and PPTX.
        C2PA-inspired JSON-LD retains
        receipts and verification scope; it is not a C2PA manifest.</p>
      </article>
      <article class="feature" id="office-audit-features">
        <span class="tag">Office &amp; Directory Audit · v{version_text}</span>
        <h3 data-lang="zh">Office 包级溯源与并行目录取证</h3>
        <h3 data-lang="en">Office Provenance &amp; Parallel Directory Audit</h3>
        <p class="muted" data-lang="zh">DOCX / XLSX / PPTX 使用已有
        Ed25519 或 HMAC-SHA256 签名，绑定全部原始 ZIP 部件，保留用户 XML。
        实测 Office 预期 {_escape(office_status)}，目录审计预期
        {_escape(audit_status)}。十模态递归扫描支持确定性 JSON、HTML、Markdown、SARIF
        报告与 CI 失败策略。</p>
        <p class="muted" data-lang="en">DOCX / XLSX / PPTX bind every original
        ZIP member with existing Ed25519 or HMAC-SHA256 signatures and preserve
        document XML. Measured Office expectations {_escape(office_status)};
        directory audit expectations {_escape(audit_status)}. Ten modalities,
        deterministic JSON / HTML / Markdown / SARIF 2.1.0, bounded parallel workers and
        CI flags for tampered, unsigned or unverified evidence.</p>
      </article>
      <article class="feature" id="trust-transparency-features">
        <span class="tag">Trust &amp; Merkle Transparency · v{version_text}</span>
        <h3 data-lang="zh">密钥轮换、撤销与检查点透明日志</h3>
        <h3 data-lang="en">Key Rotation &amp; Checkpointed Transparency</h3>
        <p class="muted" data-lang="zh">本地 Ed25519 信任库保留历史轮换密钥，
        拒绝撤销及未知密钥。哈希链、二叉 Merkle 包含证明和签名检查点记录回执。
        独立保存可信检查点才能检测已锚定尾部删除；未锚定日志没有此保证。</p>
        <p class="muted" data-lang="en">Local Ed25519 policy trusts historical
        rotated keys and rejects revoked or unknown keys. Receipt hash chains,
        binary Merkle inclusion proofs and signed checkpoints expose changes to
        retained history. Complete-tail deletion requires an independently
        retained trusted checkpoint to detect.</p>
      </article>
      <article class="feature" id="stable-ga-features">
        <span class="tag">Production / Stable · v{version_text}</span>
        <h3 data-lang="zh">SARIF 代码扫描、环境自检与稳定 API</h3>
        <h3 data-lang="en">SARIF Code Scanning, Doctor &amp; Stable API</h3>
        <p class="muted" data-lang="zh">SARIF 2.1.0 使用稳定规则与相对路径，
        支持 GitHub Code Scanning。doctor 检查十模态、Ed25519、DCT/ECC 与
        Merkle 引擎。Studio 第九个双语标签页在内存中验证信任库、日志、检查点和
        包含证明。v1.x CLI、JSON 与回执遵循 SemVer 兼容性和弃用政策。</p>
        <p class="muted" data-lang="en">SARIF 2.1.0 provides stable rule IDs,
        fingerprints and relative paths for GitHub Code Scanning. Doctor checks
        ten modalities, Ed25519, DCT/ECC and the Merkle engine. The ninth bilingual
        Studio tab verifies policy, logs, checkpoints and inclusion proofs in
        bounded memory. v1.x CLI, JSON and receipts have a SemVer
        stability contract.</p>
      </article>
    </div>
  </section>

  <section class="panel" id="streaming-dataset-html">
    <h2>v{version_text} · Streaming JSONL &amp; Offline HTML Explorers</h2>
    <p data-lang="en">Sign and verify JSONL in bounded memory, profile exact
    duplicates on disk, and explore layered SVG lineage and capsule role
    inventories offline. No-key inspection is explicitly unverified.
    All five v1.0–v1.4 contracts remain byte-identical.</p>
    <p data-lang="zh">有界内存 JSONL 签名/验证与磁盘精确去重画像，零 CDN 离线
    SVG 溯源图与胶囊角色清单交互浏览。无密钥清单明确标记未认证，五份旧契约保持不变。</p>
    <pre>aegismark dataset stream-sign --input corpus.jsonl --signing-key publisher.key
aegismark dataset stream-verify --input corpus.jsonl --keyring keyring.json
aegismark dataset profile --input corpus.jsonl --format markdown
aegismark graph export --input evidence.json --format html --output lineage.html
aegismark capsule inspect --input release.aegismark-capsule.zip --format html</pre>
    <a class="btn btn-primary" href="streaming-dataset-and-lineage-html.md">
    Streaming and HTML guide / 流式语料与 HTML 双语指南</a>
    <a class="btn" href="lineage-explorer.html">
    Illustrative lineage snapshot / 示例溯源快照浏览</a>
  </section>

  <section class="panel" id="trust-audit-airgap">
    <h2>v1.8.0 · Trust audit &amp; air-gap release / 信任审计与离线发布</h2>
    <p data-lang="en">Deterministic key windows, revocations, signer pins,
    quorum owners and RFC 6962 coverage. Offline multi-proof releases combine
    signed SBOM DSSE witnesses, selective disclosure and replayed equivalence
    under a canonical SHA-256 inventory and external Ed25519 root trust.</p>
    <p data-lang="zh">以显式审计时间和严重级别门禁检查密钥、撤销与透明日志证明。
    多模态发布归档统一校验 SBOM DSSE、独立见证、披露证明与复现回执；
    八份旧契约逐字节保留，外部撤销策略优先。</p>
    <pre>aegismark trust audit --keyring trust.json --at-time 1798675200 \\
  --fail-on error --format sarif
aegismark bundle pack-airgap --input-dir release --keyring trust.json \\
  --signing-key issuer.pem --output release.airgap.zip
aegismark bundle verify-airgap --input release.airgap.zip --keyring trust.json \\
  --format html --output release-verification.html</pre>
    <a class="btn btn-primary" href="trust-audit-and-airgap-bundle.md">
    Trust audit &amp; air-gap guide / 信任审计与离线归档双语指南</a>
  </section>
  <section class="panel" id="release-graph-rotation-sim">
    <h2>v1.11.0 · Fleet regression &amp; incident trace / 鲁棒性回退与事件溯源</h2>
    <p><code>fleet-benchmark run</code>, <code>fleet-benchmark compare</code>,
    <code>incident trace</code>: signed ten-modality measurements, BER/coverage
    regression gates, authenticated blast radius and witness quorum degradation.</p>
    <a class="btn btn-primary" href="fleet-benchmark-and-incident-trace.md">
    English / 中文 guide</a>
    <h2>v1.10.0 · Release DAG &amp; rotation simulation / 发布溯源图与轮换模拟</h2>
    <p data-lang="en">release-graph build / release-graph verify authenticate
    multi-artifact Ed25519 provenance DAGs with topological order, digest-bound
    dependencies and release ancestry checks. trust simulate-rotation evaluates
    candidate Keyring rotation, revocation and sunset policy against native
    signed evidence. Export JSON, Markdown, SARIF and script-free offline HTML.
    All ten earlier contracts remain byte-identical.</p>
    <p data-lang="zh">发布图绑定源码、数据集、权重、多模态资产、SBOM、见证和账本；
    轮换模拟预演撤销、密钥停用与门限丢失，不修改输入文件，支持 CI 门禁与离线报告。</p>
    <pre>aegismark release-graph build --input manifest.json --graph-id release-001 \\
  --signing-key publisher.key --output release-graph.json
aegismark release-graph verify --input release-graph.json --keyring trust.json
aegismark trust simulate-rotation --keyring baseline.json \\
  --candidate-keyring candidate.json --input corpus.json --fail-on-quorum-loss</pre>
    <a class="btn btn-primary" href="release-graph-and-rotation-sim.md">
    Release graph &amp; rotation guide / 发布图与轮换双语指南</a>
  </section>
  <section class="panel" id="custody-chain-gate-compare">
    <h2>v1.9.0 · Custody chain &amp; CI gate / 交接账本与 CI 门禁</h2>
    <p data-lang="en">chain build / chain verify link six Ed25519 custody stages
    with digest continuity, rotation windows and revocation over explicit pins.
    gate compare classifies new regressions, resolved findings, unchanged baseline
    findings and time-bounded signed/documented waivers, rejecting expired waivers.
    JSON, Markdown, SARIF 2.1.0 and script-free offline HTML are supported.
    All nine earlier contracts remain byte-identical.</p>
    <p data-lang="zh">六阶段账本绑定摘要、序号与签名者身份，撤销优先于显式公钥；
    CI 门禁比较治理报告并拒绝过期豁免。原生证据仍由原生验证器验证，保留外部链头
    以检测回滚。九份旧契约逐字节保留。</p>
    <pre>aegismark chain build --input stages.json --chain-id release-001 \\
  --signing-key publisher.key --output custody.json
aegismark chain verify --input custody.json --keyring trust.json
aegismark gate compare --baseline baseline.json --candidate candidate.json \\
  --at-time 1800000000 --fail-on-regression --format html --output gate.html</pre>
    <a class="btn btn-primary" href="custody-chain-and-gate-compare.md">
    Custody &amp; gate guide / 交接账本与门禁双语指南</a>
  </section>
  <section class="panel" id="selective-disclosure-reproducibility">
    <h2>Selective disclosure &amp; reproducibility / 选择性披露与跨环境复现</h2>
    <p data-lang="en">v1.7.0 adds salted Merkle claim commitments, Ed25519 root
    endorsements, external keyring trust and independent witnesses. Compare builds
    with explicit timestamp/host-path normalization while retaining payload,
    digest, signature, watermark and schema drift. All seven earlier contracts
    remain intact. Commitment and comparison scopes are recorded in every report.</p>
    <p data-lang="zh">v1.7.0 支持加盐 Merkle 选择性披露、Ed25519 根签名与 Keyring
    外部信任；跨环境产物对比仅按显式策略归一化时间戳与主机路径，保留载荷、摘要、签名、
    水印和模式漂移证据。完整保留七份旧契约。原始溯源真实性仍需独立验证。</p>
    <pre>aegismark redact-proof create --input audit.json --signing-key issuer.pem \\
  --disclose /schema_version --output public-proof.json
aegismark redact-proof verify --input public-proof.json --public-key issuer.pub
aegismark redact-proof cosign --input public-proof.json --signing-key reviewer.pem \\
  --public-key issuer.pub --output reviewed-proof.json
aegismark repro-check --left linux.whl --right windows.whl \\
  --format html --output reproducibility.html</pre>
    <a class="btn btn-primary" href="selective-disclosure-and-reproducibility.md">
    Selective disclosure &amp; reproducibility guide /
    选择性披露与跨环境复现双语指南</a>
  </section>
  <section class="panel" id="quorum-policy-matrix">
    <h2>v{version_text} · Witness Quorum &amp; Policy Matrix / 门限与策略矩阵</h2>
    <p data-lang="en">Append independent Ed25519 DSSE witness signatures, verify
    M-of-N trusted signers with revocation and owner/role gates, and evaluate
    multiple named policy profiles against one collected evidence set. Export
    deterministic JSON, Markdown, SARIF and escaped offline HTML readiness bundles.
    All six earlier contracts remain byte-identical.</p>
    <p data-lang="zh">独立 DSSE 见证人签名、M-of-N 可信门限与撤销/所有者/角色策略，
    一次收集证据评估多个环境，导出确定性 JSON、Markdown、SARIF 和离线 HTML 合规矩阵。
    六份历史冻结契约逐字节不变；所有证据保留原始验证范围。</p>
    <pre>aegismark attest cosign --input publisher.intoto.json \\
  --signing-key reviewer.key --public-key publisher.pub --output reviewed.intoto.json
aegismark attest verify-quorum --input reviewed.intoto.json \\
  --keyring keyring.json --threshold 2 --fail-on-revoked-cosigner
aegismark policy matrix --profiles profiles.json --input audit=audit.json \\
  --keyring keyring.json --format html --output readiness.html</pre>
    <a class="btn btn-primary" href="quorum-and-policy-matrix.md">
    Witness quorum &amp; matrix guide / 见证人门限与策略矩阵双语指南</a>
  </section>

  <section class="panel" id="capsule-sbom-lineage">
    <h2>v{version_text} · Air-Gapped Capsules, SBOM Governance &amp; Lineage</h2>
    <p data-lang="en">Package artifacts, receipts, stream/dataset sidecars, signed
    SBOMs, DSSE envelopes and checkpoints into deterministic signed
    <code>.aegismark-capsule.zip</code> bundles for air-gapped verification. Diff
    CycloneDX 1.5 / SPDX 2.3 components, endorse signed SBOMs as in-toto DSSE
    envelopes, and export deterministic JSON, Mermaid and Graphviz DOT lineage
    graphs. All v1.0–v1.3 contracts are preserved.</p>
    <p data-lang="zh">将多模态资产、回执、流式/数据集 sidecar、签名 SBOM、DSSE 与检查点
    打包为确定性签名的 <code>.aegismark-capsule.zip</code> 空气隔离验证胶囊；支持跨标准
    CycloneDX 1.5 / SPDX 2.3 组件漂移比对、SBOM in-toto DSSE 证明导出与零依赖
    JSON / Mermaid / DOT 溯源关系图，完整保留既有 v1.x 契约。</p>
    <pre>aegismark capsule pack --input-dir assets \\
  --output release.aegismark-capsule.zip \\
  --signing-key publisher.key --keyring keyring.json --policy policy.json
aegismark capsule verify --input release.aegismark-capsule.zip \\
  --public-key publisher.pub
aegismark sbom diff baseline.cdx.json current.spdx.json --fail-on-drift
aegismark sbom attest-intoto --input signed-sbom.json \\
  --signing-key publisher.key --output sbom.intoto.json
aegismark graph export --input release.aegismark-capsule.zip \\
  --public-key publisher.pub --format mermaid --output lineage.mmd</pre>
    <a class="btn btn-primary" href="capsule-and-sbom-governance.md">
      Capsule, SBOM &amp; lineage guide / 胶囊、SBOM 与溯源图双语指南</a>
  </section>

  <section class="panel" id="dataset-policy">
    <h2>v{version_text} · AI/RAG Dataset Integrity &amp; Policy Gates</h2>
    <p data-lang="en">Sign canonical JSONL, CSV and TSV rows with Ed25519 or
    HMAC-SHA256, localize edits and moves, and recover content-bound provenance
    watermarks from offline row subsets. Evaluate JSON policies and compare
    forensic audit snapshots in CI. All v1.0/v1.1/v1.2 contracts are preserved.</p>
    <p data-lang="zh">JSONL、CSV、TSV 行级签名与内容绑定水印，支持离线采样恢复、
    行差异定位、JSON 合规策略与审计快照回归检测，保持既有 v1.x 契约兼容。</p>
    <pre>aegismark dataset sign --input corpus.jsonl --signing-key publisher.key
aegismark dataset verify --input corpus.jsonl --public-key publisher.pub
aegismark dataset watermark --input corpus.jsonl --output marked.jsonl \\
  --columns text --signing-key publisher.key --stealth
aegismark dataset detect --input marked.jsonl --public-key publisher.pub
aegismark policy check --policy policy.json --input audit.json --format sarif
aegismark audit-diff baseline.json current.json --fail-on-regression</pre>
    <p data-lang="en">Default density 1 survives intact nonempty row sampling.
    Confidence reports verified row coverage, not subset completeness. Dataset
    operations materialize rows; existing streaming APIs retain bounded memory.
    These operations run through the local CLI or Python SDK.</p>
    <p data-lang="zh">默认密度 1 可从保留标记的非空行子集恢复，覆盖率不代表子集完整性。
    数据集操作在内存中解析行；大文件可继续使用有界内存流式 API。通过本地 CLI 或
    Python SDK 执行上述功能。</p>
    <a class="btn btn-primary" href="dataset-and-policy.md">
      Dataset &amp; policy guide / 数据集与策略双语指南</a>
  </section>

  <section class="panel" id="streaming-provenance">
    <h2>v{version_text} · Streaming ML Provenance &amp; in-toto / DSSE</h2>
    <p data-lang="en">Sign model weights and dataset archives with bounded memory,
    whole-file SHA-256 and domain-separated chunk Merkle roots. Locate modified,
    missing and added chunks. Export receipts as in-toto Statement v1 with
    Ed25519 DSSE PAE signatures; verify offline with pinned keys or a keyring.</p>
    <p data-lang="zh">面向大模型权重与数据集，以固定内存完成完整 SHA-256 与域分离
    块 Merkle 签名，定位损坏、缺失与新增块；导出 in-toto Statement v1 / Ed25519
    DSSE PAE 封装，支持固定公钥或 keyring 离线验证。</p>
    <pre>aegismark stream sign --input model.safetensors --signing-key publisher.key
aegismark stream verify --input model.safetensors --public-key publisher.pub
aegismark attest export-intoto --input model.safetensors.aegismark.json \\
  --signing-key publisher.key --output model.intoto.json
aegismark attest verify-intoto --input model.intoto.json --public-key publisher.pub
aegismark audit-dir assets --format html --output executive-audit.html</pre>
    <p data-lang="en">Executive HTML includes KPI cards, modality counts,
    per-artifact status and trust summaries. Digest indices live on disk;
    diagnostics default to 1,024 indices with exact mismatch counts. The custom
    predicate preserves source verification scope and asserts no SLSA level or
    Sigstore certificate identity. Existing v1.0/v1.1 interfaces remain available.</p>
    <p data-lang="zh">独立高管 HTML 报告包含 KPI、模态统计、逐文件状态与信任摘要。
    块摘要保存在磁盘，默认输出至多 1,024 个索引并保留精确错误总数。来源回执的
    覆盖范围不变，不声明 SLSA 等级或 Sigstore 身份；保留全部 v1.0/v1.1 接口。</p>
    <a class="btn btn-primary" href="streaming-provenance.md">
      Protocol &amp; Python guide / 协议与 Python 双语指南</a>
  </section>

  <section class="panel" id="ecosystem">
    <h2>v{version_text} · RFC 6962 &amp; CI/CD</h2>
    <p data-lang="en">Portable inclusion and consistency proofs, JUnit XML,
    Markdown step summaries and SARIF. Every v1.0.0 CLI and SDK contract
    is retained.</p>
    <p data-lang="zh">可移植包含性与一致性证明、JUnit XML、Markdown 摘要与 SARIF；
    保留全部 v1.0.0 CLI 与 SDK 契约。</p>
    <p><a class="btn btn-primary" href="studio.html">Offline Proof Inspector /
    离线证明检查器 → Trust &amp; Transparency</a>
    <a href="ci-cd-integration.md">CI/CD guide / 集成指南（EN / 中文）</a></p>
    <p class="muted" data-lang="en">Proof inspection uses browser WebCrypto without
    a server or CDN. Other Studio operations use the local Python Studio server.
    Authenticate checkpoints and retain them separately.</p>
    <p class="muted" data-lang="zh">证明检查使用浏览器 WebCrypto，无需服务器或 CDN；
    其他 Studio 功能需运行本地 Python 服务。请独立验证并保存可信检查点。</p>
    <h3>GitHub Actions</h3>
    <button class="copy-btn" type="button" data-copy-target="action-snippet">
      Copy Action / 复制 Action</button>
    <pre id="action-snippet">{_escape(action_snippet)}</pre>
    <h3>pre-commit · Offline Hooks / 离线钩子</h3>
    <button class="copy-btn" type="button" data-copy-target="hook-snippet">
      Copy Hooks / 复制钩子</button>
    <pre id="hook-snippet">{_escape(hook_snippet)}</pre>
  </section>

  <section class="panel" id="quickstart">
    <div class="section-head">
      <h2>
        <span data-lang="zh">03 · 快速上手与发布包验签</span>
        <span data-lang="en">03 · Quick Start &amp; Release Receipt Verification</span>
      </h2>
      <button class="copy-btn" type="button" data-copy-target="cli-snippet">
        Copy CLI / 复制命令
      </button>
    </div>
    <div class="code-box">
      <pre id="cli-snippet">{_escape(quickstart)}</pre>
    </div>
  </section>

  <section class="panel" id="live-audit">
    <div class="section-head">
      <h2>
        <span data-lang="zh">04 · 内嵌离线交互式视觉审计仪表盘</span>
        <span data-lang="en">04 · Embedded Interactive Visual Audit Dashboard</span>
      </h2>
      <a class="btn btn-primary" href="visual_audit_dashboard.html">
        独立窗口查看 / Fullscreen View →
      </a>
    </div>
    <p class="muted" data-lang="zh">
      下方完整嵌入零外部依赖的 <code>visual_audit_dashboard.html</code>：包含原图 /
      水印图 / 20× 残差热图对比、篡改掩膜叠加、可筛选 SVG 图表、可排序 {img_total}
      项鲁棒性矩阵与 JSON 数据导出。
    </p>
    <p class="muted" data-lang="en">
      Below is the complete self-contained <code>visual_audit_dashboard.html</code>
      with 20× luminance residual galleries, splice masks, filterable SVG bars,
      sortable {img_total}-case matrix, and raw JSON export.
    </p>
    <div class="frame-shell">
      <iframe id="visual-audit-frame" src="visual_audit_dashboard.html"
        title="AegisMark Interactive Visual Audit Dashboard" loading="lazy"></iframe>
    </div>
  </section>

  <section class="panel" id="citation">
    <div class="section-head">
      <h2>
        <span data-lang="zh">05 · 学术引用与作者信息</span>
        <span data-lang="en">05 · Academic Citation &amp; Authorship</span>
      </h2>
      <button class="copy-btn" type="button" data-copy-target="bibtex-snippet">
        Copy BibTeX / 复制引用
      </button>
    </div>
    <p class="muted" data-lang="zh">
      作者与维护者：<strong>梁子恒（Ziheng Liang）</strong>，东南大学网络空间安全学院
      硕士研究生（<code>2242575991@qq.com</code>）。学术指导：
      <strong>陈立全 教授（Prof. Liquan Chen）</strong>，东南大学网络空间安全学院
      （<code>Lqchen@seu.edu.cn</code>）。研究方向：信息隐藏与数字水印。
      项目背景：中国网络空间安全协会「开源安全奖励计划」— 原创开源软件赛道。
    </p>
    <p class="muted" data-lang="en">
      Author &amp; Maintainer: <strong>Ziheng Liang (梁子恒)</strong>, School of Cyber
      Science and Engineering, Southeast University (<code>2242575991@qq.com</code>).
      Academic Advisor: <strong>Prof. Liquan Chen (陈立全 教授)</strong>
      (<code>Lqchen@seu.edu.cn</code>). GitHub repository metadata includes
      <code>CITATION.cff</code> for one-click academic citation.
    </p>
    <div class="code-box">
      <pre id="bibtex-snippet">{_escape(bibtex)}</pre>
    </div>
  </section>

  <footer>
    AegisMark（神盾印）v{version_text} · Apache-2.0 · Zero External CDN Static Portal ·
    <a href="{REPO_URL}">GitHub</a> ·
    <a href="visual_audit_dashboard.html">Audit HTML</a>
  </footer>
</main>
<script>{_SCRIPT}</script>
</body>
</html>
"""


def build_pages_site(
    output_dir: str | Path,
    *,
    dashboard_source: str | Path | None = DEFAULT_DASHBOARD,
    regenerate_dashboard: bool = False,
    secret: str | bytes = DEFAULT_DEMO_SECRET,
    owner: str = "SEU-CyberSec",
    strength: float = 28.0,
) -> dict[str, Any]:
    """Assemble the static Pages directory with index.html and visual audit HTML."""
    destination = Path(output_dir).resolve()
    if destination == ROOT.resolve():
        raise ValueError("output_dir must be a dedicated static site directory")
    destination.mkdir(parents=True, exist_ok=True)

    target_dashboard = destination / "visual_audit_dashboard.html"
    source_path = Path(dashboard_source) if dashboard_source is not None else None
    if regenerate_dashboard or source_path is None:
        generate_html_report(target_dashboard, secret, owner=owner, strength=strength)
        dashboard_bytes = target_dashboard.read_bytes()
    else:
        if not source_path.is_file():
            raise FileNotFoundError(f"dashboard source not found: {source_path}")
        dashboard_bytes = source_path.read_bytes()
        if source_path.resolve() != target_dashboard.resolve():
            atomic_write(target_dashboard, dashboard_bytes)

    dashboard_html = dashboard_bytes.decode("utf-8")
    record = extract_audit_record(dashboard_html)
    index_bytes = render_portal_index(record).encode("utf-8")
    index_path = destination / "index.html"
    nojekyll_path = destination / ".nojekyll"
    atomic_write(index_path, index_bytes)
    atomic_write(nojekyll_path, b"")
    studio_path = destination / "studio.html"
    atomic_write(
        studio_path,
        (ROOT / "aegismark/web/studio.html")
        .read_text(encoding="utf-8")
        .replace("__VERSION__", __version__)
        .encode("utf-8"),
    )
    guide_path = destination / "ci-cd-integration.md"
    atomic_write(guide_path, (ROOT / "docs/ci-cd-integration.md").read_bytes())
    stream_guide_path = destination / "streaming-provenance.md"
    atomic_write(
        stream_guide_path, (ROOT / "docs/STREAMING_PROVENANCE.md").read_bytes()
    )
    dataset_guide_path = destination / "dataset-and-policy.md"
    atomic_write(dataset_guide_path, (ROOT / "docs/DATASET_AND_POLICY.md").read_bytes())
    capsule_guide_path = destination / "capsule-and-sbom-governance.md"
    atomic_write(
        capsule_guide_path,
        (ROOT / "docs/CAPSULE_AND_SBOM_GOVERNANCE.md").read_bytes(),
    )
    streaming_html_guide_path = destination / "streaming-dataset-and-lineage-html.md"
    atomic_write(
        streaming_html_guide_path,
        (ROOT / "docs/STREAMING_DATASET_AND_LINEAGE_HTML.md").read_bytes(),
    )
    from aegismark.graph import build_lineage_graph, render_lineage_html

    quorum_guide_path = destination / "quorum-and-policy-matrix.md"
    atomic_write(
        quorum_guide_path,
        (ROOT / "docs/QUORUM_AND_POLICY_MATRIX.md").read_bytes(),
    )
    disclosure_guide_path = destination / "selective-disclosure-and-reproducibility.md"
    atomic_write(
        disclosure_guide_path,
        (ROOT / "docs/SELECTIVE_DISCLOSURE_AND_REPRODUCIBILITY.md").read_bytes(),
    )
    trust_airgap_guide_path = destination / "trust-audit-and-airgap-bundle.md"
    atomic_write(
        trust_airgap_guide_path,
        (ROOT / "docs/TRUST_AUDIT_AND_AIRGAP_BUNDLE.md").read_bytes(),
    )

    lineage_path = destination / "lineage-explorer.html"
    illustrative_graph = build_lineage_graph(
        {
            "files": [
                {
                    "path": "illustrative/corpus.jsonl",
                    "status": "unverified",
                    "inspection": {
                        "receipt": {
                            "algorithm": "HMAC-SHA256",
                            "statement": {
                                "kind": "illustrative-dataset-snapshot",
                                "note": (
                                    "Example metadata only; no artifact verification."
                                ),
                            },
                        },
                    },
                }
            ],
            "policy_results": [
                {"policy_passed": False, "reason": "Illustrative snapshot"}
            ],
        }
    )
    atomic_write(lineage_path, render_lineage_html(illustrative_graph).encode("utf-8"))

    custody_guide_path = destination / "custody-chain-and-gate-compare.md"
    atomic_write(
        custody_guide_path,
        (ROOT / "docs/CUSTODY_CHAIN_AND_GATE_COMPARE.md").read_bytes(),
    )
    files_info: dict[str, dict[str, Any]] = {}
    release_graph_guide_path = destination / "release-graph-and-rotation-sim.md"
    atomic_write(
        release_graph_guide_path,
        (ROOT / "docs/RELEASE_GRAPH_AND_ROTATION_SIM.md").read_bytes(),
    )
    fleet_guide_path = destination / "fleet-benchmark-and-incident-trace.md"
    atomic_write(
        fleet_guide_path,
        (ROOT / "docs/FLEET_BENCHMARK_AND_INCIDENT_TRACE.md").read_bytes(),
    )
    for path in (
        index_path,
        target_dashboard,
        nojekyll_path,
        studio_path,
        guide_path,
        stream_guide_path,
        dataset_guide_path,
        capsule_guide_path,
        streaming_html_guide_path,
        quorum_guide_path,
        disclosure_guide_path,
        trust_airgap_guide_path,
        custody_guide_path,
        release_graph_guide_path,
        fleet_guide_path,
        lineage_path,
    ):
        raw = path.read_bytes()
        files_info[path.name] = {
            "size_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }

    manifest = {
        "project": "AegisMark",
        "version": __version__,
        "live_url": PAGES_URL,
        "repository_url": REPO_URL,
        "generated_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "summary": record["summary"],
        "files": files_info,
    }
    manifest_path = destination / "site_manifest.json"
    atomic_write(
        manifest_path,
        (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )
    return {
        "output_dir": str(destination),
        "version": __version__,
        "files": files_info,
        "manifest": str(manifest_path),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build the zero-CDN bilingual AegisMark static Pages portal."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("_site"),
        help="target static directory (default: _site)",
    )
    parser.add_argument(
        "--dashboard-source",
        type=Path,
        default=DEFAULT_DASHBOARD,
        help="existing visual_audit_dashboard.html to embed",
    )
    parser.add_argument(
        "--regenerate-dashboard",
        action="store_true",
        help="re-run live benchmark instead of reusing --dashboard-source",
    )
    parser.add_argument("--owner", default="SEU-CyberSec")
    parser.add_argument("--strength", type=float, default=28.0)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = build_pages_site(
            args.output_dir,
            dashboard_source=args.dashboard_source,
            regenerate_dashboard=args.regenerate_dashboard,
            owner=args.owner,
            strength=args.strength,
        )
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print(
            json.dumps({"error": str(exc), "type": type(exc).__name__}),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
