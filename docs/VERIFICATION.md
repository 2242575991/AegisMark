# AegisMark v0.4.1 — Verification record

Verified on 2026-12-25 with `D:\anaconda\python.exe` on Windows and hosted GitHub Actions CI on `https://github.com/2242575991/AegisMark`.

## Environment and commands

Python **3.11.7**, NumPy **1.26.4**, SciPy
**1.11.4**, Pillow **10.2.0**, cryptography **42.0.2**; pytest **7.4.0**,
Ruff **0.17.8**, mypy **1.20.2**. Editable installation reports AegisMark **0.4.1**.

```powershell
D:\anaconda\python.exe -m pip install -e ".[dev]"
D:\anaconda\python.exe -m ruff check aegismark tests examples scripts
D:\anaconda\python.exe -m ruff format --check aegismark tests scripts
D:\anaconda\python.exe -m mypy aegismark
D:\anaconda\python.exe -m pytest -q
D:\anaconda\python.exe -m aegismark benchmark --output-dir examples/benchmark_results --report examples/benchmark_report.md
D:\anaconda\python.exe examples/update_readme_metrics.py
D:\anaconda\python.exe -m aegismark html-report --output examples/visual_audit_dashboard.html --secret "aegismark-benchmark-demo-key" --owner "SEU-CyberSec"
D:\anaconda\python.exe -m pip wheel --no-deps . -w dist_check
```

| Gate | Observed result |
|:--|:--|
| Editable install | AegisMark 0.4.1 installed successfully |
| Ruff lint | All checks passed, including examples |
| Ruff format | 47 files already formatted |
| mypy | No issues in 29 source files |
| pytest | **220 passed**, 0 failed, 0 skipped, in **133.97 s** |
| Default benchmark | **36/36** image recoveries; **8/8** source expectations met |
| HTML report | **36/36** image recoveries; **1,441,244 bytes**, below 2.5 MB |
| Wheel & sdist | aegismark-0.4.1-py3-none-any.whl & aegismark-0.4.1.tar.gz built; isolated wheel import/Studio smoke & static Pages portal build passed |
| UTF-8 scan | Source/documentation/config/UI files decoded; no placeholder or replacement corruption |

The generated Python carrier fixtures retain their quote spelling. Only their
single-line ECC headers are exempt from Ruff's line-length rule. Ed25519 uses the `cryptography` runtime dependency; the local Studio adds no
web framework dependency. PyYAML is a development-only YAML-validation dependency.

## Default benchmark measurements

| Observation | Measured result |
|:--|:--|
| QIM strength / maximum repetition | 28 / 11 |
| Payload | 21 bytes; 48-bit HMAC-SHA256 tag |
| Embedding PSNR range | **41.097–42.270 dB** |
| Embedding SSIM range | **0.9550–0.9928** |
| Maximum raw pre-ECC BER | **6.575%** |
| Minimum bipolar NC | **0.8685** |
| Largest corrected pilot p | **1.837e-18** |
| Aligned splice mask IoU | **1.0000** |
| False-positive pixels / clean invalid blocks | **0 / 0** |
| Unmarked/wrong-key authenticated positives | **0/6** |

[JSON/CSV and full-resolution fixtures](../examples/benchmark_results/) and the
[standalone Markdown report](../examples/benchmark_report.md) come from the same
completed default run. README metric blocks are regenerated from that JSON with
explicit UTF-8 reads and writes and checked for exact agreement in tests.

## Dashboard and repository evidence

The [offline HTML dashboard](../examples/visual_audit_dashboard.html) uses the
separate public demonstration key shown above. Its measured embedding PSNR range
is **41.348–42.225 dB**, SSIM
**0.9554–0.9928**, and pixel IoU **1.00**.
It embeds 13 valid optimized PNG thumbnails, all 36 SVG/table cases and the full
run JSON. Both reports retain expected loss from short-code header stripping and
Unicode sanitization. Custom keys are used for live measurements and are never
serialized in reports.

Browser checks in Microsoft Edge opened the live bilingual Studio, inspected the
Chinese/English toggle and ran the one-click image and tamper demos. The JPEG Q=65
image recovered its authenticated payload. The splice produced boxes
`[[160,160,288,288]]` and `tampered_ratio: 0.0625`, with mask/overlay images.
HTTP tests independently exercise all four tabs, every image transformation,
wrong keys, input limits and JSON error responses. Offline-dashboard tests verify
PNG data URIs, full run JSON, AST hashes, source recovery, live metrics, expected
failure rendering, escaped labels and CLI outputs.

Repository tests cover multi-file releases, Chinese paths and text, per-file AST
equality, full HMAC-SHA256 manifest authentication, default/user exclusions,
short-Markdown skips, comment removal, reformatting and 30% Markdown truncation.
They distinguish exact hash integrity from retained provenance and current AST
identity, and reject wrong keys, changed manifests, missing/stripped files and
mismatched asset identifiers. Input repositories remain unchanged.

Ed25519 tests cover all artifact modalities, direct cryptography signature
interoperability, metadata/artifact tampering, wrong trusted keys, public-only
and dual repository checks, copied binary assets and real CLI integration.
Ecosystem tests parse both YAML configs, exercise the Action argument/exit
contract, validate citation metadata and extract all 15 real tasks in default
and explicit dry runs with no `gh` on PATH. Issue/label mutations are stubbed;
no live issues were created.

The wheel contains `crypto/asymmetric.py`, `web/studio.py`, `web/studio.html`,
the repository/report modules, CLI and `py.typed`. An isolated Python process
loaded the wheel directly outside the checkout, generated Ed25519 keys, read
its packaged bilingual HTML and created/closed an ephemeral Studio server. Temporary `dist_check/` and `build/` directories
were removed after archive inspection. Citation and GitHub YAML parse correctly.
Test success is not a claim of 100% code coverage. Synthetic-fixture and channel
limits remain documented in [THREAT_MODEL.md](THREAT_MODEL.md).

## Publication records

The current release's gate results, audio/bundle measurements, Studio checks and
package inspection are recorded in [v0.6.0 verification](VERIFICATION_V0.6.0.md).
The [v0.5.0 verification](VERIFICATION_V0.5.0.md) retains dependency compatibility,
SBOM schema checks and earlier robustness records. Earlier sections retain their
historical scope and measurements.

Author/advisor/program details are recorded in [AUTHORS.md](../AUTHORS.md) and
[CITATION.cff](../CITATION.cff). Public hosting, hosted CI, additional contributors
and future reviewed PRs follow the [competition checklist](COMPETITION_CHECKLIST.md).
