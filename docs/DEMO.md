# Five-minute reproducible demo / 五分钟演示

After editable installation, run:

```powershell
aegismark benchmark --output-dir examples/benchmark_results --report examples/benchmark_report.md
```

The command creates original fixtures and marked images, a protected/tampered pair, a heatmap, source examples and JSON/CSV/Markdown measurements. The benchmark key below is intentionally public and must never protect production data.

```powershell
$env:AEGISMARK_SECRET = 'aegismark-public-benchmark-key-v1'
aegismark image-extract --input examples/benchmark_results/fixtures/harbor_marked.png
aegismark code-extract --input examples/benchmark_results/fixtures/demo_marked.py
aegismark text-extract --input examples/benchmark_results/fixtures/document_marked.md
aegismark tamper-detect --input examples/benchmark_results/fixtures/tampered.png --heatmap demo_heatmap.png
```

The first three extractions return exit code 0 with authenticated identifiers. Tamper detection intentionally returns 1 and produces a red overlay. Compare it with `fixtures/tamper_mask.png` and inspect the precise ratio/boxes in JSON.

Open `examples/benchmark_report.md` to compare all transformations. Read the short-source comment-removal and Unicode-sanitization rows as expected evidence loss. Show `tests/test_code_text.py` for controlled execution equivalence and `docs/THREAT_MODEL.md` for the contracts. A successful three-fixture demo is an engineering demonstration, not proof of universal robustness or legal authorship.

## Batch release provenance / 仓库溯源

Use the generated fixture folder as a small local repository. Keep output outside
input; the key here is intentionally public. Eligible Markdown and all Python
files receive provenance, while images are copied unchanged. Exclude the already
marked Markdown fixture so the demo embeds the original document once.

```powershell
aegismark repo-embed --input-dir examples/benchmark_results/fixtures --output-dir demo_release --secret "demo-repository-key" --owner "SEU-CyberSec" --asset-prefix "release-v0.3" --exclude "*marked.md"
aegismark repo-verify --input-dir demo_release --secret "demo-repository-key"
```

The HMAC-authenticated `demo_release/provenance_manifest.json` records content hashes and AST
checks. After whitespace edits or truncating the marked Markdown by 30%, rerun
verification and inspect `modified_but_provenance_intact`. A complete quote
channel (at least 336 eligible literals) can survive comment removal. Short files
rely on their headers. Inspect `ast_matches_manifest` before treating an edited
Python file as equivalent to the release.

## Offline dashboard / 离线可视化审计

```powershell
aegismark html-report --output examples/visual_audit_dashboard.html --secret "aegismark-benchmark-demo-key" --owner "SEU-CyberSec" --strength 28
```

Open the generated HTML directly in a browser. Compare original/watermarked/20×
luminance-residual thumbnails, then inspect the protected/tampered/mask/overlay
sequence and exact detected boxes. Filter the chart and table to `jpeg_q50`, select
a fixture, and sort raw BER or pilot p-values. Reset filters to recover all 36 rows.

Expand the AST hash comparison, inspect structural-quote recovery after comment
removal and Markdown recovery after 30% truncation, and download the run JSON.
Images, CSS, SVG, JavaScript and measurements are embedded in the same file; no
connection is required. Metrics use full-resolution images before thumbnailing.
The default benchmark and this dashboard use different public demonstration keys.
To refresh README metrics from the default benchmark without encoding loss, run:

```powershell
python examples/update_readme_metrics.py
```

## Public verification / Ed25519 公开验证

Generate a new keypair, sign an existing marked fixture, and verify without sharing the embedding secret:

```powershell
aegismark keygen --private-key ed25519_private.pem --public-key ed25519_public.pem
aegismark receipt-sign --input examples/benchmark_results/fixtures/harbor_marked.png --secret aegismark-public-benchmark-key-v1 --signing-key ed25519_private.pem --owner SEU-CyberSec --output demo_receipt.json
aegismark receipt-verify --input examples/benchmark_results/fixtures/harbor_marked.png --receipt demo_receipt.json --public-key ed25519_public.pem
aegismark repo-embed --input-dir examples/benchmark_results/fixtures --output-dir demo_signed_release --secret demo-repository-key --owner SEU-CyberSec --signing-key ed25519_private.pem --exclude "*marked.md"
aegismark repo-verify --input-dir demo_signed_release --public-key ed25519_public.pem
```

For dual verification, append `--secret demo-repository-key` to the last command. Public verification rejects changed binary assets too. The two output directories must be fresh; key generation intentionally rejects existing PEM destinations. Keep the signing private key separate from release artifacts. Judges can receive only the public PEM through an authenticated channel.

## One-command Studio / 一键交互演示

```powershell
aegismark studio --open-browser
```

Visit `http://127.0.0.1:8765`. Click “一键加载演示样例 / Load Procedural Demo Fixture” in each tab:

1. Image: a 512×512 procedural harbor is marked, transformed with JPEG Q=65 and blindly extracted. Compare original, marked, 20× residual and attacked preview; inspect PSNR, SSIM, owner/asset IDs, pilot p and raw BER.
2. Tamper: protect the same fixture, splice the aligned rectangle `[160,160,288,288]`, and inspect the red heatmap, mask, boxes and area ratio 0.0625. Uncheck simulated splice to verify the clean protected image.
3. Python: generate 400 string literals, embed both channels and extract. The AST-equivalence badge records the embedding check. The displayed output is copyable and never executed.
4. Markdown: generate technical paragraphs, embed zero-width ECC frames and extract; inspect the authenticated identifiers.

Switch languages in the header. Real uploads use the same live SDK routes. The prefilled secret is intentionally public. The local service stores neither keys nor uploads on disk; close it with Ctrl+C. `--port 0` selects an ephemeral port and prints its URL as JSON. The UI uses existing scientific dependencies and adds no web framework or browser asset downloads.

## CI and collaboration drafts / CI 与协作草稿

Inspect `action.yml` and `.pre-commit-hooks.yaml`, then follow [CI.md](CI.md) for a downstream configuration using the trusted public key. Show the 15 real collaboration drafts without creating issues:

```powershell
python scripts/seed_github_issues.py --repo YOUR_ORG/track1-aegismark --dry-run
```

The JSON includes all tasks, acceptance criteria and A/B/C workstream labels. After actual publication and review, explicit `--apply` can create the missing issues through authenticated `gh`; default mode remains local and requires no GitHub account.
