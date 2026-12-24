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
