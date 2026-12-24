# Local verification record

The final default profile uses QIM spacing **28**, adaptive repetition up to **11**, and a 21-byte authenticated payload. This record covers local execution, not unobserved hosted CI results.

## Environment

- Windows, Anaconda Python **3.11.7** (`D:\anaconda\python.exe`).
- NumPy **1.26.4**, SciPy **1.11.4**, Pillow **10.2.0**.
- pytest **7.4.0**, Ruff **0.17.8**, mypy **1.20.2**.
- Installed in editable mode; the generated `aegismark` console entry point executes successfully.

## Tests and checks

```powershell
python -m pytest -q --cov=aegismark --cov-report=term-missing --junitxml=test-results.xml
python -m ruff check aegismark tests examples/compare_strengths.py
python -m ruff format --check aegismark tests examples/compare_strengths.py
python -m mypy aegismark
python -m pip wheel . --no-deps --no-build-isolation --wheel-dir dist
```

Observed test result: **98 passed, 0 failed, 0 skipped, in 40.14 s**. Parent-process line coverage: **84%**. CLI tests invoke real subprocesses; those child processes are not included in that coverage percentage. Test success is not a claim of 100% code coverage.

Ruff lint/format and mypy pass. All 21 discovered submodules import without side effects, including the guarded module entry point. The wheel builds successfully; it contains the CLI entry point, type marker, runtime modules and license files. Six workflow/issue/dependency YAML files parse successfully. Hosted Windows/Linux matrix results remain pending publication.

The tests cover payload authentication and every single-bit payload edit, all sixteen Hamming nibbles with every single-bit correction, detected double-bit errors, interleaver inversion, seeded 15/20/25% random-error stress with repetition 31, the 36-case blind image transform matrix, alpha/grayscale/odd dimensions, tamper masks and foreign-nonce blocks, AST equality and controlled execution equivalence, complete structural extraction after comment removal, text truncation/deletion and CLI JSON/exit codes.

## Actual CLI benchmark

```powershell
aegismark benchmark --output-dir examples/benchmark_results --report examples/benchmark_report.md
```

| Observation | Measured result |
|:--|:--|
| Image payload recovery | **36/36** |
| Embedding PSNR range | **41.097–42.270 dB** |
| Mean embedding PSNR | **41.565 dB** |
| Embedding SSIM range | **0.9550–0.9928** |
| Maximum observed raw pre-ECC BER | **6.575%** |
| Minimum bipolar NC | **0.8685** |
| Maximum corrected pilot p among image cases | **1.837 × 10⁻¹⁸** |
| Aligned splice mask IoU | **1.0000** |
| False-positive mask pixels / clean invalid blocks | **0 / 0** |
| Unmarked/wrong-key authenticated positives | **0/6** |
| Source expectations met | **8/8**, including two expected evidence-loss cases |

All original fixtures, marked outputs, mask/overlay, machine-readable metrics and report are in [examples/benchmark_results](../examples/benchmark_results/). Both compared strengths and every measured calibration case remain in [strength_comparison.json](../examples/strength_comparison.json). Synthetic fixtures, tiny control samples, explicit code capacity, Unicode removal and block-feature limits constrain these claims as explained in [THREAT_MODEL.md](THREAT_MODEL.md).

## External completion requirements

No remote repository or authenticated publication target was supplied. Remote hosting, actual CI runs, three real contributors and future reviewed PRs cannot be created by a local test run. Author/advisor names and the official competition title also require correction of the supplied garbled metadata. See [COMPETITION_CHECKLIST.md](COMPETITION_CHECKLIST.md) for the concrete publication steps.
