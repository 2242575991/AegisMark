# AegisMark — Reproducible Multimodal Benchmark

Generated: 2026-12-25T02:56:31.299796+00:00. AegisMark 0.3.0.

## Protocol

Three original procedural fixtures, 512×512 RGB; seed 2027, Haar-LL / 8×8 DCT, QIM spacing 28, 96 pilot bits, extended Hamming(8,4), adaptive odd repetition up to 11.

The fixed payload epoch is in `aegismark/benchmark/runner.py`; the key profile is PUBLIC_DEMO_ONLY. No original pixels, image metadata, or reference-size hint are given to extraction. Center cropping removes approximately 10% of area; edge cropping removes 10% of width. A bounded center/edge canvas search performs registration and all planned pilot tests receive Bonferroni correction. JPEG uses Pillow quality and explicit 4:2:0 subsampling.

Embedding PSNR compares source with marked RGB; attacked PSNR/SSIM compare the marked image with the transformed image only when dimensions agree. SSIM uses luminance, an 11×11 Gaussian window, σ=1.5, population variance and the valid interior. BER is measured on raw extracted coded bits before repetition/SEC-DED, excluding geometric erasures; coverage reports the observed fraction. Bipolar NC = 1 − 2 BER. Recovery requires a verified MAC, the expected identifiers and corrected pilot p < 10⁻⁶.

## Embedding quality

| Fixture | PSNR (dB) | SSIM | Repetition | Payload bytes |
|:--|--:|--:|--:|--:|
| harbor | 41.327 | 0.95503 | 11 | 21 |
| texture | 42.270 | 0.99284 | 11 | 21 |
| diagram | 41.097 | 0.95851 | 11 | 21 |

## Image robustness

| Fixture | Transformation | Raw BER | NC | Coverage | Recovery | Corrected p | Attack PSNR | Attack SSIM |
|:--|:--|--:|--:|--:|:--:|--:|--:|--:|
| harbor | identity | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | ∞ | 1.0000 |
| harbor | jpeg_q85 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 41.69 | 0.9888 |
| harbor | jpeg_q65 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 39.56 | 0.9822 |
| harbor | jpeg_q50 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 38.67 | 0.9766 |
| harbor | gaussian_sigma3 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 38.55 | 0.9490 |
| harbor | gaussian_sigma6 | 0.0011 | 0.9978 | 1.000 | yes | 1.224e-27 | 32.56 | 0.8262 |
| harbor | median_3x3 | 0.0003 | 0.9995 | 1.000 | yes | 1.262e-29 | 47.62 | 0.9887 |
| harbor | resize_restore_075 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 43.12 | 0.9910 |
| harbor | center_crop_area10 | 0.0000 | 1.0000 | 0.881 | yes | 5.066e-24 | n/a | n/a |
| harbor | edge_crop_area10 | 0.0000 | 1.0000 | 0.878 | yes | 3.619e-25 | n/a | n/a |
| harbor | brightness_110 | 0.0030 | 0.9940 | 1.000 | yes | 1.262e-29 | 25.08 | 0.9945 |
| harbor | contrast_110 | 0.0038 | 0.9924 | 1.000 | yes | 1.262e-29 | 36.40 | 0.9982 |
| texture | identity | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | ∞ | 1.0000 |
| texture | jpeg_q85 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 37.48 | 0.9864 |
| texture | jpeg_q65 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 35.13 | 0.9683 |
| texture | jpeg_q50 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 34.04 | 0.9545 |
| texture | gaussian_sigma3 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 38.55 | 0.9892 |
| texture | gaussian_sigma6 | 0.0014 | 0.9973 | 1.000 | yes | 1.224e-27 | 32.56 | 0.9588 |
| texture | median_3x3 | 0.0657 | 0.8685 | 1.000 | yes | 1.837e-18 | 34.10 | 0.9249 |
| texture | resize_restore_075 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 46.37 | 0.9964 |
| texture | center_crop_area10 | 0.0000 | 1.0000 | 0.881 | yes | 5.066e-24 | n/a | n/a |
| texture | edge_crop_area10 | 0.0000 | 1.0000 | 0.878 | yes | 3.619e-25 | n/a | n/a |
| texture | brightness_110 | 0.0046 | 0.9908 | 1.000 | yes | 1.262e-29 | 26.72 | 0.9919 |
| texture | contrast_110 | 0.0049 | 0.9903 | 1.000 | yes | 1.262e-29 | 40.55 | 0.9960 |
| diagram | identity | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | ∞ | 1.0000 |
| diagram | jpeg_q85 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 39.60 | 0.9872 |
| diagram | jpeg_q65 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 36.18 | 0.9755 |
| diagram | jpeg_q50 | 0.0005 | 0.9989 | 1.000 | yes | 1.262e-29 | 34.87 | 0.9693 |
| diagram | gaussian_sigma3 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 38.55 | 0.9551 |
| diagram | gaussian_sigma6 | 0.0008 | 0.9984 | 1.000 | yes | 1.224e-27 | 32.56 | 0.8477 |
| diagram | median_3x3 | 0.0381 | 0.9237 | 1.000 | yes | 5.878e-26 | 28.64 | 0.9484 |
| diagram | resize_restore_075 | 0.0141 | 0.9719 | 1.000 | yes | 5.878e-26 | 31.86 | 0.9675 |
| diagram | center_crop_area10 | 0.0000 | 1.0000 | 0.881 | yes | 5.066e-24 | n/a | n/a |
| diagram | edge_crop_area10 | 0.0000 | 1.0000 | 0.878 | yes | 3.619e-25 | n/a | n/a |
| diagram | brightness_110 | 0.0062 | 0.9876 | 1.000 | yes | 1.262e-29 | 22.89 | 0.9938 |
| diagram | contrast_110 | 0.0054 | 0.9892 | 1.000 | yes | 1.262e-29 | 33.22 | 0.9977 |

Image recovery: **36/36**. Minimum embedding PSNR: **41.097 dB**.

## Python and Markdown

| Carrier | Transformation | Recovery | Expected | Channel | AST equal |
|:--|:--|:--:|:--:|:--|:--:|
| code_small | identity | True | True | comment-header | True |
| code_small | whitespace_trailing | True | True | comment-header | True |
| code_small | comments_removed | False | False | none | True |
| code_400_literals | comments_removed | True | True | structural-quotes | True |
| text | identity | True | True | zero-width-frames | n/a |
| text | tail_truncate30 | True | True | zero-width-frames | n/a |
| text | paragraph_delete_3_of_9 | True | True | zero-width-frames | n/a |
| text | unicode_sanitization | False | False | none | n/a |

## Tamper localization

Block mask IoU: **1.0000**; false-positive pixels: **0**; clean invalid blocks: **0**; protected-image PSNR: **58.00 dB**. The aligned block-splice example is saved with its pixel mask and red overlay.

## Controls and interpretation

Authenticated positives among unmarked/wrong-key controls: **0/6**. This small control set does not empirically establish a 10⁻⁶ population false-positive rate. The exact binomial tail assumes independent fair pilot bits; its p-value is statistical evidence, not a probability that authorship is true. Authentication is a separate HMAC check.

These are synthetic engineering fixtures, not a representative natural-image corpus. The measured successes do not establish robustness to rotation, arbitrary crop offsets, geometric resampling, or deliberate watermark removal. Crop registration recognizes nearby standard canvases; arbitrary original dimensions may require a size hint. Small/flat/clipped images can have less redundancy or fail embedding. The source header can be stripped; only sufficiently large literal channels survive. Unicode sanitization removes text provenance. TamperGuard needs lossless storage and can miss edits preserving its coarse features. It is independent of the robust image channel.

## Reproduction

```powershell
python -m pip install -e '.[dev]'
python -m pip install -r requirements-benchmark.txt
aegismark benchmark --output-dir examples/benchmark_results --size 512 --seed 2027 --strength 28
python -m pytest -q
```

Environment: python=3.11.7; os=Windows; numpy=1.26.4; scipy=1.11.4; pillow=10.2.0.

Artifact integrity (SHA-256 of source pixel bytes) and full detection evidence are in `benchmark.json`; `benchmark.csv` provides machine-readable per-image metrics.
