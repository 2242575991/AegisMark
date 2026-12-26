# AegisMark — Reproducible Multimodal Benchmark

Generated: 2026-12-26T20:22:58.387860+00:00. AegisMark 0.8.0.

## Protocol

Three original procedural fixtures, 512×512 RGB; seed 2027, Haar-LL / 8×8 DCT, QIM spacing 28, 96 pilot bits, extended Hamming(8,4), adaptive odd repetition up to 11.

The fixed payload epoch is in `aegismark/benchmark/runner.py`; the key profile is CALLER_SUPPLIED. No original pixels, image metadata, or reference-size hint are given to extraction. Center cropping removes approximately 10% or 20% of area; edge cropping removes 10% of width. A bounded center/edge canvas search performs registration and all planned pilot tests receive Bonferroni correction. JPEG uses Pillow quality and explicit 4:2:0 subsampling.
Rotation cases (+2°, −2°, +5°) record ordinary extraction first, then a fixed bounded rotation search without the true-angle hint. The same candidate list [-5.0, -3.0, -2.0, -1.0, 1.0, 2.0, 3.0, 5.0] is used for every rotation. BER/coverage refer to recovered registration, with baseline metrics and angle errors retained in JSON/CSV. Blur radii are 0.8/1.2 pixels; seeded salt-and-pepper noise replaces 0.5%/1.0% of distinct pixels.

Embedding PSNR compares source with marked RGB; attacked PSNR/SSIM compare the marked image with the transformed image only when dimensions agree. SSIM uses luminance, an 11×11 Gaussian window, σ=1.5, population variance and the valid interior. BER is measured on raw extracted coded bits before repetition/SEC-DED, excluding geometric erasures; coverage reports the observed fraction. Bipolar NC = 1 − 2 BER. Recovery requires a verified MAC, the expected identifiers and corrected pilot p < 10⁻⁶.

## Embedding quality

| Fixture | PSNR (dB) | SSIM | Repetition | Payload bytes |
|:--|--:|--:|--:|--:|
| harbor | 41.372 | 0.95536 | 11 | 21 |
| texture | 42.225 | 0.99282 | 11 | 21 |
| diagram | 41.348 | 0.96067 | 11 | 21 |

## Image robustness

| Fixture | Transformation | Raw BER | NC | Coverage | Recovery | Corrected p | Attack PSNR | Attack SSIM |
|:--|:--|--:|--:|--:|:--:|--:|--:|--:|
| harbor | identity | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | ∞ | 1.0000 |
| harbor | jpeg_q85 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 42.00 | 0.9888 |
| harbor | jpeg_q65 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 39.69 | 0.9823 |
| harbor | jpeg_q50 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 38.81 | 0.9765 |
| harbor | gaussian_sigma3 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 38.55 | 0.9490 |
| harbor | gaussian_sigma6 | 0.0014 | 0.9973 | 1.000 | yes | 1.262e-29 | 32.56 | 0.8263 |
| harbor | median_3x3 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 47.64 | 0.9887 |
| harbor | resize_restore_075 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 43.12 | 0.9910 |
| harbor | center_crop_area10 | 0.0000 | 1.0000 | 0.878 | yes | 3.167e-25 | n/a | n/a |
| harbor | center_crop_area20 | 0.0000 | 1.0000 | 0.764 | yes | 8.106e-23 | n/a | n/a |
| harbor | edge_crop_area10 | 0.0000 | 1.0000 | 0.875 | yes | 3.619e-25 | n/a | n/a |
| harbor | rotation_plus2 | 0.0092 | 0.9816 | 1.000 | yes | 2.651e-28 | 26.40 | 0.8311 |
| harbor | rotation_minus2 | 0.0122 | 0.9756 | 1.000 | yes | 2.571e-26 | 26.32 | 0.8312 |
| harbor | rotation_plus5 | 0.0219 | 0.9562 | 1.000 | yes | 2.571e-26 | 22.76 | 0.7908 |
| harbor | gaussian_blur_08 | 0.0016 | 0.9968 | 1.000 | yes | 1.262e-29 | 42.21 | 0.9934 |
| harbor | gaussian_blur_12 | 0.0108 | 0.9784 | 1.000 | yes | 1.224e-27 | 38.85 | 0.9815 |
| harbor | salt_pepper_005 | 0.1258 | 0.7484 | 1.000 | yes | 6.010e-14 | 28.56 | 0.8247 |
| harbor | salt_pepper_010 | 0.2484 | 0.5032 | 1.000 | no | 1.074e-05 | 25.59 | 0.6890 |
| harbor | brightness_110 | 0.0024 | 0.9951 | 1.000 | yes | 1.262e-29 | 25.08 | 0.9945 |
| harbor | contrast_110 | 0.0030 | 0.9940 | 1.000 | yes | 1.262e-29 | 36.39 | 0.9982 |
| texture | identity | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | ∞ | 1.0000 |
| texture | jpeg_q85 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 37.56 | 0.9864 |
| texture | jpeg_q65 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 35.14 | 0.9683 |
| texture | jpeg_q50 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 33.98 | 0.9545 |
| texture | gaussian_sigma3 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 38.55 | 0.9892 |
| texture | gaussian_sigma6 | 0.0016 | 0.9968 | 1.000 | yes | 1.262e-29 | 32.56 | 0.9588 |
| texture | median_3x3 | 0.0720 | 0.8561 | 1.000 | yes | 1.820e-17 | 34.09 | 0.9248 |
| texture | resize_restore_075 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 46.38 | 0.9964 |
| texture | center_crop_area10 | 0.0000 | 1.0000 | 0.878 | yes | 3.167e-25 | n/a | n/a |
| texture | center_crop_area20 | 0.0000 | 1.0000 | 0.764 | yes | 8.106e-23 | n/a | n/a |
| texture | edge_crop_area10 | 0.0000 | 1.0000 | 0.875 | yes | 3.619e-25 | n/a | n/a |
| texture | rotation_plus2 | 0.0279 | 0.9443 | 1.000 | yes | 1.234e-24 | 20.69 | 0.1512 |
| texture | rotation_minus2 | 0.0317 | 0.9367 | 1.000 | yes | 2.571e-26 | 20.69 | 0.1521 |
| texture | rotation_plus5 | 0.0346 | 0.9307 | 1.000 | yes | 9.196e-22 | 20.26 | 0.1463 |
| texture | gaussian_blur_08 | 0.0436 | 0.9129 | 1.000 | yes | 4.379e-23 | 35.49 | 0.9468 |
| texture | gaussian_blur_12 | 0.2987 | 0.4026 | 1.000 | no | 9.311e-10 | 30.55 | 0.8172 |
| texture | salt_pepper_005 | 0.1250 | 0.7500 | 1.000 | yes | 6.010e-14 | 28.88 | 0.9073 |
| texture | salt_pepper_010 | 0.2492 | 0.5016 | 1.000 | yes | 1.037e-11 | 25.89 | 0.8257 |
| texture | brightness_110 | 0.0057 | 0.9886 | 1.000 | yes | 1.262e-29 | 26.72 | 0.9919 |
| texture | contrast_110 | 0.0065 | 0.9870 | 1.000 | yes | 1.262e-29 | 40.55 | 0.9960 |
| diagram | identity | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | ∞ | 1.0000 |
| diagram | jpeg_q85 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 39.57 | 0.9873 |
| diagram | jpeg_q65 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 35.95 | 0.9757 |
| diagram | jpeg_q50 | 0.0008 | 0.9984 | 1.000 | yes | 1.262e-29 | 34.86 | 0.9695 |
| diagram | gaussian_sigma3 | 0.0000 | 1.0000 | 1.000 | yes | 1.262e-29 | 38.55 | 0.9549 |
| diagram | gaussian_sigma6 | 0.0016 | 0.9968 | 1.000 | yes | 1.262e-29 | 32.56 | 0.8471 |
| diagram | median_3x3 | 0.0335 | 0.9329 | 1.000 | yes | 1.862e-24 | 28.63 | 0.9491 |
| diagram | resize_restore_075 | 0.0146 | 0.9708 | 1.000 | yes | 5.878e-26 | 31.86 | 0.9676 |
| diagram | center_crop_area10 | 0.0000 | 1.0000 | 0.878 | yes | 3.167e-25 | n/a | n/a |
| diagram | center_crop_area20 | 0.0000 | 1.0000 | 0.764 | yes | 8.106e-23 | n/a | n/a |
| diagram | edge_crop_area10 | 0.0000 | 1.0000 | 0.875 | yes | 3.619e-25 | n/a | n/a |
| diagram | rotation_plus2 | 0.0338 | 0.9324 | 1.000 | yes | 3.911e-23 | 17.06 | 0.6566 |
| diagram | rotation_minus2 | 0.0422 | 0.9156 | 1.000 | yes | 1.234e-24 | 17.06 | 0.6567 |
| diagram | rotation_plus5 | 0.0519 | 0.8961 | 1.000 | yes | 3.911e-23 | 13.66 | 0.5812 |
| diagram | gaussian_blur_08 | 0.0281 | 0.9437 | 1.000 | yes | 5.878e-26 | 30.75 | 0.9653 |
| diagram | gaussian_blur_12 | 0.0709 | 0.8582 | 1.000 | yes | 1.606e-16 | 27.65 | 0.9200 |
| diagram | salt_pepper_005 | 0.1391 | 0.7219 | 1.000 | yes | 2.013e-12 | 27.68 | 0.8617 |
| diagram | salt_pepper_010 | 0.2754 | 0.4491 | 1.000 | no | 4.025e-06 | 24.62 | 0.7483 |
| diagram | brightness_110 | 0.0049 | 0.9903 | 1.000 | yes | 1.224e-27 | 22.89 | 0.9938 |
| diagram | contrast_110 | 0.0049 | 0.9903 | 1.000 | yes | 1.224e-27 | 33.22 | 0.9977 |

Image recovery: **57/60**. Minimum embedding PSNR: **41.348 dB**.
Rotation-aware recovery: **9/9**; ordinary extraction on those rotations: **0/9**.

## SVG provenance

| Transformation | Recovery | Expected | Channel | Artwork matches |
|:--|:--:|:--:|:--|:--:|
| metadata_identity | True | True | svg-metadata | True |
| structural_identity | True | True | svg-metadata | True |
| metadata_stripped | True | True | svg-structural | None |
| xml_reformatted_stripped | True | True | svg-structural | None |
| wrong_key | False | False | svg-metadata | None |

Structural SVG recovery authenticates compact identifiers; absent metadata means artwork integrity is unknown. Coordinate optimization/rounding can erase this optional channel. These are separate from image measurements.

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

## WAV audio and multimodal bundles

Audio uses non-musical seeded PCM noise. SNR measures signal error, not perceptual inaudibility. Provenance survival and exact PCM integrity are independent checks.

| Authentication | Transformation | Recovered | Exact PCM | SNR dB |
|:--|:--|:--:|:--:|--:|
| HMAC-SHA256 | none | True | True | 34.73 |
| HMAC-SHA256 | amplitude_90 | True | False | 34.73 |
| HMAC-SHA256 | amplitude_110 | True | False | 34.73 |
| HMAC-SHA256 | noise_sigma5_pcm | True | False | 34.73 |
| HMAC-SHA256 | riff_recontainer | True | True | 34.73 |
| HMAC-SHA256 | replacement | False | False | 34.73 |
| Ed25519 | none | True | True | 34.72 |
| Ed25519 | amplitude_90 | True | False | 34.72 |
| Ed25519 | amplitude_110 | True | False | 34.72 |
| Ed25519 | noise_sigma5_pcm | True | False | 34.72 |
| Ed25519 | riff_recontainer | True | True | 34.72 |
| Ed25519 | replacement | False | False | 34.72 |

| Authentication | Bundle change | Passed | Expected | Assets |
|:--|:--|:--:|:--:|--:|
| HMAC-SHA256 | none | True | True | 9 |
| HMAC-SHA256 | modified | False | False | 9 |
| HMAC-SHA256 | missing | False | False | 9 |
| HMAC-SHA256 | added | False | False | 9 |
| Ed25519 | none | True | True | 9 |
| Ed25519 | modified | False | False | 9 |
| Ed25519 | missing | False | False | 9 |
| Ed25519 | added | False | False | 9 |

## Office packages and directory auditing

Office checks bind uncompressed package members and preserve document XML. ZIP metadata and compression are outside the binding. Expected rejections remain visible below.

| Format | Authentication | Change | Passed | Expected | Parts preserved |
|:--|:--|:--|:--:|:--:|:--:|
| docx | HMAC-SHA256 | unchanged | True | True | True |
| docx | HMAC-SHA256 | document-byte-edit | False | False | True |
| docx | HMAC-SHA256 | content-types-edit | False | False | True |
| docx | HMAC-SHA256 | member-added | False | False | True |
| docx | HMAC-SHA256 | member-removed | False | False | True |
| docx | HMAC-SHA256 | forged-signature | False | False | True |
| docx | HMAC-SHA256 | stripped | False | False | True |
| docx | HMAC-SHA256 | wrong-key | False | False | True |
| docx | Ed25519 | unchanged | True | True | True |
| docx | Ed25519 | document-byte-edit | False | False | True |
| docx | Ed25519 | content-types-edit | False | False | True |
| docx | Ed25519 | member-added | False | False | True |
| docx | Ed25519 | member-removed | False | False | True |
| docx | Ed25519 | forged-signature | False | False | True |
| docx | Ed25519 | stripped | False | False | True |
| docx | Ed25519 | wrong-key | False | False | True |
| xlsx | HMAC-SHA256 | unchanged | True | True | True |
| xlsx | HMAC-SHA256 | document-byte-edit | False | False | True |
| xlsx | HMAC-SHA256 | content-types-edit | False | False | True |
| xlsx | HMAC-SHA256 | member-added | False | False | True |
| xlsx | HMAC-SHA256 | member-removed | False | False | True |
| xlsx | HMAC-SHA256 | forged-signature | False | False | True |
| xlsx | HMAC-SHA256 | stripped | False | False | True |
| xlsx | HMAC-SHA256 | wrong-key | False | False | True |
| xlsx | Ed25519 | unchanged | True | True | True |
| xlsx | Ed25519 | document-byte-edit | False | False | True |
| xlsx | Ed25519 | content-types-edit | False | False | True |
| xlsx | Ed25519 | member-added | False | False | True |
| xlsx | Ed25519 | member-removed | False | False | True |
| xlsx | Ed25519 | forged-signature | False | False | True |
| xlsx | Ed25519 | stripped | False | False | True |
| xlsx | Ed25519 | wrong-key | False | False | True |
| pptx | HMAC-SHA256 | unchanged | True | True | True |
| pptx | HMAC-SHA256 | document-byte-edit | False | False | True |
| pptx | HMAC-SHA256 | content-types-edit | False | False | True |
| pptx | HMAC-SHA256 | member-added | False | False | True |
| pptx | HMAC-SHA256 | member-removed | False | False | True |
| pptx | HMAC-SHA256 | forged-signature | False | False | True |
| pptx | HMAC-SHA256 | stripped | False | False | True |
| pptx | HMAC-SHA256 | wrong-key | False | False | True |
| pptx | Ed25519 | unchanged | True | True | True |
| pptx | Ed25519 | document-byte-edit | False | False | True |
| pptx | Ed25519 | content-types-edit | False | False | True |
| pptx | Ed25519 | member-added | False | False | True |
| pptx | Ed25519 | member-removed | False | False | True |
| pptx | Ed25519 | forged-signature | False | False | True |
| pptx | Ed25519 | stripped | False | False | True |
| pptx | Ed25519 | wrong-key | False | False | True |

| Directory change | Verified | Tampered | Unsigned | Exit | Expected |
|:--|--:|--:|--:|--:|--:|
| unchanged | 10 | 0 | 0 | 0 | 0 |
| office-and-bundle-tampered | 8 | 2 | 0 | 1 | 1 |
| unsigned-office-added | 9 | 1 | 1 | 1 | 1 |

Each audit row retains its verification scope. Identity-only watermark evidence does not establish exact content integrity. Full per-file evidence and serial/parallel equivalence are recorded in benchmark.json.

## Tamper localization

Block mask IoU: **1.0000**; false-positive pixels: **0**; clean invalid blocks: **0**; protected-image PSNR: **58.01 dB**. The aligned block-splice example is saved with its pixel mask and red overlay.

## Controls and interpretation

Authenticated positives among unmarked/wrong-key controls: **0/6**. This small control set does not empirically establish a 10⁻⁶ population false-positive rate. The exact binomial tail assumes independent fair pilot bits; its p-value is statistical evidence, not a probability that authorship is true. Authentication is a separate HMAC check.

These are synthetic engineering fixtures, not a representative natural-image corpus. The measured successes do not establish robustness to arbitrary rotation, arbitrary crop offsets, geometric resampling, or deliberate watermark removal. Crop registration recognizes nearby standard canvases; arbitrary original dimensions may require a size hint. Small/flat/clipped images can have less redundancy or fail embedding. The source header can be stripped; only sufficiently large literal channels survive. Unicode sanitization removes text provenance. TamperGuard needs lossless storage and can miss edits preserving its coarse features. It is independent of the robust image channel.

## Reproduction

```powershell
python -m pip install -e '.[dev]'
python -m pip install -r requirements-benchmark.txt
aegismark benchmark --output-dir examples/benchmark_results --size 512 --seed 2027 --strength 28
python -m pytest -q
```

Environment: python=3.12.3; os=Windows; numpy=2.2.6; scipy=1.15.3; pillow=12.3.0.

Artifact integrity (SHA-256 of source pixel bytes) and full detection evidence are in `benchmark.json`; `benchmark.csv` provides machine-readable per-image metrics.
