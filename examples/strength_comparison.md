# Default QIM strength selection

Inspection of the first Δ=36 preview showed faint texture in smooth regions despite meeting the requested PSNR threshold. A complete comparison of Δ=28 and Δ=36 used identical fixtures, key, payloads, ECC, registration and all twelve transforms. All 72 rows are retained in [strength_comparison.json](strength_comparison.json).

| QIM spacing | Recovered cases | Minimum embedding PSNR | Decision |
|--:|--:|--:|:--|
| 28 | 36/36 | 41.097 dB | Default: less distortion on these fixtures |
| 36 | 36/36 | 38.975 dB | Available explicitly with `--strength 36` |

Reproduce with `python examples/compare_strengths.py`. This comparison does not establish an optimal parameter for unseen images or stronger transformations. Both embedding and extraction must use the same profile spacing. The normal benchmark records the selected default independently and retains its complete metrics and limitations.
