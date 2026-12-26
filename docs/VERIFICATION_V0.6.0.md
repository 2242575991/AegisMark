# AegisMark v0.6.0 local release verification

Verified on 2026-12-26 with the repository `.venv`, Python 3.12.3 and Windows 11.
The release adds WAV provenance and signed multimodal bundles without changing
the four runtime dependency families (NumPy, SciPy, Pillow and cryptography).

## Required gates

| Command, using `.venv/Scripts/python.exe` | Result |
|:--|:--|
| `-m ruff check .` | Passed |
| `-m ruff format --check .` | Passed |
| `-m mypy aegismark` | Passed; 39 source files |
| `-m pytest -q` | **654 passed**, no failures or skips |
| `-m build` | Passed; v0.6.0 wheel and sdist |

Exit codes, durations and the interpreter/platform are recorded in the
[quality-gates JSON](verification/v0.6.0-quality-gates.json). The full suite took
256.50 seconds of pytest-reported execution time. Local command logs remain in
ignored `build/wave8-quality/`; they are not release source files. Build emits
the existing setuptools deprecation warning about the TOML license table, with
exit status zero.

## Measured functionality

- Audio tests cover pinned Ed25519 and full HMAC-SHA256 authentication, mono and
  stereo, 8/22.05/44.1/48 kHz fixtures, ±10% scaling, seeded noise of sigma 5/15 PCM
  units, RIFF re-containerization, wrong secrets/keys/profiles, replacement/trimmed
  signals, malformed/truncated/oversized WAV, silence, clipping and capacity.
- Exact PCM receipts reject altered samples even when blind provenance survives.
  Identical PCM in a different RIFF container passes the receipt; whole-file
  bundle hashes additionally bind the container bytes.
- Bundle tests bind source, PNG/JPEG, SVG, WAV, document/PDF and CycloneDX/SPDX
  files; exercise changed, missing and added assets, signed exclusions, malformed
  inventories, key pinning, portable relocation and output/key preservation.
- The checked-in benchmark records **12/12 audio expectations** and **8/8 bundle
  expectations**, including negative controls. Its non-musical synthetic PCM
  fixture has embedding SNR **34.76–34.81 dB** across the two authentication modes.
  These expectations include intended rejections; they are not all positive
  recoveries. No listening test, natural audio corpus or inaudibility claim is made.
- The existing image matrix remains 57/60, with 9/9 rotation-aware recovery.
  Existing image failures remain visible. The complete regenerated dashboard is
  1,509,039 bytes and includes audio and bundle tables.

## CLI, Studio and Pages

Real subprocess/HTTP tests cover audio embed/extract/verify, bundle create/verify,
secret files, Ed25519 keys, receipts, malformed inputs, output collisions and the
sixth bilingual Studio tab. The optional zero-dependency Node regression script
also passed against a live loopback Studio: language changes preserved all audio
controls, demo embedding/receipt verification succeeded, and a wrong key failed.
The temporary Studio server was stopped after verification.

The browser access host was unavailable. The UI script passed syntax and modeled
DOM/API checks, but no rendered-browser visual inspection was performed.

`scripts/build_pages_site.py --output-dir _site` rebuilt the bilingual portal,
offline dashboard, `.nojekyll` and SHA-256 site manifest. Pages tests check the
new audio/bundle commands, measured status, explicit missing evidence, checksums
and absence of external resource loads. `_site/` remains ignored and unpublished.

## Distribution inspection

The [package-inspection JSON](verification/v0.6.0-package-inspection.json) records
the required wheel modules/resources, unchanged runtime requirements and isolated
wheel smoke results. A Python `-I` subprocess imported directly from the wheel,
confirmed metadata version 0.6.0, read the packaged Audio tab, and completed audio
and bundle round trips with both HMAC and Ed25519. Modified bundle assets failed.
The source archive contains the new tests and usage guide. Neither archive
contains private keys, environments, caches or temporary build artifacts.

The local artifacts are `dist/aegismark-0.6.0-py3-none-any.whl` and
`dist/aegismark-0.6.0.tar.gz`. Release records are included in the final packaging
refresh. Version metadata and the regenerated dashboard are committed on local
`main` for coordinator review; no GitHub push, tag or publication is performed.

See [AUDIO_BUNDLE.md](AUDIO_BUNDLE.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for
capacity, exclusion and trust boundaries. PDF support attests exact file bytes
through bundles and does not inject PDF metadata.
