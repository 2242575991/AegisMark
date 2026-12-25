# Changelog

## v0.4.0 — 2026-12-25

- Add optional geometric orientation (`90°` / `180°` / `270°`), horizontal flip,
  and bounded small-angle (`-3°…+3°`) rotation recovery to `BlindWatermarker.extract`,
  `aegismark image-extract --allow-rotation`, and Web Studio `/api/image/extract`,
  recording `recovered_transform` and multiplying the full planned candidate
  hypothesis count into exact Bonferroni pilot `p_value` control.
- Add `aegismark/image/batch_media.py` and CLI subcommands `image-batch-embed`
  and `image-batch-verify` for recursive PNG/JPEG/WebP blind watermarking into
  lossless PNG media releases, recording per-asset PSNR/SSIM and SHA-256 digests
  with HMAC-SHA256 and optional `Ed25519` manifest signing (`media_batch`).
- Add forensic batch media auditing distinguishing exact signed releases,
  rotated or lossy-recompressed watermark survivors, and unmarked/forged assets.
- Regenerate benchmark reports and offline visual audit dashboard for v0.4.0 and
  expand integration tests in `tests/test_rotation_and_batch_media.py`.

## v0.3.0 — 2026-12-25

- Add domain-separated Ed25519 receipts binding recovered watermark payloads to
  exact artifact SHA-256, full public-key pinning, and atomic PEM key generation.
- Sign repository manifests with complete artifact indexes for public-only or
  dual verification, while preserving secret-only provenance recovery semantics.
- Add `aegismark studio`: loopback-only bilingual UI, four one-click procedural
  demos, live image/residual/tamper previews, AST badges and bounded JSON APIs.
- Add a reusable composite GitHub Action, pre-commit hook, and dry-run-first
  seeder for all 15 collaboration tasks, with idempotent explicit issue creation.
- Regenerate the benchmark artifacts and offline dashboard for v0.3.0; cover
  new SDK, CLI, HTTP and ecosystem contracts with integration tests.
- Update academic authorship metadata and the citation/package version.

## v0.2.0 — 2026-12-25

- Restore verified UTF-8 Chinese author/advisor metadata, bilingual measured
  README blocks, release metadata and a standard academic CITATION.cff.
- Add `html-report`: live imperceptibility/residual and tamper-proof galleries,
  filterable inline SVG, sortable 36-case robustness matrix and AST/Markdown
  provenance evidence in an offline HTML file under 2.5 MB.
- Add repository-wide Python/Markdown embedding with per-file AST checks,
  configurable exclusions, short-document skip records and authenticated JSON
  release manifests.
- Add verification that separates exact SHA-256 integrity, provenance survival
  after edits and current AST equivalence; report wrong keys, missing files and
  mismatched authenticated asset identifiers.

## 0.1.0 — initial implementation

- Authenticated 21-byte provenance, domain-separated HMAC/HKDF, exact pilot statistics.
- Extended Hamming SEC-DED, repetition, interleaving and weighted/erasure votes.
- Blind Haar-LL/DCT/QIM image watermarking with bounded crop registration.
- Separate block feature authentication with masks, boxes and heatmaps.
- AST-checked Python quote/header and redundant Unicode document channels.
- JSON CLI, atomic writes, original fixtures, full robustness reports and tests.
- Chinese/English documentation, threat model, review templates and substantive collaboration roadmap.

The project is initially local. Remote hosting, actual CI runs and future contributors are not implied by this release note.
