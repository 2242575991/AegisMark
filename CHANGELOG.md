# Changelog

## v1.11.0 — 2026-12-31

- Add deterministic ten-modality fleet benchmarks with Ed25519-signed receipts,
  measured BER/erasure coverage and recovery/tamper regression CI gates.
- Add native-verified incident digest tracing across release DAGs, custody chains,
  air-gap archives, SBOMs and transparency checkpoints, with witness quorum loss
  and prioritized containment/re-signing reports.
- Export JSON, Markdown, SARIF 2.1.0 and escaped script-free HTML; preserve eleven
  frozen contracts and freeze complete v1.11 callable/wire schemas.

## v1.10.0 — 2026-12-30

- Add signed deterministic release provenance DAG build/verify with full-key trust, digest-bound dependencies, ancestry gates and optional streamed artifact hashing.
- Add read-only native-evidence rotation/revocation/sunset simulation with quorum-loss CI exits.
- Add JSON, Markdown, SARIF and script-free HTML reports, bilingual guides and ten-baseline contract freeze.


## v1.9.0 ? 2026-12-30

- Add six-stage Ed25519 custody ledgers with digest continuity, rotation-window
  enforcement, revocation over pins and externally retained head checks.
- Add deterministic governance regression comparisons, severity escalation,
  scoped expiring documented/signed waivers and CI exit gates.
- Export JSON, Markdown, SARIF 2.1.0 and escaped script-free offline HTML.
- Freeze nine earlier contracts and full signatures; extend isolated wheel smoke
  and bilingual release documentation.

## v1.8.0 — 2026-12-30

- Added `trust audit` with deterministic key-window, revocation, pin, owner,
  policy and RFC 6962 coverage findings; JSON, Markdown, SARIF 2.1.0 and
  script-free escaped HTML reports; configurable CI severity gates.
- Added `bundle pack-airgap` / `bundle verify-airgap`: canonical SHA-256 member
  inventory and Ed25519 root receipt, signed SBOM/DSSE witness quorum, selective
  disclosure and replayed reproducibility evidence with cross-artifact checks.
- Enforced external trust and revocation precedence, safe portable paths,
  bounded ZIP expansion, deterministic packaging and atomic failed-pack behavior.
- Froze all eight earlier contracts and complete additive SDK signatures in
  the Draft 2020-12 v1.8 contract; added bilingual documentation and wheel smoke.

## v1.7.0 — 2026-12-30

- Add salted, domain-separated SHA-256 selective-disclosure provenance trees
  with Ed25519 root endorsements, JSON-Pointer/dot-path selection, opaque hidden
  claims, authenticated salt-reuse rejection, external keyring trust and cosigning.
- Compare artifacts, JSON/SBOM/audit receipts, JSONL, capsules and wheels/tarballs
  across hosts with explicit timestamp/absolute-host-path normalization policy.
  Preserve payload, watermark, signature, digest and schema drift evidence.
- Export deterministic JSON, escaped Markdown, SARIF 2.1.0 and self-contained,
  script-free offline HTML reproducibility reports with bounded rows/exact totals.
- Freeze all seven earlier contract hashes and inherited callable signatures in
  `v1.7-additions.json`; add typed signatures and Draft 2020-12 wire schemas.
- Publish the bilingual selective-disclosure/reproducibility guide and Pages
  portal section, and extend isolated-wheel smoke for both workflows.

## v1.6.0 — 2026-12-30

- Append independent Ed25519 DSSE witness signatures without changing payloads or
  prior endorsements; reject duplicate signers, invalid payloads and revoked keys.
- Verify M-of-N trusted keys, revocation-over-pin precedence, known distinct
  owners and externally assigned role coverage; export JSON, Markdown and SARIF.
- Evaluate multiple named policy profiles over one collected evidence set, with
  deterministic JSON, side-by-side Markdown, SARIF 2.1.0 and escaped offline HTML.
- Freeze all six earlier contract hashes and full additive SDK signatures in
  `v1.6-additions.json`; publish bilingual quorum/matrix and Pages documentation.
- Extend isolated wheel smoke coverage for witness cosigning, revocation and
  multi-environment release readiness. Preserve all existing v1.x interfaces.

## v1.5.0 — 2026-12-29

- Add `dataset stream-sign/stream-verify/profile` and `aegismark.dataset_stream`:
  bounded physical JSONL lines, strict canonical objects, disk-streamed digest
  indexes, indexed domain-separated Merkle roots, Ed25519/HMAC authentication,
  capped positional diagnostics with exact counts, schema-keyset tracking,
  SQLite exact duplicate counting, and visible/stealth marker presence profiles.
  This resolves audit P3 for the new streaming JSONL workflow. Existing
  `dataset sign/verify` keeps its v1.3 behavior and materialized CSV/TSV support.
- Add `graph export --format html` / `render_lineage_html`: deterministic
  layered SVG, keyboard/click detail cards, search/kind filters, explicit
  evidence scope and a raw JSON inspector in one escaped, zero-CDN file.
- Add `capsule inspect` / `inspect_capsule_metadata`: structural/role inventory
  without extraction; no-key reports remain unverified, while externally pinned
  trust authenticates the manifest and streamed member bytes. Embedded evidence
  semantics remain the scope of `capsule verify`.
- Add the bilingual [streaming dataset and HTML guide](docs/STREAMING_DATASET_AND_LINEAGE_HTML.md),
  portal links and a caller-supplied demonstration lineage explorer. Extend the
  isolated wheel smoke workflow and [v1.5 contract](docs/schemas/v1.5-additions.json)
  with complete callable signatures and Draft 2020-12 output schemas.
- Preserve all five v1.0–v1.4 contract files byte-for-byte and every existing
  command, flag, output field, exit meaning and public callable signature.


## v1.4.0 — 2026-12-29

- Add air-gapped verification capsules (`capsule pack/verify`, `aegismark.capsule`)
  packaging artifacts, receipts, stream/dataset sidecars, signed SBOMs, DSSE
  envelopes, transparency proofs/checkpoints and optional keyring/policy files
  into deterministic domain-separated Ed25519 or HMAC-SHA256 `.aegismark-capsule.zip`
  bundles with strict ZIP-slip/device/case-collision rejection and zero extraction
  calls before manifest authentication.
- Add SBOM component drift & signed in-toto export (`sbom diff`,
  `sbom attest-intoto`, `aegismark.sbom.governance`) across CycloneDX 1.5 and
  SPDX 2.3 inventories with normalized versionless PURL/file identities, nested
  component flattening, added/removed/version/license/hash diff reporting, and
  Ed25519 DSSE PAE endorsements over verified signed SBOMs.
- Add deterministic verifiable lineage graphs (`graph export`, `aegismark.graph`)
  linking artifacts, receipts, signer keys, checkpoints and policy verdicts with
  SHA-256 node IDs and zero-dependency JSON, Mermaid and Graphviz DOT exports.
- Harden release and CI workflows (`scripts/verify_release_ref.py`) to bind
  checkout and asset naming to the exact release ref, assert tag/source/metadata
  agreement and pass isolated-wheel smoke tests across all commands before upload;
  includes the Windows Python 3.12 `stream` file-stability snapshot fix.
- Publish [v1.4 additions](docs/schemas/v1.4-additions.json) and the bilingual
  [capsule, SBOM governance & lineage guide](docs/CAPSULE_AND_SBOM_GOVERNANCE.md),
  preserving all four frozen v1.0–v1.3 contract files byte-for-byte.

## v1.3.0 — 2026-12-28

- Add canonical JSONL/CSV/TSV dataset signatures with Ed25519 or HMAC-SHA256,
  authenticated row digest indices, domain-separated indexed Merkle roots,
  schema fingerprints and deterministic row edit/move localization. Keep exact
  serialized-byte comparison distinct from canonical row verification.
- Add deterministic visible/stealth text-field watermarks with independently
  signed, content-bound row markers. Recover provenance offline from intact row
  subsets, including 20% sampling at default density 1; reject cell tampering,
  wrong keys, mixed provenance and revoked keyring signers. Report coverage.
- Add declarative JSON policy gates over audit snapshots, dataset/stream
  sidecars and pinned/keyring DSSE endorsements. Derive counts from artifact
  observations, fail missing evidence, and export JSON, Markdown and SARIF.
- Add deterministic forensic snapshot diffs for tampering, unsigned artifacts,
  trust downgrades, signer changes, removed verified files and improvements,
  with opt-in CI failure on regressions.
- Publish additive schemas, a bilingual protocol/SDK guide, refreshed portal
  and Studio guidance, and isolated-wheel smoke checks for every new command.
  Dataset row operations materialize their corpus; streaming APIs keep their
  existing bounded-memory guarantees. Preserve all v1.0/v1.1/v1.2 contracts.

## v1.2.0 — 2026-12-28

- Add streaming provenance for model weights and dataset archives with configurable
  bounded reads, whole-file SHA-256, domain-separated chunk Merkle trees and atomic
  detached JSON sidecars. Authenticate the disk-streamed digest index before
  localizing modified, missing or added chunks. Keep memory bounded under mass
  corruption with exact counts and capped diagnostic indices.
- Add in-toto Statement v1 export with the AegisMark provenance predicate and
  standard Ed25519 DSSE PAE signatures. Verify exact payload bytes offline using
  full pinned keys or active/rotated keyring records; enforce revocation even
  with an explicit pin. Support standard/URL-safe base64 and multiple signatures.
  Original receipt digests retain their documented verification scope.
- Upgrade the existing standalone audit HTML with executive KPI cards, modality
  counts, pass/fail/review pills, trust/keyring summaries and printable layout.
  Escape untrusted text and preserve JSON, SARIF, JUnit and Markdown output.
- Extend isolated-wheel smoke coverage to both streaming algorithms, chunk tamper
  localization, DSSE export/verification and executive HTML. Refresh bilingual
  documentation, packaged Studio guidance and the zero-CDN static portal.
- Preserve the complete frozen v1.0.0 and additive v1.1.0 CLI/API contracts.
  Runtime dependency families and existing signature domains remain unchanged.

## v1.1.0 — 2026-12-28

- Add portable RFC 6962 inclusion and append-only consistency proofs with bounded
  strict JSON, compact sibling paths and completely offline verification. Optional
  checkpoints bind the exact root and size to an Ed25519 trust-store policy.
  Keep the existing `log prove` command and five-field output unchanged.
- Add dependency-free JUnit XML and enrich Markdown summaries with static status
  badges, modality totals, failure highlights and public trust-store counts.
  Preserve all existing JSON/SARIF fields, CLI flags and exit-code policies.
- Extend the composite GitHub Action with directory auditing, one-snapshot report
  generation, optional SARIF upload, JUnit artifacts and Markdown Step Summary.
  Preserve default repository verification and the original pre-commit hook;
  add offline `aegismark-audit-dir` and `aegismark-doctor` hooks and an EN/ZH guide.
- Add a serverless WebCrypto inclusion/consistency proof inspector to the ninth
  Studio tab, ship it in the zero-CDN static portal, and add CI copy/paste snippets.
  Browser verification distinguishes root consistency from checkpoint trust.
- Preserve the frozen v1.0.0 contract (56 CLI paths, 100 callables, 13 modules)
  and explicitly document and test the additive v1.1 interfaces. Retain the same
  runtime dependency families, receipt domains, checkpoint and keyring schemas.

## v1.0.0 — 2026-12-27

- Declare Production/Stable metadata and a SemVer 2.0.0 compatibility contract
  covering 56 CLI parser paths, 13 explicit SDK export lists, 100 callable
  signatures, versioned JSON/receipts, SARIF rule identities and deprecation.
- Add deterministic, pure-Python SARIF 2.1.0 export with five rule IDs, encoded
  relative artifact URIs, stable partial fingerprints and honest per-artifact
  verification scope. Preserve audit exit policy; document GitHub Actions upload.
- Add `doctor [--json]` with isolated runtime/package, Ed25519, image DCT/ECC,
  ten-modality dispatch and trust/Merkle lifecycle probes; report readiness 0/1.
- Add a ninth offline bilingual Studio trust tab and bounded disk-free policy,
  JSONL/checkpoint and inclusion-proof verification. Generated proofs use the
  retained checkpoint prefix; supplied proofs must agree with the uploaded log.
  Distinguish chain consistency from authenticated checkpoint trust.
- Expand the suite beyond 2,000 cases, validating against a vendored official
  SARIF schema and exercising backend failures, public contracts and loopback
  trust requests. Refresh measured benchmark/dashboard/Pages evidence and
  packaged-wheel feature checks. Runtime dependency families remain unchanged.

## v0.9.0 — 2026-12-27

- Add an atomic local Ed25519 keyring with canonical SPKI PEM identifiers,
  strict JSON/schema validation, rotation chains and revocation reasons. Active
  and rotated keys verify existing receipts; revoked and unknown keys fail an
  enforced keyring policy, including when an explicit public-key pin is supplied.
- Add canonical JSONL receipt records, contiguous indices and hash chaining,
  domain-separated binary SHA-256 Merkle roots and compact inclusion proofs.
  Optional Ed25519 checkpoints authenticate a retained prefix and expose rollback
  below it. Complete-tail deletion is undetectable without a retained anchor;
  local files provide neither immutable storage nor global consistency.
- Add `trust init/add/rotate/revoke/list`, `log append/verify/prove/checkpoint`,
  and optional `--keyring` enforcement for inspection and directory audits.
  Existing behavior without a keyring remains compatible.
- Add more than 400 functional tests, live trust/transparency benchmark cases,
  offline dashboard evidence and bilingual portal guidance. Keep all runtime
  dependency families unchanged. Use SPDX/PEP 639 license metadata and verify
  packaged trust workflows in the isolated wheel smoke test.

## v0.8.0 — 2026-12-27

- Add pure-Python DOCX, XLSX and PPTX provenance using stdlib ZIP/XML packaging
  and existing Ed25519/HMAC-SHA256 signatures. Bind the sorted SHA-256/size
  inventory of every original member, preserve document XML/media, and sign
  the original content-types stream while adding one provenance override.
  Reject changed, added or removed parts, malformed receipts and wrong keys.
- Add deterministic minimal Office fixtures, blind extraction, Office CLI
  embed/extract/verify and an eighth bilingual Studio tab with all three
  Office formats, bounded uploads and optional Ed25519 PEM keys. Extend content
  inspection and receipt-preserving JSON-LD from seven to ten modalities.
- Add a recursive parallel directory auditor with stable relative paths,
  coverage and per-file verification scopes. Produce deterministic JSON, HTML
  and Markdown; distinguish verified, tampered, unsigned, unverified, error,
  unsupported and skipped evidence. Add independent CI policy flags.
- Expand the complete pytest suite beyond 1,050 cases, including every-byte
  document XML changes, all-member inventories, malformed OPC/JSON, key trust,
  CLI exit codes, live HTTP routes, parallel determinism and report escaping.
  Refresh live Office, ten-modality inspector and audit evidence in the offline
  dashboard and Pages builder. Runtime dependency families remain unchanged.

## v0.7.0 — 2026-12-26

- Add append-only PDF provenance using stdlib COS trailer scanning and existing
  HMAC-SHA256/Ed25519 signatures, with no new runtime dependencies. Preserve the
  original byte prefix, classic cross-reference tables and xref streams, linking
  each incremental revision with `/Prev`. Sign the exact body SHA-256, owner,
  asset ID, byte length and timestamp; reject altered or missing provenance.
- Add deterministic one-page PDF fixtures, blind receipt extraction, canonical
  signature/trailer encoding checks, PDF embed/extract/verify CLI commands and a
  seventh bilingual Studio tab with bounded in-memory PDF API endpoints.
- Add a content-driven seven-modality forensic inspector with human, JSON and
  C2PA-inspired JSON-LD output. Preserve receipts, typed identity/timestamp/digest
  claims and trust states; distinguish watermark, content and inventory scopes.
  JSON-LD output is an AegisMark vocabulary, not a C2PA manifest or certification.
- Expand PDF, inspector, CLI, HTTP, dashboard and Pages tests beyond 800 cases.
  Exercise every byte of HMAC/Ed25519 PDF fixtures, wrong/pinned keys, stripped
  marks, malformed trailers, misleading extensions and existing artifact receipts.
  Add live PDF/inspector evidence to the offline dashboard and bilingual portal.

## v0.6.0 — 2026-12-26

- Add deterministic blind 16-bit PCM WAV provenance using keyed FFT spread
  projections, amplitude-normalized QIM, existing Hamming/repetition ECC, full
  HMAC-SHA256 tags and optional embedded Ed25519 signatures with pinned keys.
  Report measured SNR and capacity; reject unsupported PCM, silence and clipping.
- Separate robust provenance extraction from exact-PCM signed receipts. Mild
  noise and ±10% scaling can preserve provenance; exact receipts reject sample
  edits and permit RIFF metadata changes. Add audio embed/extract/verify CLI,
  a sixth bilingual Studio tab and three bounded in-memory HTTP routes.
- Add unified HMAC-SHA256/Ed25519 bundles for source, image, SVG, WAV, PDF and
  CycloneDX/SPDX files. Sign sorted SHA-256/size/modality inventories and the
  exclusion policy, pin public keys, and report modified/missing/added files.
- Expand functional, tampering, CLI, Web Studio and Pages coverage beyond 500
  tests. Add live audio/bundle evidence to benchmarks, the offline dashboard
  and the bilingual static portal without new runtime dependencies.
- Document capacity, robustness and trust boundaries in docs/AUDIO_BUNDLE.md;
  PDF support attests exact bytes through bundles without metadata injection.

## v0.5.0 — 2026-12-26

- Add stdlib repository inventory generation for CycloneDX 1.5 and SPDX 2.3,
  augmentation of existing SBOMs, canonical HMAC-SHA256/Ed25519 attestations,
  trusted-key verification and reports of missing, modified and added files.
  Bind full issuer/timestamp, component metadata and declared artifact digests.
- Add authenticated SVG RDF/JSON metadata, optional six-decimal coordinate
  micro-encoding on paths/polygons/rectangles, CLI embed/extract/verify, a fifth
  bilingual Studio tab and live SVG evidence in the offline dashboard.
- Expand the image benchmark from 36 to 60 cases with 20% center crop, +2°/−2°/+5°
  rotation, blur 0.8/1.2 and seeded 0.5%/1% salt-and-pepper noise. Record baseline
  and rotation-aware metrics with a fixed angle search and corrected pilot tests.
- Refresh measured JSON/CSV/Markdown, bilingual README metrics and the offline
  dashboard. Retain the original record shipped with v0.4.1 under benchmark
  `history/`. Default-key recovery is 57/60, including 9/9 rotations; failures
  remain visible. Coordinate-only provenance does not establish artwork integrity.
- Use the reviewed NumPy 2.2.6 / SciPy 1.15.3 / Pillow 12.3.0 benchmark stack,
  extend reviewed cryptography/mypy bounds, and replace two parity ufunc reductions
  with equivalently typed integer sums for newer NumPy stubs without suppressions.
- Add comprehensive protocol, tampering, CLI, HTTP and degradation regression
  coverage. See [usage and limits](docs/SBOM_SVG.md) and the local release
  verification record for gates and dependency compatibility evidence.

## v0.4.1 — 2026-12-25

- Add official package `[project.urls]` (`Homepage`, `LiveDemo`, `Repository`,
  `Issues`, `Changelog`) in `pyproject.toml` and `repository-code` / `url`
  citation fields in `CITATION.cff` for `https://github.com/2242575991/AegisMark`
  and `https://2242575991.github.io/AegisMark/`.
- Upgrade `README.md` and `README_EN.md` with live GitHub Actions CI, Release,
  Apache-2.0, Python `3.10 | 3.11 | 3.12` and Visual Audit Portal badges, plus
  replace pre-publication repository placeholders across documentation.
- Add `.github/workflows/release.yml` to build `wheel` and `sdist`, generate
  `dist/visual_audit_dashboard.html`, sign `dist/SHA256SUMS.txt` with a
  self-bootstrapped `Ed25519` provenance receipt (`RELEASE_PROVENANCE_RECEIPT.json`),
  self-verify via `aegismark receipt-verify`, and publish GitHub Releases via `gh`.
- Add `scripts/build_pages_site.py`, `.github/workflows/pages.yml`, `docs/PAGES.md`,
  and unit tests for building a zero-external-CDN bilingual static demo portal
  embedding the interactive visual audit report.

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

Hosted repository and automated CI/Releases run at `https://github.com/2242575991/AegisMark`. Future collaborator tasks follow `docs/COLLABORATION_PLAYBOOK.md`.
