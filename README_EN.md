# AegisMark（神盾印）

**Open-Source Multimodal Digital Watermarking & Supply-Chain Provenance Security Toolkit**

[![CI](https://github.com/2242575991/AegisMark/actions/workflows/ci.yml/badge.svg)](https://github.com/2242575991/AegisMark/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/2242575991/AegisMark?display_name=tag&sort=semver)](https://github.com/2242575991/AegisMark/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10 | 3.11 | 3.12](https://img.shields.io/badge/Python-3.10_%7C_3.11_%7C_3.12-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Live Visual Audit](https://img.shields.io/badge/Live_Demo-Visual_Audit_Portal-0f6b58)](https://2242575991.github.io/AegisMark/)

[中文](README.md) · [Live Visual Audit Portal](https://2242575991.github.io/AegisMark/) · [Algorithms](docs/ALGORITHMS.md) · [Measured benchmark](examples/benchmark_report.md) · [Pages guide](docs/PAGES.md) · [Collaboration](docs/COLLABORATION_PLAYBOOK.md)

> **Quick Experience & Visual Audit Entry Points**
> - **Online Demo Portal (GitHub Pages)**: [`https://2242575991.github.io/AegisMark/`](https://2242575991.github.io/AegisMark/) — zero-external-CDN bilingual architecture showcase embedding the complete interactive visual audit report (see [`docs/PAGES.md`](docs/PAGES.md)).
> - **Checked-in Offline HTML Dashboard**: open [`examples/visual_audit_dashboard.html`](examples/visual_audit_dashboard.html) directly in any browser for 20× luminance residual galleries, tamper masks/overlays, filterable inline SVG charts, and the sortable 60-case robustness matrix with zero network requests.
> - **Ed25519 Self-Attested GitHub Releases**: [`https://github.com/2242575991/AegisMark/releases`](https://github.com/2242575991/AegisMark/releases) — automated wheel, sdist, visual audit HTML, `SHA256SUMS.txt`, and `RELEASE_PROVENANCE_RECEIPT.json`.
> - **Local Interactive Web Studio**: run `aegismark studio --open-browser` to launch the loopback-only bilingual UI at `http://127.0.0.1:8765`.

**Authenticated provenance for images, SVG vectors, WAV audio, PDF and Office documents, Python source and technical Markdown, with signed bundles, ten-modality forensic inspection, parallel directory audits and lossless image tamper localization.** AegisMark is an original Python implementation combining established signal-processing and cryptographic components. Version 1.11.0 is the stable release, adding signed fleet robustness regressions and supply-chain incident blast-radius tracing alongside AI/RAG dataset provenance and policy-as-code gates, with explicit formats, tests and reproducible engineering benchmarks.

Python ≥3.10 · NumPy / SciPy / Pillow / cryptography · Apache-2.0 · No GPU or external service required.



## v1.11.0: Fleet robustness and incident trace / 舰队鲁棒性与事件溯源

`fleet-benchmark run` executes a deterministic ten-modality watermark matrix with
Ed25519-signed receipts. `fleet-benchmark compare` detects BER, coverage, recovery
and tamper-rejection regressions with `--fail-on-ber-regression`.
`incident trace` follows authenticated release DAGs, custody ledgers, air-gap
bundles and checkpoints for artifact, signer, dataset and SBOM component indicators;
`--fail-on-impact` gates downstream impact and degraded witness quorums.
JSON, Markdown, SARIF 2.1.0 and escaped script-free offline HTML are supported.
Eleven earlier frozen contracts remain byte-identical.

十模态实验真实测量恢复、误码与篡改拒绝，缺失观测不冒充零误差。事件追踪先验证证据，
再按摘要遍历上游上下文与传递下游影响，给出门限降级及隔离、重建、重新签名建议。

[English / 中文 guide](docs/FLEET_BENCHMARK_AND_INCIDENT_TRACE.md) ·
[Full v1.11 API and wire contract](docs/schemas/v1.11-additions.json)

## v1.10.0: Release DAG & key rotation simulation / 发布溯源图与密钥轮换模拟

`release-graph build` and `release-graph verify` authenticate a deterministic
Ed25519 release DAG connecting source watermarks, dataset manifests, streamed
model weights, multimodal artifacts, CycloneDX/SPDX SBOMs, witness quorums and
custody ledgers. Detect cycles, dangling references, cross-node SHA-256
substitution and orphaned deliverables. Revocation overrides explicit pins.

`trust simulate-rotation` verifies a native signed corpus against baseline and
candidate Keyring snapshots without writes, classifying `unaffected`,
`re_attestation_recommended`, `quorum_below_threshold` and
`invalidated_by_revocation`. Use `--fail-on-quorum-loss` in CI. Both workflows
export JSON, Markdown, SARIF 2.1.0 and escaped script-free offline HTML.
发布图绑定每个节点及依赖摘要；轮换模拟预演撤销、门限丢失和密钥停用，保留十份既有契约。

[Release graph & rotation guide / 双语指南](docs/RELEASE_GRAPH_AND_ROTATION_SIM.md)
· [v1.10 additive contract](docs/schemas/v1.10-additions.json).

## v1.9.0: Custody chain & CI gate / 供应链交接账本与 CI 门禁

`chain build` / `chain verify` link dataset -> stream/model-weights ->
release-artifact -> sbom-dsse -> witness-quorum -> airgap-bundle with
Ed25519 signatures, domain-separated hash chaining, monotonic sequences,
rotation windows and revocation enforcement, including explicit pins.
`gate compare` classifies new regressions, resolved findings, unchanged findings
and time-bounded signed/documented waivers; expired waivers reject.
Both support JSON, Markdown, SARIF 2.1.0 and script-free offline HTML.

六阶段账本绑定输入输出摘要与签名者身份，撤销优先于显式公钥信任；
CI 比较支持签名或有据可查的限时豁免，拒绝过期豁免。账本证明签名者的摘要声明，
各模态证据仍由原生验证器验证。保留外部链头以检测回滚。
See the [EN/中文 guide](docs/CUSTODY_CHAIN_AND_GATE_COMPARE.md) and
[v1.9 additive contract](docs/schemas/v1.9-additions.json).
All nine earlier contracts remain byte-identical / 九份旧契约逐字节保留。

## v1.8.0: Trust hygiene & air-gap bundles / 信任卫生与离线发布归档

`trust audit` checks key windows, receipt signer pins and revocations, quorum
owners, signed checkpoints, RFC 6962 proofs, capsules and selective disclosures.
JSON, Markdown, SARIF 2.1.0 and script-free offline HTML reports use an explicit
evaluation epoch and configurable `--fail-on` CI gates. `bundle pack-airgap`
and `bundle verify-airgap` combine multimodal artifacts, signed SBOM DSSE quorum,
redacted subject proofs and replayed `repro-check` receipts under a canonical
SHA-256 inventory and Ed25519 root receipt. External revocations override stale
bundled policy. Unsafe paths, excessive expansion and digest mismatches reject.

```bash
aegismark trust audit --keyring trust.json --receipt witnesses.json --at-time 1798675200 --fail-on error --format sarif --output trust-audit.sarif
aegismark bundle pack-airgap --input-dir release --keyring trust.json --signing-key issuer.pem --output release.airgap.zip
aegismark bundle verify-airgap --input release.airgap.zip --keyring trust.json --format html --output release-verification.html
```

See the [EN/中文 trust audit and air-gap guide](docs/TRUST_AUDIT_AND_AIRGAP_BUNDLE.md)
and [v1.8 additive contract](docs/schemas/v1.8-additions.json). All eight earlier
contract files remain byte-identical.

## v1.7.0: Selective disclosure & reproducibility / 选择性披露与跨环境复现

Publish selected JSON-Pointer or dot-path claims with `redact-proof create`,
verify salted Merkle commitments using external Ed25519 trust with
`redact-proof verify`, and append witnesses using `redact-proof cosign`.
Hidden claim paths, values and salts remain absent. Salt reuse and revoked
signers reject. `repro-check` compares artifacts, wheels/tarballs, capsules,
SBOMs and audit receipts with explicit timestamp/host-path normalization policy;
payload, digest, signature, watermark and schema drift remain significant.
Reports support deterministic JSON, Markdown, SARIF 2.1.0 and escaped offline HTML.

仅披露指定字段，隐藏敏感路径、数据行与私有元数据；使用独立随机盐、域隔离 Merkle 树与
外部 Ed25519/Keyring 信任校验。跨环境对比默认严格，仅按显式策略归一化许可的时间戳与
主机路径。承诺不自动验证原始溯源，等价不自动认证签名或测量水印误码。

```bash
aegismark redact-proof create --input audit.json --signing-key issuer.pem --disclose /schema_version --output public-proof.json
aegismark redact-proof verify --input public-proof.json --public-key issuer.pub --required-path /schema_version
aegismark redact-proof cosign --input public-proof.json --signing-key reviewer.pem --public-key issuer.pub --output reviewed-proof.json
aegismark repro-check --left linux.whl --right windows.whl --format html --output reproducibility.html
```

See the [EN/中文 selective disclosure and reproducibility guide](docs/SELECTIVE_DISCLOSURE_AND_REPRODUCIBILITY.md)
and [v1.7 additive contract](docs/schemas/v1.7-additions.json). All seven earlier
contract files and existing v1.x interfaces remain intact.


## v1.6.0: Witness quorum & policy matrix / 见证人门限与策略矩阵

Append independent Ed25519 DSSE witness signatures with `attest cosign`, verify
M-of-N trusted keys with `attest verify-quorum`, and evaluate multiple named
policy profiles with `policy matrix`. Revocation overrides explicit public-key
pins; external owner/role rules constrain quorum. Matrix evidence is collected
once and retains its verification scope. 六份历史冻结契约逐字节不变。

~~~bash
aegismark attest cosign --input publisher.intoto.json --signing-key reviewer.key --public-key publisher.pub --output reviewed.intoto.json
aegismark attest verify-quorum --input reviewed.intoto.json --keyring keyring.json --threshold 2 --fail-on-revoked-cosigner --format sarif
aegismark policy matrix --profiles profiles.json --input audit=audit.json --input stream=model.bin --keyring keyring.json --format html --output readiness.html
~~~

Quorum exports deterministic JSON/Markdown/SARIF; the matrix also exports escaped,
self-contained offline HTML with a side-by-side release readiness table and raw
JSON bundle. Audit snapshots remain caller-supplied observations; DSSE endorsements
do not reread subject artifacts. 门限仅统计可信不同公钥，撤销优先于固定公钥；策略矩阵保留每项证据范围。
See the [EN/中文 quorum and policy matrix guide](docs/QUORUM_AND_POLICY_MATRIX.md)
and [v1.6 additive contract](docs/schemas/v1.6-additions.json).

## v1.5.0: Streaming JSONL & offline explorers / 流式语料与离线交互浏览

Sign and verify JSONL in one bounded-memory pass, profile exact canonical
duplicates on disk, and explore lineage SVGs and capsule inventories offline.
JSONL 单遍流式签名与验证、磁盘精确去重画像、零 CDN 交互式溯源图与胶囊清单浏览。
All five v1.0–v1.4 contracts remain byte-identical / 完整保留既有五份冻结契约。

~~~bash
aegismark dataset stream-sign --input corpus.jsonl --signing-key publisher.key --timestamp 0
aegismark dataset stream-verify --input corpus.jsonl --keyring keyring.json --max-reported-rows 128
aegismark dataset profile --input corpus.jsonl --format markdown --output profile.md
aegismark graph export --input corpus.jsonl.aegismark-dataset-stream.json --public-key publisher.pub --format html --output lineage.html
aegismark capsule inspect --input release.aegismark-capsule.zip --format html --output inventory.html
~~~

The detached index uses `.aegismark-dataset-stream.json`. Diagnostics are
zero-based and positional; exact counts remain available when lists are capped.
`byte_matches` separately reports serialized-byte equality. Capsule inspection
without keys is explicitly **unverified**. With external trust it authenticates
the signed inventory and member bytes, while `capsule verify` checks embedded
evidence and policies. 水印标记画像仅统计存在性，不断言认证或所有权。

See the [EN/中文 streaming datasets and HTML guide](docs/STREAMING_DATASET_AND_LINEAGE_HTML.md)
for SDK calls, memory/disk budgets, safety limits and trust scopes.

## v1.4.0: Air-gapped capsules, SBOM governance & lineage / 离线验证胶囊、SBOM 治理与溯源图

Pack releasable artifacts, receipts, stream/dataset sidecars, signed SBOMs, DSSE
envelopes and checkpoints into deterministic signed `.aegismark-capsule.zip`
bundles for air-gapped verification. Diff CycloneDX 1.5 / SPDX 2.3 component
inventories, endorse signed SBOMs as in-toto Statement v1 DSSE envelopes, and
export deterministic JSON / Mermaid / Graphviz DOT lineage graphs.
新增离线验证胶囊、跨标准 SBOM 组件差异与 in-toto DSSE 导出，以及零依赖溯源关系图。
All frozen v1.0.0–v1.3.0 contracts remain byte-for-byte preserved.

```bash
aegismark capsule pack --input-dir assets --output release.aegismark-capsule.zip --signing-key publisher.key --keyring keyring.json --policy policy.json
aegismark capsule verify --input release.aegismark-capsule.zip --public-key publisher.pub --format html --output capsule-report.html
aegismark sbom diff baseline.cdx.json current.spdx.json --fail-on-drift --format markdown
aegismark sbom attest-intoto --input signed-sbom.json --signing-key publisher.key --output sbom.intoto.json
aegismark graph export --input release.aegismark-capsule.zip --public-key publisher.pub --format mermaid --output lineage.mmd
```

See the [EN/中文 capsule, SBOM governance & lineage guide](docs/CAPSULE_AND_SBOM_GOVERNANCE.md)
for trust bootstrapping, ZIP archive safety bounds (4,096 members / 512 MiB),
SBOM canonical PURL matching and evidence-scope labels.

## Earlier additive release 1.3.0: AI/RAG datasets and compliance / AI 语料与合规

Sign JSONL, CSV and TSV canonical rows; localize edited, inserted, deleted and
reordered records. Recover signed text-field watermarks from offline row samples.
Gate releases with declarative JSON policies and compare forensic audit snapshots.
新增数据集行级签名与可采样恢复的文本水印、JSON 合规策略及审计快照取证差异。
All frozen v1.0.0 / v1.1.0 / v1.2.0 contracts remain compatible.

```bash
aegismark dataset sign --input corpus.jsonl --signing-key publisher.key
aegismark dataset verify --input corpus.jsonl --public-key publisher.pub
aegismark dataset watermark --input corpus.jsonl --output marked.jsonl --columns text --signing-key publisher.key --stealth
aegismark dataset detect --input marked.jsonl --public-key publisher.pub
aegismark policy check --policy release-policy.json --input audit.json --format sarif --output policy.sarif
aegismark audit-diff baseline.json current.json --fail-on-regression --format markdown
```

See the [EN/中文 dataset and policy guide](docs/DATASET_AND_POLICY.md) for
canonicalization, trust, sampling coverage, resource costs and policy rules.
Default watermark density 1 survives intact nonempty row sampling; Unicode
sanitization can remove markers. Watermark coverage does not prove completeness.
The dataset API materializes rows; existing `stream sign/verify` retains bounded
memory for opaque archives and ML weights.

## Earlier additive release 1.2.0

Stream large AI/ML weights and dataset archives with bounded memory, signed
chunk Merkle roots and exact chunk tamper localization. Export signed receipts
as in-toto Statement v1 with Ed25519 DSSE PAE signatures, and produce standalone
executive HTML audit reports. All v1.0.0 and v1.1.0 commands and SDK contracts
remain compatible; runtime dependency families are unchanged.

```bash
aegismark keygen --private-key publisher.key --public-key publisher.pub
aegismark stream sign --input model.safetensors --signing-key publisher.key
aegismark stream verify --input model.safetensors --public-key publisher.pub
aegismark attest export-intoto --input model.safetensors.aegismark.json --signing-key publisher.key --output model.intoto.json
aegismark attest verify-intoto --input model.intoto.json --public-key publisher.pub
aegismark audit-dir assets --format html --output executive-audit.html
```

See the [streaming / DSSE protocol and Python guide](docs/STREAMING_PROVENANCE.md)
for HMAC, keyring policy, digest scopes and resource bounds. Chunk digests are
stored on disk; RAM stays bounded. Diagnostic indices are capped at 1,024 by
default with exact mismatch counts. This is a custom provenance predicate using
standard in-toto/DSSE formats; no SLSA level or Sigstore identity is asserted.

## Earlier additive release 1.1.0

v1.1.0 adds offline RFC 6962 inclusion/consistency proof export and verification,
JUnit XML, richer Markdown summaries, directory audits in the composite Action,
and two offline pre-commit hooks. All 56 frozen v1.0.0 CLI paths, 100 callables
and 13 module contracts remain compatible; runtime dependencies are unchanged.

```bash
aegismark log prove-inclusion receipts.jsonl --index 0 --output proof.json
aegismark log verify-inclusion proof.json --checkpoint checkpoint.json --trust-store trust.json
aegismark log prove-consistency receipts.jsonl --from-size 3 --to-size 7 --output consistency.json
aegismark log verify-consistency consistency.json
aegismark audit-dir assets --format junit --output audit.xml
aegismark audit-dir assets --format markdown --output audit.md
```

See the [EN/ZH CI/CD integration guide](docs/ci-cd-integration.md) for the Action,
report uploads and three-line hook setup. The static [Studio](site/studio.html)
includes a serverless WebCrypto proof inspector; other watermark operations use
the local Python server. Authenticate proof roots and retain checkpoints separately.

```bash
aegismark doctor
aegismark doctor --json
aegismark audit-dir . --format sarif --output audit.sarif
aegismark studio --open-browser
```

The ninth Studio tab, **Trust & Transparency**, inspects keyring JSON, verifies
canonical JSONL logs and optional signed checkpoints, and generates/verifies
Merkle inclusion proofs. Uploads remain in bounded memory; no external CDN is
used. An unanchored chain cannot expose complete-tail deletion. The operator
must authenticate policy distribution and retain trusted checkpoints separately.

`doctor` checks the Python/package versions, Ed25519, image DCT/ECC recovery,
all ten modality handlers, key rotation/revocation and signed Merkle checkpoints;
readiness failures return 1. See [API stability](docs/API_STABILITY.md) for the
SemVer and deprecation contract and [SARIF](docs/SARIF.md) for rule mappings and
a ready-to-use GitHub Actions upload workflow. Release gates run the complete
suite of over 2,000 tests plus lint, types, build and isolated wheel checks.

## Features

| Channel | Implementation | Contract |
|:--|:--|:--|
| Blind image | Luminance, orthonormal Haar LL, 8×8 DCT, four mid-band QIM coefficients | Extraction needs the image, key and profile; no original pixels or metadata |
| Provenance | 21-byte versioned payload, epoch, compact identifiers, 48-bit HMAC-SHA256 tag | Shared-key authentication, not a public-key signature or proof of legal ownership |
| ECC | Extended Hamming(8,4) SEC-DED, odd repetition, rectangular interleaving, weighted votes | Corrects one error and detects two per word; no arbitrary-percentage guarantee |
| Detection | Separate keyed 96-bit pilot; exact binomial tail with search correction | Requires valid MAC and corrected p <10⁻⁶ under the stated pilot null model |
| Tamper guard | Signed coarse cell means and per-image nonce in block LSB carriers | Balanced edge coverage, masks, boxes and heatmaps; lossless storage required |
| Python | ECC comment header and independent safe string-quote channel | Mandatory AST equality and compile validation; source is never executed |
| Markdown | ECC frames using four zero-width Unicode symbols at word boundaries | Paragraph redundancy and at least three frames; one complete frame must survive |
| Visual audit | Self-contained HTML, PNG data URIs, inline SVG and controls | Live measurements; works offline |
| Repository | Batch Python/Markdown provenance, AST checks, authenticated release manifest | Distinguishes content integrity from provenance survival |
| Media batch | Recursive PNG/JPEG/WebP blind watermarking, PSNR/SSIM ledger, Ed25519 manifest | Separates untouched PNGs, rotated/recompressed survivors and unmarked/forged files |
| SBOM | CycloneDX 1.5 / SPDX 2.3 inventories with Ed25519 or HMAC attestation | Component metadata, issuer, timestamp and file digests; no dependency resolution |
| SVG | RDF/JSON metadata and optional six-decimal coordinate encoding | Independent structural channel needs 168 coordinates; optimization can erase it |
| WAV audio | 16-bit PCM, keyed FFT spread QIM, existing ECC, full HMAC-SHA256 or Ed25519 | Blind provenance can survive mild noise/scaling; signed PCM receipts check exact content |
| Unified bundle | One Ed25519/HMAC statement over mixed-asset SHA-256 inventories | Detects changed, missing and added files under a signed exclusion policy; PDF bytes included |
| PDF | Append-only comments and linked classic/stream cross-reference revisions | Full original bytes, owner, asset and timestamp bound by HMAC-SHA256/Ed25519; no PDF dependency |
| Office | DOCX/XLSX/PPTX, stdlib ZIP/XML and existing Ed25519/HMAC signatures | Binds every original package member; document XML/media retained; only content types augmented |
| Universal inspector | Content detection across ten modalities; human, JSON and C2PA-inspired JSON-LD | Preserves raw receipts, identity/digest claims, key trust and verification scope |
| Directory audit | Bounded parallel recursive inspection; deterministic JSON/HTML/Markdown/SARIF | Per-file status and coverage; independent CI flags for tampered, unsigned or unverified evidence |
| Benchmark | Three original procedural fixtures × twenty transformations, source cases and controls | JSON, CSV, Markdown and actual example artifacts; failures remain visible |

## Publisher trust and transparency (v0.9.0)

```bash
aegismark trust init --keyring trust.json
aegismark trust add --keyring trust.json --public-key public.pem --label release --owner Publisher
aegismark inspect signed.pdf --keyring trust.json --json
aegismark audit-dir assets --keyring trust.json --fail-on-unverified
aegismark trust list --keyring trust.json
aegismark log append --log receipts.jsonl --artifact signed.pdf --receipt receipt.json
aegismark log checkpoint --log receipts.jsonl --signing-key private.pem
aegismark log verify --log receipts.jsonl --keyring trust.json
aegismark log prove --log receipts.jsonl --index 0 --output proof.json
```

Active and rotated keys pass policy verification of existing Ed25519 receipts.
Rotated keys carry a warning against new signing; revoked and unknown keys fail
even with an explicit public-key pin. Omitting `--keyring` preserves the previous
behavior. HMAC verification still requires its secret.

The log records receipt digests and claimed metadata. Appending a receipt does
not authenticate its publisher. Retain a signed checkpoint independently to
detect deleted tails or rewritten history; a local unanchored hash chain cannot
provide that guarantee. Root and tree size for an inclusion proof must come from
the same authenticated checkpoint. See [trust and transparency](docs/TRUST_TRANSPARENCY.md)
for complete commands, lifecycle rules and boundaries.

## Office provenance and directory audits (v0.8.0)

```bash
aegismark office embed --input original.docx --output marked.docx --secret-file key.txt --owner "Publisher"
aegismark office extract --input marked.docx
aegismark office verify --input marked.docx --secret-file key.txt
aegismark office embed --input original.xlsx --output signed.xlsx --signing-key private.pem --owner "Publisher"
aegismark office verify --input signed.xlsx --public-key public.pem
aegismark inspect marked.docx --secret-file key.txt --json
aegismark audit-dir assets --secret-file key.txt --workers 4 --fail-on-tampered --fail-on-unsigned --output audit.json
aegismark audit-dir assets --secret-file key.txt --format html --output audit.html
aegismark audit-dir assets --secret-file key.txt --format markdown --output audit.md
```

The same Office commands support `.pptx`. Embedding adds
`aegismark/provenance.json` and one content-type override, preserving every other
original member's uncompressed bytes. Sorted SHA-256/size records include all
original members and the original `[Content_Types].xml`. Verification rejects
single-byte document XML changes, added/removed members, forged records and
wrong keys. ZIP compression, order, timestamps and comments are outside this
member-level binding. Saving in Office can invalidate it; existing OPC digital
signatures may also be affected. No external Office dependency is added.

The eighth Studio tab supports DOCX/XLSX/PPTX upload, download, demos and both
signing mechanisms. `inspect` now covers ten modalities by content. Directory
audits retain each verification scope and distinguish unsigned evidence from
unverified keys. Errors return exit 2; selected compliance failures return 1.
Use `--fail-on-unverified` when missing key trust must also fail CI. Keep reports
outside signed inventories. See [Office and directory audit protocol](docs/OFFICE_AUDIT.md).

## PDF provenance and universal inspection (since v0.7.0)

```bash
aegismark pdf embed --input original.pdf --output marked.pdf --secret-file key.txt --owner "Publisher"
aegismark pdf extract --input marked.pdf
aegismark pdf verify --input marked.pdf --secret-file key.txt
aegismark pdf embed --input original.pdf --output signed.pdf --signing-key private.pem --owner "Publisher"
aegismark pdf verify --input signed.pdf --public-key public.pem
aegismark inspect marked.pdf --secret-file key.txt
aegismark inspect marked.pdf --secret-file key.txt --json
aegismark inspect marked.pdf --secret-file key.txt --c2pa-jsonld
```

PDF provenance appends comments and a linked cross-reference revision without
rewriting any original bytes. Existing HMAC-SHA256 or Ed25519 signs the original
SHA-256, owner, asset, length and timestamp. Exact verification rejects changed
body/trailer bytes and absent or stripped provenance. No PDF library is added.
Existing PDF certification policies may disallow appended revisions.

`inspect` detects image (PNG/JPEG), SVG, WAV, PDF, DOCX/XLSX/PPTX, source/text, CycloneDX/SPDX and
bundles from bytes and structure, even with misleading filenames. It states each
verification scope; image/source identity does not imply content integrity.
Use `--input-dir` for SBOM file inventories or a custom bundle root, and
`--receipt` for existing Ed25519 artifact receipts or exact PCM audio receipts.
JSON-LD maps identity, timestamps, hashes and signatures while retaining the raw
receipt and trust state. It is C2PA-inspired, not a C2PA/JUMBF manifest. See
[PDF and inspector protocol](docs/PDF_INSPECT.md).

## Audio and unified bundles (v0.6.0)

```bash
aegismark audio embed --input input.wav --output marked.wav --secret-file key.txt --owner "Publisher"
aegismark audio extract --input marked.wav --secret-file key.txt
aegismark audio verify --input marked.wav --secret-file key.txt
aegismark bundle create --input-dir assets --owner "Publisher" --signing-key private.pem
aegismark bundle verify --input-dir assets --public-key public.pem
```

Audio embedding writes `marked.wav.aegismark.json`; `audio verify` automatically
uses this adjacent receipt for exact PCM verification. `audio extract` authenticates
provenance without requiring a receipt. Ed25519 audio needs the embedding secret
and a separately trusted `--public-key`. The fixed profile needs 273,408 samples
per channel (about 6.2 seconds at 44.1 kHz); supported carriers are mono/stereo PCM.
The sixth Studio tab provides WAV upload, playback controls, SNR, receipt download
and verification. The offline audit includes measured audio and bundle cases.

Bundles include every regular file admitted by the documented release policy,
including source, PNG/JPEG, SVG, WAV, CycloneDX/SPDX JSON and opaque PDF documents.
They bind a signer's provenance assertion to exact file bytes; they do not inject
PDF metadata, validate SBOM claims, or establish legal ownership. See the
[audio/bundle guide](docs/AUDIO_BUNDLE.md) for capacities, exclusions and SDK usage.

## SBOM and SVG (introduced in v0.5.0)

Use `aegismark sbom generate/attest/verify` for CycloneDX 1.5 / SPDX 2.3 inventories
and authenticated augmentation. Signatures bind component metadata and the actual
repository inventory; verification distinguishes changed, removed and added files.
Ed25519 verification requires an independently trusted full public key.
`aegismark svg embed/extract/verify` adds non-rendering metadata and optional
`--structural` coordinate encoding (168 scalar coordinates). XML reformatting and
metadata stripping preserve compact structural identifiers; structural recovery
with `content_matches: null` does not establish artwork integrity. See the
[SBOM/SVG guide](docs/SBOM_SVG.md) for CLI examples, SDK APIs and coverage limits.
The fifth Studio tab and offline dashboard include measured SVG evidence.

The expanded default-key image matrix recovers 57/60 cases, including 9/9 with
rotation search versus 0/9 ordinary extraction on those rotations. Texture at blur
radius 1.2 and texture/diagram at 1% salt-and-pepper noise fail recovery; all remain
visible in the reports. The original record shipped with v0.4.1 is retained under
`examples/benchmark_results/history/`.

## Installation

From the repository root:

```powershell
uv venv --python 3.11
.venv\Scripts\Activate.ps1
uv pip install -e '.[dev]'
aegismark --version
python -m pytest -q
```

Existing Anaconda installations can use:

```powershell
D:\anaconda\python.exe -m pip install -e '.[dev]'
D:\anaconda\python.exe -m aegismark --help
```

On Linux/macOS: `python -m venv .venv`, `source .venv/bin/activate`, then `python -m pip install -e '.[dev]'`. Runtime dependencies are standard scientific packages, verified continuously across Linux and Windows on Python 3.10, 3.11 and 3.12 via GitHub Actions CI.

## Command line

`KEY` below is a demonstration value. For normal use set `AEGISMARK_SECRET` or supply `--secret-file private-key.txt`, avoiding process-list exposure from `--secret`. Generate high-entropy keys with `secrets.token_hex(32)` and distribute them through your organization's secret-management system.

```powershell
aegismark image-embed --input in.png --output out.png --secret KEY --owner "SEU-CyberSec"
aegismark image-extract --input out.png --secret KEY --allow-rotation
aegismark tamper-protect --input in.png --output protected.png --secret KEY
aegismark tamper-detect --input tampered.png --secret KEY --heatmap heatmap.png --mask mask.png
aegismark code-embed --input module.py --output module_marked.py --secret KEY --owner "SEU-CyberSec"
aegismark code-extract --input module_marked.py --secret KEY
aegismark text-embed --input document.md --output document_marked.md --secret KEY --owner "SEU-CyberSec"
aegismark text-extract --input document_marked.md --secret KEY
aegismark benchmark --output-dir examples/benchmark_results --report examples/benchmark_report.md
```

Commands emit JSON. Exit status: `0` success/verified, `1` absent provenance or detected tampering, `2` invalid input. Image output must use lossless `.png`; inputs accept JPEG/PNG, RGB/RGBA/grayscale L/LA. Alpha and dimensions are preserved. The text/code CLI reads UTF-8.

The image profile defaults to `--strength 28`; extraction must use the same value. Complete 16×16 pixel blocks carry the watermark; leftover edges remain unchanged. Capacity requires ≥432 slots, for example 176×176, while ≥512×512 is recommended for redundancy. Extraction can register center/edge crops against nearby standard canvas sizes. For nonstandard original dimensions use `--reference-size WIDTH HEIGHT`: this reveals dimensions, not original pixels. Passing `--allow-rotation` (or `allow_rotation=True` in the SDK and Studio `/api/image/extract`) searches orthogonal `90°/180°/270°` orientations, horizontal flips and bounded small angles (`±1°/±2°/±3°/±5°` by default), strictly multiplying the total planned hypothesis count into the Bonferroni `p_value` bound (`< 10⁻⁶`) and recording `recovered_transform`; unbounded perspective warps and unknown resampling remain outside the guaranteed profile.

TamperGuard is independent of the robust image channel. The default `--block-size 32 --tolerance 1` must match at protection and verification. Balanced blocks cover all edge pixels. JPEG recompression can invalidate most packets. Feature tolerance permits small mean changes and may miss edits preserving coarse features.

## Batch media directory provenance (v0.4.0)

```powershell
aegismark image-batch-embed --input-dir raw_media --output-dir signed_media --secret-file private-key.txt --owner "SEU-CyberSec" --signing-key ed25519_private.pem
aegismark image-batch-verify --input-dir signed_media --public-key ed25519_public.pem
aegismark image-batch-verify --input-dir suspect_media --secret-file private-key.txt --allow-rotation
```

`image-batch-embed` recursively embeds blind watermarks into eligible `.png` / `.jpg` / `.jpeg` / `.webp` images, writes lossless `.png` outputs and records per-asset `psnr_db`, `ssim`, and before/after `SHA-256` digests in `media_provenance_manifest.json` (customizable via `--manifest`), authenticated with domain-separated HMAC-SHA256 and optional `Ed25519` signing. Undersized icons are preserved as `skipped_small`. `image-batch-verify` supports public-key-only exact release checks, secret-key blind provenance audits, or dual verification, reporting untouched assets, `rotated_or_recompressed_survivors`, and `unmarked_or_forged` files.

## Offline visual audit (v0.4.0)

```powershell
aegismark html-report --output examples/visual_audit_dashboard.html --secret "aegismark-benchmark-demo-key" --owner "SEU-CyberSec" --strength 28
```

Open the [single-file dashboard](examples/visual_audit_dashboard.html) offline for cover/watermarked/20× luminance-residual galleries, binary tamper masks and red overlays, filterable inline SVG bars, a sortable 60-case matrix, AST hash comparisons and Markdown truncation evidence. Every measurement comes from a new live run. Optimized PNG data URIs display at up to 256×256; the report stays below 2.5 MB and adds no runtime dependency or network service.

Use `--secret-file` or `AEGISMARK_SECRET` for normal keys; the secret is never serialized. Quality metrics use full 512×512 images. Geometry-changing crop PSNR/SSIM are `n/a`; identity PSNR is `∞`. Download the complete run JSON from the page. Key-dependent measurements can differ; the dashboard demo key differs from the default benchmark's public key.

## Repository provenance (v0.4.0)

```powershell
aegismark repo-embed --input-dir src --output-dir release --secret-file private-key.txt --owner "SEU-CyberSec" --asset-prefix "release-v0.3" --exclude "docs/drafts/**"
aegismark repo-verify --input-dir release --secret-file private-key.txt
```

Embedding copies regular files and marks UTF-8 `.py` / `.md` sources. Every Python file is checked for AST equivalence; quote capacity determines independent comment-stripping survival. Markdown requires at least 24 visible words; shorter files are copied unchanged and recorded as `skipped_short`. Symlinks are not followed. Defaults exclude `.git`, `__pycache__`, `.venv`, `node_modules`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `dist` and `build`; repeat `--exclude GLOB` for more exclusions. Input and output must be disjoint; output must be absent or empty.

The default `provenance_manifest.json` records paths, before/after SHA-256 hashes, owner/asset identifiers, embedded channels and AST hashes, authenticated with a domain-separated full HMAC-SHA256 tag. Use `--manifest PATH` for a custom location on both commands. Verification automatically discovers the default manifest and never trusts an unauthenticated baseline.

JSON separates `verified_watermarks`, `modified_but_provenance_intact`, `unmarked_or_stripped`, `skipped_files` and per-file evidence. Reformatting, comment removal on complete literal channels, and Markdown 30% tail truncation can retain provenance while changing hashes. `ast_matches_manifest` independently records current AST equality with the release. Known unchanged short files count as both unmarked and skipped; other missing/stripped evidence, mismatched identifiers or manifest authentication failures return `1`. Invalid inputs return `2`.

## Local bilingual Web Studio (v0.4.0)

```powershell
aegismark studio --open-browser
```

Open `http://127.0.0.1:8765` and toggle 中文 / English. Every tab has **Load Procedural Demo Fixture**. The image demo generates a 512×512 original fixture, embeds a watermark and extracts after JPEG Q=65; compare source, marked image, 20× residual and attacked preview with live evidence. The tamper demo protects, splices and localizes a region in red. Python/Markdown demos show source-channel recovery, with an AST-equivalence badge for Python. Upload your own PNG/JPEG or UTF-8 source too.

The HTTP service uses only the Python standard library, with existing SDK media dependencies and no Flask/FastAPI. Configure `--host 127.0.0.1 --port 8765`; hosts are loopback-only. Ctrl+C stops the server. Files and keys stay in memory. Limits: 16 MiB request body, 1,048,576 image pixels, 256 KiB source, 128 text paragraphs. Host/Origin checks prevent cross-origin API calls. Errors return JSON.

## Ed25519 public verification (v0.4.0)

```powershell
aegismark keygen --private-key ed25519_private.pem --public-key ed25519_public.pem
aegismark receipt-sign --input out.png --secret-file private-key.txt --signing-key ed25519_private.pem --owner "SEU-CyberSec" --output receipt.json
aegismark receipt-verify --input out.png --receipt receipt.json --public-key ed25519_public.pem
aegismark repo-embed --input-dir src --output-dir signed_release --secret-file private-key.txt --owner "SEU-CyberSec" --signing-key ed25519_private.pem
aegismark repo-verify --input-dir signed_release --public-key ed25519_public.pem
```

Receipts recover the actual 21-byte watermark and sign its binding to the exact artifact SHA-256, owner and public key. Signing leaves the artifact intact. Use the original image `--strength` where needed. Adding `--secret-file` to receipt verification also blindly recovers and compares the payload. Signed manifests index every copied regular file, including binary assets. Public verification requires valid Ed25519 and exact hashes; added, missing or modified files fail. Dual verification additionally requires HMAC and watermark recovery. Secret-only repository checks retain the existing provenance-after-edits behavior.

Distribute trusted public keys independently. Omitting receipt `--public-key` checks consistency with its embedded key and reports `key_trusted: false`. The eight-hex fingerprint is a lookup hint; verification pins the complete key. Timestamps are issuer-declared watermark times, not trusted timestamps. Keep the private key local. Key generation atomically writes each PEM and refuses to overwrite existing keys.

## Reusable CI, signed releases and collaboration (v0.5.0)

The root [action.yml](action.yml) provides **AegisMark Provenance Verify** (`2242575991/AegisMark@v0.5.0`), a composite GitHub Action for pinned public-key, symmetric or dual checks. [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml) exposes `aegismark-repo-verify` for commit/push checks. [.github/workflows/release.yml](.github/workflows/release.yml) builds `wheel` / `sdist` and `visual_audit_dashboard.html`, bootstraps an `Ed25519` signed `RELEASE_PROVENANCE_RECEIPT.json` over `SHA256SUMS.txt`, self-verifies via `aegismark receipt-verify`, and publishes official GitHub Releases. See the [CI guide](docs/CI.md) and [Pages portal guide](docs/PAGES.md).

```powershell
python scripts/build_pages_site.py --output-dir _site
python scripts/seed_github_issues.py --repo 2242575991/AegisMark --dry-run
```

Default seeder mode prints drafts for all 15 actual [playbook tasks](docs/COLLABORATION_PLAYBOOK.md), without network access or `gh`. Only explicit `--apply` uses authenticated `gh` to create real issues on `2242575991/AegisMark`. Stable markers avoid duplicates; domain and A/B/C workstream labels support three or more labmates claiming tasks.

## Python SDK

```python
from PIL import Image
from aegismark.image import BlindWatermarker, TamperGuard
from aegismark.code import embed_code, extract_code, embed_text, extract_text

key = "demo-only-key-use-a-secret-in-production"
marker = BlindWatermarker(key, strength=28)
marked = marker.embed(
    Image.open("in.png"), owner="SEU-CyberSec", asset_id="release-001"
)
marked.save("out.png")
evidence = marker.extract("out.png")
assert evidence.detected
print(evidence.to_dict())

guard = TamperGuard(key)
guard.protect("in.png").save("protected.png")
localization = guard.detect("tampered.png")
print(localization.boxes, localization.tampered_ratio)
localization.heatmap("tampered.png").save("heatmap.png")

code = embed_code('def answer():\n    return "42"\n', key, "SEU-CyberSec")
assert extract_code(code, key).detected
text = embed_text("A technical provenance document. " * 100, key, "SEU-CyberSec")
assert extract_text(text, key).detected
```

Owner and explicit asset names map to the first four bytes of SHA-256. Without an asset name, a random four-byte ID is generated. These compact IDs are lookup hints: maintain a trusted external release registry with full hashes, names and versions. The authenticated epoch is the issuer's statement, not trusted timestamping.

The code header always contains the complete payload. The structural channel requires at least **336 eligible string literals** to survive comment removal independently. Smaller files expose partial structural capacity through `code_capacity()`. AST equality preserves the parsed execution structure and literal values; line-number introspection, source inspection and formatter output may differ.

## Architecture

```mermaid
flowchart LR
    P[Versioned provenance] --> A[HMAC authentication]
    A --> E[SEC-DED / repetition / interleaving]
    E --> I[Haar LL / DCT / QIM]
    E --> C[Python header and quotes]
    E --> T[Zero-width frames]
    I --> D[Blind extraction and pilot test]
    D --> V[Authenticated evidence]
    C --> V
    T --> V
    G[Signed block features] --> M[Tamper mask and heatmap]
```

`crypto/` defines the wire format, HKDF and statistics; `ecc/` provides the codec; `image/` implements blind embedding and independent block authentication; `code/` handles Python/Markdown and repository manifests; `office/` signs Office package members; `audit.py` inspects directories in parallel; `report/` renders offline visual audits; `benchmark/` defines fixtures, transformations and reports; `cli.py` connects them through atomic file writes. See [ALGORITHMS.md](docs/ALGORITHMS.md) for equations and protocol details.

## Verified benchmark

The checked-in [Markdown report](examples/benchmark_report.md) and [JSON record](examples/benchmark_results/benchmark.json) are produced by actual execution on three 512×512 procedural fixtures. They are not a representative natural-image corpus. For numerical reproduction, install [requirements-benchmark.txt](requirements-benchmark.txt) in a separate Python 3.12 environment. The [strength comparison](examples/strength_comparison.md) retains all 72 measurements used to select the default profile.

<!-- VERIFIED_METRICS_START -->
- Image payload recovery: **57/60** (3 fixtures × 20 transformations).
- Embedding quality: PSNR **41.10–42.27 dB**; SSIM **0.9550–0.9928**.
- Maximum raw BER: **30.60%**; minimum NC: **0.3880**; maximum corrected pilot p among recovered cases: **4.850e-07** (threshold p < 10⁻⁶).
- Aligned block-splice mask IoU: **1.00**; false-positive pixels: **0**.
- Authenticated control positives: **0/6**; code/text expectations met: **8/8**, including two expected evidence-loss cases.
<!-- VERIFIED_METRICS_END -->

The image matrix includes identity, JPEG Q=85/65/50, Gaussian noise σ=3/6, median 3×3, 0.75× downsample/restore, actual center/edge cropping, and brightness/contrast ×1.1. The original image is never supplied to extraction. Raw pre-ECC BER excludes geometric erasures and reports coverage separately. NC uses bipolar bits: NC=1−2BER.

The source matrix includes 30% truncation, paragraph deletion, comment removal and whitespace perturbation. It also records expected loss from stripping a short file's header or removing Unicode markers. Separate 31-repetition ECC stress tests at 15/20/25% seeded random flips do not establish the same tolerance for the default image profile, whose repetition is at most 11.

## Development and collaboration

```powershell
python -m pytest -q
python -m ruff check aegismark tests examples scripts
python -m ruff format --check aegismark tests scripts
python -m mypy aegismark
```

[CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), issue/PR templates and Windows/Linux GitHub Actions CI are active on [`2242575991/AegisMark`](https://github.com/2242575991/AegisMark). [COLLABORATION_PLAYBOOK.md](docs/COLLABORATION_PLAYBOOK.md) contains fifteen substantive tasks through May 2027 for three or more real collaborators; contributor counts and merged PRs reflect genuine reviewed participation only.

Author and maintainer: **Ziheng Liang（梁子恒）**, Master's Student, School of Cyber Science and Engineering, Southeast University（东南大学网络空间安全学院）; **2242575991@qq.com**. Academic advisor: **Prof. Liquan Chen（陈立全 教授）**, School of Cyber Science and Engineering, Southeast University; **Lqchen@seu.edu.cn**. Research direction: **Information Hiding & Digital Watermarking（信息隐藏与数字水印）**.

Program context: 中国网络空间安全协会「开源安全奖励计划」— 原创开源软件赛道（新开发开源项目）。See [AUTHORS.md](AUTHORS.md), [CITATION.cff](CITATION.cff) and the [competition checklist](docs/COMPETITION_CHECKLIST.md).

## Security and license

Watermarks assist provenance; they cannot prevent copying, license stripping or establish legal ownership. Anyone holding the shared key can issue payloads. Valid payloads can be transferred to other carriers. A binomial p-value and an HMAC check provide different evidence; a small control sample cannot empirically certify a population false-positive rate below 10⁻⁶. Read the [threat model](docs/THREAT_MODEL.md) before integration.

Code and original procedural assets are [Apache-2.0](LICENSE). Dependencies retain their licenses. No third-party watermark implementation or image corpus is copied into the project.
