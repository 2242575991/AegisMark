# AegisMark（神盾印）

**多模态数字水印与开源软件供应链溯源鉴权工具箱**
Open-Source Multimodal Digital Watermarking & Supply-Chain Provenance Security Toolkit

[![CI](https://github.com/2242575991/AegisMark/actions/workflows/ci.yml/badge.svg)](https://github.com/2242575991/AegisMark/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/2242575991/AegisMark?display_name=tag&sort=semver)](https://github.com/2242575991/AegisMark/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10 | 3.11 | 3.12](https://img.shields.io/badge/Python-3.10_%7C_3.11_%7C_3.12-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Live Visual Audit](https://img.shields.io/badge/Live_Demo-Visual_Audit_Portal-0f6b58)](https://2242575991.github.io/AegisMark/)

[English](README_EN.md) · [在线可视化审计门户](https://2242575991.github.io/AegisMark/) · [算法说明](docs/ALGORITHMS.md) · [实测报告](examples/benchmark_report.md) · [静态站点指南](docs/PAGES.md) · [协作路线](docs/COLLABORATION_PLAYBOOK.md)

> **一键体验与可视化审计入口**
> - **在线演示门户（GitHub Pages）**：[`https://2242575991.github.io/AegisMark/`](https://2242575991.github.io/AegisMark/)（零外部 CDN 双语架构门户 + 内嵌完整交互式视觉审计仪表盘；构建与镜像部署见 [`docs/PAGES.md`](docs/PAGES.md)）
> - **仓库内置离线单文件审计报告**：克隆后直接用浏览器打开 [`examples/visual_audit_dashboard.html`](examples/visual_audit_dashboard.html)（含 20× 亮度残差热图、篡改定位叠加、可筛选 SVG 图与 60 项鲁棒性排序矩阵，100% 离线可用）
> - **Ed25519 自举签名正式版下载**：[`GitHub Releases`](https://github.com/2242575991/AegisMark/releases)（自动附带 `.whl`、`.tar.gz`、离线审计 HTML、`SHA256SUMS.txt` 与 `RELEASE_PROVENANCE_RECEIPT.json` 公钥溯源回执）
> - **本地双语交互式 Web Studio**：安装后执行 `aegismark studio --open-browser` 即可在 `http://127.0.0.1:8765` 体验图像、源码、SVG、WAV、PDF 和 Office 水印与篡改定位

**给图像、SVG 矢量图、WAV 音频、PDF 与 Office 文档、Python 源码和技术 Markdown 嵌入可验证的发布者标识，以统一签名清单绑定跨模态资产，提供十模态通用取证、并行目录审计与无损图像块级篡改定位。** AegisMark 是以 Python 实现的原创工程项目：组合标准信号处理和标准密码组件，公开协议、容量约束、测试和真实基准结果。当前稳定版本为 1.11.0，新增十模态舰队鲁棒性回退基准与供应链事件影响溯源，并保留全部 v1.x API 兼容性契约。

Python ≥ 3.10；依赖 NumPy、SciPy、Pillow、cryptography；Apache-2.0 开源。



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

`trust audit` 统一检查 Keyring、回执、DSSE/门限、检查点、RFC 6962 证明、胶囊与
选择性披露证明，提供确定性的 JSON、Markdown、SARIF 2.1.0 和无脚本离线 HTML。
通过显式 `--at-time` 与 `--fail-on` 在 CI 中控制密钥有效窗口及严重级别门禁。
`bundle pack-airgap` 与 `bundle verify-airgap` 将多模态作品、签名 SBOM、独立见证、
披露证明和复现等价回执封装在规范 SHA-256 清单与 Ed25519 根回执下，离线重算关联
摘要和复现结果。外部撤销策略始终生效，危险归档路径与超限解压均拒绝。

```bash
aegismark trust audit --keyring trust.json --receipt witnesses.json --at-time 1798675200 --fail-on error --format sarif --output trust-audit.sarif
aegismark bundle pack-airgap --input-dir release --keyring trust.json --signing-key issuer.pem --output release.airgap.zip
aegismark bundle verify-airgap --input release.airgap.zip --keyring trust.json --format html --output release-verification.html
```

参见 [EN/中文信任审计与离线归档指南](docs/TRUST_AUDIT_AND_AIRGAP_BUNDLE.md) 和
[v1.8 增量契约](docs/schemas/v1.8-additions.json)。八份旧契约逐字节保留。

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

## 既有兼容功能 1.3.0: AI/RAG datasets and compliance / AI 语料与合规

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

## 既有兼容功能 1.2.0

面向大模型权重与数据集，新增固定内存的流式文件签名、域分离块 Merkle 树与精确
损坏块定位；新增 in-toto Statement v1 / Ed25519 DSSE PAE 导出与离线验签；增强
独立 HTML 高管审计报告。完整保留 v1.0.0 与 v1.1.0 CLI、JSON、SDK 和退出码契约。

```bash
aegismark keygen --private-key publisher.key --public-key publisher.pub
aegismark stream sign --input model.safetensors --signing-key publisher.key
aegismark stream verify --input model.safetensors --public-key publisher.pub
aegismark attest export-intoto --input model.safetensors.aegismark.json --signing-key publisher.key --output model.intoto.json
aegismark attest verify-intoto --input model.intoto.json --public-key publisher.pub
aegismark audit-dir assets --format html --output executive-audit.html
```

详见[流式溯源与 DSSE 双语指南](docs/STREAMING_PROVENANCE.md)。逐块摘要存储在磁盘，
文件读取与内存开销有界；默认最多报告 1,024 个损坏块索引，并保留精确错误总数。
支持 HMAC、Ed25519 与 keyring 策略。本功能使用自定义 in-toto 谓词和标准 DSSE
封装，不声明 SLSA 等级或 Sigstore 证书身份；来源回执的真实签验范围保持不变。

## 既有增量版本 1.1.0

v1.1.0 新增 RFC 6962 包含性与一致性证明的离线导出/验证、JUnit XML、增强 Markdown
摘要、GitHub Action 目录审计与 pre-commit 离线钩子。完整保留 v1.0.0 的 56 个 CLI
路径、100 个公开可调用对象与 13 个模块契约，运行时依赖不变。

```bash
aegismark log prove-inclusion receipts.jsonl --index 0 --output proof.json
aegismark log verify-inclusion proof.json --checkpoint checkpoint.json --trust-store trust.json
aegismark log prove-consistency receipts.jsonl --from-size 3 --to-size 7 --output consistency.json
aegismark log verify-consistency consistency.json
aegismark audit-dir assets --format junit --output audit.xml
aegismark audit-dir assets --format markdown --output audit.md
```

集成示例见[双语 CI/CD 指南](docs/ci-cd-integration.md)。静态站点的
[Studio](site/studio.html) 提供无服务器证明检查器；其他水印操作继续使用本地服务。
证明自洽不代表根可信，请独立认证并保留检查点。

```bash
aegismark doctor
aegismark doctor --json
aegismark audit-dir . --format sarif --output audit.sarif
aegismark studio --open-browser
```

Studio 第九个双语标签页 **信任库与透明日志 / Trust & Transparency** 支持检查
keyring JSON、验证规范 JSONL 日志及可选签名检查点，并生成或校验 Merkle 包含
证明。上传内容仅在有明确大小限制的内存中处理，无外部 CDN。操作者需要确认信任
策略来源，并独立保留可信检查点；无锚定的日志无法发现完整尾部删除。

`doctor` 检查 Python 与安装版本、Ed25519 签验、图像 DCT/ECC 往返、十模态处理器、
密钥轮换与撤销、签名 Merkle 检查点，未就绪返回 1。参见 [API 稳定性契约](docs/API_STABILITY.md)
与 [SARIF 规则和 GitHub Actions 零配置示例](docs/SARIF.md)。发布门禁包括完整的
3,000 余项测试、静态检查、类型检查、构建和隔离 wheel 冒烟验证。

## 功能

| 模块 | 实现 | 使用边界 |
|:--|:--|:--|
| 图像盲水印 | Y 亮度 → 正交 Haar LL → 8×8 DCT → 四个中频系数 QIM；密钥决定载体顺序 | 提取只需图像、密钥和相同强度参数，无需原图或 PNG 元数据 |
| 认证载荷 | 21 字节版本化载荷；时间戳、发布者/资产指纹、48 位 HMAC-SHA256 标签 | 指纹是查询标识；共享密钥持有者均能签发；不等同于数字签名或法律确权 |
| 纠错 | 自行实现扩展 Hamming(8,4) SEC-DED、奇数次重复、矩形交织、加权投票 | 每码字单错可纠；双错可检。随机误码实验不代表任意比例错误均可恢复 |
| 统计证据 | 独立 96 位密钥导频，精确二项分布上尾，搜索次数 Bonferroni 校正 | `detected` 同时要求有效 MAC 与校正后 p < 10⁻⁶；独立公平比特是零假设 |
| 篡改定位 | 每块嵌入带认证的粗粒度亮度特征；输出像素掩膜、边界框、面积比、红色热图 | 适用于无损 PNG；容忍小特征偏移；可能漏掉保持粗特征的编辑 |
| Python 双通道 | 完整 ECC 注释头 + 安全字符串字面量引号通道；强制 AST 等价与编译验证 | 至少 336 个合适字符串才有独立完整结构通道；不执行用户代码 |
| Markdown | 四种零宽字符编码；ECC 帧跨词边界分散；段落独立冗余 | 留存完整帧即可提取；删除零宽字符会去除水印 |
| 离线审计 | 单文件 HTML、Base64 PNG、内联 SVG、筛选与排序 | 全部数据来自实时测量，无外部资源 |
| 仓库溯源 | Python/Markdown 批量嵌入、AST 检查与认证清单 | 分开报告哈希完整性与编辑后溯源留存 |
| 媒体批溯源 | PNG/JPEG/WebP 目录递归盲水印、PSNR/SSIM 记录与 Ed25519 清单 | 区分原样无损资产、旋转/重压缩幸存者与未标记/伪造图像 |
| SBOM | CycloneDX 1.5 / SPDX 2.3 文件清单与 Ed25519/HMAC 认证 | 绑定组件、签发者、时间戳和资产摘要；非依赖解析器 |
| SVG | RDF/JSON 元数据 + 可选六位小数坐标微编码 | 至少 168 个坐标才支持独立结构通道；坐标优化会丢失证据 |
| WAV 音频 | 16 位 PCM、中频 FFT 扩频 QIM、既有纠错、完整 HMAC-SHA256 或 Ed25519 | 盲溯源可容忍轻微噪声与幅度变化；签名 PCM 回执校验精确内容 |
| 统一清单 | 混合资产 SHA-256 清单，以 Ed25519/HMAC 签名 | 在已签名排除策略下报告修改、删除、新增；包含 PDF 原始字节 |
| PDF | 追加注释与关联交叉引用修订，不改写原始字节 | HMAC-SHA256/Ed25519 绑定原文档、发布者、资产与时间；无新增 PDF 依赖 |
| Office | DOCX/XLSX/PPTX，标准库 ZIP/XML 与既有 Ed25519/HMAC | 绑定全部原始部件；保留用户 XML 与媒体，仅扩展内容类型 |
| 通用取证 | 十模态按内容识别，输出人类摘要、JSON 与 C2PA 风格 JSON-LD | 保留原始回执、身份与摘要声明、密钥信任及验证范围 |
| 目录审计 | 有界并行递归取证，确定性 JSON/HTML/Markdown 报告 | 文件状态、覆盖率与 CI 失败策略；区分未签名、篡改和信任不足 |
| 基准 | 20 种图像变换 × 3 幅原创程序生成图；代码/文本变换、负对照、定位实验 | JSON、CSV、Markdown 和实际样例一起生成，保留失败项 |

## 发布者信任与透明日志（v0.9.0）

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

`active` 与 `rotated` 密钥可验证已有 Ed25519 回执；轮换密钥附带不应用于新签名的提醒。
`revoked` 和未知密钥在启用 keyring 策略时验证失败，即使额外提供了固定公钥。
不传 `--keyring` 时保留原有行为，HMAC 通道仍需共享密钥。

日志记录回执摘要及声明的元数据，写入日志本身不认证发布者。必须独立保存并认证检查点，
才能检测已锚定日志的尾部删除或历史重写；未锚定的本地哈希链无法提供这一保证。
验证包含证明时，树大小与根摘要必须取自同一个可信检查点。
完整轮换命令、协议和边界见[信任与透明日志说明](docs/TRUST_TRANSPARENCY.md)。

## Office 包级溯源与目录审计（v0.8.0）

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

相同命令也支持 `.pptx`。嵌入仅增加 `aegismark/provenance.json` 并扩展
`[Content_Types].xml`，保留其他原始 ZIP 部件的解压后字节。签名绑定排序后的
全部原始部件 SHA-256、长度及原始内容类型文件；修改任意文档 XML 字节、增删
部件、伪造记录或使用错误密钥均无法通过验证。ZIP 压缩、顺序、时间戳及注释不在
此部件级绑定范围内；Office 保存可能使其失效，已有 OPC 数字签名也可能受影响。
不新增外部 Office 依赖。

Studio 第八个标签支持三种格式的上传、下载、样例及两种签名方式。`inspect` 按
内容识别十种模态。目录审计保留逐文件验证范围，区分未签名和可信密钥不足；
错误返回退出码 2，启用的合规失败策略返回 1。需要将信任不足纳入 CI 时使用
`--fail-on-unverified`。报告应放在已签名清单之外。协议、容量与 SDK 见
[Office 与目录取证指南](docs/OFFICE_AUDIT.md)。

## PDF 结构溯源与通用取证（始于 v0.7.0）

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

PDF 通道仅追加注释与带 `/Prev` 的交叉引用修订，完整保留原始字节，不引入 PDF
依赖。HMAC-SHA256 或 Ed25519 绑定原文档 SHA-256、发布者、资产、长度和时间戳；
修改任意正文或溯源修订字节、移除溯源都会使精确验证失败。原 PDF 的认证策略可能
禁止追加修订；这不是 PDF 数字签章或可信时间戳。

`inspect` 按字节与结构识别 PNG/JPEG、SVG、WAV、PDF、DOCX/XLSX/PPTX、源码/文本、CycloneDX/SPDX
与跨模态清单，不依赖扩展名。输出明确标注验证范围：身份水印不能证明正文完整。
`--input-dir` 指定 SBOM 清单文件根目录或自定义 bundle 根目录，`--receipt` 接收已有
Ed25519 文件回执或精确 PCM 音频回执。JSON-LD 映射身份、时间、摘要和签名，保留
原始回执与信任状态；它是 C2PA 风格的 AegisMark 断言，不是 C2PA/JUMBF 清单。
协议与限制见 [PDF_INSPECT.md](docs/PDF_INSPECT.md)。

## 音频与统一溯源清单（v0.6.0）

```bash
aegismark audio embed --input input.wav --output marked.wav --secret-file key.txt --owner "Publisher"
aegismark audio extract --input marked.wav --secret-file key.txt
aegismark audio verify --input marked.wav --secret-file key.txt
aegismark bundle create --input-dir assets --owner "Publisher" --signing-key private.pem
aegismark bundle verify --input-dir assets --public-key public.pem
```

嵌入时生成 `marked.wav.aegismark.json`，`audio verify` 自动读取相邻回执并校验
精确 PCM 内容；`audio extract` 无需回执即可认证盲提取的溯源标识。Ed25519 音频
同时需要嵌入密钥与独立可信的 `--public-key`。固定配置至少需要每声道 273408 个
样本（44.1 kHz 约 6.2 秒），支持单声道或双声道 16 位 PCM。Studio 第六个标签
支持 WAV 上传、手动播放、SNR、回执下载与验签，离线审计报告包含音频和清单实测。

统一清单按公开发布策略覆盖全部纳入的常规文件，包括源码、PNG/JPEG、SVG、WAV、
CycloneDX/SPDX JSON 与 PDF。其签名将发布者声明绑定到精确字节，不注入 PDF
元数据、不验证第三方 SBOM 声明，也不代替法律确权。容量、排除策略和 SDK 见
[音频与清单指南](docs/AUDIO_BUNDLE.md)。

## SBOM 与 SVG（始于 v0.5.0）

新增 `aegismark sbom generate/attest/verify` 与 `aegismark svg embed/extract/verify`。
SBOM 原生支持 CycloneDX 1.5 和 SPDX 2.3，签名绑定组件元数据与仓库文件摘要，
并分别报告文件修改、删除和新增；Ed25519 校验必须提供独立可信公钥。
SVG 默认使用非渲染元数据，可选 `--structural` 用至少 168 个坐标承载微编码，
在 XML 重排及元数据移除后恢复认证标识。结构通道恢复不代表作品内容完整性；
`content_matches: null` 表示元数据已缺失。CLI 示例、SDK、排除策略与边界见
[SBOM/SVG 使用指南](docs/SBOM_SVG.md)。Studio 第五个标签与离线报告均包含实测 SVG 证据。

扩展基准保留全部失败项：默认公开密钥实测 57/60 恢复，旋转搜索 9/9，
同一组旋转的普通提取 0/9。纹理图的半径 1.2 模糊、纹理图与图表图的 1% 椒盐噪声
未恢复。v0.4.1 随附原始记录保留在 `examples/benchmark_results/history/`。

## 安装

在仓库根目录执行，推荐独立虚拟环境：

```powershell
uv venv --python 3.11
.venv\Scripts\Activate.ps1
uv pip install -e '.[dev]'
aegismark --version
python -m pytest -q
```

也支持已安装依赖的 Anaconda：

```powershell
D:\anaconda\python.exe -m pip install -e '.[dev]'
D:\anaconda\python.exe -m aegismark --help
```

Linux/macOS 使用 `python -m venv .venv`、`source .venv/bin/activate`、`python -m pip install -e '.[dev]'`。包无 GPU、外部服务和模型下载要求。

## 命令行

下面的 `KEY` 仅用于演示。实际使用可设置环境变量 `$env:AEGISMARK_SECRET`，或使用 `--secret-file private-key.txt`；这两种方式避免密钥出现在命令行参数中。建议以 `secrets.token_hex(32)` 生成高熵密钥，并通过组织的密钥管理方式分发。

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

输出为 JSON。退出码 `0` 表示操作成功/验证通过，`1` 表示未检测到认证水印或发现篡改，`2` 表示输入/参数错误。图像输出统一为无损 `.png`；输入支持 JPEG、PNG、RGB、RGBA、L、LA，保留尺寸与 alpha。文本/代码 CLI 使用 UTF-8。

图像默认 `--strength 28`，嵌入/提取必须一致。任意非整倍数尺寸会使用完整 16×16 像素块并保留边缘。最少需要 432 个系数载体，例如 176×176；建议 ≥512×512 以获得足够冗余。裁剪提取默认尝试邻近标准画布的中心/边缘注册。未知的非标准原始尺寸可提供 `--reference-size WIDTH HEIGHT`，仅包含尺寸，不包含原图像素。开启 `--allow-rotation`（或 SDK `allow_rotation=True`）后，提取器在正交 `90°/180°/270°`、水平翻转与有界小角度（默认 `±1°/±2°/±3°/±5°`）逆变换空间上联合搜索 96 位导频与 MAC，将全部计划假设总数严格乘入 Bonferroni 校正（维持 `p < 10⁻⁶` 误报上界），并在证据中记录 `recovered_transform`；任意无界透视或未知重采样仍不保证恢复。

`tamper-protect` 与鲁棒图像水印是两个独立配置。篡改通道默认 `--block-size 32 --tolerance 1`，提取时使用同样参数；所有边缘均由平衡分块覆盖。JPEG 重压缩可能让大部分块失效，不能用于该通道的无损认证流程。

## 批量媒体目录溯源与审计（v0.4.0）

```powershell
aegismark image-batch-embed --input-dir raw_media --output-dir signed_media --secret-file private-key.txt --owner "SEU-CyberSec" --signing-key ed25519_private.pem
aegismark image-batch-verify --input-dir signed_media --public-key ed25519_public.pem
aegismark image-batch-verify --input-dir suspect_media --secret-file private-key.txt --allow-rotation
```

`image-batch-embed` 递归扫描目录中的 `.png` / `.jpg` / `.jpeg` / `.webp` 图像，输出无损 `.png` 并生成 `media_provenance_manifest.json`（可用 `--manifest` 自定义路径），逐资产记录 `psnr_db`、`ssim`、嵌入前后 `SHA-256` 及认证载荷，支持 HMAC-SHA256 与可选 `Ed25519` 签名。小于最小载体容量的图标自动以 `skipped_small` 记录。`image-batch-verify` 支持仅公钥的精确哈希放行校验、共享密钥盲水印审计或双重校验，分开统计原样验证、旋转/有损重压缩幸存资产（`rotated_or_recompressed_survivors`）与未标记/伪造文件（`unmarked_or_forged`）。

## 离线可视化审计（v0.4.0）

```powershell
aegismark html-report --output examples/visual_audit_dashboard.html --secret "aegismark-benchmark-demo-key" --owner "SEU-CyberSec" --strength 28
```

打开 [单文件 HTML 仪表盘](examples/visual_audit_dashboard.html)，即可离线查看三幅原创样例的原图/水印图/20 倍亮度残差热图、篡改掩膜与红色定位叠加、可筛选 SVG 图和可排序的 60 项鲁棒性表，以及 Python AST 哈希与 Markdown 截断恢复证据。所有指标在生成时重新运行测量；图像以优化 PNG 数据 URI 嵌入，显示缩略图不超过 256×256，报告小于 2.5 MB，无需额外依赖或网络服务。

支持 `--secret-file` 或 `AEGISMARK_SECRET`；密钥不写入报告。PSNR/SSIM 在原始 512×512 图像上测量，裁剪改变尺寸的攻击质量显示为 `n/a`，原样变换 PSNR 显示为 `∞`。页内可下载完整运行 JSON。不同密钥的实测数值可能有所变化；本节演示密钥与默认 benchmark 的公开密钥不同。

## 仓库批量溯源（v0.4.0）

```powershell
aegismark repo-embed --input-dir src --output-dir release --secret-file private-key.txt --owner "SEU-CyberSec" --asset-prefix "release-v0.3" --exclude "docs/drafts/**"
aegismark repo-verify --input-dir release --secret-file private-key.txt
```

`repo-embed` 复制仓库，为 UTF-8 `.py` 文件嵌入注释头和可用引号通道，并逐文件验证 AST 等价；为至少 24 个可见词的 `.md` 文件嵌入冗余零宽 ECC 帧。短文档原样保留，并在清单中记录 `skipped_short`。其他普通文件原样复制；符号链接不跟随。默认忽略 `.git`、`__pycache__`、`.venv`、`node_modules`、`.mypy_cache`、`.pytest_cache`、`.ruff_cache`、`dist`、`build`，可重复传入 `--exclude GLOB`。输入/输出目录必须互不包含，输出目录需不存在或为空。

输出默认包含 `provenance_manifest.json`，可用 `--manifest PATH` 指定其他位置。清单以域分离的完整 HMAC-SHA256 认证，记录相对路径、前后 SHA-256、发布者/资产标识、载体通道和 AST 哈希。验证时自动发现默认清单，也支持显式路径；认证失败的清单不会用作可信基线。

JSON 报告同时给出 `verified_watermarks`、`modified_but_provenance_intact`、`unmarked_or_stripped`、`skipped_files` 与逐文件结果。重新排版、保留完整结构通道的去注释，以及 Markdown 30% 尾部截断可能改变文件哈希但仍保留认证溯源。`ast_matches_manifest` 单独说明当前 Python 语义结构是否与发行版一致。已知且未修改的短文档列入未标记和跳过计数；除此之外的缺失、剥离、标识不匹配或清单认证失败返回退出码 `1`，输入错误返回 `2`。

## 本地双语 Web Studio（v0.4.0）

```powershell
aegismark studio --open-browser
```

打开 `http://127.0.0.1:8765`，右上角切换中文 / English。五个标签均有“一键加载演示样例”：图像页生成 512×512 原创样例、嵌入并模拟 JPEG Q=65，展示原图、水印图、20 倍残差、变换后图像与提取证据；篡改页完成保护、区域拼接与红色热图；Python/Markdown 页展示双通道或零宽 ECC 提取，Python 同时显示 AST 等价标记。也可上传自己的图片或 UTF-8 文本。

HTTP 服务完全基于 Python 标准库，不增加 Flask/FastAPI 等 Web 依赖；媒体处理使用现有 SDK 依赖。支持 `--host 127.0.0.1 --port 8765`；主机仅允许本地回环，Ctrl+C 停止。上传内容与密钥仅在内存中处理，请求体上限 16 MiB、图片上限 1,048,576 像素、源码上限 256 KiB、文本至多 128 段。请求检查 Host/Origin，不开放跨域调用；错误统一返回 JSON。

## Ed25519 公开验证（v0.4.0）

```powershell
aegismark keygen --private-key ed25519_private.pem --public-key ed25519_public.pem
aegismark receipt-sign --input out.png --secret-file private-key.txt --signing-key ed25519_private.pem --owner "SEU-CyberSec" --output receipt.json
aegismark receipt-verify --input out.png --receipt receipt.json --public-key ed25519_public.pem
aegismark repo-embed --input-dir src --output-dir signed_release --secret-file private-key.txt --owner "SEU-CyberSec" --signing-key ed25519_private.pem
aegismark repo-verify --input-dir signed_release --public-key ed25519_public.pem
```

回执从已有水印中恢复真实的 21 字节载荷，再将载荷、完整文件 SHA-256、发布者和公钥进行域分离 Ed25519 签名；签发不会修改输入文件。图片可用 `--strength` 指定原来的嵌入参数。校验时加 `--secret-file` 可同时执行盲提取并逐字节比对载荷。签名清单覆盖所有复制的普通文件，包括二进制资产；公开验证检查签名和完整 SHA-256 索引，新增、缺失或修改的文件均失败。双重验证还要求 HMAC 与水印通过；只使用共享密钥时保留原来的编辑后溯源检查语义。

可信公钥应由独立渠道分发。省略回执的 `--public-key` 仅检验内嵌公钥下的签名一致性，返回 `key_trusted: false`；8 位十六进制指纹只是查找提示，实际匹配完整公钥。时间戳是发布者声明的水印时间，不是可信时间证明。私钥保持本地；`keygen` 原子写入各 PEM 文件并拒绝覆盖已有密钥。

## 即插即用 CI、自动化签名发布与协作（v0.5.0）

仓库根目录的 [action.yml](action.yml) 提供 **AegisMark Provenance Verify** 复合 Action（可直接引用 `2242575991/AegisMark@v0.5.0`），支持可信公钥公开校验、共享密钥检查或双重验证。[.pre-commit-hooks.yaml](.pre-commit-hooks.yaml) 提供 `aegismark-repo-verify`，可在提交/推送前执行。[.github/workflows/release.yml](.github/workflows/release.yml) 在推送 `v*` 标签时自动构建 `wheel` / `sdist` 与离线视觉审计报告，自举调用 AegisMark 生成 `Ed25519` 签名回执 `RELEASE_PROVENANCE_RECEIPT.json` 并执行 `aegismark receipt-verify` 自校验后发布至 GitHub Releases。完整配置见 [CI 指南](docs/CI.md) 与 [静态门户指南](docs/PAGES.md)。

```powershell
python scripts/build_pages_site.py --output-dir _site
python scripts/seed_github_issues.py --repo 2242575991/AegisMark --dry-run
```

`seed_github_issues.py` 默认只输出 [协作计划](docs/COLLABORATION_PLAYBOOK.md) 中全部 15 项任务的 Issue 草稿，不联网、不要求 `gh`。审阅后显式传入 `--apply` 才通过已认证的 `gh` 在 `2242575991/AegisMark` 创建真实 Issue；稳定标记避免重复创建，领域和 A/B/C 工作线标签便于至少三位实验室同学认领。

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

`owner_id` 是发布者名称 SHA-256 的前 4 字节。`asset_id` 参数也转换为 4 字节指纹；未传入时随机生成。可在组织自己的可信发布台账中维护名称、完整哈希、发布版本与指纹之间的映射。载荷时间戳是签发者声明，无法替代可信时间服务。

## 架构

```mermaid
flowchart LR
    P[版本化溯源载荷] --> M[HMAC 认证]
    M --> E[SEC-DED / 重复 / 交织]
    E --> I[Haar LL / DCT / QIM]
    E --> C[Python 注释与引号]
    E --> T[零宽段落帧]
    I --> D[盲提取与导频检验]
    C --> V[载荷验真]
    T --> V
    D --> V
    G[块特征与认证标签] --> H[篡改掩膜与热图]
```

```text
aegismark/
  crypto/       二进制协议、域分离、导频统计、Ed25519 回执
  ecc/          扩展 Hamming、交织、重复与加权解码
  image/        盲 DWT-DCT-QIM、独立块认证
  code/         AST 等价变换、Unicode 文本帧、仓库扫描与认证清单
  office/       DOCX/XLSX/PPTX 包成员签名与盲提取
  audit.py      十模态并行目录取证与确定性合规报告
  report/       自包含 HTML 审计仪表盘
  web/          本地双语交互 Studio 与有界 JSON API
  benchmark/    原创样例、固定变换矩阵、指标与报告
  cli.py        JSON CLI，原子文件写入
tests/          协议、纠错、变换、定位、源码、文本、CLI 集成测试
docs/           算法、安全模型、演示与真实协作任务
```

## 实测结果

以下数据来自本仓库实际执行的默认基准，完整细节见[报告](examples/benchmark_report.md)和[JSON](examples/benchmark_results/benchmark.json)。三幅 512×512 程序生成图不是自然图像总体的代表样本。参考依赖在 [requirements-benchmark.txt](requirements-benchmark.txt)；需要复核具体数值时在独立 Python 3.12 环境安装该文件。[强度对照](examples/strength_comparison.md)保留默认强度选择的全部 72 项测量。

<!-- VERIFIED_METRICS_START -->
- 图像载荷恢复：**57/60**（3 幅图 × 20 种变换）。
- 嵌入质量：PSNR **41.10–42.27 dB**; SSIM **0.9550–0.9928**.
- 最大原始 BER：**30.60%**；最小 NC：**0.3880**；成功恢复案例的最大校正导频 p 值：**4.850e-07**（阈值 p < 10⁻⁶）。
- 对齐块拼接定位 IoU：**1.00**；误报像素：**0**。
- 负对照认证阳性：**0/6**；代码/文本预期符合：**8/8**，含两个预期证据丢失案例。
<!-- VERIFIED_METRICS_END -->

图像矩阵包含：原样、JPEG Q=85/65/50、高斯噪声 σ=3/6、中值 3×3、0.75 倍缩放还原、真实中心/边缘裁剪 10%、亮度/对比度 1.1 倍。原图不参与提取。裁剪后 BER 只计算观测到的原始编码比特，同时单独报告覆盖率；不能把擦除区域算作正确。

文本截断 30% 与删段恢复、Python 结构通道去注释恢复均有测试；短源码去注释和 Unicode 清理的失败也保留在报告。31 重复 ECC 的 15%/20%/25% 随机翻转测试与默认图像最高 11 重复配置分开记录，不能混用结论。

## 开发与协作

```powershell
python -m pytest -q
python -m ruff check aegismark tests examples scripts
python -m ruff format --check aegismark tests scripts
python -m mypy aegismark
```

参见 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md) 和 [15 项协作计划](docs/COLLABORATION_PLAYBOOK.md)。CI 在 Windows/Linux、多 Python 版本上安装、检查类型/格式并运行测试。

作者与维护者：**梁子恒（Ziheng Liang）**，东南大学网络空间安全学院硕士研究生，邮箱 **2242575991@qq.com**。学术指导：**陈立全 教授（Prof. Liquan Chen）**，东南大学网络空间安全学院，邮箱 **Lqchen@seu.edu.cn**。研究方向：**信息隐藏与数字水印（Information Hiding & Digital Watermarking）**。

参赛背景：中国网络空间安全协会「开源安全奖励计划」— 原创开源软件赛道（新开发开源项目）。作者信息见 [AUTHORS.md](AUTHORS.md)，学术引用见 [CITATION.cff](CITATION.cff)，发布准备见 [COMPETITION_CHECKLIST.md](docs/COMPETITION_CHECKLIST.md)。

## 安全边界与许可证

水印用于溯源辅助，不能阻止复制、许可证移除或证明法律归属。密钥持有者可签发载荷；已存在的有效载荷也可能被复制到其他载体。独立二项零假设下的小 p 值与有效 MAC 是不同证据，少量负对照不能验证总体误报率 <10⁻⁶。部署前阅读[威胁模型](docs/THREAT_MODEL.md)。

项目源代码和原创程序样例按 [Apache-2.0](LICENSE) 授权。依赖保留各自许可证；没有复制第三方水印实现。
