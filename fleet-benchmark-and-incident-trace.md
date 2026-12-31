# Fleet benchmarks and incident tracing / 舰队基准与事件溯源

AegisMark v1.11.0 adds `fleet-benchmark run`, `fleet-benchmark compare`, and
`incident trace`. All eleven earlier v1.x contracts remain byte-identical.
These commands operate offline on original synthetic fixtures or explicit local
evidence. They do not execute artifact code, discover keys, fetch packages, or
perform containment actions.

## Run and authenticate the ten-modality matrix

```bash
aegismark keygen --private-key fleet.pem --public-key fleet-public.pem
aegismark fleet-benchmark run --signing-key fleet.pem --seed 2027 --output golden.json
aegismark fleet-benchmark run --signing-key fleet.pem --seed 2027 --output candidate.json
aegismark fleet-benchmark compare --baseline golden.json --candidate candidate.json \
  --public-key fleet-public.pem --fail-on-ber-regression --output comparison.json
```

The fixed v1 suite executes 33 native checks across ten modalities:

| Modality | Executed checks | BER evidence |
| --- | --- | --- |
| Image | 2D Haar DWT-DCT-QIM; identity, actual area crop, +2° rotation, seeded noise, wrong key | Observed coded carrier bits, excluding pilot; erased crop slots reported separately |
| WAV audio | Original seeded PCM noise; identity, amplitude change, replacement | Recovered authenticated payload bytes after correction |
| SVG | Structural carrier identity, whitespace, wrong key | Recovered authenticated payload bytes |
| PDF | Identity, body edit | Null: signed exact-content integrity protocol |
| OOXML | DOCX, XLSX, PPTX identity and document-member edits | Null: signed member inventory protocol |
| Python AST | Identity, appended comment, stripped provenance | Recovered authenticated payload bytes |
| Markdown | Identity, appended paragraph, Unicode marker stripping | Recovered authenticated payload bytes |
| SBOM | CycloneDX and SPDX identity and actual local file edits | Null: signed inventory protocol |
| Dataset | Signed CSV row watermark identity and row edit | Null: signed row-integrity protocol |
| Multimodal bundle | PDF, WAV, text and asset inventory identity and file edit | Null: signed inventory protocol |

Each row records recovery, tamper rejection, bit errors, total/observed bits,
coverage, BER and its scope. Null BER means unavailable or inapplicable, never a
perfect result. Image BER is measured before correction; authenticated-payload
BER is after correction and cannot estimate raw signal damage. The public fixture
secret and fixed epoch identify reproducible engineering tests; the caller's
Ed25519 private key signs the receipt and never appears in reports. Identical
keys, suite, seed and environment produce identical receipts. No wall-clock
duration or temporary path is recorded.

Comparison requires external public-key pins or a Keyring and authenticates both
receipts. Revocation overrides pins; key creation/rotation windows apply. Retain
the golden receipt and trusted signer independently. Signatures attest a signer's
measurements, not independent execution. A validly signed dishonest measurement
is outside this protocol's guarantees.

Different seeds/suites, incomplete inventories, duplicate/reordered cases and
inconsistent metric arithmetic are invalid inputs. `--ber-tolerance` is an
absolute BER increase allowed in [0,1]. BER increases/erasures, coverage losses,
recovery drops, tamper-rejection degradation and changed metric scope/budgets are
regressions. `--fail-on-ber-regression` gates all these regressions, including
modalities without bit carriers.

## Trace signed release evidence

An incident corpus is a JSON array with unique `artifact_id` values. Each row
has `kind` and `document`, except `airgap-bundle`, which uses `path`:

```json
[
  {"artifact_id":"release-2027","kind":"release-graph","document":"graph.json"},
  {"artifact_id":"custody","kind":"custody-chain","document":"ledger.json"},
  {"artifact_id":"archive","kind":"airgap-bundle","path":"release.zip"},
  {"artifact_id":"dependencies","kind":"sbom","document":"sbom.json"}
]
```

Supported kinds also include `receipt`, `quorum` and `checkpoint`. A quorum row
may supply the native `quorum_policy` (M-of-N threshold, distinct owners,
required roles, signer metadata, revoked-cosigner policy). A checkpoint row may
include `entries`, the complete transparency log prefix exactly matching its
authenticated tree size/root. Without that prefix a checkpoint provides no
artifact membership links. Transparency entries bind receipt SHA-256s, not
artifact paths; names never cause filesystem reads or inferred dependency links.

```bash
aegismark incident trace --input corpus.json --keyring historical-trust.json \
  --artifact-sha256 ARTIFACT_SHA256 --key-id SIGNER_KEY_ID \
  --dataset-digest DATASET_DIGEST --component pkg:pypi/example@1.0 \
  --fail-on-impact --format sarif --output incident.sarif
```

All four indicator options may repeat. `--indicators indicators.json` can supply
an array of objects with exactly `kind` and `value`. Kinds are `artifact_sha256`,
`key_id`, `dataset_digest`, and `component`. SHA-256s use 64 lowercase hex digits;
key IDs use the established 16 lowercase hex digits. Component values match
exact authenticated names, full purls or normalized versionless purls. Blank
indicators are rejected; unmatched ones remain explicit coverage warnings.

Use a retained historical trusted Keyring snapshot to investigate a signer that
has subsequently been revoked. An invalid or currently untrusted baseline aborts;
the tracer never silently weakens native verification to accept it. The indicated
signers are disabled only in an independent in-memory policy snapshot when
evaluating remaining witness thresholds, distinct owners and required roles.

Every document is verified by its native protocol before graph construction.
Digest identity joins release nodes, custody inputs/outputs, authenticated bundle
members/bindings, SBOM claims and authenticated checkpoint entries. File inputs
use exact file bytes; in-memory JSON documents use canonical JSON bytes. Keep
exact file representations when release DAGs bind pretty-printed documents.
Dataset digests match graph artifact digests and explicitly signed dataset-root
claims in receipts; arbitrary nested metadata is never treated as an endorsement.

The report lists directly matched root-cause entry digests, upstream context,
all forward impacted digests, downstream release artifacts, affected checkpoints,
witness degradation, graph edges and ordered containment/rebuild/re-sign steps.
"Root-cause entry" means a direct indicator match; it is not a claim of proven
historical attribution. Backward ancestry is context and does not contaminate
siblings. Exact digest reuse may introduce cycles; bounded iterative traversal
handles them without recursion. Missing evidence prevents completeness claims.

## Reports, limits and exit codes

All commands support `--format json|markdown|sarif|html` and `--output`. HTML is
escaped, script-free, offline and protected with a restrictive CSP. SARIF uses
2.1.0 and includes stable finding fingerprints. Keep a JSON run receipt for later
comparison; rendered Markdown/SARIF/HTML are reports, not receipt inputs. Output
paths cannot overwrite input evidence, trust stores or signing keys, including
resolved aliases.

Invalid input or failed authentication exits **2**. A requested CI gate exits
**1** for any regression or any matched forward impact. Otherwise commands exit
**0**; an ungated report can still contain findings. No output is written before
verification succeeds. Trace reads at most 4096 corpus entries/indicators, 16384
digest vertices and 65536 edges, with existing strict finite/duplicate-key JSON,
16 MiB document/64-level nesting limits and native bounded archive replay.

Python APIs and Draft 2020-12 wire schemas are frozen in
[`schemas/v1.11-additions.json`](schemas/v1.11-additions.json). Nonblank strings
use `pattern: "\\S"`. Signature validity, trust, finite values, case ordering,
arithmetic consistency and graph continuity remain runtime checks. JSON Schema
accepts integer-valued floats; Python protocol integer fields reject floats and
booleans.

## 中文使用说明

`fleet-benchmark run` 实际执行十模态 33 项确定性本地实验，覆盖图像真实裁剪、
旋转、噪声，非音乐 WAV 噪声，SVG、PDF、三种 Office、Python AST、Markdown、
两种 SBOM、数据集行水印和多模态清单。签名回执不包含私钥或临时路径。
相同密钥、种子和环境可复现；不能把合成实验外推为任意真实内容的鲁棒性保证。

`fleet-benchmark compare` 先验证黄金回执与候选回执，再检查 BER、观测覆盖率、
恢复成功率与篡改拒绝能力。图像 BER 是纠错前可观测编码比特误差；音频和源码等
是纠错后已认证载荷误差。PDF、Office、SBOM、数据集和 Bundle 没有相同意义的
比特载体，因此明确报告 null，而不是伪造零误码。裁剪擦除独立报告。
`--fail-on-ber-regression` 将上述所有回退纳入 CI 门禁。

`incident trace` 使用保留的历史可信密钥库，先验证发布 DAG、监管链、气隙归档、
透明检查点和 SBOM，再按精确 SHA-256 关联证据。支持被污染工件摘要、泄漏签名者
key_id、数据集摘要及漏洞组件名称/purl。已撤销签名者的调查必须提供其当时可信的
历史快照；不会跳过验证接纳当前无效基线。模拟禁用只发生在内存副本，不修改密钥库。

报告列出直接指标命中入口、上游上下文、全部传递下游影响、交付物、门限/所有者/
角色降级以及按优先级排序的隔离、重建、重新见证和重新签名建议。上游只是上下文，
不自动污染兄弟分支；入口也不等于已经证明的历史根因。检查点必须附带验证成功且
长度精确匹配的日志前缀才建立成员关联；日志路径不会被读取。`--fail-on-impact`
在有实际命中影响时返回 1，未命中指标以覆盖缺口告警呈现。参数错误或验证失败返回 2。

JSON、Markdown、SARIF 2.1.0 和转义、无脚本、可离线 HTML 均可导出。
旧版十一份契约保持字节一致；完整新签名和 JSON Schema 见 v1.11 契约文件。
