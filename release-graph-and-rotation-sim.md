# Release provenance DAGs and key rotation simulation / 发布溯源图与密钥轮换模拟

AegisMark v1.10.0 adds `release-graph build`, `release-graph verify` and
`trust simulate-rotation`. The ten earlier schema files remain byte-identical.
The [v1.10 additive contract](schemas/v1.10-additions.json) freezes their SHA-256
digests, complete callable signatures, CLI options and Draft 2020-12 wire schemas.
All earlier CLI and SDK interfaces remain available, including v1.9.0
`chain build`, `chain verify` and `gate compare`.

## Signed release graphs

A graph connects `source-watermark`, `dataset-manifest`, `model-weights`,
`multimodal-artifact`, `cyclonedx-sbom`, `spdx-sbom`, `witness-quorum`,
`custody-ledger`, `airgap-bundle` and `release-artifact` nodes. Use any subset
appropriate to the release. A release-artifact must have dependency attestations.
Every node must belong to the ancestry of a declared deliverable; every
release-artifact must be declared. Distinct node IDs may reference identical
artifact bytes. Different digests on different nodes are valid; an edge claiming
a different digest for its referenced parent is rejected.

Each node is an Ed25519-signed digest claim with a graph identity, kind, timestamp
and dependency list. Each dependency binds both its parent's artifact SHA-256
and the hash of the entire signed parent node. An aggregate signature binds all
nodes and the deliverable inventory. Four distinct byte domains separate node
signatures, node hashes, aggregate signatures and aggregate hashes.

This graph verifies signed release provenance claims. Run the existing native
watermark, dataset, stream, SBOM, DSSE quorum and custody verifiers to establish
their respective evidence semantics before creating graph claims. Labeling a
node `witness-quorum` does not execute a quorum verifier. For native proof replay
and subject binding, retain a verified air-gap bundle alongside the graph.

Minimal `manifest.json` (replace digests with actual SHA-256 values):

```json
{
  "nodes": [
    {
      "node_id": "source",
      "artifact_kind": "source-watermark",
      "artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "dependencies": []
    },
    {
      "node_id": "release",
      "artifact_kind": "release-artifact",
      "artifact_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "dependencies": [
        {
          "node_id": "source",
          "artifact_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }
      ]
    }
  ],
  "deliverables": ["release"]
}
```

```sh
aegismark release-graph build --input manifest.json --graph-id release-2026-12 \
  --timestamp 1798588800 --signing-key publisher.key --keyring keyring.json \
  --output release-graph.json
aegismark release-graph verify --input release-graph.json --keyring keyring.json \
  --expected-graph-id release-2026-12 --format html --output graph-report.html
aegismark release-graph verify --input release-graph.json --public-key publisher.pub \
  --expected-artifacts expected-artifacts.json --artifact-paths artifact-paths.json
```

`expected-artifacts.json` maps externally retained node IDs to expected digests.
Every supplied expected artifact must exist and match; retain every deliverable
in this inventory to detect omissions. `artifact-paths.json` maps node IDs to
local files. Paths in these operator-supplied maps are relative to their map
file. Artifact files are SHA-256 hashed in 1 MiB chunks; graph node strings never
trigger filesystem reads. Unmapped node bytes are not re-read.

The builder sorts nodes using lexicographic Kahn topological order and sorts
dependency/deliverable lists. Duplicate IDs and duplicate references reject.
Verification requires the canonical wire order. Cycles, dangling references,
cross-node digest substitution, unattested or undeclared deliverables, orphan
nodes and invalid signatures fail. Node times cannot precede parent times or
follow the release time. At most 4096 nodes and 16384 edges are accepted.

External full-key PEM pins or a Keyring are mandatory. Known revocation overrides
every pin, including historical attestations. Creation and rotation windows are
half-open: `created_at <= signed_timestamp < rotated_at`. Signed timestamps are
claims rather than independent time evidence. Retain the `graph_digest` from a
successful verification and use `--expected-graph-digest` to reject replacement
or rollback. A valid self-contained graph cannot prove global completeness.

`build --output` always saves reusable signed JSON; `--format` controls stdout.
`verify --output` saves the selected report. Exit codes: 0 verified, 1 evidence
failure, 2 invalid CLI input or I/O failure.

## Candidate rotation blast radius

Make an independent candidate copy of the current Keyring and apply the existing
`trust rotate` or `trust revoke` command to that copy. The simulator never writes
either policy or any corpus file. Candidate policies retain all historical keys;
they cannot rewrite public keys, owners, labels, creation times or previous
rotation windows, or resurrect revoked keys. Removal must be expressed as
explicit revocation, so a public-key pin cannot silently restore a deleted key.

The corpus is an array of unique nonblank `artifact_id` entries. Supported kinds
are `receipt`, `checkpoint`, `quorum`, `airgap-bundle`, `custody-chain` and
`release-graph`. JSON kinds use `document`, either an embedded object or a JSON
path. Air-gap bundles use `path`. CLI paths are relative to the corpus manifest.
SDK callers may supply Mapping objects or explicit paths and control their cwd.
Every authenticated signer must have a full record in the baseline Keyring.

```json
[
  {"artifact_id": "weights", "kind": "receipt", "document": "weights.aegismark.json"},
  {"artifact_id": "checkpoint", "kind": "checkpoint", "document": "checkpoint.json"},
  {
    "artifact_id": "release-witnesses",
    "kind": "quorum",
    "document": "release.intoto.json",
    "quorum_policy": {"threshold": 2, "distinct_owners": true}
  },
  {"artifact_id": "offline-release", "kind": "airgap-bundle", "path": "release.airgap.zip"},
  {"artifact_id": "custody", "kind": "custody-chain", "document": "custody.json"}
]
```

```sh
aegismark trust simulate-rotation --keyring baseline-keyring.json \
  --candidate-keyring candidate-keyring.json --input corpus.json \
  --at-time 1798588800 --fail-on-quorum-loss --format sarif --output rotation.sarif
aegismark trust simulate-rotation --baseline-keyring baseline-keyring.json \
  --candidate-keyring candidate-keyring.json --corpus corpus.json \
  --sunsets sunsets.json --at-time 1798588800 --format html --output rotation.html
```

The simulator first verifies the entire baseline corpus using the native receipt,
checkpoint, quorum, air-gap, custody or graph verifier. Malformed or invalid
baseline evidence aborts with exit 2; it never becomes an unaffected item. Receipt
and quorum verification authenticates claims without re-reading subject bytes;
native air-gap verification replays bundled evidence and checks subject bindings.
An HMAC receipt does not establish an Ed25519 publisher lifecycle and is rejected.

`quorum_policy` uses the existing threshold, distinct-owner, required-role,
signer-metadata and revoked-cosigner policy. It is operator input; choose the same
policy used in production. The default is one signature, with no owner/role
requirement. Invalid signatures and unknown key IDs never contribute. Quorum
signatures have no independent signing timestamp; rotated keys retain historical
trust, and receive a fresh-attestation recommendation.

`sunsets.json` maps a full Keyring lookup ID to an unsigned 32-bit epoch. At
`at_time >= sunset`, that key stops contributing even with a pin. A future sunset
recommends re-attestation before it takes effect. No wall clock is consulted.

| Classification | Meaning |
| --- | --- |
| `unaffected` | Native candidate verification passes without affected signer lifecycle |
| `re_attestation_recommended` | A signer newly rotates or has a supplied sunset; report records candidate validity separately |
| `quorum_below_threshold` | Candidate loses required count, distinct-owner threshold or required roles |
| `invalidated_by_revocation` | Candidate verification fails because an authenticated signer is revoked |

Threshold loss takes precedence over revocation for quorum rows and air-gap
bundles containing DSSE quorums. Bundle rows include `embedded_quorums` with the
member paths, candidate signer/owner counts, missing roles and loss indicators.
Surviving quorum
endorsements remain valid if production policy allows a revoked surplus cosigner;
fresh attestation is still recommended. The report lists verified baseline key
IDs, revoked/sunset IDs, candidate validity and exact quorum counts. An artifact
can remain historically valid while re-attestation is recommended.

Reports are deterministic JSON, Markdown, SARIF 2.1.0 or escaped, script-free,
self-contained HTML with a restrictive CSP. `--fail-on-quorum-loss` exits 1 for
threshold/owner/role loss; without it a completed simulation exits 0 even if it
predicts invalid artifacts. Inspect `candidate_all_valid` to gate every kind of
evidence. Input/policy failures exit 2. Outputs may not overwrite inputs or keys.

## Python SDK

```python
from aegismark.release_graph import build_release_graph, verify_release_graph
from aegismark.trust_rotation_sim import simulate_rotation, rotation_exit_code

graph = build_release_graph(
    nodes,
    private_pem,
    graph_id="release-001",
    deliverables=["release"],
    timestamp=1798588800,
    keyring=baseline,
)
verdict = verify_release_graph(
    graph,
    keyring=baseline,
    expected_graph_id="release-001",
    expected_artifacts=expected_inventory,
    artifact_paths=local_artifacts,
)
simulation = simulate_rotation(
    baseline,
    candidate,
    corpus,
    at_time=1798588800,
    sunsets=sunset_policy,
)
exit_code = rotation_exit_code(simulation, fail_on_quorum_loss=True)
```

`signing_keys={node_id: private_pem}` optionally assigns independent node signers.
Both the aggregate signer and all node signers must satisfy verification trust.
JSON inputs use strict duplicate-key rejection, finite values, bounded size and
depth. Nonblank strings share the schema's `pattern: "\\S"` rule. Wire schemas
describe structure; signatures, canonical PEM/base64, sortedness, graph reachability
and lifecycle constraints remain runtime checks. SemVer comparisons must use
integer components: `(1, 10, 0) > (1, 9, 0)`.

## 中文说明

v1.10.0 新增多资产发布溯源 DAG 构建与验证，以及候选信任策略的密钥轮换影响模拟。
十份既有契约文件保持 SHA-256 与 LF 字节完全一致，README.md 与 README_CN.md 保持一致。

发布图用独立 Ed25519 签名绑定每个节点及整个发布清单。边同时绑定父节点的资产摘要和完整
签名节点摘要，验证循环、拓扑顺序、悬空引用、跨节点摘要替换、未声明的交付物和孤立节点。
图中可连接源码水印、数据集清单、流式模型权重、多模态资产、CycloneDX/SPDX SBOM、
M-of-N DSSE 见证、交接账本和离线包。节点类别仅说明签名者声明的证据类型，仍须使用原生
验证器验证各类证据。可通过外部 artifact-paths 映射按 1 MiB 分块重算大文件 SHA-256。

构建命令的 --output 始终保存可复用的签名 JSON；验证命令支持 JSON、Markdown、
SARIF 2.1.0 和无脚本离线 HTML。密钥撤销优先于显式公钥 pin，轮换时间使用左闭右开区间。
必须独立保留交付物清单及 graph_digest，才能发现有效图被替换、遗漏或回滚；签名时间并非
可信时间戳。节点及边有数量限制，输入 JSON 拒绝重复键、非有限数和过深嵌套。

轮换模拟先验证基线语料，再用候选 Keyring 重放验证，不修改任何输入。语料支持签名回执、
透明日志检查点、DSSE 门限、离线包、交接账本及发布图。基线损坏直接报输入错误，不能
归类为未受影响。候选策略不得删除历史密钥、重写身份或复活撤销密钥。sunsets 文件提供
密钥停止受信的时刻，--at-time 让结果确定且可在 CI 重放，不依赖系统时钟。

四类结果为 unaffected、re_attestation_recommended、quorum_below_threshold、
invalidated_by_revocation。门限、独立所有者或必需角色丢失优先于撤销分类；历史签名可仍然
有效但建议重新证明。--fail-on-quorum-loss 在门限丢失时返回 1，输入错误返回 2；未启用时
完成模拟返回 0，需同时检查 candidate_all_valid 才能对所有证据设置门禁。

CLI 语料和映射中的相对路径均以对应 JSON 文件所在目录解析。SDK 只读取调用方提供的路径。
报告对不可信文本进行转义，HTML 不含脚本、外部资源和可执行内容。本文的命令、清单、
分类表及 Python 示例同时适用于中文工作流；详见上文参数和边界说明。
