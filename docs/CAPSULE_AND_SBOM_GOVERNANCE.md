# AegisMark v1.4.0: offline capsules, SBOM governance and lineage

v1.4.0 adds air-gapped verification capsules, CycloneDX 1.5 / SPDX 2.3 component
drift, signed SBOM in-toto exports and deterministic lineage graphs. All v1.0–1.3
CLI options, SDK signatures, JSON fields and exit-code meanings remain available.
The four earlier contract documents are byte-identical; the complete 39 additive
callable signatures are frozen in [v1.4 additions](schemas/v1.4-additions.json).

## Offline capsules / 离线验证胶囊

Prepare a dedicated directory containing only releasable artifacts and their
receipts, stream/dataset sidecars, signed SBOMs, DSSE envelopes and optional
proof/checkpoint JSON files. Keep secrets and private keys outside it.

准备专用发布目录，放入资产、回执、流式或数据集 sidecar、已签名 SBOM、DSSE
封装以及可选的证明与检查点。私钥和秘密必须保存在该目录之外。

```console
aegismark keygen --private-key publisher.pem --public-key publisher.pub
aegismark stream sign --input assets/weights.bin --signing-key publisher.pem
aegismark capsule pack --input-dir assets --output release.aegismark-capsule.zip --signing-key publisher.pem --keyring keyring.json --policy policy.json
aegismark capsule verify --input release.aegismark-capsule.zip --public-key publisher.pub
aegismark capsule verify --input release.aegismark-capsule.zip --keyring keyring.json --format html --output offline-report.html
```

`--keyring` and `--policy` are optional. For HMAC-SHA256, use `--secret-file`
instead of `--signing-key`, and provide that same secret for verification. An
HMAC capsule can contain Ed25519 DSSE envelopes; supply the DSSE public key too.
The output archive must be outside the input directory and use the
`.aegismark-capsule.zip` suffix. `--timestamp` defaults to zero, making packing
reproducible; use an explicit unsigned 32-bit UNIX epoch when needed.

签名清单记录每个成员的相对路径、角色、字节数和 SHA-256。ZIP 元数据固定，成员
按路径排序；相同输入、密钥与时间戳产生相同字节。清单采用域分离 Ed25519 或
HMAC-SHA256 签名。校验过程完全离线，不查询服务、不执行资产中的代码。

The manifest is authenticated using an externally pinned public key, external
keyring or shared secret **before** trusting a bundled keyring. A bundled keyring
cannot bootstrap its own authority. Both external and bundled revocations apply;
an explicit public key does not override revocation. Snapshots describe the
policy at packaging time, so bring a current external keyring to enforce newer
revocations in an air-gapped environment.

必须先通过外部固定公钥、外部信任库或共享秘密验证清单，再使用胶囊内的信任库。
内置信任库不能自行建立信任，外部和内置撤销策略均需通过。外部公钥不能绕过
撤销。内置快照不提供打包之后的新撤销信息，应携带更新的外部 keyring。

The verifier rejects traversal, absolute/drive/UNC names, backslashes, Windows
device names, case aliases, file/directory collisions, symlinks, special files,
encrypted members, extra/missing members, digest changes and signature changes.
It never calls ZIP extraction APIs. Checked bytes are staged in a private
temporary directory for existing content verifiers and removed afterwards.
Limits are 4,096 members, 256 MiB per member and 512 MiB total uncompressed bytes.
Packing and archive validation materialize bytes; use existing streaming APIs
for larger model weights rather than treating capsules as an unbounded format.

遍历路径、绝对路径、盘符、UNC、反斜杠、Windows 设备名、大小写别名、文件与目录
冲突、链接、特殊文件、加密成员、额外/缺失成员及摘要或签名篡改均被拒绝。文件
内容先完成验证，再暂存于私有临时目录并调用既有验证器，完成后自动删除。限制
为 4,096 个成员、单文件 256 MiB、总解压字节数 512 MiB；胶囊不承诺有界内存。

Stream/dataset sidecars require their bundled artifact. Detached exact-byte
receipts require a member with the matching digest. Embedded document receipts
and DSSE envelopes retain their original verification scope. Raw unsigned
artifacts receive authenticated manifest-byte integrity, not a new watermark
claim. Inclusion proofs require a matching bundled checkpoint; consistency
proofs require both checkpoints. Signed checkpoints are checked against supplied
trust. Unsigned checkpoints only provide consistency under the signed manifest,
not independently authenticated transparency-log identity.

sidecar 必须对应胶囊内资产；精确字节回执必须能匹配胶囊成员摘要。文档回执和
DSSE 保留原有覆盖范围。未加水印的普通资产仅获得清单字节完整性。包含证明需
匹配内置检查点，一致性证明需同时提供两个检查点；有签名的检查点按外部信任
校验，无签名检查点不形成独立日志身份声明。

Bundled and externally supplied JSON policies both run over fresh verification
results. `require_all_verified` checks all evidence; rules such as
`allowed_algorithms` and `require_keyring_trust` require the corresponding signer
evidence and can reject raw members. Report formats are JSON, Markdown and
self-contained escaped HTML. Exit codes: 0 verified/policy passed, 1 failed
verification/policy, 2 command input or I/O error. Malformed archive content is a
verification failure (1).

## SBOM drift and in-toto / SBOM 差异与签名证明

```console
aegismark sbom diff baseline.cdx.json current.spdx.json --fail-on-drift
aegismark sbom diff baseline.cdx.json current.cdx.json --format markdown --output drift.md
aegismark sbom attest-intoto --input signed-sbom.json --signing-key publisher.pem --output sbom.intoto.json
aegismark attest verify-intoto --input sbom.intoto.json --public-key publisher.pub
```

Both supported SBOM standards normalize into sorted component records containing
`id`, `name`, `version`, `licenses` and algorithm-keyed `hashes`. Identity uses a
versionless package URL, or group/name when absent; files have a separate
identity prefix. Nested CycloneDX components and SPDX packages/files are
included. Ambiguous duplicate identities are rejected rather than merging
parallel versions. License strings/expressions are compared literally, with no
license inference or equivalence solver. Hash algorithms and hexadecimal case
are normalized. Formatting, component order, signatures and document metadata
are not component drift.

两种标准均归一化为按标识排序的组件记录。优先使用去版本的 purl，否则使用
group/name，文件单独区分；支持嵌套 CycloneDX 组件与 SPDX packages/files。
重复标识存在多版本歧义时直接报错。许可证按文本或表达式比较，不推断许可证
或求解语义等价；哈希算法名称及十六进制大小写统一。排版、顺序、文档元数据和
签名容器的变化不算组件差异。

The result has `added_components`, `removed_components`, `version_changes`,
`license_changes`, `hash_changes` and `has_drift`. By default drift is reported
with exit 0; `--fail-on-drift` returns 1 on drift. Invalid SBOM input returns 2.
`sbom attest-intoto` requires an already AegisMark-signed SBOM and verifies that
its canonical unattested JSON matches the signed document digest. HMAC source
attestations require `--secret-file`; the DSSE endorsement always uses Ed25519.
It uses in-toto Statement v1 and exact DSSE PAE bytes with the existing AegisMark
predicate. The subject digest covers canonical unattested SBOM JSON, not the
serialized signed file. This is not an assertion of a SLSA assurance level,
dependency completeness, Sigstore identity or license correctness.

输出新增、移除、版本、许可证和哈希五类差异，`--fail-on-drift` 可用于 CI。
in-toto 导出只接受已签名且文档摘要匹配的 SBOM，使用 Statement v1 和 Ed25519
DSSE PAE。来源 HMAC 需提供原秘密，主题摘要覆盖去除签名容器后的规范 JSON，
不覆盖文件排版；不声明 SLSA 等级、依赖完整性、Sigstore 身份或许可证正确性。

## Lineage / 可验证溯源关系图

```console
aegismark graph export --input audit.json --format mermaid --output lineage.mmd
aegismark graph export --input weights.bin.aegismark.json --public-key publisher.pub --format dot
aegismark graph export --input release.aegismark-capsule.zip --public-key publisher.pub --format json
```

Graphs use stable SHA-256 node IDs and sorted nodes/edges. They connect artifacts,
receipts, signer keys, available transparency checkpoints and policy verdicts.
Graphviz DOT and Mermaid labels are escaped; there are no external renderer
dependencies. Rendering does not contact a service. Capsules are verified before
graphing; receipt and DSSE sources require signature trust. Audit snapshots remain
caller-supplied observations, explicitly labeled in `evidence_scope`. A graph is
an evidence map and does not create missing proof or independently re-read the
artifact content for a detached receipt. Loaders bound JSON inputs to 16 MiB.

图节点采用稳定 SHA-256 标识并确定性排序，连接资产、回执、签名密钥、已有检查点
与策略结论。Mermaid 和 DOT 严格转义标签，无额外依赖。胶囊来源先完成验证；
回执和 DSSE 来源要求签名信任。审计 JSON 仍是调用方提供的观察结果，通过
`evidence_scope` 明确标注；关系图不会补造证明，也不会重新读取独立回执的资产。

## Python / SDK

```python
from aegismark.capsule import pack_capsule, verify_capsule
from aegismark.graph import build_lineage_graph, render_lineage_graph
from aegismark.sbom import diff_sboms, attest_intoto

pack_capsule("assets", "release.aegismark-capsule.zip", signing_key=private_pem)
result = verify_capsule("release.aegismark-capsule.zip", public_key=public_pem)
graph = build_lineage_graph("release.aegismark-capsule.zip", public_key=public_pem)
mermaid = render_lineage_graph(graph, "mermaid")
drift = diff_sboms("baseline.json", "current.json")
envelope = attest_intoto("signed-sbom.json", private_pem)
```

Release workflows bind checkout and asset naming to the same release ref, verify
tag/source/metadata agreement, then smoke the isolated wheel before checksums
and uploads. CI also smokes the wheel. Earlier signatures and four frozen schema
documents are checked alongside the v1.4 scalar/whitespace schema parity tests.

发布流程以同一 ref 完成检出与资产命名，先核对 tag、源码及元数据版本，再执行
隔离 wheel 冒烟测试，最后生成摘要与上传资产；CI 同样验证 wheel。
