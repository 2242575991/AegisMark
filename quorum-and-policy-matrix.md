# AegisMark 1.6.0 — Witness quorum & policy matrix / 见证人门限与策略矩阵

## English

`aegismark.quorum` appends independent Ed25519 endorsements to an existing
in-toto Statement v1 DSSE envelope. Every signature covers the exact same DSSE
PAE bytes: `payloadType` and the decoded `payload`. Cosigning preserves the
original payload string, signature entries and unknown envelope fields, and
returns a new object. No private key is embedded in the envelope or report.

Before appending, provide external public-key pins or a keyring covering **all**
prior signers. Cosigning rejects duplicate key IDs, invalid prior signatures,
revoked witnesses, revoked prior endorsements, malformed statements and payload
changes. It cannot repair an envelope whose earlier endorsements fail. Keep
private keys outside evidence and capsule input directories.

```bash
aegismark attest export-intoto --input model.bin.aegismark.json \
  --signing-key publisher.key --output publisher.intoto.json
aegismark attest cosign --input publisher.intoto.json \
  --signing-key reviewer.key --public-key publisher.pub --output reviewed.intoto.json
aegismark attest verify-quorum --input reviewed.intoto.json \
  --public-key publisher.pub --public-key reviewer.pub --threshold 2
aegismark attest verify-quorum --input reviewed.intoto.json \
  --keyring keyring.json --policy quorum-policy.json \
  --fail-on-revoked-cosigner --format sarif --output quorum.sarif
```

`verify-quorum` counts distinct keys whose actual Ed25519 signatures verify and
whose full public keys are trusted. Pins and keyring trust are combined; keyring
revocation overrides a matching explicit pin. A short key ID is only a lookup
hint and must match the verified full key. Repeating pins never increases the
count. Unknown and invalid signatures do not count. A malformed envelope fails
closed. The envelope allows 1–128 distinct signer IDs and at most 16 MiB of JSON.
Keys marked `rotated` retain the existing historical verification semantics.

By default a valid revoked endorsement is excluded from the count. With
`--fail-on-revoked-cosigner`, any valid signature by a revoked key rejects the
whole envelope, even if other signers satisfy the threshold. An invalid
signature with a forged revoked key ID cannot assert a revoked endorsement.

An operator-authenticated quorum policy can additionally require M known,
distinct owners and coverage of named roles:

```json
{
  "threshold": 2,
  "distinct_owners": true,
  "required_roles": ["build", "security-review"],
  "fail_on_revoked_cosigner": true,
  "signer_metadata": {
    "0123456789abcdef": {"owner": "Build team", "roles": ["build"]},
    "fedcba9876543210": {"owner": "Security team", "roles": ["security-review"]}
  }
}
```

Replace the illustrative IDs with the actual IDs of the trusted public keys.
Keyring owners take precedence; conflicting metadata owners reject the policy.
Pinned keys need operator metadata to satisfy the known-owner requirement.
Roles come exclusively from external operator policy, never envelope fields.
Roles are nonexclusive: one counted signer may cover several roles. The owner
gate requires at least M distinct owners across counted signers; it does not
require every signature in an M-of-N envelope to have a different owner.

Python SDK:

```python
from aegismark.quorum import cosign_intoto, verify_quorum

endorsed = cosign_intoto(envelope, reviewer_private, public_keys=[publisher_public])
verdict = verify_quorum(
    endorsed,
    threshold=2,
    public_keys=[publisher_public, reviewer_public],
    keyring="keyring.json",
    distinct_owners=True,
    required_roles=["build", "security-review"],
    signer_metadata=trusted_metadata,
    fail_on_revoked_cosigner=True,
)
```

`render_quorum_json`, `render_quorum_markdown` and `render_quorum_sarif` produce
deterministic reports. The verdict distinguishes signature validity, trust,
counted signers, owners, missing roles and revoked endorsements. Quorum endorses
the DSSE statement; **it does not reread subject artifacts** or establish a
certificate identity, SLSA level, online timestamp or transparency inclusion.

### Multi-environment readiness

`aegismark.policy_matrix.evaluate_policy_matrix` collects each named evidence
entry once and evaluates the same normalized observations against every named
profile. Profiles retain the existing `policy check` rules. All profiles and
names are validated before evidence collection. Profile/evidence order does not
affect output; no clocks or generated timestamps enter the verdict.

Create `profiles.json`:

```json
{
  "dev": {"max_tampered_count": 0},
  "staging": {"require_all_verified": true, "max_unsigned_count": 0},
  "airgap-prod": {
    "require_all_verified": true,
    "require_keyring_trust": true,
    "allowed_algorithms": ["Ed25519"]
  }
}
```

```bash
aegismark policy matrix --profiles profiles.json \
  --input audit=audit.json --input stream=model.bin \
  --input dataset=corpus.jsonl --input capsule=release.aegismark-capsule.zip \
  --keyring keyring.json --format html --output readiness.html
aegismark policy matrix --profile dev=dev.json --profile prod=prod.json \
  --input release=audit.json --format markdown --output readiness.md
```

Alternatively, `--evidence-manifest evidence.json` accepts a map of names to
local paths or audit objects. Relative paths resolve from the manifest directory.
Repeat `--input NAME=PATH` or `--profile NAME=POLICY.json`; duplicate names reject.
The SDK accepts `evaluate_policy_matrix(profiles, evidence, secret=None,
public_key=None, keyring=None)` with the final three parameters keyword-only.

Evidence may contain audit snapshots, individual inspectable artifacts, live
directories, canonical stream/dataset sidecars, v1.5 streaming JSONL indices,
DSSE envelopes and `.aegismark-capsule.zip` files. Canonically named sidecars are
discovered from artifact paths. An unavailable sibling artifact remains
`signed-summary-only; artifact unavailable` and cannot satisfy full verification.
Streaming JSONL indices use `.aegismark-dataset-stream.json`; legacy indices use
`.aegismark.json`. Use explicit sidecar paths to evaluate detached evidence.

Audit snapshots remain **caller-supplied observations**. Their authenticity and
collection are the caller's responsibility. Live artifacts use their existing
watermark/content verification scopes. Capsule verification checks its signed
inventory, members, embedded evidence and bundled policy; a rejected capsule
always contributes a failed evidence row. DSSE input retains endorsement-only
scope and does not imply subject-byte verification. The matrix does not add a
quorum rule to old policy profiles: verify the quorum separately when required.

Reports contain the exact policies, per-profile readiness, per-evidence status
counts and scopes, every cell's sorted violations and per-profile combined
results. Count limits also apply across the entire evidence set: two separate
entries with one unsigned artifact each exceed a combined limit of one, even
when both individual cells pass. Combined inventory paths use stable
`evidence-000/` namespaces in sorted evidence-name order. `release_ready` and
`matrix_passed` are true exactly when all cells and combined checks pass. A permissive
development profile may accept unsigned evidence. Choose explicit production
rules appropriate to the release; the tool does not invent additional rules.

`render_matrix_json`, `render_matrix_markdown`, `render_matrix_sarif` and
`render_matrix_html` export deterministic JSON, side-by-side Markdown, SARIF
2.1.0 and self-contained escaped HTML. Offline HTML includes a matrix, findings
and a raw JSON release bundle, with no scripts, CDN or network resources.
Names, metadata and paths are escaped; SARIF artifact URIs are encoded.

Limits: 1–64 profiles, 1–128 evidence entries; configuration/audit JSON at most
16 MiB per parsed object. Streaming JSONL digest indices use the existing
disk-backed reader. Matrix collection is once per entry, not an atomic snapshot
across different files: keep the evidence tree quiescent. Existing per-modality
resource limits still apply. Output paths cannot overwrite inputs, keys,
policies or implicit sidecars, or reside inside an evidence directory.

CLI exit codes: **0** for passing quorum/matrix or successful cosign, **1** for a
failed verification/compliance verdict, **2** for invalid command inputs or
cosigning preconditions. Invalid quorum policy files are input errors; malformed
envelopes are verification failures. JSON/Markdown/SARIF report failure verdicts
deterministically. Existing command behavior is unchanged.

## 中文

1.6.0 新增 `attest cosign`、`attest verify-quorum` 与 `policy matrix`，完整保留
六份 v1.0–v1.5 冻结契约。Python 接口与 Draft 2020-12 JSON Schema 见
[v1.6 增量契约](schemas/v1.6-additions.json)。

见证人对相同的 DSSE PAE 原始字节独立签署 Ed25519 签名；追加签名不会重序列化
payload，也不会改写既有签名或原对象。追加前必须通过外部公钥固定值或 keyring
验证全部既有签名；重复 key ID、无效签名、撤销签名与篡改载荷会被拒绝。

门限 M-of-N 仅统计通过密码验证且被外部信任的不同完整公钥。撤销优先于显式固定公钥，
撤销者永不计入门限。`--fail-on-revoked-cosigner` 进一步拒绝包含有效撤销者签名的
整个封装；伪造 key ID 搭配无效签名不能冒充撤销者背书。轮换旧公钥沿用历史验证语义。

`--distinct-owners` 要求至少 M 个已知不同所有者；keyring 所有者具有权威性，
冲突的 metadata 所有者会被拒绝。角色来自调用者可信策略，只由有效且被信任的签署者
覆盖，一个签署者可以覆盖多个角色。封装内自报身份与角色不能获得授权。请将示例策略中
的 key ID 替换成实际公钥 ID，并通过独立可信渠道分发 keyring 与策略。

策略矩阵对每个命名证据项仅收集和验证一次，再将相同快照应用于 dev、staging、
airgap-prod 等全部策略。支持审计 JSON、单个资产、实时目录、流式文件和数据集、
JSONL 流式索引、DSSE 与离线胶囊。可重复指定 `--input 名称=路径` 和
`--profile 名称=策略文件`，或使用上述 JSON 映射。manifest 内相对路径以 manifest
所在目录为基准。重复名称、空白名称与未知规则均被拒绝。

调用者提供的审计快照不自动获得密码认证；水印身份、文件内容、签名与信任范围分别保留。
DSSE 门限验证不读取 subject 资产；缺少原始数据的 sidecar 不满足完整验证要求；
胶囊验证失败或内置策略失败会保留为失败证据。矩阵不修改旧策略规则，需要门限时请另行
执行 `verify-quorum`。固定证据树，避免收集期间发生修改。

JSON、Markdown、SARIF 2.1.0 与 HTML 包含逐环境就绪结论、逐证据范围和全部违规项。
HTML 将名称、路径、消息与原始 JSON 全部转义，可完全离线打开，无脚本或外部 CDN。
全部指定单元格与合并证据检查通过时 `release_ready` 才为 true；计数上限同时作用于整个
发布集合，例如两个证据各含一个未签名文件，合计会超过上限 1。宽松开发策略可以允许未签名资产，
生产策略应显式要求完整验证、keyring 信任与允许的算法。输出不能覆盖输入、密钥、
策略或隐式 sidecar，不能写入证据目录。

退出码 0 表示成功或合规，1 表示验证或合规失败，2 表示输入错误或追加签名前提不满足。
门限上限 128；矩阵支持 1–64 个环境与 1–128 个证据项；普通 JSON 对象上限 16 MiB。
本功能不声明证书身份、SLSA 级别、在线时间戳或透明日志包含性。六份历史契约文件保持
逐字节不变，`README.md` 与 `README_CN.md` 保持逐字节一致。
