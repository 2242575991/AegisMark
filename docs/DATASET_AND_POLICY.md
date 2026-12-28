# AegisMark v1.3.0: datasets, policy gates and forensic diffs / 数据集、策略门禁与取证差异

## Dataset signatures / 数据集签名

```bash
aegismark keygen --private-key publisher.key --public-key publisher.pub
aegismark dataset sign --input corpus.jsonl --signing-key publisher.key --owner Research --timestamp 1800000000
aegismark dataset verify --input corpus.jsonl --public-key publisher.pub
# HMAC alternative / HMAC 方式
aegismark dataset sign --input training.csv --secret-file secret.txt
aegismark dataset verify --input training.csv --secret-file secret.txt
```

Supported formats are UTF-8 `.jsonl` (`.ndjson` alias), `.csv` and `.tsv`.
`--format` overrides extension detection. JSONL requires object records, rejects
duplicate keys and nonfinite numbers, and ignores blank record lines. CSV/TSV
requires a header with unique nonempty names and matching record widths. A UTF-8
BOM is accepted. No source artifact is changed by signing. The default atomic
sidecar is `<input>.aegismark.json`; `--output` chooses a separate path.

支持 UTF-8 JSONL、CSV 和 TSV。JSONL 每行必须为对象，拒绝重复字段与非有限数值；
CSV/TSV 必须有唯一非空列名，行宽须与表头一致。签名不会修改原文件，默认生成
`<input>.aegismark.json`，也可使用 `--output` 指定独立路径。

The signed summary contains `row_count`, `format`, `columns`,
`schema_fingerprint`, `whole_sha256`, `row_merkle_root`, owner and timestamp.
`row_digests` stores one 64-character content hash per canonical row. The digest
index is validated against the signed root before trusted localization. Ed25519
uses a full pinned public key or the existing keyring; an explicit pin and a
keyring must both permit the signer. Revoked/unknown keys fail; rotated keys
retain the historical trust warning. HMAC-SHA256 requires the original secret
and cannot satisfy enforced Ed25519 keyring trust.

签名覆盖行数、格式、列结构指纹、原始文件摘要、行 Merkle 根、发布者和时间。
每行保存一个摘要，定位前先验证索引与签名根的一致性。Ed25519 使用完整公钥固定或
信任库验证；同时指定两者时必须均通过。吊销/未知密钥失败，轮换密钥保留历史警告。

Canonicalization sorts JSON object keys recursively, preserves JSON types and
array order, and hashes decoded CSV/TSV string cells by column name. Whitespace
outside JSON values, JSON key ordering, CSV quoting, BOM and record LF/CRLF do
not affect canonical verification. Whitespace **inside cell values**, embedded
newlines, Unicode code points, numeric representation (`1` versus `1.0`), CSV
header order and row order remain significant. JSONL columns are the sorted
union of top-level names; CSV/TSV columns retain header order. The schema
fingerprint authenticates format and columns, not a JSON Schema type system.

JSON 对象键排序，保留值类型与数组顺序；CSV/TSV 按列名对解码后的字符串单元格求摘要。
值外空白、JSON 键顺序、CSV 引号形式、BOM、记录换行 LF/CRLF 可归一化；单元格内容、
值内换行、Unicode 码点、数值表示、CSV 表头顺序和行顺序仍然受保护。结构指纹绑定
格式与列名，不宣称实现完整 JSON Schema 类型校验。

`verification_passed` / `content_matches` describe canonical rows and schema;
`byte_matches` separately compares the original whole-file SHA-256. Formatting
normalization can therefore pass canonical verification while `byte_matches`
is false. Use `stream sign/verify` when exact serialized bytes are the policy.

`modified_rows` and `inserted_rows` use current zero-based row indices;
`deleted_rows` uses baseline indices. `reordered_rows` contains minimal relocated
row pairs `{from, to}`. Alignment is deterministic (SequenceMatcher with junk
heuristics disabled); substitutions pair unmatched rows within an edit block.
These are content-based edit diagnostics, not inferred database identities.
Identical duplicate rows and multiple simultaneous edits can have equivalent
alignments, so the original editing intent cannot always be distinguished.
Failed signatures/trust never authorize row diagnostics.

`modified_rows`、`inserted_rows` 为当前文件的零起始行索引；`deleted_rows` 为签名基线
索引；`reordered_rows` 为确定性的最小移动对 `{from,to}`。重复行与混合编辑可能存在
等价对齐，系统报告内容差异，不推断不可观察的编辑意图。签名或信任失败时不输出定位。

The row Merkle protocol uses `AegisMark/dataset-rows/v1\0` followed by distinct
`row\0`, `schema\0`, `leaf\0`, `node\0` and `empty\0` domains. A leaf binds its
unsigned 64-bit big-endian row index and canonical row digest. Adjacent nodes
are hashed left-to-right; an odd last node is promoted unchanged. Empty datasets
have the explicit empty root. Statement signatures use the existing separate
`AegisMark/statement/dataset/v1\0` context. These are distinct from frozen stream
and transparency-log protocols. JSON encoding is sorted, compact UTF-8 with
nonfinite values forbidden. Dataset operations currently materialize rows and
the digest index in RAM: O(serialized corpus + parsed rows + row count). For
bounded-memory opaque archives/model weights, use the existing streaming API.

## Sample-recoverable watermarks / 支持采样恢复的水印

```bash
aegismark dataset watermark --input corpus.jsonl --output marked.jsonl --columns text --signing-key publisher.key --owner Research --asset-id rag-2026 --density 1 --stealth
aegismark dataset detect --input sampled.jsonl --public-key publisher.pub
# Multiple top-level text columns / 多个顶层文本列
aegismark dataset watermark --input training.tsv --output marked.tsv --columns question answer --secret-file secret.txt --density 0.5
aegismark dataset detect --input marked.tsv --secret-file secret.txt
```

Selected fields must exist and be strings in every row. Nonselected values,
JSON value types and table headers are preserved; text in the selected cells
changes. Each selected row receives a complete signed marker in each selected
field. Visible mode uses `[aegismark:v1:BASE64URL]`; `--stealth` encodes bytes as
Unicode variation selectors inside invisible delimiters. Both remain valid
JSON/CSV/TSV strings. These markers can affect tokenization and storage size;
test downstream training/preprocessing before production use.

所选顶层字段须在每行存在且为字符串。保留其他值、JSON 类型与表头，所选文本值会追加
水印。每个选中行/字段都有完整签名标记；可见模式为 Base64URL 标记，隐形模式使用
Unicode 变体选择符与不可见分隔符，仍可正常解析。水印可能增加存储和分词开销，
训练前请验证下游预处理行为。

Each marker signs owner, asset ID, source row count/root, original row index,
row content hash, source columns, schema fingerprint, density, mode and timestamp
under `AegisMark/statement/dataset-watermark/v1\0`. Detection removes recognized
markers to check the original row hash, rejecting cell edits and marker copying
onto unrelated rows. No sidecar, source file, network or original row order is
needed. Heterogeneous JSONL row subsets may omit source-only columns. CSV/TSV
subsets retain the original header.

每个标记绑定发布者、资产、来源行数/根、原行号、原行摘要、列结构、密度、模式和时间。
检测时移除标记并核验原行内容，修改单元格或向无关行复制标记都会失败。恢复无需
边车、原文件、联网或原行顺序。异构 JSONL 子集可以缺少仅在其他来源行中出现的字段。

Density is a deterministic hash-based selection probability in `(0,1]`, not an
exact selected-row quota. Default `1` repeats provenance on every row: any
nonempty row subset, including a random 20% sample, remains recoverable if its
fields and markers survive. Sparse densities can miss all sampled rows and give
no universal survival guarantee. `confidence` is the fraction of current rows
whose signed, content-bound markers verify, not a statistical probability.
`verified_rows`, `unmarked_rows` and `recovered_row_indices` expose coverage.
`verification_passed` requires at least one verified marked row, no invalid
candidate markers and a single recovered provenance. It does not certify
unmarked rows, subset completeness or the full original Merkle tree. Mixed
provenances fail. Marker removal/sanitization can destroy recovery; no claim of
survival under arbitrary Unicode normalization is made. Use detached dataset
signatures to verify complete corpus integrity.

默认密度 `1` 在每行重复标记，因此保留字段与标记的任意非空行子集均可恢复，包括随机
20% 采样。稀疏密度按确定性散列选择，无法保证每个子集包含水印。`confidence` 是当前行
覆盖率，不是统计概率。检测不证明未标记行、子集完整性或整个原始 Merkle 树；清洗掉
Unicode 标记可能导致恢复失败。完整语料完整性应使用独立数据集签名。

## Policy as code / 策略即代码

Save a declarative JSON policy, for example / 例如保存以下 JSON 策略：

```json
{
  "schema_version": 1,
  "require_all_verified": true,
  "allowed_algorithms": ["Ed25519"],
  "allowed_modalities": ["pdf", "dataset", "stream"],
  "forbidden_key_ids": ["retired-signer"],
  "max_unsigned_count": 0,
  "max_tampered_count": 0,
  "require_keyring_trust": true
}
```

```bash
aegismark audit-dir assets --keyring trust.json --format json --output audit.json
aegismark policy check --policy release-policy.json --input audit.json --format sarif --output policy.sarif
aegismark policy check --policy release-policy.json --input corpus.jsonl.aegismark.json --keyring trust.json
aegismark policy check --policy release-policy.json --input model.intoto.json --public-key publisher.pub --format markdown
```

| Rule | Meaning / 含义 |
| --- | --- |
| `require_all_verified` | Every supported nonskipped artifact is verified; empty supported evidence fails / 所有受支持且未跳过的资产须通过，空证据失败 |
| `allowed_algorithms` | Each artifact has an explicitly allowed algorithm / 每个资产均有允许的算法 |
| `required_key_ids` | Every artifact signer belongs to this set; this is not a quorum / 每个签名者均属于此集合，不是多签阈值 |
| `forbidden_key_ids` | No artifact signer belongs to this set / 禁止集合内签名者 |
| `allowed_modalities` | Each artifact has an allowed modality / 每个资产的模态均在允许集合 |
| `max_unsigned_count` / `max_tampered_count` | Limits on counts recomputed from artifact rows / 从逐资产记录重新计算的数量上限 |
| `require_keyring_trust` | Trusted key plus `trusted-active` or `trusted-rotated`; a pin alone fails / 须有信任库状态，仅固定公钥不够 |
| `min_watermark_confidence` | Every evaluated artifact has finite coverage in `[threshold,1]`; missing confidence fails / 每个被评估资产均须有达标覆盖率，缺失即失败 |

Rules are optional but at least one is required; unknown/misspelled rules and
invalid types fail as input errors. Algorithms, signer IDs, modality and
confidence missing from evidence cannot satisfy a configured constraint.
`unsupported` and `skipped` audit rows are excluded from per-artifact rules,
matching directory-audit coverage semantics. Use audit excludes/collection rules
to control that inventory; this policy does not assert unsupported-file safety.

Audit snapshots are trusted caller-supplied observations: authenticate their
collection and distribution yourself. Summary counters are ignored and
recomputed. Dataset/stream sidecar indices and signatures are checked; a default
`<artifact>.aegismark.json` path verifies its local sibling artifact when present.
An unavailable artifact yields signature-only, **unverified** content evidence.
DSSE uses the existing pinned/keyring verifier and evaluates the signer's
endorsement, not the current bytes of every subject. `evidence_scope` records
these distinctions. Input is one snapshot/sidecar/DSSE envelope per check.

审计快照是调用方提供的观测，须独立保证采集与传输可信；策略重新统计逐资产数量。
默认边车路径会验证同目录原资产；资产缺失时只能验证摘要签名，内容状态为未验证。
DSSE 验证签发者背书，不重新读取所有 subject。`evidence_scope` 明确记录证据范围。
缺少所需字段不会默认为通过，未知规则或类型错误以输入错误退出。

Output contains `policy_passed`, sorted `violations` with `rule_id`, `severity`,
path and message, plus derived counts. Formats: JSON, escaped Markdown and valid
SARIF 2.1.0. Exit codes are 0 pass, 1 policy failure, 2 input/configuration/I/O
error. `--output` writes the selected representation and stdout prints it too.

输出包括通过状态、稳定排序的违规列表、规则 ID、严重性、路径和重新计算的计数。
支持 JSON、转义 Markdown 与 SARIF；退出码为 0 通过、1 策略失败、2 输入/配置/I/O 错误。

## Forensic snapshot diff / 审计快照取证差异

```bash
aegismark audit-diff baseline.json current.json --fail-on-regression --format markdown --output diff.md
```

Snapshots are matched by normalized relative POSIX paths; duplicate, absolute
and parent-traversal paths are rejected. Regressions: `newly_tampered`,
`newly_unsigned`, `trust_downgraded`, `signer_changed`, `removed_verified`.
Improvements: `newly_verified`. `added` and `removed` retain the full path lists.
New tampered/unsigned files count as regressions. Removal of a known signer is a
signer change; active/pinned to historical trust, or loss of key trust, is a trust
downgrade. Moving to another equally trusted known signer is still reported.
Categories may overlap, so `regression_count` counts classification events.
Renames appear as removal plus addition; file timestamps are not compared.
JSON and escaped Markdown are deterministic. Exit 1 requires both a regression
and `--fail-on-regression`; otherwise exit 0 (input errors remain 2).

按规范化相对路径匹配快照，拒绝重复、绝对或父目录路径。报告新篡改、新未签名、信任下降、
签名者变化、已验证资产移除，以及新增验证和资产增删。分类可重叠，计数按事件计算；
重命名表现为删除与新增。仅在存在回归且指定 `--fail-on-regression` 时退出 1。

## Python SDK / Python 接口

```python
from aegismark.dataset import (
    sign_dataset,
    verify_dataset,
    watermark_dataset,
    detect_dataset,
)
from aegismark.policy import check_policy
from aegismark.audit_diff import diff_audits

sign_dataset("corpus.jsonl", "secret", timestamp=1800000000)
assert verify_dataset("corpus.jsonl", "secret")["verification_passed"]
watermark_dataset("corpus.jsonl", "secret", output="marked.jsonl", columns=["text"])
assert detect_dataset("marked.jsonl", "secret")["verification_passed"]
gate = check_policy(
    {"require_all_verified": True}, "corpus.jsonl.aegismark.json", secret="secret"
)
changes = diff_audits("baseline.json", "current.json")
```

All v1.0.0, v1.1.0 and v1.2.0 CLI/API contracts, exit codes and signature domains
remain unchanged. See [the additive schema](schemas/v1.3-additions.json) and
[API stability](API_STABILITY.md). / 所有既有 v1.x 契约均保持兼容。
