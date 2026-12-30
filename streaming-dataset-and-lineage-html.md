# Streaming JSONL & offline explorers / 流式语料与离线交互浏览

AegisMark 1.5.0 adds bounded-memory JSONL provenance/profiling, interactive
lineage HTML and read-only capsule inventories. All five v1.0–v1.4 contracts
remain unchanged. Audit P3 concerned the older `dataset sign/verify` APIs, which
still materialize rows for edit/move alignment and CSV/TSV support. Use the new
commands for large JSONL corpora.

1.5.0 新增有界内存 JSONL 工作流、确定性语料画像、交互式 HTML 溯源图和只读胶囊清单。
审计 P3 的大语料内存问题由新增流式路径解决；旧 `dataset sign/verify` 继续提供
JSONL/CSV/TSV 原有语义和编辑/移动对齐，既有调用方式不变。

## CLI / 命令行

~~~bash
aegismark dataset stream-sign --input corpus.jsonl --signing-key publisher.key --owner publisher --timestamp 0
aegismark dataset stream-verify --input corpus.jsonl --keyring keyring.json --max-reported-rows 128
aegismark dataset profile --input corpus.jsonl --format json --output profile.json
aegismark dataset profile --input corpus.jsonl --format markdown --output profile.md
aegismark graph export --input corpus.jsonl.aegismark-dataset-stream.json --public-key publisher.pub --format html --output lineage.html
aegismark capsule inspect --input release.aegismark-capsule.zip --format html --output inventory.html
aegismark capsule inspect --input release.aegismark-capsule.zip --public-key publisher.pub --format json
~~~

HMAC-SHA256 accepts `--secret-file secret.txt` or `--secret`. Ed25519 verification
accepts `--public-key`, `--keyring`, or both; both supplied policies must accept
the signer. Embedded public keys and bundled keyrings never bootstrap trust.
Keep signing keys and shared secrets outside capsule input directories.

HMAC 使用 `--secret-file`，Ed25519 使用 `--signing-key`；验证支持可信公钥或信任库，
二者同时提供时必须同时通过。内嵌公钥及胶囊内信任库不能自行建立外部信任。

The default sidecar suffix is `.aegismark-dataset-stream.json`. `--output`
selects another signing destination; `--sidecar` / `--receipt` selects the
verification index. Outputs cannot overwrite input or key files. Sign/profile
success returns 0; verification failure returns 1; input/configuration errors
raised by sign/profile return 2. Capsule inspection returns 0 for structurally
valid no-key inventory, 0 for authenticated inventory with supplied trust, and
1 for failed structure/trust/integrity.

无密钥时，清单结构有效可返回 0，但报告明确标记 **unverified**，该退出码不表示
已认证。提供密钥后退出码 0 表示签名信任及全部成员字节验证通过。

## Canonical rows and resource bounds / 规范化与资源边界

Each nonblank physical line is one UTF-8 JSON object. First-line UTF-8 BOM,
CRLF, JSON whitespace and object key order are normalized. String contents,
array order, number representations after Python JSON parsing, and row order
are preserved. Duplicate keys, nonfinite numbers, invalid UTF-8, non-object
records and excessive nesting fail closed. Multiline pretty-printed objects
are not JSONL records. Empty/blank-only corpora have zero rows and an empty root.

每个非空物理行必须是 UTF-8 JSON 对象。首行 BOM、CRLF、JSON 空白和对象键顺序不会
改变行摘要；字符串内容、数组顺序及记录顺序受保护。重复键、非有限数、非法编码、
非对象记录、过深嵌套和跨行缩进对象会被拒绝。

`--max-line-bytes` defaults to 1 MiB (range 1 byte–64 MiB), including terminators
and BOM, and applies to blank lines too. Verification enforces the caller's
bound independently of the signed producer bound. Explicitly increase it when
a legitimate row exceeds 1 MiB. The signer reads the corpus once, writes
65-byte ASCII digest records to temporary disk, checks a stable file snapshot,
and atomically publishes the sidecar. Verification parses the sidecar array
item by item to disk before authenticating and scanning the corpus once.

行长限制包括换行符和 BOM，空行同样受限。验证使用调用者自己的限制，避免由未可信
生产者配置任意放大内存。签名、画像均只读语料一次；验证先逐项解析磁盘 sidecar，
检查摘要索引一致性与外部信任后再只读一次语料。文件不稳定时拒绝发布，使用临时文件
加原子替换，失败不会留下部分 sidecar。

The Merkle domain is `AegisMark/dataset-stream/v1\0`. Row digests hash domain ||
`row\0` || sorted compact UTF-8 JSON. Leaves hash domain || `leaf\0` || unsigned
8-byte big-endian zero-based row index || row digest. Parents hash domain ||
`node\0` || left || right; odd unpaired nodes are promoted. The empty root hashes
domain || `empty\0`. A logarithmic frontier computes the root without retaining
leaves. The `dataset-stream` signature context is separate from older protocols.

Merkle 叶包含行索引与摘要，父节点和空树有独立域标识，奇数尾节点晋升。仅保留对数
大小的前沿，不把所有叶节点放进内存。新签名上下文与既有协议分离。

Schema variants are sorted unique top-level field keysets with exact row counts,
without type inference. Their fingerprint covers keysets; the signed statement
also binds counts. At most 128 variants and 32 KiB of canonical schema metadata
are accepted; exceeding either bound fails explicitly. Signature metadata is
at most 64 KiB. SQLite stores schema counts and canonical digest duplicate counts
on disk using a fixed 2 MiB page cache and file-backed temporary sorting. Disk
usage grows with corpus size; provide enough temporary storage. Python RAM is
bounded by the line/schema budgets, SQLite cache, frontier and diagnostic cap,
not corpus row count. Parsed-row object overhead can exceed raw line bytes.

字段模式是顶层键集合而非类型推断，精确记录各模式行数。最多 128 种模式、32 KiB
规范化模式元数据、64 KiB 签名元数据，超出会明确报错。SQLite 使用固定 2 MiB 页缓存，
精确去重与模式计数均落盘。临时磁盘占用随语料增长，内存由单行、元数据、页缓存、
前沿和诊断上限决定，不随总行数增长。

## Diagnostics and profiles / 定位与画像

`tampered_rows`, `missing_rows` and `added_rows` are zero-based **positions**.
`--max-reported-rows` defaults to 1024 (range 1–100000), shared across all three
lists. Exact per-category counts and `mismatched_row_count` continue after
`localization_truncated` becomes true. Tail truncation and append localize
directly; middle insertion/deletion shifts later positions. This workflow does
not perform edit-distance or move alignment.

诊断列表共用上限，截断后仍精确计算各类与总不匹配数量。索引从 0 开始，为位置对比；
中部插入/删除会使后续位置移位，不宣称推断最短编辑脚本或移动关系。

`content_matches` and `verification_passed` concern canonical rows, order and
schema. `byte_matches` separately compares the serialized file hash: whitespace/
key-order edits may pass canonical verification and fail byte equality. Row
diagnostics appear only after authenticating the expected index.

Profile line-byte total/max/mean count **physical lines**, including blanks,
terminators and BOM; empty files have mean 0. `duplicate_row_count` is row_count
minus unique canonical SHA-256 digests; `duplicate_row_rate` divides that by
row_count (0 for empty corpora). This is exact disk-backed digest counting,
not a probabilistic cardinality estimate. Visible/stealth marker and
rows-with-marker counts recurse through string values in nested objects/arrays.
They measure syntax presence without authenticating payloads. Profiles have
no timestamp/path dependence and are deterministic for fixed bytes.

画像行字节统计包含所有物理行；重复率等于重复行数/记录数，使用磁盘精确摘要计数，
不使用近似估算。嵌套字符串中的可见/隐形水印标记只统计存在性，不验证签名。
规范化内容相同和文件字节相同是两个独立结论。

## Offline HTML and capsule scope / 离线浏览与证据范围

`graph export --format html` preserves JSON/Mermaid/DOT and adds a deterministic
five-layer SVG for artifacts, receipts, signer keys, checkpoints and policy
verdicts. Click/keyboard-select a node, search labels/details, filter by kind,
or inspect raw JSON. All dynamic labels, attributes, details and raw JSON are
HTML-escaped. The fixed script is CSP hash-bound. No external scripts, fonts,
CDNs or network requests are used. Empty graphs are valid. Rendering does not
upgrade audit snapshots into independently verified evidence: the scope banner
carries the source's original scope.

HTML 支持点击/键盘选择、文本及类型筛选、详情与原始 JSON 查看。动态文本和属性均
转义，固定脚本由 CSP 哈希绑定，完全离线。导出不升级证据，横幅保留来源证据范围。

`capsule inspect` reads the ZIP central directory and bounded manifest without
extracting to disk. It rejects ZIP-slip, absolute/device paths, special/encrypted
members, case/file-directory collisions, duplicates, inventory mismatches and
the existing 256 MiB/member, 512 MiB/total and 4096-member bounds. No-key
inspection does not read payload members or validate their CRC/digests, and
signature status is **unverified**, even with an embedded public key. With
external trust, it verifies the signed manifest, streams every member digest/CRC
and applies bundled signer restrictions. `signature_valid`, `key_trusted`,
`members_valid` and `verification_passed` remain separate.

只读中央目录和受限 manifest，任何模式均不提取到磁盘。无密钥时不读取成员内容，
不检查其 CRC/摘要，签名标记 unverified；提供外部信任后逐个流式检查成员摘要。
执行 ZIP 路径、冲突、重复、大小和数量边界，内置策略只能进一步收紧信任。

Authenticated inspection covers **manifest and member bytes**. It does not
independently verify embedded receipt, watermark, transparency-proof or policy
semantics. Use `capsule verify` for deeper checks; that existing command may
privately stage authenticated bytes for legacy file-based verifiers. Inspection
HTML provides searchable role cards, trust status and a raw JSON inspector.

已认证清单的范围是 manifest 与成员字节；回执、水印、透明证明及合规策略的独立语义
检查仍使用 `capsule verify`，该旧命令可能在认证后为文件验证器暂存数据。

## Python SDK / Python 接口

~~~python
from aegismark.dataset_stream import (
    stream_sign_jsonl,
    stream_verify_jsonl,
    profile_jsonl_corpus,
    read_stream_dataset_provenance,
    render_corpus_profile,
)
from aegismark.graph import build_lineage_graph, render_lineage_html
from aegismark.capsule import inspect_capsule_metadata, render_capsule_inspection

signed = stream_sign_jsonl("corpus.jsonl", secret="example-only", timestamp=0)
verified = stream_verify_jsonl(
    "corpus.jsonl", secret="example-only", max_reported_rows=128
)
profile = profile_jsonl_corpus("corpus.jsonl")
markdown = render_corpus_profile(profile, "markdown")
envelope = read_stream_dataset_provenance(signed["output"])  # structure, not trust
graph = build_lineage_graph(signed["output"], secret="example-only")
lineage_html = render_lineage_html(graph)
inventory = inspect_capsule_metadata("release.aegismark-capsule.zip")
inventory_html = render_capsule_inspection(inventory, "html")
~~~

All new public signatures, five earlier contract hashes and Draft 2020-12 output
schemas are frozen in [v1.5 additions](schemas/v1.5-additions.json). Nonblank
strings use `pattern: "\\S"` and have runtime/schema parity tests. Isolated wheel
smoke covers both signature algorithms, profiles, HTML, unverified/authenticated
inventory and tamper rejection.

新增签名、旧契约哈希及输出 Schema 均记录于 v1.5 冻结文件；非空白字符串规则与运行时
验证保持测试一致。隔离 wheel 门禁覆盖两种签名、画像、HTML、两种清单状态与篡改拒绝。
