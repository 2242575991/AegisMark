# Selective disclosure & reproducibility / 选择性披露与跨环境复现

AegisMark v1.7.0 adds `redact-proof create/verify/cosign` and `repro-check`.
All seven v1.0–v1.6 contracts remain byte-identical; these interfaces are additive.
The [v1.7 contract](schemas/v1.7-additions.json) freezes inherited parameter
signatures, new typed signatures, wire schemas and earlier contract SHA-256s.

## Commit selected claims / 对结构化声明进行选择性披露

An issuer can publish selected provenance fields while withholding internal
paths, customer rows and proprietary metadata. A proof contains independent
salted commitments to every terminal claim, indexed inclusion paths, a signed
root and only the selected claim values. Redacted paths, values and salts are
absent. Leaf count, disclosed structure, opaque salt commitments and claim
digests remain public; the proof does not conceal these facts or the issuer.

发布者可以仅公开所有者、公开版本等字段，隐藏内部路径、客户数据与模型私有元数据。
每个终端声明均使用独立随机盐承诺，并提供从叶到根的索引包含证明。
未披露叶不包含原路径、原值或盐；叶数量、披露部分的结构、盐承诺及不透明摘要仍然公开。
重新创建证明会生成新盐和新根，不适合通过根相等判断两个原始文档是否相同。

```bash
aegismark keygen --private-key issuer.pem --public-key issuer.pub
aegismark redact-proof create --input audit.json --signing-key issuer.pem \
  --disclose /schema_version --disclose files.0.owner --output public-proof.json
aegismark redact-proof verify --input public-proof.json --public-key issuer.pub \
  --required-path /schema_version
aegismark redact-proof cosign --input public-proof.json --signing-key reviewer.pem \
  --public-key issuer.pub --output reviewed-proof.json
aegismark redact-proof verify --input reviewed-proof.json --keyring keyring.json \
  --threshold 2 --required-path /schema_version
```

Use actual paths from your input; the example audit must contain `files[0].owner`.
Creation accepts JSON objects/arrays (including audit receipts and signed
CycloneDX/SPDX SBOMs), `.jsonl`/`.ndjson` datasets, in-toto DSSE or quorum
envelopes, and `.aegismark-capsule.zip` capsules. JSONL paths are `/0/field`,
`/1/field`, etc. DSSE input becomes `/envelope/...` plus decoded
`/statement/...`. Capsule paths address `/manifest/...` and `/members/...`;
member names use RFC 6901 escaping, e.g. `model/receipt.json` becomes
`model~1receipt.json`. Binary capsule members contribute SHA-256/size claims.

创建时支持 JSON 回执、SBOM、JSONL 清单、DSSE/门限信封与离线胶囊。DSSE 声明解码后
位于 `/statement`，原信封位于 `/envelope`；胶囊清单位于 `/manifest`，成员位于
`/members`，二进制成员以摘要和字节数表示。输入声明不会因创建证明而自动得到原始真实性验证。

Selectors use canonical RFC 6901 pointers or dot paths. A container selection
discloses all terminal descendants. Empty containers are terminal claims.
The empty pointer `--disclose ''` selects the whole document; omitting
`--disclose` hides every claim. Use explicit pointers for literal dotted keys.
Duplicate/overlapping selectors, malformed escapes, ambiguous dot paths and
noncanonical array indexes reject. Required verification paths are exact
terminal JSON Pointers. A holder may remove disclosures without changing the
signed root; recipients must set required paths and signer thresholds themselves.

选择容器会披露全部终端后代；空数组与空对象作为终端。省略 `--disclose` 隐藏所有声明，
空指针选择全文。带点的字面键必须使用 JSON Pointer。重复、父子重叠和有歧义的选择器会拒绝。
接收者应自行指定必需披露字段与门限；持有者可继续删去披露内容，根签名仍然有效。

## Wire construction and trust / 承诺编码与信任边界

Let `D = UTF8("aegismark/redacted-proof/v1") || 0x00`, `H = SHA-256`,
and `J` be compact sorted-key UTF-8 JSON without nonfinite numbers. Terminal
claims are sorted lexicographically by canonical JSON Pointer. For each claim,
generate a fresh 32-byte CSPRNG salt `s` and compute:

```text
salt_hash  = H(s)
claim_hash = H(0x02 || D || s || J({"path": pointer, "value": value}))
leaf       = H(0x00 || D || salt_hash || claim_hash)
node       = H(0x01 || D || left || right)
signature  = Ed25519.Sign(private_key, 0x03 || D || J(commitment))
```

Concatenated hashes are raw 32-byte digests, not hexadecimal text. Odd nodes
are promoted unchanged. The commitment binds version, domain, algorithm,
root, leaf count, input kind and evidence scope. Every leaf carries its index,
salt/claim/leaf digests, exact inclusion proof and either a disclosure or null.
Binding the public salt hash into the outer leaf makes salt reuse detectable
even among hidden leaves. Verification recomputes the complete root and all
indexed inclusion paths, rejects duplicate disclosed paths and repeated salts,
and verifies each disclosed value against its claim digest.

所有哈希拼接使用原始 32 字节摘要；奇数层最后节点直接上提。根签名同时绑定版本、算法、
域、叶数量、输入类型和证据范围。公开盐摘要也被绑定在叶中，因此隐藏叶的盐重用可被检测。
验证器重算整棵树与每个索引证明，并校验披露字段、路径、盐及重复约束。
对隐藏路径的语义正确性依赖发布者；本协议不是零知识证明或原始数据真实性证明。

Trust comes only from external `--public-key` pins or `--keyring`. Embedded
keys in source provenance never authenticate the new issuer. Key IDs follow
the existing `Keyring` canonical-SPKI-PEM SHA-256 prefix convention. Every
included signature must be valid and trusted; revoked keys fail even when
explicitly pinned. Historically rotated keys retain keyring trust. Cosigning
checks every prior endorsement, preserves the commitment/leaves/prior
signatures, and appends an independent Ed25519 endorsement over the same root.
Keep signing keys outside any source capsule. Retain accepted roots externally
when rollback resistance is needed.

信任仅来自外部分发的完整公钥或 Keyring。撤销优先于显式公钥固定，历史轮换密钥沿用原有
信任规则。所有附带签名都必须有效且受信任；见证人追加签名前先验证全部已有签名，并完整
保留原承诺、叶与签名。需要回滚防护时，接收者应在外部保存已接受的根。

```python
from aegismark.redacted_proof import create_redacted_proof, verify_redacted_proof

proof = create_redacted_proof(
    {"owner": "Publisher", "internal_path": "/private/build/model.bin"},
    private_pem,
    disclose=["/owner"],
)
verdict = verify_redacted_proof(
    proof, public_keys=[public_pem], required_paths=["/owner"]
)
assert verdict["verification_passed"]
assert verdict["disclosed_claims"] == {"/owner": "Publisher"}
```

`private_pem` and `public_pem` above are caller-supplied Ed25519 PEM bytes.
The result exposes authenticated claims only after every check succeeds.
Failure reports contain a reason and no authenticated claims.

## Compare environments / 跨环境等价性检查

`repro-check` compares two binary artifacts, JSON receipts/SBOMs, JSONL files,
wheels, ZIP capsules or TAR/tar.gz archives. It records source byte hashes,
sorted JSON-Pointer differences, exact difference counts and the applied policy.
JSON whitespace/key ordering and archive member order/compression bitstreams
are representation details. Array order, member names, payload bytes,
mode/owner/extra metadata, watermark error evidence, digest/signature fields
and schema/type changes remain significant. Equivalent means equal observed
content under the recorded policy; it does not independently verify signatures,
measure watermark BER or establish trustworthy collection of supplied audits.

`repro-check` 对比二进制产物、JSON/SBOM/审计回执、JSONL、wheel、ZIP 胶囊和 TAR。
默认严格比较声明值与档案成员元数据；JSON 排版、对象键顺序、档案成员排列及压缩编码差异
属于表示细节。数组顺序、成员名、载荷、权限/所有者/额外头、水印误码证据、摘要、签名与
模式/类型漂移都保留。等价只描述已收集证据；同样无效的签名也可能等价，真实性需另行验证。

```bash
aegismark repro-check --left linux-audit.json --right windows-audit.json
aegismark repro-check --left linux-audit.json --right windows-audit.json \
  --policy repro-policy.json --format html --output comparison.html
aegismark repro-check --left linux.whl --right windows.whl \
  --format sarif --output comparison.sarif
```

Example `repro-policy.json` (use only field paths you explicitly permit):

```json
{
  "volatile_timestamps": ["/metadata/generated_utc"],
  "volatile_paths": ["/metadata/build_path"],
  "archive_timestamps": false
}
```

Timestamp pointers must select allowlisted fields such as `timestamp`,
`created_at`, `generated_utc` or `creationDate`. Values must be nonnegative
finite epochs or timezone-qualified ISO timestamps. Host-path pointers must
select fields such as `path`, `build_path` or `working_directory` and hold
absolute POSIX/Windows paths. Every selected field must exist on both sides.
Types remain compared after normalization. Protected ancestors/field names
(payload/content/data, watermark, signatures, schema, hashes/digests, subjects
and key identity) cannot be normalized. Duplicate/overlapping paths and unknown
policy fields reject. No wildcard or general-purpose ignore rule exists.

时间戳与路径仅在显式策略指定后归一化，字段必须在两侧存在，类型差异仍然报告。
时间戳要求非负 epoch 或带时区的 ISO 格式；主机路径必须为绝对路径。
载荷、内容、水印、签名、模式、摘要、主体与密钥标识的字段或祖先禁止归一化。
未知策略键、重复/重叠指针和非法字段值会报输入错误。

For archives, set `{"archive_timestamps": true}` explicitly to normalize
standard ZIP/TAR member mtimes, TAR PAX mtime/atime/ctime and gzip header mtime.
Other archive metadata stays strict, including gzip OS bytes, optional gzip
filename/extra/comment headers, ZIP prefixes/trailers and local/central extra
headers. Gzip header checksums are validated rather than compared as independent
claims. JSON members inside archives remain exact payload bytes; changing
a signed receipt timestamp or signature inside a capsule therefore remains
payload drift. Concatenated/trailing compressed streams reject; gzip, bzip2 and
xz expansion is bounded before TAR parsing.

档案策略只归一化标准成员时间戳、PAX 时间字段和 gzip 头时间戳。其他头部继续严格比较。
胶囊内部 JSON 成员按原始字节比较，因此修改回执时间戳或签名仍然产生载荷漂移。
可选 gzip 文件名、额外头与注释被严格保留；压缩流校验和无效、拼接或尾随数据会被拒绝。
gzip/bzip2/xz 展开在 TAR 解析前限制大小。所有档案均在内存检查，不向文件系统解包。

## Reports, limits and exits / 报告、资源边界与退出码

JSON, Markdown, SARIF 2.1.0 and HTML renderers are deterministic. SARIF uses
logical JSON-Pointer locations and stable `repro.*_drift` rules. HTML is a
self-contained, script-free escaped document with restrictive CSP and no
network assets. Markdown escapes user content. Reports keep at most 4096
difference rows while recording the exact total and a truncation flag.

JSON/成员上限 16 MiB，档案压缩大小及解压成员总量上限 64 MiB，最多 4096 个叶/档案成员，
JSON 嵌套最多 64 层，签名最多 128 个。通用二进制采用分块哈希，不受该 JSON 大小上限限制。
拒绝重复 JSON 键、非有限数、歧义/穿越路径、链接、特殊成员与加密 ZIP。
报告最多保留 4096 条差异，但保留精确总数。HTML 无外部资源且转义全部用户内容。

CLI exits: **0** success/equivalent; **1** proof verification failure or observed
drift; **2** malformed creation input, invalid comparison policy/input, I/O or
usage errors. Proof verification returns a failed verdict for malformed proofs.
Output paths cannot alias input artifacts, policies or key files. v1.7 changes
no earlier command defaults, wire semantics or public callable parameters.
