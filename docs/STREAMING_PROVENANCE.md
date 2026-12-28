# Streaming provenance and in-toto / DSSE — v1.2.0

Sign large `.safetensors`, `.gguf`, `.onnx`, `.bin`, dataset archives or any
regular file without loading the artifact into RAM. The detached sidecar leaves
the artifact bytes intact. All existing v1.0 and v1.1 interfaces remain available.

## CLI quick start

```bash
aegismark keygen --private-key publisher.key --public-key publisher.pub
aegismark stream sign --input model.safetensors --signing-key publisher.key --owner Publisher
aegismark stream verify --input model.safetensors --public-key publisher.pub
aegismark stream sign --input dataset.tar.gz --secret-file secret.txt --chunk-size 1048576
aegismark stream verify --input dataset.tar.gz --secret-file secret.txt
aegismark attest export-intoto --input model.safetensors.aegismark.json --signing-key publisher.key --output model.intoto.json
aegismark attest verify-intoto --input model.intoto.json --public-key publisher.pub
aegismark audit-dir assets --format html --output executive-audit.html
```

Prefer `--secret-file` or `AEGISMARK_SECRET` to command-line secrets. Ed25519
signing uses `--signing-key`; DSSE always requires an Ed25519 signing key.
When exporting an HMAC receipt, also provide its secret to authenticate the
source before endorsing it. Secrets and private keys are never included in output.

The default stream sidecar is `<input>.aegismark.json`; `stream sign --output`
and `stream verify --sidecar` override it (`--receipt` is a verification alias).
Signing defaults to 1 MiB chunks. `--chunk-size` accepts 1 through 67,108,864
bytes. Verification uses the authenticated chunk size unless explicitly supplied;
an explicit mismatch fails. Fix `--timestamp` for reproducible signatures.
Verification returns 0 on success, 1 on rejected evidence; CLI input errors use 2.

`--keyring trust.json` can replace `--public-key` on both verification commands.
Active and historically rotated full keys are accepted; unknown and revoked
keys fail. Supplying a public pin together with a keyring enforces both. HMAC
provenance cannot satisfy an Ed25519 keyring. Authenticate policy distribution
independently; key IDs and embedded public keys do not establish publisher identity.

## Stream protocol and resource bounds

The JSON sidecar has two fields: `provenance` (the existing structured signature
envelope) and `chunk_digests` (ordered lowercase SHA-256 hex digests). Its signed
statement contains `schema_version`, `kind: "stream"`, `file_name`, `owner`,
`timestamp`, `hash_algorithm: "sha256"`, `merkle_algorithm: "aegismark-chunks-v1"`,
`chunk_count`, `chunk_size`, `file_size`, `whole_sha256` and `chunk_merkle_root`.
The `stream` statement signing domain supports Ed25519 and HMAC-SHA256 using
the established `cryptography` and Python standard-library implementations.

Define `D = b"AegisMark/chunks/v1\0"`, `H = SHA-256` and `u64` as unsigned
eight-byte big-endian encoding. For chunk bytes `C[i]`, leaves and nodes are:

```text
leaf[i] = H(D || b"leaf\0" || u64(i) || u64(len(C[i])) || H(C[i]))
node(L,R) = H(D || b"node\0" || L || R)
empty_root = H(D || b"empty\0")
```

For more than one leaf, split at the largest power of two strictly below the
leaf count and recursively combine left/right roots. Odd leaves are not
duplicated. The chunk index, actual last-chunk length and empty-tree case are
therefore unambiguous. Empty files have zero chunks and SHA-256 of empty bytes.
The verifier authenticates the complete index against the signed root before
using it to diagnose artifact corruption. Corrupted index metadata cannot
produce trusted accusations about an artifact's chunks.

File reads never exceed the configured chunk size. The digest index is spooled
to a temporary file and emitted or parsed incrementally. RAM is independent of
artifact size: one chunk, a frontier of at most 64 hashes, bounded 64 KiB JSON
metadata, and bounded diagnostics. The sidecar uses about 68 bytes per chunk
plus the small envelope; temporary disk space scales with chunk count. With
1 MiB chunks a 1 TiB artifact needs approximately 68 MiB of digest metadata.
Large sidecars remain valid JSON; whitespace and top-level field order may vary.
Individual metadata values are bounded; duplicate keys and nonfinite values fail.

`stream verify` reports zero-based `tampered_chunks`, `missing_chunks` and
`added_chunks`, plus the exact `mismatched_chunk_count`. Truncating part of a
chunk marks it tampered; removing complete chunks marks them missing. Appending
within the old last chunk marks it tampered; new chunks are added. The three
lists share a default limit of 1,024 indices; `localization_truncated` indicates
further mismatches. `--max-reported-chunks` configures 1–100,000 indices without
changing the exact count. This preserves bounded RAM even under mass corruption.
Whole SHA-256, Merkle root, byte size and chunk count must all agree.

Sign and verify quiescent regular files. Symlinks/junctions are rejected, and
size/mtime/ctime/inode changes during reading fail. This detects ordinary
concurrent edits; it is not an operating-system snapshot or a file lock.
Sidecar replacement is atomic and never overwrites the input artifact or CLI keys.

## in-toto Statement v1 and DSSE interoperability

Export wraps the signed receipt in an in-toto Statement with:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "model.safetensors", "digest": {"sha256": "<64 hex>"}}],
  "predicateType": "https://aegismark.dev/provenance/v1",
  "predicate": {
    "schema_version": 1,
    "source_kind": "stream",
    "verification_scope": "exact-file-bytes",
    "receipt_sha256": "<SHA-256 of canonical source receipt>",
    "receipt": {"statement": {}, "algorithm": "Ed25519", "public_key_pem": "...", "signature_b64": "..."}
  }
}
```

The compact DSSE envelope contains `payloadType: "application/vnd.in-toto+json"`,
base64-encoded statement bytes and `signatures: [{"keyid": "...", "sig": "..."}]`.
Ed25519 signs standard pre-authentication encoding:

```text
DSSEv1 SP LEN(UTF8(payloadType)) SP UTF8(payloadType) SP LEN(payload) SP payload
```

Lengths are decimal byte counts without leading zeros. Verification uses the
original decoded payload bytes, including whitespace, and never canonicalizes
before signature verification. Standard and URL-safe base64 are accepted.
Unknown envelope fields are ignored, and an omitted/changed `keyid` remains a
lookup hint: a full trusted key must cryptographically verify a signature.
Multiple signatures use a threshold of one trusted unique signer. Malformed
envelopes, unsupported payload/predicate types and inconsistent subject/receipt
digests fail closed. DSSE JSON is limited to 16 MiB and 128 signatures.

Export accepts JSON receipt files, `receipt-sign` / `stream sign` JSON output,
`inspect --json` records with a receipt, and streaming sidecars. Stream export
validates the sidecar index but includes only its signed summary, so the DSSE
output does not grow with chunk count. Ed25519 source receipts are checked for
signature consistency with their embedded key. The DSSE signer explicitly
endorses the receipt; downstream trust pins that signer independently.

Subject digests preserve what the source actually signed:

| Source | Subject scope |
|:--|:--|
| Streaming sidecar | Exact original file bytes |
| Legacy Ed25519 artifact receipt | Exact artifact bytes |
| PDF structured receipt | Original PDF prefix bytes before appended receipt |
| Office structured receipt | Canonical member inventory |
| SVG receipt | Canonical artwork structure |
| WAV receipt | PCM sample bytes |
| SBOM receipt | Canonical unattested SBOM document |
| Bundle | Each inventoried file's bytes; an empty bundle attests its receipt |

`--subject-name` overrides a single subject's display name. It does not change
the digest or its scope. DSSE verification authenticates the signed assertion;
use `stream verify` or the existing modality verifier to check current file bytes.
This custom predicate interoperates with the in-toto/DSSE envelope layers used
by SLSA and Sigstore. It does not assert a SLSA level, Sigstore certificate
identity or Rekor log inclusion. No network lookup is performed.

References: [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md),
[DSSE protocol](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md),
[DSSE envelope](https://github.com/secure-systems-lab/dsse/blob/master/envelope.md).
Machine-readable schemas are in [v1.2 additions](schemas/v1.2-additions.json).

## Python API

```python
from aegismark.stream import sign_stream, verify_stream
from aegismark.attest import export_intoto, verify_intoto

signed = sign_stream("model.gguf", signing_key=private_pem, chunk_size=1048576)
checked = verify_stream("model.gguf", public_key=public_pem)
envelope = export_intoto(signed["output"], private_pem)
attestation = verify_intoto(envelope, public_key=public_pem)
```

## 离线使用与边界说明

v1.2.0 为大模型权重和数据集提供流式签名。默认按 1 MiB 读取文件，原文件不变，
签名写入 `<文件名>.aegismark.json`。签名摘要绑定总字节数、完整 SHA-256、块大小、
块数量和域分离 Merkle 根。逐块摘要以流式 JSON 写到磁盘；验证先检查摘要索引与
签名根的一致性，再定位损坏块。内存开销不随文件大小增长；磁盘索引随块数量增长。

损坏、缺失、新增块均使用从 0 开始的索引。默认最多输出 1,024 个索引，仍保留精确
错误总数；超限时 `localization_truncated` 为真，可用 `--max-reported-chunks` 调整。
完整哈希、大小、块数量与根必须同时匹配。文件须在签验期间保持静止。

DSSE 导出使用 Ed25519 对标准 PAE 编码签名；HMAC 来源回执须额外提供原密钥。
验证支持公钥固定或 keyring，并执行未知密钥拒绝、历史轮换接受、撤销拒绝策略。
同时给出固定公钥与 keyring 时，二者都必须允许。keyid 只是查找提示。
导出保留来源回执的真实覆盖范围，不能把 Office 清单或 PDF 原始前缀误称为整个
已嵌入文件的字节哈希。本功能提供自定义 in-toto 谓词与标准 DSSE 封装，不声明
SLSA 等级、Sigstore 证书身份或 Rekor 收录。

`audit-dir --format html` 输出无 CDN 的独立高管审计报告，包含 KPI、模态统计、
逐文件状态、签验范围和信任库摘要。文件名、原因、信任字段均转义，内嵌 JSON
保留完整证据，既有 JSON/SARIF/JUnit/Markdown 和退出码规则保持兼容。
大文件流式操作由 CLI/SDK 提供；Studio 仍遵守原有上传大小限制。
