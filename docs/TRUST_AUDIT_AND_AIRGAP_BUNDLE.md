# Trust audit and air-gap bundles / 信任审计与离线发布归档

AegisMark v1.8.0 adds `trust audit`, `bundle pack-airgap` and
`bundle verify-airgap`, and the `aegismark.trust_audit` and
`aegismark.airgap_bundle` Python modules. All eight earlier contract files remain
byte-identical. [The v1.8 contract](schemas/v1.8-additions.json) freezes inherited
and new callable signatures and Draft 2020-12 wire schemas.

## Trust hygiene / 信任卫生

```bash
aegismark trust audit --keyring trust.json --receipt witnesses.json \
  --checkpoint checkpoint.json --inclusion-proof inclusion.json \
  --consistency-proof consistency.json --redacted-proof redacted.json \
  --at-time 1798675200 --fail-on warning --format html --output audit.html
```

Repeat `--receipt`, `--checkpoint`, `--inclusion-proof`, `--consistency-proof`,
`--capsule`, `--redacted-proof` and `--public-key` for additional evidence.
`--policy` accepts a JSON object. The normalized default is:

```json
{
  "profile": "recommended",
  "max_key_age_seconds": 31536000,
  "minimum_quorum": 2,
  "require_distinct_owners": true,
  "require_inclusion": true,
  "require_consistency": true
}
```

`--at-time` is an unsigned 32-bit UNIX epoch, default **0**, rather than the
machine clock. Use your retained release/audit epoch for operational expiry
checks. An active key expires at creation plus the maximum age. Keyring records
are unchanged: expiry is audit policy. Same-owner, same-label windows use
half-open intervals; adjacent rotations do not overlap. Future creation,
overlaps, revoked references, unknown/unpinned signers, concentrated quorum
ownership, legacy/shared-secret profiles and missing/invalid RFC 6962 evidence
produce sorted findings. A referenced key ID is reported as a reference; only
successful signature verification establishes endorsement.

Inclusion proofs require authenticated checkpoints. Consistency proofs require
authenticated endpoints and are checked between successive checkpoints of the
same signer. Audit separate log identities separately, and include checkpoints
on both sides of a signer rotation. RFC 6962 exports establish the checkpoint's
leaf hash; they do not carry the original log event, so this audit does not claim
that a particular receipt was logged. Retain log events for that association.
Receipt signatures are checked without re-reading their original artifacts.
Capsules invoke the existing capsule verifier. Redacted proofs retain their
issuer-commitment scope and use `minimum_quorum` as the endorsement minimum.

`--format json|markdown|sarif|html` is deterministic. SARIF is 2.1.0; HTML is
script-free with escaped text and a restrictive Content Security Policy.
`--fail-on none|note|warning|error` returns 1 when any finding reaches the chosen
severity (default warning); none disables the finding gate. Invalid command,
policy or keyring input returns 2. Evidence errors remain report findings.

中文：默认不读取机器时间，必须显式提供审计时间才能获得当前运营意义上的过期判断。
有效期来自最大密钥年龄策略，不改变历史 KeyRecord 模式。相同所有者与标签的密钥窗口
采用左闭右开区间；正常相邻轮换不误报。撤销引用、未固定签名者、单所有者门限集中、
弱治理策略以及透明日志证明缺失会形成排序稳定的发现项。密钥 ID 引用不等于真实背书。
透明日志证明绑定检查点与叶哈希，不凭空证明某个回执已入日志。回执签名检查、作品字节
验证和披露承诺分别保留原有范围。门禁返回 0/1，输入错误返回 2；离线 HTML 不含脚本。

## Complete offline release / 完整离线发布

The source directory contains public artifacts and evidence. Keep private keys,
the external trust policy and the output archive outside it. By default a
complete release requires a signed SBOM, an independently owned 2-of-N DSSE
attestation over that SBOM, a redacted subject-digest proof, and an equivalent
`repro-check` report whose two inputs are also bundled.

This complete Python example uses original local PDF/JSON fixtures:

```python
from pathlib import Path

from aegismark.airgap_bundle import pack_airgap_bundle, verify_airgap_bundle
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.quorum import cosign_intoto
from aegismark.redacted_proof import create_redacted_proof
from aegismark.repro_check import compare_artifacts
from aegismark.sbom import attest_intoto, attest_sbom, generate_sbom
from aegismark.trust import Keyring

import hashlib

release = Path("release")
release.mkdir()
issuer, issuer_public, _ = generate_ed25519_keypair()
witness, witness_public, _ = generate_ed25519_keypair()
ring = Keyring.init_keyring("trust.json")
ring.add_key(issuer_public, "release", "Publisher", created_at=0)
ring.add_key(witness_public, "release", "Independent reviewer", created_at=0)

pdf = embed_pdf(make_minimal_pdf(), owner="Publisher", timestamp=0, signing_key=issuer)
(release / "manual.pdf").write_bytes(pdf)
for name, epoch in (("linux.json", 1), ("windows.json", 2)):
    (release / name).write_bytes(
        canonical_json({"timestamp": epoch, "payload": "same"})
    )
sbom = attest_sbom(
    generate_sbom(release, name="Release", timestamp=0),
    release,
    "Publisher",
    signing_key=issuer,
    timestamp=0,
)
(release / "sbom.json").write_bytes(canonical_json(sbom))
envelope = cosign_intoto(attest_intoto(sbom, issuer), witness, keyring=ring)
(release / "witnesses.json").write_bytes(canonical_json(envelope))
proof = create_redacted_proof(
    {"artifact_sha256": hashlib.sha256(pdf).hexdigest(), "private": "withheld"},
    issuer,
    disclose=["/artifact_sha256"],
)
(release / "redacted.json").write_bytes(canonical_json(proof))
comparison = compare_artifacts(
    release / "linux.json",
    release / "windows.json",
    policy={"volatile_timestamps": ["/timestamp"]},
)
(release / "repro.json").write_bytes(canonical_json(comparison))
pack_airgap_bundle(release, "release.airgap.zip", signing_key=issuer, keyring=ring)
assert verify_airgap_bundle("release.airgap.zip", keyring=ring)["verification_passed"]
```

For persistent CLI use, provision your own protected signing-key file and
authenticated external trust distribution:

```bash
aegismark bundle pack-airgap --input-dir release --signing-key issuer.pem \
  --keyring trust.json --timestamp 1798675200 --output release.airgap.zip
aegismark bundle verify-airgap --input release.airgap.zip --keyring trust.json \
  --format html --output release-verification.html
```

`--public-key` may repeat for external full-key pins. `--secret` or
`--secret-file` supplies a shared-secret watermark verifier where needed; the
archive root always uses Ed25519. Keys and secrets never enter reports.
Do not distribute a trust file from the same untrusted transport as the archive
and assume that it establishes publisher identity.

中文：作品目录只放公开作品和证明。私钥、外部信任策略以及输出归档放在目录外。
默认完整发布必须包含签名 SBOM、两个独立所有者的 DSSE 门限背书、披露作品摘要的
Merkle 证明，以及两侧原始输入齐全且可重算为等价的复现回执。上例先生成原始测试
作品，再对作品清单签发 SBOM，最后增加证明文件；这些新增证明本身由总清单绑定。
离线收件方必须通过独立认证渠道获得根公钥或 Keyring，不能凭归档内自带公钥建立身份。

## Binding and policy / 关联与策略

The archive contains `airgap_inventory.json`, `airgap_receipt.json` and sorted
members. The canonical inventory is compact sorted UTF-8 JSON plus LF. Its
SHA-256 (excluding the trailing LF) is domain-separated and Ed25519-signed in
the root receipt. Each member has path, size, SHA-256 and a content-checked role.
A bundled `airgap_keyring.json` can narrow externally established trust.

Supported members include multimodal artifacts, signed CycloneDX 1.5/SPDX 2.3
SBOMs, AegisMark in-toto DSSE envelopes, redacted proofs, reproducibility reports,
detached receipts, stream/dataset sidecars and capsules. SBOM file rows must
match real bundled artifacts. The attestation's native subject digest scope is
preserved: canonical unattested SBOM hashes are different from serialized file
hashes. Native PDF/Office/SVG/audio receipt scopes invoke existing verifiers.

Every DSSE witness must be valid, externally pinned/trusted and non-revoked,
including witnesses above the threshold. The source receipt inside DSSE must
also verify. Redacted proofs must disclose `/artifact_sha256` or one or more
`/subject/N/digest/sha256` claims matching their actual bundled subjects. Hidden
digest claims cannot establish cross-artifact binding. Reproducibility receipts
must exactly equal a fresh `compare_artifacts` result and declare equivalence.
No timestamp/path normalization is inferred.

Links are inferred only when each digest has one candidate. `--bindings` accepts
a JSON object mapping evidence paths to subject arrays for ambiguity resolution:

```json
{
  "witnesses.json": ["sbom.json"],
  "redacted.json": ["manual.pdf"],
  "repro.json": ["linux.json", "windows.json"]
}
```

Reproducibility arrays preserve left/right order. Explicit links still undergo
all digest and replay checks. `--policy` accepts optional `quorum` (existing
quorum fields, with `fail_on_revoked_cosigner: true` required if supplied),
`redacted_threshold` (1–128, default 1), `required_evidence` (default
`["sbom", "attestation", "redacted-proof", "repro-check"]`) and
`require_watermarks` (default false). The default quorum is threshold 2 with
distinct owners and revocation rejection. External verifier policy is checked
in addition to bundled policy, so it can only tighten acceptance.

The root authenticates all member bytes. Recognized embedded watermarks and
receipts are verified when present; opaque artifacts retain the explicit
`authenticated-member-bytes` scope. Set `require_watermarks: true` when every
artifact must carry independently verifiable watermark evidence, and supply
the required watermark secret. Byte authenticity does not by itself promise
watermark recovery, independent reproducible-build infrastructure, complete
selective disclosure or rollback resistance. Retain the inventory hash externally
when replay/rollback protection is required.

中文：总清单为规范 UTF-8 JSON，根回执签名其 SHA-256；每个成员的路径、长度、摘要及
角色均校验。SBOM 标准字段、签名清单行与真实作品互相对应。DSSE 主体保留原始摘要
范围，签名 SBOM 的规范文档摘要不能误当成文件字节摘要。全部见证人均须合法且未撤销，
包括超过门限的见证人；DSSE 内嵌来源回执也必须通过验证。披露证明须公开对应作品
摘要；复现回执须与读取归档内两侧输入后重新计算的结果完全一致。显式关联只消除
歧义，不能跳过验证。外部策略与归档策略分别检查；任何一方撤销签名者都会拒绝。
原始二进制作品可以只有根清单字节认证范围，若业务要求每个作品都有水印，可启用
`require_watermarks` 并提供必要密钥。防回滚需要另外保存根清单摘要。

## Bounds and CI / 资源限制与 CI

Limits are 64 MiB total expanded/archive bytes, 16 MiB per member/JSON input,
4096 total ZIP members (including two root metadata files), 64 JSON levels and
128 witness signatures. Files over 1 MiB whose ZIP expansion ratio exceeds
1000 reject before decompression. Members must be regular portable paths;
traversal, absolute/drive paths, backslashes, control characters, Windows device
names, ambiguous Unicode/case aliases, path-prefix collisions, directories,
symlinks, junctions, special files, encryption, unsupported compression and
extra/missing members reject. Packing validates all evidence before an atomic
output write, uses fixed ZIP timestamps and never packages PEM/private-key data.

Verification uses no network and never executes artifacts. It stages only
validated bounded bytes in a private temporary directory, then removes it.
JSON/Markdown/HTML reports expose stable member scopes; temporary host paths are
not part of successful evidence. CLI verification returns 0 on acceptance,
1 on failed evidence and 2 on command input/output errors.

中文：归档及展开总量上限 64 MiB，成员与 JSON 上限 16 MiB，总成员数 4096，JSON
深度 64，见证最多 128 个。大于 1 MiB 且膨胀比超过 1000 的压缩成员提前拒绝。
目录穿越、系统设备名、Unicode/大小写别名、文件前缀碰撞、符号链接、加密及超限
输入均拒绝。打包先验证全部证明，再原子写入；固定 ZIP 时间保证相同输入可重现。
验证不联网、不执行作品；只将已验证安全的有限字节写入私有临时目录并自动清理。
