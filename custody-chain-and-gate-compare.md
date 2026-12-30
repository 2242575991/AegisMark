# Custody chain and CI gate comparison / 交接账本与 CI 门禁比较

AegisMark v1.9.0 adds `chain build`, `chain verify` and `gate compare`.
All nine earlier contracts remain byte-identical. The
[v1.9 additive contract](schemas/v1.9-additions.json) freezes callable signatures
and Draft 2020-12 schemas. JSON, Markdown, SARIF 2.1.0 and script-free escaped
offline HTML are available for both features.

六阶段账本绑定输入输出摘要与签名者身份，撤销优先于显式公钥信任；
CI 比较支持签名或有据可查的限时豁免，拒绝过期豁免。账本证明签名者的摘要声明，
各模态证据仍由原生验证器验证。保留外部链头以检测回滚。

## Custody ledger

The stage order is exactly `dataset`, `stream` or `model-weights`,
`release-artifact`, `sbom-dsse`, `witness-quorum`, `airgap-bundle`.
Each stage contains sorted unique lowercase SHA-256 `input_digests` and
`output_digests` (1–4096 entries). Every preceding output must appear among the
next inputs; additional inputs can record dependencies. This permits multi-input
transitions without silently dropping a preceding output.

`chain_id`, `sequence` (0–5), `timestamp`, `stage_role`, `prev_stage_digest`,
`input_digests`, `output_digests`, `signer_key_id` and canonical SPKI
`public_key_pem` are signed using Ed25519 over
`AegisMark/custody-stage/sign/v1\0` followed by canonical compact sorted UTF-8
JSON. `schema_version` is also signed. The initial previous digest is 64 zeros;
subsequent digests and the final head hash include the signature, with the
separate `AegisMark/custody-stage/hash/v1\0` domain. Arrays remain ordered.
Sequences are contiguous, timestamps nondecreasing and the entire six-stage
chain is required. Unknown fields, duplicate JSON keys and non-finite values
reject; shared readers enforce a 16 MiB JSON limit and 64 nesting levels.

Create `stages.json` as a JSON array of six objects, each with `stage_role`,
`input_digests`, `output_digests` and optional unsigned 32-bit epoch `timestamp`.
The command default epoch is zero, so release automation should set it explicitly.
Digest values must be computed from the exact intended evidence bytes under
their documented native scope. No paths are followed from a manifest.

```console
aegismark chain build --input stages.json --chain-id release-2027-001 --timestamp 1800000000 --signing-key publisher.key --output custody.json
aegismark chain verify --input custody.json --keyring trust.json --expected-chain-id release-2027-001 --expected-head-digest HEAD_SHA256 --format html --output custody-report.html
```

`chain build --output` always stores the reusable signed JSON ledger; `--format`
selects the stdout representation. `chain verify --output` stores the selected
report format. Verification exits 0 for success and 1 for an invalid or untrusted
ledger. Invalid CLI inputs use the established exit 2 convention.

The Python API supports a `signing_keys` mapping from role to PEM private key for
multi-party handovers. The default key signs roles absent from that mapping.
Verification needs full pinned public keys and/or a Keyring. Known revoked keys
always reject, including signatures made before revocation and explicit pins.
Known keys must sign within `[created_at, rotated_at)`; active keys have no
retirement boundary. Per-stage timestamps are signed claims, not trusted time
stamps. Trust policy is distributed and authenticated by the operator.

The ledger binds claimed custody transitions. It does not establish that model
training occurred or that a watermark, SBOM or witness quorum was verified.
Run the existing `dataset verify`, `stream verify`, multimodal native verifiers,
`attest verify-quorum` and `bundle verify-airgap`, then retain their evidence and
reports. Store the expected chain ID/head outside the ledger. Without that
external anchor, a new valid chain or an old complete chain cannot be distinguished
from the expected release; the hash chain itself does not prevent global forks.

## Regression comparison

```console
aegismark gate compare --baseline baseline.json --candidate candidate.json --at-time 1800000000 --fail-on-regression --format sarif --output gate.sarif
aegismark gate compare --baseline baseline.json --candidate candidate.json --waivers waivers.json --at-time 1800000000 --require-signed-waivers --keyring trust.json --fail-on-regression --format html --output gate.html
```

Inputs may be native `trust audit`, `policy matrix`, `repro-check`, `audit-diff`
JSON reports or SARIF 2.1.0 documents with multiple runs. Unsupported reports,
missing finding arrays, failed SARIF invocations and truncated reproducibility
reports reject. Findings use a domain-separated identity digest over rule,
location and context (key ID, profile, evidence and external tool name).
Message edits retain identity; a severity increase (`note` < `warning` < `error`)
is a regression even when the identity exists in the baseline. Duplicate findings
collapse deterministically to the highest severity. SARIF suppressions are not
trusted as gate waivers; use a separately supplied waiver document.

`new_regressions`, `resolved_findings`, `unchanged_findings` and `waived_findings`
are deterministically sorted by fingerprint. Severity decreases remain in the
unchanged category with the current severity. `gate_passed` means no unwaived
regression; pre-existing findings can remain. Without `--fail-on-regression` a
successful comparison exits 0. With it, unwaived regressions exit 1. Malformed,
expired, future, duplicate or unauthenticated waivers reject with exit 2,
regardless of `--fail-on-regression` and whether they match a finding.

`waivers.json` is an array. A documented waiver has exactly these fields:

```json
{
  "schema_version": 1,
  "kind": "aegismark-gate-waiver",
  "waiver_id": "SEC-2027-001",
  "finding_fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "reason": "Temporary exception approved pending migration",
  "owner": "Release security team",
  "reference": "SEC-2027-001 approval record",
  "issued_at": 1800000000,
  "expires_at": 1800086400,
  "max_severity": "warning"
}
```

Use the exact fingerprint returned by `normalize_findings` or a comparison;
waivers cannot use wildcard rule/path matches. Reasons, owners and references
must contain non-whitespace text (`pattern: "\\S"` in the wire schema).
The valid interval is `[issued_at, expires_at)` with unsigned 32-bit epochs.
A waiver applies only to its exact finding identity up to `max_severity`.
Unused waiver IDs are reported. Signing with `sign_gate_waiver(waiver, private_pem)`
adds `signer_key_id`, `public_key_pem` and `signature_b64`, binding every field in
the distinct `AegisMark/gate-waiver/sign/v1\0` domain. Signed waivers require
external trust and obey the same rotation and revocation checks as custody stages.
Use `--require-signed-waivers` to reject unsigned documented waivers.

Documented waiver authority and the provenance of baseline/candidate reports
remain operator responsibilities. The comparator does not execute those reports'
original verifiers or independently validate their source artifacts. Supply the
epoch explicitly for reproducible CI; no system clock or network is used.

## 中文操作说明

先按六阶段生成摘要清单：数据集、流或模型权重、多模态发布物、SBOM DSSE、
多见证门限证明、离线归档。每阶段的输出摘要必须完整包含于下一阶段输入中，
允许加入额外依赖。`chain build` 生成签名账本，`chain verify` 校验签名、顺序、
摘要连续性、单调序号、时间窗口与撤销策略。轮换时间点属于新密钥的有效窗口，
旧密钥在该时刻签名会失败；撤销会使历史签名失败，即使传入显式公钥也不能绕过。

使用 `gate compare` 比较治理报告；增加的严重性也算新回归。已解决问题、已有基线
问题和有效豁免分别列出。有效期采用左闭右开区间，截止时刻即失效。文档豁免必须
记录负责人、理由和审批依据；签名豁免需要外部信任锚。可开启
`--require-signed-waivers` 强制签名。显式 `--at-time` 保证每次 CI 得到一致结果。
`--fail-on-regression` 使未豁免回归返回 1；输入或豁免无效返回 2。

HTML 报告全部转义且不含脚本和外部资源。Markdown 对围栏与 HTML 字符进行转义；
SARIF 2.1.0 保留基线状态、解决状态与外部豁免说明。所有九份旧协议文件保持原始
LF 字节；新增协议见 `docs/schemas/v1.9-additions.json`。
