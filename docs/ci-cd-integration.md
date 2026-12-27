# AegisMark v1.1.0 CI/CD integration / 持续集成指南

All artifact audits and proof verification run offline after installation. The
GitHub runner installs dependencies and uploads reports over the network; use a
local wheelhouse for disconnected installation. No runtime dependency was added.

安装完成后，资产审计与证明验证均可离线运行。GitHub runner 的依赖安装及报告上传
需要网络；断网环境可从本地 wheelhouse 安装。v1.1.0 未增加运行时依赖。

## Composite Action / 组合 Action

```yaml
name: Artifact provenance
on: [push, pull_request, workflow_dispatch]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: 2242575991/AegisMark@v1.1.0
        id: provenance
        with:
          audit-dir: assets
          trust-store: trust.json
          fail-on-tampered: 'true'
          fail-on-unsigned: 'true'
          fail-on-unverified: 'true'
          upload-sarif: 'true'
```

Audit the checkout root (`audit-dir: .`) if SARIF locations should link directly
to repository files. For an artifact subdirectory, SARIF paths remain relative
to that directory. Review exclusions for generated reports and unwatermarked
documentation. Keep the trust store outside the audited artifact directory.

如需 SARIF 位置直接链接仓库文件，请审计检出根目录（`audit-dir: .`）。审计子目录时，
报告路径相对于该子目录。请按实际策略排除报告及无需水印的文档，并将信任库保存在
资产目录之外。不要为了通过检查而排除应受保护的资产。

The Action scans once, then exports JSON, SARIF, JUnit and Markdown from the same
snapshot. It writes Markdown to GitHub Step Summary and retains all reports with
`actions/upload-artifact`; uploads use `always()` even if the audit fails. SARIF
upload is opt-in and requires Code Scanning availability plus
`security-events: write`; fork pull requests may have restricted permissions.
JUnit XML is an artifact for your test-report consumer, not a GitHub-native test
result upload. Disable uploads with `upload-artifacts: 'false'` or leave SARIF's
default `upload-sarif: 'false'` when those services are unavailable.

Action 仅扫描一次，四种报告来自同一快照。Markdown 写入 Step Summary；JSON、SARIF、
JUnit、Markdown 一并作为工作流附件保留。审计失败后仍用 `always()` 上传。SARIF 上传
需显式启用、Code Scanning 权限及 `security-events: write`；来自 fork 的 PR 可能
没有该权限。JUnit XML 是供测试报告工具消费的附件，并非 GitHub 原生测试上传接口。

| Input / 输入 | Default / 默认 | Meaning / 含义 |
|:--|:--|:--|
| `audit-dir` | empty / 空 | Select directory audit mode / 指定后启用目录审计 |
| `trust-store` | empty / 空 | Local Ed25519 keyring / 本地信任库 |
| `workers` | `4` | Worker count 1–32 / 并行数 |
| `public-key`, `secret-file`, `secret`, `exclude` | empty / 空 | Existing key and newline-separated glob inputs / 既有密钥及逐行排除规则 |
| `fail-on-tampered`, `fail-on-unsigned` | `true` | Selected compliance gates / 合规失败条件 |
| `fail-on-unverified` | `false` | Reject evidence without verification / 拒绝未验证证据 |
| `upload-sarif` | `false` | Upload to GitHub Security / 上传安全扫描 |
| `upload-artifacts` | `true` | Retain the four report formats / 保留四种报告 |

Outputs: `verification-passed`, `audit-exit-code`, `sarif-path`, `junit-path`,
`markdown-path`. Paths exist after a completed audit even on compliance failures;
input errors before a report is produced leave report paths empty. Consumers
following a failed Action step must also use `if: always()`.

输出包括验证状态、审计退出码和三种报告路径。合规失败时仍保留路径；若输入错误导致
报告无法生成，报告路径为空。后续步骤若要处理失败任务的输出，也需使用 `if: always()`。

Existing Action users keep `input-dir`, `manifest`, `public-key`, `secret`,
`secret-file`, `exclude`, `python-version` and repository verification unchanged:
leave `audit-dir` empty to use `repo-verify`. Secrets pass through environment
variables, never shell interpolation or command-line secret values.

原有 Action 的仓库验证接口保持不变：不设置 `audit-dir` 即继续执行 `repo-verify`。
密钥值通过环境变量传递；路径作为独立参数传递，不在 shell 中拼接执行。

## pre-commit hooks / 离线钩子

The repository entry fits in three lines under an existing `repos:` key:

以下三行可直接加入已有的 `repos:` 列表：

```yaml
- repo: https://github.com/2242575991/AegisMark
  rev: v1.1.0
  hooks: [{id: aegismark-audit-dir}, {id: aegismark-doctor}]
```

The audit hook defaults to `aegismark audit-dir . --fail-on-tampered
--fail-on-unsigned --fail-on-unverified`; doctor runs `aegismark doctor`.
For a protected artifact subtree, replace the audit hook's complete argument list:

审计钩子默认检查整个目录且拒绝篡改、未签名、未验证资产。检查资产子目录时，请替换
完整 `args`；不要仅追加目录，否则会出现两个位置参数：

```yaml
repos:
  - repo: https://github.com/2242575991/AegisMark
    rev: v1.1.0
    hooks:
      - id: aegismark-audit-dir
        args: [assets, --keyring, trust.json, --fail-on-tampered, --fail-on-unsigned, --fail-on-unverified]
      - id: aegismark-doctor
```

The existing `aegismark-repo-verify` hook remains available. All hooks ignore the
staged filename list and inspect the specified working-tree snapshot. Keep the
directory quiescent; these hooks do not isolate staged content. Initial
pre-commit environment creation may download dependencies; subsequent hook
execution itself needs no network.

原有 `aegismark-repo-verify` 钩子继续可用。钩子不接收暂存文件列表，检查的是指定目录的
工作树快照，而非隔离的 Git 暂存区。运行时请保持目录静止。首次创建 pre-commit 环境
可能下载依赖；钩子本身无需网络。

## Portable report commands / 可移植报告命令

```bash
aegismark audit-dir assets --keyring trust.json --format json --output audit.json
aegismark audit-dir assets --keyring trust.json --format sarif --output audit.sarif
aegismark audit-dir assets --keyring trust.json --format junit --output audit.xml
aegismark audit-dir assets --keyring trust.json --format markdown --output audit.md
```

Add any combination of `--fail-on-tampered`, `--fail-on-unsigned` and
`--fail-on-unverified` for exit status 1 on selected findings. Inspection errors
return 2; success returns 0. Representation does not change exit policy. JUnit
contains `<failure>` for all noncompliant artifacts, regardless of selected CLI
flags. Unsupported/skipped files are `<skipped>`, never silently verified.
Markdown includes static status badges, modality counts, failure highlights and
keyring counts; neither exporter includes private receipt/key contents.

按需添加三种 `--fail-on-*` 参数，选中问题返回 1；检查错误返回 2，成功返回 0。
输出格式不改变退出策略。JUnit 始终将不合规资产写为 `<failure>`，与 CLI 是否启用
失败参数无关；不支持或跳过的文件写为 `<skipped>`，不计为验证通过。Markdown 展示
状态徽记、模态统计、失败摘要和信任库计数，不导出私密密钥或回执内容。

## RFC 6962 offline proofs / 离线证明

```bash
aegismark log prove-inclusion receipts.jsonl --index 0 --output proof.json
aegismark log verify-inclusion proof.json --checkpoint checkpoint.json --trust-store trust.json
aegismark log prove-consistency receipts.jsonl --from-size 3 --to-size 7 --output consistency.json
aegismark log verify-consistency consistency.json
```

Indices are zero-based. `--to-size` defaults to the complete validated log. An
inclusion proof needs at least one leaf. Consistency accepts `0 <= m <= n`;
empty and equal-size prefixes have empty paths. An empty prefix proves no prior
history. The new commands leave the v1.0.0 `log prove --log ...` interface and
five-field JSON unchanged; offline verification also accepts that legacy JSON.

索引从 0 开始，`--to-size` 默认为已验证日志长度。空日志不能生成包含性证明。一致性
允许 `0 <= m <= n`；空前缀及相同大小前缀使用空路径。空前缀不能证明任何历史。
原有 `log prove --log ...` 及五字段 JSON 保持不变，也可交给离线验证器读取。

The SHA-256 leaf is `SHA256(0x00 || entry_hash_bytes)` and internal nodes use
`SHA256(0x01 || left || right)`, following RFC 6962 section 2.1. Proof siblings
run from the leaf/subtree toward the root, with no duplicated odd leaf. This is
an AegisMark proof envelope over receipt-entry digests, not a CT certificate or
TLS protocol implementation. Roots and sizes must come from the same independently
trusted checkpoint. A self-consistent proof with roots supplied by its author
cannot authenticate history. Consistency verification relates two supplied
roots; authenticate and retain both separately. Receipt claims do not verify
artifact contents or establish legal ownership.

SHA-256 叶节点为 `SHA256(0x00 || entry_hash_bytes)`，内部节点使用 `0x01` 域分隔。
路径从叶或子树向根排列，不复制奇数叶节点。本格式采用 RFC 6962 第 2.1 节的树结构，
不是 CT 证书或 TLS 协议实现。根和大小必须来自同一个独立可信检查点。证明自洽并不
代表历史可信。一致性验证只验证两个给定根的追加关系，请分别认证并保存它们。
日志记录回执声明，不能代替资产内容验证，也不能证明法律所有权。

Open `site/studio.html` (or the portal's Studio link) and select **Trust &
Transparency** for the serverless browser proof inspector. SHA-256 and Ed25519
use WebCrypto on HTTPS/localhost or a supporting local-file browser. Unsupported
WebCrypto fails explicitly; use the Python CLI on those platforms. Other Studio
operations require `aegismark studio --open-browser`. There are no external CDNs.

打开 `site/studio.html`，在“信任库与透明日志”标签页中离线载入证明。浏览器通过
HTTPS/localhost 或支持本地文件的 WebCrypto 实现 SHA-256 和 Ed25519；不支持时会
明确报错，可改用 Python CLI。其他 Studio 功能需启动本地服务。站点不使用外部 CDN。

References / 参考：[RFC 6962 §2.1](https://www.rfc-editor.org/rfc/rfc6962.html#section-2.1),
[GitHub composite action metadata](https://docs.github.com/en/actions/reference/workflows-and-actions/metadata-syntax#runs-for-composite-actions).
