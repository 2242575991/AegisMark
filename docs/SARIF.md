# SARIF 2.1.0 code scanning

```bash
aegismark audit-dir . --format sarif --output audit.sarif
aegismark audit-dir . --keyring trust.json --format sarif --output audit.sarif --fail-on-unverified
```

The pure-Python `aegismark.report.render_audit_sarif(report)` (also available
from `aegismark.report.sarif`) returns deterministic UTF-8-compatible JSON with
one SARIF 2.1.0 run. It requires no SARIF runtime dependency or network access.
Audit error/CI-policy exit codes match JSON, HTML and Markdown output.

## Rules

| Rule ID | Evidence | Level |
|:--|:--|:--|
| `AEGIS-TAMPER-001` | Artifact content/authentication mismatch | error |
| `AEGIS-KEY-REVOKED-002` | Local keyring rejected a revoked signer | error |
| `AEGIS-KEY-UNTRUSTED-003` | Explicit unknown/untrusted signer policy | warning |
| `AEGIS-KEY-UNTRUSTED-003` | Other unverified evidence, including missing secrets | note |
| `AEGIS-UNSIGNED-004` | No authenticated provenance found | warning |
| `AEGIS-ERROR-005` | Inspection could not complete | error |

Tampering and a trust violation can produce separate results for the same
artifact. Verified, unsupported and skipped files do not produce alerts.
Results retain the original status, modality, format, verification scope and
available issuer/asset/key/content verdicts. Raw receipts, private keys and
secrets are not copied into the SARIF report.

Paths are percent-encoded, relative POSIX artifact URIs; absolute paths,
Windows drives, parent traversal and control characters are rejected. Audit
the checkout root for direct GitHub upload. The output does not invent source
line numbers for artifact-wide findings, so binary alerts do not promise inline
pull-request annotations. GitHub matches repository-relative locations and
supports stable partial fingerprints. See [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support).

`partialFingerprints["aegismark/v1"]` is lowercase hexadecimal
SHA-256 of UTF-8 `AegisMark/SARIF/v1\0` + rule ID + `\0` + normalized relative
path. It remains stable across runs and reason/message changes. Renaming a
file or changing its rule creates a different finding identity. Binary content
hashes are available separately when provided by the inspector.

## Zero-configuration GitHub Actions workflow

For this source repository, save the following workflow after publication is
authorized. It installs the checkout and needs no watermark secret or policy
file. Missing keys yield explicit unverified notes. Configure keys and the
existing `--fail-on-*` flags when enforcing an organization's provenance policy.

```yaml
name: AegisMark code scanning
on: [push, pull_request, workflow_dispatch]
permissions:
  contents: read
  security-events: write
jobs:
  provenance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: python -m pip install .
      - id: audit
        continue-on-error: true
        run: aegismark audit-dir . --format sarif --output .aegismark-results/audit.sarif --exclude '.aegismark-results/**'
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: .aegismark-results/audit.sarif
          category: aegismark/audit-dir
      - if: steps.audit.outcome == 'failure'
        run: exit 1
```

The upload step runs even if inspection reports an error; the last step
preserves failure status. Repository eligibility, token permissions and fork
restrictions still apply. This example is documentation; the local release
process does not upload anything. For external projects, install the released
AegisMark wheel instead of `pip install .` and audit their checkout root.
See [GitHub's upload guide](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file).

## Schema verification

Tests validate complete documents with the [official OASIS SARIF 2.1.0 schema](https://github.com/oasis-tcs/sarif-spec/blob/main/sarif-2.1/schema/sarif-schema-2.1.0.json),
vendored unchanged at `tests/fixtures/sarif-schema-2.1.0.json` for offline runs.
The schema's SHA-256 is
`c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`.
The exporter follows the [SARIF 2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).
`jsonschema` is a development dependency only. Local schema validation does not
claim a live GitHub ingestion test.
