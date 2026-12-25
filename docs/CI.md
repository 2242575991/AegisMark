# Reusable provenance checks / 可复用溯源检查（v0.3.0）

## GitHub Action

The root `action.yml` is a composite action, following the [GitHub composite-action format](https://docs.github.com/en/actions/tutorials/create-actions/create-a-composite-action). Publish this repository and its `v0.3.0` tag before using the remote reference below; replace `YOUR_ORG/track1-aegismark` with the real location. These examples do not imply an existing remote release or a completed hosted CI run.

First create a signed release with `repo-embed --signing-key`. Store the full trusted public PEM as a repository/organization Actions variable named `AEGISMARK_PUBLIC_KEY_PEM`, controlled by the publisher. This keeps the trust key independent of the release being checked. The symmetric secret and signing private key are unnecessary for public verification.

```yaml
name: Verify release provenance
on: [push, pull_request]
permissions:
  contents: read
jobs:
  provenance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - name: Load trusted publisher public key
        shell: bash
        env:
          TRUSTED_PUBLIC_KEY: ${{ vars.AEGISMARK_PUBLIC_KEY_PEM }}
        run: |
          python - <<'PY'
          import os
          from pathlib import Path
          key = Path(os.environ["RUNNER_TEMP"]) / "aegismark-public.pem"
          key.write_text(os.environ["TRUSTED_PUBLIC_KEY"], encoding="utf-8", newline="\n")
          PY
      - uses: YOUR_ORG/track1-aegismark@v0.3.0
        with:
          input-dir: release
          public-key: ${{ runner.temp }}/aegismark-public.pem
```

Pin the published action to its reviewed commit SHA for a fixed source reference. The composite action installs its own checked-out source via `github.action_path`, then runs `repo-verify`. Paths/globs are passed as argument-list values and the optional symmetric secret travels only in `AEGISMARK_SECRET`, never in shell interpolation or CLI arguments. The caller checks out the release; the action does not fetch artifacts or publish anything.

| Input | Default | Meaning |
|:--|:--|:--|
| `input-dir` | `.` | Release root |
| `public-key` | empty | Trusted public PEM path; enables signed-manifest and exact-hash checks |
| `secret` | empty | Optional symmetric secret, e.g. `${{ secrets.AEGISMARK_SECRET }}` |
| `secret-file` | empty | Optional symmetric key file |
| `manifest` | automatic | Custom manifest path |
| `exclude` | empty | Newline-separated globs; intentionally narrows verification scope |
| `python-version` | `3.11` | Python tool version |

Supply a trusted public key, a secret, or both. Public-only checks reject changed, missing and extra indexed regular files; dual mode additionally requires HMAC and watermarks. Secret-only mode preserves watermark recovery after edits and reports exact hash changes separately. The `verification-passed` output is `true` only for exit status zero; failures propagate their CLI status to CI. Default SDK exclusions and symlink rules apply. Configure release contents and exclusions before signing, and keep private keys outside the release.

## pre-commit

After publication, add this to the downstream release repository's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/YOUR_ORG/track1-aegismark
    rev: v0.3.0
    hooks:
      - id: aegismark-repo-verify
        args: [--public-key, /absolute/path/to/trusted-public.pem]
```

Replace the placeholder repository/key path. Install pre-commit in your development environment, run `pre-commit install`, and validate with `pre-commit run aegismark-repo-verify --all-files`. The hook checks the repository root once, without receiving staged filenames. It supports pre-commit, pre-push and manual stages; `pre-commit install --hook-type pre-push` installs the push hook. To use secret-only mode, omit `args` and set `AEGISMARK_SECRET`. For dual mode retain the public-key argument and set the environment secret. Configure the hook before generating the signed release; any later configuration/file edit changes release integrity.

## Collaboration issue seeder / 协作任务发布

```powershell
python scripts/seed_github_issues.py --repo YOUR_ORG/track1-aegismark
python scripts/seed_github_issues.py --repo YOUR_ORG/track1-aegismark --dry-run
# Explicit publication step, after reviewing all 15 drafts and authenticating gh:
python scripts/seed_github_issues.py --repo YOUR_ORG/track1-aegismark --apply
```

The first two commands are equivalent and work without `gh` or network access. JSON contains all 15 actual playbook tasks, acceptance criteria, schedule/reviewer roles, stable markers and labels: `collaboration`, `help wanted`, `area:<topic>`, `workstream:A/B/C`. No contributor is assigned automatically. Three labmates can claim the three workstreams through the real issue discussions after publication.

`--apply` requires an authenticated GitHub CLI with issue/label creation access. It reads all existing issue/label pages, skips open or closed issues with the same stable marker, creates missing labels without changing existing ones, and submits UTF-8 body files. Rerunning after a partial failure reuses already created issues. It never modifies the playbook or fabricates contribution history. Automated tests stub every mutation; no live issues are created during local validation.
