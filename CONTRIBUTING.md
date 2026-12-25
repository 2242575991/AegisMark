# Contributing / 参与贡献

欢迎报告可复现实验、修复实现、补充跨平台验证与改进文档。先在 [GitHub Issues](https://github.com/2242575991/AegisMark/issues) 说明具体目标；从 [15 项任务](docs/COLLABORATION_PLAYBOOK.md) 选择一个可独立验收的任务。

## Local workflow

```powershell
git switch -c feat/issue-01-corpus
python -m pip install -e '.[dev]'
python -m pytest -q
python -m ruff check aegismark tests examples scripts
python -m ruff format --check aegismark tests scripts
python -m mypy aegismark
```

Use PEP 8, explicit parameter/return annotations, public API docstrings, small modules and meaningful error messages. Explain signal-processing units and codeword conventions where they are implemented. Separate deterministic random test noise from secret-dependent placement. Use existing stdlib cryptographic primitives; do not introduce novel primitives.

For behavior changes, include a focused regression test and update the relevant SDK/CLI documentation. Do not add tests mirroring trivial reversible formatting. Keep benchmark seeds, transform parameters and failures visible. A changed embedding profile requires an explicit compatibility/version plan; never silently change bit order, QIM units or payload fields.

## Pull request review

Open one substantive PR per coherent task. Use the template to describe the concrete problem, resulting behavior, evidence, limitations and format compatibility. Request review from another contributor. At least one reviewer should reproduce changed signal-processing results; changes to authentication paths require careful implementation review against established specifications. Commit messages should explain coherent changes (`feat(image): ...`, `fix(ecc): ...`, `docs: ...`).

Avoid unrelated refactors and generated-file churn. Regenerate benchmark artifacts only when the task affects their inputs, implementation or reporting. Do not suppress failed cases or compare metrics from different profiles as though they used the same conditions. Attach a machine-readable record for measured claims.

## Credit and conduct

Credit real reviewed work in CONTRIBUTORS.md with each person's consent. Use your own account and honest Git history. No alternate identities, empty commits, duplicate Issues or artificial PR splitting for competition statistics. Documentation, reproducibility, accessibility and maintenance contributions count when they have clear acceptance criteria and actual review.

Be respectful, discuss technical evidence and avoid personal attacks. Report security-sensitive issues according to [SECURITY.md](SECURITY.md), rather than disclosing keys or private assets in a public issue. The project is Apache-2.0; contributors retain copyright and contribute under that license. Confirm you have permission to contribute any code/data and disclose third-party assets and their licenses.
