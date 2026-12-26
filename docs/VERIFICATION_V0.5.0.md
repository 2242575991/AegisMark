# AegisMark v0.5.0 local release verification

Verified on Windows x64 with standalone CPython 3.12.3 on 2026-12-26.
This is a local coordinator candidate on `main`; no remote publication or tag
is part of this work. Baseline revision: `94c25485092fefb36d84fe62ac5ae1b3bb07261f`.

## Quality gates

| Command | Result |
| --- | --- |
| `ruff check .` | All checks passed |
| `ruff format --check .` | 78 files already formatted |
| `mypy aegismark` | Success, 34 source files |
| `pytest -q` | **402 passed**, zero failures/errors/skips |
| `python -m build` | Wheel and source archive built successfully |
| `python -m pip check` | No broken requirements |

The complete suite passed in both environments below. The benchmark reference
uses the reviewed pins; the separate stress environment exercises the newer
NumPy typing surface identified in the dependency compatibility report.

| Profile | NumPy | SciPy | Pillow | cryptography | mypy | Full pytest |
| --- | --- | --- | --- | --- | --- | --- |
| Reviewed reference | 2.2.6 | 1.15.3 | 12.3.0 | 51.0.1 | 2.5.0 | 402 passed, 173.24 s |
| Newer stress stack | 2.5.5 | 1.18.1 | 12.3.0 | 51.0.1 | 2.5.0 | 402 passed, 171.91 s |

Tools: Ruff 0.17.8, pytest 9.2.0, build 1.6.1. The stress stack also passed every
other listed gate. Both parity reductions in `ecc/codec.py` now use equivalent
integer sums modulo two; no mypy ignores, stub patches or weaker type-check
configuration were introduced. The exhaustive existing Hamming-word/error tests
pass. Reviewed benchmark pins are updated together so SciPy and NumPy resolve.

Raw command outcomes and environment versions are retained in
[quality-gates JSON](verification/v0.5.0-quality-gates.json). Generated Python
benchmark fixtures are excluded from autoformatting because literal quote choices
carry watermark bits. All SDK, CLI, scripts and test source remains checked;
generated fixtures retain their protocol and AST integration checks.

## SBOM and SVG checks

- Both generated SBOM formats passed their official Draft-7 schemas, unsigned and
  with each of HMAC-SHA256 and Ed25519: six schema checks total. Schema URLs and
  SHA-256 values are in the [schema record](verification/v0.5.0-sbom-schemas.json).
  `jsonschema` was used only as a development validator, with no runtime dependency.
- Tests cover deterministic generation, third-party augmentation, canonical JSON
  formatting, full issuer/timestamp and declared artifact bindings, stale local
  hashes, modified versions/hashes, removed/changed/added files, wrong or absent
  trust keys, duplicate attestations, exclusions, and CLI JSON/exit semantics.
- SVG tests cover paths, polygons, rectangles and arc endpoints; namespaced and
  namespace-free SVG; independent recovery after metadata stripping; XML
  indentation/attribute order; scalar perturbation bounds; artwork/text-tail
  binding; duplicate/modified metadata, capacity and input errors, and live HTTP.
- `node --check` accepted the Studio JavaScript. SVG uploads remain inert source
  text, and the default Studio route accepts small metadata-only SVGs.

## Measured artifacts

The updated [default benchmark](../examples/benchmark_results/benchmark.json)
contains **60 image cases**, with **57 recoveries**, including **9/9** rotation
cases using the fixed bounded search versus **0/9** ordinary extraction on those
same rotations. Losses are texture at blur radius 1.2, and texture/diagram at
1% salt-and-pepper noise. All original 36 transformation cases still recover.
There are **5/5 SVG expectations**, **8/8 source expectations**, **0/6** authenticated
control positives, and block-splice mask IoU **1.0**. Expected negative and
evidence-loss cases are retained as such.

The original record shipped with v0.4.1 is preserved under
`examples/benchmark_results/history/v0.4.1-benchmark.json`, with its original
internal version and timestamp. All three source pixel SHA-256 values match the
new reference. Timings, generation timestamps and TamperGuard's fresh nonce are
not deterministic; the nonce was not fixed or weakened.

The [offline dashboard](../examples/visual_audit_dashboard.html) was regenerated
with its documented separate public demo key, giving 57/60 recovery, and is
1,501,075 bytes. Its numeric values can differ from the default benchmark.
`scripts/build_pages_site.py` rebuilt the ignored `_site/` directory. Every
manifest byte length and SHA-256 was checked. The portal derives its maximum BER
and recovered-case pilot p from the actual record and displays failed cases;
missing quality measurements are `n/a`.

## Distribution checks and local handoff

`dist/aegismark-0.5.0-py3-none-any.whl` and `dist/aegismark-0.5.0.tar.gz` contain
the native SBOM/vector/statement modules. Wheel CRCs, package version, module and
Studio HTML bytes, `py.typed`, and source archive contents were checked. The source
archive includes the new usage guide, verification JSON, changelog and benchmark
requirements; virtual environments, VCS files and build outputs are excluded.

An isolated Python process loaded a separately installed wheel ahead of the
checkout and exercised both SBOM formats with trusted Ed25519 verification,
metadata-stripped structural SVG recovery, the default small-SVG HTTP handler,
and creation/closure of a loopback Studio server. Build outputs, `_site/`, virtual
environments, caches and temporary validation scripts remain ignored by Git.
Only source, tests, intentional measured fixtures/reports and documentation belong
in the local commit.

See [SBOM/SVG usage and limits](SBOM_SVG.md) for file-inventory scope, key trust,
SVG precision/geometry limits, and the distinction between authenticated
identifiers and artwork integrity.
