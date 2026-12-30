"""Nine immutable contracts, complete signatures and v1.9 wire/runtime parity."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib
import inspect
import json
import subprocess
from pathlib import Path

import jsonschema
import pytest

from aegismark.cli import _parser
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.custody_chain import (
    ROLES,
    build_custody_chain,
    verify_custody_chain,
)
from aegismark.gate_compare import (
    compare_gate_reports,
    normalize_findings,
    sign_gate_waiver,
    validate_gate_waiver,
)
from scripts.build_pages_site import build_pages_site
from scripts.freeze_v19_contract import build_contract

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "docs/schemas/v1.9-additions.json").read_bytes())
VALUES = [
    None,
    True,
    False,
    0,
    1,
    -1,
    1.5,
    [],
    {},
    "",
    " ",
    "\t",
    "\n",
    "\r\n",
    "\u00a0",
    "\u2003",
    "\u2028",
    " \t\n ",
    "valid",
    "作品",
    "a\nb",
    "note",
    "warning",
    "error",
    "f" * 64,
    "f" * 64 + "\n",
]


def test_contract_reproducible_and_all_nine_baselines_byte_identical():
    assert build_contract() == CONTRACT
    previous = json.loads((ROOT / "docs/schemas/v1.8-additions.json").read_bytes())
    assert set(CONTRACT["signatures"]) == set(previous["signatures"]) | set(
        CONTRACT["public_callables_added"]
    )
    assert set(CONTRACT["typed_signatures"]) == set(CONTRACT["signatures"])
    assert len(CONTRACT["frozen_contract_sha256"]) == 9
    for name, expected in CONTRACT["frozen_contract_sha256"].items():
        path = "docs/schemas/" + name
        raw = (ROOT / path).read_bytes()
        assert b"\r" not in raw
        assert hashlib.sha256(raw).hexdigest() == expected
        assert raw == subprocess.check_output(
            ["git", "show", "v1.8.0:" + path], cwd=ROOT
        )
    assert b"\r" not in (ROOT / "docs/schemas/v1.9-additions.json").read_bytes()


@pytest.mark.parametrize("name,expected", CONTRACT["signatures"].items())
def test_complete_callable_contract_with_types_and_defaults(name, expected):
    module, member = name.split(":")
    value = importlib.import_module(module)
    for part in member.split("."):
        value = getattr(value, part)
    signature = inspect.signature(value)
    assert str(signature) == CONTRACT["typed_signatures"][name]
    actual = [
        {
            "name": p.name,
            "kind": p.kind.name,
            "required": p.default is inspect.Parameter.empty,
            **(
                {"default": repr(p.default)}
                if p.default is not inspect.Parameter.empty
                else {}
            ),
        }
        for p in signature.parameters.values()
    ]
    assert actual == expected


@pytest.mark.parametrize("name", [n for n in CONTRACT if n.endswith("_schema")])
def test_schemas_are_valid_draft_2020_12(name):
    jsonschema.Draft202012Validator.check_schema(CONTRACT[name])
    assert CONTRACT[name]["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def base_waiver():
    return {
        "schema_version": 1,
        "kind": "aegismark-gate-waiver",
        "waiver_id": "SEC-1",
        "finding_fingerprint": "f" * 64,
        "reason": "migration",
        "owner": "team",
        "reference": "SEC-1",
        "issued_at": 0,
        "expires_at": 100,
        "max_severity": "warning",
    }


@pytest.mark.parametrize(
    "field",
    [
        "waiver_id",
        "reason",
        "owner",
        "reference",
        "finding_fingerprint",
        "max_severity",
        "schema_version",
        "kind",
    ],
)
@pytest.mark.parametrize("value", VALUES)
def test_waiver_wire_schema_runtime_parity(field, value):
    waiver = {**base_waiver(), field: value}
    try:
        validate_gate_waiver(waiver)
        accepted = True
    except ValueError:
        accepted = False
    assert (
        jsonschema.Draft202012Validator(CONTRACT["gate_waiver_schema"]).is_valid(waiver)
        == accepted
    )
    if field in {"waiver_id", "reason", "owner", "reference"}:
        for branch in CONTRACT["gate_waiver_schema"]["oneOf"]:
            assert branch["properties"][field]["pattern"] == r"\S"


@pytest.mark.parametrize("field", ["issued_at", "expires_at"])
@pytest.mark.parametrize(
    "value", [None, True, False, -1, 1.5, 2**32, "1", [], {}, 0, 1, 99, 100, 2**32 - 1]
)
def test_waiver_epoch_wire_and_runtime_lifetime_boundary(field, value):
    waiver = {**base_waiver(), field: value}
    wire_valid = jsonschema.Draft202012Validator(
        CONTRACT["gate_waiver_schema"]
    ).is_valid(waiver)
    lifetime_valid = wire_valid and waiver["issued_at"] < waiver["expires_at"]
    try:
        validate_gate_waiver(waiver)
        accepted = True
    except ValueError:
        accepted = False
    assert accepted == lifetime_valid


@pytest.mark.parametrize("value", VALUES)
def test_chain_identity_nonblank_schema_runtime_parity(value):
    private, public, _ = generate_ed25519_keypair()
    stages = [
        {"stage_role": r[0], "input_digests": ["a" * 64], "output_digests": ["a" * 64]}
        for r in ROLES
    ]
    valid = build_custody_chain(stages, private, chain_id="valid")
    candidate = {**valid, "chain_id": value}
    schema = CONTRACT["custody_chain_schema"]
    assert schema["properties"]["chain_id"]["pattern"] == r"\S"
    try:
        result = build_custody_chain(stages, private, chain_id=value)
        assert verify_custody_chain(result, public_keys=[public])["verification_passed"]
        accepted = True
    except ValueError:
        accepted = False
    assert jsonschema.Draft202012Validator(schema).is_valid(candidate) == accepted


def test_runtime_outputs_conform_to_frozen_wire_schemas():
    private, public, _ = generate_ed25519_keypair()
    stages = [
        {"stage_role": r[0], "input_digests": ["a" * 64], "output_digests": ["a" * 64]}
        for r in ROLES
    ]
    chain = build_custody_chain(stages, private, chain_id="fixture")
    baseline = {"kind": "aegismark-trust-audit", "audit_passed": True, "findings": []}
    candidate = {
        "kind": "aegismark-trust-audit",
        "audit_passed": False,
        "findings": [
            {
                "rule_id": "R",
                "severity": "warning",
                "path": "model",
                "message": "review",
            }
        ],
    }
    finding = normalize_findings(candidate)[0]
    waiver = {**base_waiver(), "finding_fingerprint": finding["fingerprint"]}
    signed = sign_gate_waiver(waiver, private)
    samples = [
        ("chain_manifest_schema", stages),
        ("custody_chain_schema", chain),
        ("custody_stage_schema", chain["stages"][0]),
        (
            "custody_verification_schema",
            verify_custody_chain(chain, public_keys=[public]),
        ),
        ("custody_verification_schema", verify_custody_chain({})),
        ("gate_waiver_schema", waiver),
        ("gate_waiver_schema", signed),
        ("normalized_finding_schema", finding),
        ("gate_comparison_schema", compare_gate_reports(baseline, candidate)),
        (
            "gate_comparison_schema",
            compare_gate_reports(
                baseline, candidate, waivers=[signed], public_keys=[public]
            ),
        ),
        ("gate_comparison_schema", compare_gate_reports(candidate, baseline)),
        ("gate_comparison_schema", compare_gate_reports(candidate, candidate)),
    ]
    for name, value in samples:
        jsonschema.Draft202012Validator(CONTRACT[name]).validate(value)
    extra = {**waiver, "unknown": "field"}
    assert not jsonschema.Draft202012Validator(CONTRACT["gate_waiver_schema"]).is_valid(
        extra
    )
    with pytest.raises(ValueError):
        validate_gate_waiver(extra)
    original = copy.deepcopy(signed)
    with pytest.raises(ValueError, match="already signed"):
        sign_gate_waiver(signed, private)
    assert signed == original


@pytest.mark.parametrize("command,fields", CONTRACT["cli"].items())
def test_cli_contract_options(command, fields):
    parser = _parser()
    for part in command.split():
        action = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = action.choices[part]
    assert set(fields) <= {a.dest for a in parser._actions}


def test_bilingual_tokens_pages_copy_and_manifest(tmp_path):
    tokens = [
        "1.9.0",
        "chain build",
        "chain verify",
        "gate compare",
        "Ed25519",
        "SARIF",
        "waivers",
    ]
    for name in (
        "README.md",
        "README_CN.md",
        "README_EN.md",
        "aegismark/web/studio.html",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert all(token in text for token in tokens), name
        assert "?" * 8 not in text
    assert (ROOT / "README.md").read_bytes() == (ROOT / "README_CN.md").read_bytes()
    site = tmp_path / "site"
    build_pages_site(
        site, dashboard_source=ROOT / "examples/visual_audit_dashboard.html"
    )
    guide = site / "custody-chain-and-gate-compare.md"
    assert (
        guide.read_bytes()
        == (ROOT / "docs/CUSTODY_CHAIN_AND_GATE_COMPARE.md").read_bytes()
    )
    portal = (site / "index.html").read_text(encoding="utf-8")
    assert 'href="custody-chain-and-gate-compare.md"' in portal
    assert all(
        token in portal
        for token in ("1.9.0", "chain build", "chain verify", "gate compare")
    )
    manifest = json.loads((site / "site_manifest.json").read_bytes())
    assert (
        manifest["files"][guide.name]["sha256"]
        == hashlib.sha256(guide.read_bytes()).hexdigest()
    )
