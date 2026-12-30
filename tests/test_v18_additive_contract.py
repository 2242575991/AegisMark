"""Eight frozen baselines, complete signatures and wire/runtime schema parity."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib
import inspect
import json
from pathlib import Path

import jsonschema
import pytest

from aegismark._airgap_format import safe_name
from aegismark.airgap_bundle import (
    pack_airgap_bundle,
    validate_airgap_policy,
    verify_airgap_bundle,
)
from aegismark.cli import _parser
from aegismark.trust_audit import audit_trust, validate_audit_policy
from scripts.build_pages_site import build_pages_site
from scripts.freeze_v18_contract import build_contract

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "docs/schemas/v1.8-additions.json").read_bytes())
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
    "recommended",
    "strict",
    "legacy",
    ["sbom"],
    ["sbom", "sbom"],
    {"fail_on_revoked_cosigner": True},
]


def test_contract_reproduces_all_old_and_new_signatures():
    assert build_contract() == CONTRACT
    previous = json.loads((ROOT / "docs/schemas/v1.7-additions.json").read_bytes())
    assert set(CONTRACT["signatures"]) == set(previous["signatures"]) | set(
        CONTRACT["public_callables_added"]
    )
    assert set(CONTRACT["typed_signatures"]) == set(CONTRACT["signatures"])
    assert CONTRACT["frozen_contract_sha256"] == {
        **previous["frozen_contract_sha256"],
        "v1.7-additions.json": (
            "b2c9fd0bcf0af626743fa60f2d24f6855ae4c1dbf5f16d2cf845400dc926d207"
        ),
    }


@pytest.mark.parametrize("name,expected", CONTRACT["signatures"].items())
def test_all_callable_signatures_keep_defaults_kinds_and_annotations(name, expected):
    module_name, member = name.split(":")
    module = importlib.import_module(module_name)
    value = module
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
    if name in CONTRACT["public_callables_added"]:
        assert member in module.__all__
        assert str(signature) == CONTRACT["typed_signatures_added"][name]


@pytest.mark.parametrize("name,expected", CONTRACT["frozen_contract_sha256"].items())
def test_eight_earlier_contracts_remain_exact_bytes_with_lf(name, expected):
    raw = (ROOT / "docs/schemas" / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == expected
    assert b"\r" not in raw


@pytest.mark.parametrize("name", [k for k in CONTRACT if k.endswith("_schema")])
def test_wire_schemas_are_valid_draft202012(name):
    assert CONTRACT[name]["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    jsonschema.Draft202012Validator.check_schema(CONTRACT[name])


@pytest.mark.parametrize("command,fields", CONTRACT["cli"].items())
def test_cli_additions_are_available_without_removing_earlier_commands(command, fields):
    parser = _parser()
    for part in command.split():
        sub = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = sub.choices[part]
    assert set(fields) <= {a.dest for a in parser._actions}


@pytest.mark.parametrize(
    "field",
    [
        "profile",
        "max_key_age_seconds",
        "minimum_quorum",
        "require_distinct_owners",
        "require_inclusion",
        "require_consistency",
    ],
)
@pytest.mark.parametrize("value", VALUES)
def test_audit_policy_wire_types_nonblank_and_runtime_are_in_parity(field, value):
    config = {field: value}
    try:
        validate_audit_policy(config)
        accepted = True
    except (ValueError, TypeError):
        accepted = False
    assert (
        jsonschema.Draft202012Validator(CONTRACT["audit_policy_schema"]).is_valid(
            config
        )
        == accepted
    )
    if field == "profile":
        assert CONTRACT["audit_policy_schema"]["properties"][field]["pattern"] == r"\S"


@pytest.mark.parametrize(
    "field", ["quorum", "redacted_threshold", "required_evidence", "require_watermarks"]
)
@pytest.mark.parametrize("value", VALUES)
def test_airgap_policy_wire_and_runtime_are_in_parity(field, value):
    config = {field: value}
    try:
        validate_airgap_policy(config)
        accepted = True
    except (ValueError, TypeError):
        accepted = False
    assert (
        jsonschema.Draft202012Validator(CONTRACT["airgap_policy_schema"]).is_valid(
            config
        )
        == accepted
    )


@pytest.mark.parametrize(
    "value",
    [
        *VALUES,
        "../escape",
        "/absolute",
        "C:/root",
        "a\\b",
        "a//b",
        "./file",
        "file/../x",
        "a/",
        "file.",
        "file ",
        "CON",
        "con.txt",
        "a/LPT9.txt",
        "COM0",
        "COM10",
        "unicode/作品.txt",
        ".hidden",
        "a\x00b",
        "a\x1fb",
        "a\x7fb",
        "x" * 1024,
        "x" * 1025,
    ],
)
def test_portable_path_schema_matches_nonblank_runtime_rules(value):
    schema = CONTRACT["airgap_inventory_schema"]["properties"]["members"]["items"][
        "properties"
    ]["path"]
    assert schema["pattern"] == r"\S"
    try:
        safe_name(value)
        accepted = True
    except (ValueError, TypeError):
        accepted = False
    assert jsonschema.Draft202012Validator(schema).is_valid(value) == accepted


def test_success_and_closed_failure_outputs_validate_required_wire_fields(
    governance_release,
):
    release = governance_release
    packed = pack_airgap_bundle(
        release["source"],
        release["output"],
        signing_key=release["pairs"][0][0],
        keyring=release["ring"],
    )
    reports = [
        ("airgap_inventory_schema", packed["inventory"]),
        ("airgap_root_receipt_schema", packed["root_receipt"]),
        ("airgap_verification_schema", packed["verification"]),
        (
            "airgap_verification_schema",
            verify_airgap_bundle(release["output"], keyring=release["ring"]),
        ),
        ("airgap_verification_schema", verify_airgap_bundle(release["output"])),
        ("trust_audit_result_schema", audit_trust(release["ring"])),
        (
            "trust_audit_result_schema",
            audit_trust(
                release["ring"], receipts=[release["dsse"], {}], at_time=2**32 - 1
            ),
        ),
    ]
    for name, value in reports:
        validator = jsonschema.Draft202012Validator(CONTRACT[name])
        validator.validate(value)
        for field in CONTRACT[name]["required"]:
            modified = copy.deepcopy(value)
            modified.pop(field)
            assert not validator.is_valid(modified), (name, field)


def test_bilingual_docs_preserve_all_versions_and_pages_copy_and_link(tmp_path):
    tokens = [
        "1.2.0",
        "stream sign",
        "export-intoto",
        "1.3.0",
        "policy check",
        "audit-diff",
        "1.4.0",
        "capsule pack",
        "sbom diff",
        "graph export",
        "1.5.0",
        "dataset stream-sign",
        "capsule inspect",
        "1.6.0",
        "attest cosign",
        "attest verify-quorum",
        "policy matrix",
        "1.7.0",
        "redact-proof create",
        "repro-check",
        "1.8.0",
        "trust audit",
        "bundle pack-airgap",
        "bundle verify-airgap",
    ]
    for name in (
        "README.md",
        "README_CN.md",
        "README_EN.md",
        "aegismark/web/studio.html",
    ):
        value = (ROOT / name).read_text(encoding="utf-8")
        assert all(token in value for token in tokens), name
    assert (ROOT / "README.md").read_bytes() == (ROOT / "README_CN.md").read_bytes()
    site = tmp_path / "site"
    build_pages_site(
        site, dashboard_source=ROOT / "examples/visual_audit_dashboard.html"
    )
    guide = site / "trust-audit-and-airgap-bundle.md"
    assert (
        guide.read_bytes()
        == (ROOT / "docs/TRUST_AUDIT_AND_AIRGAP_BUNDLE.md").read_bytes()
    )
    portal = (site / "index.html").read_text(encoding="utf-8")
    assert 'href="trust-audit-and-airgap-bundle.md"' in portal
    assert all(
        token in portal
        for token in (
            "1.8.0",
            "trust audit",
            "bundle pack-airgap",
            "bundle verify-airgap",
        )
    )
    manifest = json.loads((site / "site_manifest.json").read_bytes())
    assert (
        manifest["files"][guide.name]["sha256"]
        == hashlib.sha256(guide.read_bytes()).hexdigest()
    )
