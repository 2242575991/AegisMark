"""Six frozen contracts, complete signatures and nonblank wire/runtime parity."""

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

from aegismark.attest import export_intoto
from aegismark.cli import _parser
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.policy_matrix import evaluate_policy_matrix, validate_policy_profiles
from aegismark.quorum import cosign_intoto, validate_quorum_policy, verify_quorum
from aegismark.stream import sign_stream
from scripts.build_pages_site import build_pages_site
from scripts.freeze_v16_contract import build_contract

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "docs/schemas/v1.6-additions.json").read_bytes())
VALUES = [
    None,
    0,
    True,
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
    "a b",
    "a\nb",
    "a\x00b",
]


def test_contract_is_reproducible_and_contains_all_prior_additive_signatures():
    assert build_contract() == CONTRACT
    expected = set(CONTRACT["public_callables_added"])
    for minor in range(1, 6):
        earlier = json.loads(
            (ROOT / f"docs/schemas/v1.{minor}-additions.json").read_bytes()
        )
        expected.update(earlier["public_callables_added"])
    assert set(CONTRACT["signatures"]) == expected
    for name in CONTRACT["public_callables_added"]:
        module, member = name.split(":")
        assert member in importlib.import_module(module).__all__


@pytest.mark.parametrize("name,expected", CONTRACT["signatures"].items())
def test_full_callable_signatures(name, expected):
    module, member = name.split(":")
    value = importlib.import_module(module)
    for part in member.split("."):
        value = getattr(value, part)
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
        for p in inspect.signature(value).parameters.values()
    ]
    assert actual == expected


@pytest.mark.parametrize("name,expected", CONTRACT["frozen_contract_sha256"].items())
def test_all_six_frozen_contracts_are_byte_identical(name, expected):
    assert len(CONTRACT["frozen_contract_sha256"]) == 6
    assert (
        hashlib.sha256((ROOT / "docs/schemas" / name).read_bytes()).hexdigest()
        == expected
    )


@pytest.mark.parametrize("command,fields", CONTRACT["cli"].items())
def test_additive_cli_fields(command, fields):
    parser = _parser()
    for part in command.split():
        sub = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = sub.choices[part]
    assert set(fields) <= {a.dest for a in parser._actions}


@pytest.mark.parametrize("name", [k for k in CONTRACT if k.endswith("_schema")])
def test_schemas_are_valid_draft202012(name):
    assert CONTRACT[name]["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    jsonschema.Draft202012Validator.check_schema(CONTRACT[name])


@pytest.mark.parametrize("field", ["profile", "owner", "role", "required-role"])
@pytest.mark.parametrize("value", VALUES)
def test_nonblank_patterns_match_runtime_including_unicode_whitespace(field, value):
    kid = "a" * 16
    if field == "profile":
        # JSON object keys are necessarily strings; use a value-only field schema
        # for nonstring inputs, which runtime name validation also rejects.
        validator = validate_policy_profiles
        schema = CONTRACT["policy_profiles_schema"]["propertyNames"]
        policy = (
            {value: {"require_all_verified": True}} if isinstance(value, str) else None
        )
    else:
        validator = validate_quorum_policy
        root = CONTRACT["quorum_policy_schema"]["properties"]
        entry = root["signer_metadata"]["additionalProperties"]["properties"]
        if field == "owner":
            schema = entry["owner"]
            policy = {"signer_metadata": {kid: {"owner": value}}}
        elif field == "role":
            schema = entry["roles"]["items"]
            policy = {"signer_metadata": {kid: {"roles": [value]}}}
        else:
            schema = root["required_roles"]["items"]
            policy = {"required_roles": [value]}
    assert schema["pattern"] == r"\S"
    try:
        validator(policy)
        accepted = True
    except (ValueError, TypeError):
        accepted = False
    assert jsonschema.Draft202012Validator(schema).is_valid(value) == accepted


@pytest.mark.parametrize(
    "field",
    [
        "require_all_verified",
        "require_keyring_trust",
        "allowed_algorithms",
        "required_key_ids",
        "forbidden_key_ids",
        "allowed_modalities",
        "max_unsigned_count",
        "max_tampered_count",
        "min_watermark_confidence",
        "schema_version",
    ],
)
@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        0,
        -1,
        1,
        2,
        0.5,
        "",
        " ",
        "Ed25519",
        [],
        ["Ed25519"],
        [""],
        [" "],
        ["Ed25519", "Ed25519"],
        {},
    ],
)
def test_existing_policy_rule_types_have_matrix_schema_runtime_parity(field, value):
    profile = {"prod": {"require_all_verified": True, field: value}}
    try:
        validate_policy_profiles(profile)
        accepted = True
    except (ValueError, TypeError):
        accepted = False
    assert (
        jsonschema.Draft202012Validator(CONTRACT["policy_profiles_schema"]).is_valid(
            profile
        )
        == accepted
    )


@pytest.mark.parametrize(
    "field",
    [
        "threshold",
        "distinct_owners",
        "fail_on_revoked_cosigner",
        "required_roles",
        "signer_metadata",
    ],
)
@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        0,
        -1,
        1,
        128,
        129,
        "x",
        [],
        {},
        ["review"],
        [" "],
        ["review", "review"],
    ],
)
def test_quorum_config_types_and_bounds_match_schema(field, value):
    config = {field: value}
    try:
        validate_quorum_policy(config)
        accepted = True
    except (ValueError, TypeError):
        accepted = False
    assert (
        jsonschema.Draft202012Validator(CONTRACT["quorum_policy_schema"]).is_valid(
            config
        )
        == accepted
    )


def test_emitted_success_and_failure_wire_formats_validate(tmp_path):
    private, public, _ = generate_ed25519_keypair()
    witness_private, witness_public, _ = generate_ed25519_keypair()
    artifact = tmp_path / "model.bin"
    artifact.write_bytes(b"test fixture bytes")
    receipt = sign_stream(artifact, "fixture", timestamp=0)["provenance"]
    envelope = export_intoto(receipt, private, secret="fixture")
    cosigned = cosign_intoto(envelope, witness_private, public_keys=[public])
    report = evaluate_policy_matrix(
        {"dev": {"max_tampered_count": 0}, "prod": {"require_all_verified": True}},
        {"audit": {"files": [{"path": "unsigned", "status": "unsigned"}]}},
    )
    records = [
        ("cosigned_envelope_schema", cosigned),
        ("policy_matrix_schema", report),
        (
            "quorum_result_schema",
            verify_quorum(cosigned, threshold=2, public_keys=[public, witness_public]),
        ),
        (
            "quorum_result_schema",
            verify_quorum(cosigned, threshold=3, public_keys=[public]),
        ),
        ("quorum_result_schema", verify_quorum({})),
        ("quorum_result_schema", verify_quorum(cosigned, threshold=True)),
    ]
    for name, record in records:
        jsonschema.Draft202012Validator(CONTRACT[name]).validate(record)
    # An already valid output must reject missing required protocol fields.
    for name, record in records[:2]:
        for field in CONTRACT[name]["required"]:
            modified = copy.deepcopy(record)
            modified.pop(field)
            assert not jsonschema.Draft202012Validator(CONTRACT[name]).is_valid(
                modified
            )


def test_readmes_studio_and_pages_preserve_all_release_tokens(tmp_path):
    tokens = (
        "1.2.0",
        "stream sign",
        "export-intoto",
        "--format html",
        "1.3.0",
        "dataset sign",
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
    )
    for name in (
        "README.md",
        "README_CN.md",
        "README_EN.md",
        "aegismark/web/studio.html",
    ):
        content = (ROOT / name).read_text(encoding="utf-8")
        assert all(token in content for token in tokens), name
    assert (ROOT / "README.md").read_bytes() == (ROOT / "README_CN.md").read_bytes()
    output = tmp_path / "site"
    build_pages_site(
        output, dashboard_source=ROOT / "examples/visual_audit_dashboard.html"
    )
    assert (output / "quorum-and-policy-matrix.md").read_bytes() == (
        ROOT / "docs/QUORUM_AND_POLICY_MATRIX.md"
    ).read_bytes()
    portal = (output / "index.html").read_text(encoding="utf-8")
    assert 'href="quorum-and-policy-matrix.md"' in portal
    assert all(
        token in portal
        for token in ("attest cosign", "attest verify-quorum", "policy matrix")
    )
