"""Seven immutable baselines, complete signatures and wire/runtime parity."""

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

from aegismark.cli import _parser
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.redacted_proof import (
    cosign_redacted_proof,
    create_redacted_proof,
    verify_redacted_proof,
)
from aegismark.repro_check import compare_artifacts, validate_repro_policy
from scripts.build_pages_site import build_pages_site
from scripts.freeze_v17_contract import build_contract

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "docs/schemas/v1.7-additions.json").read_bytes())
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
    "/timestamp",
    "/metadata/timestamp",
    "/path",
    "/metadata/build_path",
    "/payload/timestamp",
    "/watermark/path",
    "/data/timestamp",
    "/subject/path",
    "/SIG/timestamp",
    "/a~2b/path",
    "/a~1b/path",
    "/creationDate",
    "/Timestamp",
    "/unknown",
    "/bit_error/path",
    "/raw_ber/path",
]


def test_contract_reproduction_and_union_of_all_prior_additive_signatures():
    assert build_contract() == CONTRACT
    names = set(CONTRACT["public_callables_added"])
    for minor in range(1, 7):
        earlier = json.loads(
            (ROOT / f"docs/schemas/v1.{minor}-additions.json").read_bytes()
        )
        names.update(earlier["public_callables_added"])
    assert set(CONTRACT["signatures"]) == names
    for name in CONTRACT["public_callables_added"]:
        module, member = name.split(":")
        assert member in importlib.import_module(module).__all__
        assert CONTRACT["typed_signatures_added"][name] == str(
            inspect.signature(getattr(importlib.import_module(module), member))
        )


@pytest.mark.parametrize("name,expected", CONTRACT["signatures"].items())
def test_every_frozen_parameter_default_kind_and_required_status(name, expected):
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
def test_all_seven_prior_contracts_are_byte_identical(name, expected):
    assert len(CONTRACT["frozen_contract_sha256"]) == 7
    assert (
        hashlib.sha256((ROOT / "docs/schemas" / name).read_bytes()).hexdigest()
        == expected
    )


@pytest.mark.parametrize("command,fields", CONTRACT["cli"].items())
def test_additive_cli_options_exist(command, fields):
    parser = _parser()
    for part in command.split():
        sub = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = sub.choices[part]
    assert set(fields) <= {a.dest for a in parser._actions}


@pytest.mark.parametrize("name", [k for k in CONTRACT if k.endswith("_schema")])
def test_schemas_are_draft202012(name):
    assert CONTRACT[name]["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    jsonschema.Draft202012Validator.check_schema(CONTRACT[name])


@pytest.mark.parametrize("field", ["volatile_timestamps", "volatile_paths"])
@pytest.mark.parametrize("value", VALUES)
def test_nonblank_pointer_patterns_and_semantics_match_runtime(field, value):
    schema = CONTRACT["repro_policy_schema"]["properties"][field]["items"]
    assert schema["pattern"] == r"\S"
    try:
        validate_repro_policy({field: [value]})
        accepted = True
    except (ValueError, TypeError):
        accepted = False
    assert jsonschema.Draft202012Validator(schema).is_valid(value) == accepted


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        0,
        1,
        2,
        "",
        " ",
        "yes",
        [],
        {},
        ["/timestamp"],
        ["/path"],
        ["/path", "/path"],
        ["/payload/path"],
    ],
)
@pytest.mark.parametrize(
    "field", ["volatile_timestamps", "volatile_paths", "archive_timestamps"]
)
def test_policy_field_types_and_limits_match_wire_schema(field, value):
    config = {field: value}
    try:
        validate_repro_policy(config)
        accepted = True
    except (ValueError, TypeError):
        accepted = False
    assert (
        jsonschema.Draft202012Validator(CONTRACT["repro_policy_schema"]).is_valid(
            config
        )
        == accepted
    )


def test_emitted_success_failure_proof_and_report_shapes_validate():
    private, public, _ = generate_ed25519_keypair()
    witness, witness_public, _ = generate_ed25519_keypair()
    proof = create_redacted_proof(
        {"owner": "Publisher", "secret": [None, True, 1, 1.5, "text", {}, []]},
        private,
        disclose=[""],
    )
    cosigned = cosign_redacted_proof(proof, witness, public_keys=[public])
    records = [
        ("redacted_proof_schema", proof),
        ("redacted_proof_schema", cosigned),
        (
            "redacted_verification_schema",
            verify_redacted_proof(proof, public_keys=[public]),
        ),
        (
            "redacted_verification_schema",
            verify_redacted_proof(
                cosigned, public_keys=[public, witness_public], threshold=2
            ),
        ),
        ("redacted_verification_schema", verify_redacted_proof(proof)),
        ("redacted_verification_schema", verify_redacted_proof({})),
        ("repro_result_schema", compare_artifacts({"digest": "a"}, {"digest": "b"})),
        ("repro_result_schema", compare_artifacts({}, {})),
        (
            "repro_result_schema",
            compare_artifacts(
                {"timestamp": 0},
                {"timestamp": 1},
                policy={"volatile_timestamps": ["/timestamp"]},
            ),
        ),
    ]
    for name, value in records:
        validator = jsonschema.Draft202012Validator(CONTRACT[name])
        validator.validate(value)
        for field in CONTRACT[name]["required"]:
            modified = copy.deepcopy(value)
            modified.pop(field)
            assert not validator.is_valid(modified)


def test_readmes_studio_pages_and_bilingual_guide_preserve_all_release_tokens(tmp_path):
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
        "1.7.0",
        "redact-proof create",
        "repro-check",
    )
    for name in (
        "README.md",
        "README_CN.md",
        "README_EN.md",
        "aegismark/web/studio.html",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert all(token in text for token in tokens), name
    assert (ROOT / "README.md").read_bytes() == (ROOT / "README_CN.md").read_bytes()
    output = tmp_path / "site"
    build_pages_site(
        output, dashboard_source=ROOT / "examples/visual_audit_dashboard.html"
    )
    guide = output / "selective-disclosure-and-reproducibility.md"
    assert (
        guide.read_bytes()
        == (ROOT / "docs/SELECTIVE_DISCLOSURE_AND_REPRODUCIBILITY.md").read_bytes()
    )
    portal = (output / "index.html").read_text(encoding="utf-8")
    assert 'href="selective-disclosure-and-reproducibility.md"' in portal
    assert all(
        token in portal
        for token in (
            "redact-proof create",
            "redact-proof verify",
            "redact-proof cosign",
            "repro-check",
            "1.7.0",
        )
    )
    manifest = json.loads((output / "site_manifest.json").read_bytes())
    assert (
        manifest["files"][guide.name]["sha256"]
        == hashlib.sha256(guide.read_bytes()).hexdigest()
    )
