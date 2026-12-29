"""Full additive signature freeze, exact old contracts and scalar schema parity."""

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

from aegismark.capsule import _safe_name, _validate_manifest, pack_capsule
from aegismark.cli import _parser
from aegismark.graph import build_lineage_graph
from aegismark.policy import _validate_policy
from aegismark.sbom import diff_sboms, normalize_sbom
from aegismark.sbom.governance import _text

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "docs/schemas/v1.4-additions.json").read_bytes())
BLANKS = ["", " ", "\t", "\n", "\r\n", "\u00a0", "\u2003", "\u2028", " \t\n "]


def resolve(name):
    module, member = name.split(":")
    value = importlib.import_module(module)
    for part in member.split("."):
        value = getattr(value, part)
    return value


@pytest.mark.parametrize("name,parameters", CONTRACT["signatures"].items())
def test_full_additive_callable_signatures_frozen(name, parameters):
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
        for p in inspect.signature(resolve(name)).parameters.values()
    ]
    assert actual == parameters


def test_signature_freeze_covers_every_published_additive_callable():
    expected = set(CONTRACT["public_callables_added"])
    for filename in (
        "v1.1-additions.json",
        "v1.2-additions.json",
        "v1.3-additions.json",
    ):
        expected.update(
            json.loads((ROOT / "docs/schemas" / filename).read_bytes())[
                "public_callables_added"
            ]
        )
    assert set(CONTRACT["signatures"]) == expected
    for name in CONTRACT["public_callables_added"]:
        module, member = name.split(":")
        assert member in importlib.import_module(module).__all__


@pytest.mark.parametrize("filename,digest", CONTRACT["frozen_contract_sha256"].items())
def test_all_four_earlier_contracts_remain_byte_identical(filename, digest):
    assert (
        hashlib.sha256((ROOT / "docs/schemas" / filename).read_bytes()).hexdigest()
        == digest
    )


@pytest.mark.parametrize("command,fields", CONTRACT["cli"].items())
def test_additive_v14_cli_contract(command, fields):
    parser = _parser()
    for part in command.split():
        sub = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = sub.choices[part]
    assert set(fields) <= {a.dest for a in parser._actions}


@pytest.mark.parametrize("name", [k for k in CONTRACT if k.endswith("_schema")])
def test_new_schemas_are_valid_draft202012(name):
    jsonschema.Draft202012Validator.check_schema(CONTRACT[name])


PATH_VALUES = [
    None,
    0,
    True,
    [],
    {},
    *BLANKS,
    "../x",
    "/x",
    "C:x",
    "a\\b",
    "a//b",
    "a/./b",
    "a/../b",
    "a/",
    "NUL",
    "con.txt",
    "a/COM1.json",
    "AUX",
    "a.",
    "a ",
    "a./b",
    "a /b",
    "a\x00b",
    "a\x7fb",
    "a" * 1025,
    "artifact.bin",
    "目录/作品.json",
    "a b/c",
    "com0.txt",
    'complex[quotes]"file',
]


@pytest.mark.parametrize("value", PATH_VALUES)
def test_manifest_path_schema_and_runtime_have_strict_scalar_parity(value):
    validator = jsonschema.Draft202012Validator(
        CONTRACT["capsule_manifest_schema"]["$defs"]["relative_path"]
    )
    try:
        _safe_name(value)
        runtime = True
    except ValueError:
        runtime = False
    assert validator.is_valid(value) == runtime


@pytest.mark.parametrize(
    "value", [None, 2, True, [], {}, *BLANKS, "value", "作品", "a\nb"]
)
def test_normalized_nonblank_string_schema_and_runtime_parity(value):
    validator = jsonschema.Draft202012Validator(
        CONTRACT["normalized_component_schema"]["properties"]["name"]
    )
    try:
        _text(value, "name")
        runtime = True
    except ValueError:
        runtime = False
    assert validator.is_valid(value) == runtime


@pytest.mark.parametrize(
    "field",
    [
        "allowed_algorithms",
        "required_key_ids",
        "forbidden_key_ids",
        "allowed_modalities",
    ],
)
@pytest.mark.parametrize("value", [*BLANKS, None, 7, True, "Ed25519"])
def test_policy_string_schema_runtime_parity(field, value):
    data = {field: [value]}
    try:
        _validate_policy(data)
        runtime = True
    except ValueError:
        runtime = False
    assert (
        jsonschema.Draft202012Validator(CONTRACT["policy_schema"]).is_valid(data)
        == runtime
    )


@pytest.mark.parametrize("value", [True, False, -1, 2**32, "0", None, 0, 2**32 - 1])
def test_manifest_timestamp_schema_runtime_parity(tmp_path, value):
    root = tmp_path / "assets"
    root.mkdir()
    (root / "asset").write_bytes(b"original")
    signed = pack_capsule(
        root, tmp_path / "release.aegismark-capsule.zip", secret="key"
    )
    data = signed["manifest"]["statement"]
    data["timestamp"] = value
    try:
        _validate_manifest(data)
        runtime = True
    except ValueError:
        runtime = False
    assert (
        jsonschema.Draft202012Validator(CONTRACT["capsule_manifest_schema"]).is_valid(
            data
        )
        == runtime
    )


def test_all_new_emitted_wire_formats_validate(tmp_path):
    root = tmp_path / "assets"
    root.mkdir()
    (root / "asset").write_bytes(b"original")
    signed = pack_capsule(
        root, tmp_path / "release.aegismark-capsule.zip", secret="key"
    )
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{"name": "fixture", "version": "1"}],
    }
    for name, value in (
        ("capsule_manifest_schema", signed["manifest"]["statement"]),
        ("normalized_component_schema", normalize_sbom(document)[0]),
        ("sbom_diff_schema", diff_sboms(document, document)),
        (
            "lineage_graph_schema",
            build_lineage_graph({"files": [{"path": "asset", "status": "unsigned"}]}),
        ),
    ):
        jsonschema.Draft202012Validator(CONTRACT[name]).validate(value)


@pytest.mark.parametrize("field", ["id", "name", "version", "licenses"])
@pytest.mark.parametrize("blank", BLANKS)
def test_new_component_schema_rejects_whitespace_rejected_by_normalizer(field, blank):
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "fixture",
                "version": "1",
                "licenses": [{"license": {"id": "MIT"}}],
            }
        ],
    }
    normalized = normalize_sbom(document)[0]
    normalized[field] = [blank] if field == "licenses" else blank
    assert not jsonschema.Draft202012Validator(
        CONTRACT["normalized_component_schema"]
    ).is_valid(normalized)
    invalid = copy.deepcopy(document)
    component = invalid["components"][0]
    if field == "licenses":
        component["licenses"][0]["license"]["id"] = blank
    else:
        component["name" if field == "id" else field] = blank
    with pytest.raises(ValueError):
        normalize_sbom(invalid)
