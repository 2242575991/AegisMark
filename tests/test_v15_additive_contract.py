"""Five frozen baselines, full additive signatures and v1.5 wire-schema parity."""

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

from aegismark.capsule import inspect_capsule_metadata, pack_capsule
from aegismark.cli import _parser
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.dataset_stream import (
    _validate_statement,
    profile_jsonl_corpus,
    stream_sign_jsonl,
)
from scripts.build_pages_site import build_pages_site

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "docs/schemas/v1.5-additions.json").read_bytes())


@pytest.mark.parametrize("name,parameters", CONTRACT["signatures"].items())
def test_full_additive_signatures_are_frozen(name, parameters):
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
    assert actual == parameters


def test_freeze_covers_all_new_exports_and_all_earlier_additions():
    expected = set(CONTRACT["public_callables_added"])
    for version in ("1.1", "1.2", "1.3", "1.4"):
        expected.update(
            json.loads(
                (
                    ROOT / "docs/schemas" / ("v" + version + "-additions.json")
                ).read_bytes()
            )["public_callables_added"]
        )
    assert set(CONTRACT["signatures"]) == expected
    for name in CONTRACT["public_callables_added"]:
        module, member = name.split(":")
        assert member in importlib.import_module(module).__all__


@pytest.mark.parametrize("filename,digest", CONTRACT["frozen_contract_sha256"].items())
def test_five_earlier_contracts_remain_byte_identical(filename, digest):
    assert (
        hashlib.sha256((ROOT / "docs/schemas" / filename).read_bytes()).hexdigest()
        == digest
    )
    assert len(CONTRACT["frozen_contract_sha256"]) == 5


@pytest.mark.parametrize("command,fields", CONTRACT["cli"].items())
def test_additive_command_fields(command, fields):
    parser = _parser()
    for part in command.split():
        sub = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = sub.choices[part]
    assert set(fields) <= {a.dest for a in parser._actions}
    choices = {a.dest: a.choices for a in parser._actions}
    if command == "graph export":
        assert tuple(choices["format"]) == ("json", "mermaid", "dot", "html")


@pytest.mark.parametrize("name", [n for n in CONTRACT if n.endswith("_schema")])
def test_new_schemas_are_draft202012(name):
    assert CONTRACT[name]["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    jsonschema.Draft202012Validator.check_schema(CONTRACT[name])


@pytest.fixture
def emitted(tmp_path):
    root = tmp_path / "assets"
    root.mkdir()
    path = root / "corpus.jsonl"
    path.write_bytes(b'{"id":1}\n{}\n{"id":1}\n')
    signed = stream_sign_jsonl(path, "key", timestamp=0)
    sidecar = json.loads(Path(signed["output"]).read_bytes())
    profile = profile_jsonl_corpus(path)
    capsule = tmp_path / "release.aegismark-capsule.zip"
    pack_capsule(root, capsule, secret="key")
    return path, sidecar, profile, capsule


def test_all_new_emitted_wire_formats_validate(emitted):
    _, sidecar, profile, capsule = emitted
    for name, data in (
        ("dataset_stream_sidecar_schema", sidecar),
        ("corpus_profile_schema", profile),
        ("capsule_inspection_schema", inspect_capsule_metadata(capsule)),
        ("capsule_inspection_schema", inspect_capsule_metadata(capsule, secret="key")),
        (
            "capsule_inspection_schema",
            inspect_capsule_metadata(capsule, secret="wrong"),
        ),
        (
            "capsule_inspection_schema",
            inspect_capsule_metadata(capsule.with_name("missing.zip")),
        ),
    ):
        jsonschema.Draft202012Validator(CONTRACT[name]).validate(data)


@pytest.mark.parametrize(
    "value",
    [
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
        "valid.jsonl",
        "作品.jsonl",
        "a b",
        "a\nb",
        "a\x00b",
    ],
)
def test_nonblank_schema_pattern_matches_runtime_file_name(emitted, value):
    _, sidecar, _, _ = emitted
    modified = copy.deepcopy(sidecar)
    statement = modified["provenance"]["statement"]
    statement["file_name"] = value
    try:
        _validate_statement(statement)
        runtime = True
    except (ValueError, TypeError):
        runtime = False
    schema = CONTRACT["dataset_stream_sidecar_schema"]
    field = schema["properties"]["provenance"]["oneOf"][0]["properties"]["statement"][
        "properties"
    ]["file_name"]
    assert field["pattern"] == r"\S"
    assert jsonschema.Draft202012Validator(schema).is_valid(modified) == runtime


@pytest.mark.parametrize(
    "field", ["row_count", "timestamp", "file_size", "max_line_bytes"]
)
@pytest.mark.parametrize("value", [None, "0", True, False, -1, 2**64])
def test_new_statement_scalar_types_match_runtime(emitted, field, value):
    _, sidecar, _, _ = emitted
    modified = copy.deepcopy(sidecar)
    statement = modified["provenance"]["statement"]
    statement[field] = value
    with pytest.raises(ValueError):
        _validate_statement(statement)
    assert not jsonschema.Draft202012Validator(
        CONTRACT["dataset_stream_sidecar_schema"]
    ).is_valid(modified)


def test_ed25519_sidecar_and_inventory_wire_formats(tmp_path):
    root = tmp_path / "assets"
    root.mkdir()
    path = root / "rows.jsonl"
    path.write_bytes(b"{}\n")
    private, public, _ = generate_ed25519_keypair()
    signed = stream_sign_jsonl(path, signing_key=private, timestamp=0)
    jsonschema.Draft202012Validator(CONTRACT["dataset_stream_sidecar_schema"]).validate(
        json.loads(Path(signed["output"]).read_bytes())
    )
    capsule = tmp_path / "release.aegismark-capsule.zip"
    pack_capsule(root, capsule, signing_key=private)
    report = inspect_capsule_metadata(capsule, public_key=public)
    assert report["verification_passed"]
    jsonschema.Draft202012Validator(CONTRACT["capsule_inspection_schema"]).validate(
        report
    )


def test_readmes_studio_and_portal_keep_all_release_tokens(tmp_path):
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
    )
    for name in (
        "README.md",
        "README_CN.md",
        "README_EN.md",
        "aegismark/web/studio.html",
    ):
        content = (ROOT / name).read_text(encoding="utf-8")
        assert all(t in content for t in tokens), name
    assert (ROOT / "README.md").read_bytes() == (ROOT / "README_CN.md").read_bytes()
    result = build_pages_site(
        tmp_path / "site",
        dashboard_source=ROOT / "examples/visual_audit_dashboard.html",
    )
    destination = Path(result["output_dir"])
    assert (destination / "streaming-dataset-and-lineage-html.md").read_bytes() == (
        ROOT / "docs/STREAMING_DATASET_AND_LINEAGE_HTML.md"
    ).read_bytes()
    portal = (destination / "index.html").read_text(encoding="utf-8")
    assert "dataset stream-sign" in portal and "capsule inspect" in portal
    assert 'href="lineage-explorer.html"' in portal
    demo = (destination / "lineage-explorer.html").read_text(encoding="utf-8")
    assert "caller-supplied-audit-snapshot" in demo and "Example metadata only" in demo
