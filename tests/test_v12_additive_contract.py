"""Published v1.2 schemas, SDK exports and additive CLI definitions agree."""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib
import json
from pathlib import Path

import jsonschema
import pytest

from aegismark.attest import export_intoto
from aegismark.cli import _parser
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.stream import sign_stream

ROOT = Path(__file__).resolve().parents[1]
ADDITIONS = json.loads((ROOT / "docs/schemas/v1.2-additions.json").read_bytes())


@pytest.mark.parametrize("command,fields", ADDITIONS["cli"].items())
def test_new_cli_paths_and_documented_flags(command, fields):
    parser = _parser()
    for part in command.split():
        parent = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = parent.choices[part]
    assert set(fields) <= {action.dest for action in parser._actions}


@pytest.mark.parametrize("name", ADDITIONS["public_callables_added"])
def test_new_sdk_exports_are_explicit_and_callable(name):
    module_name, member = name.split(":")
    module = importlib.import_module(module_name)
    assert member in module.__all__ and callable(getattr(module, member))


@pytest.mark.parametrize(
    "schema",
    ["stream_sidecar_schema", "dsse_envelope_schema", "intoto_statement_schema"],
)
def test_published_new_wire_schemas_are_valid(schema):
    jsonschema.Draft202012Validator.check_schema(ADDITIONS[schema])


@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_generated_formats_validate_against_published_schemas(tmp_path, algorithm):
    private, _, _ = generate_ed25519_keypair()
    artifact = tmp_path / "model.bin"
    artifact.write_bytes(b"original model fixture")
    signed = sign_stream(
        artifact,
        **({"secret": "fixture"} if algorithm == "hmac" else {"signing_key": private}),
    )
    sidecar = json.loads(Path(signed["output"]).read_bytes())
    envelope = export_intoto(signed["output"], private, secret="fixture")
    statement = json.loads(base64.b64decode(envelope["payload"]))
    for name, value in (
        ("stream_sidecar_schema", sidecar),
        ("dsse_envelope_schema", envelope),
        ("intoto_statement_schema", statement),
    ):
        jsonschema.Draft202012Validator(ADDITIONS[name]).validate(value)


def test_both_earlier_contract_documents_are_byte_preserved():
    assert (
        hashlib.sha256(
            (ROOT / "docs/schemas/v1-contract.json").read_bytes()
        ).hexdigest()
        == ADDITIONS["baseline_sha256"]
    )
    assert (
        hashlib.sha256(
            (ROOT / "docs/schemas/v1.1-additions.json").read_bytes()
        ).hexdigest()
        == ADDITIONS["v11_additions_sha256"]
    )
    assert ADDITIONS["existing_report_formats_unchanged"] == [
        "json",
        "sarif",
        "junit",
        "markdown",
    ]


def test_release_guides_and_packaged_studio_expose_new_capabilities():
    for name in (
        "README.md",
        "README_CN.md",
        "README_EN.md",
        "aegismark/web/studio.html",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        for value in ("1.2.0", "stream sign", "export-intoto", "--format html"):
            assert value in text, (name, value)
    portal = (ROOT / "scripts/build_pages_site.py").read_text(encoding="utf-8")
    assert (
        'id="streaming-provenance"' in portal
        and 'href="streaming-provenance.md"' in portal
    )
