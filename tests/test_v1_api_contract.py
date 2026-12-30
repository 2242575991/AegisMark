"""Frozen v1 command flags, SDK exports/signatures and protocol compatibility."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import inspect
import json
import re
from importlib.metadata import metadata
from pathlib import Path

import pytest

from aegismark import __all__, __version__
from aegismark.audit import STATUSES, audit_directory
from aegismark.cli import _parser
from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import PAYLOAD_SIZE
from aegismark.doctor import run_diagnostics
from aegismark.inspect import inspect_artifact
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.report.sarif import render_audit_sarif
from aegismark.trust import Keyring
from aegismark.web.trust import verify_trust_request

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "docs/schemas/v1-contract.json").read_bytes())
ADDITIONS = json.loads((ROOT / "docs/schemas/v1.1-additions.json").read_bytes())


def resolve(name):
    module, _, member = name.partition(":")
    value = importlib.import_module(module)
    for part in member.split(".") if member else ():
        value = getattr(value, part)
    return value


def parser_for(command):
    parser = _parser()
    for part in command.split():
        sub = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = sub.choices[part]
    return parser


def test_v1_frozen_contract_is_byte_for_byte_preserved():
    assert (
        hashlib.sha256(
            (ROOT / "docs/schemas/v1-contract.json").read_bytes()
        ).hexdigest()
        == ADDITIONS["baseline_sha256"]
    )
    assert len(CONTRACT["cli"]) == 56
    assert len(CONTRACT["signatures"]) == 100
    assert len(CONTRACT["exports"]) == 13


@pytest.mark.parametrize("command,fields", ADDITIONS["cli"].items())
def test_v11_cli_additions_are_explicitly_available(command, fields):
    actions = {a.dest: a for a in parser_for(command)._actions}
    assert set(fields) <= actions.keys()
    assert actions["path"].required


@pytest.mark.parametrize("name", ADDITIONS["public_callables_added"])
def test_v11_public_sdk_additions_are_explicitly_available(name):
    assert callable(resolve(name))
    module, _, member = name.partition(":")
    assert member.split(".")[0] in importlib.import_module(module).__all__


def test_v11_export_schemas_are_separate_and_json_additions_are_only_additive(tmp_path):
    from aegismark.trust import create_consistency_export, create_inclusion_export

    assert set(create_inclusion_export(["a" * 64], 0)) == set(
        ADDITIONS["inclusion_export_fields"]
    )
    assert set(create_consistency_export(["a" * 64], 0)) == set(
        ADDITIONS["consistency_export_fields"]
    )
    assert set(ADDITIONS["audit_json_fields_added"]) <= audit_directory(tmp_path).keys()
    formats = next(
        a.choices for a in parser_for("audit-dir")._actions if a.dest == "format"
    )
    assert set(ADDITIONS["audit_formats_added"]) <= set(formats)


@pytest.mark.parametrize("command", CONTRACT["cli"])
def test_v1_cli_flags_defaults_required_arguments_and_choices_remain_compatible(
    command,
) -> None:
    actions = {
        a.dest: a
        for a in parser_for(command)._actions
        if not isinstance(a, argparse._SubParsersAction)
    }
    expected = CONTRACT["cli"][command]
    for item in expected:
        actual = actions[item["dest"]]
        assert set(item["flags"]) <= set(actual.option_strings)
        assert actual.required == item["required"]
        assert actual.nargs == item["nargs"]
        default = (
            actual.default.as_posix()
            if isinstance(actual.default, Path)
            else actual.default
        )
        assert default == item["default"]
        assert getattr(actual.type, "__name__", None) == item["type"]
        if item["choices"] is not None:
            assert set(item["choices"]) <= set(actual.choices)
    old = {a["dest"] for a in expected}
    assert not any(a.required for dest, a in actions.items() if dest not in old)


@pytest.mark.parametrize("module", CONTRACT["exports"])
def test_v1_explicit_public_exports_remain_importable(module) -> None:
    actual = importlib.import_module(module)
    assert set(CONTRACT["exports"][module]) <= set(actual.__all__)
    assert all(hasattr(actual, name) for name in CONTRACT["exports"][module])
    assert len(actual.__all__) == len(set(actual.__all__))


@pytest.mark.parametrize("name", CONTRACT["signatures"])
def test_v1_callable_parameters_keep_names_kinds_and_defaults(name) -> None:
    actual = list(inspect.signature(resolve(name)).parameters.values())
    old = CONTRACT["signatures"][name]
    assert [p.name for p in actual[: len(old)]] == [p["name"] for p in old]
    for parameter, item in zip(actual, old, strict=False):
        assert parameter.kind.name == item["kind"]
        assert (parameter.default is inspect.Parameter.empty) == item["required"]
        if not item["required"]:
            assert repr(parameter.default) == item["default"]
    assert all(
        p.kind is inspect.Parameter.KEYWORD_ONLY
        and p.default is not inspect.Parameter.empty
        for p in actual[len(old) :]
    )


def test_release_metadata_is_stable_and_consistent() -> None:
    assert __version__ == "1.10.0" and __all__ == ["__version__"]
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text(
        encoding="utf-8"
    )
    assert f"version: {__version__}" in (ROOT / "CITATION.cff").read_text(
        encoding="utf-8"
    )
    assert "Development Status :: 5 - Production/Stable" in metadata(
        "aegismark"
    ).get_all("Classifier")
    for name in ("README.md", "README_EN.md", "CHANGELOG.md", "docs/API_STABILITY.md"):
        assert __version__ in (ROOT / name).read_text(encoding="utf-8")


def test_existing_payload_and_canonical_json_protocols_are_unchanged() -> None:
    assert PAYLOAD_SIZE == 21
    assert canonical_json({"b": 2, "a": "é"}) == b'{"a":"\xc3\xa9","b":2}'
    assert STATUSES == (
        "verified",
        "tampered",
        "unsigned",
        "unverified",
        "error",
        "unsupported",
        "skipped",
    )


def test_json_audit_inspection_and_sarif_wire_contracts(tmp_path) -> None:
    artifact = tmp_path / "original.pdf"
    artifact.write_bytes(
        embed_pdf(make_minimal_pdf(), "contract-key", "Publisher", timestamp=0)
    )
    report = inspect_artifact(artifact, "contract-key")
    assert report["schema_version"] == 1 and report["verification_passed"]
    assert report["verification_scope"] == "exact-pdf-bytes"
    assert isinstance(report["receipt"], dict)
    assert report["receipt"]["statement"]["kind"] == "pdf"
    audit = audit_directory(tmp_path, "contract-key")
    assert audit["schema_version"] == 1 and audit["path_base"] == "audit-directory"
    assert audit["files"][0]["status"] == "verified"
    sarif = json.loads(render_audit_sarif(audit))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"] == []


def test_schema_documents_and_diagnostic_api_are_part_of_the_contract() -> None:
    assert CONTRACT["major_version"] == 1
    assert "doctor" in CONTRACT["cli"] and "audit-dir" in CONTRACT["cli"]
    assert (
        "sarif"
        in next(a for a in CONTRACT["cli"]["audit-dir"] if a["dest"] == "format")[
            "choices"
        ]
    )
    assert callable(run_diagnostics)
    assert (
        "deprecat"
        in (ROOT / "docs/API_STABILITY.md").read_text(encoding="utf-8").lower()
    )


def test_keyring_and_checkpoint_v1_round_trip_without_new_schema_versions() -> None:
    result = verify_trust_request({"demo": True})
    inputs = result["demo_inputs"]
    policy = Keyring.from_json(canonical_json(inputs["keyring"]))
    assert policy.to_dict()["schema_version"] == 1
    assert set(inputs["checkpoint"]) == {
        "tree_size",
        "merkle_root",
        "timestamp",
        "signer_key_id",
        "signature_b64",
    }
    assert result["schema_version"] == 1 and result["inclusion"]["verification_passed"]


def test_sarif_workflow_runs_at_checkout_root_and_uploads_on_audit_errors() -> None:
    source = (ROOT / "docs/SARIF.md").read_text(encoding="utf-8")
    assert re.search(r"aegismark audit-dir \. .*--format sarif", source)
    assert "security-events: write" in source and "if: always()" in source
    assert "github/codeql-action/upload-sarif@v4" in source
