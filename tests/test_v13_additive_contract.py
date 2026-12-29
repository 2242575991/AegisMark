"""The v1.3 wire formats, additive CLI and all prior frozen contracts agree."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
from pathlib import Path

import jsonschema
import pytest

from aegismark.audit_diff import diff_audits
from aegismark.cli import _parser
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.dataset import _markers, sign_dataset, watermark_dataset
from aegismark.policy import check_policy
from scripts.build_pages_site import build_pages_site

ROOT = Path(__file__).resolve().parents[1]
ADDITIONS = json.loads((ROOT / "docs/schemas/v1.3-additions.json").read_bytes())


@pytest.mark.parametrize("command,fields", ADDITIONS["cli"].items())
def test_v13_cli_paths_are_additive(command, fields):
    parser = _parser()
    for part in command.split():
        parent = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = parent.choices[part]
    assert set(fields) <= {action.dest for action in parser._actions}


@pytest.mark.parametrize("name", ADDITIONS["public_callables_added"])
def test_v13_sdk_exports(name):
    module_name, member = name.split(":")
    module = importlib.import_module(module_name)
    assert member in module.__all__ and callable(getattr(module, member))


@pytest.mark.parametrize("name,expected", ADDITIONS["frozen_contract_sha256"].items())
def test_all_earlier_contracts_preserved_byte_for_byte(name, expected):
    assert (
        hashlib.sha256((ROOT / "docs/schemas" / name).read_bytes()).hexdigest()
        == expected
    )


@pytest.mark.parametrize(
    "name", [name for name in ADDITIONS if name.endswith("_schema")]
)
def test_published_v13_schemas_are_well_formed(name):
    jsonschema.Draft202012Validator.check_schema(ADDITIONS[name])


@pytest.mark.parametrize("algorithm", ("hmac", "ed25519"))
def test_emitted_v13_protocols_validate(tmp_path, algorithm):
    private, _, _ = generate_ed25519_keypair()
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_bytes(b'{"text":"fixture"}\n')
    signed = sign_dataset(
        corpus,
        **({"secret": "key"} if algorithm == "hmac" else {"signing_key": private}),
        timestamp=0,
    )
    marked = tmp_path / "marked.jsonl"
    watermark_dataset(
        corpus,
        output=marked,
        columns=["text"],
        **({"secret": "key"} if algorithm == "hmac" else {"signing_key": private}),
        timestamp=0,
    )
    watermark = _markers(json.loads(marked.read_bytes())["text"])[0]["statement"]
    policy = {"require_all_verified": True, "max_unsigned_count": 0}
    evidence = {
        "files": [{"path": "asset.pdf", "modality": "pdf", "status": "unsigned"}]
    }
    for schema, value in (
        ("dataset_sidecar_schema", json.loads(Path(signed["output"]).read_bytes())),
        ("watermark_statement_schema", watermark),
        ("policy_schema", policy),
        ("policy_result_schema", check_policy(policy, evidence)),
        ("audit_diff_schema", diff_audits(evidence, evidence)),
    ):
        jsonschema.Draft202012Validator(ADDITIONS[schema]).validate(value)


def test_v13_portal_build_links_and_hashes_new_guide(tmp_path):
    destination = tmp_path / "site"
    build_pages_site(destination)
    index = (destination / "index.html").read_text(encoding="utf-8")
    assert 'id="dataset-policy"' in index and 'href="dataset-and-policy.md"' in index
    assert (destination / "dataset-and-policy.md").read_bytes() == (
        ROOT / "docs/DATASET_AND_POLICY.md"
    ).read_bytes()
    manifest = json.loads((destination / "site_manifest.json").read_bytes())
    from aegismark import __version__

    assert manifest["version"] == __version__
    assert (
        manifest["files"]["dataset-and-policy.md"]["sha256"]
        == hashlib.sha256(
            (destination / "dataset-and-policy.md").read_bytes()
        ).hexdigest()
    )


@pytest.mark.parametrize(
    "name", ("README.md", "README_CN.md", "README_EN.md", "aegismark/web/studio.html")
)
def test_v13_release_entry_points_are_discoverable(name):
    content = (ROOT / name).read_text(encoding="utf-8")
    for command in ("1.3.0", "dataset sign", "policy check", "audit-diff", "1.2.0"):
        assert command in content
