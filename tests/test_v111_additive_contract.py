"""Eleven immutable baselines, complete API freeze, wire/runtime and docs parity."""

from __future__ import annotations

import argparse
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
from aegismark.fleet_benchmark import compare_fleet_benchmarks, run_fleet_benchmark
from aegismark.incident_trace import trace_incident
from aegismark.release_graph import build_release_graph
from aegismark.trust import Keyring
from scripts.build_pages_site import build_pages_site
from scripts.freeze_v111_contract import build_contract

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "docs/schemas/v1.11-additions.json").read_bytes())


def test_reproducible_contract_and_eleven_byte_identical_lf_baselines():
    assert build_contract() == CONTRACT
    assert len(CONTRACT["frozen_contract_sha256"]) == 11
    prior = json.loads((ROOT / "docs/schemas/v1.10-additions.json").read_bytes())
    assert set(CONTRACT["signatures"]) == set(prior["signatures"]) | set(
        CONTRACT["public_callables_added"]
    )
    for name, expected in CONTRACT["frozen_contract_sha256"].items():
        raw = (ROOT / "docs/schemas" / name).read_bytes()
        assert b"\r" not in raw
        assert hashlib.sha256(raw).hexdigest() == expected
        assert raw == subprocess.check_output(
            ["git", "show", "v1.10.0:docs/schemas/" + name], cwd=ROOT
        )
    assert b"\r" not in (ROOT / "docs/schemas/v1.11-additions.json").read_bytes()


@pytest.mark.parametrize("name,expected", CONTRACT["signatures"].items())
def test_all_callable_signatures_types_and_defaults(name, expected):
    module_name, member = name.split(":")
    value = importlib.import_module(module_name)
    for part in member.split("."):
        value = getattr(value, part)
    signature = inspect.signature(value)
    assert str(signature) == CONTRACT["typed_signatures"][name]
    assert [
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
    ] == expected


@pytest.mark.parametrize("name", [n for n in CONTRACT if n.endswith("_schema")])
def test_valid_draft_2020_12_schemas(name):
    jsonschema.Draft202012Validator.check_schema(CONTRACT[name])
    assert CONTRACT[name]["$schema"] == "https://json-schema.org/draft/2020-12/schema"


@pytest.mark.parametrize("command,fields", CONTRACT["cli"].items())
def test_cli_contract(command, fields):
    parser = _parser()
    for part in command.split():
        action = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = action.choices[part]
    assert set(fields) <= {a.dest for a in parser._actions}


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
    "valid",
    "作品",
    "a\nb",
    "<script>",
    "f" * 64,
    "f" * 16,
    "f" * 64 + "\n",
    "0" * 64,
]


@pytest.fixture(scope="module")
def protocol(tmp_path_factory):
    root = tmp_path_factory.mktemp("v111")
    private, public, _ = generate_ed25519_keypair()
    ring = Keyring.init_keyring(root / "keys.json")
    ring.add_key(public, "publisher", "owner", created_at=0)
    nodes = [
        {
            "node_id": "source",
            "artifact_kind": "dataset-manifest",
            "artifact_sha256": "a" * 64,
            "dependencies": [],
        },
        {
            "node_id": "release",
            "artifact_kind": "release-artifact",
            "artifact_sha256": "b" * 64,
            "dependencies": [{"node_id": "source", "artifact_sha256": "a" * 64}],
        },
    ]
    graph = build_release_graph(
        nodes, private, graph_id="fixture", deliverables=["release"]
    )
    corpus = [{"artifact_id": "fixture", "kind": "release-graph", "document": graph}]
    return private, public, ring, corpus


@pytest.mark.parametrize(
    "kind", ["artifact_sha256", "key_id", "dataset_digest", "component"]
)
@pytest.mark.parametrize("value", VALUES)
def test_indicator_schema_runtime_parity(protocol, kind, value):
    _, _, ring, corpus = protocol
    indicator = {"kind": kind, "value": value}
    schema = CONTRACT["incident_indicator_schema"]
    wire = jsonschema.Draft202012Validator(schema).is_valid(indicator)
    try:
        trace_incident(corpus, [indicator], keyring=ring)
        runtime = True
    except ValueError:
        runtime = False
    assert runtime == wire
    component = next(
        s for s in schema["oneOf"] if s["properties"]["kind"]["const"] == "component"
    )
    assert component["properties"]["value"]["pattern"] == r"\S"


@pytest.mark.parametrize("value", VALUES)
def test_corpus_nonblank_identity_parity(protocol, value):
    _, _, ring, corpus = protocol
    candidate = [{**corpus[0], "artifact_id": value}]
    wire = jsonschema.Draft202012Validator(CONTRACT["incident_corpus_schema"]).is_valid(
        candidate
    )
    try:
        trace_incident(
            candidate, [{"kind": "artifact_sha256", "value": "a" * 64}], keyring=ring
        )
        runtime = True
    except ValueError:
        runtime = False
    assert wire == runtime


def test_emitted_outputs_validate_against_frozen_schemas(protocol):
    private, public, ring, corpus = protocol
    receipt = run_fleet_benchmark(private)
    signals = [{"kind": "artifact_sha256", "value": "a" * 64}]
    outputs = {
        "fleet_receipt_schema": receipt,
        "fleet_comparison_schema": compare_fleet_benchmarks(
            receipt, receipt, public_keys=[public]
        ),
        "incident_trace_schema": trace_incident(corpus, signals, keyring=ring),
        "incident_corpus_schema": corpus,
        "incident_indicators_schema": signals,
    }
    for schema, value in outputs.items():
        jsonschema.Draft202012Validator(CONTRACT[schema]).validate(value)
    for row in receipt["rows"]:
        jsonschema.Draft202012Validator(CONTRACT["fleet_measurement_schema"]).validate(
            row
        )


def test_bilingual_docs_studio_and_pages_manifest(tmp_path):
    tokens = [
        "1.11.0",
        "1.10.0",
        "fleet-benchmark run",
        "fleet-benchmark compare",
        "incident trace",
        "--fail-on-ber-regression",
        "--fail-on-impact",
        "SARIF",
    ]
    for name in (
        "README.md",
        "README_CN.md",
        "README_EN.md",
        "aegismark/web/studio.html",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert all(token in text for token in tokens), name
    assert (ROOT / "README.md").read_bytes() == (ROOT / "README_CN.md").read_bytes()
    site = tmp_path / "site"
    build_pages_site(
        site, dashboard_source=ROOT / "examples/visual_audit_dashboard.html"
    )
    guide = site / "fleet-benchmark-and-incident-trace.md"
    assert (
        guide.read_bytes()
        == (ROOT / "docs/FLEET_BENCHMARK_AND_INCIDENT_TRACE.md").read_bytes()
    )
    assert 'href="fleet-benchmark-and-incident-trace.md"' in (
        site / "index.html"
    ).read_text(encoding="utf-8")
    manifest = json.loads((site / "site_manifest.json").read_bytes())
    assert manifest["version"] == "1.11.0"
    assert (
        manifest["files"][guide.name]["sha256"]
        == hashlib.sha256(guide.read_bytes()).hexdigest()
    )
