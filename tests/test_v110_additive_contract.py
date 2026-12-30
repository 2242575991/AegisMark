"""Ten immutable baselines, full callable signatures and v1.10 wire parity."""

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
from aegismark.crypto.statements import sign_statement
from aegismark.release_graph import build_release_graph, verify_release_graph
from aegismark.trust import Keyring, key_id
from aegismark.trust_rotation_sim import simulate_rotation
from scripts.build_pages_site import build_pages_site
from scripts.freeze_v110_contract import build_contract
from scripts.verify_release_ref import verify_release_ref

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "docs/schemas/v1.10-additions.json").read_bytes())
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
    "<script>",
    "f" * 64,
    "f" * 64 + "\n",
    "0" * 64,
]


def nodes():
    return [
        {
            "node_id": "source",
            "artifact_kind": "source-watermark",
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


@pytest.fixture
def fixture(tmp_path):
    private, public, _ = generate_ed25519_keypair()
    ring = Keyring.init_keyring(tmp_path / "keys.json")
    ring.add_key(public, "publisher", "owner", created_at=0)
    receipt = sign_statement(
        {"kind": "stream", "timestamp": 0}, "stream", signing_key=private
    )
    return (
        private,
        public,
        ring,
        [{"artifact_id": "fixture", "kind": "receipt", "document": receipt}],
    )


def test_reproducible_contract_and_ten_byte_identical_lf_baselines():
    assert build_contract() == CONTRACT
    assert len(CONTRACT["frozen_contract_sha256"]) == 10
    prior = json.loads((ROOT / "docs/schemas/v1.9-additions.json").read_bytes())
    assert set(CONTRACT["signatures"]) == set(prior["signatures"]) | set(
        CONTRACT["public_callables_added"]
    )
    for name, expected in CONTRACT["frozen_contract_sha256"].items():
        raw = (ROOT / "docs/schemas" / name).read_bytes()
        assert b"\r" not in raw
        assert hashlib.sha256(raw).hexdigest() == expected
        assert raw == subprocess.check_output(
            ["git", "show", "v1.9.0:docs/schemas/" + name], cwd=ROOT
        )
    assert b"\r" not in (ROOT / "docs/schemas/v1.10-additions.json").read_bytes()


@pytest.mark.parametrize("name,expected", CONTRACT["signatures"].items())
def test_full_callable_signatures_types_and_defaults(name, expected):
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


@pytest.mark.parametrize("value", VALUES)
@pytest.mark.parametrize(
    "field", ["graph_id", "source_id", "release_id", "artifact_sha256"]
)
def test_graph_nonblank_and_hash_wire_runtime_parity(fixture, field, value):
    private, _, _, _ = fixture
    manifest = nodes()
    graph_id = "fixture"
    deliverables = ["release"]
    if field == "graph_id":
        graph_id = value
        schema = CONTRACT["release_graph_schema"]["properties"]["graph_id"]
    elif field == "source_id":
        manifest[0]["node_id"] = value
        manifest[1]["dependencies"][0]["node_id"] = value
        schema = CONTRACT["release_graph_node_manifest_schema"]["properties"]["node_id"]
    elif field == "release_id":
        manifest[1]["node_id"] = value
        deliverables = [value]
        schema = CONTRACT["release_graph_node_manifest_schema"]["properties"]["node_id"]
    else:
        manifest[0]["artifact_sha256"] = value
        manifest[1]["dependencies"][0]["artifact_sha256"] = value
        schema = CONTRACT["release_graph_node_manifest_schema"]["properties"][
            "artifact_sha256"
        ]
    try:
        build_release_graph(
            manifest, private, graph_id=graph_id, deliverables=deliverables
        )
        accepted = True
    except ValueError:
        accepted = False
    assert jsonschema.Draft202012Validator(schema).is_valid(value) == accepted
    if field != "artifact_sha256":
        assert schema["pattern"] == r"\S"


@pytest.mark.parametrize("value", VALUES)
@pytest.mark.parametrize("field", ["artifact_id", "kind", "document"])
def test_corpus_wire_runtime_structural_parity(fixture, field, value):
    _, _, ring, entries = fixture
    candidate = [{**entries[0], field: value}]
    wire = jsonschema.Draft202012Validator(CONTRACT["rotation_corpus_schema"]).is_valid(
        candidate
    )
    # Document structure is intentionally separate from native signature validity.
    if field == "document":
        expected = isinstance(value, dict) or (
            isinstance(value, str) and bool(value.strip())
        )
        assert wire is expected
        if value != entries[0]["document"]:
            with pytest.raises((ValueError, OSError)):
                simulate_rotation(ring, ring, candidate)
    else:
        try:
            simulate_rotation(ring, ring, candidate)
            accepted = True
        except ValueError:
            accepted = False
        assert wire == accepted


@pytest.mark.parametrize(
    "value", [None, True, False, -1, 1.5, 2**32, "1", [], {}, 0, 1, 99, 2**32 - 1]
)
@pytest.mark.parametrize("field", ["timestamp", "at_time", "sunset"])
def test_epoch_wire_runtime_parity(fixture, field, value):
    private, _, ring, entries = fixture
    epoch_schema = CONTRACT["release_graph_schema"]["properties"]["timestamp"]
    wire = jsonschema.Draft202012Validator(epoch_schema).is_valid(value)
    try:
        if field == "timestamp":
            build_release_graph(
                nodes(),
                private,
                graph_id="fixture",
                deliverables=["release"],
                timestamp=value,
            )
        elif field == "at_time":
            simulate_rotation(ring, ring, entries, at_time=value)
        else:
            simulate_rotation(ring, ring, entries, sunsets={ring.keys[0].key_id: value})
        accepted = True
    except ValueError:
        accepted = False
    assert accepted is wire


def test_all_emitted_wire_formats_and_runtime_gates(fixture):
    private, public, ring, entries = fixture
    graph = build_release_graph(
        nodes(), private, graph_id="fixture", deliverables=["release"]
    )
    simulation = simulate_rotation(ring, ring, entries)
    samples = [
        (
            "release_graph_manifest_schema",
            {"nodes": nodes(), "deliverables": ["release"]},
        ),
        ("release_graph_node_manifest_schema", nodes()[0]),
        ("release_graph_node_schema", graph["nodes"][0]),
        ("release_graph_schema", graph),
        (
            "release_graph_verification_schema",
            verify_release_graph(graph, public_keys=[public]),
        ),
        ("release_graph_verification_schema", verify_release_graph({})),
        ("rotation_corpus_schema", entries),
        ("rotation_sunsets_schema", {key_id(public): 10}),
        ("rotation_simulation_schema", simulation),
        ("rotation_artifact_schema", simulation["artifacts"][0]),
    ]
    for schema, value in samples:
        jsonschema.Draft202012Validator(CONTRACT[schema]).validate(value)
    tampered = copy.deepcopy(graph)
    tampered["nodes"][1]["dependencies"][0]["artifact_sha256"] = "f" * 64
    assert jsonschema.Draft202012Validator(CONTRACT["release_graph_schema"]).is_valid(
        tampered
    )
    assert not verify_release_graph(tampered, public_keys=[public])[
        "verification_passed"
    ]
    with pytest.raises(ValueError, match="duplicate"):
        simulate_rotation(ring, ring, entries * 2)


@pytest.mark.parametrize("command,fields", CONTRACT["cli"].items())
def test_cli_contract(command, fields):
    parser = _parser()
    for part in command.split():
        action = next(
            a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
        )
        parser = action.choices[part]
    assert set(fields) <= {a.dest for a in parser._actions}


def test_bilingual_docs_and_pages_guide_manifest(tmp_path):
    tokens = [
        "1.10.0",
        "1.9.0",
        "release-graph build",
        "release-graph verify",
        "trust simulate-rotation",
        "quorum_below_threshold",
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
    guide = site / "release-graph-and-rotation-sim.md"
    assert (
        guide.read_bytes()
        == (ROOT / "docs/RELEASE_GRAPH_AND_ROTATION_SIM.md").read_bytes()
    )
    assert 'href="release-graph-and-rotation-sim.md"' in (
        site / "index.html"
    ).read_text(encoding="utf-8")
    manifest = json.loads((site / "site_manifest.json").read_bytes())
    assert (
        manifest["files"][guide.name]["sha256"]
        == hashlib.sha256(guide.read_bytes()).hexdigest()
    )
    assert manifest["version"] == "1.10.0"


@pytest.mark.parametrize(
    "version", ["1.9.0", "1.10.0", "1.99.0", "1.100.12", "10.100.200"]
)
def test_release_ref_accepts_multi_digit_semver(tmp_path, version):
    (tmp_path / "aegismark").mkdir()
    (tmp_path / "aegismark/__init__.py").write_text(
        '__version__ = "' + version + '"\n', encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nversion = "' + version + '"\n', encoding="utf-8"
    )
    assert (
        verify_release_ref(tmp_path, "v" + version, publish=False)["version"] == version
    )
