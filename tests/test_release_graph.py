"""Release DAG integrity, independent signature verification and CLI behavior."""

from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization

from aegismark._custody_format import private_key, sha256, sign
from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.release_graph import (
    GRAPH_DOMAIN,
    HASH_DOMAIN,
    KINDS,
    NODE_DOMAIN,
    NODE_HASH_DOMAIN,
    build_release_graph,
    render_release_graph_html,
    render_release_graph_json,
    render_release_graph_markdown,
    render_release_graph_sarif,
    verify_release_graph,
)
from aegismark.trust import Keyring


def manifest():
    nodes = []
    for index, kind in enumerate(KINDS):
        previous = nodes[-1] if nodes else None
        nodes.append(
            {
                "node_id": f"node-{index:02}",
                "artifact_kind": kind,
                "artifact_sha256": hashlib.sha256(kind.encode()).hexdigest(),
                "dependencies": []
                if previous is None
                else [
                    {
                        "node_id": previous["node_id"],
                        "artifact_sha256": previous["artifact_sha256"],
                    }
                ],
            }
        )
    return nodes


@pytest.fixture
def release():
    private, public, _ = generate_ed25519_keypair()
    nodes = manifest()
    graph = build_release_graph(
        nodes,
        private,
        graph_id="release-001",
        deliverables=[nodes[-1]["node_id"]],
        timestamp=10,
    )
    return private, public, nodes, graph


def test_reproducible_topology_and_independent_ed25519(release):
    private, public, nodes, graph = release
    assert (
        build_release_graph(
            list(reversed(nodes)),
            private,
            graph_id="release-001",
            deliverables=[nodes[-1]["node_id"]],
            timestamp=10,
        )
        == graph
    )
    key = serialization.load_pem_public_key(public)
    for entry, domain in [
        (graph, GRAPH_DOMAIN),
        *((node, NODE_DOMAIN) for node in graph["nodes"]),
    ]:
        body = {k: v for k, v in entry.items() if k != "signature_b64"}
        key.verify(
            base64.b64decode(entry["signature_b64"]), domain + canonical_json(body)
        )
    for node in graph["nodes"]:
        for dep in node["dependencies"]:
            parent = next(n for n in graph["nodes"] if n["node_id"] == dep["node_id"])
            assert (
                dep["node_digest"]
                == hashlib.sha256(NODE_HASH_DOMAIN + canonical_json(parent)).hexdigest()
            )
    result = verify_release_graph(
        graph,
        public_keys=[public],
        expected_graph_id="release-001",
        expected_graph_digest=sha256(graph, HASH_DOMAIN),
    )
    assert result["verification_passed"] and result["node_count"] == 10
    assert result["edge_count"] == 9
    assert not verify_release_graph(graph)["verification_passed"]


@pytest.mark.parametrize("index", range(10))
@pytest.mark.parametrize(
    "field,value",
    [
        ("node_id", "other"),
        ("graph_id", "other"),
        ("artifact_kind", "unknown"),
        ("artifact_sha256", "f" * 64),
        ("timestamp", 11),
        ("schema_version", True),
        ("dependencies", []),
        ("signature_b64", "A" * 86 + "=="),
        ("signer_key_id", "f" * 16),
        ("public_key_pem", "malformed"),
    ],
)
def test_every_signed_node_field_is_bound(release, index, field, value):
    graph = copy.deepcopy(release[3])
    # An empty source dependency list is already its canonical value.
    if index == 0 and field == "dependencies":
        value = [
            {"node_id": "unknown", "artifact_sha256": "f" * 64, "node_digest": "a" * 64}
        ]
    graph["nodes"][index][field] = value
    assert not verify_release_graph(graph, public_keys=[release[1]])[
        "verification_passed"
    ]


@pytest.mark.parametrize(
    "fault,reason",
    [
        ("cycle", "cycle"),
        ("dangling", "dangling"),
        ("substitution", "SHA-256"),
        ("orphan", "orphaned"),
        ("duplicate", "duplicate"),
        ("unattested", "unattested"),
        ("extra-deliverable", "dangling"),
        ("undeclared", "undeclared"),
    ],
)
def test_builder_rejects_invalid_release_manifests(release, fault, reason):
    private, _, nodes, _ = release
    nodes = copy.deepcopy(nodes)
    deliverables = [nodes[-1]["node_id"]]
    if fault == "cycle":
        nodes[0]["dependencies"] = [
            {
                "node_id": nodes[-1]["node_id"],
                "artifact_sha256": nodes[-1]["artifact_sha256"],
            }
        ]
    elif fault == "dangling":
        nodes[1]["dependencies"][0]["node_id"] = "missing"
    elif fault == "substitution":
        nodes[1]["dependencies"][0]["artifact_sha256"] = "f" * 64
    elif fault == "orphan":
        nodes.append({**nodes[0], "node_id": "unconnected"})
    elif fault == "duplicate":
        nodes.append(nodes[0])
    elif fault == "unattested":
        nodes[-1]["dependencies"] = []
    elif fault == "extra-deliverable":
        deliverables.append("missing")
    else:
        nodes[-2]["artifact_kind"] = "release-artifact"
    with pytest.raises(ValueError, match=reason):
        build_release_graph(
            nodes, private, graph_id="fixture", deliverables=deliverables
        )


def test_topological_and_cross_node_metadata_checks_survive_aggregate_resigning(
    release,
):
    private, public, _, original = release
    graph = copy.deepcopy(original)
    graph["nodes"][0], graph["nodes"][1] = graph["nodes"][1], graph["nodes"][0]
    assert "topological" in verify_release_graph(graph, public_keys=[public])["reason"]
    graph = copy.deepcopy(original)
    node = graph["nodes"][0]
    node["timestamp"] = 9
    node.update(
        sign(
            {
                k: v
                for k, v in node.items()
                if k not in {"signature_b64", "public_key_pem", "signer_key_id"}
            },
            private_key(private),
            NODE_DOMAIN,
        )
    )
    graph.update(
        sign(
            {
                k: v
                for k, v in graph.items()
                if k not in {"signature_b64", "public_key_pem", "signer_key_id"}
            },
            private_key(private),
            GRAPH_DOMAIN,
        )
    )
    result = verify_release_graph(graph, public_keys=[public])
    assert not result["verification_passed"] and "signed digest" in result["reason"]


@pytest.mark.parametrize(
    "epoch,passes",
    [(0, False), (4, False), (5, True), (9, True), (10, False), (11, False)],
)
def test_key_rotation_half_open_windows_and_revocation_pins(
    release, tmp_path, epoch, passes
):
    private, public, nodes, _ = release
    ring = Keyring.init_keyring(tmp_path / "keys.json")
    ring.add_key(public, "publisher", "owner", created_at=5)
    successor = generate_ed25519_keypair()
    ring.rotate_key(public, successor[1], timestamp=10)
    graph = build_release_graph(
        nodes,
        private,
        graph_id="fixture",
        deliverables=[nodes[-1]["node_id"]],
        timestamp=epoch,
    )
    assert (
        verify_release_graph(graph, keyring=ring, public_keys=[public])[
            "verification_passed"
        ]
        is passes
    )
    ring.revoke_key(public, "withdrawal", timestamp=11)
    assert not verify_release_graph(graph, keyring=ring, public_keys=[public])[
        "verification_passed"
    ]
    with pytest.raises(ValueError, match="revoked"):
        build_release_graph(
            nodes,
            private,
            graph_id="fixture",
            deliverables=[nodes[-1]["node_id"]],
            timestamp=epoch,
            keyring=ring,
        )


def test_multiple_signers_external_inventory_and_streamed_bytes(release, tmp_path):
    private, public, nodes, _ = release
    other_private, other_public, _ = generate_ed25519_keypair()
    artifact = tmp_path / "weights.bin"
    artifact.write_bytes(b"model weights" * 100000)
    nodes = copy.deepcopy(nodes)
    nodes[2]["artifact_sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
    nodes[3]["dependencies"][0]["artifact_sha256"] = nodes[2]["artifact_sha256"]
    graph = build_release_graph(
        nodes,
        private,
        graph_id="fixture",
        deliverables=[nodes[-1]["node_id"]],
        signing_keys={nodes[2]["node_id"]: other_private},
    )
    assert not verify_release_graph(graph, public_keys=[public])["verification_passed"]
    options = {
        "public_keys": [public, other_public],
        "artifact_paths": {nodes[2]["node_id"]: artifact},
    }
    assert verify_release_graph(graph, **options)["artifact_bytes_checked"] == [
        nodes[2]["node_id"]
    ]
    for expected in ({"missing": "f" * 64}, {nodes[0]["node_id"]: "f" * 64}):
        assert not verify_release_graph(
            graph, public_keys=[public, other_public], expected_artifacts=expected
        )["verification_passed"]
    artifact.write_bytes(b"substituted")
    assert not verify_release_graph(graph, **options)["verification_passed"]


@pytest.mark.parametrize(
    "renderer",
    [
        render_release_graph_json,
        render_release_graph_markdown,
        render_release_graph_sarif,
        render_release_graph_html,
    ],
)
def test_escaped_offline_reports(release, renderer):
    report = verify_release_graph(release[3], public_keys=[release[1]])
    report["reason"] = '</pre><script>alert("x")</script>`\n```'
    rendered = renderer(report)
    assert rendered == renderer(report)
    if renderer == render_release_graph_html:
        assert "<script" not in rendered and "&lt;script&gt;" in rendered
        assert "Content-Security-Policy" in rendered
    if renderer == render_release_graph_sarif:
        assert json.loads(rendered)["version"] == "2.1.0"


def test_cli_build_verify_report_and_overwrite_protection(release, tmp_path, capsys):
    private, public, nodes, _ = release
    manifest_path, output = tmp_path / "manifest.json", tmp_path / "graph.json"
    key, pin = tmp_path / "private.pem", tmp_path / "public.pem"
    key.write_bytes(private)
    pin.write_bytes(public)
    manifest_path.write_bytes(
        canonical_json({"nodes": nodes, "deliverables": [nodes[-1]["node_id"]]})
    )
    assert (
        main(
            [
                "release-graph",
                "build",
                "--input",
                str(manifest_path),
                "--output",
                str(output),
                "--graph-id",
                "fixture",
                "--signing-key",
                str(key),
                "--format",
                "html",
            ]
        )
        == 0
    )
    assert "<script" not in capsys.readouterr().out
    assert json.loads(output.read_bytes())["kind"] == "aegismark-release-graph"
    args = ["release-graph", "verify", "--input", str(output), "--public-key", str(pin)]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["verification_passed"]
    before = output.read_bytes()
    assert main([*args, "--output", str(output)]) == 2
    capsys.readouterr()
    assert output.read_bytes() == before
    assert main([*args, "--expected-graph-digest", "f" * 64]) == 1
    capsys.readouterr()


def test_strict_json_duplicate_keys_and_unknown_fields(release, tmp_path):
    source = tmp_path / "graph.json"
    raw = canonical_json(release[3])
    source.write_bytes(b'{"schema_version":1,' + raw[1:])
    assert not verify_release_graph(source, public_keys=[release[1]])[
        "verification_passed"
    ]
    graph = {**release[3], "unexpected": True}
    assert not verify_release_graph(graph, public_keys=[release[1]])[
        "verification_passed"
    ]
