"""Deterministic graph structure, trust scope and renderer injection resistance."""

from __future__ import annotations

import json

import pytest

from aegismark.attest import export_intoto
from aegismark.capsule import pack_capsule
from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.graph import build_lineage_graph, render_lineage_graph
from aegismark.stream import sign_stream

LABELS = [
    'a"b',
    "a'b",
    "a<b",
    "a>b",
    "a&b",
    "a[b]",
    "a{b}",
    "a(b)",
    "a|b",
    "a`b",
    "a#b",
    "a;b",
    "a,b",
    "a=b",
    "a\\b",
    "a\nb",
    "a\rb",
    "a\tb",
    "作品",
    'a"] --> evil["x',
    "</script>",
    "a\u2028b",
]


@pytest.mark.parametrize("format", ["json", "mermaid", "dot"])
@pytest.mark.parametrize("label", LABELS)
def test_label_escaping_in_every_graph_renderer(format, label):
    # Labels can originate in signer metadata and arbitrary receipt content.
    graph = build_lineage_graph(
        {"files": [{"path": "artifact.bin", "status": "verified"}]}
    )
    graph["nodes"][0]["label"] = label
    text = render_lineage_graph(graph, format)
    if format == "json":
        assert json.loads(text)["nodes"][0]["label"] == label
    elif format == "mermaid":
        line = text.splitlines()[1]
        assert line.count('"') == 2 and "</script>" not in text
        assert len(text.splitlines()) == 2
    else:
        encoded = text.split(" [label=", 1)[1].split("];", 1)[0]
        assert json.loads(encoded) == label
        assert len(text.splitlines()) == 3


def test_graph_is_independent_of_audit_order_and_uses_stable_relations():
    receipt = {
        "algorithm": "HMAC-SHA256",
        "statement": {"kind": "stream"},
        "signature_b64": "fixture",
    }
    rows = [
        {
            "path": p,
            "status": "verified",
            "inspection": {"receipt": receipt, "checkpoint": {"merkle_root": "a" * 64}},
        }
        for p in ("a.bin", "b.bin")
    ]
    data = {"files": rows, "policy_results": [{"policy_passed": True}]}
    graph = build_lineage_graph(data)
    assert graph == build_lineage_graph({**data, "files": list(reversed(rows))})
    assert {n["kind"] for n in graph["nodes"]} == {
        "artifact",
        "receipt",
        "signer",
        "checkpoint",
        "policy",
    }
    assert graph["evidence_scope"] == "caller-supplied-audit-snapshot"
    assert len({n["id"] for n in graph["nodes"]}) == len(graph["nodes"])
    assert render_lineage_graph(graph, "dot").startswith("digraph")


@pytest.mark.parametrize("source_kind", ["receipt", "sidecar", "dsse", "capsule"])
@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_signature_verified_graph_sources(tmp_path, source_kind, algorithm):
    private, public, _ = generate_ed25519_keypair()
    root = tmp_path / "assets"
    root.mkdir()
    artifact = root / "model.bin"
    artifact.write_bytes(b"original model")
    signing = {"secret": "key"} if algorithm == "hmac" else {"signing_key": private}
    verifying = {"secret": "key"} if algorithm == "hmac" else {"public_key": public}
    signed = sign_stream(artifact, timestamp=0, **signing)
    source = json.loads((root / "model.bin.aegismark.json").read_bytes())
    if source_kind == "receipt":
        source = source["provenance"]
    elif source_kind == "dsse":
        source = export_intoto(signed["output"], private, secret=signing.get("secret"))
        verifying["public_key"] = public
    elif source_kind == "capsule":
        output = tmp_path / "release.aegismark-capsule.zip"
        pack_capsule(root, output, **signing)
        source = output
    graph = build_lineage_graph(source, **verifying)
    assert {"artifact", "receipt", "signer"} <= {n["kind"] for n in graph["nodes"]}
    assert graph == build_lineage_graph(source, **verifying)
    with pytest.raises(ValueError):
        build_lineage_graph(source, secret="wrong")


@pytest.mark.parametrize("format", ["mermaid", "dot", "json"])
def test_graph_cli_outputs_and_protects_evidence(tmp_path, capsys, format):
    path = tmp_path / "audit.json"
    path.write_bytes(
        canonical_json({"files": [{"path": "a.bin", "status": "unsigned"}]})
    )
    assert main(["graph", "export", "--input", str(path), "--format", format]) == 0
    assert capsys.readouterr().out
    original = path.read_bytes()
    assert main(["graph", "export", "--input", str(path), "--output", str(path)]) == 2
    assert path.read_bytes() == original


@pytest.mark.parametrize(
    "mutation", ["node-id", "edge-source", "edge-target", "format"]
)
def test_graph_renderer_rejects_unsafe_structure(mutation):
    graph = build_lineage_graph({"files": [{"path": "a.bin", "status": "unsigned"}]})
    format = "mermaid"
    if mutation == "node-id":
        graph["nodes"][0]["id"] = "evil --> injected"
    elif mutation.startswith("edge"):
        graph["edges"] = [
            {
                "source": graph["nodes"][0]["id"],
                "target": graph["nodes"][0]["id"],
                "label": "edge",
            }
        ]
        graph["edges"][0][mutation.split("-")[1]] = "unknown"
    else:
        format = "invalid"
    with pytest.raises(ValueError):
        render_lineage_graph(graph, format)
