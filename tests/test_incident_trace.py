"""Cross-evidence digest joins, directed impact, quorums and trusted checkpoints."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from aegismark._provenance_input import sha256
from aegismark.airgap_bundle import pack_airgap_bundle
from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.custody_chain import ROLES, build_custody_chain
from aegismark.incident_trace import (
    incident_exit_code,
    render_incident_html,
    render_incident_json,
    render_incident_markdown,
    render_incident_sarif,
    trace_incident,
)
from aegismark.release_graph import build_release_graph
from aegismark.sbom import attest_sbom, generate_sbom
from aegismark.trust import Keyring, key_id
from aegismark.trust.transparency import TransparencyLog


@pytest.fixture
def evidence(tmp_path):
    pairs = [generate_ed25519_keypair()[:2] for _ in range(3)]
    ring = Keyring.init_keyring(tmp_path / "keys.json")
    for i, (_, public) in enumerate(pairs):
        ring.add_key(public, str(i), "owner-" + str(i), created_at=0)

    def node(name, sha, deps=(), release=False):
        return {
            "node_id": name,
            "artifact_kind": "release-artifact" if release else "dataset-manifest",
            "artifact_sha256": sha,
            "dependencies": [
                {"node_id": parent, "artifact_sha256": digest}
                for parent, digest in deps
            ],
        }

    graph = build_release_graph(
        [
            node("source", "a" * 64),
            node("clean", "c" * 64),
            node("bad-release", "b" * 64, [("source", "a" * 64)], True),
            node("good-release", "d" * 64, [("clean", "c" * 64)], True),
        ],
        pairs[0][0],
        graph_id="branching",
        deliverables=["bad-release", "good-release"],
        signing_keys={"source": pairs[1][0]},
        timestamp=10,
    )
    return (
        ring,
        pairs,
        [{"artifact_id": "graph", "kind": "release-graph", "document": graph}],
    )


def signal(kind, value):
    return [{"kind": kind, "value": value}]


def test_forward_closure_excludes_siblings_and_backward_is_context(evidence):
    ring, _, corpus = evidence
    before = canonical_json({"corpus": corpus}), canonical_json(ring.to_dict())
    report = trace_incident(corpus, signal("artifact_sha256", "b" * 64), keyring=ring)
    assert report["impacted_release_artifacts"] == ["b" * 64]
    assert "a" * 64 in report["upstream_context_digests"]
    assert "a" * 64 not in report["impacted_digests"]
    assert "c" * 64 not in report["impacted_digests"]
    assert "d" * 64 not in report["impacted_digests"]
    assert incident_exit_code(report) == 0
    assert incident_exit_code(report, True) == 1
    assert before == (
        canonical_json({"corpus": corpus}),
        canonical_json(ring.to_dict()),
    )
    assert [s["priority"] for s in report["containment_steps"]] == sorted(
        s["priority"] for s in report["containment_steps"]
    )


def test_signer_indicator_follows_node_not_other_branch(evidence):
    ring, pairs, corpus = evidence
    report = trace_incident(corpus, signal("key_id", key_id(pairs[1][1])), keyring=ring)
    assert report["impacted_release_artifacts"] == ["b" * 64]
    report = trace_incident(corpus, signal("key_id", key_id(pairs[0][1])), keyring=ring)
    assert report["impacted_release_artifacts"] == ["b" * 64, "d" * 64]


def test_custody_chain_to_release_dag_cross_corpus_join(evidence):
    ring, pairs, corpus = evidence
    hashes = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(7)]
    hashes[3] = "a" * 64
    chain = build_custody_chain(
        [
            {
                "stage_role": role[0],
                "input_digests": [hashes[i]],
                "output_digests": [hashes[i + 1]],
            }
            for i, role in enumerate(ROLES)
        ],
        pairs[0][0],
        chain_id="chain",
        timestamp=0,
    )
    corpus.append({"artifact_id": "chain", "kind": "custody-chain", "document": chain})
    report = trace_incident(corpus, signal("dataset_digest", hashes[0]), keyring=ring)
    assert "b" * 64 in report["impacted_release_artifacts"]
    assert "d" * 64 not in report["impacted_release_artifacts"]
    assert set(hashes) <= set(report["impacted_digests"])
    assert (
        trace_incident(
            list(reversed(corpus)), signal("dataset_digest", hashes[0]), keyring=ring
        )
        == report
    )


def test_signed_sbom_component_to_release_exact_bytes(evidence, tmp_path):
    ring, pairs, corpus = evidence
    inventory = tmp_path / "inventory"
    inventory.mkdir()
    (inventory / "app.txt").write_bytes(b"original")
    document = generate_sbom(inventory, timestamp=0)
    document["components"].append(
        {
            "type": "library",
            "name": "vulnerable-library",
            "version": "1.0",
            "purl": "pkg:pypi/vulnerable-library@1.0",
        }
    )
    signed = attest_sbom(
        document, inventory, "publisher", signing_key=pairs[0][0], timestamp=0
    )
    path = tmp_path / "sbom.json"
    path.write_bytes(canonical_json(signed) + b"\n")
    expected = sha256(path.read_bytes())
    graph = build_release_graph(
        [
            {
                "node_id": "sbom",
                "artifact_kind": "cyclonedx-sbom",
                "artifact_sha256": expected,
                "dependencies": [],
            },
            {
                "node_id": "release",
                "artifact_kind": "release-artifact",
                "artifact_sha256": "e" * 64,
                "dependencies": [{"node_id": "sbom", "artifact_sha256": expected}],
            },
        ],
        pairs[0][0],
        graph_id="sbom-release",
        deliverables=["release"],
    )
    corpus.extend(
        [
            {"artifact_id": "sbom", "kind": "sbom", "document": str(path)},
            {"artifact_id": "linked", "kind": "release-graph", "document": graph},
        ]
    )
    for name in (
        "vulnerable-library",
        "pkg:pypi/vulnerable-library",
        "pkg:pypi/vulnerable-library@1.0",
    ):
        report = trace_incident(corpus, signal("component", name), keyring=ring)
        assert report["impacted_release_artifacts"] == ["e" * 64]
    signed["components"][-1]["name"] = "forged"
    path.write_bytes(canonical_json(signed))
    with pytest.raises(ValueError, match="SBOM"):
        trace_incident(corpus, signal("component", "forged"), keyring=ring)


def test_airgap_replay_and_embedded_m_of_n_degradation(governance_release):
    r = governance_release
    pack_airgap_bundle(
        r["source"], r["output"], signing_key=r["pairs"][0][0], keyring=r["ring"]
    )
    before = r["output"].read_bytes()
    corpus = [
        {"artifact_id": "archive", "kind": "airgap-bundle", "path": str(r["output"])}
    ]
    report = trace_incident(
        corpus, signal("key_id", key_id(r["pairs"][1][1])), keyring=r["ring"]
    )
    assert sha256(before) in report["impacted_digests"]
    assert len(report["quorums"]) == 1
    quorum = report["quorums"][0]
    assert quorum["threshold"] == 2 and quorum["remaining_trusted_signers"] == 1
    assert quorum["quorum_degraded"]
    assert r["output"].read_bytes() == before
    report = trace_incident(
        corpus,
        signal("artifact_sha256", sha256((r["source"] / "manual.pdf").read_bytes())),
        keyring=r["ring"],
    )
    assert sha256(before) in report["impacted_digests"]
    assert any("manual.pdf" in n["labels"][0] for n in report["nodes"])


def test_checkpoint_membership_requires_authenticated_log_prefix(evidence, tmp_path):
    ring, pairs, corpus = evidence
    log = TransparencyLog(tmp_path / "log.jsonl")
    entry = log.append(
        artifact_path="../never-read",
        modality="dataset",
        receipt_sha256="a" * 64,
        owner="owner",
        asset_id="asset",
        key_id=key_id(pairs[0][1]),
        timestamp=0,
    )
    checkpoint = log.checkpoint(signing_key=pairs[0][0], timestamp=1).to_dict()
    row = {"artifact_id": "checkpoint", "kind": "checkpoint", "document": checkpoint}
    corpus.append(row)
    report = trace_incident(corpus, signal("artifact_sha256", "a" * 64), keyring=ring)
    assert not report["checkpoints"][0]["impacted"]
    row["entries"] = [entry]
    report = trace_incident(corpus, signal("artifact_sha256", "a" * 64), keyring=ring)
    assert report["checkpoints"][0]["impacted"]
    row["entries"][0]["receipt_sha256"] = "f" * 64
    with pytest.raises(ValueError, match="prefix"):
        trace_incident(corpus, signal("artifact_sha256", "a" * 64), keyring=ring)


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
    "a" * 64 + "\n",
    "f" * 63,
    "F" * 64,
]


@pytest.mark.parametrize(
    "kind", ["artifact_sha256", "key_id", "dataset_digest", "component"]
)
@pytest.mark.parametrize("value", VALUES)
def test_indicator_validation(evidence, kind, value):
    ring, _, corpus = evidence
    accepted = kind == "component" and isinstance(value, str) and bool(value.strip())
    if accepted:
        assert (
            trace_incident(corpus, signal(kind, value), keyring=ring)["impact_count"]
            == 0
        )
    else:
        with pytest.raises(ValueError):
            trace_incident(corpus, signal(kind, value), keyring=ring)


@pytest.mark.parametrize("field", ["artifact_id", "kind", "document"])
@pytest.mark.parametrize("value", VALUES)
def test_corpus_rejects_invalid_native_evidence(evidence, field, value):
    ring, _, corpus = evidence
    corpus[0][field] = value
    if field == "artifact_id" and isinstance(value, str) and value.strip():
        assert (
            trace_incident(corpus, signal("artifact_sha256", "a" * 64), keyring=ring)[
                "impact_count"
            ]
            > 0
        )
        return
    with pytest.raises((ValueError, OSError)):
        trace_incident(corpus, signal("artifact_sha256", "a" * 64), keyring=ring)


def test_unmatched_signals_are_coverage_warnings_and_deduplicated(evidence):
    ring, _, corpus = evidence
    signals = signal("artifact_sha256", "f" * 64) * 2
    report = trace_incident(corpus, signals, keyring=ring)
    assert report["impact_count"] == 0 and len(report["indicators"]) == 1
    assert report["findings"][0]["severity"] == "warning"
    assert incident_exit_code(report, True) == 0
    assert json.loads(render_incident_sarif(report))["version"] == "2.1.0"


def test_dataset_whole_bytes_and_row_root_indicators(evidence, tmp_path):
    from aegismark.dataset import sign_dataset

    ring, pairs, _ = evidence
    source = tmp_path / "data.csv"
    source.write_bytes(b"text\noriginal\n")
    signed = sign_dataset(
        source, signing_key=pairs[0][0], owner="publisher", timestamp=0
    )
    receipt = signed["provenance"]
    corpus = [{"artifact_id": "dataset", "kind": "receipt", "document": receipt}]
    for field in ("whole_sha256", "row_merkle_root"):
        report = trace_incident(
            corpus, signal("dataset_digest", receipt["statement"][field]), keyring=ring
        )
        assert report["impact_count"] == 2
        assert sha256(canonical_json(receipt)) in report["impacted_digests"]


def test_cli_relative_paths_gates_and_alias_protection(evidence, tmp_path, capsys):
    ring, _, corpus = evidence
    graph = tmp_path / "graph.json"
    graph.write_text(json.dumps(corpus[0]["document"]), encoding="utf-8")
    manifest = tmp_path / "corpus.json"
    manifest.write_text(
        json.dumps([{**corpus[0], "document": graph.name}]), encoding="utf-8"
    )
    common = [
        "incident",
        "trace",
        "--input",
        str(manifest),
        "--keyring",
        str(ring.path),
        "--artifact-sha256",
        "a" * 64,
    ]
    for fmt in ("json", "markdown", "sarif", "html"):
        output = tmp_path / ("report." + fmt)
        assert (
            main(
                [*common, "--fail-on-impact", "--format", fmt, "--output", str(output)]
            )
            == 1
        )
        assert output.read_text(encoding="utf-8") == capsys.readouterr().out
    original = graph.read_bytes()
    assert main([*common, "--output", str(graph)]) == 2
    assert graph.read_bytes() == original
    capsys.readouterr()
    assert main(common[:6]) == 2  # Missing indicator fails closed.


def test_forged_baseline_and_duplicate_identity_abort(evidence):
    ring, pairs, corpus = evidence
    changed = copy.deepcopy(corpus)
    changed[0]["document"]["nodes"][0]["artifact_sha256"] = "f" * 64
    with pytest.raises(ValueError, match="baseline"):
        trace_incident(changed, signal("artifact_sha256", "f" * 64), keyring=ring)
    with pytest.raises(ValueError, match="duplicate"):
        trace_incident(corpus * 2, signal("artifact_sha256", "a" * 64), keyring=ring)
    ring.revoke_key(pairs[0][1], reason="revoked", timestamp=20)
    with pytest.raises(ValueError, match="baseline"):
        trace_incident(
            corpus,
            signal("key_id", key_id(pairs[0][1])),
            keyring=ring,
            public_keys=[pairs[0][1]],
        )


def test_html_and_markdown_escape_hostile_evidence():
    report = {"message": "</pre><script>alert(1)</script>```"}
    assert "<script>" not in render_incident_html(report)
    assert "&lt;script&gt;" in render_incident_html(report)
    assert "<script>" not in render_incident_markdown(report)
    assert json.loads(render_incident_json(report)) == report
