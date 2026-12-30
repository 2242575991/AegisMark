"""Signed, deterministic release DAGs over explicit artifact digest claims.

Native watermark/DSSE/SBOM semantics retain their own verifiers. This protocol
authenticates graph claims; optional operator paths rehash exact artifact bytes
with bounded memory. Retain graph digests and deliverable inventories externally.
"""

from __future__ import annotations

import hashlib
import heapq
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm

from aegismark._custody_format import (
    authenticate,
    document,
    nonblank,
    private_key,
    render_html,
    render_json,
    render_markdown,
    render_sarif,
    sha256,
    sign,
)
from aegismark._provenance_input import json_copy
from aegismark.trust._validation import digest, integer
from aegismark.trust.keyring import Keyring

__all__ = [
    "build_release_graph",
    "verify_release_graph",
    "render_release_graph_json",
    "render_release_graph_markdown",
    "render_release_graph_sarif",
    "render_release_graph_html",
]

NODE_DOMAIN = b"AegisMark/release-graph/node/sign/v1\0"
NODE_HASH_DOMAIN = b"AegisMark/release-graph/node/hash/v1\0"
GRAPH_DOMAIN = b"AegisMark/release-graph/sign/v1\0"
HASH_DOMAIN = b"AegisMark/release-graph/hash/v1\0"
KINDS = (
    "source-watermark",
    "dataset-manifest",
    "model-weights",
    "multimodal-artifact",
    "cyclonedx-sbom",
    "spdx-sbom",
    "witness-quorum",
    "custody-ledger",
    "airgap-bundle",
    "release-artifact",
)
SCOPE = (
    "Signed release DAG digest claims; native watermark, dataset, stream, SBOM, "
    "DSSE quorum and custody semantics require their own verifiers. Only supplied "
    "artifact_paths are rehashed. External expected inventory/root detects "
    "omission or rollback; timestamps are signer claims."
)
SIGNATURE_FIELDS = {"signer_key_id", "public_key_pem", "signature_b64"}
MANIFEST_FIELDS = {"node_id", "artifact_kind", "artifact_sha256", "dependencies"}
NODE_FIELDS = (
    MANIFEST_FIELDS | SIGNATURE_FIELDS | {"schema_version", "graph_id", "timestamp"}
)
GRAPH_FIELDS = SIGNATURE_FIELDS | {
    "schema_version",
    "kind",
    "graph_id",
    "timestamp",
    "nodes",
    "deliverables",
}


def _names(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= 4096:
        raise ValueError(name + " requires 1 to 4096 names")
    for item in value:
        nonblank(item, name)
    if value != sorted(set(value)):
        raise ValueError(name + " must be sorted and unique")
    return value


def _nodes(value: Any, *, signed: bool) -> tuple[dict[str, Any], list[str]]:
    if not isinstance(value, list) or not 1 <= len(value) <= 4096:
        raise ValueError("graph requires 1 to 4096 nodes")
    indexed: dict[str, Any] = {}
    edge_count = 0
    for node in value:
        if not isinstance(node, dict):
            raise ValueError("invalid node schema")
        fields = NODE_FIELDS if signed else MANIFEST_FIELDS
        if not fields <= node.keys() or node.keys() - (fields | {"timestamp"}):
            raise ValueError("invalid node fields or unattested node")
        nid = nonblank(node["node_id"], "node_id")
        if nid in indexed:
            raise ValueError("duplicate node identity")
        kind = node["artifact_kind"]
        if not isinstance(kind, str) or kind not in KINDS:
            raise ValueError("unsupported artifact_kind")
        digest(node["artifact_sha256"])
        if signed:
            if type(node["schema_version"]) is not int or node["schema_version"] != 1:
                raise ValueError("invalid signed node version")
            nonblank(node["graph_id"], "graph_id")
        if "timestamp" in node:
            integer(node["timestamp"], "timestamp", 2**32 - 1)
        deps = node["dependencies"]
        if not isinstance(deps, list) or len(deps) > 4096:
            raise ValueError("dependencies must be a bounded array")
        edge_count += len(deps)
        if edge_count > 16384:
            raise ValueError("graph exceeds 16384 edges")
        names = []
        for dep in deps:
            expected = {"node_id", "artifact_sha256"}
            if signed:
                expected.add("node_digest")
            if not isinstance(dep, dict) or set(dep) != expected:
                raise ValueError("invalid dependency fields")
            names.append(nonblank(dep["node_id"], "dependency node_id"))
            digest(dep["artifact_sha256"])
            if signed:
                digest(dep["node_digest"])
        if names != sorted(set(names)):
            raise ValueError("dependencies must be sorted and unique")
        if kind == "release-artifact" and not deps:
            raise ValueError("orphaned unattested release deliverable")
        indexed[nid] = node
    indegree = {nid: len(node["dependencies"]) for nid, node in indexed.items()}
    children: dict[str, list[str]] = {nid: [] for nid in indexed}
    for nid, node in indexed.items():
        for dep in node["dependencies"]:
            parent = indexed.get(dep["node_id"])
            if parent is None:
                raise ValueError("dangling artifact reference")
            if dep["artifact_sha256"] != parent["artifact_sha256"]:
                raise ValueError("cross-node SHA-256 substitution")
            children[dep["node_id"]].append(nid)
    ready = [nid for nid in indexed if indegree[nid] == 0]
    heapq.heapify(ready)
    order = []
    while ready:
        nid = heapq.heappop(ready)
        order.append(nid)
        for child in children[nid]:
            indegree[child] -= 1
            if not indegree[child]:
                heapq.heappush(ready, child)
    if len(order) != len(indexed):
        raise ValueError("cycle in release DAG")
    return indexed, order


def _coverage(indexed: dict[str, Any], deliverables: Any) -> None:
    names = _names(deliverables, "deliverables")
    if any(name not in indexed for name in names):
        raise ValueError("dangling release deliverable")
    if any(indexed[n]["artifact_kind"] != "release-artifact" for n in names):
        raise ValueError("deliverables must reference release-artifact nodes")
    if not {
        n for n in indexed if indexed[n]["artifact_kind"] == "release-artifact"
    } <= set(names):
        raise ValueError("undeclared release deliverable")
    visited: set[str] = set()
    pending = list(names)
    while pending:
        nid = pending.pop()
        if nid not in visited:
            visited.add(nid)
            pending.extend(d["node_id"] for d in indexed[nid]["dependencies"])
    if visited != indexed.keys():
        raise ValueError("orphaned nodes outside release ancestry")


def build_release_graph(
    nodes: Sequence[Mapping[str, Any]],
    signing_key: str | bytes,
    *,
    graph_id: str,
    deliverables: Sequence[str],
    timestamp: int = 0,
    signing_keys: Mapping[str, str | bytes] | None = None,
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Sign nodes in canonical Kahn order and an aggregate release manifest."""
    nonblank(graph_id, "graph_id")
    integer(timestamp, "timestamp", 2**32 - 1)
    if isinstance(nodes, (str, bytes)) or not isinstance(nodes, (list, tuple)):
        raise ValueError("nodes must be an array")
    if isinstance(deliverables, (str, bytes)) or not isinstance(
        deliverables, (list, tuple)
    ):
        raise ValueError("deliverables must be an array")
    sources = json_copy(list(nodes))
    # Builders normalize order; verifiers require the canonical wire order.
    for node in sources:
        if isinstance(node, dict) and isinstance(node.get("dependencies"), list):
            node["dependencies"].sort(
                key=lambda d: str(d.get("node_id", "")) if isinstance(d, dict) else ""
            )
    indexed, order = _nodes(sources, signed=False)
    names = list(deliverables)
    for name in names:
        nonblank(name, "deliverable")
    names.sort()
    _coverage(indexed, names)
    keys = dict(signing_keys or {})
    if set(keys) - indexed.keys():
        raise ValueError("signing_keys contains an unknown node")
    signed: dict[str, Any] = {}
    pins = []
    for nid in order:
        node = indexed[nid]
        when = node.get("timestamp", timestamp)
        if when > timestamp:
            raise ValueError("node timestamp follows release timestamp")
        deps = []
        for dep in node["dependencies"]:
            parent = signed[dep["node_id"]]
            if parent["timestamp"] > when:
                raise ValueError("dependency timestamp follows child timestamp")
            deps.append({**dep, "node_digest": sha256(parent, NODE_HASH_DOMAIN)})
        signed[nid] = sign(
            {
                **node,
                "schema_version": 1,
                "graph_id": graph_id,
                "timestamp": when,
                "dependencies": deps,
            },
            private_key(keys.get(nid, signing_key)),
            NODE_DOMAIN,
        )
        pins.append(signed[nid]["public_key_pem"])
    graph = sign(
        {
            "schema_version": 1,
            "kind": "aegismark-release-graph",
            "graph_id": graph_id,
            "timestamp": timestamp,
            "nodes": list(signed.values()),
            "deliverables": names,
        },
        private_key(signing_key),
        GRAPH_DOMAIN,
    )
    pins.append(graph["public_key_pem"])
    verdict = verify_release_graph(graph, public_keys=pins, keyring=keyring)
    if not verdict["verification_passed"]:
        raise ValueError(verdict["reason"])
    return graph


def verify_release_graph(
    graph: Mapping[str, Any] | str | Path,
    *,
    public_keys: Sequence[str | bytes] = (),
    keyring: Keyring | str | Path | None = None,
    expected_graph_digest: str | None = None,
    expected_graph_id: str | None = None,
    expected_artifacts: Mapping[str, str] | None = None,
    artifact_paths: Mapping[str, str | Path] | None = None,
) -> dict[str, Any]:
    """Check signatures, full-key trust, DAG edges, ancestry and optional bytes."""
    result: dict[str, Any] = {
        "schema_version": 1,
        "kind": "aegismark-release-graph-verification",
        "verification_passed": False,
        "graph_id": None,
        "graph_digest": None,
        "node_count": 0,
        "edge_count": 0,
        "artifact_bytes_checked": [],
        "deliverables": [],
        "findings": [],
        "reason": "",
        "evidence_scope": SCOPE,
    }
    try:
        value = document(graph)
        if (
            set(value) != GRAPH_FIELDS
            or type(value["schema_version"]) is not int
            or value["schema_version"] != 1
            or value["kind"] != "aegismark-release-graph"
        ):
            raise ValueError("invalid release graph schema")
        nonblank(value["graph_id"], "graph_id")
        when = integer(value["timestamp"], "timestamp", 2**32 - 1)
        if (
            expected_graph_id is not None
            and nonblank(expected_graph_id, "expected_graph_id") != value["graph_id"]
        ):
            raise ValueError("unexpected release graph identity")
        indexed, order = _nodes(value["nodes"], signed=True)
        if [n["node_id"] for n in value["nodes"]] != order:
            raise ValueError("noncanonical topological node ordering")
        _coverage(indexed, value["deliverables"])
        for node in value["nodes"]:
            if node["graph_id"] != value["graph_id"] or node["timestamp"] > when:
                raise ValueError("node graph identity or time mismatch")
            for dep in node["dependencies"]:
                parent = indexed[dep["node_id"]]
                if dep["node_digest"] != sha256(parent, NODE_HASH_DOMAIN):
                    raise ValueError("cross-node signed digest substitution")
                if parent["timestamp"] > node["timestamp"]:
                    raise ValueError("dependency timestamp follows child timestamp")
            authenticate(node, NODE_DOMAIN, node["timestamp"], public_keys, keyring)
        authenticate(value, GRAPH_DOMAIN, when, public_keys, keyring)
        root = sha256(value, HASH_DOMAIN)
        if expected_graph_digest is not None:
            digest(expected_graph_digest)
            if root != expected_graph_digest:
                raise ValueError("externally retained release graph digest mismatch")
        if expected_artifacts is not None and not isinstance(
            expected_artifacts, Mapping
        ):
            raise ValueError("expected_artifacts must map node IDs to SHA-256 digests")
        if artifact_paths is not None and not isinstance(artifact_paths, Mapping):
            raise ValueError("artifact_paths must map node IDs to local paths")
        for nid, expected in (expected_artifacts or {}).items():
            nonblank(nid, "expected artifact node_id")
            digest(expected)
            if nid not in indexed or indexed[nid]["artifact_sha256"] != expected:
                raise ValueError("external artifact inventory mismatch: " + nid)
        checked = []
        for nid, path in sorted((artifact_paths or {}).items()):
            if nid not in indexed:
                raise ValueError("artifact path references unknown node")
            hasher = hashlib.sha256()
            with Path(path).open("rb") as stream:
                while chunk := stream.read(1024 * 1024):
                    hasher.update(chunk)
            if hasher.hexdigest() != indexed[nid]["artifact_sha256"]:
                raise ValueError("artifact bytes SHA-256 mismatch: " + nid)
            checked.append(nid)
        result.update(
            verification_passed=True,
            graph_id=value["graph_id"],
            graph_digest=root,
            node_count=len(indexed),
            edge_count=sum(len(n["dependencies"]) for n in indexed.values()),
            deliverables=value["deliverables"],
            artifact_bytes_checked=checked,
        )
    except (ValueError, TypeError, KeyError, OSError, UnsupportedAlgorithm) as exc:
        result["reason"] = str(exc) or "invalid release graph"
        result["findings"] = [
            {
                "rule_id": "release_graph.invalid",
                "severity": "error",
                "message": result["reason"],
            }
        ]
    return result


def render_release_graph_json(report: Mapping[str, Any]) -> str:
    return render_json(report)


def render_release_graph_markdown(report: Mapping[str, Any]) -> str:
    return render_markdown(report, "AegisMark release graph")


def render_release_graph_sarif(report: Mapping[str, Any]) -> str:
    return render_sarif(report, "AegisMark release graph", report.get("findings", []))


def render_release_graph_html(report: Mapping[str, Any]) -> str:
    return render_html(report, "AegisMark release graph")
