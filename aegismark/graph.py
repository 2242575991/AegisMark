"""Deterministic, dependency-free provenance lineage with explicit trust scope."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from aegismark.capsule import _receipt_trust, verify_capsule
from aegismark.crypto.asymmetric import canonical_json
from aegismark.crypto.payload import Secret
from aegismark.trust._validation import strict_json
from aegismark.trust.keyring import Keyring, key_id, load_keyring

__all__ = ["build_lineage_graph", "render_lineage_graph"]


def build_lineage_graph(
    source: Mapping[str, Any] | str | Path,
    *,
    secret: Secret | None = None,
    public_key: bytes | None = None,
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Build artifact -> receipt -> signer -> checkpoint -> policy relationships.

    Capsules are verified before graphing. Detached signatures are verified,
    while audit snapshots remain caller-supplied observations, never new proof.
    """
    source_name = "evidence.json"
    if isinstance(source, (str, Path)):
        path = Path(source)
        source_name = path.name
        if path.name.endswith(".aegismark-capsule.zip"):
            data = verify_capsule(
                path, secret=secret, public_key=public_key, keyring=keyring
            )
            if not data["verification_passed"]:
                raise ValueError("capsule verification failed: " + data["reason"])
        else:
            with path.open("rb") as stream:
                raw = stream.read(16 * 1024 * 1024 + 1)
            if len(raw) > 16 * 1024 * 1024:
                raise ValueError("graph evidence exceeds 16 MiB")
            data = strict_json(raw)
    else:
        data = dict(source)
    if not isinstance(data, dict):
        raise ValueError("graph source must be a JSON object")
    scope = "caller-supplied-audit-snapshot"
    if "files" in data:
        from aegismark.policy import _audit_rows

        rows = _audit_rows(data)
        if data.get("kind") == "aegismark-capsule-verification":
            # Only the path branch above authenticates an actual capsule. A JSON
            # copy claiming success is still an observation supplied by caller.
            scope = (
                "verified-capsule"
                if isinstance(source, (str, Path))
                and str(source).endswith(".aegismark-capsule.zip")
                else scope
            )
    else:
        receipt = data.get("provenance", data.get("receipt", data))
        if "payloadType" in data:
            from aegismark.attest import verify_intoto

            verdict = verify_intoto(data, public_key=public_key, keyring=keyring)
            if not verdict["verification_passed"]:
                raise ValueError("DSSE verification failed: " + verdict["reason"])
            receipt = verdict["statement"]["predicate"]["receipt"]
            scope = "verified-dsse-endorsement"
        else:
            if not isinstance(receipt, dict):
                raise ValueError("graph source must contain a receipt")
            verdict = _receipt_trust(receipt, secret, public_key, load_keyring(keyring))
            if not verdict["verification_passed"]:
                raise ValueError("receipt verification failed: " + verdict["reason"])
            if "provenance" in data:
                kind = receipt.get("statement", {}).get("kind")
                if kind == "dataset":
                    from aegismark.dataset import _validate

                    _validate(data)
                elif kind == "stream":
                    from aegismark.stream import _validate_statement

                    _validate_statement(receipt["statement"])
                    if not isinstance(data.get("chunk_digests"), list):
                        raise ValueError("stream sidecar requires chunk digests")
                else:
                    raise ValueError("unsupported graph sidecar kind")
            scope = "verified-receipt-signature; artifact content not re-read"
        statement = receipt.get("statement", {})
        rows = [
            {
                "path": statement.get("file_name", source_name),
                "status": "verified",
                "inspection": {**verdict, "receipt": receipt},
            }
        ]
    nodes: dict[str, dict[str, Any]] = {}
    edges: set[tuple[str, str, str]] = set()

    def node(kind: str, label: str, details: Any) -> str:
        if not isinstance(label, str) or not label.strip():
            raise ValueError("graph node label must be nonblank text")
        identity = (
            "n"
            + hashlib.sha256(
                canonical_json({"kind": kind, "label": label, "details": details})
            ).hexdigest()
        )
        nodes[identity] = {
            "id": identity,
            "kind": kind,
            "label": label,
            "details": details,
        }
        return identity

    for row in rows:
        inspection = row.get("inspection", {})
        artifact = node(
            "artifact",
            row["path"],
            {"status": row["status"], "sha256": inspection.get("artifact_sha256")},
        )
        receipt = (
            inspection.get("receipt")
            or inspection.get("provenance")
            or inspection.get("capsule_manifest_receipt")
        )
        last = artifact
        if isinstance(receipt, dict):
            sha = hashlib.sha256(canonical_json(receipt)).hexdigest()
            last = node("receipt", "receipt sha256:" + sha, receipt)
            edges.add((artifact, last, "has receipt"))
            pem = receipt.get("public_key_pem")
            signer = key_id(pem) if isinstance(pem, str) else inspection.get("key_id")
            if signer is not None or receipt.get("algorithm") == "HMAC-SHA256":
                signer = signer or "HMAC-SHA256 (shared secret)"
                key_node = node(
                    "signer",
                    str(signer),
                    {
                        "algorithm": receipt.get("algorithm", "Ed25519"),
                        "trust_state": inspection.get("trust_state", "unreported"),
                    },
                )
                edges.add((last, key_node, "signed by"))
                last = key_node
        checkpoint = inspection.get(
            "checkpoint", row.get("checkpoint", data.get("checkpoint"))
        )
        if isinstance(checkpoint, dict):
            checkpoint_node = node(
                "checkpoint",
                "checkpoint " + str(checkpoint.get("merkle_root", "unknown")),
                checkpoint,
            )
            edges.add((last, checkpoint_node, "checkpoint evidence"))
            last = checkpoint_node
        policies = data.get("policy_results", [])
        if "policy_passed" in data:
            policies = [data]
        if not isinstance(policies, list):
            raise ValueError("graph policy_results must be an array")
        for policy in policies:
            if (
                not isinstance(policy, dict)
                or type(policy.get("policy_passed")) is not bool
            ):
                raise ValueError("graph policy verdict must contain a boolean")
            policy_node = node(
                "policy",
                "policy PASS" if policy["policy_passed"] else "policy FAIL",
                policy,
            )
            edges.add((last, policy_node, "policy verdict"))
    return {
        "schema_version": 1,
        "kind": "aegismark-lineage-graph",
        "evidence_scope": scope,
        "nodes": [nodes[k] for k in sorted(nodes)],
        "edges": [
            {"source": s, "target": t, "label": label} for s, t, label in sorted(edges)
        ],
    }


def _mermaid(value: str) -> str:
    # Mermaid entity syntax keeps quotes, brackets, markup and newlines inert.
    return "".join(
        c if c.isascii() and (c.isalnum() or c == " ") else f"#{ord(c)};" for c in value
    )


def render_lineage_graph(graph: Mapping[str, Any], format: str = "json") -> str:
    """Render escaped Mermaid, Graphviz DOT or canonical deterministic JSON."""
    if format == "json":
        return (
            json.dumps(
                dict(graph),
                ensure_ascii=True,
                sort_keys=True,
                indent=2,
                allow_nan=False,
            )
            + "\n"
        )
    if format not in {"mermaid", "dot"}:
        raise ValueError("format must be json, mermaid or dot")
    lines = ["flowchart LR" if format == "mermaid" else "digraph AegisMark {"]
    for node in graph["nodes"]:
        if not isinstance(node.get("id"), str) or not re.fullmatch(
            r"n[0-9a-f]{64}", node["id"]
        ):
            raise ValueError("invalid graph node id")
        label = (
            _mermaid(node["label"])
            if format == "mermaid"
            else json.dumps(node["label"], ensure_ascii=True)
        )
        lines.append(
            f'  {node["id"]}["{label}"]'
            if format == "mermaid"
            else f"  {node['id']} [label={label}];"
        )
    ids = {n["id"] for n in graph["nodes"]}
    for edge in graph["edges"]:
        if edge["source"] not in ids or edge["target"] not in ids:
            raise ValueError("graph edge references an unknown node")
        label = (
            _mermaid(edge["label"])
            if format == "mermaid"
            else json.dumps(edge["label"], ensure_ascii=True)
        )
        lines.append(
            f"  {edge['source']} -->|{label}| {edge['target']}"
            if format == "mermaid"
            else f"  {edge['source']} -> {edge['target']} [label={label}];"
        )
    if format == "dot":
        lines.append("}")
    return "\n".join(lines) + "\n"
