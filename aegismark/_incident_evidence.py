"""Native authenticated adapters into a bounded digest flow graph."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from aegismark._custody_format import document, nonblank
from aegismark._provenance_input import bounded_read
from aegismark._rotation_evidence import references, verify
from aegismark.crypto.asymmetric import canonical_json
from aegismark.quorum import validate_quorum_policy
from aegismark.trust._validation import digest
from aegismark.trust.keyring import Keyring, key_id

KINDS = (
    "release-graph",
    "custody-chain",
    "airgap-bundle",
    "checkpoint",
    "quorum",
    "receipt",
    "sbom",
)


def source_hash(source: Any, value: Mapping[str, Any]) -> str:
    raw = (
        bounded_read(Path(source))
        if isinstance(source, (str, Path))
        else canonical_json(value)
    )
    return hashlib.sha256(raw).hexdigest()


class Flow:
    """All joins require exact SHA-256 identity, never names or filesystem paths."""

    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, set[str]]] = {}
        self.edges: set[tuple[str, str]] = set()
        self.releases: set[str] = set()
        self.quorums: list[dict[str, Any]] = []
        self.checkpoints: list[dict[str, Any]] = []

    def add(
        self, sha: str, label: str, signers: Any = (), components: Any = ()
    ) -> None:
        digest(sha)
        node = self.nodes.setdefault(
            sha, {"labels": set(), "signers": set(), "components": set()}
        )
        node["labels"].add(label)
        node["signers"].update(signers)
        node["components"].update(components)
        if len(self.nodes) > 16384:
            raise ValueError("incident graph exceeds 16384 digest nodes")

    def link(self, parent: str, child: str) -> None:
        if parent != child:
            self.edges.add((parent, child))
        if len(self.edges) > 65536:
            raise ValueError("incident graph exceeds 65536 edges")

    def claims(self, value: Any, label: str, target: str) -> None:
        """Only called on authenticated signed statements, never free metadata."""
        if not isinstance(value, dict):
            return
        for field in (
            "artifact_sha256",
            "dataset_sha256",
            "whole_sha256",
            "source_row_merkle_root",
            "row_merkle_root",
            "chunk_merkle_root",
            "document_sha256",
            "inventory_sha256",
            "body_sha256",
            "pcm_sha256",
        ):
            sha = value.get(field)
            if sha is not None:
                digest(sha, field)
                self.add(sha, label + "/" + field)
                self.link(sha, target)


def _sbom(
    source: Any, ring: Keyring, pins: list[bytes]
) -> tuple[dict[str, Any], list[str], list[str]]:
    from aegismark.crypto.statements import verify_statement
    from aegismark.sbom.attestation import _split
    from aegismark.sbom.governance import normalize_sbom

    value = document(source)
    body, signed = _split(value)
    if not signed or signed.get("algorithm") != "Ed25519":
        raise ValueError("incident SBOM requires an Ed25519 attestation")
    pem = signed["public_key_pem"].encode("ascii")
    record = ring.resolve_key(pem)
    if (record and record.status == "revoked") or (record is None and pem not in pins):
        raise ValueError("SBOM signer is revoked or untrusted")
    result = verify_statement(signed, "sbom", public_key=pem)
    if (
        not result["verification_passed"]
        or signed["statement"].get("kind") != "sbom"
        or type(signed["statement"].get("schema_version")) is not int
        or signed["statement"]["schema_version"] != 1
        or signed["statement"].get("document_sha256")
        != hashlib.sha256(canonical_json(body)).hexdigest()
    ):
        raise ValueError("invalid signed SBOM document")
    from aegismark._rotation_evidence import _time

    when = _time(signed)
    if (
        record
        and when is not None
        and (
            when < record.created_at
            or (record.rotated_at is not None and when >= record.rotated_at)
        )
    ):
        raise ValueError("SBOM signer outside rotation window")
    names: set[str] = set()
    for row in normalize_sbom(body):
        names.update((row["id"], row["name"]))
    pending = [body]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if isinstance(item.get("purl"), str):
                names.add(item["purl"])
            if item.get("referenceType") == "purl":
                names.add(nonblank(item.get("referenceLocator"), "purl"))
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return value, [key_id(pem)], sorted(names)


def ingest(entry: dict[str, Any], ring: Keyring, pins: list[bytes], flow: Flow) -> None:
    aid = nonblank(entry.get("artifact_id"), "artifact_id")
    kind = entry.get("kind")
    if not isinstance(kind, str) or kind not in KINDS:
        raise ValueError("unsupported incident evidence kind")
    field = "path" if kind == "airgap-bundle" else "document"
    extras = (
        {"quorum_policy"}
        if kind == "quorum"
        else {"entries"}
        if kind == "checkpoint"
        else set()
    )
    if set(entry) - ({"artifact_id", "kind", field} | extras) or field not in entry:
        raise ValueError("invalid incident evidence fields")
    source = entry[field]
    value = {} if kind == "airgap-bundle" else document(source)
    policy = validate_quorum_policy(entry.get("quorum_policy", {}))
    components: list[str] = []
    if kind == "sbom":
        value, signers, components = _sbom(source, ring, pins)
    else:
        checked = verify(kind, source, ring, pins, policy)
        if not checked["verification_passed"]:
            raise ValueError(
                "invalid baseline evidence "
                + aid
                + ": "
                + str(checked.get("reason", "verification failed"))
            )
        signers = sorted(
            {kid for kid, _ in references(kind, source, ring, pins, policy)}
        )
    if any(ring.resolve_key(kid) is None for kid in signers):
        raise ValueError("every baseline signer requires a retained Keyring record")
    own = source_hash(source, value)
    flow.add(own, aid, signers, components)
    if kind == "release-graph":
        indexed = {node["node_id"]: node for node in value["nodes"]}
        for node in value["nodes"]:
            sha = node["artifact_sha256"]
            flow.add(
                sha,
                aid + "/" + node["node_id"],
                [node["signer_key_id"], value["signer_key_id"]],
            )
            for dep in node["dependencies"]:
                parent = indexed[dep["node_id"]]
                flow.add(
                    parent["artifact_sha256"],
                    aid + "/" + parent["node_id"],
                    [parent["signer_key_id"]],
                )
                flow.link(parent["artifact_sha256"], sha)
            flow.link(sha, own)
            if node["node_id"] in value["deliverables"]:
                flow.releases.add(sha)
    elif kind == "custody-chain":
        for stage in value["stages"]:
            label = aid + "/" + stage["stage_role"]
            for sha in stage["input_digests"]:
                flow.add(sha, label + "/input")
            for sha in stage["output_digests"]:
                flow.add(sha, label + "/output", [stage["signer_key_id"]])
                for parent in stage["input_digests"]:
                    flow.link(parent, sha)
                flow.link(sha, own)
                if stage["stage_role"] == "release-artifact":
                    flow.releases.add(sha)
    elif kind == "airgap-bundle":
        from aegismark._airgap_format import INVENTORY, object_json, read_archive

        content = read_archive(Path(source))
        inventory = object_json(content[INVENTORY])
        for member in inventory["members"]:
            sha, label = member["sha256"], aid + "/" + member["path"]
            flow.add(sha, label)
            flow.link(sha, own)
            if member["role"] == "attestation":
                nested = {
                    "artifact_id": label,
                    "kind": "quorum",
                    "document": object_json(content[member["path"]]),
                    "quorum_policy": inventory["policy"]["quorum"],
                }
                ingest(nested, ring, pins, flow)
                flow.link(source_hash(nested["document"], nested["document"]), sha)
            elif member["role"] == "sbom":
                nested = {
                    "artifact_id": label,
                    "kind": "sbom",
                    "document": object_json(content[member["path"]]),
                }
                ingest(nested, ring, pins, flow)
                flow.link(source_hash(nested["document"], nested["document"]), sha)
            elif member["role"] in {"receipt", "sidecar"}:
                from aegismark._rotation_evidence import receipt

                signed = receipt(object_json(content[member["path"]]))
                flow.claims(signed.get("statement", signed), label, sha)
        # Native inventory bindings identify which evidence endorses which bytes.
        indexed = {row["path"]: row["sha256"] for row in inventory["members"]}
        for binding in inventory.get("bindings", []):
            for subject in binding["subjects"]:
                flow.link(indexed[subject], indexed[binding["evidence"]])
    elif kind == "quorum":
        signed = json.loads(base64.b64decode(value["payload"], validate=True))
        for subject in signed["subject"]:
            sha = digest(subject["digest"]["sha256"])
            flow.add(sha, aid + "/subject")
            flow.link(sha, own)
        flow.quorums.append(
            {"artifact_id": aid, "digest": own, "document": value, "policy": policy}
        )
    elif kind == "checkpoint":
        flow.checkpoints.append(
            {"artifact_id": aid, "digest": own, "tree_size": value["tree_size"]}
        )
        if "entries" in entry:
            from aegismark.trust.transparency import verify_log_bytes

            entries = entry["entries"]
            if not isinstance(entries, list) or len(entries) > 4096:
                raise ValueError("checkpoint entries must be a bounded log snapshot")
            raw = b"".join(canonical_json(row) + b"\n" for row in entries)
            result = verify_log_bytes(raw, checkpoint=value, keyring=ring)
            if not result["verification_passed"] or len(entries) != value["tree_size"]:
                raise ValueError(
                    "checkpoint entries must match its authenticated prefix exactly"
                )
            for row in entries:
                sha = digest(row["receipt_sha256"])
                flow.add(sha, aid + "/entry")
                flow.link(sha, own)
    elif kind == "sbom":
        from aegismark.sbom.attestation import _split

        _, sbom_signed = _split(value)
        assert sbom_signed is not None
        flow.claims(sbom_signed["statement"], aid, own)
        for row in sbom_signed["statement"]["files"]:
            sha = digest(row["sha256"])
            flow.add(sha, aid + "/file/" + row["path"])
            flow.link(sha, own)
    else:
        from aegismark._rotation_evidence import receipt

        signed = receipt(value)
        flow.claims(signed.get("statement", signed), aid, own)
