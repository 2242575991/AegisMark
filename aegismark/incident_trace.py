"""Read-only incident blast radius over native authenticated digest evidence."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from aegismark._custody_format import (
    nonblank,
    render_html,
    render_json,
    render_markdown,
    render_sarif,
)
from aegismark._incident_evidence import Flow, ingest
from aegismark._provenance_input import json_copy
from aegismark.crypto.asymmetric import canonical_json
from aegismark.quorum import verify_quorum
from aegismark.trust._validation import digest
from aegismark.trust.keyring import Keyring, canonical_public_key

__all__ = [
    "trace_incident",
    "incident_exit_code",
    "render_incident_json",
    "render_incident_markdown",
    "render_incident_sarif",
    "render_incident_html",
]
INDICATORS = ("artifact_sha256", "key_id", "dataset_digest", "component")
SCOPE = (
    "Read-only trace over explicit native baseline-verified evidence; use a retained "
    "historical Keyring snapshot to investigate subsequently revoked signers. "
    "Digest equality joins evidence across corpora; canonical JSON bytes identify "
    "in-memory documents, exact file bytes identify supplied document paths. "
    "Signed claims do not certify subject bytes outside native air-gap replay. "
    "Checkpoint membership requires a complete authenticated log prefix. "
    "Backward ancestry is context, not proof of compromise; only forward closure "
    "from matched indicators is impacted. Unmatched indicators and absent evidence "
    "remain coverage gaps; no completeness or trusted-time claim. No containment "
    "action is executed and no keys, artifacts or ledgers are modified."
)


def _closure(seeds: set[str], adjacency: dict[str, set[str]]) -> set[str]:
    visited = set(seeds)
    pending = list(sorted(seeds))
    while pending:
        current = pending.pop()
        for child in sorted(adjacency[current]):
            if child not in visited:
                visited.add(child)
                pending.append(child)
    return visited


def trace_incident(
    corpus: Sequence[Mapping[str, Any]],
    indicators: Sequence[Mapping[str, str]],
    *,
    keyring: Keyring | str | Path,
    public_keys: Sequence[str | bytes] = (),
) -> dict[str, Any]:
    """Verify first, join exact digests, then trace forward impact/backward context.

    Corpus rows contain artifact_id/kind/document (path for airgap-bundle).
    Indicators contain exactly kind/value. component matches an exact name,
    versionless normalized purl or full purl in the authenticated SBOM body.
    """
    if not isinstance(corpus, (list, tuple)) or not 1 <= len(corpus) <= 4096:
        raise ValueError("corpus requires 1 to 4096 entries")
    if not isinstance(indicators, (list, tuple)) or not 1 <= len(indicators) <= 4096:
        raise ValueError("indicators requires 1 to 4096 entries")
    if isinstance(public_keys, (str, bytes)) or len(public_keys) > 128:
        raise ValueError("public_keys requires at most 128 PEM pins")
    pins = [canonical_public_key(p) for p in public_keys]
    original = keyring if isinstance(keyring, Keyring) else Keyring(keyring)
    ring = Keyring.from_json(canonical_json(original.to_dict()))
    entries, signals = json_copy(list(corpus)), json_copy(list(indicators))
    ids = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("corpus entries must be objects")
        ids.append(nonblank(entry.get("artifact_id"), "artifact_id"))
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate corpus artifact_id")
    normalized = set()
    for signal in signals:
        if (
            not isinstance(signal, dict)
            or set(signal) != {"kind", "value"}
            or not isinstance(signal["kind"], str)
            or signal["kind"] not in INDICATORS
        ):
            raise ValueError("indicator requires a supported kind and value")
        kind = signal["kind"]
        value = nonblank(signal["value"], "indicator value")
        if kind != "component":
            digest(value, kind, 16 if kind == "key_id" else 64)
        normalized.add((kind, value))
    flow = Flow()
    for entry in sorted(entries, key=lambda row: row["artifact_id"]):
        try:
            ingest(entry, ring, pins, flow)
        except (KeyError, TypeError, AttributeError, IndexError) as exc:
            raise ValueError(
                "invalid native incident evidence: " + entry["artifact_id"]
            ) from exc
    forward: dict[str, set[str]] = {sha: set() for sha in flow.nodes}
    backward: dict[str, set[str]] = {sha: set() for sha in flow.nodes}
    for parent, child in flow.edges:
        forward[parent].add(child)
        backward[child].add(parent)
    seeds: set[str] = set()
    matches: list[dict[str, Any]] = []
    for kind, value in sorted(normalized):
        hits = sorted(
            sha
            for sha, node in flow.nodes.items()
            if (
                value in node["signers"]
                if kind == "key_id"
                else value in node["components"]
                if kind == "component"
                else sha == value
            )
        )
        seeds.update(hits)
        matches.append({"kind": kind, "value": value, "matched_digests": hits})
    impacted = _closure(seeds, forward)
    ancestry = _closure(seeds, backward)
    # Report every direct indicator entry. Root-cause attribution beyond these
    # signed matches would require external incident evidence.
    roots = sorted(seeds)
    disabled = {value for kind, value in normalized if kind == "key_id"}
    policy = ring.to_dict()
    for row in policy["keys"]:
        if row["key_id"] in disabled and row["status"] != "revoked":
            row.update(
                status="revoked",
                revoked_at=max(row["created_at"], row.get("rotated_at") or 0),
                revocation_reason="incident simulation",
            )
    candidate_ring = Keyring.from_json(canonical_json(policy))
    quorums = []
    for item in sorted(flow.quorums, key=lambda row: row["artifact_id"]):
        result = verify_quorum(
            item["document"], keyring=candidate_ring, public_keys=pins, **item["policy"]
        )
        count = result["trusted_signer_count"]
        owners = result["distinct_owner_count"]
        config = item["policy"]
        lost = (
            count < config["threshold"]
            or (config["distinct_owners"] and owners < config["threshold"])
            or bool(result["missing_roles"])
        )
        if lost or item["digest"] in impacted:
            quorums.append(
                {
                    "artifact_id": item["artifact_id"],
                    "digest": item["digest"],
                    "threshold": config["threshold"],
                    "remaining_trusted_signers": count,
                    "remaining_distinct_owners": owners,
                    "missing_roles": result["missing_roles"],
                    "quorum_degraded": bool(lost),
                }
            )
    releases = sorted(flow.releases & impacted)
    actions = []
    for kid in sorted(disabled):
        actions.append(
            {"priority": 0, "action": "revoke-and-rotate-signer", "target": kid}
        )
    for sha in releases:
        actions.extend(
            [
                {"priority": 1, "action": "quarantine-release", "target": sha},
                {
                    "priority": 2,
                    "action": "rebuild-from-reviewed-inputs",
                    "target": sha,
                },
                {
                    "priority": 3,
                    "action": "re-sign-and-re-witness-release",
                    "target": sha,
                },
            ]
        )
    for row in quorums:
        if row["quorum_degraded"]:
            actions.append(
                {
                    "priority": 2,
                    "action": "restore-independent-witness-quorum",
                    "target": row["artifact_id"],
                }
            )
    if impacted:
        actions.append(
            {
                "priority": 4,
                "action": "publish-fresh-checkpoint-and-retain-incident-evidence",
                "target": "incident",
            }
        )
    findings = [
        {
            "rule_id": "incident.impacted-release",
            "severity": "error",
            "message": "Impacted release artifact: " + sha,
        }
        for sha in releases
    ]
    findings.extend(
        {
            "rule_id": "incident.quorum-loss",
            "severity": "error",
            "message": "Witness quorum below policy: " + row["artifact_id"],
        }
        for row in quorums
        if row["quorum_degraded"]
    )
    findings.extend(
        {
            "rule_id": "incident.unmatched-indicator",
            "severity": "warning",
            "message": row["kind"] + ": " + row["value"],
        }
        for row in matches
        if not row["matched_digests"]
    )
    return {
        "schema_version": 1,
        "kind": "aegismark-incident-trace",
        "indicators": matches,
        "root_cause_entry_digests": roots,
        "upstream_context_digests": sorted(ancestry - seeds),
        "impacted_digests": sorted(impacted),
        "impacted_release_artifacts": releases,
        "impact_count": len(impacted),
        "quorums": quorums,
        "checkpoints": [
            {**row, "impacted": row["digest"] in impacted}
            for row in sorted(flow.checkpoints, key=lambda row: row["artifact_id"])
        ],
        "nodes": [
            {
                "sha256": sha,
                "labels": sorted(node["labels"]),
                "signer_key_ids": sorted(node["signers"]),
            }
            for sha, node in sorted(flow.nodes.items())
        ],
        "edges": [{"upstream": a, "downstream": b} for a, b in sorted(flow.edges)],
        "containment_steps": sorted(
            actions, key=lambda row: (row["priority"], row["target"], row["action"])
        ),
        "findings": findings,
        "evidence_scope": SCOPE,
    }


def incident_exit_code(report: Mapping[str, Any], fail_on_impact: bool = False) -> int:
    if type(fail_on_impact) is not bool:
        raise ValueError("fail_on_impact must be boolean")
    return int(fail_on_impact and report["impact_count"] > 0)


def render_incident_json(report: Mapping[str, Any]) -> str:
    return render_json(report)


def render_incident_markdown(report: Mapping[str, Any]) -> str:
    return render_markdown(report, "AegisMark incident trace")


def render_incident_sarif(report: Mapping[str, Any]) -> str:
    return render_sarif(report, "AegisMark incident trace", report.get("findings", []))


def render_incident_html(report: Mapping[str, Any]) -> str:
    return render_html(report, "AegisMark incident trace")
