"""Native, read-only evidence adapters for rotation simulation."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from aegismark._custody_format import document
from aegismark.capsule import _receipt_trust
from aegismark.quorum import validate_quorum_policy, verify_quorum
from aegismark.trust._validation import integer
from aegismark.trust.keyring import Keyring, key_id

KINDS = (
    "receipt",
    "checkpoint",
    "quorum",
    "airgap-bundle",
    "custody-chain",
    "release-graph",
)


def receipt(value: dict[str, Any]) -> dict[str, Any]:
    result = value.get("provenance", value.get("receipt", value))
    if not isinstance(result, dict) or not isinstance(
        result.get("public_key_pem"), str
    ):
        raise ValueError("simulation requires an Ed25519 receipt")
    return result


def verify(
    kind: str,
    source: Any,
    ring: Keyring,
    pins: Sequence[bytes],
    policy: Mapping[str, Any],
) -> dict[str, Any]:
    if kind == "airgap-bundle":
        from aegismark.airgap_bundle import verify_airgap_bundle

        return verify_airgap_bundle(source, keyring=ring, public_keys=pins)
    value = document(source)
    if kind == "custody-chain":
        from aegismark.custody_chain import verify_custody_chain

        return verify_custody_chain(value, keyring=ring, public_keys=pins)
    if kind == "release-graph":
        from aegismark.release_graph import verify_release_graph

        return verify_release_graph(value, keyring=ring, public_keys=pins)
    if kind == "quorum":
        return verify_quorum(
            value, keyring=ring, public_keys=pins, **validate_quorum_policy(policy)
        )
    if kind == "receipt":
        signed = receipt(value)
        pem = signed["public_key_pem"].encode("ascii")
        pin = pem if pem in pins else None
        # Every embedded receipt signer must exist in the baseline/candidate ring.
        # Pins never restore an explicitly revoked key.
        try:
            return _receipt_trust(signed, None, pin, ring)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            return {"verification_passed": False, "reason": str(exc)}
    if kind == "checkpoint":
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

        from aegismark.trust.proofs import _authenticate
        from aegismark.trust.transparency import Checkpoint

        result: dict[str, Any] = {"verification_passed": False, "reason": ""}
        try:
            anchor = Checkpoint.from_dict(value)
            _authenticate(anchor, None, ring, result)
            result["verification_passed"] = bool(result.get("authenticated"))
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm) as exc:
            result["reason"] = str(exc) or "invalid checkpoint signature"
        return result
    raise ValueError("unsupported simulation evidence kind")


def _time(value: dict[str, Any]) -> int | None:
    when = value.get("timestamp", value.get("statement", {}).get("timestamp"))
    if when is not None:
        if isinstance(when, str):
            parsed = datetime.fromisoformat(when.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("signed timestamp requires an explicit timezone")
            when = int(parsed.timestamp())
        return integer(when, "signed timestamp", 2**32 - 1)
    if "timestamp_utc" in value:
        return _time({"timestamp": value["timestamp_utc"]})
    return None


def references(
    kind: str,
    source: Any,
    ring: Keyring,
    pins: Sequence[bytes],
    policy: Mapping[str, Any],
) -> list[tuple[str, int | None]]:
    """Collect only native verified endorsements, never arbitrary metadata IDs."""
    if kind == "airgap-bundle":
        from aegismark._airgap_format import (
            INVENTORY,
            ROOT_RECEIPT,
            object_json,
            read_archive,
        )

        content = read_archive(Path(source))
        root = object_json(content[ROOT_RECEIPT])
        result: list[tuple[str, int | None]] = [(key_id(root["public_key_pem"]), None)]
        inventory = object_json(content[INVENTORY])
        for member in inventory["members"]:
            role = member["role"]
            if role == "artifact":
                from aegismark.airgap_bundle import _inspect_member

                # Native inspection may need a real file for its modality reader.
                # Stage bytes in a disposable directory, never beside the corpus.
                with TemporaryDirectory(prefix="aegismark-rotation-") as temporary:
                    target = Path(temporary) / Path(member["path"]).name
                    target.write_bytes(content[member["path"]])
                    try:
                        inspected = _inspect_member(
                            target, None, {key_id(p): p for p in pins}, ring
                        )
                    except ValueError as exc:
                        if str(exc) != "unsupported binary artifact format":
                            raise
                        inspected = {}
                    signed_artifact = inspected.get("receipt")
                    if isinstance(signed_artifact, dict) and isinstance(
                        signed_artifact.get("public_key_pem"), str
                    ):
                        result.append(
                            (
                                key_id(signed_artifact["public_key_pem"]),
                                _time(signed_artifact),
                            )
                        )
                continue
            if role not in {
                "receipt",
                "sidecar",
                "attestation",
                "sbom",
                "redacted-proof",
            }:
                continue
            value = object_json(content[member["path"]])
            if role == "attestation":
                from aegismark.airgap_bundle import _attestation

                result.extend(
                    references(
                        "quorum", value, ring, pins, inventory["policy"]["quorum"]
                    )
                )
                _, signed_subject, _ = _attestation(value)
                result.append(
                    (key_id(signed_subject["public_key_pem"]), _time(signed_subject))
                )
            elif role == "redacted-proof":
                from aegismark.redacted_proof import verify_redacted_proof

                checked = verify_redacted_proof(value, keyring=ring, public_keys=pins)
                result.extend((kid, None) for kid in checked["verified_key_ids"])
            elif role == "sbom":
                from aegismark.sbom.attestation import _split

                _, signed = _split(value)
                if isinstance(signed, dict) and "public_key_pem" in signed:
                    result.append((key_id(signed["public_key_pem"]), _time(signed)))
            else:
                signed = receipt(value)
                result.append((key_id(signed["public_key_pem"]), _time(signed)))
        return sorted(set(result), key=lambda r: (r[0], -1 if r[1] is None else r[1]))
    value = document(source)
    if kind == "quorum":
        checked = verify(kind, value, ring, pins, policy)
        return [
            (row["key_id"], None)
            for row in checked["signers"]
            if row["signature_valid"] and row["counted"]
        ]
    if kind == "checkpoint":
        return [(value["signer_key_id"], value["timestamp"])]
    if kind == "custody-chain":
        return [
            (stage["signer_key_id"], stage["timestamp"]) for stage in value["stages"]
        ]
    if kind == "release-graph":
        return [
            (node["signer_key_id"], node["timestamp"])
            for node in [value, *value["nodes"]]
        ]
    signed = receipt(value)
    return [(key_id(signed["public_key_pem"]), _time(signed))]


def embedded_quorums(
    source: str | Path,
    ring: Keyring,
    pins: Sequence[bytes],
) -> list[dict[str, Any]]:
    """Evaluate every direct DSSE quorum in an already verified air-gap archive."""
    from aegismark._airgap_format import INVENTORY, object_json, read_archive

    content = read_archive(Path(source))
    inventory = object_json(content[INVENTORY])
    config = inventory["policy"]["quorum"]
    rows = []
    for member in inventory["members"]:
        if member["role"] != "attestation":
            continue
        checked = verify_quorum(
            object_json(content[member["path"]]),
            keyring=ring,
            public_keys=pins,
            **config,
        )
        lost = (
            checked["trusted_signer_count"] < config["threshold"]
            or (
                config["distinct_owners"]
                and checked["distinct_owner_count"] < config["threshold"]
            )
            or bool(checked["missing_roles"])
        )
        rows.append(
            {
                "path": member["path"],
                "threshold": config["threshold"],
                "candidate_trusted_signer_count": checked["trusted_signer_count"],
                "candidate_distinct_owner_count": checked["distinct_owner_count"],
                "missing_roles": checked["missing_roles"],
                "quorum_loss": bool(lost),
            }
        )
    return sorted(rows, key=lambda row: str(row["path"]))
