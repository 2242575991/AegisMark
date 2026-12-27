"""Live functional evidence for publisher lifecycle and retained log anchors."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from aegismark.audit import audit_directory, audit_exit_code
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.inspect import inspect_artifact
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.trust import Keyring, key_id
from aegismark.trust.transparency import (
    TransparencyLog,
    verify_inclusion_proof,
    verify_log,
)


def measure_trust(output: Path, owner: str) -> dict[str, Any]:
    """Measure actual acceptance/rejection; private keys and secrets stay in memory."""
    rows: list[dict[str, Any]] = []

    def record(case: str, passed: bool, expected: bool, **details: Any) -> None:
        rows.append(
            {
                "case": case,
                "verification_passed": passed,
                "expected_verification": expected,
                **details,
            }
        )

    with TemporaryDirectory(prefix="trust-evidence-", dir=output) as temporary:
        root = Path(temporary)
        assets = root / "assets"
        assets.mkdir()
        private, public, _ = generate_ed25519_keypair()
        artifact = assets / "signed.pdf"
        artifact.write_bytes(
            embed_pdf(
                make_minimal_pdf(),
                owner=owner,
                asset_id="trust-demo",
                timestamp=1_700_000_000,
                signing_key=private,
            )
        )
        policy = Keyring.init_keyring(root / "keyring.json")
        for state in ("unknown", "active", "rotated", "revoked"):
            if state == "active":
                policy.add_key(public, "release", owner, created_at=0)
            elif state == "rotated":
                policy.rotate_key(
                    key_id(public), generate_ed25519_keypair()[1], timestamp=1
                )
            elif state == "revoked":
                policy.revoke_key(
                    key_id(public), "demonstration revocation", timestamp=2
                )
            trusted = state in {"active", "rotated"}
            report = inspect_artifact(artifact, keyring=policy)
            record(
                "inspect-" + state,
                report["verification_passed"],
                trusted,
                trust_state=report["trust_state"],
            )
            audit = audit_directory(assets, keyring=policy)
            exit_code = audit_exit_code(audit, fail_on_unverified=True)
            record(
                "audit-" + state,
                exit_code == 0,
                trusted,
                trust_state=report["trust_state"],
                audit_exit_code=exit_code,
            )

        log = TransparencyLog(root / "receipts.jsonl")
        receipt = inspect_artifact(artifact)["receipt"]
        for i in range(5):
            log.append(
                artifact_path="assets/signed.pdf",
                modality="pdf",
                receipt_sha256=hashlib.sha256(canonical_json(receipt)).hexdigest(),
                owner=owner,
                asset_id=f"demo-{i}",
                key_id=key_id(public),
                timestamp=i,
            )
        record(
            "chain-without-anchor",
            verify_log(log.path)["verification_passed"],
            True,
            tail_protected=False,
        )
        proof = log.prove(4)
        for case, leaf, expected in (
            ("inclusion-odd-tree", proof["entry_hash"], True),
            ("inclusion-wrong-leaf", "f" * 64, False),
        ):
            record(
                case,
                verify_inclusion_proof(
                    leaf, 4, 5, proof["proof"], proof["merkle_root"]
                ),
                expected,
            )
        anchor = log.checkpoint(signing_key=private, timestamp=10)
        record(
            "signed-checkpoint",
            verify_log(log.path, checkpoint=anchor, public_key=public)[
                "verification_passed"
            ],
            True,
        )
        record(
            "changed-checkpoint-timestamp",
            verify_log(
                log.path, checkpoint=replace(anchor, timestamp=11), public_key=public
            )["verification_passed"],
            False,
        )
        lines = log.path.read_bytes().splitlines(keepends=True)
        original_entries = log.entries
        for change in (
            "deleted-middle",
            "reordered",
            "truncated-tail",
            "modified-owner",
        ):
            altered = list(lines)
            if change == "deleted-middle":
                del altered[2]
            elif change == "reordered":
                altered[1], altered[2] = altered[2], altered[1]
            elif change == "truncated-tail":
                altered.pop()
            else:
                altered[2] = (
                    canonical_json({**original_entries[2], "owner": "changed"}) + b"\n"
                )
            changed = root / (change + ".jsonl")
            changed.write_bytes(b"".join(altered))
            record(
                "log-" + change,
                verify_log(changed, checkpoint=anchor, public_key=public)[
                    "verification_passed"
                ],
                False,
            )
    return {"trust_results": rows}
