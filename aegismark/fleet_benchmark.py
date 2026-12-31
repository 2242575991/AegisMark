"""Signed deterministic ten-modality measurements and authenticated drift gates."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from aegismark._custody_format import (
    authenticate,
    document,
    private_key,
    render_html,
    render_json,
    render_markdown,
    render_sarif,
    sign,
)
from aegismark._fleet_cases import MODALITIES, measure
from aegismark.trust._validation import integer
from aegismark.trust.keyring import Keyring

__all__ = [
    "run_fleet_benchmark",
    "verify_fleet_benchmark",
    "compare_fleet_benchmarks",
    "fleet_benchmark_exit_code",
    "render_fleet_json",
    "render_fleet_markdown",
    "render_fleet_sarif",
    "render_fleet_html",
]
DOMAIN = b"AegisMark/fleet-benchmark/sign/v1\0"
SUITE = "aegismark-ten-modality-v1"
SCOPE = (
    "Original synthetic fixtures with fixed epoch and seed; no population robustness "
    "claim. Image BER measures observed raw carrier bits with erasure coverage; "
    "audio/source/SVG BER measures recovered authenticated payloads after correction. "
    "Structured integrity protocols have no bit carrier: BER is null, never zero. "
    "Recovery survival and exact-content tamper rejection are separate measurements. "
    "Signed receipts attest measurements, not independent execution or trusted time."
)
CASES = {
    "image": ("identity", "crop-area10", "rotation-plus2", "noise-sigma3", "wrong-key"),
    "audio": ("identity", "amplitude90", "replacement"),
    "svg": ("identity", "whitespace", "wrong-key"),
    "python": ("identity", "append", "stripped"),
    "markdown": ("identity", "append", "stripped"),
    "pdf": ("identity", "body-edit"),
    "office": tuple(
        f"{fmt}/{case}"
        for fmt in ("docx", "xlsx", "pptx")
        for case in ("identity", "body-edit")
    ),
    "sbom": tuple(
        f"{fmt}/{case}"
        for fmt in ("cyclonedx", "spdx")
        for case in ("identity", "file-edit")
    ),
    "dataset": ("identity", "row-edit"),
    "bundle": ("identity", "file-edit"),
}


def _validate(value: dict[str, Any]) -> None:
    if set(value) != {
        "schema_version",
        "kind",
        "suite",
        "seed",
        "timestamp",
        "rows",
        "evidence_scope",
        "signer_key_id",
        "public_key_pem",
        "signature_b64",
    }:
        raise ValueError("invalid fleet receipt fields")
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or value["kind"] != "aegismark-fleet-benchmark"
        or value["suite"] != SUITE
        or value["evidence_scope"] != SCOPE
    ):
        raise ValueError("unsupported fleet receipt protocol")
    integer(value["seed"], "seed", 2**32 - 1)
    integer(value["timestamp"], "timestamp", 2**32 - 1)
    rows = value["rows"]
    expected = sorted((m, c) for m in MODALITIES for c in CASES[m])
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise ValueError("incomplete fleet case inventory")
    for row, identity in zip(rows, expected, strict=True):
        if not isinstance(row, dict) or set(row) != {
            "modality",
            "case",
            "recovery_success",
            "tamper_rejected",
            "bit_errors",
            "bit_count",
            "observed_bits",
            "ber",
            "coverage",
            "ber_scope",
        }:
            raise ValueError("invalid fleet measurement fields")
        if (row["modality"], row["case"]) != identity:
            raise ValueError("fleet cases must be complete, sorted and unique")
        if type(row["recovery_success"]) is not bool or (
            row["tamper_rejected"] is not None
            and type(row["tamper_rejected"]) is not bool
        ):
            raise ValueError("fleet outcomes require boolean values")
        negative = identity[1].split("/")[-1] in {
            "wrong-key",
            "replacement",
            "stripped",
            "body-edit",
            "file-edit",
            "row-edit",
        }
        if (row["tamper_rejected"] is not None) != negative or (
            negative and row["recovery_success"]
        ):
            raise ValueError("inconsistent fleet measurement category")
        for field in ("bit_count", "observed_bits"):
            integer(row[field], field, 1_000_000)
        observed, count = row["observed_bits"], row["bit_count"]
        coverage = row["coverage"]
        if (
            type(coverage) not in {float, int}
            or not math.isfinite(coverage)
            or not 0 <= coverage <= 1
            or observed > count
            or round(count * coverage) != observed
        ):
            raise ValueError("inconsistent BER observation coverage")
        scope = row["ber_scope"]
        if scope not in {"raw-carrier", "authenticated-payload", "not-a-bit-carrier"}:
            raise ValueError("unsupported BER scope")
        if scope == "not-a-bit-carrier" and (count or coverage or observed):
            raise ValueError("structured integrity has no bit observations")
        error, ber = row["bit_errors"], row["ber"]
        if error is None:
            if ber is not None or observed:
                raise ValueError("unobserved BER must be null")
        else:
            integer(error, "bit_errors", observed)
            if (
                not observed
                or type(ber) not in {int, float}
                or not math.isfinite(ber)
                or ber != error / observed
            ):
                raise ValueError("inconsistent measured BER")


def run_fleet_benchmark(
    signing_key: str | bytes,
    *,
    seed: int = 2027,
    timestamp: int = 0,
) -> dict[str, Any]:
    """Execute all fixed cases and sign measurements; keys never enter reports."""
    from cryptography.hazmat.primitives import serialization

    integer(seed, "seed", 2**32 - 1)
    integer(timestamp, "timestamp", 2**32 - 1)
    key = private_key(signing_key)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    rows = measure(seed, b"aegismark-public-fleet-fixture-v1", pem, public)
    result = sign(
        {
            "schema_version": 1,
            "kind": "aegismark-fleet-benchmark",
            "suite": SUITE,
            "seed": seed,
            "timestamp": timestamp,
            "rows": rows,
            "evidence_scope": SCOPE,
        },
        key,
        DOMAIN,
    )
    _validate(result)
    return result


def verify_fleet_benchmark(
    receipt: Mapping[str, Any] | str | Path,
    *,
    public_keys: Sequence[str | bytes] = (),
    keyring: Keyring | str | Path | None = None,
) -> dict[str, Any]:
    """Require external trust and structurally consistent, complete measurements."""
    value = document(receipt)
    _validate(value)
    if isinstance(public_keys, (str, bytes)) or len(public_keys) > 128:
        raise ValueError("public_keys requires at most 128 pins")
    authenticate(value, DOMAIN, value["timestamp"], public_keys, keyring)
    return value


def compare_fleet_benchmarks(
    baseline: Mapping[str, Any] | str | Path,
    candidate: Mapping[str, Any] | str | Path,
    *,
    public_keys: Sequence[str | bytes] = (),
    keyring: Keyring | str | Path | None = None,
    ber_tolerance: float = 0.0,
) -> dict[str, Any]:
    """Authenticate both receipts; reject mismatched suites/seeds and lost cases."""
    if (
        type(ber_tolerance) not in {float, int}
        or not math.isfinite(ber_tolerance)
        or not 0 <= ber_tolerance <= 1
    ):
        raise ValueError("ber_tolerance must be finite and in [0, 1]")
    before = verify_fleet_benchmark(baseline, public_keys=public_keys, keyring=keyring)
    after = verify_fleet_benchmark(candidate, public_keys=public_keys, keyring=keyring)
    if (before["suite"], before["seed"]) != (after["suite"], after["seed"]):
        raise ValueError("fleet suite and seed must match")
    findings = []
    for old, new in zip(before["rows"], after["rows"], strict=True):
        reasons = []
        if (old["ber_scope"], old["bit_count"]) != (new["ber_scope"], new["bit_count"]):
            reasons.append("measurement scope or bit budget changed")
        if old["ber"] is not None and (
            new["ber"] is None or new["ber"] > old["ber"] + ber_tolerance
        ):
            reasons.append("BER regression")
        if new["coverage"] < old["coverage"]:
            reasons.append("bit observation coverage dropped")
        if old["recovery_success"] and not new["recovery_success"]:
            reasons.append("recovery dropped")
        if old["tamper_rejected"] is True and new["tamper_rejected"] is not True:
            reasons.append("tamper rejection degraded")
        for reason in reasons:
            findings.append(
                {
                    "rule_id": "fleet.regression",
                    "severity": "error",
                    "modality": old["modality"],
                    "case": old["case"],
                    "message": old["modality"] + "/" + old["case"] + ": " + reason,
                }
            )
    return {
        "schema_version": 1,
        "kind": "aegismark-fleet-comparison",
        "suite": SUITE,
        "seed": before["seed"],
        "ber_tolerance": float(ber_tolerance),
        "regression_count": len(findings),
        "comparison_passed": not findings,
        "findings": findings,
        "evidence_scope": SCOPE,
    }


def fleet_benchmark_exit_code(
    report: Mapping[str, Any], fail_on_ber_regression: bool = False
) -> int:
    if type(fail_on_ber_regression) is not bool:
        raise ValueError("fail_on_ber_regression must be boolean")
    return int(fail_on_ber_regression and report["regression_count"] > 0)


def render_fleet_json(report: Mapping[str, Any]) -> str:
    return render_json(report)


def render_fleet_markdown(report: Mapping[str, Any]) -> str:
    return render_markdown(report, "AegisMark fleet benchmark")


def render_fleet_sarif(report: Mapping[str, Any]) -> str:
    return render_sarif(report, "AegisMark fleet benchmark", report.get("findings", []))


def render_fleet_html(report: Mapping[str, Any]) -> str:
    return render_html(report, "AegisMark fleet benchmark")
