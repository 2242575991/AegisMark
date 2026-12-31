"""Real carrier execution, signed receipt integrity and regression accounting."""

from __future__ import annotations

import base64
import copy
import json

import pytest
from cryptography.hazmat.primitives import serialization

from aegismark._custody_format import private_key, sign
from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.fleet_benchmark import (
    CASES,
    DOMAIN,
    compare_fleet_benchmarks,
    fleet_benchmark_exit_code,
    render_fleet_html,
    render_fleet_json,
    render_fleet_markdown,
    render_fleet_sarif,
    run_fleet_benchmark,
    verify_fleet_benchmark,
)
from aegismark.trust import Keyring


@pytest.fixture(scope="module")
def fleet():
    private, public, _ = generate_ed25519_keypair()
    return private, public, run_fleet_benchmark(private)


def resign(receipt, private):
    return sign(
        {
            k: v
            for k, v in receipt.items()
            if k not in {"signer_key_id", "public_key_pem", "signature_b64"}
        },
        private_key(private),
        DOMAIN,
    )


def test_real_ten_modality_measurements_and_reproducibility(fleet):
    private, public, receipt = fleet
    assert run_fleet_benchmark(private) == receipt
    assert verify_fleet_benchmark(receipt, public_keys=[public]) == receipt
    assert set(row["modality"] for row in receipt["rows"]) == set(CASES)
    assert len(receipt["rows"]) == 33
    for row in receipt["rows"]:
        assert (
            row["recovery_success"]
            if row["tamper_rejected"] is None
            else row["tamper_rejected"]
        )
    image = [
        r
        for r in receipt["rows"]
        if r["modality"] == "image" and r["case"] != "wrong-key"
    ]
    assert all(r["ber"] is not None for r in image)
    crop = next(r for r in image if r["case"] == "crop-area10")
    assert 0 < crop["coverage"] < 1
    assert crop["observed_bits"] < crop["bit_count"]
    assert all(
        r["ber"] is None
        for r in receipt["rows"]
        if r["modality"] in {"office", "pdf", "sbom", "dataset", "bundle"}
    )


def test_independent_ed25519_domain_and_no_secret_leak(fleet):
    private, public, receipt = fleet
    key = serialization.load_pem_public_key(public)
    key.verify(
        base64.b64decode(receipt["signature_b64"]),
        DOMAIN
        + canonical_json({k: v for k, v in receipt.items() if k != "signature_b64"}),
    )
    assert private.decode() not in render_fleet_json(receipt)
    with pytest.raises(ValueError, match="trust"):
        verify_fleet_benchmark(receipt)
    with pytest.raises(ValueError):
        verify_fleet_benchmark(receipt, public_keys=[generate_ed25519_keypair()[1]])


def test_revocation_overrides_pin_and_rotation_window(fleet, tmp_path):
    _, public, receipt = fleet
    ring = Keyring.init_keyring(tmp_path / "keys.json")
    ring.add_key(public, "publisher", "owner", created_at=0)
    assert verify_fleet_benchmark(receipt, keyring=ring)
    ring.revoke_key(public, reason="incident", timestamp=1)
    with pytest.raises(ValueError, match="revoked"):
        verify_fleet_benchmark(receipt, keyring=ring, public_keys=[public])


@pytest.mark.parametrize(
    "field",
    [
        "seed",
        "timestamp",
        "suite",
        "evidence_scope",
        "signature_b64",
        "public_key_pem",
        "signer_key_id",
    ],
)
def test_receipt_mutation_rejected(fleet, field):
    _, public, receipt = fleet
    changed = copy.deepcopy(receipt)
    changed[field] = (
        changed[field] + 1 if type(changed[field]) is int else changed[field] + "x"
    )
    with pytest.raises(ValueError):
        verify_fleet_benchmark(changed, public_keys=[public])


BAD = [
    None,
    True,
    False,
    -1,
    1.5,
    "",
    " ",
    "\n",
    [],
    {},
    float("nan"),
    float("inf"),
    2**40,
]


@pytest.mark.parametrize(
    "field",
    [
        "bit_errors",
        "bit_count",
        "observed_bits",
        "coverage",
        "ber",
        "recovery_success",
        "tamper_rejected",
        "ber_scope",
        "modality",
        "case",
    ],
)
@pytest.mark.parametrize("value", BAD)
def test_invalid_measurement_rejected_even_if_resigned(fleet, field, value):
    private, public, receipt = fleet
    changed = copy.deepcopy(receipt)
    image = next(
        r
        for r in changed["rows"]
        if r["modality"] == "image" and r["case"] == "identity"
    )
    image[field] = value
    # Some substitutions are legal values for individual fields; only retain
    # mutations that violate the measurement's semantic or type constraints.
    if (
        (field == "recovery_success" and type(value) is bool)
        or (field == "tamper_rejected" and value is None)
        or (field == "bit_errors" and value is None)
    ):
        if field == "bit_errors":
            with pytest.raises(ValueError):
                verify_fleet_benchmark(resign(changed, private), public_keys=[public])
        else:
            assert verify_fleet_benchmark(
                resign(changed, private), public_keys=[public]
            )
        return
    with pytest.raises((ValueError, TypeError)):
        verify_fleet_benchmark(resign(changed, private), public_keys=[public])


@pytest.mark.parametrize("change", ["ber", "recovery", "tamper", "coverage", "scope"])
def test_all_regression_types_and_ci_gate(fleet, change):
    private, public, baseline = fleet
    candidate = copy.deepcopy(baseline)
    image = next(
        r
        for r in candidate["rows"]
        if r["modality"] == "image" and r["case"] == "identity"
    )
    if change == "ber":
        image.update(bit_errors=1, ber=1 / image["observed_bits"])
    elif change == "recovery":
        image["recovery_success"] = False
    elif change == "tamper":
        next(r for r in candidate["rows"] if r["tamper_rejected"])[
            "tamper_rejected"
        ] = False
    elif change == "coverage":
        image.update(observed_bits=image["bit_count"] // 2, coverage=0.5)
    else:
        image["ber_scope"] = "authenticated-payload"
    report = compare_fleet_benchmarks(
        baseline, resign(candidate, private), public_keys=[public]
    )
    assert report["regression_count"] >= 1
    assert not report["comparison_passed"]
    assert fleet_benchmark_exit_code(report) == 0
    assert fleet_benchmark_exit_code(report, True) == 1
    sarif = json.loads(render_fleet_sarif(report))
    assert len(sarif["runs"][0]["results"]) == report["regression_count"]


def test_tolerance_and_observation_erasure(fleet):
    private, public, baseline = fleet
    candidate = copy.deepcopy(baseline)
    image = next(
        r
        for r in candidate["rows"]
        if r["modality"] == "image" and r["case"] == "identity"
    )
    image.update(bit_errors=1, ber=1 / image["observed_bits"])
    signed = resign(candidate, private)
    assert compare_fleet_benchmarks(
        baseline, signed, public_keys=[public], ber_tolerance=0.01
    )["comparison_passed"]
    image.update(bit_errors=None, ber=None, coverage=0.0, observed_bits=0)
    report = compare_fleet_benchmarks(
        baseline, resign(candidate, private), public_keys=[public]
    )
    assert report["regression_count"] == 2


@pytest.mark.parametrize(
    "change", ["remove", "duplicate", "reorder", "extra-field", "different-seed"]
)
def test_noncomparable_or_incomplete_receipts_fail_closed(fleet, change):
    private, public, baseline = fleet
    changed = copy.deepcopy(baseline)
    if change == "remove":
        changed["rows"].pop()
    elif change == "duplicate":
        changed["rows"][0] = changed["rows"][1]
    elif change == "reorder":
        changed["rows"].reverse()
    elif change == "extra-field":
        changed["rows"][0]["extra"] = "unexpected"
    else:
        changed["seed"] += 1
    with pytest.raises(ValueError):
        compare_fleet_benchmarks(
            baseline, resign(changed, private), public_keys=[public]
        )


@pytest.mark.parametrize("value", BAD)
def test_invalid_ber_tolerance(fleet, value):
    _, public, receipt = fleet
    with pytest.raises((ValueError, TypeError)):
        compare_fleet_benchmarks(
            receipt, receipt, public_keys=[public], ber_tolerance=value
        )


def test_cli_reports_gates_and_output_protection(fleet, tmp_path, capsys):
    private, public, receipt = fleet
    key, pub, baseline = (
        tmp_path / name for name in ("key.pem", "public.pem", "baseline.json")
    )
    key.write_bytes(private)
    pub.write_bytes(public)
    baseline.write_text(render_fleet_json(receipt), encoding="utf-8")
    assert (
        main(
            ["fleet-benchmark", "run", "--signing-key", str(key), "--output", str(key)]
        )
        == 2
    )
    assert key.read_bytes() == private
    capsys.readouterr()
    candidate = copy.deepcopy(receipt)
    candidate["rows"][0]["recovery_success"] = False
    path = tmp_path / "candidate.json"
    path.write_text(render_fleet_json(resign(candidate, private)), encoding="utf-8")
    common = [
        "fleet-benchmark",
        "compare",
        "--baseline",
        str(baseline),
        "--candidate",
        str(path),
        "--public-key",
        str(pub),
        "--fail-on-ber-regression",
    ]
    for fmt in ("json", "markdown", "sarif", "html"):
        output = tmp_path / ("report." + fmt)
        assert main([*common, "--format", fmt, "--output", str(output)]) == 1
        assert output.read_text(encoding="utf-8") == capsys.readouterr().out
    assert main([*common, "--output", str(baseline)]) == 2


def test_inert_escaped_renderers():
    hostile = {"message": "</pre><script>alert(1)</script>`\n```"}
    assert "<script>" not in render_fleet_html(hostile)
    assert "default-src" in render_fleet_html(hostile)
    assert "<script>" not in render_fleet_markdown(hostile)
