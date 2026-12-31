"""Doctor runs actual probes and isolates backend failures without hiding checks."""

from __future__ import annotations

import json
import subprocess
import sys
from importlib.metadata import PackageNotFoundError
from pathlib import Path

import pytest

from aegismark import __version__, doctor
from aegismark.audit import MODALITIES
from aegismark.cli import main

PROBES = ("_runtime", "_package", "_ed25519", "_image", "_modalities", "_trust")
NAMES = (
    "python_runtime",
    "package_version",
    "ed25519",
    "image_dct_ecc",
    "modality_handlers",
    "trust_transparency",
)


@pytest.fixture(scope="module")
def actual_report() -> dict:
    return doctor.run_diagnostics()


@pytest.mark.parametrize("name", NAMES)
def test_actual_functional_self_tests_pass(actual_report, name) -> None:
    assert actual_report["schema_version"] == 1
    assert actual_report["version"] == __version__ == "1.11.0"
    (check,) = [check for check in actual_report["checks"] if check["name"] == name]
    assert check["status"] == "passed", check
    assert actual_report["ready"], actual_report
    assert "PRIVATE KEY" not in json.dumps(actual_report)


@pytest.mark.parametrize("modality", MODALITIES)
def test_doctor_really_dispatches_all_ten_modality_handlers(
    actual_report, modality
) -> None:
    check = next(c for c in actual_report["checks"] if c["name"] == "modality_handlers")
    assert check["details"]["count"] == 10
    assert check["details"]["handlers"][modality]["available"] is True
    assert check["details"]["handlers"][modality]["verification_passed"] is True


@pytest.mark.parametrize("probe", PROBES)
@pytest.mark.parametrize(
    "exception", [RuntimeError, ImportError, OSError, ValueError, PackageNotFoundError]
)
def test_one_failed_probe_does_not_hide_other_checks(
    monkeypatch, probe, exception
) -> None:
    called = []

    def stub(name):
        def check():
            called.append(name)
            if name == probe:
                raise exception("injected backend failure")
            return {"completed": True}

        return check

    for name in PROBES:
        monkeypatch.setattr(doctor, name, stub(name))
    report = doctor.run_diagnostics()
    assert called == list(PROBES)
    assert not report["ready"] and len(report["checks"]) == 6
    assert sum(c["status"] == "failed" for c in report["checks"]) == 1
    failed = report["checks"][PROBES.index(probe)]
    assert failed["error_type"] == exception.__name__
    assert all(c["status"] == "passed" for c in report["checks"] if c is not failed)


@pytest.mark.parametrize("ready", [False, True])
@pytest.mark.parametrize("json_output", [False, True])
def test_cli_json_human_output_and_clean_exit_codes(
    monkeypatch, capsys, ready, json_output
) -> None:
    report = {
        "schema_version": 1,
        "version": __version__,
        "ready": ready,
        "checks": [
            {
                "name": "probe",
                "status": "passed" if ready else "failed",
                "error": "backend unavailable",
            }
        ],
    }
    monkeypatch.setattr(doctor, "run_diagnostics", lambda: report)
    assert main(["doctor", *(["--json"] if json_output else [])]) == (0 if ready else 1)
    captured = capsys.readouterr()
    assert not captured.err
    if json_output:
        assert json.loads(captured.out) == report
    else:
        assert f"AegisMark {__version__} readiness:" in captured.out
        assert ("PASSED" if ready else "FAILED") in captured.out


@pytest.mark.parametrize("installed", ["0.9.0", "1.0.0", "1.0.1", "2.0.0"])
def test_stale_or_shadowed_distribution_is_reported(monkeypatch, installed) -> None:
    monkeypatch.setattr(doctor, "version", lambda _: installed)
    with pytest.raises(RuntimeError, match="reinstall"):
        doctor._package()


def test_unsupported_runtime_is_reported(monkeypatch) -> None:
    monkeypatch.setattr(doctor.sys, "version_info", (3, 9, 9))
    with pytest.raises(RuntimeError, match="3.10"):
        doctor._runtime()


def test_self_test_detects_a_verifier_that_accepts_modified_messages(
    monkeypatch,
) -> None:
    class BrokenKey:
        def sign(self, message):
            return bytes(64)

        def public_key(self):
            return self

        def verify(self, signature, message):
            return None

    monkeypatch.setattr(
        "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate",
        lambda: BrokenKey(),
    )
    with pytest.raises(RuntimeError, match="modified message"):
        doctor._ed25519()


@pytest.mark.parametrize("dependency", ["cryptography", "numpy", "scipy", "PIL"])
def test_real_cli_reports_missing_dependencies_instead_of_crashing(dependency) -> None:
    script = f"""
import importlib.abc
import sys
class Unavailable(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == {dependency!r} or fullname.startswith({dependency!r} + '.'):
            raise ModuleNotFoundError('simulated unavailable dependency: ' + fullname)
sys.meta_path.insert(0, Unavailable())
from aegismark.cli import main
raise SystemExit(main(['doctor', '--json']))
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=30,
    )
    assert result.returncode == 1 and not result.stderr, result.stderr
    report = json.loads(result.stdout)
    assert not report["ready"] and len(report["checks"]) == 6
    assert report["checks"][0]["status"] == "passed"
    assert any(c.get("error_type") == "ModuleNotFoundError" for c in report["checks"])
