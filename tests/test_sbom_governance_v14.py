"""Cross-standard drift semantics and signed SBOM DSSE interoperability."""

from __future__ import annotations

import base64
import copy
import json

import pytest

from aegismark.attest import verify_intoto
from aegismark.cli import main
from aegismark.crypto.asymmetric import canonical_json, generate_ed25519_keypair
from aegismark.sbom import (
    attest_intoto,
    attest_sbom,
    diff_sboms,
    generate_sbom,
    normalize_sbom,
    render_sbom_diff_json,
    render_sbom_diff_markdown,
)
from aegismark.trust import Keyring


def document(
    format="cyclonedx",
    *,
    version="1",
    license="MIT",
    hash="a" * 64,
    name="widget",
    purl=True,
):
    if format == "cyclonedx":
        component = {
            "type": "library",
            "name": name,
            "version": version,
            "licenses": [{"license": {"id": license}}],
            "hashes": [{"alg": "SHA-256", "content": hash}],
        }
        if purl:
            component["purl"] = f"pkg:pypi/{name}@{version}"
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [component],
        }
    component = {
        "SPDXID": "SPDXRef-widget",
        "name": name,
        "versionInfo": version,
        "licenseDeclared": license,
        "checksums": [{"algorithm": "SHA256", "checksumValue": hash}],
    }
    if purl:
        component["externalRefs"] = [
            {"referenceType": "purl", "referenceLocator": f"pkg:pypi/{name}@{version}"}
        ]
    return {"spdxVersion": "SPDX-2.3", "packages": [component]}


@pytest.mark.parametrize("baseline_format", ["cyclonedx", "spdx"])
@pytest.mark.parametrize("current_format", ["cyclonedx", "spdx"])
@pytest.mark.parametrize(
    "change", ["none", "version", "license", "hash", "name", "all"]
)
def test_cross_standard_drift_categories(baseline_format, current_format, change):
    old = document(baseline_format)
    options = {}
    if change in {"version", "all"}:
        options["version"] = "2"
    if change in {"license", "all"}:
        options["license"] = "Apache-2.0"
    if change in {"hash", "all"}:
        options["hash"] = "b" * 64
    if change == "name":
        options["name"] = "other"
    result = diff_sboms(old, document(current_format, **options))
    assert result["has_drift"] == (change != "none")
    for field, expected in (
        ("version_changes", change in {"version", "all"}),
        ("license_changes", change in {"license", "all"}),
        ("hash_changes", change in {"hash", "all"}),
        ("added_components", change == "name"),
        ("removed_components", change == "name"),
    ):
        assert bool(result[field]) == expected


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
@pytest.mark.parametrize(
    "field,value",
    [
        ("name", ""),
        ("name", " "),
        ("name", "\t"),
        ("name", None),
        ("name", 4),
        ("version", ""),
        ("version", "\n"),
        ("license", " "),
        ("hash", "xyz"),
        ("hash", "a"),
        ("hash", "\t"),
    ],
)
def test_component_validation_rejects_invalid_metadata(format, field, value):
    with pytest.raises(ValueError):
        normalize_sbom(document(format, **{field: value}))


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
def test_duplicate_identity_and_invalid_containers_rejected(format):
    data = document(format)
    field = "components" if format == "cyclonedx" else "packages"
    data[field].append(copy.deepcopy(data[field][0]))
    with pytest.raises(ValueError, match="duplicate"):
        normalize_sbom(data)
    for bad in (None, "text", {}, [None], [1]):
        with pytest.raises(ValueError):
            normalize_sbom({**document(format), field: bad})


def test_component_and_hash_order_and_metadata_are_not_drift():
    old = document()
    new = copy.deepcopy(old)
    component = new["components"][0]
    component["hashes"][0]["content"] = "A" * 64
    component["licenses"].append(copy.deepcopy(component["licenses"][0]))
    new["serialNumber"] = "changed metadata"
    assert not diff_sboms(old, new)["has_drift"]


def test_nested_components_scoped_purls_and_spdx_files():
    old = document(name="@scope/widget")
    old["components"][0]["components"] = document(name="nested")["components"]
    assert len(normalize_sbom(old)) == 2
    new = document(version="2", name="@scope/widget")
    new["components"][0]["components"] = document(name="nested")["components"]
    assert len(diff_sboms(old, new)["version_changes"]) == 1
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "files": [
            {
                "fileName": "./a.txt",
                "checksums": [{"algorithm": "SHA256", "checksumValue": "a" * 64}],
            }
        ],
    }
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "type": "file",
                "name": "a.txt",
                "hashes": [{"alg": "SHA-256", "content": "a" * 64}],
            }
        ],
    }
    assert normalize_sbom(spdx) == normalize_sbom(cdx)


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_signed_sbom_dsse_round_trip_and_content_binding(tmp_path, format, algorithm):
    private, public, _ = generate_ed25519_keypair()
    root = tmp_path / "inventory"
    root.mkdir()
    (root / "asset").write_bytes(b"original inventory")
    signing = {"secret": "key"} if algorithm == "hmac" else {"signing_key": private}
    data = attest_sbom(
        generate_sbom(root, format, timestamp=0), root, "issuer", timestamp=0, **signing
    )
    envelope = attest_intoto(
        data,
        private,
        secret="key" if algorithm == "hmac" else None,
        subject_name="release-sbom",
    )
    result = verify_intoto(envelope, public_key=public)
    assert result["verification_passed"]
    statement = json.loads(base64.b64decode(envelope["payload"]))
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["subject"][0]["name"] == "release-sbom"
    assert statement["predicate"]["verification_scope"] == "canonical-unattested-sbom"
    assert statement["predicate"]["source_kind"] == "sbom"
    ring = Keyring.init_keyring(tmp_path / "ring.json")
    record = ring.add_key(public, "release", "owner", created_at=0)
    assert verify_intoto(envelope, keyring=ring)["verification_passed"]
    ring.revoke_key(record.key_id, "revoked", timestamp=1)
    assert not verify_intoto(envelope, public_key=public, keyring=ring)[
        "verification_passed"
    ]
    data["name"] = "tampered document"
    with pytest.raises(ValueError, match="digest mismatch"):
        attest_intoto(data, private, secret="key")


@pytest.mark.parametrize("format", ["cyclonedx", "spdx"])
def test_unsigned_sbom_cannot_be_endorsed(format):
    private, _, _ = generate_ed25519_keypair()
    with pytest.raises(ValueError, match="signed attestation"):
        attest_intoto(document(format), private)


@pytest.mark.parametrize("format", ["json", "markdown"])
@pytest.mark.parametrize("fail_on_drift", [False, True])
def test_sbom_diff_cli_exit_and_rendered_output(
    tmp_path, capsys, format, fail_on_drift
):
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    old.write_bytes(canonical_json(document()))
    new.write_bytes(canonical_json(document(version="2")))
    args = ["sbom", "diff", str(old), str(new), "--format", format]
    assert main(args + (["--fail-on-drift"] if fail_on_drift else [])) == int(
        fail_on_drift
    )
    text = capsys.readouterr().out
    assert "version_changes" in text
    if format == "json":
        assert json.loads(text)["has_drift"]
    assert main(["sbom", "diff", str(old), str(old), "--fail-on-drift"]) == 0


def test_sbom_markdown_does_not_allow_fence_injection():
    result = diff_sboms(document(name="```"), document(name="changed"))
    text = render_sbom_diff_markdown(result)
    assert text.count("```") == 10
    assert json.loads(render_sbom_diff_json(result)) == result
