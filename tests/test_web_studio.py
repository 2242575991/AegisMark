"""Exercise real loopback HTTP routes, procedural demos and input limits."""

from __future__ import annotations

import base64
import http.client
import io
import json
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from PIL import Image

from aegismark import __version__
from aegismark.cli import main
from aegismark.web.studio import (
    ATTACKS,
    MAX_BODY_BYTES,
    MAX_IMAGE_PIXELS,
    create_server,
)

KEY = "studio-test-secret"
BASE = {"secret": KEY, "owner": "梁子恒", "asset_id": "demo", "strength": 28}


@pytest.fixture(scope="module")
def studio_port() -> Iterator[int]:
    with create_server(port=0) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join(timeout=5)
            assert not worker.is_alive()


def request(
    port: int,
    method: str,
    route: str,
    data: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        body = json.dumps(data).encode("utf-8") if data is not None else None
        connection.request(
            method, route, body, headers or {"Content-Type": "application/json"}
        )
        response = connection.getresponse()
        raw = response.read().decode("utf-8")
        assert response.getheader("Cache-Control") == "no-store"
        if response.getheader("Content-Type", "").startswith("text/html"):
            return response.status, raw
        return response.status, json.loads(raw)
    finally:
        connection.close()


def decoded(encoded: str) -> Image.Image:
    with Image.open(io.BytesIO(base64.b64decode(encoded))) as image:
        assert image.format == "PNG"
        return image.copy()


@pytest.fixture(scope="module")
def marked_audio(studio_port: int) -> dict[str, Any]:
    status, result = request(
        studio_port, "POST", "/api/audio/embed", {**BASE, "demo": True}
    )
    assert status == 200 and result["verification_passed"]
    assert result["snr_db"] > 28 and result["content_matches"]
    return result


@pytest.mark.parametrize("operation", ["extract", "verify"])
@pytest.mark.parametrize("correct_key", [True, False])
def test_audio_studio_provenance_and_receipt(
    studio_port: int, marked_audio, operation: str, correct_key: bool
) -> None:
    status, result = request(
        studio_port,
        "POST",
        "/api/audio/" + operation,
        {
            **BASE,
            "secret": KEY if correct_key else "wrong",
            "audio_b64": marked_audio["audio_b64"],
            "receipt": marked_audio["receipt"],
        },
    )
    assert status == 200 and result["authenticated"] is correct_key
    if operation == "verify":
        assert result["verification_passed"] is correct_key
        assert result["content_matches"] is correct_key
    else:
        assert result["content_matches"] is None


def test_audio_studio_upload_and_tampered_receipt(
    studio_port: int, audio_wav: bytes
) -> None:
    status, result = request(
        studio_port,
        "POST",
        "/api/audio/embed",
        {
            **BASE,
            "audio_b64": "data:audio/wav;base64,"
            + base64.b64encode(audio_wav).decode(),
            "audio_strength": 0.25,
        },
    )
    assert status == 200 and result["verification_passed"]
    result["receipt"]["statement"]["owner"] = "forged"
    status, failed = request(
        studio_port,
        "POST",
        "/api/audio/verify",
        {
            **BASE,
            "audio_b64": result["audio_b64"],
            "audio_strength": 0.25,
            "receipt": result["receipt"],
        },
    )
    assert status == 200 and not failed["verification_passed"]


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"audio_b64": "%%%"},
        {"audio_b64": "bm90IFdBVg=="},
        {"demo": True, "audio_strength": True},
        {"demo": True, "audio_strength": 0},
        {"demo": True, "public_key_pem": 3},
    ],
)
def test_audio_studio_invalid_inputs(studio_port: int, data: dict[str, Any]) -> None:
    status, result = request(studio_port, "POST", "/api/audio/embed", {**BASE, **data})
    assert status == 400 and result["error"]


def test_audio_studio_ui_and_media_policy(studio_port: int) -> None:
    status, document = request(studio_port, "GET", "/")
    assert status == 200 and 'data-tab="audio"' in document
    for value in (
        "WAV 音频",
        "WAV audio",
        "audio-strength",
        "audio-receipt-file",
        "audio-public-key",
        "player.controls=true",
        "player.preload='none'",
        "snr_db",
    ):
        assert value in document
    assert "autoplay" not in document.replace("no autoplay", "")
    assert "?" * 4 not in document
    connection = http.client.HTTPConnection("127.0.0.1", studio_port)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        assert "media-src data: blob:" in response.getheader(
            "Content-Security-Policy", ""
        )
        response.read()
    finally:
        connection.close()


def test_health_bilingual_page_and_http_errors(studio_port: int) -> None:
    assert request(studio_port, "GET", "/api/health") == (
        200,
        {"status": "ok", "version": __version__},
    )
    status, html = request(studio_port, "GET", "/")
    assert status == 200 and "AegisMark Studio" in html
    for label in [
        "中文",
        "一键加载演示样例",
        "Load Procedural Demo Fixture",
        __version__,
    ]:
        assert label in html
    assert 'data-tab="image"' in html and 'data-tab="tamper"' in html
    assert 'data-tab="code"' in html and 'data-tab="text"' in html
    assert 'data-tab="svg"' in html and "svg-structural" in html
    assert "https://" not in html and "http://" not in html
    assert request(studio_port, "GET", "/unknown")[0] == 404
    assert request(studio_port, "PUT", "/api/health")[0] == 501


@pytest.mark.parametrize("structural", [True, False])
def test_svg_studio_live_roundtrip_and_metadata_stripping(
    studio_port: int, structural: bool
) -> None:
    import xml.etree.ElementTree as ET

    status, marked = request(
        studio_port,
        "POST",
        "/api/svg/embed",
        {**BASE, "demo": True, "structural": structural},
    )
    assert (
        status == 200
        and marked["verification_passed"]
        and marked["issuer"] == BASE["owner"]
    )
    assert marked["source"].startswith("<svg")
    for operation in ("extract", "verify"):
        status, result = request(
            studio_port,
            "POST",
            "/api/svg/" + operation,
            {**BASE, "source": marked["source"]},
        )
        assert status == 200 and result["authenticated"] and result["content_matches"]
    root = ET.fromstring(marked["source"])
    for child in list(root):
        if child.tag.endswith("}metadata"):
            root.remove(child)
    status, stripped = request(
        studio_port,
        "POST",
        "/api/svg/verify",
        {**BASE, "source": ET.tostring(root, encoding="unicode")},
    )
    assert status == 200 and stripped["authenticated"] is structural
    assert stripped["content_matches"] is None
    status, wrong = request(
        studio_port,
        "POST",
        "/api/svg/verify",
        {**BASE, "source": marked["source"], "secret": "wrong"},
    )
    assert status == 200 and not wrong["verification_passed"]


@pytest.mark.parametrize(
    "data",
    [
        {"source": "<svg/>", "structural": "yes"},
        {"source": "<html/>"},
        {"source": "<svg>", "structural": False},
        {"source": "x" * (256 * 1024 + 1)},
    ],
)
def test_svg_studio_input_validation(studio_port: int, data: dict[str, Any]) -> None:
    status, result = request(studio_port, "POST", "/api/svg/embed", {**BASE, **data})
    assert status == 400 and result["error"]


def test_image_live_demo_embed_jpeg_and_blind_extraction(studio_port: int) -> None:
    status, result = request(
        studio_port, "POST", "/api/image/embed", {**BASE, "demo": True}
    )
    assert status == 200 and result["detected"] and result["authenticated"]
    assert result["psnr_db"] > 35 and 0.8 < result["ssim"] <= 1
    assert len(bytes.fromhex(result["watermark_payload_hex"])) == 21
    assert result["payload_bytes"] == 21
    for key in ["original_b64", "image_b64", "residual_b64"]:
        assert decoded(result[key]).size == (512, 512)
    status, extracted = request(
        studio_port,
        "POST",
        "/api/image/extract",
        {
            **BASE,
            "image_b64": result["image_b64"],
            "attack": "jpeg_65",
            "watermark_payload_hex": result["watermark_payload_hex"],
        },
    )
    assert status == 200 and extracted["detected"] and extracted["authenticated"]
    assert extracted["owner_id"] == result["owner_id"]
    assert extracted["asset_id"] == result["asset_id"]
    assert extracted["p_value"] < 1e-6 and 0 <= extracted["ber"] < 0.2
    assert decoded(extracted["image_b64"]).size == (512, 512)
    status, wrong = request(
        studio_port,
        "POST",
        "/api/image/extract",
        {
            **BASE,
            "secret": "wrong",
            "image_b64": result["image_b64"],
        },
    )
    assert status == 200 and not wrong["authenticated"] and wrong["ber"] is None
    for attack, expected_transform in [
        ("rot_90", "rot90"),
        ("flip_h", "flip_h"),
        ("rot_2", "angle_+2.0deg"),
    ]:
        status, rotated = request(
            studio_port,
            "POST",
            "/api/image/extract",
            {
                **BASE,
                "image_b64": result["image_b64"],
                "attack": attack,
                "allow_rotation": True,
                "watermark_payload_hex": result["watermark_payload_hex"],
            },
        )
        assert status == 200 and rotated["detected"] and rotated["authenticated"]
        assert rotated["recovered_transform"] == expected_transform
        assert rotated["p_value"] < 1e-6 and 0 <= rotated["ber"] < 0.2


@pytest.mark.parametrize("attack", ATTACKS)
def test_all_simulated_image_transformations(studio_port: int, attack: str) -> None:
    # Unmarked input is allowed for extraction and must not claim authentication.
    status, result = request(
        studio_port,
        "POST",
        "/api/image/extract",
        {
            **BASE,
            "demo": True,
            "attack": attack,
        },
    )
    assert status == 200 and result["attack"] == attack
    assert result["detected"] is False
    image = decoded(result["image_b64"])
    assert image.size[0] < 512 if attack == "crop_10" else image.size == (512, 512)


def test_tamper_clean_protection_and_region_splice(studio_port: int) -> None:
    status, protected = request(
        studio_port,
        "POST",
        "/api/tamper/protect",
        {
            **BASE,
            "demo": True,
        },
    )
    assert status == 200 and protected["tampered_ratio"] == 0
    assert protected["boxes"] == []
    status, clean = request(
        studio_port,
        "POST",
        "/api/tamper/detect",
        {
            **BASE,
            "image_b64": protected["image_b64"],
        },
    )
    assert status == 200 and not clean["tampered"]
    status, result = request(
        studio_port,
        "POST",
        "/api/tamper/detect",
        {
            **BASE,
            "image_b64": protected["image_b64"],
            "simulate_splice": True,
        },
    )
    assert status == 200 and result["tampered"]
    assert result["boxes"] == [[160, 160, 288, 288]]
    assert result["tampered_ratio"] == 0.0625
    assert decoded(result["mask_b64"]).getbbox() == (160, 160, 288, 288)
    assert decoded(result["heatmap_b64"]).size == (512, 512)


@pytest.mark.parametrize("mode", ["code", "text"])
def test_source_demos_and_extraction(studio_port: int, mode: str) -> None:
    status, marked = request(
        studio_port,
        "POST",
        f"/api/{mode}/embed",
        {
            **BASE,
            "demo": True,
        },
    )
    assert status == 200 and marked["authenticated"]
    assert marked["source"] != marked["original_source"]
    if mode == "code":
        assert marked["ast_equivalent"] and marked["structural_complete"]
    status, evidence = request(
        studio_port,
        "POST",
        f"/api/{mode}/extract",
        {
            **BASE,
            "source": marked["source"],
        },
    )
    assert status == 200 and evidence["detected"]
    assert evidence["owner_id"] == marked["owner_id"]
    status, wrong = request(
        studio_port,
        "POST",
        f"/api/{mode}/extract",
        {
            **BASE,
            "source": marked["source"],
            "secret": "wrong",
        },
    )
    assert status == 200 and not wrong["authenticated"]


@pytest.mark.parametrize(
    "route,data",
    [
        ("image/embed", {**BASE, "image_b64": "invalid"}),
        ("image/embed", {**BASE, "demo": True, "strength": "invalid"}),
        ("image/embed", {**BASE, "demo": True, "strength": True}),
        ("image/extract", {**BASE, "demo": True, "attack": "unsupported"}),
        ("image/extract", {**BASE, "demo": True, "allow_rotation": "yes"}),
        ("image/extract", {**BASE, "demo": True, "rotation_angles": [True]}),
        ("code/embed", {**BASE, "source": "def broken(:"}),
        ("text/embed", {**BASE, "source": ""}),
        ("tamper/protect", {**BASE, "demo": True, "block_size": 1.5}),
        ("text/embed", {**BASE, "source": "word\n\n" * 150}),
    ],
)
def test_invalid_inputs_return_json(
    studio_port: int, route: str, data: dict[str, Any]
) -> None:
    status, error = request(studio_port, "POST", "/api/" + route, data)
    assert status == 400 and isinstance(error["error"], str)
    assert KEY not in error["error"]


def test_body_cap_rejected_before_reading_body(studio_port: int) -> None:
    status, error = request(
        studio_port,
        "POST",
        "/api/image/embed",
        headers={
            "Content-Length": str(MAX_BODY_BYTES + 1),
            "Content-Type": "application/json",
        },
    )
    assert status == 413 and "exceeds" in error["error"]


def test_pixel_limit_and_same_origin(studio_port: int) -> None:
    stream = io.BytesIO()
    Image.new("RGB", (1025, 1024)).save(stream, format="PNG")
    assert 1025 * 1024 > MAX_IMAGE_PIXELS
    status, error = request(
        studio_port,
        "POST",
        "/api/image/embed",
        {
            **BASE,
            "image_b64": base64.b64encode(stream.getvalue()).decode("ascii"),
        },
    )
    assert status == 400 and "pixels" in error["error"]
    assert (
        request(
            studio_port,
            "POST",
            "/api/code/extract",
            BASE,
            {
                "Content-Type": "application/json",
                "Origin": "https://example.org",
            },
        )[0]
        == 403
    )
    assert request(studio_port, "GET", "/", headers={"Host": "example.org"})[0] == 403
    assert (
        request(
            studio_port,
            "POST",
            "/api/code/extract",
            BASE,
            {
                "Content-Type": "text/plain",
            },
        )[0]
        == 415
    )


def test_studio_cli_without_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []
    monkeypatch.setattr(
        "aegismark.web.studio.serve_studio", lambda *args: seen.append(args)
    )
    assert main(["studio", "--port", "0", "--open-browser"]) == 0
    assert seen == [("127.0.0.1", 0, True)]
    with pytest.raises(ValueError, match="127.0.0.1"):
        create_server("0.0.0.0", 0)


@pytest.fixture(scope="module")
def marked_pdf(studio_port: int) -> dict[str, Any]:
    status, result = request(
        studio_port, "POST", "/api/pdf/embed", {**BASE, "demo": True, "timestamp": 0}
    )
    assert status == 200 and result["verification_passed"]
    assert result["body_preserved"]
    assert base64.b64decode(result["pdf_b64"]).startswith(
        base64.b64decode(result["original_b64"])
    )
    return result


@pytest.mark.parametrize("operation", ["extract", "verify"])
@pytest.mark.parametrize("secret", [KEY, "wrong", ""])
def test_pdf_studio_trust_and_blind_receipt(
    studio_port: int, marked_pdf, operation: str, secret: str
) -> None:
    status, result = request(
        studio_port,
        "POST",
        "/api/pdf/" + operation,
        {**BASE, "secret": secret, "pdf_b64": marked_pdf["pdf_b64"]},
    )
    assert status == 200 and result["detected"] and result["content_matches"]
    assert result["verification_passed"] is (secret == KEY)
    assert result["provenance"]["timestamp"] == 0


@pytest.mark.parametrize("change", ["body", "footer", "stripped", "appended"])
def test_pdf_studio_modified_uploads(studio_port: int, marked_pdf, change: str) -> None:
    raw = base64.b64decode(marked_pdf["pdf_b64"])
    if change == "body":
        raw = raw.replace(b"Helvetica", b"Helveticz")
    elif change == "footer":
        raw = raw[:-1] + b" "
    elif change == "stripped":
        raw = base64.b64decode(marked_pdf["original_b64"])
    else:
        raw += b"\n"
    status, result = request(
        studio_port,
        "POST",
        "/api/pdf/verify",
        {
            **BASE,
            "pdf_b64": "data:application/pdf;base64," + base64.b64encode(raw).decode(),
        },
    )
    assert status == 200 and not result["verification_passed"]


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"pdf_b64": "%%%"},
        {"pdf_b64": "bm90IFBERg=="},
        {"demo": True, "owner": 3},
        {"demo": True, "secret": 3},
        {"demo": True, "timestamp": True},
        {"demo": True, "timestamp": -1},
        {"demo": True, "timestamp": 1.5},
        {"demo": True, "public_key_pem": 3},
        {"demo": True, "signing_key_pem": "invalid"},
    ],
)
def test_pdf_studio_invalid_requests(studio_port: int, data: dict[str, Any]) -> None:
    status, result = request(studio_port, "POST", "/api/pdf/embed", {**BASE, **data})
    assert status == 400 and result["error"] and KEY not in result["error"]


def test_pdf_studio_ed25519_keys_and_ui(studio_port: int) -> None:
    from aegismark.crypto.asymmetric import generate_ed25519_keypair

    private, public, _ = generate_ed25519_keypair()
    status, marked = request(
        studio_port,
        "POST",
        "/api/pdf/embed",
        {
            **BASE,
            "demo": True,
            "secret": "",
            "signing_key_pem": private.decode(),
            "public_key_pem": public.decode(),
        },
    )
    assert status == 200 and marked["verification_passed"]
    assert "PRIVATE KEY" not in json.dumps(marked)
    status, verified = request(
        studio_port,
        "POST",
        "/api/pdf/verify",
        {"pdf_b64": marked["pdf_b64"], "public_key_pem": public.decode()},
    )
    assert status == 200 and verified["verification_passed"]
    status, html = request(studio_port, "GET", "/")
    assert status == 200 and 'data-tab="pdf"' in html
    for value in (
        "PDF 文档",
        "PDF document",
        "pdf-public-key",
        "pdf/embed",
        "application/pdf;base64,",
    ):
        assert value in html
    assert "?" * 4 not in html
    assert "iframe" not in html and "<object" not in html


@pytest.mark.parametrize("format", ["docx", "xlsx", "pptx"])
@pytest.mark.parametrize("algorithm", ["hmac", "ed25519"])
def test_office_studio_demos_and_key_trust(studio_port, format, algorithm) -> None:
    from aegismark.crypto.asymmetric import generate_ed25519_keypair

    private, public, _ = generate_ed25519_keypair()
    keys = (
        {"secret": KEY}
        if algorithm == "hmac"
        else {
            "signing_key_pem": private.decode(),
            "public_key_pem": public.decode(),
            "secret": "",
        }
    )
    status, marked = request(
        studio_port,
        "POST",
        "/api/office/embed",
        {**BASE, **keys, "demo": True, "format": format, "timestamp": 0},
    )
    assert (
        status == 200
        and marked["verification_passed"]
        and marked["document_parts_preserved"]
    )
    assert marked["format"] == format and "PRIVATE KEY" not in json.dumps(marked)
    original = base64.b64decode(marked["original_b64"])
    raw = base64.b64decode(marked["office_b64"])
    import zipfile

    with (
        zipfile.ZipFile(io.BytesIO(original)) as before,
        zipfile.ZipFile(io.BytesIO(raw)) as after,
    ):
        for name in before.namelist():
            if name != "[Content_Types].xml":
                assert before.read(name) == after.read(name)
    verification = (
        {"secret": KEY} if algorithm == "hmac" else {"public_key_pem": public.decode()}
    )
    for operation in ("extract", "verify"):
        status, evidence = request(
            studio_port,
            "POST",
            "/api/office/" + operation,
            {"office_b64": marked["office_b64"], **verification},
        )
        assert (
            status == 200
            and evidence["verification_passed"]
            and evidence["format"] == format
        )
    status, blind = request(
        studio_port, "POST", "/api/office/extract", {"office_b64": marked["office_b64"]}
    )
    assert status == 200 and blind["detected"] and not blind["key_trusted"]
    assert blind["content_matches"] and not blind["verification_passed"]
    status, wrong = request(
        studio_port,
        "POST",
        "/api/office/verify",
        {"office_b64": marked["office_b64"], "secret": "wrong"},
    )
    assert status == 200 and not wrong["verification_passed"]


@pytest.mark.parametrize("format", ["docx", "xlsx", "pptx"])
@pytest.mark.parametrize("change", ["modified", "added", "removed", "stripped"])
def test_office_studio_uploads_and_member_tampering(
    studio_port, format, change
) -> None:
    import zipfile

    from aegismark.office import embed_office, make_minimal_office

    original = make_minimal_office(format)
    raw = embed_office(original, KEY, "Publisher", timestamp=0)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        parts = {name: archive.read(name) for name in archive.namelist()}
    name = {
        "docx": "word/document.xml",
        "xlsx": "xl/worksheets/sheet1.xml",
        "pptx": "ppt/slides/slide1.xml",
    }[format]
    if change == "modified":
        parts[name] += b" "
    elif change == "added":
        parts["extra.bin"] = b"extra"
    elif change == "removed":
        del parts[name]
    else:
        with zipfile.ZipFile(io.BytesIO(original)) as archive:
            parts = {name: archive.read(name) for name in archive.namelist()}
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, data in parts.items():
            archive.writestr(name, data)
    status, result = request(
        studio_port,
        "POST",
        "/api/office/verify",
        {
            **BASE,
            "office_b64": "data:application/octet-stream;base64,"
            + base64.b64encode(stream.getvalue()).decode(),
        },
    )
    assert status == 200 and not result["verification_passed"]


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"office_b64": "%%%"},
        {"office_b64": "bm90IGEgemlw"},
        {"demo": True, "format": "doc"},
        {"demo": True, "format": []},
        {"demo": True, "owner": 1},
        {"demo": True, "secret": 1},
        {"demo": True, "timestamp": True},
        {"demo": True, "timestamp": -1},
        {"demo": True, "public_key_pem": 1},
        {"demo": True, "signing_key_pem": 1},
        {"demo": True, "signing_key_pem": "invalid"},
    ],
)
def test_office_studio_invalid_requests(studio_port, data) -> None:
    status, result = request(studio_port, "POST", "/api/office/embed", {**BASE, **data})
    assert status == 400 and result["error"] and KEY not in result["error"]


def test_office_studio_bilingual_controls_and_downloads(studio_port) -> None:
    status, html = request(studio_port, "GET", "/")
    assert status == 200 and 'data-tab="office"' in html
    for value in (
        "Office 文档",
        "Office documents",
        "office-format",
        "office-public-key",
        "office-signing-key",
        ".docx,.xlsx,.pptx",
        "office/embed",
        "officeCard(",
        "Verify Office integrity",
        "application/vnd.openxmlformats-officedocument.",
    ):
        assert value in html
