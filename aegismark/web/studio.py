"""Loopback-only bilingual Studio using Python's standard-library HTTP server.

Uploads stay in memory. The existing SDK supplies all watermark operations.
JSON bodies, decoded image dimensions and text sizes have explicit limits.
"""

from __future__ import annotations

import ast
import base64
import binascii
import io
import ipaddress
import json
import math
import re
import socket
import wave
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from typing import Any, cast

import numpy as np
from PIL import Image, ImageFilter, UnidentifiedImageError

from aegismark import __version__
from aegismark.audio import embed_audio, extract_audio, verify_audio
from aegismark.audio.wav_watermark import DEFAULT_STRENGTH, MIN_SAMPLES
from aegismark.benchmark.attacks import (
    center_crop,
    gaussian_noise,
    jpeg,
    resize_restore,
)
from aegismark.benchmark.metrics import bit_metrics, psnr, ssim
from aegismark.benchmark.samples import make_samples
from aegismark.code import (
    code_capacity,
    embed_code,
    embed_text,
    extract_code,
    extract_text,
)
from aegismark.crypto.payload import PAYLOAD_SIZE, verify_payload
from aegismark.ecc import WatermarkCodec
from aegismark.image import DEFAULT_ROTATION_ANGLES, BlindWatermarker, TamperGuard
from aegismark.office import (
    OFFICE_FORMATS,
    embed_office,
    extract_office,
    make_minimal_office,
    verify_office,
)
from aegismark.pdf import embed_pdf, make_minimal_pdf, verify_pdf
from aegismark.report.html_dashboard import residual_heatmap
from aegismark.vector import embed_svg, extract_svg, svg_capacity, verify_svg
from aegismark.web.trust import MAX_TRUST_BODY_BYTES, verify_trust_request

HTML = files("aegismark.web").joinpath("studio.html").read_text(encoding="utf-8")

MAX_BODY_BYTES = 16 * 1024 * 1024
MAX_IMAGE_PIXELS = 1024 * 1024
MAX_SOURCE_BYTES = 256 * 1024
ATTACKS = (
    "none",
    "jpeg_85",
    "jpeg_65",
    "jpeg_50",
    "gaussian_3",
    "median_3",
    "resize_75",
    "crop_10",
    "rot_90",
    "rot_180",
    "rot_270",
    "flip_h",
    "rot_2",
)
Json = dict[str, Any]


def _string(data: Json, name: str, default: str | None = None) -> str:
    value = data.get(name, default)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a nonempty string")
    return value


def _number(data: Json, name: str, default: float) -> float:
    value = data.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    if not math.isfinite(value):
        raise ValueError(f"{name} must be finite")
    return float(value)


def _integer(data: Json, name: str, default: int) -> int:
    value = data.get(name, default)
    if type(value) is not int:
        raise ValueError(f"{name} must be an integer")
    return value


def _boolean(data: Json, name: str, default: bool = False) -> bool:
    value = data.get(name, default)
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")
    return value


def _rotation_angles(data: Json) -> tuple[float, ...]:
    if "rotation_angles" not in data:
        return DEFAULT_ROTATION_ANGLES
    raw_angles = data["rotation_angles"]
    if not isinstance(raw_angles, list) or len(raw_angles) > 32:
        raise ValueError("rotation_angles must be a list of at most 32 numbers")
    parsed: list[float] = []
    for item in raw_angles:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ValueError("rotation_angles must contain finite numbers")
        if not math.isfinite(item):
            raise ValueError("rotation_angles must contain finite numbers")
        parsed.append(float(item))
    return tuple(parsed)


def _png(image: Image.Image) -> str:
    stream = io.BytesIO()
    image.save(stream, format="PNG")
    return base64.b64encode(stream.getvalue()).decode("ascii")


def _image(data: Json) -> Image.Image:
    if data.get("demo") is True and "image_b64" not in data:
        return make_samples()["harbor"]
    encoded = _string(data, "image_b64")
    if encoded.startswith(("data:image/png;base64,", "data:image/jpeg;base64,")):
        encoded = encoded.split(",", 1)[1]
    try:
        raw = base64.b64decode(encoded, validate=True)
        with Image.open(io.BytesIO(raw)) as source:
            if source.format not in {"PNG", "JPEG"}:
                raise ValueError("image must be PNG or JPEG")
            if source.width * source.height > MAX_IMAGE_PIXELS:
                raise ValueError(f"image exceeds {MAX_IMAGE_PIXELS} pixels")
            return source.convert("RGBA" if "A" in source.getbands() else "RGB")
    except (
        binascii.Error,
        UnidentifiedImageError,
        Image.DecompressionBombError,
    ) as exc:
        raise ValueError("invalid Base64 PNG/JPEG image") from exc


def _evidence(result: Json) -> Json:
    provenance = result.get("provenance") or {}
    return {
        **result,
        "owner_id": provenance.get("owner_id"),
        "asset_id": provenance.get("asset_id"),
    }


def _image_embed(data: Json) -> Json:
    image = _image(data)
    marker = BlindWatermarker(_string(data, "secret"), _number(data, "strength", 28))
    marked = marker.embed(
        image, _string(data, "owner"), _string(data, "asset_id", "studio-demo")
    )
    evidence = marker.extract(marked, search_crops=False)
    assert evidence.watermark_payload is not None
    quality = psnr(image, marked)
    return {
        "original_b64": _png(image),
        "image_b64": _png(marked),
        "residual_b64": _png(residual_heatmap(image, marked)),
        "psnr_db": quality if math.isfinite(quality) else None,
        "ssim": ssim(image, marked),
        "payload_bytes": PAYLOAD_SIZE,
        "watermark_payload_hex": evidence.watermark_payload.hex(),
        **_evidence(evidence.to_dict()),
    }


def _image_extract(data: Json) -> Json:
    source = _image(data)
    secret = _string(data, "secret")
    attack = _string(data, "attack", "none")
    allow_rotation = _boolean(data, "allow_rotation", False)
    angles = _rotation_angles(data)
    if attack not in ATTACKS:
        raise ValueError("unsupported attack")
    if attack.startswith("jpeg_"):
        attacked = jpeg(source, int(attack.split("_")[1]))
    elif attack == "gaussian_3":
        attacked = gaussian_noise(source, 3)
    elif attack == "median_3":
        attacked = source.filter(ImageFilter.MedianFilter(3))
    elif attack == "resize_75":
        attacked = resize_restore(source)
    elif attack == "crop_10":
        attacked = center_crop(source)
    elif attack == "rot_90":
        attacked = source.transpose(Image.Transpose.ROTATE_90)
    elif attack == "rot_180":
        attacked = source.transpose(Image.Transpose.ROTATE_180)
    elif attack == "rot_270":
        attacked = source.transpose(Image.Transpose.ROTATE_270)
    elif attack == "flip_h":
        attacked = source.transpose(Image.Transpose.FLIP_LEFT_RIGHT)
    elif attack == "rot_2":
        fill: tuple[int, int, int] | tuple[int, int, int, int] = (
            (128, 128, 128, 255) if source.mode == "RGBA" else (128, 128, 128)
        )
        attacked = source.rotate(
            2.0, resample=Image.Resampling.BICUBIC, expand=False, fillcolor=fill
        )
    else:
        attacked = source
    marker = BlindWatermarker(secret, _number(data, "strength", 28))
    evidence = marker.extract(
        attacked, allow_rotation=allow_rotation, rotation_angles=angles
    )
    payload = evidence.watermark_payload
    reference = "recovered_authenticated_payload" if payload is not None else None
    if "watermark_payload_hex" in data:
        payload = bytes.fromhex(_string(data, "watermark_payload_hex"))
        verify_payload(payload, secret)
        reference = "provided_authenticated_payload"
    ber, nc, coverage = None, None, None
    if payload is not None:
        expected = WatermarkCodec(evidence.repetition).encode(payload)
        ber, nc, coverage = bit_metrics(
            expected, evidence.raw_bits, evidence.raw_weights > 0
        )
    return {
        "image_b64": _png(attacked),
        "attack": attack,
        "allow_rotation": allow_rotation,
        "ber": ber,
        "nc": nc,
        "coverage": coverage,
        "ber_reference": reference,
        **_evidence(evidence.to_dict()),
    }


def _tamper(data: Json, protect: bool) -> Json:
    source = _image(data)
    guard = TamperGuard(
        _string(data, "secret"),
        _integer(data, "block_size", 32),
        _integer(data, "tolerance", 1),
    )
    if protect:
        image = guard.protect(source)
    elif data.get("simulate_splice") is True:
        image = source.convert("RGB")
        array = np.asarray(image).copy()
        nx, ny = (
            max(1, image.width // guard.block_size),
            max(1, image.height // guard.block_size),
        )
        xs = np.linspace(0, image.width, nx + 1, dtype=int)
        ys = np.linspace(0, image.height, ny + 1, dtype=int)
        x0, x1 = xs[nx // 3], xs[min(nx, nx // 3 + max(1, nx // 4))]
        y0, y1 = ys[ny // 3], ys[min(ny, ny // 3 + max(1, ny // 4))]
        array[y0:y1, x0:x1] = [224, 42, 64]
        image = Image.fromarray(array)
    else:
        image = source
    evidence = guard.detect(image)
    return {
        "original_b64": _png(source),
        "image_b64": _png(image),
        "heatmap_b64": _png(evidence.heatmap(image)),
        "mask_b64": _png(Image.fromarray(evidence.mask.astype(np.uint8) * 255)),
        **evidence.to_dict(),
    }


def _source(data: Json, modality: str, embed: bool) -> Json:
    if data.get("demo") is True and "source" not in data:
        source = (
            "# Original procedural Python fixture\nVALUES = [\n"
            + "\n".join(f"    'entry-{i}'," for i in range(400))
            + "\n]\n"
            if modality == "code"
            else "\n\n".join(
                "## AegisMark 技术文档\n"
                "Authenticated provenance identifies a publisher and an asset. " * 8
                for _ in range(4)
            )
        )
    else:
        source = _string(data, "source")
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError(f"source exceeds {MAX_SOURCE_BYTES} UTF-8 bytes")
    if modality == "text" and len(re.split(r"\n\s*\n", source)) > 128:
        raise ValueError("text supports at most 128 paragraphs per request")
    secret = _string(data, "secret")
    extractor = extract_code if modality == "code" else extract_text
    if not embed:
        return _evidence(extractor(source, secret).to_dict())
    embedder = embed_code if modality == "code" else embed_text
    marked = embedder(
        source, secret, _string(data, "owner"), _string(data, "asset_id", "studio-demo")
    )
    result = {
        "source": marked,
        "original_source": source,
        **_evidence(extractor(marked, secret).to_dict()),
    }
    if modality == "code":
        result["ast_equivalent"] = ast.dump(
            ast.parse(source.removeprefix("\ufeff")), include_attributes=False
        ) == ast.dump(
            ast.parse(marked.removeprefix("\ufeff")), include_attributes=False
        )
        result.update(code_capacity(marked))
    return result


def _svg(data: Json, operation: str) -> Json:
    if data.get("demo") is True and "source" not in data:
        points = " ".join(f"{i % 32},{(i * 7) % 32}" for i in range(100))
        source = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            f'<polygon points="{points}" fill="none" stroke="black"/></svg>'
        )
    else:
        source = _string(data, "source")
    if len(source.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError(f"source exceeds {MAX_SOURCE_BYTES} UTF-8 bytes")
    secret = _string(data, "secret")
    if operation != "embed":
        evidence = (
            verify_svg(source, secret)
            if operation == "verify"
            else extract_svg(source, secret).to_dict()
        )
        return _evidence(evidence)
    structural = _boolean(data, "structural", False)
    marked = embed_svg(
        source,
        secret,
        _string(data, "owner"),
        _string(data, "asset_id", "studio-demo"),
        structural=structural,
    )
    return {
        "source": marked,
        "original_source": source,
        **svg_capacity(marked),
        **_evidence(verify_svg(marked, secret)),
    }


def _pdf(data: Json, operation: str) -> Json:
    if data.get("demo") is True and "pdf_b64" not in data:
        raw = make_minimal_pdf()
    else:
        encoded = _string(data, "pdf_b64")
        if encoded.startswith("data:application/pdf;base64,"):
            encoded = encoded.split(",", 1)[1]
        try:
            raw = base64.b64decode(encoded, validate=True)
        except binascii.Error as exc:
            raise ValueError("invalid Base64 PDF") from exc
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("Studio PDF upload exceeds 8 MiB")
    public = data.get("public_key_pem")
    signing = data.get("signing_key_pem")
    for name, value in (("public_key_pem", public), ("signing_key_pem", signing)):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ValueError(f"{name} must be a nonempty PEM string")
    public_key = public.encode("utf-8") if public is not None else None
    secret = data.get("secret")
    if secret is not None and not isinstance(secret, str):
        raise ValueError("secret must be a string")
    secret = secret or None
    if operation != "embed":
        return verify_pdf(raw, secret, public_key=public_key)
    timestamp = _integer(data, "timestamp", 0) if "timestamp" in data else None
    marked = embed_pdf(
        raw,
        secret,
        _string(data, "owner"),
        _string(data, "asset_id", "studio-pdf"),
        timestamp,
        signing_key=signing.encode("utf-8") if signing is not None else None,
    )
    return {
        "pdf_b64": base64.b64encode(marked).decode("ascii"),
        "original_b64": base64.b64encode(raw).decode("ascii"),
        "body_preserved": marked.startswith(raw),
        **verify_pdf(marked, secret, public_key=public_key),
    }


def _audio(data: Json, operation: str) -> Json:
    if data.get("demo") is True and "audio_b64" not in data:
        # Deterministic non-musical test noise, never played automatically.
        samples = np.random.default_rng(2027).normal(0, 2400, MIN_SAMPLES + 1024)
        stream = io.BytesIO()
        with wave.open(stream, "wb") as output:
            output.setparams((1, 2, 44100, 0, "NONE", "not compressed"))
            output.writeframes(np.rint(samples).astype("<i2").tobytes())
        raw = stream.getvalue()
    else:
        encoded = _string(data, "audio_b64")
        if encoded.startswith(("data:audio/wav;base64,", "data:audio/x-wav;base64,")):
            encoded = encoded.split(",", 1)[1]
        try:
            raw = base64.b64decode(encoded, validate=True)
        except binascii.Error as exc:
            raise ValueError("invalid Base64 WAV audio") from exc
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("Studio WAV upload exceeds 8 MiB")
    secret = _string(data, "secret")
    strength = _number(data, "audio_strength", DEFAULT_STRENGTH)
    public_key = data.get("public_key_pem")
    if public_key is not None and not isinstance(public_key, str):
        raise ValueError("public_key_pem must be a PEM string")
    public = public_key.encode("utf-8") if public_key is not None else None
    if operation == "embed":
        embedded = embed_audio(
            raw,
            secret,
            _string(data, "owner"),
            _string(data, "asset_id", "studio-audio"),
            strength=strength,
        )
        return {
            "audio_b64": base64.b64encode(embedded.wav_bytes).decode("ascii"),
            "original_b64": base64.b64encode(raw).decode("ascii"),
            "snr_db": embedded.snr_db,
            "receipt": embedded.receipt,
            **_evidence(
                verify_audio(
                    embedded.wav_bytes, secret, embedded.receipt, strength=strength
                )
            ),
        }
    if operation == "extract":
        return _evidence(
            extract_audio(raw, secret, strength=strength, public_key=public).to_dict()
        )
    receipt = data.get("receipt")
    if receipt is not None and not isinstance(receipt, dict):
        raise ValueError("receipt must be a JSON object")
    return _evidence(
        verify_audio(raw, secret, receipt, strength=strength, public_key=public)
    )


def _office(data: Json, operation: str) -> Json:
    format = data.get("format", "docx")
    if format not in OFFICE_FORMATS:
        raise ValueError("Office format must be docx, xlsx or pptx")
    if data.get("demo") is True and "office_b64" not in data:
        raw = make_minimal_office(format)
    else:
        encoded = _string(data, "office_b64")
        if encoded.startswith("data:") and ";base64," in encoded:
            encoded = encoded.split(";base64,", 1)[1]
        try:
            raw = base64.b64decode(encoded, validate=True)
        except binascii.Error as exc:
            raise ValueError("invalid Base64 Office package") from exc
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("Studio Office upload exceeds 8 MiB")
    secret = data.get("secret")
    if secret is not None and not isinstance(secret, str):
        raise ValueError("secret must be a string")
    public_pem = data.get("public_key_pem")
    if public_pem is not None and not isinstance(public_pem, str):
        raise ValueError("public_key_pem must be a PEM string")
    public = public_pem.encode("utf-8") if public_pem is not None else None
    if operation != "embed":
        verify = verify_office if operation == "verify" else extract_office
        return verify(raw, secret or None, public_key=public)
    signing_pem = data.get("signing_key_pem")
    if signing_pem is not None and not isinstance(signing_pem, str):
        raise ValueError("signing_key_pem must be a PEM string")
    timestamp = data.get("timestamp")
    marked = embed_office(
        raw,
        None if signing_pem else secret or None,
        _string(data, "owner"),
        _string(data, "asset_id", "studio-office"),
        timestamp,
        signing_key=signing_pem.encode("utf-8") if signing_pem is not None else None,
    )
    return {
        "office_b64": base64.b64encode(marked).decode("ascii"),
        "original_b64": base64.b64encode(raw).decode("ascii"),
        "document_parts_preserved": True,
        **verify_office(marked, secret or None, public_key=public),
    }


_ROUTES: dict[str, Callable[[Json], Json]] = {
    "/api/trust/verify-log": verify_trust_request,
    "/api/office/embed": lambda data: _office(data, "embed"),
    "/api/office/extract": lambda data: _office(data, "extract"),
    "/api/office/verify": lambda data: _office(data, "verify"),
    "/api/pdf/embed": lambda data: _pdf(data, "embed"),
    "/api/pdf/extract": lambda data: _pdf(data, "extract"),
    "/api/pdf/verify": lambda data: _pdf(data, "verify"),
    "/api/audio/embed": lambda data: _audio(data, "embed"),
    "/api/audio/extract": lambda data: _audio(data, "extract"),
    "/api/audio/verify": lambda data: _audio(data, "verify"),
    "/api/svg/embed": lambda data: _svg(data, "embed"),
    "/api/svg/extract": lambda data: _svg(data, "extract"),
    "/api/svg/verify": lambda data: _svg(data, "verify"),
    "/api/image/embed": _image_embed,
    "/api/image/extract": _image_extract,
    "/api/tamper/protect": lambda data: _tamper(data, True),
    "/api/tamper/detect": lambda data: _tamper(data, False),
    "/api/code/embed": lambda data: _source(data, "code", True),
    "/api/code/extract": lambda data: _source(data, "code", False),
    "/api/text/embed": lambda data: _source(data, "text", True),
    "/api/text/extract": lambda data: _source(data, "text", False),
}


class StudioHandler(BaseHTTPRequestHandler):
    """One-request connections with JSON errors and strict same-origin checks."""

    server_version = "AegisMarkStudio/" + __version__
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, format: str, *args: object) -> None:
        """Do not log user inputs, query strings, or secrets."""

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; "
            "img-src data: blob:; media-src data: blob:; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, body: Json) -> None:
        self._send(
            status,
            json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        """Use the same JSON contract for unsupported methods and HTTP errors."""
        self.close_connection = True
        self._json(code, {"error": message or self.responses.get(code, ("Error",))[0]})

    def _origin_allowed(self) -> bool:
        port = cast(ThreadingHTTPServer, self.server).server_port
        authorities = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            authorities.update({"127.0.0.1", "localhost"})
        host = self.headers.get("Host", "")
        if host not in authorities:
            self.send_error(403, "Studio requires a loopback Host header")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {"http://" + a for a in authorities}:
            self.send_error(403, "cross-origin requests are not allowed")
            return False
        return True

    def do_GET(self) -> None:
        if not self._origin_allowed():
            return
        if self.path == "/":
            self._send(
                200,
                HTML.replace("__VERSION__", __version__).encode("utf-8"),
                "text/html; charset=utf-8",
            )
        elif self.path == "/api/health":
            self._json(200, {"status": "ok", "version": __version__})
        else:
            self.send_error(404, "unknown route")

    def do_POST(self) -> None:
        if not self._origin_allowed():
            return
        if self.path not in _ROUTES:
            self.send_error(404, "unknown route")
            return
        if self.headers.get("Transfer-Encoding") is not None:
            self.send_error(400, "transfer encoding is not supported")
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1:
            self.send_error(411, "one Content-Length header is required")
            return
        try:
            length = int(lengths[0])
            if length < 0:
                raise ValueError("negative content length")
        except ValueError:
            self.send_error(400, "invalid Content-Length")
            return
        limit = (
            MAX_TRUST_BODY_BYTES
            if self.path == "/api/trust/verify-log"
            else MAX_BODY_BYTES
        )
        if length > limit:
            self.send_error(413, f"request exceeds {limit} bytes")
            return
        if self.headers.get_content_type() != "application/json":
            self.send_error(415, "Content-Type must be application/json")
            return
        try:
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError("incomplete request body")
            from aegismark.trust._validation import strict_json

            data = strict_json(raw)
            if not isinstance(data, dict):
                raise ValueError("request must be a JSON object")
            self._json(200, _ROUTES[self.path](data))
        except (ValueError, SyntaxError, OSError, RecursionError) as exc:
            self.send_error(400, str(exc))


def _reject_constant(value: str) -> None:
    raise ValueError(f"nonfinite JSON constant is not supported: {value}")


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    """Create a testable loopback server; port zero selects an ephemeral port."""
    address = socket.gethostbyname(host)
    if address != "127.0.0.1" or not ipaddress.ip_address(address).is_loopback:
        raise ValueError("Studio host must resolve to 127.0.0.1")
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    return ThreadingHTTPServer((address, port), StudioHandler)


def serve_studio(
    host: str = "127.0.0.1", port: int = 8765, open_browser: bool = False
) -> None:
    """Run until Ctrl+C; optionally open the local page in the default browser."""
    with create_server(host, port) as server:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        print(json.dumps({"studio_url": url, "version": __version__}), flush=True)
        if open_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
