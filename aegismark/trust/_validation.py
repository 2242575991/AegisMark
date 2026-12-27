"""Small strict protocol validators shared by local trust persistence."""

from __future__ import annotations

import json
import re
import time
from typing import Any


def text(value: Any, name: str, limit: int = 1024) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.encode("utf-8")) > limit
        or any(ord(c) < 32 for c in value)
    ):
        raise ValueError(f"{name} must be nonempty text, at most {limit} UTF-8 bytes")
    return value


def integer(value: Any, name: str, maximum: int = 2**63 - 1) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be an integer between 0 and {maximum}")
    return value


def timestamp(value: Any = None) -> int:
    return integer(int(time.time()) if value is None else value, "timestamp", 2**32 - 1)


def digest(value: Any, name: str = "SHA-256", length: int = 64) -> str:
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
        raise ValueError(f"{name} must be {length} lowercase hexadecimal characters")
    return value


def strict_json(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON field: {key}")
            result[key] = value
        return result

    def reject(value: str) -> None:
        raise ValueError(f"nonfinite JSON value: {value}")

    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject
        )
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid UTF-8 JSON or excessive nesting") from exc
