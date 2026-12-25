"""Shared results for the source and document APIs."""

from __future__ import annotations

from dataclasses import dataclass

from aegismark.crypto import Provenance


@dataclass(frozen=True)
class SourceDetection:
    """MAC authentication evidence; source channels do not use a pilot p-value."""

    authenticated: bool
    provenance: Provenance | None
    channel: str
    corrected_words: int = 0
    reason: str = ""
    watermark_payload: bytes | None = None

    @property
    def detected(self) -> bool:
        """Source detection requires a verified provenance payload."""
        return self.authenticated

    def to_dict(self) -> dict[str, object]:
        """Return public metadata with null for an inapplicable pilot test."""
        return {
            "detected": self.detected,
            "authenticated": self.authenticated,
            "provenance": self.provenance.to_dict() if self.provenance else None,
            "channel": self.channel,
            "corrected_words": self.corrected_words,
            "p_value": None,
            "reason": self.reason,
        }
