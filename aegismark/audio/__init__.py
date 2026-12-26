"""Blind 16-bit PCM WAV provenance and exact-content receipts."""

from aegismark.audio.wav_watermark import (
    AudioDetection,
    AudioEmbedding,
    audio_capacity,
    embed_audio,
    extract_audio,
    verify_audio,
)

__all__ = [
    "AudioDetection",
    "AudioEmbedding",
    "audio_capacity",
    "embed_audio",
    "extract_audio",
    "verify_audio",
]
