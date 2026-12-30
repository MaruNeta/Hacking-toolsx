"""Best-effort redaction of secret-like values before they reach reports."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from collections.abc import Mapping
from typing import Any

_NON_SECRET_PREFIXES = ("http://", "https://", "/", "./", "../")
_URL_MARKER = "://"
_TOKEN_CHARS = re.compile(r"^[A-Za-z0-9_.:/+\-=@]+$")


def _entropy(value: str) -> float:
    """Return Shannon entropy in bits per character."""
    if not value:
        return 0.0
    lengths = len(value)
    counts = Counter(value)
    return -sum((count / lengths) * math.log2(count / lengths) for count in counts.values())


def looks_like_secret(value: str) -> bool:
    """Heuristically decide whether a string is a token rather than a path or URL."""
    if len(value) < 24:
        return False
    if value.startswith(_NON_SECRET_PREFIXES) or _URL_MARKER in value:
        return False
    if any(character in value for character in ("\n", "\t", " ")):
        return False
    if _TOKEN_CHARS.match(value) is None:
        return False
    if len(set(value)) / len(value) < 0.35:
        return False
    return _entropy(value) >= 3.8


def mask_secret(value: str) -> str:
    """Mask a secret while keeping enough context to identify it."""
    if len(value) <= 16:
        return "***"
    return f"{value[:4]}***{value[-4:]}"


def fingerprint(value: str) -> str:
    """Return a short, stable fingerprint for a secret value."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def redact_payload(payload: Any, *, _depth: int = 0) -> Any:
    """Recursively mask secret-like strings in report payloads."""
    if _depth > 20:
        return "***depth-limit***"
    if isinstance(payload, str):
        return mask_secret(payload) if looks_like_secret(payload) else payload
    if isinstance(payload, Mapping):
        return {key: redact_payload(value, _depth=_depth + 1) for key, value in payload.items()}
    if isinstance(payload, (list, tuple)):
        return [redact_payload(value, _depth=_depth + 1) for value in payload]
    return payload
