"""Target normalization helpers."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    base_url: str


def parse_target(raw: str) -> Target:
    """Normalize a domain or URL into a scheme, host, and root URL."""
    value = raw.strip()
    if "://" not in value:
        value = f"https://{value}"
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"Invalid target: {raw!r}")
    host = parts.hostname.lower().rstrip(".")
    if ":" in host:
        host = f"[{host}]"
    netloc = host if parts.port is None else f"{host}:{parts.port}"
    return Target(
        scheme=parts.scheme,
        host=parts.hostname.lower().rstrip("."),
        base_url=f"{parts.scheme}://{netloc}/",
    )
