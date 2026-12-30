"""Certificate-transparency subdomain enumeration."""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Mapping, Sequence
from typing import Any

from core.http import Fetcher
from core.models import ScanError

from .target import parse_target

CRTSH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"


def extract_host(target: str) -> str:
    """Return the lowercase host for a domain or URL."""
    return parse_target(target).host


def _parse_json(payload: str) -> Any:
    try:
        return json.loads(payload)
    except json.JSONDecodeError:
        return None


def normalize_name(name: str) -> str:
    """Lowercase a DNS name, strip a trailing dot, and remove a wildcard."""
    value = name.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    return value


def _names_from(payload: str, fields: Sequence[str]) -> list[str]:
    """Extract DNS names from crt.sh or Cert Spotter JSON payloads."""
    data = _parse_json(payload)
    if not isinstance(data, list):
        return []
    names: list[str] = []
    for entry in data:
        if not isinstance(entry, Mapping):
            continue
        for field in fields:
            raw = entry.get(field)
            if isinstance(raw, str):
                names.extend(raw.splitlines())
            elif isinstance(raw, list):
                names.extend(item for item in raw if isinstance(item, str))
    return names


def filter_in_scope(names: Sequence[str], host: str, limit: int) -> list[str]:
    """Keep the apex and subdomains of host, deduplicating and capping."""
    scoped = {
        normalize_name(name)
        for name in names
        if normalize_name(name) == host or normalize_name(name).endswith(f".{host}")
    }
    ordered = [host] if host in scoped else []
    ordered.extend(sorted(name for name in scoped if name != host))
    return ordered[:limit]


async def collect_subdomains(
    http: Fetcher,
    host: str,
    limit: int,
) -> tuple[list[str], list[ScanError]]:
    """Enumerate subdomains via crt.sh, falling back to Cert Spotter."""
    names: list[str] = []
    errors: list[ScanError] = []
    crt_query = urllib.parse.urlencode({"q": f"%.{host}", "output": "json"})
    spotter_query = urllib.parse.urlencode(
        {"domain": host, "include_subdomains": "true", "expand": "dns_names"}
    )
    endpoints: list[tuple[str, tuple[str, ...]]] = [
        (f"{CRTSH_URL}?{crt_query}", ("name_value",)),
        (f"{CERTSPOTTER_URL}?{spotter_query}", ("dns_names",)),
    ]
    for url, fields in endpoints:
        result = await http.fetch(url, max_bytes=2_000_000)
        if result.error:
            errors.append(
                ScanError(
                    module="recon",
                    kind="ct_request_failed",
                    message=result.error,
                    target=host,
                )
            )
            continue
        if result.status != 200:
            errors.append(
                ScanError(
                    module="recon",
                    kind="ct_http_error",
                    message=f"HTTP {result.status} from a certificate-transparency source",
                    target=host,
                )
            )
            continue
        found = _names_from(result.text, fields)
        if found:
            names.extend(found)
            break
    return filter_in_scope(names, host, limit), errors
