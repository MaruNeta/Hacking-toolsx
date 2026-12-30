"""Demo accounts, API-key auth, and the loopback bind guard for the lab."""

from __future__ import annotations

import ipaddress

from fastapi import Header, HTTPException

# Demo credentials are intentionally simple and are not real secrets.
DEMO_USERS: dict[int, dict[str, str]] = {
    1: {
        "id": "1",
        "name": "Alice",
        "email": "alice@example.test",
        "role": "user",
        "api_key": "demo-alice-key",
    },
    2: {
        "id": "2",
        "name": "Bob",
        "email": "bob@example.test",
        "role": "user",
        "api_key": "demo-bob-key",
    },
    3: {
        "id": "3",
        "name": "Admin",
        "email": "admin@example.test",
        "role": "admin",
        "api_key": "demo-admin-key",
    },
}

USERS_BY_ID = DEMO_USERS
USERS_BY_KEY = {user["api_key"]: user for user in DEMO_USERS.values()}


def public_user(user: dict[str, str]) -> dict[str, str]:
    """Return account fields that are safe to render in a demo page."""
    return {key: user[key] for key in ("id", "name", "email", "role")}


def get_request_user(
    api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict[str, str]:
    """Resolve the demo API key from the X-API-Key header."""
    if not api_key or api_key not in USERS_BY_KEY:
        raise HTTPException(status_code=401, detail="Valid demo API key required")
    return USERS_BY_KEY[api_key]


def is_loopback(host: str) -> bool:
    """Return True for localhost/127.0.0.1/::1 and other loopback addresses."""
    value = host.strip().lower()
    if value in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def validate_bind_target(host: str, allow_nonlocal: bool) -> None:
    """Reject non-loopback binds unless the caller explicitly allows them."""
    if allow_nonlocal or is_loopback(host):
        return
    raise ValueError(
        f"Refusing to bind non-loopback address {host!r}; "
        "pass --allow-nonlocal only when you intentionally expose the lab."
    )
