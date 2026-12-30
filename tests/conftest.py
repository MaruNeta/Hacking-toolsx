"""Shared test fixtures and fakes."""

from __future__ import annotations

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.http import HTTPResult  # noqa: E402

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Content-Type-Options": "nosniff",
    "Permissions-Policy": "geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    routes: dict[str, tuple[int, dict[str, str], bytes]] = {}

    def do_GET(self) -> None:  # noqa: N802
        status, headers, body = self.routes.get(self.path, (404, {}, b"not found"))
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", headers.get("Content-Type", "text/plain"))
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers.items():
            if key.lower() != "content-type":
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class TestServer:
    """Local HTTP server with mutable routes for CLI tests."""

    def __init__(self) -> None:
        self.routes = _Handler.routes
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_port}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class FakeFetcher:
    """In-memory Fetcher for deterministic module tests."""

    def __init__(
        self,
        routes: dict[str, tuple[int, dict[str, str], str]] | None = None,
        default: tuple[int, dict[str, str], str] = (404, {}, ""),
    ) -> None:
        self.routes = routes or {}
        self.default = default
        self.calls: list[str] = []

    async def fetch(self, url: str, *, method: str = "GET", max_bytes: int = 65536) -> HTTPResult:
        self.calls.append(url)
        route = self.routes.get(url, self.default)
        status, headers, text = route[:3]
        error = route[3] if len(route) == 4 else None
        body = text.encode("utf-8") if isinstance(text, str) else text
        return HTTPResult(
            url=url,
            status=status,
            headers={key.lower(): value for key, value in headers.items()},
            text=text if isinstance(text, str) else text.decode("utf-8", "replace"),
            bytes_read=len(body),
            attempts=1,
            elapsed_s=0.0,
            error=error,
        )


@pytest.fixture()
def fake_fetcher():
    """Return a factory for FakeFetcher instances."""

    def _factory(routes=None, default=(404, {}, "")):
        return FakeFetcher(routes, default)

    return _factory


@pytest.fixture()
def http_server():
    """Start a local HTTP server and expose its mutable routes and URL."""
    _Handler.routes = {}
    server = TestServer()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture()
def ok_route():
    """Build a 200 route with security headers applied."""

    def _ok(body: bytes = b"ok", extra: dict[str, str] | None = None):
        headers = {"Content-Type": "text/plain", **SECURITY_HEADERS}
        if extra:
            headers.update(extra)
        return (200, headers, body)

    return _ok
