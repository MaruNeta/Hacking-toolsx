"""Tests for HTTP retries and method restrictions."""

from __future__ import annotations

import pytest
from aiohttp import web

from core.http import AsyncHTTPClient


async def test_retries_transient_server_error():
    app = web.Application()
    hits = {"count": 0}

    async def flaky(request: web.Request) -> web.Response:
        hits["count"] += 1
        if hits["count"] < 3:
            return web.Response(status=503)
        return web.Response(text="ok")

    app.router.add_get("/flaky", flaky)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]  # type: ignore[attr-defined]

    try:
        async with AsyncHTTPClient(concurrency=2, timeout=2, backoff_base=0.01) as http:
            result = await http.fetch(f"http://127.0.0.1:{port}/flaky")

        assert result.status == 200
        assert result.attempts == 3
        assert result.text == "ok"
        assert result.error is None
    finally:
        await runner.cleanup()


async def test_rejects_non_readonly_methods():
    async with AsyncHTTPClient() as http:
        with pytest.raises(ValueError):
            await http.fetch("http://example.test/", method="POST")


async def test_transport_error_returns_result_object():
    async with AsyncHTTPClient(concurrency=1, timeout=0.5, backoff_base=0.01) as http:
        result = await http.fetch("http://127.0.0.1:1/")

    assert result.status == 0
    assert result.error is not None
    assert result.attempts == 3
