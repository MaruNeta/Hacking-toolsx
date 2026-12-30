"""Read-only HTTP client with retries, pacing, and bounded body reads."""

from __future__ import annotations

import asyncio
import random
import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Protocol

import aiohttp

RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_ATTEMPTS = 3
MAX_BACKOFF = 8.0
MAX_RETRY_AFTER = 30.0
_CHARSET_RE = re.compile(r"charset=([\w\-]+)", re.IGNORECASE)


@dataclass
class HTTPResult:
    """Outcome of a single read-only request."""

    url: str
    status: int
    headers: dict[str, str]
    text: str
    bytes_read: int
    attempts: int
    elapsed_s: float
    error: str | None = None
    final_url: str | None = None

    @property
    def success(self) -> bool:
        """True when the request completed without a transport-level error."""
        return self.error is None


class Fetcher(Protocol):
    """Minimal interface audit modules need from HTTP clients."""

    async def fetch(
        self, url: str, *, method: str = "GET", max_bytes: int = 65536
    ) -> HTTPResult: ...


class AsyncHTTPClient:
    """Async GET/HEAD client with bounded retries and per-host pacing."""

    def __init__(
        self,
        *,
        concurrency: int = 10,
        timeout: float = 10.0,
        rate_limit: float = 0.0,
        user_agent: str = "SecOps-Toolkit/0.1 (authorized security auditing)",
        backoff_base: float = 0.5,
    ) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be at least 1")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if rate_limit < 0:
            raise ValueError("rate_limit cannot be negative")
        self._concurrency = concurrency
        self._timeout = timeout
        self._rate_limit = rate_limit
        self._user_agent = user_agent
        self._backoff_base = backoff_base
        self._session: aiohttp.ClientSession | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._next_allowed: dict[str, float] = {}

    async def __aenter__(self) -> AsyncHTTPClient:
        self._semaphore = asyncio.Semaphore(self._concurrency)
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self._timeout, sock_read=self._timeout),
            headers={"User-Agent": self._user_agent, "Accept": "*/*"},
            connector=aiohttp.TCPConnector(
                limit=self._concurrency,
                limit_per_host=max(3, self._concurrency),
            ),
        )
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def fetch(self, url: str, *, method: str = "GET", max_bytes: int = 65536) -> HTTPResult:
        """Fetch ``url`` with GET/HEAD, retrying transient failures.

        Returns a result object instead of raising for HTTP or network failures so
        callers can keep scanning the rest of a target.
        """
        if method not in ("GET", "HEAD"):
            raise ValueError("only GET and HEAD requests are allowed")
        if self._session is None or self._semaphore is None:
            return HTTPResult(
                url=url,
                status=0,
                headers={},
                text="",
                bytes_read=0,
                attempts=0,
                elapsed_s=0.0,
                error="HTTP client is not open",
            )

        started = time.monotonic()
        last_error = "unknown error"
        async with self._semaphore:
            for attempt in range(1, MAX_ATTEMPTS + 1):
                await self._pace(url)
                try:
                    async with self._session.request(method, url, allow_redirects=True) as response:
                        body = await response.content.read(max_bytes) if method == "GET" else b""
                        headers = {key.lower(): value for key, value in response.headers.items()}
                        elapsed = time.monotonic() - started
                        if response.status in RETRY_STATUSES and attempt < MAX_ATTEMPTS:
                            last_error = f"HTTP {response.status}"
                            await asyncio.sleep(self._retry_delay(response.headers, attempt))
                            continue
                        text = _decode(body, headers) if body else ""
                        return HTTPResult(
                            url=url,
                            status=response.status,
                            headers=headers,
                            text=text,
                            bytes_read=len(body),
                            attempts=attempt,
                            elapsed_s=elapsed,
                            final_url=str(response.url),
                        )
                except (TimeoutError, aiohttp.ClientError) as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    if attempt >= MAX_ATTEMPTS:
                        return HTTPResult(
                            url=url,
                            status=0,
                            headers={},
                            text="",
                            bytes_read=0,
                            attempts=attempt,
                            elapsed_s=time.monotonic() - started,
                            error=last_error,
                        )
                    await asyncio.sleep(self._backoff(attempt))
        return HTTPResult(
            url=url,
            status=0,
            headers={},
            text="",
            bytes_read=0,
            attempts=MAX_ATTEMPTS,
            elapsed_s=time.monotonic() - started,
            error=last_error,
        )

    async def _pace(self, url: str) -> None:
        if self._rate_limit <= 0:
            return
        host = urllib.parse.urlsplit(url).netloc
        loop = asyncio.get_running_loop()
        now = loop.time()
        next_at = self._next_allowed.get(host, 0.0)
        if now < next_at:
            await asyncio.sleep(next_at - now)
            now = loop.time()
        self._next_allowed[host] = now + 1.0 / self._rate_limit

    def _retry_delay(self, headers: dict[str, str], attempt: int) -> float:
        raw = headers.get("retry-after")
        if raw:
            try:
                return max(0.0, min(float(raw), MAX_RETRY_AFTER))
            except ValueError:
                pass
        return self._backoff(attempt)

    def _backoff(self, attempt: int) -> float:
        delay = self._backoff_base * (2 ** (attempt - 1)) + random.uniform(0, 0.25)
        return min(delay, MAX_BACKOFF)


def _decode(body: bytes, headers: dict[str, str]) -> str:
    match = _CHARSET_RE.search(headers.get("content-type", ""))
    if match:
        try:
            return body.decode(match.group(1), errors="replace")
        except LookupError:
            pass
    return body.decode("utf-8", errors="replace")
