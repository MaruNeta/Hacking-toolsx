"""Tests for path discovery."""

from __future__ import annotations

import pytest

from core.models import Severity
from modules.recon.discovery import classify_path, run_discovery


@pytest.mark.parametrize(
    "path,severity",
    [
        ("/.env", Severity.HIGH),
        ("/.git/config", Severity.HIGH),
        ("/id_rsa", Severity.HIGH),
        ("/backup.zip", Severity.HIGH),
        ("/actuator/env", Severity.MEDIUM),
        ("/login", Severity.LOW),
        ("/unknown.txt", Severity.MEDIUM),
    ],
)
def test_classify_path(path: str, severity: Severity):
    assert classify_path(path)[0] is severity


async def test_discovery_reports_exposed_and_protected_paths(fake_fetcher):
    http = fake_fetcher(
        {
            "http://example.test/.env": (200, {"Content-Type": "text/plain"}, "SECRET=1"),
            "http://example.test/admin": (403, {}, ""),
            "http://example.test/missing": (404, {}, ""),
        }
    )

    result = await run_discovery(
        http,
        "http://example.test/",
        ["/.env", "/admin", "/missing"],
        concurrency=2,
        show_progress=False,
    )

    kinds = {finding.kind for finding in result.findings}
    assert "sensitive_path" in kinds
    assert "protected_paths" in kinds

    exposed = next(finding for finding in result.findings if finding.kind == "sensitive_path")
    assert exposed.severity is Severity.HIGH
    assert "/.env" in exposed.title
    assert exposed.evidence["path"] == "/.env"

    assert result.metadata["scanned"] == 3
    assert result.metadata["accessible"] == 1
    assert result.metadata["protected"] == 1
    assert result.metadata["failed"] == 0
    assert result.errors == []


async def test_discovery_counts_failed_requests(fake_fetcher):
    http = fake_fetcher(
        {"http://example.test/.env": (0, {}, "", "connection refused")},
        default=(0, {}, "", "connection refused"),
    )

    result = await run_discovery(
        http,
        "http://example.test/",
        ["/.env"],
        concurrency=1,
        show_progress=False,
    )

    assert result.metadata["failed"] == 1
    assert len(result.errors) == 1
    assert result.errors[0].kind == "discovery_requests_failed"
