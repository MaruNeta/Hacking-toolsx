"""Tests for security-header analysis."""

from __future__ import annotations

from core.models import Severity
from modules.recon.headers import analyze_headers

URL = "https://example.com/"


def test_missing_headers_are_reported():
    findings = analyze_headers({}, URL)
    kinds = {finding.kind for finding in findings}

    assert {"missing_hsts", "missing_csp", "missing_x_frame_options"} <= kinds
    medium = {f.kind for f in findings if f.severity is Severity.MEDIUM}
    assert {"missing_hsts", "missing_csp", "missing_x_frame_options"} <= medium


def test_hardened_headers_are_clean():
    headers = {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
        "permissions-policy": "geolocation=()",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
    }

    assert analyze_headers(headers, URL) == []


def test_weak_csp_and_short_hsts_are_low():
    headers = {
        "strict-transport-security": "max-age=100",
        "content-security-policy": "default-src 'self' 'unsafe-inline'",
    }

    findings = analyze_headers(headers, URL)
    kinds = {finding.kind for finding in findings}

    assert "short_hsts" in kinds
    assert "weak_csp" in kinds
    by_kind = {finding.kind: finding for finding in findings}
    assert by_kind["short_hsts"].severity is Severity.LOW
    assert by_kind["weak_csp"].severity is Severity.LOW


def test_http_skips_hsts_checks():
    headers = {"content-security-policy": "default-src 'self'"}

    findings = analyze_headers(headers, "http://example.com/")

    assert "missing_hsts" not in {finding.kind for finding in findings}
