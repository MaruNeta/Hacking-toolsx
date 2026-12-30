"""Tests for shared models and exit-code behavior."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from core.models import Location, ScanResult, Severity, make_finding

NOW = datetime.now(UTC)


def _result(*findings: object) -> ScanResult:
    return ScanResult(
        module="recon",
        tool="secops-toolkit",
        tool_version="0.1.0",
        target="example.com",
        started_at=NOW,
        finished_at=NOW,
        findings=list(findings),
    )


def test_severity_ranks_are_ordered():
    assert Severity.INFO.rank < Severity.LOW.rank < Severity.MEDIUM.rank
    assert Severity.MEDIUM.rank < Severity.HIGH.rank < Severity.CRITICAL.rank


def test_finding_id_is_stable_and_content_derived():
    common = {
        "module": "recon",
        "kind": "sensitive_path",
        "title": "Credentials file exposed: /.env",
        "severity": Severity.HIGH,
        "detail": "detail",
        "target": "https://example.com/.env",
    }
    first = make_finding(**common)
    second = make_finding(**common)
    changed = make_finding(**{**common, "detail": "other"})

    assert first.id == second.id
    assert first.id != changed.id
    assert len(first.id) == 12


def test_counts_include_zeroed_severities_and_total():
    low = make_finding(
        module="recon",
        kind="k",
        title="t",
        severity=Severity.LOW,
        detail="d",
        target="example.com",
    )
    high = make_finding(
        module="recon",
        kind="k2",
        title="t2",
        severity=Severity.HIGH,
        detail="d",
        target="example.com",
    )
    counts = _result(low, high).counts()

    assert counts["total"] == 2
    assert counts["low"] == 1
    assert counts["high"] == 1
    assert counts["critical"] == 0


def test_has_blocking_uses_threshold():
    low = make_finding(
        module="recon",
        kind="k",
        title="t",
        severity=Severity.LOW,
        detail="d",
        target="example.com",
    )
    result = _result(low)

    assert not result.has_blocking(Severity.MEDIUM)
    assert result.has_blocking(Severity.LOW)


def test_location_key_ignores_empty_parts():
    assert Location(path="/a", line=None, url=None, ip=None).key() == "/a"
    assert Location(url="https://example.com").key() == "https://example.com"


def test_result_serializes_summary_and_metadata():
    finding = make_finding(
        module="recon",
        kind="k",
        title="t",
        severity=Severity.INFO,
        detail="d",
        target="example.com",
    )
    payload = _result(finding).to_dict()

    assert payload["schema_version"] == "1.0"
    assert payload["module"] == "recon"
    assert payload["summary"]["total"] == 1
    assert payload["findings"][0]["id"] == finding.id
    assert payload["metadata"] == {}


def test_invalid_severity_raises():
    with pytest.raises(ValueError):
        Severity("bogus")
