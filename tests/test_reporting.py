"""Tests for report writing, redaction, and formatting."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from core.models import Location, ScanResult, Severity, make_finding
from core.reporting import write_reports

SECRET = "x9K2mQ7bR4tY8vN1pL5sD6fH0jG3cW2z"


def _result() -> ScanResult:
    return ScanResult(
        module="recon",
        tool="secops-toolkit",
        tool_version="0.1.0",
        target="example.com",
        started_at=datetime.now(UTC),
        finished_at=datetime.now(UTC),
        findings=[
            make_finding(
                module="recon",
                kind="sensitive_path",
                title="Credentials file exposed: /.env",
                severity=Severity.HIGH,
                detail="The path is reachable.",
                evidence={"path": "/.env", "token": SECRET},
                location=Location(url="https://example.com/.env"),
                remediation="Remove the file.",
                target="https://example.com/.env",
            )
        ],
        metadata={"threads": 10},
    )


def test_write_reports_writes_json_and_markdown(tmp_path: Path):
    paths = write_reports(_result(), tmp_path, "both")

    assert len(paths) == 2
    json_path = paths[0]
    md_path = paths[1]
    assert json_path.suffix == ".json" and md_path.suffix == ".md"

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["summary"]["high"] == 1
    assert payload["findings"][0]["evidence"]["token"] != SECRET

    markdown = md_path.read_text(encoding="utf-8")
    assert "Credentials file exposed: /.env" in markdown
    assert SECRET not in markdown


def test_write_reports_can_write_json_only(tmp_path: Path):
    paths = write_reports(_result(), tmp_path, "json")

    assert len(paths) == 1
    assert paths[0].suffix == ".json"
    assert not list(tmp_path.glob("*.md"))
