"""CLI end-to-end tests against a local HTTP server."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from core.cli import app


def test_version_command():
    result = CliRunner().invoke(app, ["--version"])

    assert result.exit_code == 0
    assert "secops-toolkit" in result.output.lower()


def test_list_modules_includes_all_four_modules():
    result = CliRunner().invoke(app, ["--list-modules"])

    assert result.exit_code == 0
    for name in ("recon", "osint", "defend", "lab"):
        assert name in result.output


def test_recon_writes_reports_and_fails_on_high(tmp_path: Path, http_server, ok_route):
    http_server.routes["/.env"] = (200, {"Content-Type": "text/plain"}, b"SECRET=1")
    http_server.routes["/"] = ok_route(b"ok")

    result = CliRunner().invoke(
        app,
        [
            "recon",
            http_server.url,
            "--skip-ct",
            "--output",
            str(tmp_path),
            "--format",
            "both",
            "--fail-on",
            "high",
        ],
    )

    assert result.exit_code == 1, result.output
    reports = list(tmp_path.glob("*.json"))
    assert len(reports) == 1
    payload = json.loads(reports[0].read_text(encoding="utf-8"))
    assert payload["summary"]["high"] >= 1
    assert any(
        finding["kind"] == "sensitive_path"
        and "/.env" in (finding["location"] or {}).get("url", "")
        for finding in payload["findings"]
    )
    assert list(tmp_path.glob("*.md"))


def test_recon_clean_run_exits_zero(tmp_path: Path, http_server, ok_route):
    http_server.routes["/"] = ok_route(b"ok")

    result = CliRunner().invoke(
        app,
        [
            "recon",
            http_server.url,
            "--skip-ct",
            "--output",
            str(tmp_path),
            "--format",
            "json",
            "--fail-on",
            "critical",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert all(finding["severity"] in {"info", "low"} for finding in payload["findings"])
    assert payload["errors"] == []


def test_recon_missing_wordlist_is_usage_error(tmp_path: Path, http_server, ok_route):
    http_server.routes["/"] = ok_route(b"ok")
    missing = tmp_path / "missing.txt"

    result = CliRunner().invoke(
        app,
        [
            "recon",
            http_server.url,
            "--skip-ct",
            "--wordlist",
            str(missing),
            "--output",
            str(tmp_path),
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 2


def test_recon_operational_error_exit_code(tmp_path: Path, http_server):
    url = http_server.url
    http_server.close()
    wordlist = tmp_path / "one.txt"
    wordlist.write_text("/nope\n", encoding="utf-8")

    result = CliRunner().invoke(
        app,
        [
            "recon",
            url,
            "--skip-ct",
            "--timeout",
            "1",
            "--wordlist",
            str(wordlist),
            "--output",
            str(tmp_path),
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 3
