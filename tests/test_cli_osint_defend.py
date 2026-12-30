"""CLI end-to-end tests for the osint and defend commands."""

from __future__ import annotations

import json
from pathlib import Path

from meta_helpers import make_jpeg_with_gps
from typer.testing import CliRunner

from core.cli import app

RUNNER = CliRunner()


def latest_json(directory: Path) -> dict:
    files = sorted(directory.glob("*.json"), key=lambda path: path.stat().st_mtime)
    assert files, f"no JSON report in {directory}"
    return json.loads(files[-1].read_text(encoding="utf-8"))


def test_osint_scan_cli_writes_report(tmp_path: Path) -> None:
    target = tmp_path / "secrets.py"
    target.write_text('password = "s3cr3t_passphrase_value_123"\n', encoding="utf-8")
    output = tmp_path / "reports"

    result = RUNNER.invoke(
        app,
        ["osint", "scan", str(target), "--output", str(output), "--format", "json"],
    )

    assert result.exit_code == 1
    data = latest_json(output)
    assert any(
        finding["evidence"]["pattern"] == "generic_secret_assignment"
        for finding in data["findings"]
    )


def test_osint_exif_cli_detects_gps(tmp_path: Path) -> None:
    image = tmp_path / "photo.jpg"
    make_jpeg_with_gps(image)
    output = tmp_path / "reports"

    result = RUNNER.invoke(
        app,
        [
            "osint",
            "exif",
            str(image),
            "--output",
            str(output),
            "--format",
            "json",
            "--fail-on",
            "low",
        ],
    )

    assert result.exit_code == 1
    data = latest_json(output)
    assert any(finding["kind"] == "gps_metadata" for finding in data["findings"])


def test_defend_logs_cli_detects_compromise(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    lines = [
        f'10.0.0.1 - - [01/Jan/2026:00:00:{index:02d} +0000] "POST /login HTTP/1.1" 401 1 "-" "-"'
        for index in range(25)
    ]
    lines.append('10.0.0.1 - - [01/Jan/2026:00:00:30 +0000] "POST /login HTTP/1.1" 302 1 "-" "-"')
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    output = tmp_path / "reports"

    result = RUNNER.invoke(
        app,
        ["defend", "logs", str(log), "--output", str(output), "--format", "json"],
    )

    assert result.exit_code == 1
    data = latest_json(output)
    assert any(finding["kind"] == "possible_compromise" for finding in data["findings"])


def test_defend_fim_cli_baseline_clean_and_changed(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "keep.txt").write_text("one\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline_output = tmp_path / "baseline-reports"
    check_output = tmp_path / "check-reports"

    created = RUNNER.invoke(
        app,
        [
            "defend",
            "fim",
            "baseline",
            str(root),
            "--baseline",
            str(baseline),
            "--output",
            str(baseline_output),
            "--format",
            "json",
        ],
    )
    assert created.exit_code == 0

    clean = RUNNER.invoke(
        app,
        [
            "defend",
            "fim",
            "check",
            str(root),
            "--baseline",
            str(baseline),
            "--output",
            str(check_output),
            "--format",
            "json",
        ],
    )
    assert clean.exit_code == 0
    assert latest_json(check_output)["findings"] == []

    (root / "keep.txt").write_text("two\n", encoding="utf-8")
    changed = RUNNER.invoke(
        app,
        [
            "defend",
            "fim",
            "check",
            str(root),
            "--baseline",
            str(baseline),
            "--output",
            str(check_output),
            "--format",
            "json",
        ],
    )
    assert changed.exit_code == 1
    data = latest_json(check_output)
    assert any(finding["kind"] == "integrity_change" for finding in data["findings"])
