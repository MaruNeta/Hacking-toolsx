"""Tests for local secret scanning."""

from __future__ import annotations

from pathlib import Path

import pytest

from core.redact import fingerprint
from modules.osint.scanner import scan_path


def scan_file(path: Path, *, max_files: int = 100, include_hidden: bool = False):
    return scan_path(
        path,
        max_file_size=1_000_000,
        max_files=max_files,
        include_hidden=include_hidden,
    )


def test_scan_finds_typed_secrets_and_masks_values(tmp_path: Path) -> None:
    secret = "s3cr3t_passphrase_value_123"
    path = tmp_path / "config.py"
    path.write_text(
        f'aws_secret_access_key = "abcdefghijklmnopqrstuvwxyz0123456789ABCD"\n'
        f'password = "{secret}"\n',
        encoding="utf-8",
    )

    outcome = scan_file(path)
    patterns = {finding.evidence["pattern"] for finding in outcome.findings}

    assert "aws_secret_key" in patterns
    assert "generic_secret_assignment" in patterns
    for finding in outcome.findings:
        assert secret not in finding.evidence["masked"]
        assert finding.evidence["masked"] != secret
    assert outcome.metadata["files_scanned"] == 1
    assert outcome.metadata["findings_truncated"] is False


def test_scan_deduplicates_the_same_secret(tmp_path: Path) -> None:
    token = "ghp_" + "A" * 36
    path = tmp_path / "tokens.txt"
    path.write_text(
        f'github_token = "{token}"\ngithub_token = "{token}"\n',
        encoding="utf-8",
    )

    outcome = scan_file(path)
    github = [
        finding for finding in outcome.findings if finding.evidence["pattern"] == "github_token"
    ]

    assert len(github) == 1


def test_scan_skips_binary_files(tmp_path: Path) -> None:
    path = tmp_path / "blob.bin"
    path.write_bytes(b"\x00\x01\x02\x00not text\n")

    outcome = scan_file(path)

    assert outcome.findings == []
    assert outcome.metadata["files_skipped_binary"] == 1
    assert outcome.metadata["files_scanned"] == 0


def test_scan_skips_oversized_files(tmp_path: Path) -> None:
    path = tmp_path / "big.txt"
    path.write_text("password = 's3cr3t_passphrase_value_123'\n", encoding="utf-8")

    outcome = scan_path(
        path,
        max_file_size=10,
        max_files=100,
        include_hidden=False,
    )

    assert outcome.findings == []
    assert outcome.metadata["files_skipped_large"] == 1
    assert outcome.metadata["files_scanned"] == 0


def test_scan_respects_hidden_setting(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "clean.txt").write_text("clean\n", encoding="utf-8")
    (root / ".env").write_text('password = "s3cr3t_passphrase_value_123"\n', encoding="utf-8")

    hidden_only = scan_path(
        root,
        max_file_size=1_000_000,
        max_files=100,
        include_hidden=False,
    )
    visible = scan_path(
        root,
        max_file_size=1_000_000,
        max_files=100,
        include_hidden=True,
    )

    assert hidden_only.findings == []
    assert visible.metadata["files_scanned"] == 2
    assert any(
        finding.evidence["pattern"] == "generic_secret_assignment" for finding in visible.findings
    )


def test_scan_supports_directories_and_relative_paths(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "app.py").write_text(
        'token = "s3cr3t_passphrase_value_123"\n',
        encoding="utf-8",
    )

    outcome = scan_path(
        tmp_path,
        max_file_size=1_000_000,
        max_files=100,
        include_hidden=False,
    )

    assert len(outcome.findings) == 1
    assert outcome.findings[0].location.path == "sub/app.py"
    assert outcome.metadata["root"] == str(tmp_path)


def test_scan_fingerprint_is_stable(tmp_path: Path) -> None:
    secret = "s3cr3t_passphrase_value_123"
    path = tmp_path / "app.py"
    path.write_text(f'password = "{secret}"\n', encoding="utf-8")

    outcome = scan_file(path)
    finding = outcome.findings[0]

    assert finding.evidence["fingerprint"] == fingerprint(secret)


def test_scan_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        scan_path(
            tmp_path / "missing.txt",
            max_file_size=1000,
            max_files=10,
            include_hidden=False,
        )
