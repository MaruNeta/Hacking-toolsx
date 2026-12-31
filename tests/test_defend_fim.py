"""Tests for SHA-256 file integrity monitoring."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from modules.defend.fim import (
    compare_baseline,
    create_baseline,
    load_baseline,
    write_baseline,
)


def build_tree(root: Path) -> None:
    (root / "sub").mkdir(parents=True)
    (root / "keep.txt").write_text("original\n", encoding="utf-8")
    (root / "skip.log").write_text("log\n", encoding="utf-8")
    (root / "sub" / "keep2.txt").write_text("keep two\n", encoding="utf-8")
    (root / "sub" / "inner.txt").write_text("inner\n", encoding="utf-8")


def make_baseline(root: Path, path: Path, excludes: list[str] | None = None):
    payload, errors = create_baseline(root, excludes or [])
    assert errors == []
    write_baseline(path, payload)
    return load_baseline(path)


def test_clean_baseline_has_no_changes(tmp_path: Path) -> None:
    root = tmp_path / "root"
    build_tree(root)
    baseline = make_baseline(root, tmp_path / "baseline.json")

    result = compare_baseline(root, baseline, [])

    assert result.findings == []
    assert result.errors == []
    assert result.metadata["added"] == 0
    assert result.metadata["modified"] == 0
    assert result.metadata["deleted"] == 0


def test_modified_added_and_deleted_files_are_reported(tmp_path: Path) -> None:
    root = tmp_path / "root"
    build_tree(root)
    baseline = make_baseline(root, tmp_path / "baseline.json")

    (root / "keep.txt").write_text("modified\n", encoding="utf-8")
    (root / "new.txt").write_text("new\n", encoding="utf-8")
    (root / "sub" / "keep2.txt").unlink()

    result = compare_baseline(root, baseline, [])

    titles = {finding.title for finding in result.findings}
    assert "File modified" in titles
    assert "File added" in titles
    assert "File deleted" in titles
    assert result.metadata["added"] == 1
    assert result.metadata["modified"] == 1
    assert result.metadata["deleted"] == 1
    assert result.metadata["changes_reported"] == 3


def test_excludes_are_applied_to_baseline_and_check(tmp_path: Path) -> None:
    root = tmp_path / "root"
    build_tree(root)
    baseline = make_baseline(root, tmp_path / "baseline.json", ["*.log", "sub/inner.txt"])

    tracked = set(baseline["files"])
    assert "skip.log" not in tracked
    assert "sub/inner.txt" not in tracked
    assert "keep.txt" in tracked
    assert "sub/keep2.txt" in tracked

    result = compare_baseline(root, baseline, ["*.log", "sub/inner.txt"])

    assert result.findings == []


@pytest.mark.skipif(os.name == "nt", reason="symlinks require privileges on Windows")
def test_symlink_changes_are_detected(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "target.txt").write_text("one\n", encoding="utf-8")
    (root / "link.txt").symlink_to(root / "target.txt")
    baseline = make_baseline(root, tmp_path / "baseline.json")

    (root / "new-target.txt").write_text("two\n", encoding="utf-8")
    (root / "link.txt").unlink()
    (root / "link.txt").symlink_to(root / "new-target.txt")

    result = compare_baseline(root, baseline, [])

    assert any(finding.title == "Symlink or file type changed" for finding in result.findings)


def test_invalid_baseline_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "root"
    build_tree(root)
    baseline = make_baseline(root, tmp_path / "baseline.json")
    assert baseline["version"] == 1

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        load_baseline(bad)

    wrong_version = tmp_path / "wrong.json"
    wrong_version.write_text('{"version": 99, "files": {}}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_baseline(wrong_version)


def test_missing_baseline_and_missing_root_raise(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        load_baseline(tmp_path / "missing.json")

    root = tmp_path / "root"
    build_tree(root)
    baseline = make_baseline(root, tmp_path / "baseline.json")

    with pytest.raises(ValueError):
        compare_baseline(tmp_path / "missing", baseline, [])


def test_baseline_root_mismatch_is_rejected(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    build_tree(first)
    build_tree(second)
    baseline = make_baseline(first, tmp_path / "baseline.json")

    with pytest.raises(ValueError, match="different directory"):
        compare_baseline(second, baseline, [])
