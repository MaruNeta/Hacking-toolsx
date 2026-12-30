"""File integrity monitoring with SHA-256 baselines."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import tempfile
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.models import Finding, Location, ScanError, Severity, make_finding

BASELINE_VERSION = 1
CHUNK_SIZE = 1024 * 1024
MAX_FINDINGS = 200


@dataclass(frozen=True)
class FileRecord:
    """A stable description of one file or symlink."""

    path: str
    size: int
    mtime_ns: int
    sha256: str
    kind: str  # "file" or "symlink"
    target: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the record for a baseline."""
        return asdict(self)

    @classmethod
    def from_dict(cls, path: str, data: dict[str, Any]) -> FileRecord:
        """Rebuild a record from baseline JSON."""
        return cls(
            path=path,
            size=int(data.get("size", 0)),
            mtime_ns=int(data.get("mtime_ns", 0)),
            sha256=str(data.get("sha256", "")),
            kind=str(data.get("kind", "file")),
            target=data.get("target"),
        )


@dataclass
class CompareResult:
    """Findings, errors, and metadata from a baseline comparison."""

    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def is_excluded(relative: str, patterns: Sequence[str]) -> bool:
    """Return True when a relative path matches any exclusion glob."""
    path = Path(relative)
    for pattern in patterns:
        if fnmatch.fnmatch(relative, pattern) or fnmatch.fnmatch(path.name, pattern):
            return True
        if any(fnmatch.fnmatch(part, pattern) for part in path.parts):
            return True
    return False


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def collect_records(
    root: Path, excludes: Sequence[str]
) -> tuple[dict[str, FileRecord], list[ScanError]]:
    """Collect file and symlink records under root without following symlinks."""
    records: dict[str, FileRecord] = {}
    errors: list[ScanError] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        relative_dir = Path(dirpath).relative_to(root).as_posix()
        kept_dirs: list[str] = []
        for name in sorted(dirnames):
            full = Path(dirpath) / name
            relative = name if relative_dir == "." else f"{relative_dir}/{name}"
            if is_excluded(relative, excludes):
                continue
            if full.is_symlink():
                stat = full.lstat()
                records[relative] = FileRecord(
                    path=relative,
                    size=stat.st_size,
                    mtime_ns=stat.st_mtime_ns,
                    sha256="",
                    kind="symlink",
                    target=os.readlink(full),
                )
            else:
                kept_dirs.append(name)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            full = Path(dirpath) / name
            relative = name if relative_dir == "." else f"{relative_dir}/{name}"
            if is_excluded(relative, excludes):
                continue
            try:
                if full.is_symlink():
                    stat = full.lstat()
                    records[relative] = FileRecord(
                        path=relative,
                        size=stat.st_size,
                        mtime_ns=stat.st_mtime_ns,
                        sha256="",
                        kind="symlink",
                        target=os.readlink(full),
                    )
                elif full.is_file():
                    stat = full.stat()
                    records[relative] = FileRecord(
                        path=relative,
                        size=stat.st_size,
                        mtime_ns=stat.st_mtime_ns,
                        sha256=_sha256(full),
                        kind="file",
                    )
            except OSError as exc:
                errors.append(
                    ScanError(
                        module="defend",
                        kind="file_read_error",
                        message=f"{type(exc).__name__}: {exc}",
                        target=relative,
                    )
                )

    return records, errors


def create_baseline(root: Path, excludes: Sequence[str]) -> tuple[dict[str, Any], list[ScanError]]:
    """Build a baseline payload for a directory."""
    if not root.exists():
        raise ValueError(f"Directory does not exist: {root}")
    if not root.is_dir():
        raise ValueError(f"Expected a directory: {root}")

    records, errors = collect_records(root, excludes)
    payload = {
        "version": BASELINE_VERSION,
        "algorithm": "sha256",
        "root": str(root.resolve()),
        "created_at": datetime.now(UTC).isoformat(),
        "files": {path: record.to_dict() for path, record in sorted(records.items())},
    }
    return payload, errors


def write_baseline(path: Path, payload: dict[str, Any]) -> None:
    """Write a baseline atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def load_baseline(path: Path) -> dict[str, Any]:
    """Load and validate a baseline JSON file."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"Baseline not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid baseline JSON: {path}") from exc

    if not isinstance(payload, dict) or payload.get("version") != BASELINE_VERSION:
        raise ValueError(f"Unsupported baseline format: {path}")
    if not isinstance(payload.get("files"), dict):
        raise ValueError(f"Baseline missing files: {path}")
    return payload


def _change_finding(
    change: str,
    relative: str,
    current: FileRecord | None,
    previous: FileRecord | None,
) -> Finding:
    titles = {
        "added": "File added",
        "deleted": "File deleted",
        "modified": "File modified",
        "symlink_changed": "Symlink or file type changed",
    }
    details = {
        "added": f"{relative} was added after the baseline was created.",
        "deleted": f"{relative} was removed after the baseline was created.",
        "modified": f"{relative} changed after the baseline was created.",
        "symlink_changed": f"{relative} changed target or file type after the baseline.",
    }
    evidence: dict[str, Any] = {"path": relative}
    if current is not None:
        evidence.update({"kind": current.kind, "size": current.size, "sha256": current.sha256})
    if previous is not None:
        evidence.update(
            {
                "previous_kind": previous.kind,
                "previous_size": previous.size,
                "previous_sha256": previous.sha256,
            }
        )
    if current is not None and current.kind == "symlink":
        evidence["target"] = current.target

    return make_finding(
        module="defend",
        kind="integrity_change",
        title=titles[change],
        severity=Severity.HIGH,
        detail=details[change],
        evidence=evidence,
        location=Location(path=relative),
        remediation=(
            "Investigate the change, restore the file from a known-good baseline if it was "
            "unauthorized, and review access logs."
        ),
        target=relative,
    )


def compare_baseline(
    root: Path,
    payload: dict[str, Any],
    excludes: Sequence[str],
) -> CompareResult:
    """Compare a directory against a baseline and report integrity changes."""
    if not root.exists():
        raise ValueError(f"Directory does not exist: {root}")
    if not root.is_dir():
        raise ValueError(f"Expected a directory: {root}")
    baseline_root = str(Path(str(payload.get("root", ""))).resolve())
    if baseline_root != str(root.resolve()):
        raise ValueError("Baseline was created for a different directory")

    current, errors = collect_records(root, excludes)
    baseline = {
        relative: FileRecord.from_dict(relative, data)
        for relative, data in payload["files"].items()
    }

    changes: list[tuple[str, str, FileRecord | None, FileRecord | None]] = []
    for relative in sorted(set(current) | set(baseline)):
        before = baseline.get(relative)
        after = current.get(relative)
        if before is None:
            changes.append(("added", relative, after, before))
        elif after is None:
            changes.append(("deleted", relative, before, after))
        elif before.kind != after.kind or (
            before.kind == "symlink" and before.target != after.target
        ):
            changes.append(("symlink_changed", relative, after, before))
        elif before.sha256 != after.sha256 or before.size != after.size:
            changes.append(("modified", relative, after, before))

    counts = {
        "added": sum(1 for change in changes if change[0] == "added"),
        "modified": sum(1 for change in changes if change[0] == "modified"),
        "deleted": sum(1 for change in changes if change[0] == "deleted"),
        "symlink_changed": sum(1 for change in changes if change[0] == "symlink_changed"),
    }

    findings = [_change_finding(*change) for change in changes[:MAX_FINDINGS]]
    omitted = max(0, len(changes) - MAX_FINDINGS)
    if omitted:
        findings.append(
            make_finding(
                module="defend",
                kind="integrity_change",
                title="Additional integrity changes not listed",
                severity=Severity.HIGH,
                detail=(
                    f"{omitted} additional changes were not listed because the report cap "
                    f"is {MAX_FINDINGS}."
                ),
                evidence={"omitted": omitted, "counts": counts},
                location=Location(),
                remediation=(
                    "Re-run with an exclusion strategy or inspect the baseline directly for "
                    "the remaining changes."
                ),
                target=str(root),
            )
        )

    findings.sort(key=lambda finding: (finding.location.path or "", finding.id))

    metadata = {
        "root": str(root.resolve()),
        "baseline_root": payload.get("root"),
        "baseline_created_at": payload.get("created_at"),
        "baseline_files": len(baseline),
        "current_files": len(current),
        "added": counts["added"],
        "modified": counts["modified"],
        "deleted": counts["deleted"],
        "symlink_changed": counts["symlink_changed"],
        "changes_reported": len(findings),
        "changes_omitted": omitted,
        "read_errors": len(errors),
    }
    return CompareResult(findings=findings, errors=errors, metadata=metadata)
