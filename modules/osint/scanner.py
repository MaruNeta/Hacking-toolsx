"""Local secret scanning across files and directories."""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.models import Finding, Location, ScanError, make_finding
from core.redact import fingerprint, mask_secret

from .patterns import SECRET_PATTERNS

MAX_FINDINGS = 200
MAX_FINDINGS_PER_FILE = 50
MAX_ERRORS = 20
BINARY_SAMPLE_BYTES = 8192
DEFAULT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        "env",
    }
)


@dataclass
class ScanTotals:
    """Counters for a scan run."""

    files_scanned: int = 0
    files_skipped_binary: int = 0
    files_skipped_large: int = 0
    candidate_matches: int = 0
    read_errors: int = 0


@dataclass
class ScanOutcome:
    """Findings, errors, and metadata from a local scan."""

    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def _record_error(errors: list[ScanError], path: Path, exc: OSError) -> None:
    """Record a read error without flooding the report."""
    if len(errors) < MAX_ERRORS:
        errors.append(
            ScanError(
                module="osint",
                kind="file_read_error",
                message=f"{type(exc).__name__}: {exc}",
                target=str(path),
            )
        )


def _iter_files(
    root: Path,
    *,
    include_hidden: bool,
    max_files: int,
    state: dict[str, bool],
) -> Iterator[Path]:
    """Yield regular files, skipping caches and (by default) hidden entries."""
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in DEFAULT_SKIP_DIRS and (include_hidden or not name.startswith("."))
        )
        for name in sorted(filenames):
            if not include_hidden and name.startswith("."):
                continue
            yield Path(dirpath) / name
            seen += 1
            if seen >= max_files:
                state["truncated"] = True
                return


def _scan_text(text: str, display: str) -> tuple[list[Finding], int]:
    """Return findings for one text blob and the number of raw candidates."""
    findings: list[Finding] = []
    seen: set[str] = set()
    matches = 0

    for pattern in SECRET_PATTERNS:
        for match in pattern.pattern.finditer(text):
            matches += 1
            secret = match.group("secret")
            if pattern.validate is not None and not pattern.validate(secret):
                continue
            digest = fingerprint(secret)
            if digest in seen:
                continue
            if len(findings) >= MAX_FINDINGS_PER_FILE:
                return findings, matches
            seen.add(digest)

            line = text.count("\n", 0, match.start()) + 1
            line_start = text.rfind("\n", 0, match.start()) + 1
            column = match.start() - line_start + 1
            findings.append(
                make_finding(
                    module="osint",
                    kind="secret",
                    title=f"Secret ({pattern.title}) detected",
                    severity=pattern.severity,
                    detail=f"Secret ({pattern.title}) detected in {display} at line {line}.",
                    evidence={
                        "pattern": pattern.id,
                        "masked": mask_secret(secret),
                        "fingerprint": digest,
                        "line": line,
                        "column": column,
                    },
                    location=Location(path=display, line=line),
                    remediation=pattern.remediation,
                    target=display,
                )
            )
    return findings, matches


def scan_path(
    target: Path,
    *,
    max_file_size: int,
    max_files: int,
    include_hidden: bool,
) -> ScanOutcome:
    """Scan a file or directory for secret patterns and return a normalized outcome."""
    if not target.exists():
        raise ValueError(f"Path does not exist: {target}")

    findings: list[Finding] = []
    errors: list[ScanError] = []
    totals = ScanTotals()
    truncated = False
    is_file = target.is_file()

    if is_file:
        iterator: Iterator[Path] = iter([target])
    else:
        state = {"truncated": False}
        iterator = _iter_files(
            target, include_hidden=include_hidden, max_files=max_files, state=state
        )

    for path in iterator:
        if len(findings) >= MAX_FINDINGS:
            truncated = True
            break
        try:
            stat = path.stat()
        except OSError as exc:
            totals.read_errors += 1
            _record_error(errors, path, exc)
            continue
        if stat.st_size > max_file_size:
            totals.files_skipped_large += 1
            continue

        try:
            with path.open("rb") as handle:
                sample = handle.read(BINARY_SAMPLE_BYTES)
            if b"\x00" in sample:
                totals.files_skipped_binary += 1
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            totals.read_errors += 1
            _record_error(errors, path, exc)
            continue

        totals.files_scanned += 1
        display = path.name if is_file else path.relative_to(target).as_posix()
        file_findings, matches = _scan_text(text, display)
        totals.candidate_matches += matches
        findings.extend(file_findings)

    if not is_file and state.get("truncated"):
        truncated = True

    findings.sort(
        key=lambda finding: (
            -finding.severity.rank,
            finding.location.path or "",
            finding.location.line or 0,
            finding.id,
        )
    )
    metadata = {
        "root": str(target),
        "files_scanned": totals.files_scanned,
        "files_skipped_binary": totals.files_skipped_binary,
        "files_skipped_large": totals.files_skipped_large,
        "candidate_matches": totals.candidate_matches,
        "findings_reported": len(findings),
        "findings_truncated": truncated,
        "read_errors": totals.read_errors,
    }
    return ScanOutcome(findings=findings, errors=errors, metadata=metadata)
