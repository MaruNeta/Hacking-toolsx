"""Shared result schema used by every audit module and reporter."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

SCHEMA_VERSION = "1.0"
TOOL_NAME = "secops-toolkit"
TOOL_VERSION = "0.5.0"


class Severity(StrEnum):
    """Finding severity, ordered from least to most severe."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Return a numeric rank where higher is more severe."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Location:
    """Where a finding was observed."""

    path: str | None = None
    line: int | None = None
    url: str | None = None
    ip: str | None = None

    def key(self) -> str:
        """Return a stable, comparable representation of the location."""
        parts = (self.path, self.line, self.url, self.ip)
        return "|".join(str(part) for part in parts if part is not None)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the location for JSON reports."""
        return {
            "path": self.path,
            "line": self.line,
            "url": self.url,
            "ip": self.ip,
        }


@dataclass
class Finding:
    """A single observation that may need attention."""

    id: str
    module: str
    kind: str
    title: str
    severity: Severity
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)
    location: Location | None = None
    remediation: str | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding for JSON reports."""
        return {
            "id": self.id,
            "module": self.module,
            "kind": self.kind,
            "title": self.title,
            "severity": self.severity.value,
            "detail": self.detail,
            "evidence": self.evidence,
            "location": self.location.to_dict() if self.location else None,
            "remediation": self.remediation,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class ScanError:
    """A non-fatal problem encountered while collecting data."""

    module: str
    kind: str
    message: str
    target: str | None = None
    retryable: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize the error for JSON reports."""
        return {
            "module": self.module,
            "kind": self.kind,
            "message": self.message,
            "target": self.target,
            "retryable": self.retryable,
        }


@dataclass
class ScanResult:
    """Complete, immutable-in-practice output of one module run."""

    module: str
    tool: str
    tool_version: str
    target: str
    started_at: datetime
    finished_at: datetime
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def duration_s(self) -> float:
        """Return the wall-clock duration of the scan."""
        return (self.finished_at - self.started_at).total_seconds()

    def counts(self) -> dict[str, int]:
        """Return counts per severity plus a total."""
        counts = {severity.value: 0 for severity in Severity}
        counts["total"] = len(self.findings)
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def has_blocking(self, threshold: Severity) -> bool:
        """Return True when any finding meets or exceeds the threshold."""
        return any(finding.severity.rank >= threshold.rank for finding in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the result for JSON reports."""
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "module": self.module,
            "target": self.target,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat(),
            "duration_s": round(self.duration_s, 3),
            "summary": self.counts(),
            "findings": [finding.to_dict() for finding in self.findings],
            "errors": [error.to_dict() for error in self.errors],
            "metadata": self.metadata,
        }


def make_finding(
    *,
    module: str,
    kind: str,
    title: str,
    severity: Severity,
    detail: str,
    evidence: dict[str, Any] | None = None,
    location: Location | None = None,
    remediation: str | None = None,
    target: str = "",
    timestamp: datetime | None = None,
) -> Finding:
    """Create a finding with a stable, content-derived ID."""
    evidence = dict(evidence or {})
    location = location or Location()
    fingerprint = "|".join(
        (
            module,
            kind,
            title,
            detail,
            target,
            location.key(),
            json.dumps(evidence, sort_keys=True, default=str, separators=(",", ":")),
        )
    )
    finding_id = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:12]
    return Finding(
        id=finding_id,
        module=module,
        kind=kind,
        title=title,
        severity=severity,
        detail=detail,
        evidence=evidence,
        location=location,
        remediation=remediation,
        timestamp=timestamp or datetime.now(UTC),
    )
