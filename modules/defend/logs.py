"""Log analysis for web servers and SSH authentication logs."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core.models import Finding, Location, ScanError, Severity, make_finding

COMBINED_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

SSHD_RE = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+"
    r"(?P<service>[^\s\[]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)

SSH_FAILURE_RE = re.compile(
    r"^(?:Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
    r"|Invalid user (?P<invalid_user>\S+) from (?P<invalid_ip>\S+))"
)
SSH_SUCCESS_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)")

AUTH_PATH_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|auth|authentication|admin|wp-login\.php|session|sso)(?:$|[/?])",
    re.IGNORECASE,
)

TRAVERSAL_PATTERNS = (
    re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)"),
    re.compile(r"%2e%2e", re.IGNORECASE),
    re.compile(r"%252e%252e", re.IGNORECASE),
    re.compile(r"\.\.%2f|\.\.%5c", re.IGNORECASE),
    re.compile(r"\.\.;/"),
    re.compile(r"%c0%ae%c0%ae", re.IGNORECASE),
    re.compile(r"%e0%80%ae", re.IGNORECASE),
)

MAX_PATH_SAMPLES = 20
MAX_PATHS_PER_IP = 5000


@dataclass(frozen=True)
class LogEntry:
    """A single parsed log event."""

    ip: str
    timestamp: datetime
    method: str | None
    path: str | None
    status: int | None
    event: str  # "failure", "success", or "info"
    user: str | None = None


@dataclass
class LogOutcome:
    """Findings, errors, and metadata from a log analysis."""

    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class _IpStats:
    """Aggregated counters for one source address."""

    requests: int = 0
    failures: list[datetime] = field(default_factory=list)
    successes: list[datetime] = field(default_factory=list)
    paths: set[str] = field(default_factory=set)
    traversal: list[str] = field(default_factory=list)


def _parse_web_time(value: str) -> datetime:
    return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)


def _parse_ssh_time(value: str) -> datetime:
    normalized = re.sub(r"\s+", " ", value).strip()
    year = datetime.now(UTC).year
    parsed = datetime.strptime(f"{year} {normalized}", "%Y %b %d %H:%M:%S")
    return parsed.replace(tzinfo=UTC)


def _is_auth_path(path: str) -> bool:
    return AUTH_PATH_RE.search(path.split("?", 1)[0]) is not None


def _looks_like_traversal(path: str) -> bool:
    return any(pattern.search(path) for pattern in TRAVERSAL_PATTERNS)


def parse_log_line(line: str) -> LogEntry | None:
    """Parse one combined or sshd log line, returning None when unrecognized."""
    sshd = SSHD_RE.match(line)
    if sshd:
        try:
            timestamp = _parse_ssh_time(sshd.group("time"))
        except ValueError:
            return None
        message = sshd.group("message")
        failure = SSH_FAILURE_RE.search(message)
        if failure:
            ip = failure.group("ip") or failure.group("invalid_ip") or ""
            user = failure.group("user") or failure.group("invalid_user")
            return LogEntry(
                ip=ip,
                timestamp=timestamp,
                method=None,
                path=None,
                status=None,
                event="failure",
                user=user,
            )
        success = SSH_SUCCESS_RE.search(message)
        if success:
            return LogEntry(
                ip=success.group("ip"),
                timestamp=timestamp,
                method=None,
                path=None,
                status=None,
                event="success",
                user=success.group("user"),
            )
        return None

    combined = COMBINED_RE.match(line)
    if not combined:
        return None

    try:
        timestamp = _parse_web_time(combined.group("time"))
    except ValueError:
        return None

    request = combined.group("request")
    parts = request.split()
    method = parts[0] if parts else None
    target = parts[1] if len(parts) > 1 else None
    status = int(combined.group("status"))
    ip = combined.group("ip")

    if target and _is_auth_path(target) and status in (401, 403):
        event = "failure"
    elif target and _is_auth_path(target) and status in (200, 201, 204, 301, 302, 303, 307, 308):
        event = "success"
    else:
        event = "info"

    return LogEntry(
        ip=ip,
        timestamp=_parse_web_time(combined.group("time")),
        method=method,
        path=target,
        status=status,
        event=event,
    )


def _max_in_window(times: Iterable[datetime], window: timedelta) -> int:
    ordered = sorted(times)
    best = 0
    left = 0
    for right, current in enumerate(ordered):
        while current - ordered[left] > window:
            left += 1
        best = max(best, right - left + 1)
    return best


def analyze_lines(
    lines: Iterable[str],
    *,
    window_minutes: int,
    failure_threshold: int,
    request_threshold: int,
    path_threshold: int,
) -> LogOutcome:
    """Detect brute force, compromise, traversal, and request spikes."""
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")
    if failure_threshold < 1:
        raise ValueError("failure_threshold must be at least 1")
    if request_threshold < 1 or path_threshold < 1:
        raise ValueError("spike thresholds must be at least 1")

    findings: list[Finding] = []
    errors: list[ScanError] = []
    stats: dict[str, _IpStats] = {}
    total = 0
    parsed = 0
    unparsed = 0
    window = timedelta(minutes=window_minutes)

    for raw in lines:
        line = raw.rstrip("\n")
        if not line.strip():
            continue
        total += 1
        entry = parse_log_line(line)
        if entry is None:
            unparsed += 1
            continue
        parsed += 1

        bucket = stats.setdefault(entry.ip, _IpStats())
        bucket.requests += 1
        if entry.path and len(bucket.paths) < MAX_PATHS_PER_IP:
            bucket.paths.add(entry.path.split("?", 1)[0])
        if (
            entry.path
            and _looks_like_traversal(entry.path)
            and len(bucket.traversal) < MAX_PATH_SAMPLES
        ):
            bucket.traversal.append(entry.path)
        if entry.event == "failure":
            bucket.failures.append(entry.timestamp)
        elif entry.event == "success":
            bucket.successes.append(entry.timestamp)

    for ip, bucket in stats.items():
        peak = _max_in_window(bucket.failures, window)
        if peak >= failure_threshold:
            if bucket.successes:
                findings.append(
                    make_finding(
                        module="defend",
                        kind="possible_compromise",
                        title=f"Possible SSH/web compromise from {ip}",
                        severity=Severity.CRITICAL,
                        detail=(
                            f"{ip} produced {peak} authentication failures within "
                            f"{window_minutes} minute(s) and then authenticated successfully."
                        ),
                        evidence={
                            "ip": ip,
                            "failures": peak,
                            "successes": len(bucket.successes),
                            "window_minutes": window_minutes,
                        },
                        location=Location(ip=ip),
                        remediation=(
                            "Revoke the account/session, rotate credentials, and review host and "
                            "application logs for further activity."
                        ),
                        target=ip,
                    )
                )
            else:
                findings.append(
                    make_finding(
                        module="defend",
                        kind="brute_force",
                        title=f"Authentication brute force from {ip}",
                        severity=Severity.HIGH,
                        detail=(
                            f"{ip} produced {peak} authentication failures within "
                            f"{window_minutes} minute(s), exceeding the threshold of "
                            f"{failure_threshold}."
                        ),
                        evidence={
                            "ip": ip,
                            "failures": peak,
                            "window_minutes": window_minutes,
                            "threshold": failure_threshold,
                        },
                        location=Location(ip=ip),
                        remediation=(
                            "Rate-limit or block the source and enforce MFA or account lockout."
                        ),
                        target=ip,
                    )
                )

        if bucket.requests >= request_threshold or len(bucket.paths) >= path_threshold:
            findings.append(
                make_finding(
                    module="defend",
                    kind="request_spike",
                    title=f"Request spike from {ip}",
                    severity=Severity.HIGH
                    if len(bucket.paths) >= path_threshold
                    else Severity.MEDIUM,
                    detail=(
                        f"{ip} made {bucket.requests} requests and touched "
                        f"{len(bucket.paths)} distinct paths in the log."
                    ),
                    evidence={
                        "ip": ip,
                        "requests": bucket.requests,
                        "distinct_paths": len(bucket.paths),
                        "request_threshold": request_threshold,
                        "path_threshold": path_threshold,
                    },
                    location=Location(ip=ip),
                    remediation=(
                        "Verify whether the traffic is expected; otherwise rate-limit or block "
                        "the source and review its targets."
                    ),
                    target=ip,
                )
            )

        if bucket.traversal:
            findings.append(
                make_finding(
                    module="defend",
                    kind="path_traversal",
                    title=f"Path traversal attempts from {ip}",
                    severity=Severity.HIGH,
                    detail=(
                        f"{ip} requested {len(bucket.traversal)} path(s) containing traversal "
                        "sequences or encoded variants."
                    ),
                    evidence={
                        "ip": ip,
                        "count": len(bucket.traversal),
                        "paths": bucket.traversal[:MAX_PATH_SAMPLES],
                    },
                    location=Location(ip=ip),
                    remediation=(
                        "Block the source, validate and canonicalize file paths, and review "
                        "application logs for successful file access."
                    ),
                    target=ip,
                )
            )

    findings.sort(key=lambda finding: (-finding.severity.rank, finding.title.lower(), finding.id))

    metadata = {
        "lines_total": total,
        "lines_parsed": parsed,
        "lines_unparsed": unparsed,
        "unique_ips": len(stats),
        "window_minutes": window_minutes,
        "failure_threshold": failure_threshold,
        "request_threshold": request_threshold,
        "path_threshold": path_threshold,
    }

    if total > 0 and parsed == 0:
        errors.append(
            ScanError(
                module="defend",
                kind="no_parseable_lines",
                message="No log lines matched the web or SSH formats",
                target=None,
            )
        )
    if total == 0:
        errors.append(
            ScanError(
                module="defend", kind="empty_log", message="The log contains no non-empty lines"
            )
        )

    return LogOutcome(findings=findings, errors=errors, metadata=metadata)


def analyze_log_file(
    path: Path,
    *,
    window_minutes: int,
    failure_threshold: int,
    request_threshold: int,
    path_threshold: int,
) -> LogOutcome:
    """Analyze a log file line by line."""
    if not path.exists():
        raise ValueError(f"Log file does not exist: {path}")
    if path.is_dir():
        raise ValueError(f"Expected a log file, got a directory: {path}")

    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return analyze_lines(
                handle,
                window_minutes=window_minutes,
                failure_threshold=failure_threshold,
                request_threshold=request_threshold,
                path_threshold=path_threshold,
            )
    except OSError as exc:
        return LogOutcome(
            errors=[
                ScanError(
                    module="defend",
                    kind="log_read_error",
                    message=f"{type(exc).__name__}: {exc}",
                    target=str(path),
                )
            ],
            metadata={"log": str(path)},
        )
