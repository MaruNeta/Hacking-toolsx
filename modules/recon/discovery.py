"""Read-only discovery of sensitive paths."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

from rich.progress import BarColumn, Progress, TaskProgressColumn, TextColumn, TimeElapsedColumn

from core.http import Fetcher
from core.models import Finding, Location, ScanError, Severity, make_finding

MAX_FINDINGS = 50
MAX_SAMPLES = 10

_RULES: list[tuple[re.Pattern[str], Severity, str, str]] = [
    (
        re.compile(r"(^|/)\.env(\.[a-z0-9_-]+)?$"),
        Severity.HIGH,
        "Credentials file exposed",
        "Remove the file from the web root and move secrets to a managed store.",
    ),
    (
        re.compile(r"(^|/)\.git/(config|HEAD|index)$|(^|/)\.svn/entries$|(^|/)\.hg/requires$"),
        Severity.HIGH,
        "Version-control metadata exposed",
        "Block access to version-control directories.",
    ),
    (
        re.compile(
            r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\.pub)?$|(^|/)[^/]+\.(pem|key|pfx|p12)$"
        ),
        Severity.HIGH,
        "Private key material exposed",
        "Remove key material from the web root and rotate any exposed keys.",
    ),
    (
        re.compile(
            r"(^|/)(database\.)?(sql|sqlite3?|db|bak|dump)(\.(gz|zip|7z))?$"
            r"|(^|/)(backup|dump)\.sql(\.(gz|zip|7z))?$"
        ),
        Severity.HIGH,
        "Database dump exposed",
        "Remove database dumps from the web root.",
    ),
    (
        re.compile(r"(^|/).*\.(zip|tar|tar\.gz|tgz|gz|7z|rar)$"),
        Severity.HIGH,
        "Archive backup exposed",
        "Remove backup archives from the web root.",
    ),
    (
        re.compile(
            r"(^|/)(wp-config\.php|config\.(json|ya?ml)|settings\.py|application\.properties)$"
            r"|(^|/)(\.aws/credentials|\.ssh/|credentials)"
        ),
        Severity.HIGH,
        "Application configuration exposed",
        "Move configuration out of the web root and restrict access.",
    ),
    (
        re.compile(r"(^|/)(web\.config|\.htaccess|\.htpasswd)$"),
        Severity.HIGH,
        "Server configuration exposed",
        "Restrict access to server configuration files.",
    ),
    (
        re.compile(
            r"(^|/)(server-status|server-info|actuator(?:/.*)?|debug(/.+)?|trace|phpinfo|metrics)"
        ),
        Severity.MEDIUM,
        "Diagnostic endpoint exposed",
        "Disable diagnostic endpoints in production or restrict them to administrators.",
    ),
    (
        re.compile(r"(^|/)(swagger\.json|openapi\.(json|yaml)|graphql|api-docs|api/docs)"),
        Severity.MEDIUM,
        "API documentation exposed",
        "Restrict API documentation to trusted networks or disable it in production.",
    ),
    (
        re.compile(r"(^|/)(admin|manage(ment)?|console|dashboard)(/|$)"),
        Severity.MEDIUM,
        "Administrative interface exposed",
        "Require strong authentication and network restrictions for administrative interfaces.",
    ),
    (
        re.compile(r"(^|/)(login|signin|sso)(/|$)"),
        Severity.LOW,
        "Login page exposed",
        "Ensure the login page requires strong authentication and rate limiting.",
    ),
]


@dataclass
class DiscoveryResult:
    """Findings, errors, and counts from one discovery pass."""

    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def classify_path(path: str) -> tuple[Severity, str, str]:
    """Return severity, title, and remediation for a discovered path."""
    for pattern, severity, title, remediation in _RULES:
        if pattern.search(path):
            return severity, title, remediation
    return (
        Severity.MEDIUM,
        "Sensitive file exposed",
        "Remove the file from the web root or restrict access.",
    )


async def run_discovery(
    http: Fetcher,
    base_url: str,
    paths: Sequence[str],
    *,
    concurrency: int,
    show_progress: bool = True,
) -> DiscoveryResult:
    """Request each path concurrently and report reachable sensitive resources."""
    findings: list[Finding] = []
    errors: list[ScanError] = []
    counts = {
        "scanned": 0,
        "accessible": 0,
        "protected": 0,
        "redirected": 0,
        "failed": 0,
        "truncated": False,
    }
    protected_samples: list[str] = []
    redirect_samples: list[str] = []
    semaphore = asyncio.Semaphore(concurrency)

    progress = Progress(
        TextColumn("[bold]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        transient=True,
    )
    task = progress.add_task("Discovery", total=len(paths)) if show_progress else None
    if show_progress:
        progress.start()

    async def check(path: str) -> None:
        url = urljoin(base_url, path.lstrip("/"))
        async with semaphore:
            result = await http.fetch(url, max_bytes=65536)
            counts["scanned"] += 1
            if result.error:
                counts["failed"] += 1
                return
            status = result.status
            if 200 <= status < 300:
                counts["accessible"] += 1
                if task is not None:
                    progress.advance(task)
                severity, title, remediation = classify_path(path)
                if len(findings) < MAX_FINDINGS:
                    content_type = result.headers.get("content-type", "-")
                    findings.append(
                        make_finding(
                            module="recon",
                            kind="sensitive_path",
                            title=f"{title}: {path}",
                            severity=severity,
                            detail=(
                                f"GET {url} returned HTTP {status} with content type "
                                f"{content_type}. The path appears in the sensitive-path wordlist."
                            ),
                            evidence={
                                "path": path,
                                "status": status,
                                "content_type": content_type,
                                "bytes": result.bytes_read,
                            },
                            location=Location(url=url),
                            remediation=remediation,
                            target=url,
                        )
                    )
                else:
                    counts["truncated"] = True
            elif status in (401, 403, 407):
                counts["protected"] += 1
                if len(protected_samples) < MAX_SAMPLES:
                    protected_samples.append(path)
            elif 300 <= status < 400:
                counts["redirected"] += 1
                if len(redirect_samples) < MAX_SAMPLES:
                    redirect_samples.append(path)

    try:
        await asyncio.gather(*(check(path) for path in paths))
    finally:
        if show_progress:
            progress.stop()

    if counts["protected"]:
        findings.append(
            make_finding(
                module="recon",
                kind="protected_paths",
                title="Protected sensitive paths discovered",
                severity=Severity.INFO,
                detail=(
                    f"{counts['protected']} sensitive path(s) returned 401, 403, or 407, "
                    "indicating they exist but require authentication or authorization."
                ),
                evidence={"count": counts["protected"], "paths": protected_samples},
                location=Location(url=base_url),
                remediation=(
                    "Confirm authentication and authorization are enforced and that "
                    "directory listing is disabled."
                ),
                target=base_url,
            )
        )
    if counts["redirected"]:
        findings.append(
            make_finding(
                module="recon",
                kind="redirects",
                title="Sensitive paths redirect",
                severity=Severity.INFO,
                detail=(
                    f"{counts['redirected']} sensitive path(s) returned a redirect; "
                    "follow them manually to confirm their destination."
                ),
                evidence={"count": counts["redirected"], "paths": redirect_samples},
                location=Location(url=base_url),
                remediation=(
                    "Verify redirect targets do not expose credentials or internal resources."
                ),
                target=base_url,
            )
        )
    if counts["failed"]:
        errors.append(
            ScanError(
                module="recon",
                kind="discovery_requests_failed",
                message=f"{counts['failed']} path request(s) failed",
                target=base_url,
            )
        )

    findings.sort(key=lambda item: (-item.severity.rank, item.title.lower(), item.id))
    metadata = {
        "wordlist_entries": len(paths),
        "scanned": counts["scanned"],
        "accessible": counts["accessible"],
        "protected": counts["protected"],
        "redirected": counts["redirected"],
        "failed": counts["failed"],
        "findings_reported": len(findings),
        "findings_truncated": counts["truncated"],
    }
    return DiscoveryResult(findings=findings, errors=errors, metadata=metadata)
