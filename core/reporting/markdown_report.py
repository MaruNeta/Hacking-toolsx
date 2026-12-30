"""Markdown report rendering."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.models import ScanResult

from ..redact import redact_payload

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _location(location: dict[str, Any] | None) -> str:
    if not location:
        return "-"
    parts = [location.get("url"), location.get("path")]
    return " - ".join(str(part) for part in parts if part) or "-"


def render_markdown(result: ScanResult) -> str:
    """Render a redacted Markdown report for a scan result."""
    payload = result.to_dict()
    findings = redact_payload(payload["findings"])
    errors = redact_payload(payload["errors"])
    counts = payload["summary"]

    lines = [
        f"# SecOps-Toolkit report: {result.module}",
        "",
        f"- **Target:** `{result.target}`",
        f"- **Started:** {payload['started_at']}",
        f"- **Finished:** {payload['finished_at']}",
        f"- **Duration:** {payload['duration_s']} s",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    for severity in _SEVERITY_ORDER:
        lines.append(f"| {severity.title()} | {counts[severity]} |")
    lines.extend([f"| **Total** | **{counts['total']}** |", ""])

    if findings:
        lines.extend(["## Findings", ""])
        for finding in findings:
            lines.extend(
                [
                    f"### [{str(finding['severity']).upper()}] {finding['title']}",
                    "",
                    f"- **ID:** `{finding['id']}`",
                    f"- **Kind:** `{finding['kind']}`",
                    f"- **Location:** {_location(finding.get('location'))}",
                    f"- **Detail:** {finding['detail']}",
                ]
            )
            if finding.get("remediation"):
                lines.append(f"- **Remediation:** {finding['remediation']}")
            evidence = finding.get("evidence") or {}
            lines.append(
                "- **Evidence:** `" + json.dumps(evidence, ensure_ascii=False, sort_keys=True) + "`"
            )
            lines.append("")
    else:
        lines.extend(["## Findings", "", "_No findings._", ""])

    lines.extend(["## Errors", ""])
    if errors:
        lines.extend(["| Kind | Target | Message |", "| --- | --- | --- |"])
        for error in errors:
            message = str(error.get("message", "")).replace("|", "\\|")
            target = str(error.get("target") or "-").replace("|", "\\|")
            lines.append(f"| `{error.get('kind')}` | {target} | {message} |")
    else:
        lines.append("_No errors._")
    lines.append("")

    lines.extend(
        [
            "## Metadata",
            "",
            "```json",
            json.dumps(payload["metadata"], indent=2, default=str, ensure_ascii=False),
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def write_markdown(result: ScanResult, path: Path) -> Path:
    """Write a Markdown report and return its path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(result), encoding="utf-8")
    return path
