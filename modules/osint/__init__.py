"""Module 2: OSINT, secret scanning, and metadata extraction."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.context import ScanContext
from core.models import TOOL_NAME, TOOL_VERSION, ScanResult
from core.registry import register

from .metadata import extract_metadata
from .scanner import scan_path


def _result(
    ctx: ScanContext,
    findings: list[Any],
    errors: list[Any],
    metadata: dict[str, Any],
) -> ScanResult:
    """Build a normalized ScanResult for the OSINT module."""
    return ScanResult(
        module="osint",
        tool=TOOL_NAME,
        tool_version=TOOL_VERSION,
        target=ctx.target,
        started_at=ctx.started_at,
        finished_at=datetime.now(UTC),
        findings=list(findings),
        errors=list(errors),
        metadata=metadata,
    )


@register
class OsintModule:
    """Scan local files for secrets and extract document metadata."""

    name = "osint"
    description = "Regex secret scanning and image/PDF/Office metadata extraction."

    async def run(self, ctx: ScanContext) -> ScanResult:
        """Dispatch to a secret scan or a metadata extraction."""
        action = ctx.options.get("action", "scan")
        if action == "exif":
            findings, errors, metadata = await asyncio.to_thread(_run_exif, ctx)
        else:
            findings, errors, metadata = await asyncio.to_thread(_run_scan, ctx)
        return _result(ctx, findings, errors, metadata)


def _run_scan(ctx: ScanContext) -> tuple[list, list, dict[str, Any]]:
    """Scan a file or directory with the configured limits."""
    max_file_size = int(float(ctx.options.get("max_file_size_mb", 5)) * 1024 * 1024)
    max_files = int(ctx.options.get("max_files", 5000))
    include_hidden = bool(ctx.options.get("include_hidden", False))
    outcome = scan_path(
        Path(ctx.target),
        max_file_size=max_file_size,
        max_files=max_files,
        include_hidden=include_hidden,
    )
    metadata = {"root": str(Path(ctx.target)), **outcome.metadata}
    return outcome.findings, outcome.errors, metadata


def _run_exif(ctx: ScanContext) -> tuple[list, list, dict[str, Any]]:
    """Extract metadata from one file."""
    outcome = extract_metadata(Path(ctx.target))
    metadata = {"target": str(Path(ctx.target)), **outcome.metadata}
    return outcome.findings, outcome.errors, metadata
