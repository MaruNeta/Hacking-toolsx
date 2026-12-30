"""Module 3: defensive log analysis and file integrity monitoring."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.context import ScanContext
from core.models import TOOL_NAME, TOOL_VERSION, ScanResult
from core.registry import register

from .fim import CompareResult, compare_baseline, create_baseline, load_baseline, write_baseline
from .logs import LogOutcome, analyze_log_file


def _result(
    ctx: ScanContext,
    findings: list[Any],
    errors: list[Any],
    metadata: dict[str, Any],
) -> ScanResult:
    """Build a normalized ScanResult for the defend module."""
    return ScanResult(
        module="defend",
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
class DefendModule:
    """Analyze auth/web logs and monitor directory integrity."""

    name = "defend"
    description = "Log analysis for brute force, traversal, and spikes, plus SHA-256 FIM."

    async def run(self, ctx: ScanContext) -> ScanResult:
        """Dispatch to log analysis or a baseline create/compare action."""
        action = ctx.options.get("action")
        if action == "logs":
            outcome = await asyncio.to_thread(_run_logs, ctx)
            return _result(ctx, outcome.findings, outcome.errors, outcome.metadata)
        if action == "fim_baseline":
            payload, errors = await asyncio.to_thread(_run_baseline_create, ctx)
            metadata = {
                "root": payload["root"],
                "baseline": str(ctx.options["baseline"]),
                "created_at": payload["created_at"],
                "files": len(payload["files"]),
                "read_errors": len(errors),
            }
            return _result(ctx, [], errors, metadata)
        if action == "fim_check":
            outcome = await asyncio.to_thread(_run_baseline_check, ctx)
            return _result(
                ctx,
                outcome.findings,
                outcome.errors,
                outcome.metadata,
            )
        raise ValueError(f"Unknown defend action: {action!r}")


def _run_logs(ctx: ScanContext) -> LogOutcome:
    return analyze_log_file(
        Path(ctx.target),
        window_minutes=int(ctx.options.get("window_minutes", 15)),
        failure_threshold=int(ctx.options.get("failure_threshold", 20)),
        request_threshold=int(ctx.options.get("request_threshold", 200)),
        path_threshold=int(ctx.options.get("path_threshold", 100)),
    )


def _run_baseline_create(ctx: ScanContext) -> tuple[dict[str, Any], list[Any]]:
    payload, errors = create_baseline(
        Path(ctx.target),
        list(ctx.options.get("exclude") or ()),
    )
    write_baseline(Path(ctx.options["baseline"]), payload)
    return payload, errors


def _run_baseline_check(ctx: ScanContext) -> CompareResult:
    payload = load_baseline(Path(ctx.options["baseline"]))
    return compare_baseline(
        Path(ctx.target),
        payload,
        list(ctx.options.get("exclude") or ()),
    )
