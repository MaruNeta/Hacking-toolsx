"""Module 1: reconnaissance, discovery, and header analysis."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.context import ScanContext
from core.models import TOOL_NAME, TOOL_VERSION, ScanError, ScanResult
from core.registry import register

from .ct import collect_subdomains
from .discovery import run_discovery
from .headers import analyze_headers
from .target import parse_target
from .wordlist import load_wordlist


@register
class ReconModule:
    """Run passive reconnaissance against one target."""

    name = "recon"
    description = (
        "Passive subdomain enumeration, sensitive-path discovery, and security-header analysis."
    )

    async def run(self, ctx: ScanContext) -> ScanResult:
        """Execute the recon workflow and return a normalized result."""
        started = ctx.started_at
        findings = []
        errors: list[ScanError] = []
        metadata: dict[str, Any] = {
            "threads": ctx.settings.threads,
            "timeout_s": ctx.settings.timeout,
            "rate_limit_rps": ctx.settings.rate_limit,
        }

        target = parse_target(ctx.target)
        metadata["host"] = target.host

        if ctx.options.get("skip_ct"):
            metadata["ct"] = "skipped"
        else:
            limit = int(ctx.options.get("max_subdomains", 200))
            domains, ct_errors = await collect_subdomains(ctx.http, target.host, limit)
            errors.extend(ct_errors)
            metadata["ct"] = {
                "unique_names": len(domains),
                "limit": limit,
                "truncated": len(domains) >= limit,
            }
            ctx.logger.debug("certificate transparency yielded %d names", len(domains))

        header_result = await ctx.http.fetch(target.base_url, max_bytes=65536)
        if header_result.error:
            errors.append(
                ScanError(
                    module="recon",
                    kind="base_request_failed",
                    message=header_result.error,
                    target=target.host,
                )
            )
        else:
            findings.extend(
                analyze_headers(header_result.headers, header_result.final_url or target.base_url)
            )

        wordlist_path = Path(ctx.options["wordlist"]) if ctx.options.get("wordlist") else None
        try:
            paths = load_wordlist(wordlist_path)
        except FileNotFoundError as exc:
            raise ValueError(f"Wordlist not found: {wordlist_path}") from exc

        discovery = await run_discovery(
            ctx.http,
            target.base_url,
            paths,
            concurrency=ctx.settings.threads,
            show_progress=bool(ctx.options.get("progress", True)),
        )
        findings.extend(discovery.findings)
        errors.extend(discovery.errors)
        metadata["discovery"] = discovery.metadata

        findings.sort(key=lambda item: (-item.severity.rank, item.title.lower(), item.id))
        finished = datetime.now(UTC)
        return ScanResult(
            module="recon",
            tool=TOOL_NAME,
            tool_version=TOOL_VERSION,
            target=ctx.target,
            started_at=started,
            finished_at=finished,
            findings=findings,
            errors=errors,
            metadata=metadata,
        )
