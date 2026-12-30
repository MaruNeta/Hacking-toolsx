"""Typer command line interface for SecOps-Toolkit."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import typer
from rich.console import Console

import modules.defend  # noqa: F401  (registers the defend module on import)
import modules.osint  # noqa: F401  (registers the osint module on import)
import modules.recon  # noqa: F401  (registers the recon module on import)
from core.config import Settings
from core.context import ScanContext
from core.disclaimer import print_disclaimer
from core.exit_codes import FINDINGS, OK, OPERATIONAL, USAGE
from core.http import AsyncHTTPClient
from core.logging import setup_logging
from core.models import TOOL_NAME, TOOL_VERSION, ScanResult, Severity
from core.registry import get_module, list_modules
from core.reporting import write_reports

app = typer.Typer(add_completion=False, no_args_is_help=True, rich_markup_mode="rich")
console = Console()
error_console = Console(stderr=True)
USER_AGENT = "SecOps-Toolkit/0.5 (authorized security auditing)"


@app.callback(invoke_without_command=True)
def main(
    show_version: bool = typer.Option(False, "--version", help="Show the version and exit."),
    list_modules_flag: bool = typer.Option(
        False, "--list-modules", help="List registered modules and exit."
    ),
) -> None:
    """Run authorized security audits from one CLI."""
    if show_version:
        console.print(f"{TOOL_NAME} {TOOL_VERSION}")
        raise typer.Exit(code=OK)
    if list_modules_flag:
        modules = dict(list_modules())
        modules.setdefault("lab", "Local AppSec educational lab (insecure/secure, loopback-only)")
        for name, description in modules.items():
            console.print(f"[bold]{name}[/] - {description}")
        raise typer.Exit(code=OK)


@app.command()
def recon(
    target: str = typer.Argument(..., help="Domain or URL to audit."),
    threads: int = typer.Option(10, "--threads", min=1, max=50, help="Concurrent requests."),
    timeout: float = typer.Option(
        10.0, "--timeout", min=0.1, help="Per-request timeout in seconds."
    ),
    rate_limit: float = typer.Option(
        0.0,
        "--rate-limit",
        min=0.0,
        help="Requests per second per host (0 disables pacing).",
    ),
    max_subdomains: int = typer.Option(
        200, "--max-subdomains", min=1, help="Maximum subdomains to keep."
    ),
    wordlist: Path | None = typer.Option(
        None, "--wordlist", help="Custom sensitive-path wordlist."
    ),
    skip_ct: bool = typer.Option(False, "--skip-ct", help="Skip certificate-transparency lookups."),
    output: Path = typer.Option(Path("reports"), "--output", help="Directory for reports."),
    report_format: str = typer.Option(
        "both", "--format", help="Output formats: json, md, or both."
    ),
    fail_on: str = typer.Option(
        "medium", "--fail-on", help="Severity threshold that triggers exit code 1."
    ),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Enable debug logging."),
) -> None:
    """Run passive reconnaissance, discovery, and header checks against one target."""
    try:
        settings = Settings(
            threads=threads,
            timeout=timeout,
            rate_limit=rate_limit,
            output_dir=output,
            report_format=report_format,
            fail_on=Severity(fail_on.lower()),
            verbose=verbose,
        )
    except ValueError as exc:
        error_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=USAGE) from exc

    print_disclaimer(TOOL_VERSION)
    logger = setup_logging(verbose)
    options = {
        "max_subdomains": max_subdomains,
        "wordlist": wordlist,
        "skip_ct": skip_ct,
        "progress": not verbose,
    }
    module = get_module("recon")

    async def run_scan() -> ScanResult:
        async with AsyncHTTPClient(
            concurrency=settings.threads,
            timeout=settings.timeout,
            rate_limit=settings.rate_limit,
            user_agent=USER_AGENT,
        ) as http:
            ctx = ScanContext(
                target=target,
                settings=settings,
                options=options,
                http=http,
                logger=logger,
                started_at=datetime.now(UTC),
            )
            return await module.run(ctx)

    try:
        result = asyncio.run(run_scan())
    except ValueError as exc:
        error_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=USAGE) from exc
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        error_console.print(f"[red]scan failed:[/] {exc}")
        raise typer.Exit(code=OPERATIONAL) from exc

    try:
        paths = write_reports(result, settings.output_dir, settings.report_format, module="recon")
    except OSError as exc:
        error_console.print(f"[red]could not write reports:[/] {exc}")
        raise typer.Exit(code=OPERATIONAL) from exc

    counts = result.counts()
    console.print()
    console.print(f"[bold]target[/] {result.target}")
    console.print(f"[bold]duration[/] {result.duration_s:.2f}s")
    console.print(
        f"[bold]findings[/] {counts['total']} "
        f"(critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']}, info={counts['info']})"
    )
    if result.errors:
        console.print(f"[yellow]errors[/] {len(result.errors)}")
    if result.findings:
        highest = max(result.findings, key=lambda item: item.severity.rank)
        console.print(f"[bold]highest[/] {highest.severity.value}: {highest.title}")
    for path in paths:
        console.print(f"[dim]wrote[/] {path}")

    if result.errors and not result.findings:
        raise typer.Exit(code=OPERATIONAL)
    if result.has_blocking(settings.fail_on):
        raise typer.Exit(code=FINDINGS)
    raise typer.Exit(code=OK)


def _settings_from_options(
    output: Path,
    report_format: str,
    fail_on: str,
    verbose: bool,
) -> Settings:
    """Build validated settings for the local-file modules."""
    try:
        return Settings(
            threads=10,
            timeout=10.0,
            output_dir=output,
            report_format=report_format,
            fail_on=Severity(fail_on.lower()),
            verbose=verbose,
        )
    except ValueError as exc:
        error_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=USAGE) from exc


def _print_summary(result: ScanResult, paths: list[Path]) -> None:
    """Print a compact result summary and the written report paths."""
    counts = result.counts()
    console.print()
    console.print(f"[bold]target[/] {result.target}")
    console.print(f"[bold]duration[/] {result.duration_s:.2f}s")
    console.print(
        f"[bold]findings[/] {counts['total']} "
        f"(critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']}, info={counts['info']})"
    )
    if result.errors:
        console.print(f"[yellow]errors[/] {len(result.errors)}")
    if result.findings:
        highest = max(result.findings, key=lambda item: item.severity.rank)
        console.print(f"[bold]highest[/] {highest.severity.value}: {highest.title}")
    for path in paths:
        console.print(f"[dim]wrote[/] {path}")


def _execute_sync(
    module_name: str,
    target: str,
    settings: Settings,
    options: dict[str, Any],
) -> None:
    """Run a local module, write reports, and map the exit code."""
    print_disclaimer(TOOL_VERSION)
    logger = setup_logging(settings.verbose)
    module = get_module(module_name)
    try:
        result = asyncio.run(
            module.run(
                ScanContext(
                    target=target,
                    settings=settings,
                    options=options,
                    logger=logger,
                    started_at=datetime.now(UTC),
                )
            )
        )
    except ValueError as exc:
        error_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=USAGE) from exc
    except Exception as exc:
        error_console.print(f"[red]scan failed:[/] {exc}")
        raise typer.Exit(code=OPERATIONAL) from exc

    try:
        paths = write_reports(
            result, settings.output_dir, settings.report_format, module=module_name
        )
    except OSError as exc:
        error_console.print(f"[red]could not write reports:[/] {exc}")
        raise typer.Exit(code=OPERATIONAL) from exc

    _print_summary(result, paths)

    if result.errors and not result.findings:
        raise typer.Exit(code=OPERATIONAL)
    if result.module == "defend" and any(
        finding.kind == "integrity_change" for finding in result.findings
    ):
        raise typer.Exit(code=FINDINGS)
    if result.has_blocking(settings.fail_on):
        raise typer.Exit(code=FINDINGS)
    raise typer.Exit(code=OK)


osint_app = typer.Typer(
    name="osint",
    help="Secret scanning and image/PDF/Office metadata extraction.",
    no_args_is_help=True,
)
fim_app = typer.Typer(
    name="fim",
    help="Create and compare SHA-256 baselines.",
    no_args_is_help=True,
)
defend_app = typer.Typer(
    name="defend",
    help="Log analysis and file integrity monitoring.",
    no_args_is_help=True,
)


@osint_app.command("scan")
def osint_scan(
    path: str = typer.Argument(..., help="File or directory to scan."),
    max_file_size_mb: float = typer.Option(
        5.0, "--max-file-size", min=0.1, help="Maximum file size in MiB."
    ),
    max_files: int = typer.Option(5000, "--max-files", min=1, help="Maximum files to scan."),
    include_hidden: bool = typer.Option(
        False,
        "--include-hidden",
        help="Include hidden files and directories (except .git).",
    ),
    output: Path = typer.Option(Path("reports"), "--output", help="Directory for reports."),
    report_format: str = typer.Option(
        "both", "--format", help="Output formats: json, md, or both."
    ),
    fail_on: str = typer.Option("medium", "--fail-on", help="Severity threshold for exit 1."),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Enable debug logging."),
) -> None:
    """Scan a file or directory for exposed secrets."""
    _execute_sync(
        "osint",
        path,
        _settings_from_options(output, report_format, fail_on, verbose),
        {
            "action": "scan",
            "max_file_size_mb": max_file_size_mb,
            "max_files": max_files,
            "include_hidden": include_hidden,
        },
    )


@osint_app.command("exif")
def osint_exif(
    path: str = typer.Argument(..., help="Image, PDF, or Office document."),
    output: Path = typer.Option(Path("reports"), "--output", help="Directory for reports."),
    report_format: str = typer.Option(
        "both", "--format", help="Output formats: json, md, or both."
    ),
    fail_on: str = typer.Option("medium", "--fail-on", help="Severity threshold for exit 1."),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Enable debug logging."),
) -> None:
    """Extract privacy-relevant metadata from one file."""
    _execute_sync(
        "osint",
        path,
        _settings_from_options(output, report_format, fail_on, verbose),
        {"action": "exif"},
    )


@defend_app.command("logs")
def defend_logs(
    path: str = typer.Argument(..., help="Web server or SSH authentication log file."),
    window_minutes: int = typer.Option(15, "--window-minutes", min=1, help="Failure window."),
    failure_threshold: int = typer.Option(
        20, "--failure-threshold", min=1, help="Failures per window that count as brute force."
    ),
    request_threshold: int = typer.Option(
        200, "--request-threshold", min=1, help="Request volume that counts as a spike."
    ),
    path_threshold: int = typer.Option(
        100, "--path-threshold", min=1, help="Distinct paths that count as a scan spike."
    ),
    output: Path = typer.Option(Path("reports"), "--output", help="Directory for reports."),
    report_format: str = typer.Option(
        "both", "--format", help="Output formats: json, md, or both."
    ),
    fail_on: str = typer.Option("medium", "--fail-on", help="Severity threshold for exit 1."),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Enable debug logging."),
) -> None:
    """Analyze web or SSH logs for attacks and spikes."""
    _execute_sync(
        "defend",
        path,
        _settings_from_options(output, report_format, fail_on, verbose),
        {
            "action": "logs",
            "window_minutes": window_minutes,
            "failure_threshold": failure_threshold,
            "request_threshold": request_threshold,
            "path_threshold": path_threshold,
        },
    )


@fim_app.command("baseline")
def fim_baseline(
    directory: str = typer.Argument(..., help="Directory to fingerprint."),
    baseline: Path = typer.Option(..., "--baseline", help="Output baseline JSON path."),
    exclude: list[str] | None = typer.Option(
        None,
        "--exclude",
        help="Exclusion glob (repeatable).",
    ),
    output: Path = typer.Option(Path("reports"), "--output", help="Directory for reports."),
    report_format: str = typer.Option(
        "both", "--format", help="Output formats: json, md, or both."
    ),
    fail_on: str = typer.Option("medium", "--fail-on", help="Severity threshold for exit 1."),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Enable debug logging."),
) -> None:
    """Create a SHA-256 baseline for a directory."""
    _execute_sync(
        "defend",
        directory,
        _settings_from_options(output, report_format, fail_on, verbose),
        {
            "action": "fim_baseline",
            "baseline": baseline,
            "exclude": list(exclude or []),
        },
    )


@fim_app.command("check")
def fim_check(
    directory: str = typer.Argument(..., help="Directory to verify."),
    baseline: Path = typer.Option(..., "--baseline", help="Baseline JSON path."),
    exclude: list[str] | None = typer.Option(
        None,
        "--exclude",
        help="Exclusion glob (repeatable).",
    ),
    output: Path = typer.Option(Path("reports"), "--output", help="Directory for reports."),
    report_format: str = typer.Option(
        "both", "--format", help="Output formats: json, md, or both."
    ),
    fail_on: str = typer.Option("medium", "--fail-on", help="Severity threshold for exit 1."),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Enable debug logging."),
) -> None:
    """Compare a directory against a SHA-256 baseline."""
    _execute_sync(
        "defend",
        directory,
        _settings_from_options(output, report_format, fail_on, verbose),
        {
            "action": "fim_check",
            "baseline": baseline,
            "exclude": list(exclude or []),
        },
    )


lab_app = typer.Typer(
    name="lab",
    help="Local AppSec educational lab (insecure/secure).",
    no_args_is_help=True,
)


@lab_app.command("run")
def lab_run(
    mode: str = typer.Option("insecure", "--mode", help="insecure (default) or secure."),
    secure: bool = typer.Option(False, "--secure", help="Use hardened handlers."),
    insecure: bool = typer.Option(
        False, "--insecure", help="Use deliberately vulnerable handlers."
    ),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (loopback by default)."),
    port: int = typer.Option(8000, "--port", min=1, max=65535, help="Port to listen on."),
    allow_nonlocal: bool = typer.Option(
        False,
        "--allow-nonlocal",
        help="Allow binding a non-loopback address (explicit override).",
    ),
) -> None:
    """Run the lab locally; 127.0.0.1 by default."""
    if secure and insecure:
        error_console.print("[red]error:[/] use only one of --secure/--insecure")
        raise typer.Exit(code=USAGE)
    if secure:
        mode = "secure"
    elif insecure:
        mode = "insecure"
    if mode not in {"insecure", "secure"}:
        error_console.print(f"[red]error:[/] unknown mode {mode!r}")
        raise typer.Exit(code=USAGE)

    print_disclaimer(TOOL_VERSION)
    console.print(f"[bold]lab[/] {mode} on http://{host}:{port}")
    try:
        from lab.app import run_lab
    except ImportError as exc:
        error_console.print(
            f"[red]error:[/] lab dependencies are missing: {exc}\n"
            "Install them with: python -m pip install -e '.[lab]'"
        )
        raise typer.Exit(code=OPERATIONAL) from exc

    try:
        run_lab(mode=mode, host=host, port=port, allow_nonlocal=allow_nonlocal)
    except ImportError as exc:
        error_console.print(
            f"[red]error:[/] lab dependencies are missing: {exc}\n"
            "Install them with: python -m pip install -e '.[lab]'"
        )
        raise typer.Exit(code=OPERATIONAL) from exc
    except ValueError as exc:
        error_console.print(f"[red]error:[/] {exc}")
        raise typer.Exit(code=USAGE) from exc
    except Exception as exc:
        error_console.print(f"[red]lab failed:[/] {exc}")
        raise typer.Exit(code=OPERATIONAL) from exc


defend_app.add_typer(fim_app, name="fim")
app.add_typer(osint_app, name="osint")
app.add_typer(defend_app, name="defend")
app.add_typer(lab_app, name="lab")


if __name__ == "__main__":  # pragma: no cover
    app()
