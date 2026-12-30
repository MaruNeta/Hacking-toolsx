"""Startup disclaimer shown on every CLI invocation."""

from __future__ import annotations

from rich.console import Console

DISCLAIMER = (
    "SecOps-Toolkit is for authorized security auditing, defensive operations, and "
    "education only.\n"
    "Only scan systems you own or have explicit written permission to test.\n"
    "The suite is non-destructive: it does not perform exploitation or credential cracking."
)


def print_disclaimer(version: str) -> None:
    """Print the legal/use notice to stderr so stdout stays clean."""
    Console(stderr=True).print(f"[bold cyan]SecOps-Toolkit {version}[/]")
    Console(stderr=True).print(DISCLAIMER)
    Console(stderr=True).print("")
