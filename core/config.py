"""Resolved runtime settings shared by all modules."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .models import Severity

VALID_FORMATS = ("json", "md", "both")


@dataclass
class Settings:
    """Common CLI settings, validated once before a scan starts."""

    threads: int = 10
    timeout: float = 10.0
    rate_limit: float = 0.0
    output_dir: Path = Path("reports")
    report_format: str = "both"
    fail_on: Severity = Severity.MEDIUM
    verbose: bool = False

    def __post_init__(self) -> None:
        if not 1 <= self.threads <= 50:
            raise ValueError("--threads must be between 1 and 50")
        if self.timeout <= 0:
            raise ValueError("--timeout must be positive")
        if self.rate_limit < 0:
            raise ValueError("--rate-limit cannot be negative")
        if self.report_format not in VALID_FORMATS:
            raise ValueError("--format must be one of: json, md, both")
        if not isinstance(self.fail_on, Severity):
            self.fail_on = Severity(self.fail_on.lower())
        self.output_dir = Path(self.output_dir)
