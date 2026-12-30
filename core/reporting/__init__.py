"""Report writers shared by all modules."""

from __future__ import annotations

import re
from datetime import UTC
from pathlib import Path

from core.models import ScanResult

from .json_report import write_json
from .markdown_report import write_markdown

_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


def _slug(value: str) -> str:
    slug = _UNSAFE_CHARS.sub("-", value.strip().lower()).strip("-")
    return slug[:60] or "target"


def _stamp(moment) -> str:
    return moment.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def write_reports(
    result: ScanResult,
    output_dir: Path,
    fmt: str,
    *,
    module: str | None = None,
) -> list[Path]:
    """Write JSON and/or Markdown reports and return the paths written."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{module or result.module}-{_slug(result.target)}-{_stamp(result.started_at)}"
    paths: list[Path] = []
    if fmt in ("json", "both"):
        paths.append(write_json(result, output_dir / f"{stem}.json"))
    if fmt in ("md", "both"):
        paths.append(write_markdown(result, output_dir / f"{stem}.md"))
    return paths
