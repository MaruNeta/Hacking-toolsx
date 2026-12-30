"""Per-run context passed to every module."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from .config import Settings
from .http import AsyncHTTPClient


@dataclass
class ScanContext:
    """Dependencies and options available to one module invocation."""

    target: str
    settings: Settings
    options: dict[str, Any] = field(default_factory=dict)
    http: AsyncHTTPClient | None = None
    logger: logging.Logger = field(default_factory=lambda: logging.getLogger("secops"))
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
