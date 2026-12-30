"""Rich logging setup for the SecOps-Toolkit CLI."""

from __future__ import annotations

import logging

from rich.logging import RichHandler


def setup_logging(verbose: bool) -> logging.Logger:
    """Configure root logging once and return the SecOps logger."""
    handler = RichHandler(show_path=False, rich_tracebacks=True)
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        handlers=[handler],
        force=True,
    )
    logger = logging.getLogger("secops")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    return logger
