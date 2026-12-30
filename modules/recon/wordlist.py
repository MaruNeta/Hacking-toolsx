"""Wordlist loading, including the packaged starter wordlist."""

from __future__ import annotations

import importlib.resources
from pathlib import Path

WORDLIST_FILENAME = "sensitive_paths.txt"


def _default_text() -> str:
    resource = importlib.resources.files("wordlists").joinpath(WORDLIST_FILENAME)
    return resource.read_text(encoding="utf-8")


def load_wordlist(path: Path | None = None) -> list[str]:
    """Load unique, normalized paths, skipping comments and blank lines."""
    text = Path(path).read_text(encoding="utf-8") if path is not None else _default_text()
    entries: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if not line.startswith("/"):
            line = f"/{line}"
        line = line.split("?", 1)[0]
        if line:
            entries.add(line)
    return sorted(entries)
