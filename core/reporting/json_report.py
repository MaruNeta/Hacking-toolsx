"""JSON report serialization."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.models import ScanResult

from ..redact import redact_payload


def build_payload(result: ScanResult) -> dict[str, Any]:
    """Build a redacted, JSON-serializable report payload."""
    payload = result.to_dict()
    payload["findings"] = redact_payload(payload["findings"])
    payload["errors"] = redact_payload(payload["errors"])
    payload["metadata"] = redact_payload(payload["metadata"])
    return payload


def write_json(result: ScanResult, path: Path) -> Path:
    """Write a redacted JSON report and return its path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(build_payload(result), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path
