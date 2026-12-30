"""Module 4: local AppSec educational lab (insecure and secure modes)."""

from __future__ import annotations

from lab.app import create_app, run_lab
from lab.security import validate_bind_target

__all__ = ["create_app", "run_lab", "validate_bind_target"]
