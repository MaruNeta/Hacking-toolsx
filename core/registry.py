"""Registry for audit modules."""

from __future__ import annotations

from typing import Protocol

from .context import ScanContext
from .models import ScanResult


class ModuleProtocol(Protocol):
    """Contract implemented by every audit module."""

    name: str
    description: str

    async def run(self, ctx: ScanContext) -> ScanResult: ...


_REGISTRY: dict[str, ModuleProtocol] = {}


def register(module: ModuleProtocol) -> ModuleProtocol:
    """Register a module class or instance and return the instance."""
    instance = module() if isinstance(module, type) else module
    _REGISTRY[instance.name] = instance
    return instance


def get_module(name: str) -> ModuleProtocol:
    """Return a registered module or raise KeyError."""
    try:
        return _REGISTRY[name]
    except KeyError as exc:
        raise KeyError(f"Unknown module: {name}") from exc


def list_modules() -> dict[str, str]:
    """Return module names and descriptions in registration order."""
    return {name: module.description for name, module in _REGISTRY.items()}
