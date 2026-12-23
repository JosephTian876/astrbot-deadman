"""Pluggable archive adapters (AstrBot, generic folder, and community extensions).

Importing this package eagerly registers both built-in adapters (``"astrbot"``
and ``"folder"``) into the default ``AdapterRegistry`` without circular imports.
"""

from astrbot_deadman.adapters.astrbot import AstrBotAdapter
from astrbot_deadman.adapters.base import (
    DEFAULT_ADAPTER_REGISTRY,
    AdapterFactory,
    AdapterRegistry,
    DiskSpaceError,
    SecurityPathError,
    get_adapter,
    list_adapters,
    register_adapter,
    unregister_adapter,
)
from astrbot_deadman.adapters.folder import FolderAdapter

# Ensure both built-in adapters are registered even if a test previously unregistered them.
if not DEFAULT_ADAPTER_REGISTRY.has_adapter("astrbot"):
    register_adapter("astrbot", AstrBotAdapter)
if not DEFAULT_ADAPTER_REGISTRY.has_adapter("folder"):
    register_adapter("folder", FolderAdapter)

__all__ = [
    "AdapterFactory",
    "AdapterRegistry",
    "AstrBotAdapter",
    "DEFAULT_ADAPTER_REGISTRY",
    "DiskSpaceError",
    "FolderAdapter",
    "SecurityPathError",
    "get_adapter",
    "list_adapters",
    "register_adapter",
    "unregister_adapter",
]
