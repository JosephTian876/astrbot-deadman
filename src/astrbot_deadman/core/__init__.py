"""Core engine contracts, data models, providers, and central state machine controller.

Submodules beyond ``interfaces`` and ``models`` are lazily loaded via PEP 562
``__getattr__`` so importing lightweight modules (such as ``core.secret_store``)
never triggers optional platform-specific imports (e.g. ``ctypes``).
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any, Dict, List, Tuple

from astrbot_deadman.core import interfaces, models

if TYPE_CHECKING:
    from astrbot_deadman.core import (
        activity,
        config,
        controller,
        github_sync,
        notifier,
        popup,
        runtime,
        scheduler,
        secret_store,
        state,
    )
    from astrbot_deadman.core.config import DeadmanConfig, load_config, save_config
    from astrbot_deadman.core.controller import (
        UNLOCK_CONFIRM_PHRASE,
        AdapterNotFoundError,
        BackupSyncResult,
        ControllerError,
        ControlResult,
        DaemonSummary,
        DeadmanController,
        TickResult,
        TriggerLockedError,
        list_registered_adapters,
        register_adapter,
        resolve_adapter,
        unregister_adapter,
    )
    from astrbot_deadman.core.state import StateStore

_LAZY_SUBMODULES: frozenset[str] = frozenset(
    {
        "activity",
        "config",
        "controller",
        "github_sync",
        "notifier",
        "popup",
        "runtime",
        "scheduler",
        "secret_store",
        "state",
    }
)

_LAZY_SYMBOLS: Dict[str, Tuple[str, str]] = {
    "DeadmanConfig": ("astrbot_deadman.core.config", "DeadmanConfig"),
    "load_config": ("astrbot_deadman.core.config", "load_config"),
    "save_config": ("astrbot_deadman.core.config", "save_config"),
    "StateStore": ("astrbot_deadman.core.state", "StateStore"),
    "UNLOCK_CONFIRM_PHRASE": ("astrbot_deadman.core.controller", "UNLOCK_CONFIRM_PHRASE"),
    "AdapterNotFoundError": ("astrbot_deadman.core.controller", "AdapterNotFoundError"),
    "BackupSyncResult": ("astrbot_deadman.core.controller", "BackupSyncResult"),
    "ControllerError": ("astrbot_deadman.core.controller", "ControllerError"),
    "ControlResult": ("astrbot_deadman.core.controller", "ControlResult"),
    "DaemonSummary": ("astrbot_deadman.core.controller", "DaemonSummary"),
    "DeadmanController": ("astrbot_deadman.core.controller", "DeadmanController"),
    "TickResult": ("astrbot_deadman.core.controller", "TickResult"),
    "TriggerLockedError": ("astrbot_deadman.core.controller", "TriggerLockedError"),
    "list_registered_adapters": ("astrbot_deadman.core.controller", "list_registered_adapters"),
    "register_adapter": ("astrbot_deadman.core.controller", "register_adapter"),
    "resolve_adapter": ("astrbot_deadman.core.controller", "resolve_adapter"),
    "unregister_adapter": ("astrbot_deadman.core.controller", "unregister_adapter"),
}


def __getattr__(name: str) -> Any:
    if name in _LAZY_SUBMODULES:
        mod = importlib.import_module(f"astrbot_deadman.core.{name}")
        globals()[name] = mod
        return mod
    target = _LAZY_SYMBOLS.get(name)
    if target is not None:
        mod_name, attr_name = target
        value = getattr(importlib.import_module(mod_name), attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> List[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "AdapterNotFoundError",
    "BackupSyncResult",
    "ControlResult",
    "ControllerError",
    "DaemonSummary",
    "DeadmanConfig",
    "DeadmanController",
    "StateStore",
    "TickResult",
    "TriggerLockedError",
    "UNLOCK_CONFIRM_PHRASE",
    "activity",
    "config",
    "controller",
    "github_sync",
    "interfaces",
    "list_registered_adapters",
    "load_config",
    "models",
    "notifier",
    "popup",
    "register_adapter",
    "resolve_adapter",
    "runtime",
    "save_config",
    "scheduler",
    "secret_store",
    "state",
    "unregister_adapter",
]
