"""Frozen-binary (PyInstaller) & portable runtime path helpers for astrbot-deadman.

Centralizes all frozen vs. unfrozen environment checks so that:
- Bundled static assets (``web/ui/*``, ``templates/*``, ``plugin_rules/*.json``,
  ``crypto/standalone_decrypt.py``) resolve cleanly under both normal Python and
  PyInstaller ``sys._MEIPASS``.
- Persistent runtime files (``config.json``, ``state/``, ``output/``) stay portable
  right beside the standalone ``.exe`` (``Path(sys.executable).resolve().parent``),
  never leaking into temporary ``%TEMP%\\_MEI*`` directories.
- Child processes and OS scheduled tasks invoke the frozen binary directly without
  ``-m astrbot_deadman``, while preserving ``python(w) -m astrbot_deadman`` when
  running unfrozen.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller (or similar) frozen binary."""
    return bool(getattr(sys, "frozen", False))


def bundle_root() -> Path:
    """Return the root directory containing bundled package assets.

    - Frozen (PyInstaller): ``Path(sys._MEIPASS)`` (or executable parent if unset).
    - Unfrozen (source / wheel): the ``astrbot_deadman`` package directory.
    """
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass).resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[1]


def bundle_asset_path(*relative_parts: str) -> Path:
    """Resolve a bundled asset path relative to ``bundle_root()``.

    Checks ``bundle_root() / *relative_parts`` first; when frozen, also checks
    ``bundle_root() / "astrbot_deadman" / *relative_parts`` as a fallback layout.
    """
    root = bundle_root()
    direct = root.joinpath(*relative_parts)
    if direct.exists() or not is_frozen():
        return direct
    nested = root.joinpath("astrbot_deadman", *relative_parts)
    if nested.exists():
        return nested
    return direct


def runtime_base_dir() -> Path:
    """Return the persistent portable base directory for user config, state, and output.

    - Frozen: directory containing ``sys.executable`` so the standalone ``.exe`` can be
      dropped into any folder and keep ``config.json`` / ``state/`` / ``output/`` beside it.
    - Unfrozen: current working directory (``Path.cwd()``).
    """
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path.cwd()


def _prefer_windows_pythonw(exe: str) -> str:
    """Prefer sibling ``pythonw.exe`` next to ``python.exe`` on Windows for background runs."""
    candidate_base = Path(exe)
    if candidate_base.name.lower() == "python.exe":
        pythonw = candidate_base.with_name("pythonw.exe")
        if pythonw.is_file():
            return str(pythonw)
    return exe


def build_self_command(
    args: Sequence[str],
    *,
    background: bool = False,
    python_exe: Optional[str] = None,
    platform_name: Optional[str] = None,
) -> List[str]:
    """Build an argv list to re-invoke ``astrbot-deadman`` cleanly in frozen or unfrozen mode.

    - Frozen: ``[str(Path(sys.executable).resolve()), *args]`` (never adds ``-m``).
    - Unfrozen: ``[pythonw_or_python, "-m", "astrbot_deadman", *args]``.
    """
    arg_list = [str(item) for item in args]
    exe = str(python_exe) if python_exe else str(Path(sys.executable).resolve())

    if is_frozen():
        return [exe, *arg_list]

    plat = (platform_name or sys.platform).lower()
    if background and plat.startswith("win"):
        exe = _prefer_windows_pythonw(exe)
    return [exe, "-m", "astrbot_deadman", *arg_list]


def detached_subprocess_env(base_env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Build an environment dict for detached child processes spawned from a frozen binary.

    PyInstaller 6.9+ treats child processes launched via ``sys.executable`` as worker
    subprocesses sharing the parent's temporary ``_MEI*`` directory unless
    ``PYINSTALLER_RESET_ENVIRONMENT=1`` is set. Setting it ensures a detached server
    unpacks its own independent ``_MEI*`` directory and keeps static assets intact
    after the short-lived parent launcher exits.
    """
    env = dict(base_env if base_env is not None else os.environ)
    if is_frozen():
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        for key in (
            "_MEIPASS2",
            "_PYI_APPLICATION_HOME_DIR",
            "_PYI_PARENT_PROCESS_LEVEL",
            "_PYI_ARCHIVE_FILE",
            "_PYI_SPLASH_IPC",
        ):
            env.pop(key, None)
    return env


__all__ = [
    "build_self_command",
    "bundle_asset_path",
    "bundle_root",
    "detached_subprocess_env",
    "is_frozen",
    "runtime_base_dir",
]
