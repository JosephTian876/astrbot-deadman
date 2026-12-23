"""Cross-platform multi-signal owner liveness detection providers.

This module implements :class:`~astrbot_deadman.core.interfaces.ActivityProvider`
backends for desktop OS input idle detection (Windows, macOS, Linux), read-only
AstrBot chat activity inspection (filtering out autonomous cron/subagent turns),
manual/webhook/mobile keepalives, and composite multi-signal aggregation.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import (
    Any,
    Callable,
    Collection,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from astrbot_deadman.core.interfaces import ActivityProvider
from astrbot_deadman.core.models import ActivitySignal, utc_now

UINT32_MASK = 0xFFFFFFFF

ALLOWED_TURN_TRIGGER_KINDS: Tuple[str, ...] = ("agent", "im_wake")
_DEFAULT_PLACEHOLDER_ADMIN = "astrbot"

CommandResult = Tuple[int, str, str]
CommandRunner = Callable[[Sequence[str], float], CommandResult]
ClockFn = Callable[[], datetime]

_MACOS_HID_IDLE_RE = re.compile(r'"?HIDIdleTime"?\s*=\s*(\d+)')
_DBUS_UINT_RE = re.compile(r"\buint(?:32|64)\s+(\d+)")
_DBUS_TUPLE_INT_RE = re.compile(r"^\s*\(\s*(\d+)\s*,?\s*\)\s*$")
_PLAIN_INT_RE = re.compile(r"^\s*(\d+)\s*$")
_ISO_FRACTION_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(\d+)([+-]\d{2}:\d{2})?$"
)


def _utc_now_from(clock: Optional[ClockFn]) -> datetime:
    """Return a timezone-aware UTC datetime from an optional injectable clock."""
    now = clock() if clock is not None else utc_now()
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _default_command_runner(args: Sequence[str], timeout: float) -> CommandResult:
    """Execute a subprocess command and return ``(returncode, stdout, stderr)``."""
    proc = subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return int(proc.returncode), proc.stdout or "", proc.stderr or ""


def compute_win32_idle_ms(tick_count_ms: int, last_input_ms: int) -> int:
    """Compute elapsed Win32 idle milliseconds with uint32 wrap-around safety.

    Windows ``GetTickCount()`` and ``LASTINPUTINFO.dwTime`` are unsigned 32-bit
    millisecond counters that wrap to zero every ~49.7 days (``2**32`` ms).
    Modular subtraction ``(tick - last_input) & 0xFFFFFFFF`` stays exact across
    the rollover boundary.
    """
    return (int(tick_count_ms) - int(last_input_ms)) & UINT32_MASK


def parse_macos_hid_idle_seconds(ioreg_output: str) -> Optional[float]:
    """Parse ``HIDIdleTime`` (nanoseconds) from ``ioreg -c IOHIDSystem`` output."""
    matches = _MACOS_HID_IDLE_RE.findall(ioreg_output or "")
    if not matches:
        return None
    idle_ns = min(int(value) for value in matches)
    return idle_ns / 1_000_000_000.0


def parse_dbus_idle_ms(output: str) -> Optional[int]:
    """Parse millisecond idle time from ``gdbus`` or ``dbus-send`` output."""
    text = (output or "").strip()
    if not text:
        return None
    uint_match = _DBUS_UINT_RE.search(text)
    if uint_match:
        return int(uint_match.group(1))
    tuple_match = _DBUS_TUPLE_INT_RE.match(text)
    if tuple_match:
        return int(tuple_match.group(1))
    plain_match = _PLAIN_INT_RE.match(text)
    if plain_match:
        return int(plain_match.group(1))
    return None


def parse_xprintidle_ms(output: str) -> Optional[int]:
    """Parse millisecond idle time from ``xprintidle`` stdout."""
    match = _PLAIN_INT_RE.match(output or "")
    if not match:
        return None
    return int(match.group(1))


def parse_sqlite_utc(value: Any) -> Optional[datetime]:
    """Parse a SQLite/AstrBot timestamp strictly as timezone-aware UTC.

    AstrBot stores naive UTC timestamps in SQLite ``DateTime(timezone=False)``
    columns. Naive values are ALWAYS interpreted as ``timezone.utc`` (never
    local system timezone).
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        ts = float(value)
        if abs(ts) >= 1e11:
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        if raw.endswith(("Z", "z")):
            normalized = raw[:-1] + "+00:00"
        elif raw.upper().endswith(" UTC"):
            normalized = raw[:-4].rstrip() + "+00:00"
        else:
            normalized = raw
        # Normalize fractional seconds to 6 digits for Python 3.10 fromisoformat compatibility.
        frac_match = _ISO_FRACTION_RE.match(normalized)
        if frac_match:
            base, frac, tz_part = frac_match.groups()
            frac_6 = (frac + "000000")[:6]
            normalized = f"{base}.{frac_6}{tz_part or ''}"
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    return None


def is_owner_private_umo(umo: str, owner_ids: Collection[str]) -> bool:
    """Return True if an AstrBot UMO represents a private session with an owner.

    Uses AstrBot's canonical ``split(":", 2)`` UMO parser so platform IDs
    containing colons (e.g., Matrix ``@user:server``) remain intact. Matches:
    - ``<platform>:FriendMessage:<owner_id>``
    - ``<platform>:FriendMessage:webchat!<owner_id>!<cid>``
    - bare ``webchat!<owner_id>!<cid>``
    """
    if not umo or not owner_ids:
        return False
    owner_set = owner_ids if isinstance(owner_ids, (set, frozenset)) else set(owner_ids)
    text = umo.strip()
    if not text:
        return False

    if ":" not in text:
        if text.startswith("webchat!"):
            wc_parts = text.split("!")
            return len(wc_parts) >= 3 and wc_parts[1] in owner_set
        return False

    parts = text.split(":", 2)
    if len(parts) != 3:
        return False
    _platform_id, message_type, session_id = parts
    if message_type != "FriendMessage":
        return False
    if session_id in owner_set:
        return True
    if session_id.startswith("webchat!"):
        wc_parts = session_id.split("!")
        if len(wc_parts) >= 3 and wc_parts[1] in owner_set:
            return True
    return False


def discover_owner_ids_from_config(config_path: Optional[Union[str, Path]]) -> List[str]:
    """Read non-placeholder ``admins_id`` entries from AstrBot ``cmd_config.json``.

    Platform-agnostic: accepts any non-empty string or numeric ID (Telegram,
    Discord, Lark/Feishu, Slack, Matrix, WebChat, QQ, etc.) without restricting
    to digits. Excludes AstrBot's default ``"astrbot"`` placeholder.
    """
    if config_path is None:
        return []
    path = Path(config_path)
    if not path.is_file():
        return []
    try:
        raw = path.read_text(encoding="utf-8-sig")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return []
    if not isinstance(data, Mapping):
        return []
    admins = data.get("admins_id")
    if not isinstance(admins, list):
        return []
    discovered: List[str] = []
    seen: Set[str] = set()
    for item in admins:
        if item is None or isinstance(item, bool):
            continue
        cleaned = str(item).strip()
        if not cleaned or cleaned.lower() == _DEFAULT_PLACEHOLDER_ADMIN:
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            discovered.append(cleaned)
    return discovered


class _Win32LastInputInfo(ctypes.Structure):
    """Win32 ``LASTINPUTINFO`` structure (cbSize + dwTime)."""

    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("dwTime", ctypes.c_uint32),
    ]


class Win32IdleProvider(ActivityProvider):
    """Detects desktop input idle time via Win32 ``GetLastInputInfo`` + ``GetTickCount``."""

    def __init__(
        self,
        *,
        platform: Optional[str] = None,
        clock: Optional[ClockFn] = None,
        tick_provider: Optional[Callable[[], Tuple[int, int]]] = None,
        check_session_zero: bool = True,
    ) -> None:
        self._platform = platform
        self._clock = clock
        self._tick_provider = tick_provider
        self._check_session_zero = check_session_zero

    @property
    def name(self) -> str:
        return "os_idle_win32"

    def _is_session_zero(self) -> bool:
        """Return True if the current process runs in Windows Session 0 (non-interactive)."""
        if not self._check_session_zero:
            return False
        try:
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            session_id = ctypes.c_uint32(1)
            ok = kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session_id))
            if ok:
                return int(session_id.value) == 0
        except (AttributeError, OSError):
            return False
        return False

    def _read_native_ticks(self) -> Tuple[int, int]:
        """Read ``(tick_count_ms, last_input_ms)`` from Win32 user32/kernel32."""
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        lii = _Win32LastInputInfo()
        lii.cbSize = ctypes.sizeof(_Win32LastInputInfo)
        ok = user32.GetLastInputInfo(ctypes.byref(lii))
        if not ok:
            raise OSError("GetLastInputInfo returned 0")
        # Read GetTickCount AFTER GetLastInputInfo so user input arriving between
        # the two calls can never cause tick_count < dwTime underflow.
        tick_count = int(kernel32.GetTickCount()) & UINT32_MASK
        last_input = int(lii.dwTime) & UINT32_MASK
        return tick_count, last_input

    def probe(self) -> ActivitySignal:
        if self._platform is not None:
            if not self._platform.lower().startswith("win"):
                return ActivitySignal(
                    source=self.name,
                    healthy=False,
                    detail=f"unsupported_platform:{self._platform}",
                )
        elif self._tick_provider is None and not sys.platform.lower().startswith("win"):
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail=f"unsupported_platform:{sys.platform}",
            )

        if self._tick_provider is None and self._is_session_zero():
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail="win32_session_0_headless",
            )

        try:
            if self._tick_provider is not None:
                tick_ms, last_input_ms = self._tick_provider()
            else:
                tick_ms, last_input_ms = self._read_native_ticks()
            idle_ms = compute_win32_idle_ms(tick_ms, last_input_ms)
        except Exception as exc:
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail=f"win32_probe_error:{type(exc).__name__}:{exc}",
            )

        now = _utc_now_from(self._clock)
        idle_seconds = round(idle_ms / 1000.0, 3)
        last_alive = now - timedelta(milliseconds=idle_ms)
        return ActivitySignal(
            source=self.name,
            last_alive_utc=last_alive,
            idle_seconds=idle_seconds,
            healthy=True,
            detail=f"win32_idle={idle_seconds:.1f}s",
        )


class MacOSIdleProvider(ActivityProvider):
    """Detects desktop input idle time via macOS ``ioreg -c IOHIDSystem``."""

    def __init__(
        self,
        *,
        platform: Optional[str] = None,
        clock: Optional[ClockFn] = None,
        runner: Optional[CommandRunner] = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._platform = platform
        self._clock = clock
        self._runner = runner
        self._timeout_seconds = float(timeout_seconds)

    @property
    def name(self) -> str:
        return "os_idle_macos"

    def probe(self) -> ActivitySignal:
        if self._platform is not None:
            if self._platform.lower() != "darwin":
                return ActivitySignal(
                    source=self.name,
                    healthy=False,
                    detail=f"unsupported_platform:{self._platform}",
                )
        elif self._runner is None and sys.platform.lower() != "darwin":
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail=f"unsupported_platform:{sys.platform}",
            )

        runner = self._runner or _default_command_runner
        try:
            rc, stdout, stderr = runner(["ioreg", "-c", "IOHIDSystem"], self._timeout_seconds)
        except FileNotFoundError:
            return ActivitySignal(source=self.name, healthy=False, detail="ioreg_not_found")
        except subprocess.TimeoutExpired:
            return ActivitySignal(source=self.name, healthy=False, detail="ioreg_timeout")
        except Exception as exc:
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail=f"ioreg_error:{type(exc).__name__}:{exc}",
            )

        if rc != 0:
            err_hint = (stderr or "").strip().splitlines()[0] if (stderr or "").strip() else ""
            suffix = f":{err_hint}" if err_hint else ""
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail=f"ioreg_failed:rc={rc}{suffix}",
            )

        idle_sec = parse_macos_hid_idle_seconds(stdout)
        if idle_sec is None:
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail="hid_idle_time_not_found",
            )

        now = _utc_now_from(self._clock)
        idle_rounded = round(idle_sec, 3)
        last_alive = now - timedelta(seconds=idle_sec)
        return ActivitySignal(
            source=self.name,
            last_alive_utc=last_alive,
            idle_seconds=idle_rounded,
            healthy=True,
            detail=f"ioreg_idle={idle_rounded:.1f}s",
        )


class LinuxIdleProvider(ActivityProvider):
    """Detects desktop input idle time on Linux via DBus and X11 fallback chain.

    Fallback order:
    1. ``org.freedesktop.ScreenSaver.GetSessionIdleTime`` (``gdbus`` / ``dbus-send``)
    2. ``org.gnome.Mutter.IdleMonitor.GetIdletime`` (``gdbus`` / ``dbus-send``)
    3. ``xprintidle`` (X11)

    On headless Linux environments (no ``DISPLAY`` and no ``WAYLAND_DISPLAY``),
    returns ``ActivitySignal(source="os_idle_linux", healthy=False, detail="headless_no_display")``.
    """

    _FREEDESKTOP_GDBUS_CMD: Tuple[str, ...] = (
        "gdbus",
        "call",
        "--session",
        "--dest",
        "org.freedesktop.ScreenSaver",
        "--object-path",
        "/org/freedesktop/ScreenSaver",
        "--method",
        "org.freedesktop.ScreenSaver.GetSessionIdleTime",
    )
    _FREEDESKTOP_DBUS_SEND_CMD: Tuple[str, ...] = (
        "dbus-send",
        "--session",
        "--print-reply",
        "--dest=org.freedesktop.ScreenSaver",
        "/org/freedesktop/ScreenSaver",
        "org.freedesktop.ScreenSaver.GetSessionIdleTime",
    )
    _MUTTER_GDBUS_CMD: Tuple[str, ...] = (
        "gdbus",
        "call",
        "--session",
        "--dest",
        "org.gnome.Mutter.IdleMonitor",
        "--object-path",
        "/org/gnome/Mutter/IdleMonitor/Core",
        "--method",
        "org.gnome.Mutter.IdleMonitor.GetIdletime",
    )
    _MUTTER_DBUS_SEND_CMD: Tuple[str, ...] = (
        "dbus-send",
        "--session",
        "--print-reply",
        "--dest=org.gnome.Mutter.IdleMonitor",
        "/org/gnome/Mutter/IdleMonitor/Core",
        "org.gnome.Mutter.IdleMonitor.GetIdletime",
    )
    _XPRINTIDLE_CMD: Tuple[str, ...] = ("xprintidle",)

    def __init__(
        self,
        *,
        platform: Optional[str] = None,
        clock: Optional[ClockFn] = None,
        runner: Optional[CommandRunner] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._platform = platform
        self._clock = clock
        self._runner = runner
        self._env = env
        self._timeout_seconds = float(timeout_seconds)

    @property
    def name(self) -> str:
        return "os_idle_linux"

    def _run_stage(
        self,
        runner: CommandRunner,
        cmd: Sequence[str],
        parser: Callable[[str], Optional[int]],
    ) -> Tuple[Optional[int], str, bool]:
        """Execute one command stage.

        Returns ``(idle_ms_or_none, error_label, command_missing)``.
        """
        try:
            rc, stdout, _stderr = runner(cmd, self._timeout_seconds)
        except FileNotFoundError:
            return None, "not_found", True
        except subprocess.TimeoutExpired:
            return None, "timeout", False
        except Exception as exc:
            return None, f"error:{type(exc).__name__}", False

        if rc == 127:
            return None, "not_found", True
        if rc != 0:
            return None, f"rc={rc}", False
        parsed = parser(stdout)
        if parsed is None:
            return None, "parse_failed", False
        return parsed, "", False

    def _has_display(self) -> bool:
        if self._env is not None:
            env_map = self._env
        elif self._runner is None:
            env_map = os.environ
        else:
            # Injected runner without explicit env: let caller's mock runner govern probes.
            return True
        return bool(
            (env_map.get("DISPLAY") or "").strip()
            or (env_map.get("WAYLAND_DISPLAY") or "").strip()
        )

    def probe(self) -> ActivitySignal:
        if self._platform is not None:
            if not self._platform.lower().startswith("linux"):
                return ActivitySignal(
                    source=self.name,
                    healthy=False,
                    detail=f"unsupported_platform:{self._platform}",
                )
        elif self._runner is None and not sys.platform.lower().startswith("linux"):
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail=f"unsupported_platform:{sys.platform}",
            )

        if not self._has_display():
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail="headless_no_display",
            )

        runner = self._runner or _default_command_runner
        failures: List[str] = []

        dbus_stages: Tuple[Tuple[str, Tuple[str, ...], Tuple[str, ...]], ...] = (
            (
                "freedesktop_screensaver",
                self._FREEDESKTOP_GDBUS_CMD,
                self._FREEDESKTOP_DBUS_SEND_CMD,
            ),
            (
                "gnome_mutter",
                self._MUTTER_GDBUS_CMD,
                self._MUTTER_DBUS_SEND_CMD,
            ),
        )

        for label, gdbus_cmd, dbus_send_cmd in dbus_stages:
            idle_ms, err, missing = self._run_stage(runner, gdbus_cmd, parse_dbus_idle_ms)
            if idle_ms is not None:
                return self._build_healthy_signal(label, idle_ms)
            if missing:
                idle_ms, err2, _ = self._run_stage(runner, dbus_send_cmd, parse_dbus_idle_ms)
                if idle_ms is not None:
                    return self._build_healthy_signal(label, idle_ms)
                failures.append(f"{label}:{err}/{err2}")
            else:
                failures.append(f"{label}:{err}")

        idle_ms, err, _ = self._run_stage(runner, self._XPRINTIDLE_CMD, parse_xprintidle_ms)
        if idle_ms is not None:
            return self._build_healthy_signal("xprintidle", idle_ms)
        failures.append(f"xprintidle:{err}")

        return ActivitySignal(
            source=self.name,
            healthy=False,
            detail="all_backends_failed:" + ";".join(failures),
        )

    def _build_healthy_signal(self, backend: str, idle_ms: int) -> ActivitySignal:
        now = _utc_now_from(self._clock)
        idle_seconds = round(idle_ms / 1000.0, 3)
        last_alive = now - timedelta(milliseconds=idle_ms)
        return ActivitySignal(
            source=self.name,
            last_alive_utc=last_alive,
            idle_seconds=idle_seconds,
            healthy=True,
            detail=f"{backend}:idle={idle_seconds:.1f}s",
        )


class _UnsupportedOsIdleProvider(ActivityProvider):
    """Safe fallback provider for unsupported OS platforms."""

    def __init__(self, platform: str) -> None:
        self._platform = platform

    @property
    def name(self) -> str:
        return "os_idle_unsupported"

    def probe(self) -> ActivitySignal:
        return ActivitySignal(
            source=self.name,
            healthy=False,
            detail=f"unsupported_platform:{self._platform}",
        )


def create_os_idle_provider(
    *,
    platform: Optional[str] = None,
    clock: Optional[ClockFn] = None,
) -> ActivityProvider:
    """Auto-select the appropriate OS idle ActivityProvider for the target platform."""
    target = (platform or sys.platform).lower()
    if target.startswith("win"):
        return Win32IdleProvider(platform=target, clock=clock)
    if target == "darwin":
        return MacOSIdleProvider(platform=target, clock=clock)
    if target.startswith("linux"):
        return LinuxIdleProvider(platform=target, clock=clock)
    return _UnsupportedOsIdleProvider(target)


class AstrBotChatActivityProvider(ActivityProvider):
    """Reads genuine owner chat liveness from AstrBot's ``data_v4.db`` strictly read-only.

    Safety guarantees:
    - Opens SQLite via ``file:<uri>?mode=ro`` + ``PRAGMA busy_timeout`` (never
      ``immutable=1`` so WAL-mode writes from live AstrBot are immediately visible
      without acquiring write locks).
    - Queries TWO verified sources and takes the freshest UTC timestamp:
      1. ``conversation_events`` + ``conversations_v3``: strictly ``turn.started``
         events with ``trigger.kind IN ('agent', 'im_wake')`` (excluding ``cron``,
         ``subagent``, ``proactive``, ``scheduled``, etc.) on private owner UMOs.
      2. ``platform_message_history``: messages sent by any owner ID across DMs
         and group chats where content/role indicates a user message.
    - Parses naive SQLite timestamps strictly as UTC (never local timezone).
    """

    _CONV_JOIN_CANDIDATES: Tuple[Tuple[str, str], ...] = (
        ("id", "conversation_ref"),
        ("conversation_id", "conversation_id"),
        ("cid", "conversation_id"),
        ("cid", "cid"),
        ("id", "conversation_id"),
        ("id", "cid"),
    )

    def __init__(
        self,
        *,
        db_path: Optional[Union[str, Path]] = None,
        data_dir: Optional[Union[str, Path]] = None,
        config_path: Optional[Union[str, Path]] = None,
        owner_ids: Optional[Iterable[str]] = None,
        timeout_seconds: float = 3.0,
        clock: Optional[ClockFn] = None,
    ) -> None:
        if db_path is not None:
            self._db_path: Optional[Path] = Path(db_path)
        elif data_dir is not None:
            self._db_path = Path(data_dir) / "data_v4.db"
        else:
            self._db_path = None

        if config_path is not None:
            self._config_path: Optional[Path] = Path(config_path)
        elif data_dir is not None:
            self._config_path = Path(data_dir) / "cmd_config.json"
        elif self._db_path is not None:
            self._config_path = self._db_path.parent / "cmd_config.json"
        else:
            self._config_path = None

        self._explicit_owner_ids: Tuple[str, ...] = tuple(
            cleaned
            for item in (owner_ids or ())
            if item is not None and not isinstance(item, bool) and (cleaned := str(item).strip())
        )
        self._timeout_seconds = max(0.05, float(timeout_seconds))
        self._clock = clock

    @property
    def name(self) -> str:
        return "astrbot_chat"

    def resolve_owner_ids(self) -> List[str]:
        """Combine explicit owner IDs with auto-discovered ``cmd_config.json`` admins."""
        combined: List[str] = []
        seen: Set[str] = set()
        for uid in self._explicit_owner_ids:
            if uid not in seen:
                seen.add(uid)
                combined.append(uid)
        for uid in discover_owner_ids_from_config(self._config_path):
            if uid not in seen:
                seen.add(uid)
                combined.append(uid)
        return combined

    def _open_readonly(self, db_path: Path) -> sqlite3.Connection:
        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=self._timeout_seconds)
        try:
            busy_ms = max(1, int(self._timeout_seconds * 1000))
            conn.execute(f"PRAGMA busy_timeout = {busy_ms}")
            conn.execute("PRAGMA query_only = ON")
        except BaseException:
            conn.close()
            raise
        return conn

    @staticmethod
    def _existing_tables(conn: sqlite3.Connection) -> Set[str]:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
        ).fetchall()
        return {str(row[0]) for row in rows if row and row[0]}

    @staticmethod
    def _table_columns(conn: sqlite3.Connection, table_name: str) -> Set[str]:
        rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
        return {str(row[1]) for row in rows if len(row) > 1 and row[1]}

    def _query_conversation_events(
        self,
        conn: sqlite3.Connection,
        tables: Set[str],
        owner_set: Set[str],
    ) -> Tuple[bool, Optional[datetime]]:
        """Query primary source: ``conversation_events`` joined with ``conversations_v3``."""
        if "conversation_events" not in tables or "conversations_v3" not in tables:
            return False, None

        conv_cols = self._table_columns(conn, "conversations_v3")
        ev_cols = self._table_columns(conn, "conversation_events")
        required_ev = {"type", "payload", "created_at"}
        if "umo" not in conv_cols or not required_ev.issubset(ev_cols):
            return False, None

        join_pair: Optional[Tuple[str, str]] = None
        for conv_key, ev_key in self._CONV_JOIN_CANDIDATES:
            if conv_key in conv_cols and ev_key in ev_cols:
                join_pair = (conv_key, ev_key)
                break
        if join_pair is None:
            return False, None

        conv_key, ev_key = join_pair
        conv_rows = conn.execute(
            f'SELECT "{conv_key}", "umo" FROM "conversations_v3" WHERE "umo" IS NOT NULL'
        ).fetchall()

        owner_conv_ids = [
            row[0]
            for row in conv_rows
            if row[0] is not None and is_owner_private_umo(str(row[1]), owner_set)
        ]
        if not owner_conv_ids:
            return True, None

        best_dt: Optional[datetime] = None
        chunk_size = 400
        for idx in range(0, len(owner_conv_ids), chunk_size):
            chunk = owner_conv_ids[idx : idx + chunk_size]
            placeholders = ",".join("?" for _ in chunk)
            sql = (
                f'SELECT e."created_at" '
                f'FROM "conversation_events" AS e '
                f'WHERE e."{ev_key}" IN ({placeholders}) '
                f"  AND e.\"type\" = 'turn.started' "
                f"  AND ("
                f"    CASE "
                f"      WHEN e.\"payload\" IS NULL OR TRIM(CAST(e.\"payload\" AS TEXT)) = '' "
                f"        THEN 'agent' "
                f"      WHEN json_valid(e.\"payload\") THEN "
                f"        CASE "
                f"          WHEN json_type(e.\"payload\") = 'object' THEN LOWER(COALESCE("
                f"            json_extract(e.\"payload\", '$.trigger.kind'), "
                f"            CASE WHEN json_type(e.\"payload\", '$.trigger') = 'text' "
                f"              THEN json_extract(e.\"payload\", '$.trigger') END, "
                f"            'agent'"
                f"          )) "
                f"          ELSE '' "
                f"        END "
                f"      ELSE '' "
                f"    END"
                f"  ) IN ('agent', 'im_wake') "
                f"ORDER BY ("
                f"  CASE "
                f"    WHEN typeof(e.\"created_at\") IN ('integer', 'real') "
                f"      AND ABS(e.\"created_at\") >= 1e11 "
                f"      THEN julianday(e.\"created_at\" / 1000.0, 'unixepoch') "
                f"    WHEN typeof(e.\"created_at\") IN ('integer', 'real') "
                f"      THEN julianday(e.\"created_at\", 'unixepoch') "
                f"    ELSE julianday(e.\"created_at\") "
                f"  END"
                f') DESC, e."created_at" DESC '
                f"LIMIT 1"
            )
            row = conn.execute(sql, chunk).fetchone()
            if row and row[0] is not None:
                parsed = parse_sqlite_utc(row[0])
                if parsed is not None and (best_dt is None or parsed > best_dt):
                    best_dt = parsed

        return True, best_dt

    def _query_platform_message_history(
        self,
        conn: sqlite3.Connection,
        tables: Set[str],
        owner_ids: Sequence[str],
    ) -> Tuple[bool, Optional[datetime]]:
        """Query secondary source: ``platform_message_history`` user messages by owner."""
        if "platform_message_history" not in tables:
            return False, None

        cols = self._table_columns(conn, "platform_message_history")
        if "sender_id" not in cols or "created_at" not in cols:
            return False, None

        user_predicates: List[str] = []
        if "content" in cols:
            user_predicates.append(
                "(CASE "
                'WHEN "content" IS NOT NULL AND json_valid("content") THEN '
                "  CASE "
                "    WHEN json_type(\"content\") = 'object' THEN ("
                "      LOWER(COALESCE(json_extract(\"content\", '$.type'), '')) = 'user' OR "
                "      LOWER(COALESCE(json_extract(\"content\", '$.role'), '')) = 'user'"
                "    ) "
                "    ELSE 0 "
                "  END "
                "ELSE 0 END)"
            )
        if "role" in cols:
            user_predicates.append("LOWER(COALESCE(\"role\", '')) = 'user'")
        if "type" in cols:
            user_predicates.append("LOWER(COALESCE(\"type\", '')) = 'user'")

        if not user_predicates:
            return False, None

        role_clause = " OR ".join(user_predicates)
        best_dt: Optional[datetime] = None
        chunk_size = 400
        for idx in range(0, len(owner_ids), chunk_size):
            chunk = list(owner_ids[idx : idx + chunk_size])
            placeholders = ",".join("?" for _ in chunk)
            sql = (
                f'SELECT "created_at" '
                f'FROM "platform_message_history" '
                f'WHERE CAST("sender_id" AS TEXT) IN ({placeholders}) '
                f"  AND ({role_clause}) "
                f"ORDER BY ("
                f"  CASE "
                f"    WHEN typeof(\"created_at\") IN ('integer', 'real') "
                f"      AND ABS(\"created_at\") >= 1e11 "
                f"      THEN julianday(\"created_at\" / 1000.0, 'unixepoch') "
                f"    WHEN typeof(\"created_at\") IN ('integer', 'real') "
                f"      THEN julianday(\"created_at\", 'unixepoch') "
                f"    ELSE julianday(\"created_at\") "
                f"  END"
                f') DESC, "created_at" DESC '
                f"LIMIT 1"
            )
            row = conn.execute(sql, chunk).fetchone()
            if row and row[0] is not None:
                parsed = parse_sqlite_utc(row[0])
                if parsed is not None and (best_dt is None or parsed > best_dt):
                    best_dt = parsed

        return True, best_dt

    def probe(self) -> ActivitySignal:
        if self._db_path is None:
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail="db_path_not_configured",
            )
        if not self._db_path.is_file():
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail="db_not_found",
            )

        owner_ids = self.resolve_owner_ids()
        if not owner_ids:
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail="no_owner_ids_configured",
            )
        owner_set = set(owner_ids)

        try:
            with closing(self._open_readonly(self._db_path)) as conn:
                tables = self._existing_tables(conn)
                ev_available, ev_dt = self._query_conversation_events(conn, tables, owner_set)
                hist_available, hist_dt = self._query_platform_message_history(
                    conn, tables, owner_ids
                )
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            reason = "db_locked" if "locked" in msg or "busy" in msg else "sqlite_operational_error"
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail=f"{reason}:{exc}",
            )
        except sqlite3.DatabaseError as exc:
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail=f"sqlite_database_error:{exc}",
            )
        except Exception as exc:
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail=f"astrbot_chat_error:{type(exc).__name__}:{exc}",
            )

        if not ev_available and not hist_available:
            return ActivitySignal(
                source=self.name,
                healthy=False,
                detail="missing_required_tables",
            )

        candidates: List[Tuple[datetime, str]] = []
        if ev_dt is not None:
            candidates.append((ev_dt, "conversation_events"))
        if hist_dt is not None:
            candidates.append((hist_dt, "platform_message_history"))

        if not candidates:
            return ActivitySignal(
                source=self.name,
                last_alive_utc=None,
                idle_seconds=None,
                healthy=True,
                detail=f"no_owner_activity_found;owners={len(owner_ids)}",
            )

        best_dt, winner = max(candidates, key=lambda item: item[0])
        now = _utc_now_from(self._clock)
        idle_seconds = max(0.0, round((now - best_dt).total_seconds(), 3))
        return ActivitySignal(
            source=self.name,
            last_alive_utc=best_dt,
            idle_seconds=idle_seconds,
            healthy=True,
            detail=f"source={winner};owners={len(owner_ids)}",
        )


class ManualKeepaliveProvider(ActivityProvider):
    """Tracks the latest manual, webhook, or mobile keepalive timestamp."""

    def __init__(
        self,
        last_alive_utc: Optional[Union[str, datetime]] = None,
        *,
        source_name: str = "manual_keepalive",
        source_detail: str = "manual",
        getter: Optional[Callable[[], Optional[Union[str, datetime]]]] = None,
        clock: Optional[ClockFn] = None,
    ) -> None:
        self._source_name = source_name
        self._lock = threading.Lock()
        self._last_alive_utc: Optional[datetime] = parse_sqlite_utc(last_alive_utc)
        self._detail = source_detail
        self._getter = getter
        self._clock = clock

    @property
    def name(self) -> str:
        return self._source_name

    def record_keepalive(
        self,
        timestamp: Optional[Union[str, datetime]] = None,
        *,
        detail: str = "manual",
    ) -> datetime:
        """Record a keepalive timestamp (defaults to current UTC time)."""
        ts = parse_sqlite_utc(timestamp) if timestamp is not None else _utc_now_from(self._clock)
        if ts is None:
            raise ValueError(f"Invalid keepalive timestamp: {timestamp!r}")
        with self._lock:
            if self._last_alive_utc is None or ts >= self._last_alive_utc:
                self._last_alive_utc = ts
                self._detail = detail
            return self._last_alive_utc

    def update_from_state(
        self,
        last_alive_utc: Optional[Union[str, datetime]],
        *,
        detail: str = "state",
    ) -> None:
        """Replace or seed the tracked timestamp from persisted state."""
        parsed = parse_sqlite_utc(last_alive_utc)
        with self._lock:
            self._last_alive_utc = parsed
            self._detail = detail

    def probe(self) -> ActivitySignal:
        with self._lock:
            best_dt = self._last_alive_utc
            detail = self._detail

        if self._getter is not None:
            try:
                external_raw = self._getter()
            except Exception as exc:
                return ActivitySignal(
                    source=self.name,
                    healthy=False,
                    detail=f"keepalive_getter_error:{type(exc).__name__}:{exc}",
                )
            external_dt = parse_sqlite_utc(external_raw)
            if external_dt is not None and (best_dt is None or external_dt > best_dt):
                best_dt = external_dt
                detail = "state_getter"

        if best_dt is None:
            return ActivitySignal(
                source=self.name,
                last_alive_utc=None,
                idle_seconds=None,
                healthy=True,
                detail="no_keepalive_recorded",
            )

        now = _utc_now_from(self._clock)
        idle_seconds = max(0.0, round((now - best_dt).total_seconds(), 3))
        return ActivitySignal(
            source=self.name,
            last_alive_utc=best_dt,
            idle_seconds=idle_seconds,
            healthy=True,
            detail=detail,
        )


class CompositeActivityProvider(ActivityProvider):
    """Combines multiple ActivityProviders and selects the freshest healthy liveness signal."""

    def __init__(
        self,
        providers: Sequence[ActivityProvider],
        *,
        name: str = "composite",
        clock: Optional[ClockFn] = None,
    ) -> None:
        self._providers: Tuple[ActivityProvider, ...] = tuple(providers)
        self._name = name
        self._clock = clock

    @property
    def name(self) -> str:
        return self._name

    @property
    def providers(self) -> Tuple[ActivityProvider, ...]:
        return self._providers

    def probe_all(self) -> List[ActivitySignal]:
        """Probe every child provider with exception isolation for diagnostics."""
        signals: List[ActivitySignal] = []
        for idx, provider in enumerate(self._providers):
            try:
                provider_name = provider.name
            except Exception:
                provider_name = f"provider_{idx}"
            try:
                signal = provider.probe()
                if signal.last_alive_utc is not None:
                    norm_dt = (
                        signal.last_alive_utc.replace(tzinfo=timezone.utc)
                        if signal.last_alive_utc.tzinfo is None
                        else signal.last_alive_utc.astimezone(timezone.utc)
                    )
                    if norm_dt is not signal.last_alive_utc or not signal.source:
                        signal = ActivitySignal(
                            source=signal.source or provider_name,
                            last_alive_utc=norm_dt,
                            idle_seconds=signal.idle_seconds,
                            healthy=signal.healthy,
                            detail=signal.detail,
                        )
                signals.append(signal)
            except Exception as exc:
                signals.append(
                    ActivitySignal(
                        source=provider_name,
                        last_alive_utc=None,
                        idle_seconds=None,
                        healthy=False,
                        detail=f"provider_error:{type(exc).__name__}:{exc}",
                    )
                )
        return signals

    def select_freshest(self, signals: Sequence[ActivitySignal]) -> ActivitySignal:
        """Select the winning ActivitySignal with the freshest valid ``last_alive_utc``."""
        if not signals:
            return ActivitySignal(
                source=self.name,
                last_alive_utc=None,
                idle_seconds=None,
                healthy=False,
                detail="no_providers_configured",
            )

        valid: List[ActivitySignal] = [
            sig for sig in signals if sig.healthy and sig.last_alive_utc is not None
        ]
        if valid:
            # Prefer maximum last_alive_utc; preserve first provider order on exact ties.
            def _to_utc(dt: datetime) -> datetime:
                return (
                    dt.replace(tzinfo=timezone.utc)
                    if dt.tzinfo is None
                    else dt.astimezone(timezone.utc)
                )

            winner = valid[0]
            assert winner.last_alive_utc is not None
            winner_dt = _to_utc(winner.last_alive_utc)
            for candidate in valid[1:]:
                assert candidate.last_alive_utc is not None
                cand_dt = _to_utc(candidate.last_alive_utc)
                if cand_dt > winner_dt:
                    winner = candidate
                    winner_dt = cand_dt
            return winner

        any_healthy = any(sig.healthy for sig in signals)
        if any_healthy:
            return ActivitySignal(
                source=self.name,
                last_alive_utc=None,
                idle_seconds=None,
                healthy=True,
                detail="no_activity_timestamp_available",
            )

        unhealthy_count = sum(1 for sig in signals if not sig.healthy)
        return ActivitySignal(
            source=self.name,
            last_alive_utc=None,
            idle_seconds=None,
            healthy=False,
            detail=f"all_providers_unhealthy:{unhealthy_count}/{len(signals)}",
        )

    def probe_with_breakdown(self) -> Tuple[ActivitySignal, List[ActivitySignal]]:
        """Probe all providers once and return ``(winning_signal, all_signals)``."""
        signals = self.probe_all()
        return self.select_freshest(signals), signals

    def probe(self) -> ActivitySignal:
        """Probe all providers and return the winning freshest ActivitySignal."""
        winner, _signals = self.probe_with_breakdown()
        return winner


__all__ = [
    "ALLOWED_TURN_TRIGGER_KINDS",
    "AstrBotChatActivityProvider",
    "CompositeActivityProvider",
    "LinuxIdleProvider",
    "MacOSIdleProvider",
    "ManualKeepaliveProvider",
    "UINT32_MASK",
    "Win32IdleProvider",
    "compute_win32_idle_ms",
    "create_os_idle_provider",
    "discover_owner_ids_from_config",
    "is_owner_private_umo",
    "parse_dbus_idle_ms",
    "parse_macos_hid_idle_seconds",
    "parse_sqlite_utc",
    "parse_xprintidle_ms",
]
