"""Unit tests for cross-platform multi-signal owner liveness detection providers."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Sequence, Tuple

import pytest

from astrbot_deadman.core.activity import (
    AstrBotChatActivityProvider,
    CompositeActivityProvider,
    LinuxIdleProvider,
    MacOSIdleProvider,
    ManualKeepaliveProvider,
    Win32IdleProvider,
    compute_win32_idle_ms,
    create_os_idle_provider,
    discover_owner_ids_from_config,
    is_owner_private_umo,
    parse_dbus_idle_ms,
    parse_macos_hid_idle_seconds,
    parse_sqlite_utc,
    parse_xprintidle_ms,
)
from astrbot_deadman.core.interfaces import ActivityProvider
from astrbot_deadman.core.models import ActivitySignal

FIXED_NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)


def _fixed_clock() -> datetime:
    return FIXED_NOW


def _create_mock_astrbot_db(
    db_path: Path,
    *,
    wal_mode: bool = False,
    conv_id_col: str = "conversation_id",
    include_events: bool = True,
    include_history: bool = True,
    history_extra_cols: str = "",
) -> sqlite3.Connection:
    """Create a realistic mock AstrBot v4 SQLite database."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    if wal_mode:
        conn.execute("PRAGMA journal_mode = WAL")
    if include_events:
        conn.execute(
            f"""
            CREATE TABLE conversations_v3 (
                {conv_id_col} TEXT PRIMARY KEY,
                umo TEXT NOT NULL,
                updated_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE conversation_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_id TEXT NOT NULL,
                type TEXT NOT NULL,
                payload TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
    if include_history:
        extra = f", {history_extra_cols}" if history_extra_cols else ""
        conn.execute(
            f"""
            CREATE TABLE platform_message_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                platform_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                sender_id TEXT,
                sender_name TEXT,
                content TEXT,
                created_at TEXT NOT NULL
                {extra}
            )
            """
        )
    conn.commit()
    return conn


# ---------------------------------------------------------------------------
# Win32 idle & uint32 wrap-around tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tick_ms", "last_input_ms", "expected_ms"),
    [
        (25_000, 10_000, 15_000),
        (100_000, 100_000, 0),
        (0x00000000, 0xFFFFFFFF, 1),
        (0x00000200, 0xFFFFFF00, 0x300),
        (0x00001000, 0xFFFFF000, 0x2000),
        (5_000, 0xFFFFFC18, 6_000),  # 1000ms before wrap + 5000ms after wrap
        (0x80000000, 0x7FFFFFFF, 1),  # signed int32 boundary
    ],
)
def test_win32_uint32_rollover_math(tick_ms: int, last_input_ms: int, expected_ms: int) -> None:
    assert compute_win32_idle_ms(tick_ms, last_input_ms) == expected_ms


def test_win32_idle_provider_rollover_and_utc_timestamp() -> None:
    # 5 seconds before 32-bit wrap + 10 seconds after wrap = 15.0s idle
    provider = Win32IdleProvider(
        platform="win32",
        clock=_fixed_clock,
        tick_provider=lambda: (10_000, 0x100000000 - 5_000),
    )
    sig = provider.probe()
    assert sig.source == "os_idle_win32"
    assert sig.healthy is True
    assert sig.idle_seconds == 15.0
    assert sig.last_alive_utc == FIXED_NOW - timedelta(seconds=15)
    assert sig.last_alive_utc is not None
    assert sig.last_alive_utc.tzinfo == timezone.utc


def test_win32_idle_provider_non_windows_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    non_win = Win32IdleProvider(platform="linux", clock=_fixed_clock)
    sig = non_win.probe()
    assert sig.source == "os_idle_win32"
    assert sig.healthy is False
    assert "unsupported_platform:linux" in sig.detail

    failing = Win32IdleProvider(
        platform="win32",
        clock=_fixed_clock,
        tick_provider=lambda: (_ for _ in ()).throw(OSError("GetLastInputInfo failed")),
    )
    sig_err = failing.probe()
    assert sig_err.source == "os_idle_win32"
    assert sig_err.healthy is False
    assert "win32_probe_error" in sig_err.detail

    session0 = Win32IdleProvider(platform="win32", clock=_fixed_clock)
    monkeypatch.setattr(session0, "_is_session_zero", lambda: True)
    sig_s0 = session0.probe()
    assert sig_s0.source == "os_idle_win32"
    assert sig_s0.healthy is False
    assert sig_s0.detail == "win32_session_0_headless"


@pytest.mark.skipif(sys.platform != "win32", reason="Live Win32 API smoke test on Windows only")
def test_win32_idle_provider_live_smoke() -> None:
    sig = Win32IdleProvider().probe()
    assert sig.source == "os_idle_win32"
    if sig.healthy:
        assert sig.idle_seconds is not None and sig.idle_seconds >= 0.0
        assert sig.last_alive_utc is not None and sig.last_alive_utc.tzinfo == timezone.utc


def test_win32_native_ctypes_signed_tick_and_error(monkeypatch: pytest.MonkeyPatch) -> None:
    import ctypes
    from types import SimpleNamespace

    def fake_get_last_input_ok(ptr: object) -> int:
        # ctypes.byref(lii) exposes ._obj pointing to _Win32LastInputInfo
        obj = ptr._obj  # type: ignore[attr-defined]
        assert obj.cbSize == 8
        obj.dwTime = 0xFFFFFF00
        return 1

    fake_windll = SimpleNamespace(
        user32=SimpleNamespace(GetLastInputInfo=fake_get_last_input_ok),
        # Signed negative int32 (-100 == 0xFFFFFF9C) -> 0x9C = 156 ms idle
        kernel32=SimpleNamespace(GetTickCount=lambda: -100),
    )
    monkeypatch.setattr(ctypes, "windll", fake_windll, raising=False)

    provider = Win32IdleProvider(
        platform="win32",
        clock=_fixed_clock,
        check_session_zero=False,
    )
    sig = provider.probe()
    assert sig.healthy is True
    assert sig.idle_seconds == pytest.approx(0.156)

    fake_windll_err = SimpleNamespace(
        user32=SimpleNamespace(GetLastInputInfo=lambda _ptr: 0),
        kernel32=SimpleNamespace(GetTickCount=lambda: 0),
    )
    monkeypatch.setattr(ctypes, "windll", fake_windll_err, raising=False)
    sig_err = provider.probe()
    assert sig_err.healthy is False
    assert "win32_probe_error" in sig_err.detail


# ---------------------------------------------------------------------------
# macOS IOHIDSystem tests
# ---------------------------------------------------------------------------


def test_macos_idle_provider_ioreg_parsing() -> None:
    sample_ioreg = """
    +-o Root  <class IORegistryEntry, id 0x100000100, retain 18>
      +-o IOHIDSystem  <class IOHIDSystem, id 0x1000003f2, registered, matched, active>
          {
            "IOClass" = "IOHIDSystem"
            "HIDIdleTime" = 45250000000
          }
    """
    assert parse_macos_hid_idle_seconds(sample_ioreg) == pytest.approx(45.25)

    captured_cmds: List[Tuple[str, ...]] = []

    def fake_runner(args: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        captured_cmds.append(tuple(args))
        return 0, sample_ioreg, ""

    provider = MacOSIdleProvider(clock=_fixed_clock, runner=fake_runner)
    sig = provider.probe()
    assert captured_cmds == [("ioreg", "-c", "IOHIDSystem")]
    assert sig.source == "os_idle_macos"
    assert sig.healthy is True
    assert sig.idle_seconds == pytest.approx(45.25)
    assert sig.last_alive_utc == FIXED_NOW - timedelta(seconds=45.25)


def test_macos_idle_provider_multiple_hid_and_error_cases() -> None:
    multi_output = '"HIDIdleTime" = 90000000000\n"HIDIdleTime" = 12000000000\n'
    assert parse_macos_hid_idle_seconds(multi_output) == pytest.approx(12.0)

    assert MacOSIdleProvider(platform="linux").probe().healthy is False

    def missing_runner(_args: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        raise FileNotFoundError("ioreg not found")

    sig_missing = MacOSIdleProvider(runner=missing_runner).probe()
    assert sig_missing.healthy is False
    assert sig_missing.detail == "ioreg_not_found"

    def timeout_runner(args: Sequence[str], timeout: float) -> Tuple[int, str, str]:
        raise subprocess.TimeoutExpired(cmd=list(args), timeout=timeout)

    sig_timeout = MacOSIdleProvider(runner=timeout_runner).probe()
    assert sig_timeout.healthy is False
    assert sig_timeout.detail == "ioreg_timeout"

    sig_rc = MacOSIdleProvider(runner=lambda _a, _t: (1, "", "permission denied")).probe()
    assert sig_rc.healthy is False
    assert "ioreg_failed:rc=1" in sig_rc.detail

    sig_no_key = MacOSIdleProvider(runner=lambda _a, _t: (0, "no idle field here", "")).probe()
    assert sig_no_key.healthy is False
    assert sig_no_key.detail == "hid_idle_time_not_found"


# ---------------------------------------------------------------------------
# Linux DBus / GNOME Mutter / xprintidle / Headless tests
# ---------------------------------------------------------------------------


def test_linux_parsers() -> None:
    assert parse_dbus_idle_ms("(uint32 15500,)") == 15500
    assert parse_dbus_idle_ms("(uint64 987654,)") == 987654
    assert (
        parse_dbus_idle_ms(
            "method return time=1700000000.12 sender=:1.4 -> destination=:1.9 serial=7\n"
            "   uint32 22000\n"
        )
        == 22000
    )
    assert parse_dbus_idle_ms("(4321,)") == 4321
    assert parse_dbus_idle_ms("Error: ServiceUnknown") is None
    assert parse_xprintidle_ms("42500\n") == 42500
    assert parse_xprintidle_ms("couldn't open display") is None


def test_linux_idle_provider_headless_no_display() -> None:
    called = False

    def fail_if_called(_args: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        nonlocal called
        called = True
        return 0, "0", ""

    provider = LinuxIdleProvider(
        platform="linux",
        clock=_fixed_clock,
        runner=fail_if_called,
        env={},
    )
    sig = provider.probe()
    assert called is False
    assert sig.source == "os_idle_linux"
    assert sig.healthy is False
    assert sig.detail == "headless_no_display"


def test_linux_idle_provider_fallback_chain() -> None:
    # 1. Freedesktop ScreenSaver via gdbus succeeds directly
    def fdo_runner(args: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        if args[0] == "gdbus" and "org.freedesktop.ScreenSaver" in args:
            return 0, "(uint32 15500,)\n", ""
        return 1, "", "unexpected"

    sig1 = LinuxIdleProvider(
        platform="linux",
        clock=_fixed_clock,
        runner=fdo_runner,
        env={"DISPLAY": ":0"},
    ).probe()
    assert sig1.healthy is True
    assert sig1.idle_seconds == 15.5
    assert sig1.last_alive_utc == FIXED_NOW - timedelta(milliseconds=15500)
    assert "freedesktop_screensaver" in sig1.detail

    # 2. gdbus missing -> falls back to dbus-send for Freedesktop ScreenSaver
    def dbus_send_runner(args: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        if args[0] == "gdbus":
            raise FileNotFoundError("gdbus")
        if args[0] == "dbus-send" and any("org.freedesktop.ScreenSaver" in a for a in args):
            return 0, "method return time=12345.0 serial=9\n   uint32 22000\n", ""
        return 1, "", "fail"

    sig2 = LinuxIdleProvider(
        platform="linux",
        clock=_fixed_clock,
        runner=dbus_send_runner,
        env={"DISPLAY": ":0"},
    ).probe()
    assert sig2.healthy is True
    assert sig2.idle_seconds == 22.0
    assert "freedesktop_screensaver" in sig2.detail

    # 3. Freedesktop ScreenSaver fails -> falls back to GNOME Mutter on Wayland
    def mutter_runner(args: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        if "org.freedesktop.ScreenSaver" in args:
            return 1, "", "ServiceUnknown"
        if "org.gnome.Mutter.IdleMonitor" in args:
            return 0, "(uint64 60500,)\n", ""
        return 1, "", "fail"

    sig3 = LinuxIdleProvider(
        platform="linux",
        clock=_fixed_clock,
        runner=mutter_runner,
        env={"WAYLAND_DISPLAY": "wayland-0"},
    ).probe()
    assert sig3.healthy is True
    assert sig3.idle_seconds == 60.5
    assert "gnome_mutter" in sig3.detail

    # 4. Both DBus interfaces fail -> falls back to xprintidle
    def xprintidle_runner(args: Sequence[str], _timeout: float) -> Tuple[int, str, str]:
        if args[0] == "xprintidle":
            return 0, "42500\n", ""
        return 1, "", "dbus unavailable"

    sig4 = LinuxIdleProvider(
        platform="linux",
        clock=_fixed_clock,
        runner=xprintidle_runner,
        env={"DISPLAY": ":0"},
    ).probe()
    assert sig4.healthy is True
    assert sig4.idle_seconds == 42.5
    assert "xprintidle" in sig4.detail

    # 5. All backends fail -> graceful healthy=False
    sig5 = LinuxIdleProvider(
        platform="linux",
        clock=_fixed_clock,
        runner=lambda _a, _t: (1, "", "failed"),
        env={"DISPLAY": ":0"},
    ).probe()
    assert sig5.healthy is False
    assert "all_backends_failed" in sig5.detail


def test_create_os_idle_provider_selection() -> None:
    assert isinstance(create_os_idle_provider(platform="win32"), Win32IdleProvider)
    assert isinstance(create_os_idle_provider(platform="darwin"), MacOSIdleProvider)
    assert isinstance(create_os_idle_provider(platform="linux"), LinuxIdleProvider)

    exotic = create_os_idle_provider(platform="freebsd14")
    assert isinstance(exotic, ActivityProvider)
    sig = exotic.probe()
    assert sig.healthy is False
    assert "freebsd14" in sig.detail


# ---------------------------------------------------------------------------
# UMO matching, cmd_config discovery, and strict UTC parsing tests
# ---------------------------------------------------------------------------


def test_is_owner_private_umo_multiplatform() -> None:
    owners = {
        "10001",
        "tg_owner_1",
        "discord_user_42",
        "ou_lark_owner",
        "@alice:example.org",
        "alice",
    }
    assert is_owner_private_umo("onebot_qq:FriendMessage:10001", owners) is True
    assert is_owner_private_umo("telegram:FriendMessage:tg_owner_1", owners) is True
    assert is_owner_private_umo("discord:FriendMessage:discord_user_42", owners) is True
    assert is_owner_private_umo("lark:FriendMessage:ou_lark_owner", owners) is True
    assert is_owner_private_umo("matrix:FriendMessage:@alice:example.org", owners) is True
    assert is_owner_private_umo("webchat:FriendMessage:webchat!alice!conv-001", owners) is True
    assert is_owner_private_umo("webchat!alice!conv-001", owners) is True

    # Must NEVER match non-owners or GroupMessage UMOs
    assert is_owner_private_umo("onebot_qq:GroupMessage:10001", owners) is False
    assert is_owner_private_umo("telegram:GroupMessage:group_1001", owners) is False
    assert is_owner_private_umo("telegram:FriendMessage:stranger", owners) is False
    assert is_owner_private_umo("webchat:FriendMessage:webchat!bob!conv-001", owners) is False
    assert is_owner_private_umo("", owners) is False


def test_discover_owner_ids_from_config(tmp_path: Path) -> None:
    cfg = tmp_path / "cmd_config.json"
    cfg.write_text(
        json.dumps(
            {
                "admins_id": [
                    "astrbot",
                    "AstrBot",
                    "alice",
                    "ou_lark_owner",
                    "@alice:example.org",
                    10001,
                    "  ",
                    None,
                    "alice",
                ]
            }
        ),
        encoding="utf-8-sig",
    )
    owners = discover_owner_ids_from_config(cfg)
    assert owners == ["alice", "ou_lark_owner", "@alice:example.org", "10001"]
    assert discover_owner_ids_from_config(tmp_path / "missing.json") == []


def test_parse_sqlite_utc_strict_naive_utc() -> None:
    # Naive SQLite DateTime strings MUST always be parsed strictly as UTC, never local TZ
    dt1 = parse_sqlite_utc("2026-06-15 08:30:15.123456")
    assert dt1 == datetime(2026, 6, 15, 8, 30, 15, 123456, tzinfo=timezone.utc)
    assert dt1 is not None and dt1.tzinfo == timezone.utc

    dt2 = parse_sqlite_utc("2026-06-15 08:30:15")
    assert dt2 == datetime(2026, 6, 15, 8, 30, 15, tzinfo=timezone.utc)

    dt3 = parse_sqlite_utc("2026-06-15T16:30:15+08:00")
    assert dt3 == datetime(2026, 6, 15, 8, 30, 15, tzinfo=timezone.utc)

    dt4 = parse_sqlite_utc("2026-06-15 08:30:15.5")
    assert dt4 == datetime(2026, 6, 15, 8, 30, 15, 500000, tzinfo=timezone.utc)

    assert parse_sqlite_utc("not-a-timestamp") is None
    assert parse_sqlite_utc(None) is None


# ---------------------------------------------------------------------------
# AstrBotChatActivityProvider tests (zero false keepalives!)
# ---------------------------------------------------------------------------


def test_astrbot_chat_cron_and_subagent_never_cause_false_keepalive(tmp_path: Path) -> None:
    db_path = tmp_path / "data_v4.db"
    conn = _create_mock_astrbot_db(db_path)
    try:
        # Owner private conversation whose updated_at was bumped by cron to 11:55 UTC!
        conn.execute(
            "INSERT INTO conversations_v3 (conversation_id, umo, updated_at) VALUES (?, ?, ?)",
            ("conv-owner-dm", "telegram:FriendMessage:tg_owner_1", "2026-06-15 11:55:00"),
        )
        # Non-owner private conversation & group conversation
        conn.execute(
            "INSERT INTO conversations_v3 (conversation_id, umo, updated_at) VALUES (?, ?, ?)",
            ("conv-stranger", "telegram:FriendMessage:stranger_99", "2026-06-15 11:59:00"),
        )
        conn.execute(
            "INSERT INTO conversations_v3 (conversation_id, umo, updated_at) VALUES (?, ?, ?)",
            ("conv-group", "telegram:GroupMessage:group_1001", "2026-06-15 11:59:00"),
        )

        # Genuine owner turn at 09:00 UTC (agent)
        conn.execute(
            "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                "conv-owner-dm",
                "turn.started",
                json.dumps({"trigger": {"kind": "agent"}}),
                "2026-06-15 09:00:00",
            ),
        )
        # Newer autonomous cron / subagent / proactive / scheduled turns MUST be ignored!
        for kind, ts in (
            ("cron", "2026-06-15 11:55:00"),
            ("subagent", "2026-06-15 11:56:00"),
            ("proactive", "2026-06-15 11:57:00"),
            ("scheduled", "2026-06-15 11:58:00"),
        ):
            conn.execute(
                "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
                "VALUES (?, ?, ?, ?)",
                (
                    "conv-owner-dm",
                    "turn.started",
                    json.dumps({"trigger": {"kind": kind}}),
                    ts,
                ),
            )
        # Non-turn.started event at 11:59 UTC MUST be ignored!
        conn.execute(
            "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                "conv-owner-dm",
                "turn.completed",
                json.dumps({"trigger": {"kind": "agent"}}),
                "2026-06-15 11:59:00",
            ),
        )
        # Stranger DM and GroupMessage turn.started at 11:59 UTC MUST be ignored!
        conn.execute(
            "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                "conv-stranger",
                "turn.started",
                json.dumps({"trigger": {"kind": "agent"}}),
                "2026-06-15 11:59:00",
            ),
        )
        conn.execute(
            "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                "conv-group",
                "turn.started",
                json.dumps({"trigger": {"kind": "agent"}}),
                "2026-06-15 11:59:00",
            ),
        )
        # Corrupt JSON payload row must not crash or trigger false keepalive
        conn.execute(
            "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            ("conv-owner-dm", "turn.started", "{corrupt-json", "2026-06-15 11:59:30"),
        )
        conn.commit()
    finally:
        conn.close()

    provider = AstrBotChatActivityProvider(
        db_path=db_path,
        owner_ids=["tg_owner_1"],
        clock=_fixed_clock,
    )
    sig = provider.probe()
    assert sig.source == "astrbot_chat"
    assert sig.healthy is True
    # Must be 09:00 UTC (NOT 11:55/11:58/11:59!)
    assert sig.last_alive_utc == datetime(2026, 6, 15, 9, 0, 0, tzinfo=timezone.utc)
    assert sig.idle_seconds == 3 * 3600.0


def test_astrbot_chat_im_wake_and_webchat_and_group_history(tmp_path: Path) -> None:
    db_path = tmp_path / "data_v4.db"
    cfg_path = tmp_path / "cmd_config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "admins_id": [
                    "astrbot",
                    "alice",
                    "discord_user_42",
                    "ou_lark_owner",
                    "@alice:example.org",
                ]
            }
        ),
        encoding="utf-8",
    )

    conn = _create_mock_astrbot_db(db_path, conv_id_col="cid")
    try:
        # WebChat owner session using `im_wake` trigger
        conn.execute(
            "INSERT INTO conversations_v3 (cid, umo, updated_at) VALUES (?, ?, ?)",
            ("wc-1", "webchat:FriendMessage:webchat!alice!conv-88", "2026-06-15 10:30:00"),
        )
        conn.execute(
            "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                "wc-1",
                "turn.started",
                json.dumps({"trigger": {"kind": "im_wake"}}),
                "2026-06-15 10:30:00",
            ),
        )

        # Group chat owner message in platform_message_history (non-numeric Lark ID!)
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                "lark",
                "oc_group_1001",
                "ou_lark_owner",
                "Owner",
                json.dumps({"type": "user", "message": [{"type": "plain", "text": "hello"}]}),
                "2026-06-15 11:15:00",
            ),
        )
        # Newer bot reply & stranger message & malformed JSON in history MUST be ignored!
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                "lark",
                "oc_group_1001",
                "ou_lark_owner",
                "Bot",
                json.dumps({"type": "bot", "message": "auto reply"}),
                "2026-06-15 11:50:00",
            ),
        )
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                "discord",
                "guild_chan_99",
                "other_member_7",
                "Other",
                json.dumps({"role": "user", "text": "hi"}),
                "2026-06-15 11:55:00",
            ),
        )
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                "discord",
                "guild_chan_99",
                "discord_user_42",
                "Owner",
                "not valid { json at all",
                "2026-06-15 11:58:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    # Auto-discovers owner IDs from cmd_config.json via data_dir
    provider = AstrBotChatActivityProvider(data_dir=tmp_path, clock=_fixed_clock)
    sig = provider.probe()
    assert sig.healthy is True
    assert sig.last_alive_utc == datetime(2026, 6, 15, 11, 15, 0, tzinfo=timezone.utc)
    assert sig.idle_seconds == 45 * 60.0
    assert "platform_message_history" in sig.detail

    # Now insert a newer WebChat im_wake event -> conversation_events wins max()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                "wc-1",
                "turn.started",
                json.dumps({"trigger": {"kind": "im_wake"}}),
                "2026-06-15 11:40:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    sig2 = provider.probe()
    assert sig2.healthy is True
    assert sig2.last_alive_utc == datetime(2026, 6, 15, 11, 40, 0, tzinfo=timezone.utc)
    assert sig2.idle_seconds == 20 * 60.0
    assert "conversation_events" in sig2.detail


def test_astrbot_chat_reads_live_wal_and_special_path_chars(tmp_path: Path) -> None:
    # Directory containing space and '#' tests proper RFC-3986 URI encoding for mode=ro
    special_dir = tmp_path / "astrbot data #1"
    db_path = special_dir / "data_v4.db"
    writer = _create_mock_astrbot_db(db_path, wal_mode=True)
    try:
        writer.execute(
            "INSERT INTO conversations_v3 (conversation_id, umo) VALUES (?, ?)",
            ("c1", "matrix:FriendMessage:@alice:example.org"),
        )
        writer.execute(
            "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            ("c1", "turn.started", "{}", "2026-06-15 10:00:00"),
        )
        writer.commit()

        provider = AstrBotChatActivityProvider(
            db_path=db_path,
            owner_ids=["@alice:example.org"],
            clock=_fixed_clock,
        )
        assert provider.probe().last_alive_utc == datetime(
            2026, 6, 15, 10, 0, 0, tzinfo=timezone.utc
        )

        # Keep writer open (no WAL checkpoint!) and commit a fresher turn to WAL
        writer.execute(
            "INSERT INTO conversation_events (conversation_id, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            ("c1", "turn.started", None, "2026-06-15 11:50:00"),
        )
        writer.commit()

        # Because we use mode=ro WITHOUT immutable=1, the WAL write is immediately visible!
        sig = provider.probe()
        assert sig.healthy is True
        assert sig.last_alive_utc == datetime(2026, 6, 15, 11, 50, 0, tzinfo=timezone.utc)
        assert sig.idle_seconds == 600.0
    finally:
        writer.close()


def test_astrbot_chat_graceful_degradation_missing_tables_and_locked_db(tmp_path: Path) -> None:
    # 1. Missing DB
    missing_sig = AstrBotChatActivityProvider(
        db_path=tmp_path / "nonexistent.db",
        owner_ids=["alice"],
    ).probe()
    assert missing_sig.healthy is False
    assert missing_sig.detail == "db_not_found"

    # 2. Only placeholder "astrbot" in cmd_config.json and no explicit owner_ids
    only_placeholder_dir = tmp_path / "placeholder"
    only_placeholder_dir.mkdir()
    _create_mock_astrbot_db(only_placeholder_dir / "data_v4.db").close()
    (only_placeholder_dir / "cmd_config.json").write_text(
        json.dumps({"admins_id": ["astrbot"]}),
        encoding="utf-8",
    )
    no_owner_sig = AstrBotChatActivityProvider(data_dir=only_placeholder_dir).probe()
    assert no_owner_sig.healthy is False
    assert no_owner_sig.detail == "no_owner_ids_configured"

    # 3. Empty DB with missing tables
    empty_db = tmp_path / "empty.db"
    sqlite3.connect(str(empty_db)).close()
    missing_tbl_sig = AstrBotChatActivityProvider(db_path=empty_db, owner_ids=["alice"]).probe()
    assert missing_tbl_sig.healthy is False
    assert missing_tbl_sig.detail == "missing_required_tables"

    # 4. Older schema with ONLY platform_message_history + explicit role column
    legacy_db = tmp_path / "legacy.db"
    conn = _create_mock_astrbot_db(
        legacy_db,
        include_events=False,
        include_history=True,
        history_extra_cols="role TEXT",
    )
    try:
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, content, created_at, role) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("telegram", "grp_1", "alice", "plain text message", "2026-06-15 11:30:00", "user"),
        )
        conn.commit()
    finally:
        conn.close()

    legacy_sig = AstrBotChatActivityProvider(
        db_path=legacy_db,
        owner_ids=["alice"],
        clock=_fixed_clock,
    ).probe()
    assert legacy_sig.healthy is True
    assert legacy_sig.last_alive_utc == datetime(2026, 6, 15, 11, 30, 0, tzinfo=timezone.utc)

    # 5. Exclusively locked DB returns healthy=False without crashing
    locked_db = tmp_path / "locked.db"
    lock_conn = _create_mock_astrbot_db(locked_db, wal_mode=False)
    try:
        lock_conn.isolation_level = None
        lock_conn.execute("BEGIN EXCLUSIVE")
        locked_sig = AstrBotChatActivityProvider(
            db_path=locked_db,
            owner_ids=["alice"],
            timeout_seconds=0.05,
        ).probe()
        assert locked_sig.source == "astrbot_chat"
        assert locked_sig.healthy is False
        assert "db_locked" in locked_sig.detail
        lock_conn.execute("ROLLBACK")
    finally:
        lock_conn.close()


# ---------------------------------------------------------------------------
# ManualKeepaliveProvider & CompositeActivityProvider tests
# ---------------------------------------------------------------------------


def test_manual_keepalive_provider() -> None:
    provider = ManualKeepaliveProvider(clock=_fixed_clock)
    empty_sig = provider.probe()
    assert empty_sig.source == "manual_keepalive"
    assert empty_sig.healthy is True
    assert empty_sig.last_alive_utc is None

    t1 = datetime(2026, 6, 15, 11, 0, 0, tzinfo=timezone.utc)
    t_older = datetime(2026, 6, 15, 10, 0, 0, tzinfo=timezone.utc)
    provider.record_keepalive(t1, detail="webhook")
    provider.record_keepalive(t_older, detail="stale")  # must not move backwards
    sig = provider.probe()
    assert sig.healthy is True
    assert sig.last_alive_utc == t1
    assert sig.idle_seconds == 3600.0
    assert sig.detail == "webhook"

    # Dynamic state getter overrides when newer
    t_newer = "2026-06-15T11:45:00Z"
    dynamic = ManualKeepaliveProvider(
        last_alive_utc=t1,
        getter=lambda: t_newer,
        clock=_fixed_clock,
    )
    sig_dyn = dynamic.probe()
    assert sig_dyn.last_alive_utc == datetime(2026, 6, 15, 11, 45, 0, tzinfo=timezone.utc)
    assert sig_dyn.idle_seconds == 900.0

    # Broken getter returns healthy=False safely
    broken = ManualKeepaliveProvider(
        getter=lambda: (_ for _ in ()).throw(RuntimeError("state unavailable")),
        clock=_fixed_clock,
    )
    assert broken.probe().healthy is False


def test_composite_activity_provider_picks_freshest_and_isolates_failures() -> None:
    class _ExplodingProvider(ActivityProvider):
        @property
        def name(self) -> str:
            return "exploding"

        def probe(self) -> ActivitySignal:
            raise RuntimeError("boom")

    class _StaticProvider(ActivityProvider):
        def __init__(self, provider_name: str, signal: ActivitySignal) -> None:
            self._name = provider_name
            self._signal = signal

        @property
        def name(self) -> str:
            return self._name

        def probe(self) -> ActivitySignal:
            return self._signal

    t_old = datetime(2026, 6, 15, 8, 0, 0, tzinfo=timezone.utc)
    t_freshest = datetime(2026, 6, 15, 11, 55, 0, tzinfo=timezone.utc)
    t_unhealthy_future = datetime(2026, 6, 15, 11, 59, 0, tzinfo=timezone.utc)

    composite = CompositeActivityProvider(
        providers=[
            _ExplodingProvider(),
            _StaticProvider(
                "os_idle_win32",
                ActivitySignal(
                    source="os_idle_win32",
                    last_alive_utc=t_old,
                    idle_seconds=14400.0,
                    healthy=True,
                ),
            ),
            _StaticProvider(
                "unhealthy_with_ts",
                ActivitySignal(
                    source="unhealthy_with_ts",
                    last_alive_utc=t_unhealthy_future,
                    healthy=False,
                    detail="ignored_because_unhealthy",
                ),
            ),
            _StaticProvider(
                "astrbot_chat",
                ActivitySignal(
                    source="astrbot_chat",
                    last_alive_utc=t_freshest,
                    idle_seconds=300.0,
                    healthy=True,
                    detail="source=conversation_events",
                ),
            ),
            ManualKeepaliveProvider(clock=_fixed_clock),  # healthy but no timestamp yet
        ],
        clock=_fixed_clock,
    )

    winner, breakdown = composite.probe_with_breakdown()
    assert len(breakdown) == 5
    assert breakdown[0].source == "exploding"
    assert breakdown[0].healthy is False
    assert "provider_error:RuntimeError" in breakdown[0].detail

    assert winner.source == "astrbot_chat"
    assert winner.healthy is True
    assert winner.last_alive_utc == t_freshest
    assert composite.probe() == winner

    # All unhealthy -> returns unhealthy composite signal without raising
    all_bad = CompositeActivityProvider([_ExplodingProvider()])
    bad_sig = all_bad.probe()
    assert bad_sig.healthy is False
    assert bad_sig.last_alive_utc is None
    assert "all_providers_unhealthy" in bad_sig.detail

    # Healthy but empty timestamps -> healthy=True with last_alive_utc=None
    empty_healthy = CompositeActivityProvider([ManualKeepaliveProvider(clock=_fixed_clock)])
    eh_sig = empty_healthy.probe()
    assert eh_sig.healthy is True
    assert eh_sig.last_alive_utc is None

    # Empty provider list -> healthy=False
    empty_comp = CompositeActivityProvider([])
    assert empty_comp.probe().healthy is False
    assert empty_comp.probe().detail == "no_providers_configured"


def test_astrbot_chat_readonly_enforcement_mixed_ts_and_empty_activity(tmp_path: Path) -> None:
    db_path = tmp_path / "data_v4.db"
    conn = _create_mock_astrbot_db(db_path)
    try:
        # Empty DB tables -> healthy=True with last_alive_utc=None
        provider = AstrBotChatActivityProvider(
            db_path=db_path,
            owner_ids=["discord_user_42"],
            clock=_fixed_clock,
        )
        empty_sig = provider.probe()
        assert empty_sig.healthy is True
        assert empty_sig.last_alive_utc is None
        assert "no_owner_activity_found" in empty_sig.detail

        # Verify _open_readonly strictly blocks writes (mode=ro + query_only=ON)
        ro_conn = provider._open_readonly(db_path)
        try:
            with pytest.raises(sqlite3.OperationalError):
                ro_conn.execute("CREATE TABLE should_fail (x INT)")
        finally:
            ro_conn.close()

        # Mixed ISO 'T' (10:00) vs space (11:30) proves julianday ordering beats ASCII sort
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (
                "discord",
                "chan_1",
                "discord_user_42",
                json.dumps({"role": "user", "text": "older T format"}),
                "2026-06-15T10:00:00",
            ),
        )
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (
                "discord",
                "chan_1",
                "discord_user_42",
                json.dumps({"role": "user", "text": "newer space format"}),
                "2026-06-15 11:30:00",
            ),
        )
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, content, created_at) VALUES (?, ?, ?, ?, ?)",
            (
                "discord",
                "chan_1",
                "discord_user_42",
                json.dumps({"role": "assistant", "text": "must ignore assistant"}),
                "2026-06-15 11:59:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    sig = provider.probe()
    assert sig.healthy is True
    assert sig.last_alive_utc == datetime(2026, 6, 15, 11, 30, 0, tzinfo=timezone.utc)
    assert sig.idle_seconds == 1800.0


def test_astrbot_chat_v4305_id_conversation_ref_join(tmp_path: Path) -> None:
    """Regression: AstrBot 4.30.5 conversations_v3(id) == conversation_events(conversation_ref)."""
    assert AstrBotChatActivityProvider._CONV_JOIN_CANDIDATES[0] == ("id", "conversation_ref")

    db_path = tmp_path / "data_v4.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE conversations_v3 (
                id INTEGER PRIMARY KEY,
                conversation_id TEXT NOT NULL,
                umo TEXT NOT NULL,
                updated_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE conversation_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_ref INTEGER NOT NULL,
                type TEXT NOT NULL,
                payload TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        insert_conv_sql = (
            "INSERT INTO conversations_v3 (id, conversation_id, umo, updated_at) "
            "VALUES (?, ?, ?, ?)"
        )
        conn.execute(
            insert_conv_sql,
            (101, "uuid-owner-dm", "telegram:FriendMessage:tg_owner_1", "2026-06-15 11:59:00"),
        )
        conn.execute(
            insert_conv_sql,
            (102, "uuid-stranger-dm", "telegram:FriendMessage:stranger_9", "2026-06-15 11:59:00"),
        )
        conn.execute(
            insert_conv_sql,
            (103, "uuid-group-chat", "telegram:GroupMessage:grp_1", "2026-06-15 11:59:00"),
        )

        # Genuine owner turn via conversation_ref -> conversations_v3.id
        conn.execute(
            "INSERT INTO conversation_events (conversation_ref, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                101,
                "turn.started",
                json.dumps({"trigger": {"kind": "agent"}}),
                "2026-06-15 10:42:17.500000",
            ),
        )
        # Autonomous cron turn on owner DM must be ignored
        conn.execute(
            "INSERT INTO conversation_events (conversation_ref, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                101,
                "turn.started",
                json.dumps({"trigger": {"kind": "cron"}}),
                "2026-06-15 11:55:00.000000",
            ),
        )
        # Newer stranger DM and group chat turns must be ignored
        conn.execute(
            "INSERT INTO conversation_events (conversation_ref, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                102,
                "turn.started",
                json.dumps({"trigger": {"kind": "agent"}}),
                "2026-06-15 11:58:00.000000",
            ),
        )
        conn.execute(
            "INSERT INTO conversation_events (conversation_ref, type, payload, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                103,
                "turn.started",
                json.dumps({"trigger": {"kind": "im_wake"}}),
                "2026-06-15 11:59:00.000000",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    provider = AstrBotChatActivityProvider(
        db_path=db_path,
        owner_ids=["tg_owner_1"],
        clock=_fixed_clock,
    )
    sig = provider.probe()
    assert sig.healthy is True
    assert sig.last_alive_utc == datetime(2026, 6, 15, 10, 42, 17, 500000, tzinfo=timezone.utc)
    assert "source=conversation_events" in sig.detail
