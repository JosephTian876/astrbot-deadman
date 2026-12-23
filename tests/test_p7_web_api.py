"""Tests for Phase 7 Wave 2 Web Console backend upgrades.

Covers:
1. Safe nested static asset serving (css/*, js/**/*), MIME types, strict CSP,
   frozen PyInstaller bundle resolution, and airtight 403 path traversal blocking.
2. POST /api/config full-replace semantics for archive.astrbot.plugin_policies,
   whitelist_groups, private_whitelist, and private_chat_policy validation/roundtrip.
3. GET /api/discover?include_private=0 vs 1 (and data_dir/path aliases + POST /api/discover)
   enforcing zero-owner-ID leak default on real AstrBot fixtures.
4. Enriched DemoBackend discovery metadata, orphan leftovers, inactive group,
   structured_warnings, private_chats opt-in, Gate 3 audit policy reflection, and
   config round-trip.
5. pyproject.toml package-data globs for modular web/ui assets.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import pytest

from astrbot_deadman.core.config import DeadmanConfig, load_config, save_config
from astrbot_deadman.core.controller import DeadmanController
from astrbot_deadman.core.interfaces import ActivityProvider, SchedulerProvider, SecretStore
from astrbot_deadman.core.models import (
    ActivitySignal,
    LocalRuntimeState,
    format_utc_datetime,
)
from astrbot_deadman.web.server import (
    SESSION_COOKIE_NAME,
    DeadmanWebServer,
    get_bundle_ui_dir,
)

# ---------------------------------------------------------------------------
# Local Test Helpers
# ---------------------------------------------------------------------------


class _MemorySecretStore(SecretStore):
    def __init__(self, initial: Optional[Mapping[str, str]] = None) -> None:
        self._data: Dict[str, str] = dict(initial or {})

    @property
    def name(self) -> str:
        return "memory_test"

    def available(self) -> bool:
        return True

    def get(self, key: str) -> Optional[str]:
        return self._data.get(key)

    def set(self, key: str, value: str) -> None:
        self._data[key] = value

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def exists(self, key: str) -> bool:
        return bool(self._data.get(key))


class _FakeScheduler(SchedulerProvider):
    @property
    def name(self) -> str:
        return "fake"

    def inspect(self) -> List[Dict[str, Any]]:
        return []

    def install(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        return True, "ok"

    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        return True, "ok"


def _http(
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    json_body: Optional[Mapping[str, Any]] = None,
    cookie: Optional[str] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15.0)
    req_headers: Dict[str, str] = {"Host": f"127.0.0.1:{port}"}
    if cookie:
        req_headers["Cookie"] = cookie
    if headers:
        req_headers.update(headers)

    body_bytes: Optional[bytes] = None
    if json_body is not None:
        body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        req_headers["Content-Type"] = "application/json; charset=utf-8"
        req_headers["Content-Length"] = str(len(body_bytes))
    elif method.upper() == "POST":
        body_bytes = b"{}"
        req_headers["Content-Type"] = "application/json; charset=utf-8"
        req_headers["Content-Length"] = "2"

    try:
        conn.putrequest(method.upper(), path, skip_host=True)
        for k, v in req_headers.items():
            conn.putheader(k, v)
        conn.endheaders(body_bytes)
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


def _bootstrap_session(port: int) -> Tuple[str, str, Dict[str, Any]]:
    st, hdrs, raw = _http(port, "GET", "/api/bootstrap")
    assert st == 200
    jar: SimpleCookie[str] = SimpleCookie()
    jar.load(hdrs.get("set-cookie", ""))
    morsel = jar.get(SESSION_COOKIE_NAME)
    assert morsel is not None
    cookie = f"{SESSION_COOKIE_NAME}={morsel.value}"
    payload = json.loads(raw)
    assert payload["csrf_token"]
    return cookie, payload["csrf_token"], payload


def _make_cfg(tmp_path: Path) -> Tuple[DeadmanConfig, Path]:
    cfg_path = tmp_path / "config.json"
    cfg = DeadmanConfig(base_dir=tmp_path)
    cfg.github.allow_gh_cli_fallback = False
    save_config(cfg, cfg_path, validate=False)
    return cfg, cfg_path


def _create_minimal_astrbot_data(data_dir: Path) -> None:
    """Create a minimal AstrBot data/ dir with group, owner DM, friend DM & WebChat."""
    data_dir.mkdir(parents=True, exist_ok=True)
    cmd_cfg = {
        "admins_id": ["99887766"],
        "astrbot_version": "4.31.2",
        "platform": [
            {"id": "onebot_qq", "type": "aiocqhttp", "enable": True},
            {"id": "qq_disabled", "type": "qq_official", "enable": False},
        ],
    }
    (data_dir / "cmd_config.json").write_text(
        json.dumps(cmd_cfg, ensure_ascii=False), encoding="utf-8"
    )

    db_path = data_dir / "data_v4.db"
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            """
            CREATE TABLE platform_message_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                platform_id TEXT,
                user_id TEXT,
                sender_id TEXT,
                sender_name TEXT,
                content TEXT
            );
            CREATE TABLE platform_sessions (
                session_id TEXT,
                platform_id TEXT,
                is_group INTEGER,
                display_name TEXT
            );
            CREATE TABLE conversations_v3 (
                conversation_id TEXT,
                umo TEXT,
                title TEXT
            );
            """
        )
        # 1 active group + 1 owner DM + 1 friend DM + 1 WebChat thread
        conn.executemany(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content) VALUES (?, ?, ?, ?, ?)",
            [
                ("onebot_qq", "onebot_qq:GroupMessage:100200300", "55443322", "Alice", "hello"),
                ("onebot_qq", "onebot_qq:FriendMessage:99887766", "99887766", "Owner", "hi bot"),
                ("onebot_qq", "onebot_qq:FriendMessage:55443322", "55443322", "Alice", "dm msg"),
            ],
        )
        conn.executemany(
            "INSERT INTO platform_sessions (session_id, platform_id, is_group, display_name) "
            "VALUES (?, ?, ?, ?)",
            [
                ("onebot_qq:GroupMessage:100200300", "onebot_qq", 1, "Core Study Group"),
                ("onebot_qq:FriendMessage:99887766", "onebot_qq", 0, "Owner Personal"),
                ("onebot_qq:FriendMessage:55443322", "onebot_qq", 0, "Alice DM"),
            ],
        )
        conn.executemany(
            "INSERT INTO conversations_v3 (conversation_id, umo, title) VALUES (?, ?, ?)",
            [
                ("cid-grp-1", "onebot_qq:GroupMessage:100200300", "Group Topic"),
                ("cid-owner-1", "onebot_qq:FriendMessage:99887766", "Owner Chat"),
                ("cid-friend-1", "onebot_qq:FriendMessage:55443322", "Friend Chat"),
                (
                    "cid-webchat-1",
                    "webchat:FriendMessage:webchat!alice!cid7788",
                    "WebChat Notebook",
                ),
            ],
        )
        conn.commit()


# ---------------------------------------------------------------------------
# 1. Nested Static Asset Serving & Traversal Security
# ---------------------------------------------------------------------------


def test_nested_static_assets_mime_csp_and_traversal_security(tmp_path: Path) -> None:
    ui_dir = tmp_path / "ui"
    (ui_dir / "css").mkdir(parents=True)
    (ui_dir / "js" / "ui").mkdir(parents=True)
    (ui_dir / "js" / "components").mkdir(parents=True)
    (ui_dir / "js" / "views").mkdir(parents=True)
    (ui_dir / "other").mkdir(parents=True)
    (ui_dir / "css" / ".hidden").mkdir(parents=True)

    # Root + modular assets
    (ui_dir / "index.html").write_text("<!doctype html><html><body>OK</body></html>", "utf-8")
    (ui_dir / "styles.css").write_text("@import './css/tokens.css';\n", "utf-8")
    (ui_dir / "app.js").write_text("console.log('legacy');\n", "utf-8")
    (ui_dir / "favicon.svg").write_text("<svg></svg>", "utf-8")
    (ui_dir / "favicon.ico").write_bytes(b"\x00\x00\x01\x00")
    (ui_dir / "manifest.json").write_text('{"name":"deadman"}', "utf-8")
    (ui_dir / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (ui_dir / "css" / "tokens.css").write_text(":root { --bg: #000; }\n", "utf-8")
    (ui_dir / "js" / "main.js").write_text("export const ok = true;\n", "utf-8")
    (ui_dir / "js" / "ui" / "modal.js").write_text("export function openModal() {}\n", "utf-8")
    (ui_dir / "js" / "components" / "scope-picker.js").write_text(
        "export function mountScopePicker() {}\n", "utf-8"
    )
    (ui_dir / "js" / "views" / "overview.js").write_text(
        "export function renderOverview() {}\n", "utf-8"
    )

    # Non-allowlisted files & hidden files that MUST NOT be served
    (ui_dir / "__init__.py").write_text("# package marker\n", "utf-8")
    (ui_dir / "js" / "secret.py").write_text("SECRET = 'nope'\n", "utf-8")
    (ui_dir / "other" / "disallowed.js").write_text("console.log('blocked');\n", "utf-8")
    (ui_dir / ".env").write_text("TOKEN=secret\n", "utf-8")
    (ui_dir / "js" / ".hidden.js").write_text("console.log('hidden');\n", "utf-8")
    (ui_dir / "css" / ".hidden" / "leak.css").write_text("body{}\n", "utf-8")

    # Outside file for traversal/symlink testing
    outside_secret = tmp_path / "outside_secret.json"
    outside_secret.write_text('{"secret":"top-secret"}', "utf-8")
    symlink_created = False
    symlink_target = ui_dir / "js" / "escape_link.js"
    try:
        os.symlink(outside_secret, symlink_target)
        symlink_created = True
    except OSError:
        symlink_created = False

    cfg, cfg_path = _make_cfg(tmp_path)
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        ui_dir=ui_dir,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_FakeScheduler(),
        write_meta_file=False,
    ) as srv:
        # 1. Valid root & nested assets serve 200 with exact Content-Type and strict CSP
        valid_cases = [
            ("/", "text/html; charset=utf-8", b"<html>"),
            ("/index.html", "text/html; charset=utf-8", b"<html>"),
            ("/styles.css", "text/css; charset=utf-8", b"tokens.css"),
            ("/app.js", "application/javascript; charset=utf-8", b"legacy"),
            ("/favicon.svg", "image/svg+xml", b"<svg>"),
            ("/favicon.ico", "image/x-icon", b"\x00\x00\x01\x00"),
            ("/manifest.json", "application/json; charset=utf-8", b"deadman"),
            ("/logo.png", "image/png", b"\x89PNG"),
            ("/css/tokens.css", "text/css; charset=utf-8", b"--bg"),
            ("/js/main.js", "application/javascript; charset=utf-8", b"export const ok"),
            ("/js/ui/modal.js", "application/javascript; charset=utf-8", b"openModal"),
            (
                "/js/components/scope-picker.js",
                "application/javascript; charset=utf-8",
                b"mountScopePicker",
            ),
            (
                "/js/views/overview.js",
                "application/javascript; charset=utf-8",
                b"renderOverview",
            ),
        ]
        for route, expected_ct, snippet in valid_cases:
            st, hdrs, raw = _http(srv.port, "GET", route)
            assert st == 200, f"Expected 200 for {route}, got {st}"
            assert hdrs["content-type"] == expected_ct
            assert "script-src 'self'" in hdrs["content-security-policy"]
            assert hdrs["x-content-type-options"] == "nosniff"
            assert hdrs["x-frame-options"] == "DENY"
            assert snippet in raw

        # 2. Traversal, encoded traversal, backslash, null byte, hidden segments, drive colon -> 403
        forbidden_cases = [
            "/..%2fconfig.json",
            "/%2e%2e/config.json",
            "/%252e%252e%252fconfig.json",
            "/js/..%2f..%2fconfig.json",
            "/js/ui/../../../outside_secret.json",
            "/css/..\\..\\config.json",
            "/js%5c..%5cconfig.json",
            "/js/main.js%00.js",
            "/.env",
            "/js/.hidden.js",
            "/css/.hidden/leak.css",
            "/js/./main.js",
            "/C:/Windows/win.ini",
            "/js/C:/evil.js",
        ]
        if symlink_created:
            forbidden_cases.append("/js/escape_link.js")

        for bad_route in forbidden_cases:
            st, _, body = _http(srv.port, "GET", bad_route)
            assert st == 403, f"Expected 403 for {bad_route}, got {st} ({body!r})"
            assert b"top-secret" not in body

        # 3. Missing normal files, disallowed subdirs, and non-allowlisted extensions -> 404
        not_found_cases = [
            "/__init__.py",
            "/js/secret.py",
            "/other/disallowed.js",
            "/js/views/nonexistent.js",
            "/css/nonexistent.css",
            "/js/",
            "/js//main.js",
            "/missing-page",
        ]
        for missing_route in not_found_cases:
            st, _, body = _http(srv.port, "GET", missing_route)
            assert st == 404, f"Expected 404 for {missing_route}, got {st} ({body!r})"

        # Missing favicon.ico returns 404 cleanly
        (ui_dir / "favicon.ico").unlink()
        st_ico, _, _ = _http(srv.port, "GET", "/favicon.ico")
        assert st_ico == 404


def test_real_ui_tree_and_frozen_bundle_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Real bundled Wave 1 assets load directly via default ui_dir
    cfg, cfg_path = _make_cfg(tmp_path)
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_FakeScheduler(),
        write_meta_file=False,
    ) as srv:
        for asset_path, expected_ct in (
            ("/css/tokens.css", "text/css; charset=utf-8"),
            ("/js/api.js", "application/javascript; charset=utf-8"),
            ("/js/store.js", "application/javascript; charset=utf-8"),
            ("/js/ui/modal.js", "application/javascript; charset=utf-8"),
        ):
            st, hdrs, raw = _http(srv.port, "GET", asset_path)
            assert st == 200, f"Bundled asset {asset_path} returned {st}"
            assert hdrs["content-type"] == expected_ct
            assert len(raw) > 20

    # Frozen PyInstaller _MEIPASS simulation
    fake_meipass = tmp_path / "_meipass"
    frozen_ui = fake_meipass / "web" / "ui" / "js" / "views"
    frozen_ui.mkdir(parents=True)
    (frozen_ui / "overview.js").write_text("export const frozen = 1;\n", "utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_meipass), raising=False)

    resolved = get_bundle_ui_dir()
    assert resolved == (fake_meipass / "web" / "ui").resolve()
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_FakeScheduler(),
        write_meta_file=False,
    ) as srv_frozen:
        st_f, hdrs_f, raw_f = _http(srv_frozen.port, "GET", "/js/views/overview.js")
        assert st_f == 200
        assert hdrs_f["content-type"] == "application/javascript; charset=utf-8"
        assert b"frozen = 1" in raw_f


# ---------------------------------------------------------------------------
# 2. POST /api/config Full-Replace Semantics & Private Policy Roundtrip
# ---------------------------------------------------------------------------


def test_config_replace_semantics_and_private_policy_roundtrip(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.archive.astrbot.plugin_policies = {
        "plugin_keep": "exclude",
        "plugin_delete": "generic_scrub",
        "plugin_reset": "rule",
    }
    cfg.archive.astrbot.whitelist_groups = ["group_a", "group_b"]
    cfg.archive.astrbot.private_chat_policy = "strip_all"
    cfg.archive.astrbot.private_whitelist = ["onebot_qq:FriendMessage:10001"]
    save_config(cfg, cfg_path)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_FakeScheduler(),
        write_meta_file=False,
    ) as srv:
        cookie, csrf, boot0 = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # Initial _serialize_config_with_flags() exposes private_chat_policy & private_whitelist
        ab0 = boot0["config"]["archive"]["astrbot"]
        assert ab0["private_chat_policy"] == "strip_all"
        assert ab0["private_whitelist"] == ["onebot_qq:FriendMessage:10001"]
        assert ab0["plugin_policies"] == {
            "plugin_keep": "exclude",
            "plugin_delete": "generic_scrub",
            "plugin_reset": "rule",
        }

        # Partial update omitting plugin_policies preserves existing policies
        st1, _, raw1 = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"archive": {"astrbot": {"data_dir": str(tmp_path)}}},
        )
        assert st1 == 200
        assert json.loads(raw1)["config"]["archive"]["astrbot"]["plugin_policies"] == {
            "plugin_keep": "exclude",
            "plugin_delete": "generic_scrub",
            "plugin_reset": "rule",
        }

        # Sending plugin_policies REPLACES outright so omitted keys are deleted!
        st2, _, raw2 = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "archive": {
                    "astrbot": {
                        "plugin_policies": {"plugin_keep": "holdback"},
                        "whitelist_groups": ["group_c"],
                        "private_chat_policy": "whitelist_only",
                        "private_whitelist": [
                            "onebot_qq:FriendMessage:20002",
                            "webchat:FriendMessage:webchat!alice!cid99",
                        ],
                    }
                }
            },
        )
        assert st2 == 200
        ab2 = json.loads(raw2)["config"]["archive"]["astrbot"]
        assert ab2["plugin_policies"] == {"plugin_keep": "holdback"}
        assert "plugin_delete" not in ab2["plugin_policies"]
        assert "plugin_reset" not in ab2["plugin_policies"]
        assert ab2["whitelist_groups"] == ["group_c"]
        assert ab2["private_chat_policy"] == "whitelist_only"
        assert ab2["private_whitelist"] == [
            "onebot_qq:FriendMessage:20002",
            "webchat:FriendMessage:webchat!alice!cid99",
        ]

        # Persisted on disk identically
        reloaded = load_config(cfg_path)
        assert reloaded.archive.astrbot.plugin_policies == {"plugin_keep": "holdback"}
        assert reloaded.archive.astrbot.whitelist_groups == ["group_c"]
        assert reloaded.archive.astrbot.private_chat_policy == "whitelist_only"
        assert reloaded.archive.astrbot.private_whitelist == [
            "onebot_qq:FriendMessage:20002",
            "webchat:FriendMessage:webchat!alice!cid99",
        ]

        # Clearing plugin_policies to {} & switching private_chat_policy to keep_all
        st3, _, raw3 = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "archive": {
                    "astrbot": {
                        "plugin_policies": {},
                        "whitelist_groups": [],
                        "private_chat_policy": "keep_all",
                        "private_whitelist": [],
                    }
                }
            },
        )
        assert st3 == 200
        ab3 = json.loads(raw3)["config"]["archive"]["astrbot"]
        assert ab3["plugin_policies"] == {}
        assert ab3["whitelist_groups"] == []
        assert ab3["private_chat_policy"] == "keep_all"
        assert ab3["private_whitelist"] == []

        # Invalid private_chat_policy fails validation with 400 and preserves disk state
        st4, _, raw4 = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"archive": {"astrbot": {"private_chat_policy": "leak_everything"}}},
        )
        assert st4 == 400
        assert json.loads(raw4)["error"] == "validation_error"
        assert load_config(cfg_path).archive.astrbot.private_chat_policy == "keep_all"


# ---------------------------------------------------------------------------
# 3. GET & POST /api/discover with include_private=0 vs 1 (Zero-Owner Default)
# ---------------------------------------------------------------------------


def test_discover_api_include_private_query_and_zero_owner_leak_default(tmp_path: Path) -> None:
    astrbot_data = tmp_path / "astrbot_data"
    _create_minimal_astrbot_data(astrbot_data)

    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.archive.astrbot.data_dir = str(astrbot_data)
    save_config(cfg, cfg_path)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_FakeScheduler(),
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # Default (no include_private), include_private=0, include_private=false -> ZERO raw IDs
        for query in (
            f"/api/discover?adapter=astrbot&data_dir={astrbot_data}",
            f"/api/discover?adapter=astrbot&data_dir={astrbot_data}&include_private=0",
            f"/api/discover?adapter=astrbot&path={astrbot_data}&include_private=false",
        ):
            st, _, raw = _http(srv.port, "GET", query, cookie=cookie)
            assert st == 200
            raw_text = raw.decode("utf-8")
            data = json.loads(raw_text)
            disc = data["discovery"]
            assert disc["private_chat_count"] == 3
            assert disc["private_chats"] == []
            assert "99887766" not in raw_text
            assert "55443322" not in raw_text
            assert "cid7788" not in raw_text

        # include_private=1 / true / yes -> surfaces all 3 private chats cleanly
        for flag in ("1", "true", "yes"):
            st, _, raw = _http(
                srv.port,
                "GET",
                f"/api/discover?adapter=astrbot&data_dir={astrbot_data}&include_private={flag}",
                cookie=cookie,
            )
            assert st == 200
            disc = json.loads(raw)["discovery"]
            assert disc["private_chat_count"] == 3
            privs = disc["private_chats"]
            assert len(privs) == 3
            assert any(c["is_owner"] and c["session_id"] == "99887766" for c in privs)
            assert any((not c["is_owner"]) and (not c["is_webchat"]) for c in privs)
            assert any(c["is_webchat"] for c in privs)

        # POST /api/discover stays consistent with GET query handling
        st_p0, _, raw_p0 = _http(
            srv.port,
            "POST",
            "/api/discover",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "adapter": "astrbot",
                "data_dir": str(astrbot_data),
                "include_private": False,
            },
        )
        assert st_p0 == 200
        assert json.loads(raw_p0)["discovery"]["private_chats"] == []
        assert "99887766" not in raw_p0.decode("utf-8")

        st_p1, _, raw_p1 = _http(
            srv.port,
            "POST",
            "/api/discover",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "adapter": "astrbot",
                "data_dir": str(astrbot_data),
                "include_private": True,
            },
        )
        assert st_p1 == 200
        assert len(json.loads(raw_p1)["discovery"]["private_chats"]) == 3


def test_discover_include_private_respects_headless_auth(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.web.headless_auth_enabled = True
    save_config(cfg, cfg_path)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore({"console_auth_token": "headless-pass-123"}),
        scheduler_provider=_FakeScheduler(),
        write_meta_file=False,
    ) as srv:
        st_unauth, _, _ = _http(
            srv.port, "GET", "/api/discover?adapter=astrbot&include_private=1"
        )
        assert st_unauth == 401


# ---------------------------------------------------------------------------
# 4. Enriched DemoBackend Discovery, Audit Gate 3 & Config Replace
# ---------------------------------------------------------------------------


def test_demo_backend_enriched_discovery_audit_and_config_replace(tmp_path: Path) -> None:
    cjk_re = re.compile(r"[\u4e00-\u9fff]")
    cfg, cfg_path = _make_cfg(tmp_path)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        demo_mode=True,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, boot0 = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # Initial Demo audit defaults to strip_all with 0 retained private chats
        assert boot0["audit"]["private_chat_policy"] == "strip_all"
        assert boot0["audit"]["retained_private_chat_count"] == 0
        gate3_0 = next(
            g for g in boot0["audit"]["gates"] if g["gate_id"] == "gate_owner_and_private_identity"
        )
        assert "清除全部私聊" in gate3_0["detail"]
        assert "strip_all" not in gate3_0["detail"]

        # Demo GET /api/discover without include_private -> rich metadata + 0 private_chats list
        st_d0, _, raw_d0 = _http(srv.port, "GET", "/api/discover?adapter=astrbot", cookie=cookie)
        assert st_d0 == 200
        disc0 = json.loads(raw_d0)["discovery"]
        assert disc0["private_chat_count"] == 3
        assert disc0["private_chats"] == []

        # Groups include active + 1 inactive disabled-platform group
        inactive_groups = [g for g in disc0["groups"] if g["is_inactive"]]
        assert len(inactive_groups) == 1
        assert inactive_groups[0]["platform_enabled"] is False

        # Plugins include rich metadata, data_summary, and 2 realistic orphan leftovers
        plugins_by_id = {p["plugin_id"]: p for p in disc0["plugins"]}
        mem = plugins_by_id["memory_companion"]
        assert cjk_re.search(mem["display_name"])
        assert mem["display_name_en"] == "Memory Companion"
        assert mem["description"]
        assert mem["author"]
        assert mem["version"]
        assert "zh-CN" in mem["i18n"] and "en-US" in mem["i18n"]
        assert mem["is_orphan_data"] is False
        ds = mem["data_summary"]
        assert ds["file_count"] > 0 and ds["db_count"] > 0 and ds["json_count"] > 0
        assert ds["total_bytes"] == mem["data_size_bytes"]
        assert len(ds["top_files"]) >= 3

        orphans = [p for p in disc0["plugins"] if p["is_orphan_data"]]
        assert len(orphans) == 2
        assert all((not p["has_code"]) and p["has_data"] and p["data_summary"] for p in orphans)

        # Structured warnings populated cleanly
        sw_codes = {w["code"] for w in disc0["raw_metadata"]["structured_warnings"]}
        assert "unknown_plugins_holdback" in sw_codes
        assert "orphan_plugin_data" in sw_codes

        # Demo GET /api/discover?include_private=1 -> 1 Owner DM + 1 Friend DM + 1 WebChat
        st_d1, _, raw_d1 = _http(
            srv.port, "GET", "/api/discover?adapter=astrbot&include_private=1", cookie=cookie
        )
        assert st_d1 == 200
        privs = json.loads(raw_d1)["discovery"]["private_chats"]
        assert len(privs) == 3
        assert sum(1 for c in privs if c["is_owner"]) == 1
        assert sum(1 for c in privs if c["is_webchat"]) == 1
        assert sum(1 for c in privs if not c["is_owner"] and not c["is_webchat"]) == 1
        assert all("demo_" in c["session_id"] and c["masked_id"] for c in privs)

        # Demo POST /api/config: replace plugin_policies + set whitelist_only + private_whitelist
        owner_umo = next(c["umo"] for c in privs if c["is_owner"])
        st_c1, _, raw_c1 = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "archive": {
                    "astrbot": {
                        "plugin_policies": {"memory_companion": "rule"},
                        "private_chat_policy": "whitelist_only",
                        "private_whitelist": [owner_umo],
                    }
                }
            },
        )
        assert st_c1 == 200
        c1_ab = json.loads(raw_c1)["config"]["archive"]["astrbot"]
        assert c1_ab["plugin_policies"] == {"memory_companion": "rule"}
        assert c1_ab["private_chat_policy"] == "whitelist_only"
        assert c1_ab["private_whitelist"] == [owner_umo]

        # Deleted overrides reset to default holdback in subsequent discover; owner DM whitelisted
        st_d2, _, raw_d2 = _http(
            srv.port, "GET", "/api/discover?adapter=astrbot&include_private=1", cookie=cookie
        )
        assert st_d2 == 200
        disc2 = json.loads(raw_d2)["discovery"]
        p2 = {p["plugin_id"]: p["effective_policy"] for p in disc2["plugins"]}
        assert p2["weather_widget"] == "holdback"
        assert p2["private_vault_plugin"] == "holdback"
        owner_item = next(c for c in disc2["private_chats"] if c["is_owner"])
        friend_item = next(
            c for c in disc2["private_chats"] if not c["is_owner"] and not c["is_webchat"]
        )
        assert owner_item["whitelisted"] is True
        assert friend_item["whitelisted"] is False

        # Audit Gate 3 reflects whitelist_only + retained=1
        st_b1, _, raw_b1 = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b1 == 200
        audit1 = json.loads(raw_b1)["audit"]
        assert audit1["private_chat_policy"] == "whitelist_only"
        assert audit1["retained_private_chat_count"] == 1
        gate3_1 = next(
            g for g in audit1["gates"] if g["gate_id"] == "gate_owner_and_private_identity"
        )
        assert "白名单私聊" in gate3_1["detail"] and "1" in gate3_1["detail"]
        assert "whitelist_only" not in gate3_1["detail"]

        # Switch to keep_all + English -> retained=3, Gate 3 detail English-only
        st_c2, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "profile": {"language": "en"},
                "archive": {"astrbot": {"private_chat_policy": "keep_all"}},
            },
        )
        assert st_c2 == 200
        st_b2, _, raw_b2 = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b2 == 200
        audit2 = json.loads(raw_b2)["audit"]
        assert audit2["private_chat_policy"] == "keep_all"
        assert audit2["retained_private_chat_count"] == 3
        gate3_2 = next(
            g for g in audit2["gates"] if g["gate_id"] == "gate_owner_and_private_identity"
        )
        assert "keep_all" in gate3_2["detail"] and "3" in gate3_2["detail"]
        assert not cjk_re.search(gate3_2["detail"])


# ---------------------------------------------------------------------------
# 5. pyproject.toml Modular UI Package-Data Verification
# ---------------------------------------------------------------------------


def test_pyproject_includes_modular_ui_package_data() -> None:
    pyproject_path = Path(__file__).resolve().parents[1] / "pyproject.toml"
    text = pyproject_path.read_text(encoding="utf-8")
    for pattern in (
        '"web/ui/*"',
        '"web/ui/css/*"',
        '"web/ui/js/*"',
        '"web/ui/js/ui/*"',
        '"web/ui/js/components/*"',
        '"web/ui/js/views/*"',
    ):
        assert pattern in text, f"Missing {pattern} in pyproject.toml package-data"


# ---------------------------------------------------------------------------
# 6. Live Activity Clock Sync in get_status() & GET /api/bootstrap
# ---------------------------------------------------------------------------


class _FakeActivityProvider(ActivityProvider):
    """Deterministic activity provider tracking probe invocations."""

    def __init__(
        self,
        winner: ActivitySignal,
        signals: Optional[List[ActivitySignal]] = None,
    ) -> None:
        self.winner = winner
        self.signals = list(signals) if signals is not None else [winner]
        self.probe_calls = 0

    @property
    def name(self) -> str:
        return self.winner.source or "fake_activity"

    def probe(self) -> ActivitySignal:
        self.probe_calls += 1
        return self.winner

    def probe_with_breakdown(self) -> Tuple[ActivitySignal, List[ActivitySignal]]:
        self.probe_calls += 1
        return self.winner, list(self.signals)


def test_bootstrap_and_get_status_live_activity_sync_and_guards(tmp_path: Path) -> None:
    fixed_now = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
    ten_min_ago = fixed_now - timedelta(minutes=10)
    ten_min_ago_iso = format_utc_datetime(ten_min_ago)
    now_iso = format_utc_datetime(fixed_now)

    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.timing.warning_hours = 48.0
    cfg.timing.trigger_hours = 72.0
    save_config(cfg, cfg_path)

    os_idle_sig = ActivitySignal(
        source="os_idle",
        last_alive_utc=fixed_now,
        idle_seconds=0.0,
        healthy=True,
        detail="win32_idle=0.0s",
    )
    chat_sig = ActivitySignal(
        source="astrbot_chat",
        last_alive_utc=fixed_now - timedelta(minutes=30),
        idle_seconds=1800.0,
        healthy=True,
        detail="owner_dm_idle=1800.0s",
    )
    activity = _FakeActivityProvider(winner=os_idle_sig, signals=[os_idle_sig, chat_sig])

    ctrl = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=_MemorySecretStore(),
        activity_provider=activity,
        clock=lambda: fixed_now,
    )
    ctrl.state_store.save(
        LocalRuntimeState(
            last_alive_utc=ten_min_ago_iso,
            last_alive_source="scheduled_tick",
        )
    )

    # 1. Default get_status(include_live_activity=False) stays 100% deterministic (zero probe!)
    raw_default = ctrl.get_status(include_remote=False)
    assert activity.probe_calls == 0
    assert "activity_signals" not in raw_default
    assert raw_default["last_alive_utc"] == ten_min_ago_iso
    assert raw_default["last_alive_source"] == "scheduled_tick"
    assert raw_default["idle_hours"] == pytest.approx(10.0 / 60.0, abs=1e-4)

    # 2. GET /api/bootstrap probes ONCE, aligns big clock with live os_idle=0, zero disk mutation
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        controller=ctrl,
        scheduler_provider=_FakeScheduler(),
        write_meta_file=False,
    ) as srv:
        cookie, _csrf, boot = _bootstrap_session(srv.port)
        assert activity.probe_calls == 1
        st = boot["status"]
        assert st["idle_hours"] == 0.0
        assert st["remaining_to_warning_hours"] == 48.0
        assert st["remaining_to_trigger_hours"] == 72.0
        assert st["last_alive_utc"] == now_iso
        assert st["last_alive_source"] == "os_idle"
        assert st["stage"] == "active"
        assert len(st["activity_signals"]) == 2
        assert st["activity_signals"][0]["source"] == "os_idle"
        assert st["activity_signals"][0]["idle_seconds"] == 0.0

        # Persisted local_state.json remains completely untouched (pure read-only!)
        persisted = ctrl.state_store.load()
        assert persisted.last_alive_utc == ten_min_ago_iso
        assert persisted.last_alive_source == "scheduled_tick"

        # 3. Fallback when winner.last_alive_utc is None (uses idle_seconds clamped <= now)
        # Also proves a stale warning-stage state recovers to active when os_idle=0
        ctrl.state_store.save(
            LocalRuntimeState(
                last_alive_utc=format_utc_datetime(fixed_now - timedelta(hours=50)),
                last_alive_source="scheduled_tick",
            )
        )
        activity.winner = ActivitySignal(
            source="os_idle",
            last_alive_utc=None,
            idle_seconds=0.0,
            healthy=True,
            detail="idle_only_signal",
        )
        activity.signals = [activity.winner]
        st_b2, _, raw_b2 = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b2 == 200
        s2 = json.loads(raw_b2)["status"]
        assert s2["stage"] == "active"
        assert s2["idle_hours"] == 0.0
        assert s2["remaining_to_trigger_hours"] == 72.0
        assert s2["last_alive_source"] == "os_idle"

        # 4. Paused state MUST NOT be overridden by live activity
        ctrl.state_store.save(
            LocalRuntimeState(
                last_alive_utc=ten_min_ago_iso,
                last_alive_source="scheduled_tick",
            )
        )
        cfg.paused = True
        st_p, _, raw_p = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_p == 200
        sp = json.loads(raw_p)["status"]
        assert sp["stage"] == "paused"
        assert sp["paused"] is True
        assert sp["last_alive_utc"] == ten_min_ago_iso
        assert sp["last_alive_source"] == "scheduled_tick"
        assert sp["idle_hours"] == pytest.approx(10.0 / 60.0, abs=1e-4)

        # 5. trigger_locked state MUST NOT be overridden by live activity
        cfg.paused = False
        ctrl.state_store.save(
            LocalRuntimeState(
                last_alive_utc=ten_min_ago_iso,
                last_alive_source="scheduled_tick",
                trigger_locked=True,
                triggered_public_utc=format_utc_datetime(fixed_now - timedelta(minutes=2)),
            )
        )
        st_l, _, raw_l = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_l == 200
        sl = json.loads(raw_l)["status"]
        assert sl["stage"] == "trigger_locked"
        assert sl["trigger_locked"] is True
        assert sl["last_alive_utc"] == ten_min_ago_iso
        assert sl["last_alive_source"] == "scheduled_tick"
        assert sl["idle_hours"] == pytest.approx(10.0 / 60.0, abs=1e-4)
