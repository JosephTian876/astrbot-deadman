"""Comprehensive unit and integration tests for Web Console backend, launcher, and CLI."""

from __future__ import annotations

import base64
import http.client
import io
import json
import sys
import urllib.error
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from unittest.mock import MagicMock

import pytest

from astrbot_deadman import __version__
from astrbot_deadman.cli import main as cli_main
from astrbot_deadman.core.config import DeadmanConfig, save_config
from astrbot_deadman.core.controller import DeadmanController
from astrbot_deadman.core.github_sync import HttpResponse
from astrbot_deadman.core.interfaces import PopupProvider, SchedulerProvider, SecretStore
from astrbot_deadman.core.models import (
    HeartbeatState,
    LocalRuntimeState,
    PopupOutcome,
    format_utc_datetime,
    utc_now,
)
from astrbot_deadman.core.state import StateStore
from astrbot_deadman.crypto.aead import StreamingAeadCipher
from astrbot_deadman.web.launcher import (
    build_server_command,
    console_status,
    is_headless_environment,
    open_console_browser,
    stop_console,
)
from astrbot_deadman.web.server import (
    CONSOLE_SERVER_META_FILENAME,
    SESSION_COOKIE_NAME,
    DeadmanWebServer,
)

# ---------------------------------------------------------------------------
# Test Helpers & Fakes
# ---------------------------------------------------------------------------


class MemorySecretStore(SecretStore):
    """In-memory SecretStore for isolated zero-disk tests."""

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

    def source_of(self, key: str) -> str:
        return self.name if self.exists(key) else "none"


class FakeSchedulerProvider(SchedulerProvider):
    """Fake OS scheduler recording install/uninstall calls."""

    def __init__(self) -> None:
        self.installed = False

    @property
    def name(self) -> str:
        return "fake_scheduler"

    def inspect(self) -> List[Dict[str, Any]]:
        state = "Ready" if self.installed else "Not Installed"
        return [
            {
                "name": "AstrBotDeadmanTick",
                "exists": self.installed,
                "status": state,
                "state": state,
                "last_run": "",
                "next_run": "",
                "provider": self.name,
            }
        ]

    def install(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        self.installed = True
        return True, "Installed fake tasks"

    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        self.installed = False
        return True, "Removed fake tasks"


class FakePopupProvider(PopupProvider):
    """Instant dry-run popup provider for tests."""

    def __init__(self, outcome: PopupOutcome = "cancel", detail: str = "fake_cancelled") -> None:
        self.outcome = outcome
        self.detail = detail
        self.calls: List[Dict[str, Any]] = []

    @property
    def name(self) -> str:
        return "fake_popup"

    def show_confirm(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> Tuple[PopupOutcome, str]:
        self.calls.append(
            {
                "seconds": seconds,
                "title": title,
                "subtitle": subtitle,
                "dry_run": dry_run,
                "lang": lang,
            }
        )
        return self.outcome, self.detail


def _raw_http(
    port: int,
    method: str,
    path: str,
    *,
    host_header: Optional[str] = None,
    headers: Optional[Mapping[str, str]] = None,
    json_body: Optional[Mapping[str, Any]] = None,
    cookie: Optional[str] = None,
    timeout: float = 20.0,
) -> Tuple[int, Dict[str, str], bytes]:
    """Low-level HTTP/1.1 helper allowing arbitrary Host headers without proxy interference."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    req_headers: Dict[str, str] = {}
    if host_header is not None:
        req_headers["Host"] = host_header
    else:
        req_headers["Host"] = f"127.0.0.1:{port}"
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


def _extract_cookie_pair(headers: Mapping[str, str]) -> Optional[str]:
    raw = headers.get("set-cookie", "")
    if not raw:
        return None
    jar: SimpleCookie[str] = SimpleCookie()
    jar.load(raw)
    morsel = jar.get(SESSION_COOKIE_NAME)
    if morsel is None:
        return None
    return f"{SESSION_COOKIE_NAME}={morsel.value}"


def _make_session(server: DeadmanWebServer) -> Tuple[str, str]:
    """Mint one-time token via internal endpoint, consume it, and return (cookie, csrf_token)."""
    status, _hdrs, raw = _raw_http(
        server.port,
        "POST",
        "/internal/mint-token",
        headers={"X-Instance-Secret": server.instance_secret},
    )
    assert status == 200
    tok = json.loads(raw)["token"]
    status, hdrs, _ = _raw_http(server.port, "GET", f"/?token={tok}")
    assert status == 302
    cookie = _extract_cookie_pair(hdrs)
    assert cookie is not None
    b_status, _bhdrs, b_raw = _raw_http(server.port, "GET", "/api/bootstrap", cookie=cookie)
    assert b_status == 200
    csrf = json.loads(b_raw)["csrf_token"]
    assert csrf
    return cookie, csrf


def _make_nacl_public_key_b64() -> str:
    """Generate a valid base64 NaCl public key for testing SealedBox secret syncing."""
    from nacl import encoding, public

    priv = public.PrivateKey.generate()
    return priv.public_key.encode(encoder=encoding.Base64Encoder()).decode("ascii")


def _make_cfg(tmp_path: Path, **overrides: Any) -> Tuple[DeadmanConfig, Path]:
    cfg_path = tmp_path / "config.json"
    cfg = DeadmanConfig(base_dir=tmp_path)
    # Never spawn real `gh` CLI subprocesses during isolated unit tests.
    cfg.github.allow_gh_cli_fallback = False
    for k, v in overrides.items():
        setattr(cfg, k, v)
    save_config(cfg, cfg_path, validate=False)
    return cfg, cfg_path


# ---------------------------------------------------------------------------
# 1. Auth Security, Host Allowlist, CSRF, One-Time Token, Headless, Keepalive
# ---------------------------------------------------------------------------


def test_host_allowlist_and_static_security_headers(tmp_path: Path) -> None:
    ui_dir = tmp_path / "ui"
    ui_dir.mkdir()
    (ui_dir / "index.html").write_text("<html><body>OK</body></html>", encoding="utf-8")
    (ui_dir / "styles.css").write_text("body { color: #fff; }\n", encoding="utf-8")

    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.web.allowed_hosts = ["127.0.0.1", "localhost", "console.internal"]
    save_config(cfg, cfg_path)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        ui_dir=ui_dir,
        secret_store=MemorySecretStore(),
        scheduler_provider=FakeSchedulerProvider(),
    ) as srv:
        # Allowed: 127.0.0.1, localhost, configured custom host
        for valid_host in (
            f"127.0.0.1:{srv.port}",
            f"localhost:{srv.port}",
            "console.internal",
            f"console.internal:{srv.port}",
        ):
            st, _h, body = _raw_http(srv.port, "GET", "/health", host_header=valid_host)
            assert st == 200, f"Expected 200 for {valid_host}, got {st}"
            data = json.loads(body)
            assert data["ok"] is True
            assert data["app"] == "astrbot-deadman"
            assert data["version"] == __version__

        # Blocked: unknown / attacker Host header
        for bad_host in ("evil.example.com", "attacker.local:18972", ""):
            st, _h, body = _raw_http(srv.port, "GET", "/health", host_header=bad_host)
            assert st == 403
            assert json.loads(body)["error"] == "forbidden_host"

        # Static file headers & path traversal block
        st, hdrs, raw = _raw_http(srv.port, "GET", "/styles.css")
        assert st == 200
        assert b"body" in raw
        assert hdrs["x-content-type-options"] == "nosniff"
        assert hdrs["x-frame-options"] == "DENY"
        assert "default-src 'self'" in hdrs["content-security-policy"]

        st_trav, _, _ = _raw_http(srv.port, "GET", "/..%2fconfig.json")
        assert st_trav == 403


def test_one_time_token_consumption_and_csrf_enforcement(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=MemorySecretStore(),
        scheduler_provider=FakeSchedulerProvider(),
    ) as srv:
        # Internal endpoint rejects missing/wrong secret
        st_no_sec, _, _ = _raw_http(srv.port, "POST", "/internal/mint-token")
        assert st_no_sec == 403
        st_bad_sec, _, _ = _raw_http(
            srv.port, "POST", "/internal/mint-token", headers={"X-Instance-Secret": "wrong"}
        )
        assert st_bad_sec == 403

        # Mint valid one-time token
        st_mint, _, raw_mint = _raw_http(
            srv.port,
            "POST",
            "/internal/mint-token",
            headers={"X-Instance-Secret": srv.instance_secret},
        )
        assert st_mint == 200
        one_time = json.loads(raw_mint)["token"]

        # First consumption -> 302 redirect stripping token + HttpOnly SameSite=Strict cookie
        st1, hdrs1, _ = _raw_http(srv.port, "GET", f"/?token={one_time}")
        assert st1 == 302
        assert hdrs1["location"] == "/"
        set_cookie = hdrs1["set-cookie"]
        assert "HttpOnly" in set_cookie
        assert "SameSite=Strict" in set_cookie
        cookie = _extract_cookie_pair(hdrs1)
        assert cookie is not None

        # Second consumption of SAME one-time token MUST FAIL (403, no cookie)
        st2, hdrs2, body2 = _raw_http(srv.port, "GET", f"/?token={one_time}")
        assert st2 == 403
        assert "set-cookie" not in hdrs2
        assert json.loads(body2)["error"] == "invalid_or_used_token"

        # POST without cookie -> 401
        st_no_cookie, _, _ = _raw_http(srv.port, "POST", "/api/action/keepalive")
        assert st_no_cookie == 401

        # POST with cookie but without CSRF -> 403
        st_no_csrf, _, body_no_csrf = _raw_http(
            srv.port, "POST", "/api/action/keepalive", cookie=cookie
        )
        assert st_no_csrf == 403
        assert json.loads(body_no_csrf)["error"] == "invalid_csrf_token"

        # POST with cookie + wrong CSRF -> 403
        st_bad_csrf, _, _ = _raw_http(
            srv.port,
            "POST",
            "/api/action/keepalive",
            cookie=cookie,
            headers={"X-CSRF-Token": "wrong-csrf"},
        )
        assert st_bad_csrf == 403

        # Fetch CSRF from bootstrap, then POST succeeds -> 200
        st_boot, _, raw_boot = _raw_http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_boot == 200
        csrf = json.loads(raw_boot)["csrf_token"]
        st_ok, _, raw_ok = _raw_http(
            srv.port,
            "POST",
            "/api/action/keepalive",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        assert st_ok == 200
        assert json.loads(raw_ok)["ok"] is True


def test_headless_auth_login_flow(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.web.headless_auth_enabled = True
    save_config(cfg, cfg_path)

    secrets = MemorySecretStore({"console_auth_token": "super-secret-headless-pass"})
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=FakeSchedulerProvider(),
    ) as srv:
        # GET / still serves index.html so UI renders login overlay
        st_root, _, raw_root = _raw_http(srv.port, "GET", "/")
        assert st_root == 200
        assert b"<html" in raw_root.lower()

        # GET /api/bootstrap without session -> auth_required=True and zero sensitive fields
        st_b, _, raw_b = _raw_http(srv.port, "GET", "/api/bootstrap")
        assert st_b == 200
        boot = json.loads(raw_b)
        assert boot["ok"] is True
        assert boot["auth_required"] is True
        assert boot["csrf_token"] == ""
        assert "config" not in boot
        assert "repo" not in boot

        # GET /api/discover without session -> 401
        st_d, _, _ = _raw_http(srv.port, "GET", "/api/discover")
        assert st_d == 401

        # POST /api/auth/login with wrong token -> 401
        st_bad, hdrs_bad, _ = _raw_http(
            srv.port, "POST", "/api/auth/login", json_body={"token": "wrong-token"}
        )
        assert st_bad == 401
        assert "set-cookie" not in hdrs_bad

        # POST /api/auth/login with valid token -> 200 + session cookie + csrf_token
        st_login, hdrs_login, raw_login = _raw_http(
            srv.port,
            "POST",
            "/api/auth/login",
            json_body={"token": "super-secret-headless-pass"},
        )
        assert st_login == 200
        login_data = json.loads(raw_login)
        assert login_data["ok"] is True
        csrf = login_data["csrf_token"]
        cookie = _extract_cookie_pair(hdrs_login)
        assert cookie is not None and csrf

        # Authenticated bootstrap now succeeds with full data
        st_b2, _, raw_b2 = _raw_http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b2 == 200
        boot2 = json.loads(raw_b2)
        assert boot2["auth_required"] is False
        assert "config" in boot2 and "status" in boot2

        # Authenticated POST works with CSRF
        st_ka, _, raw_ka = _raw_http(
            srv.port,
            "POST",
            "/api/action/keepalive",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        assert st_ka == 200
        assert json.loads(raw_ka)["ok"] is True


def test_webhook_keepalive_bearer_auth_and_rate_limit(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.activity.webhook_keepalive_enabled = True
    save_config(cfg, cfg_path)

    secrets = MemorySecretStore({"webhook_keepalive_token": "wh-bearer-secret-999"})
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=FakeSchedulerProvider(),
    ) as srv:
        # Missing Authorization header -> 401
        st1, _, _ = _raw_http(srv.port, "POST", "/api/webhooks/keepalive")
        assert st1 == 401

        # Wrong Bearer token -> 401
        st2, _, _ = _raw_http(
            srv.port,
            "POST",
            "/api/webhooks/keepalive",
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert st2 == 401

        # Valid Bearer token -> 200 (NO session cookie or CSRF required!)
        st3, _, raw3 = _raw_http(
            srv.port,
            "POST",
            "/api/webhooks/keepalive",
            headers={"Authorization": "Bearer wh-bearer-secret-999"},
            json_body={"source": "cron-peer", "note": "alive"},
        )
        assert st3 == 200
        data3 = json.loads(raw3)
        assert data3["ok"] is True
        assert data3["last_alive_utc"]
        assert data3["last_alive_source"] == "cron-peer"


# ---------------------------------------------------------------------------
# 2. Demo Mode Full Smoke (Zero Disk / GitHub Mutations)
# ---------------------------------------------------------------------------


def test_demo_mode_full_smoke_and_sse_stream(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    before_cfg_text = cfg_path.read_text(encoding="utf-8")

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        demo_mode=True,
        write_meta_file=False,
    ) as srv:
        # /api/health
        st_h, _, raw_h = _raw_http(srv.port, "GET", "/api/health")
        assert st_h == 200
        assert json.loads(raw_h)["demo_mode"] is True

        # Auto-session on loopback GET /api/bootstrap
        st_b, hdrs_b, raw_b = _raw_http(srv.port, "GET", "/api/bootstrap")
        assert st_b == 200
        cookie = _extract_cookie_pair(hdrs_b)
        assert cookie is not None
        boot = json.loads(raw_b)
        csrf = boot["csrf_token"]
        assert boot["demo_mode"] is True
        assert boot["audit"]["available"] is True
        assert boot["audit"]["passed"] is True
        assert len(boot["audit"]["gates"]) == 7
        assert boot["repo"]["is_private"] is True

        # GET /api/discover
        st_d, _, raw_d = _raw_http(srv.port, "GET", "/api/discover?adapter=astrbot", cookie=cookie)
        assert st_d == 200
        disc = json.loads(raw_d)["discovery"]
        assert len(disc["groups"]) >= 2
        policies = {p["plugin_id"]: p["effective_policy"] for p in disc["plugins"]}
        assert set(policies.values()) == {"rule", "holdback", "generic_scrub", "exclude"}

        # POST /api/action/keepalive
        st_k, _, raw_k = _raw_http(
            srv.port,
            "POST",
            "/api/action/keepalive",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
        )
        assert st_k == 200
        assert json.loads(raw_k)["demo_mode"] is True

        # POST /api/arm (both EN and ZH phrases accepted; invalid rejected)
        st_arm_bad, _, _ = _raw_http(
            srv.port,
            "POST",
            "/api/arm",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={"confirm_text": "nope"},
        )
        assert st_arm_bad == 400

        st_arm_ok, _, raw_arm = _raw_http(
            srv.port,
            "POST",
            "/api/arm",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={"confirm_text": "CONFIRM ARM"},
        )
        assert st_arm_ok == 200
        assert json.loads(raw_arm)["armed"] is True

        # POST /api/action/backup-sync + SSE stream
        st_job, _, raw_job = _raw_http(
            srv.port,
            "POST",
            "/api/action/backup-sync",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={"force": True},
        )
        assert st_job == 202
        job_id = json.loads(raw_job)["job_id"]

        st_sse, hdrs_sse, raw_sse = _raw_http(
            srv.port, "GET", f"/api/jobs/{job_id}/stream", cookie=cookie
        )
        assert st_sse == 200
        assert "text/event-stream" in hdrs_sse["content-type"]
        sse_text = raw_sse.decode("utf-8")
        assert "event: log" in sse_text
        assert "event: done" in sse_text

    # Zero disk mutations to config.json in Demo Mode!
    assert cfg_path.read_text(encoding="utf-8") == before_cfg_text


def test_demo_mode_bilingual_zh_and_en(tmp_path: Path) -> None:
    """DemoBackend respects profile.language for default MESSAGE.md, warnings, status, and SSE."""
    import re

    from astrbot_deadman.web.server import DEFAULT_MESSAGE_EN, DEFAULT_MESSAGE_ZH

    cjk_re = re.compile(r"[\u4e00-\u9fff]")

    # 1. Start in default "zh" mode -> Chinese default message, status, warnings, SSE logs
    cfg_zh, cfg_zh_path = _make_cfg(tmp_path / "zh_case")
    with DeadmanWebServer(
        cfg_zh,
        config_path=cfg_zh_path,
        port=0,
        demo_mode=True,
        write_meta_file=False,
    ) as srv:
        st_b, hdrs_b, raw_b = _raw_http(srv.port, "GET", "/api/bootstrap")
        assert st_b == 200
        cookie = _extract_cookie_pair(hdrs_b)
        assert cookie is not None
        boot_zh = json.loads(raw_b)
        csrf = boot_zh["csrf_token"]
        hdrs = {"X-CSRF-Token": csrf}

        assert boot_zh["message"]["text"] == DEFAULT_MESSAGE_ZH
        assert cjk_re.search(boot_zh["repo"]["detail"])
        assert cjk_re.search(boot_zh["status"]["activity_signals"][0]["detail"])
        assert cjk_re.search(boot_zh["audit"]["gates"][0]["detail"])

        st_d_zh, _, raw_d_zh = _raw_http(
            srv.port, "GET", "/api/discover?adapter=astrbot", cookie=cookie
        )
        assert st_d_zh == 200
        disc_zh = json.loads(raw_d_zh)["discovery"]
        assert cjk_re.search(disc_zh["warnings"][0])

        st_ka_zh, _, raw_ka_zh = _raw_http(
            srv.port, "POST", "/api/action/keepalive", cookie=cookie, headers=hdrs
        )
        assert st_ka_zh == 200
        assert cjk_re.search(json.loads(raw_ka_zh)["detail"])

        st_job_zh, _, raw_job_zh = _raw_http(
            srv.port,
            "POST",
            "/api/action/backup-sync",
            cookie=cookie,
            headers=hdrs,
            json_body={"force": True},
        )
        assert st_job_zh == 202
        job_zh_id = json.loads(raw_job_zh)["job_id"]
        st_sse_zh, _, raw_sse_zh = _raw_http(
            srv.port, "GET", f"/api/jobs/{job_zh_id}/stream", cookie=cookie
        )
        assert st_sse_zh == 200
        sse_zh_text = raw_sse_zh.decode("utf-8")
        assert cjk_re.search(sse_zh_text)
        assert "演示模式" in sse_zh_text

        # 2. Switch profile.language -> "en" via POST /api/config (un-edited message switches too)
        st_cfg_en, _, raw_cfg_en = _raw_http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"profile": {"language": "en"}},
        )
        assert st_cfg_en == 200
        assert not cjk_re.search(json.loads(raw_cfg_en)["cloud_detail"])

        st_b_en, _, raw_b_en = _raw_http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b_en == 200
        boot_en = json.loads(raw_b_en)
        assert boot_en["message"]["text"] == DEFAULT_MESSAGE_EN
        assert not cjk_re.search(boot_en["message"]["text"])
        assert not cjk_re.search(boot_en["repo"]["detail"])
        assert all(
            not cjk_re.search(sig["detail"]) for sig in boot_en["status"]["activity_signals"]
        )
        assert all(not cjk_re.search(gate["detail"]) for gate in boot_en["audit"]["gates"])

        for adapter_name in ("astrbot", "folder"):
            st_d_en, _, raw_d_en = _raw_http(
                srv.port, "GET", f"/api/discover?adapter={adapter_name}", cookie=cookie
            )
            assert st_d_en == 200
            disc_en = json.loads(raw_d_en)["discovery"]
            assert all(not cjk_re.search(w) for w in disc_en["warnings"])
            assert all(not cjk_re.search(p["display_name"]) for p in disc_en["plugins"])
            assert all(not cjk_re.search(g["display_name"]) for g in disc_en["groups"])

        for action_path, body in (
            ("/api/action/keepalive", {}),
            ("/api/action/pause", {}),
            ("/api/action/resume", {}),
            ("/api/action/preview-popup", {"seconds": 10}),
            ("/api/action/test-notify", {}),
            ("/api/action/test-github", {}),
            ("/api/webhook/test", {"webhook": {"provider": "telegram", "name": "tg"}}),
        ):
            st_act, _, raw_act = _raw_http(
                srv.port,
                "POST",
                action_path,
                cookie=cookie,
                headers=hdrs,
                json_body=body,
            )
            assert st_act == 200
            assert not cjk_re.search(raw_act.decode("utf-8"))

        st_job_en, _, raw_job_en = _raw_http(
            srv.port,
            "POST",
            "/api/action/backup-sync",
            cookie=cookie,
            headers=hdrs,
            json_body={"force": True},
        )
        assert st_job_en == 202
        job_en_id = json.loads(raw_job_en)["job_id"]
        st_sse_en, _, raw_sse_en = _raw_http(
            srv.port, "GET", f"/api/jobs/{job_en_id}/stream", cookie=cookie
        )
        assert st_sse_en == 200
        sse_en_text = raw_sse_en.decode("utf-8")
        assert not cjk_re.search(sse_en_text)
        assert "7/7 audit PASS" in sse_en_text

        # 3. User-edited message is preserved when toggling language back to "zh"
        custom_note = "Custom owner continuity message kept across language toggle."
        st_msg, _, raw_msg = _raw_http(
            srv.port,
            "POST",
            "/api/message",
            cookie=cookie,
            headers=hdrs,
            json_body={"text": custom_note, "push_to_repo": False},
        )
        assert st_msg == 200
        assert not cjk_re.search(json.loads(raw_msg)["detail"])

        st_cfg_back, _, raw_cfg_back = _raw_http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"profile": {"language": "zh"}},
        )
        assert st_cfg_back == 200
        assert cjk_re.search(json.loads(raw_cfg_back)["cloud_detail"])

        st_b_back, _, raw_b_back = _raw_http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b_back == 200
        boot_back = json.loads(raw_b_back)
        assert boot_back["message"]["text"] == custom_note + "\n"
        assert cjk_re.search(boot_back["repo"]["detail"])

    # 4. Initial startup with profile.language == "en" immediately serves DEFAULT_MESSAGE_EN
    cfg_en, cfg_en_path = _make_cfg(tmp_path / "en_case")
    cfg_en.profile.language = "en"
    save_config(cfg_en, cfg_en_path)
    with DeadmanWebServer(
        cfg_en,
        config_path=cfg_en_path,
        port=0,
        demo_mode=True,
        write_meta_file=False,
    ) as srv_en:
        st_init, _, raw_init = _raw_http(srv_en.port, "GET", "/api/bootstrap")
        assert st_init == 200
        boot_init = json.loads(raw_init)
        assert boot_init["message"]["text"] == DEFAULT_MESSAGE_EN
        assert not cjk_re.search(boot_init["repo"]["detail"])


# ---------------------------------------------------------------------------
# 3. Bootstrap, Webhook Test, Passphrase, Workflow Enable, Unlock, Honest 502
# ---------------------------------------------------------------------------


def test_repo_bootstrap_fail_closed_public_and_succeeds_private(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    secrets = MemorySecretStore()
    pub_key_b64 = _make_nacl_public_key_b64()
    written_files: Dict[str, str] = {}
    written_secrets: Dict[str, Dict[str, Any]] = {}
    repo_is_private = False

    def fake_github_transport(
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Any,
        timeout: float,
        proxy_url: str,
    ) -> HttpResponse:
        del headers, timeout, proxy_url
        exp_header = {
            "github-authentication-token-expiration": (
                datetime.now(timezone.utc) + timedelta(days=90)
            ).strftime("%Y-%m-%d %H:%M:%S UTC")
        }
        if method == "GET" and url.endswith("/repos/demo-user/vault"):
            return HttpResponse(
                200,
                json.dumps({"full_name": "demo-user/vault", "private": repo_is_private}).encode(),
                exp_header,
            )
        if "/contents/" in url and method == "GET":
            return HttpResponse(404, b'{"message":"Not Found"}', exp_header)
        if "/contents/" in url and method == "PUT":
            rel = url.split("/contents/", 1)[1]
            payload = json.loads(body.decode("utf-8"))
            written_files[rel] = base64.b64decode(payload["content"]).decode("utf-8")
            return HttpResponse(201, b'{"commit":{"sha":"deadbeef1234"}}', exp_header)
        if url.endswith("/actions/secrets/public-key") and method == "GET":
            return HttpResponse(
                200,
                json.dumps({"key_id": "key-42", "key": pub_key_b64}).encode(),
                exp_header,
            )
        if "/actions/secrets/" in url and method == "PUT":
            sec_name = url.rsplit("/", 1)[-1]
            written_secrets[sec_name] = json.loads(body.decode("utf-8"))
            return HttpResponse(201, b"", exp_header)
        if "/actions/secrets" in url and method == "GET":
            sec_list = [{"name": n} for n in written_secrets]
            return HttpResponse(200, json.dumps({"secrets": sec_list}).encode(), exp_header)
        if "/actions/workflows/" in url and method == "GET":
            return HttpResponse(200, b'{"state":"active"}', exp_header)
        return HttpResponse(404, b'{"message":"not mocked"}', exp_header)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=FakeSchedulerProvider(),
        github_transport=fake_github_transport,
    ) as srv:
        cookie, csrf = _make_session(srv)

        # Fail-closed when repository is PUBLIC!
        st_pub, _, raw_pub = _raw_http(
            srv.port,
            "POST",
            "/api/repo/bootstrap",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={
                "repo": "demo-user/vault",
                "token": "mock-pat-value-for-bootstrap-test",
                "interval_hours": 3,
                "lang": "zh",
                "sync_secrets": True,
            },
        )
        assert st_pub == 400
        pub_data = json.loads(raw_pub)
        assert pub_data["ok"] is False
        assert pub_data["error"] == "repo_not_private"
        assert written_files == {}

        # Now flip mock repository to PRIVATE -> bootstrap succeeds & syncs secrets!
        repo_is_private = True
        st_priv, _, raw_priv = _raw_http(
            srv.port,
            "POST",
            "/api/repo/bootstrap",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={
                "repo": "demo-user/vault",
                "token": "mock-pat-value-for-bootstrap-test",
                "message": "Hello from private continuity vault!",
                "interval_hours": 6,
                "lang": "en",
                "sync_secrets": True,
            },
        )
        assert st_priv == 200
        priv_data = json.loads(raw_priv)
        assert priv_data["ok"] is True
        assert priv_data["repo"] == "demo-user/vault"
        assert set(written_files.keys()) >= {
            "README.md",
            "MESSAGE.md",
            "state/heartbeat.json",
            "state/cloud_state.json",
            ".github/workflows/deadman-watch.yml",
            ".gitignore",
        }
        assert "DEADMAN_RELEASE_TOKEN" in written_secrets
        assert written_secrets["DEADMAN_RELEASE_TOKEN"]["key_id"] == "key-42"
        # Raw PAT never echoed back
        assert "mock-pat-value-for-bootstrap-test" not in raw_priv.decode("utf-8")


def test_webhook_test_crypto_passphrase_workflow_enable_unlock_and_arm_502(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.github.repo = "demo-user/vault"
    save_config(cfg, cfg_path)

    secrets = MemorySecretStore({"github_pat": "mock-pat-for-endpoint-tests"})
    webhook_calls: List[Tuple[str, str, bytes]] = []
    workflow_enabled_calls: List[str] = []
    network_down = False

    def fake_webhook_transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        del headers, timeout, bypass_proxy, proxy_url
        webhook_calls.append((method, url, body))
        return 200, b'{"ok":true}'

    def fake_github_transport(
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Any,
        timeout: float,
        proxy_url: str,
    ) -> HttpResponse:
        del headers, body, timeout, proxy_url
        if network_down:
            raise urllib.error.URLError("Simulated DNS/network unreachable")
        if method == "PUT" and url.endswith("/actions/workflows/deadman-watch.yml/enable"):
            workflow_enabled_calls.append(url)
            return HttpResponse(204, b"", {})
        if method == "GET" and "/contents/" in url:
            return HttpResponse(404, b'{"message":"Not Found"}', {})
        if method == "PUT" and "/contents/" in url:
            return HttpResponse(200, b'{"commit":{"sha":"abc123"}}', {})
        return HttpResponse(200, b'{"private":true}', {})

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=FakeSchedulerProvider(),
        popup_provider=FakePopupProvider(),
        github_transport=fake_github_transport,
        webhook_transport=fake_webhook_transport,
    ) as srv:
        cookie, csrf = _make_session(srv)
        hdrs = {"X-CSRF-Token": csrf}

        # 1. POST /api/webhook/test
        st_wh, _, raw_wh = _raw_http(
            srv.port,
            "POST",
            "/api/webhook/test",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "webhook": {
                    "name": "ops-discord",
                    "provider": "discord",
                    "url": "https://example.invalid/webhook/test",
                }
            },
        )
        assert st_wh == 200
        wh_data = json.loads(raw_wh)
        assert wh_data["ok"] is True
        assert len(webhook_calls) == 1

        # 2. POST /api/crypto/passphrase (rejects short, stores strong without echoing, clears)
        st_p_bad, _, raw_p_bad = _raw_http(
            srv.port,
            "POST",
            "/api/crypto/passphrase",
            cookie=cookie,
            headers=hdrs,
            json_body={"passphrase": "short"},
        )
        assert st_p_bad == 400
        assert "short" not in raw_p_bad.decode("utf-8")

        strong_pass = "Correct-Horse-Battery-Staple-2026!"
        st_p_ok, _, raw_p_ok = _raw_http(
            srv.port,
            "POST",
            "/api/crypto/passphrase",
            cookie=cookie,
            headers=hdrs,
            json_body={"passphrase": strong_pass},
        )
        assert st_p_ok == 200
        p_data = json.loads(raw_p_ok)
        assert p_data["ok"] is True
        assert p_data["has_passphrase"] is True
        assert p_data["strength"]["level"] in ("good", "strong")
        assert strong_pass not in raw_p_ok.decode("utf-8")
        assert secrets.get("archive_passphrase") == strong_pass

        st_p_clr, _, raw_p_clr = _raw_http(
            srv.port,
            "POST",
            "/api/crypto/passphrase",
            cookie=cookie,
            headers=hdrs,
            json_body={"clear": True},
        )
        assert st_p_clr == 200
        assert json.loads(raw_p_clr)["has_passphrase"] is False
        assert secrets.get("archive_passphrase") is None

        # 3. POST /api/workflow/enable
        st_wf, _, raw_wf = _raw_http(
            srv.port, "POST", "/api/workflow/enable", cookie=cookie, headers=hdrs
        )
        assert st_wf == 200
        assert json.loads(raw_wf)["workflow_state"] == "active"
        assert len(workflow_enabled_calls) == 1

        # 4. POST /api/arm returns honest 502 with remote_detail when network is unreachable
        network_down = True
        st_arm, _, raw_arm = _raw_http(
            srv.port,
            "POST",
            "/api/arm",
            cookie=cookie,
            headers=hdrs,
            json_body={"confirm_text": "确认启用", "local_only_ok": False},
        )
        assert st_arm == 502
        arm_data = json.loads(raw_arm)
        assert arm_data["ok"] is False
        assert arm_data["error"] == "remote_unreachable"
        assert "Simulated DNS/network unreachable" in arm_data["remote_detail"]
        network_down = False

        # 5. POST /api/unlock-trigger clears trigger_locked (accepts ZH and EN phrases)
        assert srv.controller is not None
        srv.controller.state_store.save(
            LocalRuntimeState(
                trigger_locked=True,
                triggered_public_utc=format_utc_datetime(utc_now()),
            )
        )
        st_ul_bad, _, _ = _raw_http(
            srv.port,
            "POST",
            "/api/unlock-trigger",
            cookie=cookie,
            headers=hdrs,
            json_body={"confirm_text": "nope"},
        )
        assert st_ul_bad == 400

        st_ul_ok, _, raw_ul = _raw_http(
            srv.port,
            "POST",
            "/api/unlock-trigger",
            cookie=cookie,
            headers=hdrs,
            json_body={"confirm_text": "确认解除锁定"},
        )
        assert st_ul_ok == 200
        ul_data = json.loads(raw_ul)
        assert ul_data["ok"] is True
        assert ul_data["trigger_locked"] is False
        assert srv.controller.state_store.load().trigger_locked is False


# ---------------------------------------------------------------------------
# 4. Launcher & Lifecycle Tests
# ---------------------------------------------------------------------------


def test_launcher_status_stop_and_cross_platform_helpers(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=MemorySecretStore(),
        scheduler_provider=FakeSchedulerProvider(),
        write_meta_file=True,
    ) as srv:
        meta_file = tmp_path / "state" / CONSOLE_SERVER_META_FILENAME
        assert meta_file.is_file()

        st_info = console_status(config_path=cfg_path)
        assert st_info["running"] is True
        assert st_info["port"] == srv.port

        stop_res = stop_console(config_path=cfg_path, timeout_seconds=4.0)
        assert stop_res["ok"] is True
        assert stop_res["stopped"] is True
        assert not meta_file.exists()

    # Headless detection across platforms
    assert (
        is_headless_environment(env={}, platform_name="linux", is_docker_fn=lambda: False) is True
    )
    assert (
        is_headless_environment(
            env={"DISPLAY": ":0"}, platform_name="linux", is_docker_fn=lambda: False
        )
        is False
    )
    assert (
        is_headless_environment(env={"ASTRBOT_DEADMAN_HEADLESS": "1"}, platform_name="win32")
        is True
    )

    # Browser opener skips gracefully on headless Linux, invokes xdg-open on desktop Linux
    opened_h, reason_h = open_console_browser(
        "http://127.0.0.1:18972/", platform_name="linux", env={}
    )
    assert opened_h is False
    assert reason_h == "headless_environment"

    fake_popen = MagicMock()
    opened_l, reason_l = open_console_browser(
        "http://127.0.0.1:18972/",
        platform_name="linux",
        env={"DISPLAY": ":0"},
        which_fn=lambda name: "/usr/bin/xdg-open" if name == "xdg-open" else None,
        popen_fn=fake_popen,
    )
    assert opened_l is True
    assert reason_l == "linux_xdg_open"
    fake_popen.assert_called_once()

    cmd = build_server_command(config_path=cfg_path, host="127.0.0.1", port=18972, demo_mode=True)
    assert "-m" in cmd and "astrbot_deadman.web.server" in cmd and "--demo" in cmd


# ---------------------------------------------------------------------------
# 5. Unified CLI Subcommand Smoke Tests
# ---------------------------------------------------------------------------


def test_cli_version_help_status_discover_and_decrypt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # --version
    with pytest.raises(SystemExit) as exc_ver:
        cli_main(["--version"])
    assert exc_ver.value.code == 0
    assert __version__ in capsys.readouterr().out

    # demo --help and daemon --help
    for subcmd in ("demo", "daemon", "console", "bootstrap-repo", "tasks"):
        with pytest.raises(SystemExit) as exc_help:
            cli_main([subcmd, "--help"])
        assert exc_help.value.code == 0
        out = capsys.readouterr().out
        assert subcmd in out or "usage:" in out

    # status --json
    cfg, cfg_path = _make_cfg(tmp_path)
    state_store = StateStore(cfg.resolve_path(cfg.state_file))
    state_store.save(
        LocalRuntimeState(
            last_alive_utc=format_utc_datetime(utc_now()),
            last_alive_source="unit_test",
        )
    )
    rc_status = cli_main(["--config", str(cfg_path), "status", "--json"])
    assert rc_status == 0
    status_data = json.loads(capsys.readouterr().out)
    assert status_data["stage"] == "active"
    assert status_data["last_alive_source"] == "unit_test"

    # discover (folder adapter) --json
    sample_dir = tmp_path / "sample_folder"
    sample_dir.mkdir()
    (sample_dir / "notes.txt").write_text("hello continuity\n", encoding="utf-8")
    rc_disc = cli_main(
        [
            "--config",
            str(cfg_path),
            "discover",
            "--adapter",
            "folder",
            "--path",
            str(sample_dir),
            "--json",
        ]
    )
    assert rc_disc == 0
    disc_data = json.loads(capsys.readouterr().out)
    assert disc_data["ok"] is True
    assert disc_data["discovery"]["adapter_id"] == "folder"

    # decrypt --inspect & real decrypt round-trip via stdin
    plain_file = tmp_path / "backup.zip"
    plain_file.write_bytes(b"PK\x03\x04test-payload-bytes" * 32)
    enc_file = tmp_path / "backup.zip.enc"
    cipher = StreamingAeadCipher(chunk_size=128, scrypt_n=1024, scrypt_r=8, scrypt_p=1)
    passphrase = "Cli-Decrypt-Test-Passphrase-99!"
    cipher.encrypt_file(plain_file, enc_file, passphrase)

    rc_insp = cli_main(["decrypt", str(enc_file), "--inspect"])
    assert rc_insp == 0
    header = json.loads(capsys.readouterr().out)
    assert header["orig_name"] == "backup.zip"
    assert header["orig_size"] == plain_file.stat().st_size

    out_file = tmp_path / "restored.zip"
    monkeypatch.setattr(sys, "stdin", io.StringIO(passphrase + "\n"))
    rc_dec = cli_main(["decrypt", str(enc_file), "-o", str(out_file), "--json"])
    assert rc_dec == 0
    dec_out = json.loads(capsys.readouterr().out)
    assert dec_out["ok"] is True
    assert out_file.read_bytes() == plain_file.read_bytes()

    # heartbeat / pause / resume / arm / disarm CLI commands
    assert cli_main(["--config", str(cfg_path), "heartbeat", "--no-push", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    assert cli_main(["--config", str(cfg_path), "pause", "--no-push", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["paused"] is True

    assert cli_main(["--config", str(cfg_path), "resume", "--no-push", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["paused"] is False

    assert (
        cli_main(
            ["--config", str(cfg_path), "arm", "--confirm", "CONFIRM ARM", "--local-only", "--json"]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["armed"] is True

    assert cli_main(["--config", str(cfg_path), "disarm", "--local-only", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["armed"] is False

    # tasks status (daemon mode)
    assert (
        cli_main(["--config", str(cfg_path), "tasks", "status", "--mode", "daemon", "--json"]) == 0
    )
    tasks_data = json.loads(capsys.readouterr().out)
    assert tasks_data["ok"] is True
    assert tasks_data["provider"] == "daemon"


def test_config_message_token_tasks_and_arm_readiness(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.github.repo = "demo-user/vault"
    save_config(cfg, cfg_path)

    secrets = MemorySecretStore()
    pub_key_b64 = _make_nacl_public_key_b64()
    written_files: Dict[str, str] = {}
    written_secrets: Dict[str, Dict[str, Any]] = {}
    has_release_secret = False

    def fake_github_transport(
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Any,
        timeout: float,
        proxy_url: str,
    ) -> HttpResponse:
        del headers, timeout, proxy_url
        exp_hdr = {
            "github-authentication-token-expiration": (
                datetime.now(timezone.utc) + timedelta(days=45)
            ).strftime("%Y-%m-%d %H:%M:%S UTC")
        }
        if method == "GET" and url.endswith("/repos/demo-user/vault"):
            return HttpResponse(200, b'{"private":true}', exp_hdr)
        if "/contents/" in url and method == "GET":
            return HttpResponse(404, b'{"message":"Not Found"}', exp_hdr)
        if "/contents/" in url and method == "PUT":
            rel = url.split("/contents/", 1)[1]
            payload = json.loads(body.decode("utf-8"))
            written_files[rel] = base64.b64decode(payload["content"]).decode("utf-8")
            return HttpResponse(201, b'{"commit":{"sha":"cafebabe"}}', exp_hdr)
        if url.endswith("/actions/secrets/public-key") and method == "GET":
            return HttpResponse(
                200, json.dumps({"key_id": "k1", "key": pub_key_b64}).encode(), exp_hdr
            )
        if "/actions/secrets/" in url and method == "PUT":
            sec_name = url.rsplit("/", 1)[-1]
            written_secrets[sec_name] = json.loads(body.decode("utf-8"))
            return HttpResponse(201, b"", exp_hdr)
        if "/actions/secrets" in url and method == "GET":
            names = list(written_secrets.keys())
            if has_release_secret and "DEADMAN_RELEASE_TOKEN" not in names:
                names.append("DEADMAN_RELEASE_TOKEN")
            return HttpResponse(
                200, json.dumps({"secrets": [{"name": n} for n in names]}).encode(), exp_hdr
            )
        if "/actions/workflows/" in url and method == "GET":
            return HttpResponse(200, b'{"state":"active"}', exp_hdr)
        return HttpResponse(404, b"{}", exp_hdr)

    scheduler = FakeSchedulerProvider()
    popup = FakePopupProvider(outcome="cancel", detail="owner_ok")

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=scheduler,
        popup_provider=popup,
        github_transport=fake_github_transport,
    ) as srv:
        cookie, csrf = _make_session(srv)
        hdrs = {"X-CSRF-Token": csrf}

        # POST /api/config saves valid config & puts secrets into SecretStore (never config.json)
        st_cfg, _, raw_cfg = _raw_http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "profile": {"brand_name": "Continuity Box", "language": "en"},
                "timing": {"warning_hours": 24, "trigger_hours": 48},
                "notifications": {
                    "webhooks": [
                        {
                            "name": "primary-hook",
                            "provider": "generic",
                            "enabled": True,
                            "url": "https://example.invalid/notify",
                        }
                    ],
                    "post_release_contacts": [
                        {
                            "name": "trusted-friend",
                            "provider": "generic",
                            "enabled": True,
                            "url": "https://example.invalid/friend",
                        }
                    ],
                },
                "smtp_password": "smtp-secret-value-xyz",
            },
        )
        assert st_cfg == 200
        assert json.loads(raw_cfg)["config"]["has_smtp_password"] is True
        assert secrets.get("smtp_password") == "smtp-secret-value-xyz"
        assert "smtp-secret-value-xyz" not in cfg_path.read_text(encoding="utf-8")

        # Invalid timing rejected with 400
        st_bad_cfg, _, _ = _raw_http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"timing": {"warning_hours": 96, "trigger_hours": 48}},
        )
        assert st_bad_cfg == 400

        # POST /api/token stores PAT & syncs all 3 Actions secrets without echoing PAT
        mock_pat = "mock-pat-token-unit-test-only"
        st_tok, _, raw_tok = _raw_http(
            srv.port,
            "POST",
            "/api/token",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "token": mock_pat,
                "sync_github_secret": True,
                "sync_cloud_notify": True,
                "sync_post_release": True,
            },
        )
        assert st_tok == 200
        tok_data = json.loads(raw_tok)
        assert tok_data["ok"] is True
        assert mock_pat not in raw_tok.decode("utf-8")
        assert set(written_secrets.keys()) == {
            "DEADMAN_RELEASE_TOKEN",
            "DEADMAN_CLOUD_NOTIFY_JSON",
            "DEADMAN_POST_RELEASE_JSON",
        }

        # POST /api/message pushes MESSAGE.md + README.md via pure REST API
        st_msg, _, raw_msg = _raw_http(
            srv.port,
            "POST",
            "/api/message",
            cookie=cookie,
            headers=hdrs,
            json_body={"text": "Custom continuity note.", "push_to_repo": True},
        )
        assert st_msg == 200
        assert json.loads(raw_msg)["pushed"] is True
        assert "MESSAGE.md" in written_files and "README.md" in written_files

        # POST /api/action/preview-popup & /api/action/test-github
        st_pop, _, raw_pop = _raw_http(
            srv.port,
            "POST",
            "/api/action/preview-popup",
            cookie=cookie,
            headers=hdrs,
            json_body={"seconds": 10},
        )
        assert st_pop == 200
        assert json.loads(raw_pop)["outcome"] == "cancel"
        assert len(popup.calls) == 1 and popup.calls[0]["dry_run"] is True

        st_gh, _, raw_gh = _raw_http(
            srv.port, "POST", "/api/action/test-github", cookie=cookie, headers=hdrs
        )
        assert st_gh == 200
        assert json.loads(raw_gh)["ok"] is True

        # POST /api/tasks/install & /api/tasks/uninstall
        st_ti, _, raw_ti = _raw_http(
            srv.port, "POST", "/api/tasks/install", cookie=cookie, headers=hdrs
        )
        assert st_ti == 200
        assert scheduler.installed is True
        assert json.loads(raw_ti)["tasks"][0]["state"] == "Ready"

        st_tu, _, _ = _raw_http(
            srv.port, "POST", "/api/tasks/uninstall", cookie=cookie, headers=hdrs
        )
        assert st_tu == 200
        assert scheduler.installed is False

        # POST /api/arm when secret missing -> honest 400 missing_release_secret
        written_secrets.clear()
        has_release_secret = False
        st_arm_miss, _, raw_arm_miss = _raw_http(
            srv.port,
            "POST",
            "/api/arm",
            cookie=cookie,
            headers=hdrs,
            json_body={"confirm_text": "CONFIRM ARM", "local_only_ok": False},
        )
        assert st_arm_miss == 400
        assert json.loads(raw_arm_miss)["error"] == "missing_release_secret"

        # POST /api/arm when reachable + private + secret present -> 200 armed=True
        has_release_secret = True
        st_arm_ok, _, raw_arm_ok = _raw_http(
            srv.port,
            "POST",
            "/api/arm",
            cookie=cookie,
            headers=hdrs,
            json_body={"confirm_text": "CONFIRM ARM", "local_only_ok": False},
        )
        assert st_arm_ok == 200
        assert json.loads(raw_arm_ok)["armed"] is True


def test_controller_unused_import_guard() -> None:
    """Verify public exports from astrbot_deadman.web work cleanly."""
    from astrbot_deadman.web import DeadmanWebServer as ExportedServer
    from astrbot_deadman.web import DemoBackend as ExportedDemo
    from astrbot_deadman.web import JobManager as ExportedJobs
    from astrbot_deadman.web import launch_console as exported_launch

    assert ExportedServer is DeadmanWebServer
    assert ExportedDemo is not None
    assert ExportedJobs is not None
    assert callable(exported_launch)
    assert DeadmanController is not None
    assert HeartbeatState is not None


def test_web_server_handles_abrupt_client_disconnect_gracefully(tmp_path: Path) -> None:
    """Client disconnect mid-response never crashes or breaks subsequent requests."""
    import socket

    cfg, cfg_path = _make_cfg(tmp_path)
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=MemorySecretStore(),
        scheduler_provider=FakeSchedulerProvider(),
        write_meta_file=False,
    ) as srv:
        sock = socket.create_connection(("127.0.0.1", srv.port), timeout=5.0)
        sock.sendall(
            f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{srv.port}\r\n\r\n".encode("ascii")
        )
        sock.close()

        st, _, raw = _raw_http(srv.port, "GET", "/health")
        assert st == 200
        assert json.loads(raw)["ok"] is True
