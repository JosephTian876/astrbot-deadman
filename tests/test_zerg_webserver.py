"""Comprehensive regression tests for Wave 8B Web Console server hardening & performance.

Covers:
1. 60s TTL cache on scheduled tasks + web_autostart, coalescing, and invalidation
   on `refresh=1`, `POST /api/tasks`, `/api/tasks/install`, `/api/tasks/uninstall`.
2. 15s TTL cache on `handle_discover` keyed by `(adapter, normalized_path, include_private)`,
   invalidated on `refresh=1` and any `POST /api/config`.
3. `POST /api/auth/logout` (CSRF-protected cookie clearing & immediate session revocation),
   `console_auth_token` rotation via `POST /api/config` (overrides startup auto-token &
   revokes all active sessions), 24h absolute session TTL ceiling, and LRU cap (max 256).
4. `POST /api/auth/login` Content-Type (`application/json`) and same-origin `Origin` /
   `Sec-Fetch-Site` enforcement (before rate-limiter consumption).
5. Strict Host-header parsing rejecting `[::1]evil.com` and malformed IPv6/port suffixes.
6. CSP emitted on ALL responses (JSON, 4xx, 5xx, 302, SSE) and sanitized 500 error details.
7. Webhook URL storage via `secret_store` (`url_secret_key`), host-masked previews
   (`url_masked`, `has_url`, `url == ""`), blank/masked preservation, deletion cleanup,
   legacy migration, DemoBackend parity, and `/api/webhook/test` + `/api/webhooks/test`.
8. Controller synchronization: immediate `activity_provider` & `popup_provider` rebuild on
   `POST /api/config`, `_get_remote_snapshot` coalescing & race-free `github_sync` snapshots.
9. Socket hygiene: `request_queue_size == 64`, `timeout == 30.0`, clean idle socket timeout,
   `SlidingWindowRateLimiter` periodic bucket pruning, SSE `Last-Event-ID` slice resume,
   and Demo SSE pacing / clean zh Gate 3 policy labels.
"""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import pytest

from astrbot_deadman.core.activity import AstrBotChatActivityProvider, CompositeActivityProvider
from astrbot_deadman.core.config import DeadmanConfig, WebhookTargetConfig, load_config, save_config
from astrbot_deadman.core.github_sync import HttpResponse
from astrbot_deadman.core.interfaces import SchedulerProvider, SecretStore
from astrbot_deadman.web import server as server_mod
from astrbot_deadman.web.server import (
    DEMO_SSE_STEP_DELAY_SECONDS,
    DISCOVER_CACHE_TTL_SECONDS,
    MAX_ACTIVE_SESSIONS,
    REQUEST_SOCKET_TIMEOUT_SECONDS,
    SESSION_COOKIE_NAME,
    SESSION_MAX_LIFETIME_SECONDS,
    SESSION_TTL_SECONDS,
    TASKS_CACHE_TTL_SECONDS,
    WEBHOOK_URL_MASK_TOKEN,
    DeadmanWebServer,
    SessionManager,
    SlidingWindowRateLimiter,
    _DeadmanHTTPServer,
    _DeadmanRequestHandler,
    _mask_webhook_url,
    _normalize_host_header,
    build_allowed_hosts,
    is_host_allowed,
)

# ---------------------------------------------------------------------------
# Helpers & Fakes
# ---------------------------------------------------------------------------


class _MemorySecretStore(SecretStore):
    def __init__(self, initial: Optional[Mapping[str, str]] = None) -> None:
        self._data: Dict[str, str] = dict(initial or {})
        self._lock = threading.Lock()

    @property
    def name(self) -> str:
        return "memory_test"

    def available(self) -> bool:
        return True

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            return self._data.get(key)

    def set(self, key: str, value: str) -> None:
        with self._lock:
            self._data[key] = value

    def delete(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)

    def exists(self, key: str) -> bool:
        with self._lock:
            return bool(self._data.get(key))

    def snapshot(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._data)


class _CountingScheduler(SchedulerProvider):
    """Scheduler that counts inspect() and inspect_web_autostart() invocations."""

    def __init__(self, *, inspect_delay: float = 0.0) -> None:
        self.installed = False
        self.web_installed = False
        self.inspect_calls = 0
        self.web_inspect_calls = 0
        self._delay = inspect_delay
        self._lock = threading.Lock()

    @property
    def name(self) -> str:
        return "counting_scheduler"

    def inspect(self) -> List[Dict[str, Any]]:
        if self._delay > 0:
            time.sleep(self._delay)
        with self._lock:
            self.inspect_calls += 1
            inst = self.installed
        state = "Ready" if inst else "missing"
        return [
            {
                "name": "AstrBotDeadmanTick",
                "exists": inst,
                "status": state,
                "state": state,
                "last_run": "",
                "next_run": "",
                "provider": self.name,
            }
        ]

    def inspect_web_autostart(self) -> Dict[str, Any]:
        with self._lock:
            self.web_inspect_calls += 1
            w = self.web_installed
        return {
            "supported": True,
            "installed": w,
            "enabled": w,
            "status": "Ready" if w else "missing",
            "name": "AstrBotDeadmanWebConsole",
            "provider": self.name,
            "detail": "",
        }

    def install(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        with self._lock:
            self.installed = True
        return True, "installed"

    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        with self._lock:
            self.installed = False
        return True, "uninstalled"

    def install_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        with self._lock:
            self.web_installed = True
        return True, "web_installed"

    def uninstall_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        with self._lock:
            self.web_installed = False
        return True, "web_uninstalled"


def _make_cfg(tmp_path: Path) -> Tuple[DeadmanConfig, Path]:
    cfg_path = tmp_path / "config.json"
    cfg = DeadmanConfig(base_dir=tmp_path)
    cfg.github.allow_gh_cli_fallback = False
    save_config(cfg, cfg_path, validate=False)
    return cfg, cfg_path


def _http(
    port: int,
    method: str,
    path: str,
    *,
    host_header: Optional[str] = None,
    headers: Optional[Mapping[str, str]] = None,
    json_body: Optional[Mapping[str, Any]] = None,
    raw_body: Optional[bytes] = None,
    cookie: Optional[str] = None,
    timeout: float = 15.0,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    req_headers: Dict[str, str] = {
        "Host": host_header if host_header is not None else f"127.0.0.1:{port}"
    }
    if cookie:
        req_headers["Cookie"] = cookie
    if headers:
        req_headers.update(headers)

    body_bytes: Optional[bytes] = None
    if raw_body is not None:
        body_bytes = raw_body
        req_headers.setdefault("Content-Length", str(len(body_bytes)))
    elif json_body is not None:
        body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json; charset=utf-8")
        req_headers["Content-Length"] = str(len(body_bytes))
    elif method.upper() == "POST":
        body_bytes = b"{}"
        req_headers.setdefault("Content-Type", "application/json; charset=utf-8")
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


def _extract_cookie(headers: Mapping[str, str]) -> Optional[str]:
    raw = headers.get("set-cookie", "")
    if not raw:
        return None
    jar: SimpleCookie[str] = SimpleCookie()
    jar.load(raw)
    morsel = jar.get(SESSION_COOKIE_NAME)
    if morsel is None:
        return None
    return f"{SESSION_COOKIE_NAME}={morsel.value}"


def _bootstrap_session(port: int) -> Tuple[str, str, Dict[str, Any]]:
    st, hdrs, raw = _http(port, "GET", "/api/bootstrap")
    assert st == 200
    cookie = _extract_cookie(hdrs)
    assert cookie is not None
    payload = json.loads(raw)
    assert payload["csrf_token"]
    return cookie, payload["csrf_token"], payload


# ---------------------------------------------------------------------------
# 1. Perf P0-1: 60s Tasks & Web-Autostart Cache + Coalescing + Invalidation
# ---------------------------------------------------------------------------


def test_tasks_cache_60s_ttl_coalescing_and_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    sched = _CountingScheduler(inspect_delay=0.05)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=sched,
        write_meta_file=False,
    ) as srv:
        # 1. Cold concurrent burst of 8 /api/bootstrap requests coalesces to 1 inspect!
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_http, srv.port, "GET", "/api/bootstrap") for _ in range(8)]
            results = [f.result() for f in futs]
        assert all(st == 200 for st, _, _ in results)
        assert sched.inspect_calls == 1
        assert sched.web_inspect_calls == 1

        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}
        # Still cached!
        assert sched.inspect_calls == 1
        assert sched.web_inspect_calls == 1

        # 2. Explicit refresh=1 invalidates & forces re-inspection
        st_ref, _, _ = _http(srv.port, "GET", "/api/bootstrap?refresh=1", cookie=cookie)
        assert st_ref == 200
        assert sched.inspect_calls == 2
        assert sched.web_inspect_calls == 2

        # 3. POST /api/tasks invalidates cache immediately
        st_inst, _, raw_inst = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers=hdrs,
            json_body={"action": "install", "scope": "guardian"},
        )
        assert st_inst == 200
        assert json.loads(raw_inst)["tasks"][0]["state"] == "Ready"
        assert srv._tasks_cache is None
        calls_after_post = sched.inspect_calls

        st_b2, _, raw_b2 = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b2 == 200
        assert json.loads(raw_b2)["tasks"][0]["state"] == "Ready"
        assert sched.inspect_calls == calls_after_post + 1

        # 4. POST /api/tasks/uninstall and /api/tasks/install also invalidate cache
        st_un, _, _ = _http(
            srv.port, "POST", "/api/tasks/uninstall", cookie=cookie, headers=hdrs
        )
        assert st_un == 200
        assert srv._tasks_cache is None
        st_b3, _, raw_b3 = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b3 == 200
        assert json.loads(raw_b3)["tasks"][0]["state"] == "missing"

        # 5. TTL expiry (> 60s) triggers refresh
        before_expiry_calls = sched.inspect_calls
        assert srv._tasks_cache is not None
        ts, cached_t, cached_w = srv._tasks_cache
        srv._tasks_cache = (ts - (TASKS_CACHE_TTL_SECONDS + 1.0), cached_t, cached_w)
        st_exp, _, _ = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_exp == 200
        assert sched.inspect_calls == before_expiry_calls + 1


# ---------------------------------------------------------------------------
# 2. Perf P1-2: 15s Discover Cache & Invalidation
# ---------------------------------------------------------------------------


def test_discover_cache_15s_ttl_and_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder_src = tmp_path / "src_folder"
    folder_src.mkdir()
    (folder_src / "readme.txt").write_text("hello", encoding="utf-8")

    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.archive.adapter = "folder"
    cfg.archive.folder.source_dir = str(folder_src)
    save_config(cfg, cfg_path)

    discover_calls: List[Tuple[Optional[str], Optional[str], bool]] = []
    real_discover = server_mod.discover_source

    def counting_discover(
        c: DeadmanConfig,
        *,
        adapter_id: Optional[str] = None,
        path_override: Optional[str] = None,
        include_private_chats: bool = False,
    ) -> Any:
        discover_calls.append((adapter_id, path_override, include_private_chats))
        return real_discover(
            c,
            adapter_id=adapter_id,
            path_override=path_override,
            include_private_chats=include_private_chats,
        )

    monkeypatch.setattr(server_mod, "discover_source", counting_discover)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_CountingScheduler(),
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # 1. Repeated identical calls hit cache
        st1, _, _ = _http(
            srv.port, "GET", f"/api/discover?adapter=folder&path={folder_src}", cookie=cookie
        )
        st2, _, _ = _http(
            srv.port, "GET", f"/api/discover?adapter=folder&data_dir={folder_src}", cookie=cookie
        )
        assert st1 == 200 and st2 == 200
        assert len(discover_calls) == 1

        # 2. Distinct include_private flag uses distinct cache key
        st3, _, _ = _http(
            srv.port,
            "GET",
            f"/api/discover?adapter=folder&path={folder_src}&include_private=1",
            cookie=cookie,
        )
        assert st3 == 200
        assert len(discover_calls) == 2

        # 3. refresh=1 bypasses cache
        st4, _, _ = _http(
            srv.port,
            "GET",
            f"/api/discover?adapter=folder&path={folder_src}&refresh=1",
            cookie=cookie,
        )
        assert st4 == 200
        assert len(discover_calls) == 3

        # 4. Any POST /api/config invalidates discover cache
        st_cfg, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"profile": {"brand_name": "Updated Brand"}},
        )
        assert st_cfg == 200
        st5, _, _ = _http(
            srv.port, "GET", f"/api/discover?adapter=folder&path={folder_src}", cookie=cookie
        )
        assert st5 == 200
        assert len(discover_calls) == 4

        # 5. TTL expiry (> 15s) re-runs discovery
        with srv._discover_cache_lock:
            for k, (ts, st_code, payload) in list(srv._discover_cache.items()):
                srv._discover_cache[k] = (ts - (DISCOVER_CACHE_TTL_SECONDS + 1.0), st_code, payload)
        st6, _, _ = _http(
            srv.port, "GET", f"/api/discover?adapter=folder&path={folder_src}", cookie=cookie
        )
        assert st6 == 200
        assert len(discover_calls) == 5


# ---------------------------------------------------------------------------
# 3. Sec M-1 & M-2: Logout, Token Rotation Session Revocation, 24h Ceiling, LRU Cap
# ---------------------------------------------------------------------------


def test_session_manager_24h_absolute_ceiling_and_lru_256_cap() -> None:
    clock_now = [1000.0]
    mgr = SessionManager(
        session_ttl_seconds=SESSION_TTL_SECONDS,
        max_lifetime_seconds=SESSION_MAX_LIFETIME_SECONDS,
        max_sessions=MAX_ACTIVE_SESSIONS,
        clock=lambda: clock_now[0],
    )

    # 1. Sliding idle TTL extends on activity, but NEVER beyond 24h absolute ceiling
    s = mgr.create_session()
    clock_now[0] += 10 * 3600  # t + 10h
    rec1 = mgr.get_session(s.session_id)
    assert rec1 is not None
    assert rec1.expires_at == pytest.approx(1000.0 + 22 * 3600)

    clock_now[0] += 10 * 3600  # t + 20h
    rec2 = mgr.get_session(s.session_id)
    assert rec2 is not None
    # Clamped strictly at created_at + 24h (not 20h + 12h = 32h!)
    assert rec2.expires_at == pytest.approx(1000.0 + 24 * 3600)

    clock_now[0] += 4 * 3600 + 1.0  # t + 24h + 1s
    assert mgr.get_session(s.session_id) is None

    # 2. LRU cap at max_sessions = 256 evicts least-recently-used session
    mgr2 = SessionManager(max_sessions=256, clock=lambda: clock_now[0])
    created = [mgr2.create_session() for _ in range(256)]
    assert len(mgr2._sessions) == 256
    # Touch created[0] so created[1] becomes the LRU victim
    assert mgr2.get_session(created[0].session_id) is not None
    extra = mgr2.create_session()
    assert len(mgr2._sessions) == 256
    assert mgr2.get_session(created[1].session_id) is None
    assert mgr2.get_session(created[0].session_id) is not None
    assert mgr2.get_session(extra.session_id) is not None


def test_auth_logout_and_token_rotation_revokes_all_sessions(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.web.headless_auth_enabled = True
    save_config(cfg, cfg_path)

    # Start with EMPTY secret_store so startup auto-generates token!
    secrets = _MemorySecretStore()
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_CountingScheduler(),
        write_meta_file=False,
    ) as srv:
        initial_token = srv.ensure_headless_auth_token()
        assert initial_token and secrets.get("console_auth_token") == initial_token

        # Log in two separate browser sessions
        st_l1, hdrs_l1, raw_l1 = _http(
            srv.port, "POST", "/api/auth/login", json_body={"token": initial_token}
        )
        assert st_l1 == 200
        cookie1 = _extract_cookie(hdrs_l1)
        csrf1 = json.loads(raw_l1)["csrf_token"]
        assert cookie1 and csrf1

        st_l2, hdrs_l2, raw_l2 = _http(
            srv.port, "POST", "/api/auth/login", json_body={"token": initial_token}
        )
        assert st_l2 == 200
        cookie2 = _extract_cookie(hdrs_l2)
        csrf2 = json.loads(raw_l2)["csrf_token"]
        assert cookie2 and csrf2

        # Logout requires session cookie AND valid CSRF
        st_lo_nocookie, _, _ = _http(srv.port, "POST", "/api/auth/logout")
        assert st_lo_nocookie == 401
        st_lo_nocsrf, _, _ = _http(srv.port, "POST", "/api/auth/logout", cookie=cookie1)
        assert st_lo_nocsrf == 403

        # Valid logout revokes cookie1 & returns Max-Age=0 Set-Cookie
        st_lo_ok, hdrs_lo, raw_lo = _http(
            srv.port,
            "POST",
            "/api/auth/logout",
            cookie=cookie1,
            headers={"X-CSRF-Token": csrf1},
        )
        assert st_lo_ok == 200
        assert json.loads(raw_lo)["logged_out"] is True
        assert "Max-Age=0" in hdrs_lo["set-cookie"]

        # cookie1 is now immediately revoked; cookie2 still works
        st_d1, _, _ = _http(srv.port, "GET", "/api/discover", cookie=cookie1)
        assert st_d1 == 401
        st_d2, _, _ = _http(srv.port, "GET", "/api/discover", cookie=cookie2)
        assert st_d2 == 200

        # Rotate console_auth_token via POST /api/config using cookie2
        new_token = "rotated-super-secret-token-2026"
        st_rot, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie2,
            headers={"X-CSRF-Token": csrf2},
            json_body={"console_auth_token": new_token},
        )
        assert st_rot == 200
        assert srv.ensure_headless_auth_token() == new_token

        # Rotation MUST immediately revoke cookie2!
        st_d2_after, _, _ = _http(srv.port, "GET", "/api/discover", cookie=cookie2)
        assert st_d2_after == 401

        # Old startup auto-generated token MUST fail login; new token MUST succeed!
        st_old, _, _ = _http(
            srv.port, "POST", "/api/auth/login", json_body={"token": initial_token}
        )
        assert st_old == 401
        st_new, hdrs_new, raw_new = _http(
            srv.port, "POST", "/api/auth/login", json_body={"token": new_token}
        )
        assert st_new == 200
        assert _extract_cookie(hdrs_new) is not None
        assert json.loads(raw_new)["csrf_token"]


# ---------------------------------------------------------------------------
# 4. Sec M-2: /api/auth/login Content-Type & Same-Origin Origin/Sec-Fetch-Site Guard
# ---------------------------------------------------------------------------


def test_auth_login_content_type_and_origin_guards(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.web.headless_auth_enabled = True
    save_config(cfg, cfg_path)

    secrets = _MemorySecretStore({"console_auth_token": "valid-login-pass"})
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_CountingScheduler(),
        write_meta_file=False,
    ) as srv:
        # 1. Non-JSON Content-Type rejected with 415 BEFORE rate-limiter consumption
        for _ in range(15):
            st_ct, _, raw_ct = _http(
                srv.port,
                "POST",
                "/api/auth/login",
                headers={"Content-Type": "text/plain"},
                raw_body=b'{"token":"valid-login-pass"}',
            )
            assert st_ct == 415
            assert json.loads(raw_ct)["error"] == "unsupported_media_type"

        # 2. Cross-site Sec-Fetch-Site rejected with 403
        for bad_sfs in ("cross-site", "same-site", "none"):
            st_sfs, _, raw_sfs = _http(
                srv.port,
                "POST",
                "/api/auth/login",
                headers={"Sec-Fetch-Site": bad_sfs},
                json_body={"token": "valid-login-pass"},
            )
            assert st_sfs == 403
            assert json.loads(raw_sfs)["error"] == "forbidden_origin"

        # 3. Cross-origin / null Origin rejected with 403
        for bad_origin in (
            "https://evil.example",
            "http://evil.example:18972",
            f"http://127.0.0.1:{srv.port + 1}",
            "null",
            "javascript://127.0.0.1",
        ):
            st_orig, _, raw_orig = _http(
                srv.port,
                "POST",
                "/api/auth/login",
                headers={"Origin": bad_origin},
                json_body={"token": "valid-login-pass"},
            )
            assert st_orig == 403, f"Expected 403 for Origin={bad_origin!r}, got {st_orig}"
            assert json.loads(raw_orig)["error"] == "forbidden_origin"

        # 4. Same-origin Origin + Sec-Fetch-Site + application/json succeeds (rate limit intact!)
        st_ok, hdrs_ok, _ = _http(
            srv.port,
            "POST",
            "/api/auth/login",
            headers={
                "Origin": f"http://127.0.0.1:{srv.port}",
                "Sec-Fetch-Site": "same-origin",
            },
            json_body={"token": "valid-login-pass"},
        )
        assert st_ok == 200
        assert _extract_cookie(hdrs_ok) is not None


# ---------------------------------------------------------------------------
# 5. Sec L-3: Host Header IPv6 Suffix Rejection, Universal CSP & Sanitized 500
# ---------------------------------------------------------------------------


def test_host_header_ipv6_suffix_rejection_csp_everywhere_and_sanitized_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    allowed = build_allowed_hosts(cfg)

    # Valid IPv6 forms accepted
    assert _normalize_host_header("[::1]") == "::1"
    assert _normalize_host_header("[::1]:18972") == "::1"
    assert is_host_allowed("[::1]", allowed) is True
    assert is_host_allowed("[::1]:18972", allowed) is True

    # Malformed IPv6 suffixes & invalid ports MUST be rejected
    for bad_host in (
        "[::1]evil.com",
        "[::1].evil.com",
        "[::1]:abc",
        "[::1]:",
        "[::1]:0",
        "[::1]:70000",
        "[::1]:18972evil",
        "[evil.com]",
        "[::1",
        "127.0.0.1:abc",
        "127.0.0.1 evil.com",
    ):
        assert _normalize_host_header(bad_host) == "", f"Should reject {bad_host!r}"
        assert is_host_allowed(bad_host, allowed) is False

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_CountingScheduler(),
        write_meta_file=False,
    ) as srv:
        # HTTP-level rejection of [::1]evil.com AND CSP present on 403 JSON response
        st_bad, hdrs_bad, raw_bad = _http(
            srv.port, "GET", "/health", host_header="[::1]evil.com"
        )
        assert st_bad == 403
        assert json.loads(raw_bad)["error"] == "forbidden_host"
        assert "default-src 'self'" in hdrs_bad["content-security-policy"]

        # CSP emitted on 200 JSON responses (/health & /api/bootstrap) and 404
        st_h, hdrs_h, _ = _http(srv.port, "GET", "/health")
        assert st_h == 200
        assert "default-src 'self'" in hdrs_h["content-security-policy"]

        st_404, hdrs_404, _ = _http(srv.port, "GET", "/api/does-not-exist")
        assert st_404 == 404
        assert "default-src 'self'" in hdrs_404["content-security-policy"]

        # 500 error MUST NOT leak raw exception string or secret value
        secret_canary = "canary_secret_token_987654321"

        def boom(*args: Any, **kwargs: Any) -> Any:
            del args, kwargs
            raise RuntimeError(f"boom leaking {secret_canary} at C:/secret/path")

        monkeypatch.setattr(srv, "handle_bootstrap", boom)
        st_500, hdrs_500, raw_500 = _http(srv.port, "GET", "/api/bootstrap")
        assert st_500 == 500
        assert "default-src 'self'" in hdrs_500["content-security-policy"]
        body_500 = raw_500.decode("utf-8")
        assert secret_canary not in body_500
        assert "C:/secret/path" not in body_500
        assert json.loads(body_500)["detail"] == "Internal server error."


# ---------------------------------------------------------------------------
# 6. Sec M-3: Webhook URL Secret Storage, Masking Roundtrip, Demo Parity & Test API
# ---------------------------------------------------------------------------


def test_webhook_url_secret_store_masking_roundtrip_and_test_resolution(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    secrets = _MemorySecretStore({"github_pat": "mock-pat-do-not-expose-123456"})
    sent_requests: List[Tuple[str, str]] = []

    def fake_wh_transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        del headers, body, timeout, bypass_proxy, proxy_url
        sent_requests.append((method, url))
        return 200, b'{"ok":true}'

    assert (
        _mask_webhook_url("https://discord.example/api/webhooks/111222/secret-tok-xyz")
        == f"https://discord.example/{WEBHOOK_URL_MASK_TOKEN}"
    )
    assert (
        _mask_webhook_url("https://user:pass@hooks.example.com:8443/v1?key=secret")
        == f"https://hooks.example.com:8443/{WEBHOOK_URL_MASK_TOKEN}"
    )

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_CountingScheduler(),
        webhook_transport=fake_wh_transport,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        discord_raw = "https://discord.example/api/webhooks/123456/ultra-secret-discord-token"
        feishu_raw = "https://feishu.example/open-apis/bot/v2/hook/ultra-secret-feishu-uuid"

        # 1. Save webhooks + post_release_contacts via POST /api/config
        st_save, _, raw_save = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "notifications": {
                    "webhooks": [
                        {
                            "name": "Ops Discord",
                            "provider": "discord",
                            "enabled": True,
                            "url": discord_raw,
                        }
                    ],
                    "post_release_contacts": [
                        {
                            "name": "Trusted Friend",
                            "provider": "feishu",
                            "enabled": True,
                            "url": feishu_raw,
                        }
                    ],
                }
            },
        )
        assert st_save == 200
        save_text = raw_save.decode("utf-8")
        assert "ultra-secret-discord-token" not in save_text
        assert "ultra-secret-feishu-uuid" not in save_text

        # config.json on disk MUST NOT contain raw webhook URLs!
        disk_text = cfg_path.read_text(encoding="utf-8")
        assert "ultra-secret-discord-token" not in disk_text
        assert "ultra-secret-feishu-uuid" not in disk_text

        saved_cfg = json.loads(save_text)["config"]
        wh0 = saved_cfg["notifications"]["webhooks"][0]
        pr0 = saved_cfg["notifications"]["post_release_contacts"][0]
        assert wh0["url"] == ""
        assert wh0["has_url"] is True
        assert wh0["url_masked"] == f"https://discord.example/{WEBHOOK_URL_MASK_TOKEN}"
        assert wh0["url_secret_key"].startswith("webhook_url_")
        assert secrets.get(wh0["url_secret_key"]) == discord_raw

        assert pr0["url"] == ""
        assert pr0["has_url"] is True
        assert pr0["url_masked"] == f"https://feishu.example/{WEBHOOK_URL_MASK_TOKEN}"
        assert pr0["url_secret_key"].startswith("webhook_url_")
        assert secrets.get(pr0["url_secret_key"]) == feishu_raw

        # 2. GET /api/bootstrap also masks URLs identically
        st_b, _, raw_b = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b == 200
        assert "ultra-secret-discord-token" not in raw_b.decode("utf-8")
        boot_wh0 = json.loads(raw_b)["config"]["notifications"]["webhooks"][0]
        assert boot_wh0["url"] == ""
        assert boot_wh0["has_url"] is True
        assert boot_wh0["url_masked"] == f"https://discord.example/{WEBHOOK_URL_MASK_TOKEN}"

        # 3. Re-saving with blank url (or masked placeholder) preserves stored secret cleanly!
        wh0_edit = dict(boot_wh0)
        wh0_edit["name"] = "Ops Discord Renamed"
        wh0_edit["url"] = ""
        pr0_edit = dict(pr0)
        pr0_edit["url"] = pr0["url_masked"]  # masked placeholder should ALSO preserve!
        st_pres, _, raw_pres = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "notifications": {
                    "webhooks": [wh0_edit],
                    "post_release_contacts": [pr0_edit],
                }
            },
        )
        assert st_pres == 200
        assert secrets.get(wh0["url_secret_key"]) == discord_raw
        assert secrets.get(pr0["url_secret_key"]) == feishu_raw
        pres_wh0 = json.loads(raw_pres)["config"]["notifications"]["webhooks"][0]
        assert pres_wh0["name"] == "Ops Discord Renamed"
        assert pres_wh0["has_url"] is True
        assert pres_wh0["url_masked"] == f"https://discord.example/{WEBHOOK_URL_MASK_TOKEN}"

        # 4. POST /api/webhook/test AND /api/webhooks/test resolve url_secret_key when url is empty
        for test_route, supplied_url in (
            ("/api/webhook/test", ""),
            ("/api/webhooks/test", wh0["url_masked"]),
        ):
            sent_requests.clear()
            st_wt, _, raw_wt = _http(
                srv.port,
                "POST",
                test_route,
                cookie=cookie,
                headers=hdrs,
                json_body={
                    "webhook": {
                        "name": "Ops Discord Renamed",
                        "provider": "discord",
                        "url": supplied_url,
                        "url_secret_key": wh0["url_secret_key"],
                    }
                },
            )
            assert st_wt == 200
            assert json.loads(raw_wt)["ok"] is True
            assert sent_requests == [("POST", discord_raw)]

        # 5. Attempting to read reserved non-webhook secret (github_pat) via webhook test fails
        sent_requests.clear()
        st_abuse, _, raw_abuse = _http(
            srv.port,
            "POST",
            "/api/webhook/test",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "webhook": {
                    "provider": "generic",
                    "url": "",
                    "url_secret_key": "github_pat",
                }
            },
        )
        assert st_abuse == 200
        assert json.loads(raw_abuse)["ok"] is False
        assert sent_requests == []

        # 6. Deleting webhook cleans up orphaned webhook_url_* secret
        old_key = wh0["url_secret_key"]
        st_del, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"notifications": {"webhooks": []}},
        )
        assert st_del == 200
        assert secrets.get(old_key) is None


def test_webhook_legacy_migration_and_demo_backend_parity(tmp_path: Path) -> None:
    # 1. Legacy plaintext URL in config.json migrates automatically to secret_store
    cfg, cfg_path = _make_cfg(tmp_path / "legacy")
    legacy_url = "https://wecom.example/cgi-bin/webhook/send?key=legacy-secret-123"
    cfg.notifications.webhooks = [
        WebhookTargetConfig(name="Legacy WeCom", provider="wecom", enabled=True, url=legacy_url)
    ]
    save_config(cfg, cfg_path)
    secrets = _MemorySecretStore()

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_CountingScheduler(),
        write_meta_file=False,
    ) as srv:
        cookie, csrf, boot = _bootstrap_session(srv.port)
        wh = boot["config"]["notifications"]["webhooks"][0]
        assert wh["url"] == ""
        assert wh["has_url"] is True
        assert wh["url_masked"] == f"https://wecom.example/{WEBHOOK_URL_MASK_TOKEN}"

        # Re-saving without re-entering URL migrates legacy plaintext URL into secret_store!
        st_s, _, raw_s = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={"notifications": {"webhooks": [wh]}},
        )
        assert st_s == 200
        new_wh = json.loads(raw_s)["config"]["notifications"]["webhooks"][0]
        assert new_wh["url_secret_key"].startswith("webhook_url_")
        assert secrets.get(new_wh["url_secret_key"]) == legacy_url
        reloaded = load_config(cfg_path)
        assert reloaded.notifications.webhooks[0].url == ""
        assert reloaded.notifications.webhooks[0].url_secret_key == new_wh["url_secret_key"]

    # 2. DemoBackend matches exact (url="", url_masked, has_url, url_secret_key) shape
    d_cfg, d_cfg_path = _make_cfg(tmp_path / "demo")
    with DeadmanWebServer(
        d_cfg,
        config_path=d_cfg_path,
        port=0,
        demo_mode=True,
        write_meta_file=False,
    ) as demo_srv:
        d_cookie, d_csrf, _ = _bootstrap_session(demo_srv.port)
        demo_raw_url = "https://discord.example/api/webhooks/999/demo-secret-token"
        st_ds, _, raw_ds = _http(
            demo_srv.port,
            "POST",
            "/api/config",
            cookie=d_cookie,
            headers={"X-CSRF-Token": d_csrf},
            json_body={
                "notifications": {
                    "webhooks": [
                        {
                            "name": "Demo Hook",
                            "provider": "discord",
                            "enabled": True,
                            "url": demo_raw_url,
                        }
                    ]
                }
            },
        )
        assert st_ds == 200
        assert "demo-secret-token" not in raw_ds.decode("utf-8")
        d_wh = json.loads(raw_ds)["config"]["notifications"]["webhooks"][0]
        assert d_wh["url"] == ""
        assert d_wh["has_url"] is True
        assert d_wh["url_masked"] == f"https://discord.example/{WEBHOOK_URL_MASK_TOKEN}"
        assert d_wh["url_secret_key"].startswith("webhook_url_")


# ---------------------------------------------------------------------------
# 7. Arch P1-5 & Perf P2-1: Provider Rebuild on Config Save & Remote Coalescing
# ---------------------------------------------------------------------------


def test_activity_and_popup_providers_rebuild_immediately_on_config_save(tmp_path: Path) -> None:
    astrbot_dir = tmp_path / "ab_data"
    astrbot_dir.mkdir()
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.activity.os_idle_enabled = True
    cfg.activity.astrbot_chat_enabled = False
    save_config(cfg, cfg_path)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_CountingScheduler(),
        write_meta_file=False,
    ) as srv:
        assert srv.controller is not None
        initial_activity = srv.controller.activity_provider
        initial_popup = srv.controller.popup_provider
        assert isinstance(initial_activity, CompositeActivityProvider)
        assert not any(
            isinstance(p, AstrBotChatActivityProvider) for p in initial_activity.providers
        )

        cookie, csrf, _ = _bootstrap_session(srv.port)
        st, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={
                "activity": {
                    "os_idle_enabled": False,
                    "astrbot_chat_enabled": True,
                    "astrbot_owner_ids": ["424242"],
                },
                "archive": {"astrbot": {"data_dir": str(astrbot_dir)}},
                "github": {"repo": "owner/new-vault"},
            },
        )
        assert st == 200

        rebuilt_activity = srv.controller.activity_provider
        rebuilt_popup = srv.controller.popup_provider
        assert rebuilt_activity is not initial_activity
        assert rebuilt_popup is not initial_popup
        assert isinstance(rebuilt_activity, CompositeActivityProvider)
        chat_providers = [
            p for p in rebuilt_activity.providers if isinstance(p, AstrBotChatActivityProvider)
        ]
        assert len(chat_providers) == 1
        assert chat_providers[0]._db_path == astrbot_dir.resolve() / "data_v4.db"
        assert "424242" in chat_providers[0].resolve_owner_ids()
        assert not any(p.name.startswith("os_idle") for p in rebuilt_activity.providers)


def test_remote_snapshot_coalescing_and_concurrent_config_save_race_free(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.github.repo = "owner/vault"
    save_config(cfg, cfg_path)

    inspect_repo_calls = [0]
    call_lock = threading.Lock()

    def slow_github_transport(
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Any,
        timeout: float,
        proxy_url: str,
    ) -> HttpResponse:
        del headers, body, timeout, proxy_url
        if method == "GET" and url.endswith("/repos/owner/vault"):
            time.sleep(0.06)
            with call_lock:
                inspect_repo_calls[0] += 1
            return HttpResponse(200, b'{"private":true}', {})
        if "/actions/secrets" in url:
            return HttpResponse(200, b'{"secrets":[]}', {})
        if "/actions/workflows/" in url:
            return HttpResponse(200, b'{"state":"active"}', {})
        return HttpResponse(404, b"{}", {})

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore({"github_pat": "mock-token"}),
        scheduler_provider=_CountingScheduler(),
        github_transport=slow_github_transport,
        write_meta_file=False,
    ) as srv:
        # 1. 10 concurrent _get_remote_snapshot() calls coalesce into 1 upstream fetch
        with ThreadPoolExecutor(max_workers=10) as pool:
            snaps = list(pool.map(lambda _: srv._get_remote_snapshot(refresh=False), range(10)))
        assert all(s is not None and s.reachable is True for s in snaps)
        assert inspect_repo_calls[0] == 1

        # 2. Rapid concurrent config toggles (repo "" <-> "owner/vault") vs snapshot reads
        #    NEVER raise AttributeError!
        errors: List[Exception] = []

        def toggle_repo() -> None:
            for i in range(10):
                repo = "" if i % 2 == 0 else "owner/vault"
                try:
                    srv._handle_post_config({"github": {"repo": repo}})
                except Exception as exc:
                    errors.append(exc)

        def read_snaps() -> None:
            for _ in range(25):
                try:
                    srv._get_remote_snapshot(refresh=False)
                except Exception as exc:
                    errors.append(exc)

        t1 = threading.Thread(target=toggle_repo)
        t2 = threading.Thread(target=read_snaps)
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)
        assert errors == []


# ---------------------------------------------------------------------------
# 8. Socket Hygiene, Rate Limiter Pruning, SSE Slice & Demo Polish Constants
# ---------------------------------------------------------------------------


def test_http_server_socket_hygiene_and_idle_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _DeadmanHTTPServer.request_queue_size == 64
    assert _DeadmanRequestHandler.timeout == REQUEST_SOCKET_TIMEOUT_SECONDS == 30.0
    assert DEMO_SSE_STEP_DELAY_SECONDS == pytest.approx(0.32)

    # Verify an idle TCP client times out cleanly without tracebacks or stuck threads
    monkeypatch.setattr(_DeadmanRequestHandler, "timeout", 0.15)
    cfg, cfg_path = _make_cfg(tmp_path)
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_CountingScheduler(),
        write_meta_file=False,
    ) as srv:
        idle_sock = socket.create_connection(("127.0.0.1", srv.port), timeout=5.0)
        try:
            # Wait longer than the 0.15s server handler timeout -> server closes idle peer
            idle_sock.settimeout(2.0)
            data = idle_sock.recv(1024)
            assert data == b""
        finally:
            idle_sock.close()

        # Server remains completely healthy after idle client timeout
        st, _, raw = _http(srv.port, "GET", "/health")
        assert st == 200
        assert json.loads(raw)["ok"] is True


def test_rate_limiter_periodic_pruning_and_sse_last_event_id_slice(tmp_path: Path) -> None:
    # 1. Expired IP buckets are pruned periodically
    limiter = SlidingWindowRateLimiter(
        max_requests=2, window_seconds=10.0, prune_interval_seconds=10.0, max_buckets=32
    )
    for i in range(20):
        assert limiter.allow(f"10.0.0.{i}", now=100.0) is True
    assert len(limiter._buckets) == 20

    # Advance past window + prune_interval -> all 20 old IPs pruned!
    assert limiter.allow("10.0.1.1", now=120.0) is True
    assert list(limiter._buckets.keys()) == ["10.0.1.1"]

    # 2. SSE Last-Event-ID resumes strictly from job.events[last_seq:]
    cfg, cfg_path = _make_cfg(tmp_path)
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_CountingScheduler(),
        write_meta_file=False,
    ) as srv:
        cookie, _csrf, _ = _bootstrap_session(srv.port)
        done_ev = threading.Event()

        def worker(job: Any) -> Dict[str, Any]:
            job.append_event("log", {"stage": "s1", "message": "msg-1"})
            job.append_event("log", {"stage": "s2", "message": "msg-2"})
            done_ev.set()
            return {"ok": True}

        job, _ = srv.jobs.start_job("test_slice", worker)
        assert job is not None
        assert done_ev.wait(timeout=5.0)
        # Wait briefly for finish() event
        deadline = time.monotonic() + 2.0
        while job.status == "running" and time.monotonic() < deadline:
            time.sleep(0.01)

        # Resume after event id 2 (skips start=1 and msg-1=2; receives msg-2=3 and done=4)
        st_sse, hdrs_sse, raw_sse = _http(
            srv.port,
            "GET",
            f"/api/jobs/{job.job_id}/stream",
            cookie=cookie,
            headers={"Last-Event-ID": "2"},
        )
        assert st_sse == 200
        assert "default-src 'self'" in hdrs_sse["content-security-policy"]
        sse_text = raw_sse.decode("utf-8")
        assert "msg-1" not in sse_text
        assert "msg-2" in sse_text
        assert "event: done" in sse_text


def test_demo_gate3_zh_uses_clean_chinese_policy_labels(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        demo_mode=True,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, boot = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        for policy, expected_zh in (
            ("strip_all", "清除全部私聊"),
            ("whitelist_only", "仅保留白名单私聊"),
            ("keep_all", "保留全部私聊"),
        ):
            st_c, _, _ = _http(
                srv.port,
                "POST",
                "/api/config",
                cookie=cookie,
                headers=hdrs,
                json_body={
                    "profile": {"language": "zh"},
                    "archive": {"astrbot": {"private_chat_policy": policy}},
                },
            )
            assert st_c == 200
            st_b, _, raw_b = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
            assert st_b == 200
            gate3 = next(
                g
                for g in json.loads(raw_b)["audit"]["gates"]
                if g["gate_id"] == "gate_owner_and_private_identity"
            )
            assert expected_zh in gate3["detail"]
            for raw_enum in ("strip_all", "whitelist_only", "keep_all"):
                assert raw_enum not in gate3["detail"]
