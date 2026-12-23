"""Tests for Phase 7.5 Dual Autostart Web API, DemoBackend & UI Quality Invariants.

Covers:
1. GET /api/bootstrap exposing `web_autostart` for both DemoBackend and real servers.
2. POST /api/tasks accepting `action` ('install' | 'uninstall') and optional `scope`
   ('guardian' | 'web', default 'guardian') with independent state toggling.
3. Exact `sched_cfg` forwarding (`web_host`, `web_port`, `no_browser=True`) to
   `scheduler.install_web_autostart` / `uninstall_web_autostart`.
4. Backward-compatible POST /api/tasks/install & /api/tasks/uninstall endpoints.
5. Invalid `scope` / `action` 400 validation, unsupported provider 400 handling,
   and CSRF / session auth enforcement.
6. Static UI quality invariants: symmetric zh/EN i18n keys, zero hardcoded color
   literals in layout.css, zero innerHTML in touched JS modules, and dual-autostart DOM IDs.
"""

from __future__ import annotations

import http.client
import json
import re
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from astrbot_deadman.core.config import DeadmanConfig, save_config
from astrbot_deadman.core.interfaces import SchedulerProvider, SecretStore
from astrbot_deadman.web.server import SESSION_COOKIE_NAME, DeadmanWebServer

UI_ROOT = Path(__file__).resolve().parents[1] / "src" / "astrbot_deadman" / "web" / "ui"


# ---------------------------------------------------------------------------
# Helpers & Fakes
# ---------------------------------------------------------------------------


class _MemorySecretStore(SecretStore):
    def __init__(self) -> None:
        self._data: Dict[str, str] = {}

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


class _DualAutostartScheduler(SchedulerProvider):
    """Mock scheduler implementing the full Phase 7.5 dual-autostart contract."""

    def __init__(self, *, web_supported: bool = True) -> None:
        self.guardian_installed = False
        self.web_supported = web_supported
        self.web_installed = False
        self.guardian_calls: List[Tuple[str, Dict[str, Any]]] = []
        self.web_calls: List[Tuple[str, Dict[str, Any]]] = []

    @property
    def name(self) -> str:
        return "mock_dual_scheduler"

    def inspect(self) -> List[Dict[str, Any]]:
        state = "Ready" if self.guardian_installed else "missing"
        return [
            {
                "name": "AstrBotDeadmanTick",
                "exists": self.guardian_installed,
                "status": state,
                "state": state,
                "last_run": "",
                "next_run": "",
                "provider": self.name,
            },
            {
                "name": "AstrBotDeadmanBackupSync",
                "exists": self.guardian_installed,
                "status": state,
                "state": state,
                "last_run": "",
                "next_run": "",
                "provider": self.name,
            },
        ]

    def install(self, cfg: Any) -> Tuple[bool, str]:
        self.guardian_calls.append(("install", dict(cfg)))
        self.guardian_installed = True
        return True, "Installed guardian tasks"

    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        self.guardian_calls.append(("uninstall", dict(cfg)))
        self.guardian_installed = False
        return True, "Uninstalled guardian tasks"

    def inspect_web_autostart(self) -> Dict[str, Any]:
        if not self.web_supported:
            return {
                "supported": False,
                "installed": False,
                "enabled": False,
                "status": "unsupported",
                "name": "AstrBotDeadmanWebConsole",
                "provider": self.name,
                "detail": "Managed by container",
            }
        return {
            "supported": True,
            "installed": self.web_installed,
            "enabled": self.web_installed,
            "status": "Ready" if self.web_installed else "missing",
            "name": "AstrBotDeadmanWebConsole",
            "provider": self.name,
            "detail": "",
        }

    def install_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        self.web_calls.append(("install", dict(cfg)))
        if not self.web_supported:
            return False, "Web console autostart is managed by container"
        self.web_installed = True
        return True, "Installed Web Console autostart task"

    def uninstall_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        self.web_calls.append(("uninstall", dict(cfg)))
        if not self.web_supported:
            return False, "Web console autostart is managed by container"
        self.web_installed = False
        return True, "Removed Web Console autostart task"


class _LegacySchedulerWithoutWeb(SchedulerProvider):
    """Minimal scheduler missing optional web_autostart methods."""

    @property
    def name(self) -> str:
        return "legacy_scheduler"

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


def _make_cfg(tmp_path: Path, *, web_port: int = 18972) -> Tuple[DeadmanConfig, Path]:
    cfg_path = tmp_path / "config.json"
    cfg = DeadmanConfig(base_dir=tmp_path)
    cfg.github.allow_gh_cli_fallback = False
    cfg.web.port = web_port
    save_config(cfg, cfg_path, validate=False)
    return cfg, cfg_path


# ---------------------------------------------------------------------------
# 1. DemoBackend Dual Autostart Tests
# ---------------------------------------------------------------------------


def test_demo_backend_bootstrap_and_independent_dual_autostart(tmp_path: Path) -> None:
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

        # Exact locked DemoBackend default web_autostart contract
        assert boot0["web_autostart"] == {
            "supported": True,
            "installed": False,
            "enabled": False,
            "status": "missing",
            "name": "AstrBotDeadmanWebConsole",
            "provider": "demo_scheduler",
            "detail": "",
        }
        assert len(boot0["tasks"]) == 2
        assert all(tk["state"] == "Ready" for tk in boot0["tasks"])

        # Enable scope="web" independently -> web_autostart ON, guardian tasks unchanged
        st_w_on, _, raw_w_on = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers=hdrs,
            json_body={"action": "install", "scope": "web"},
        )
        assert st_w_on == 200
        d_w_on = json.loads(raw_w_on)
        assert d_w_on["ok"] is True
        assert d_w_on["message"]
        assert d_w_on["web_autostart"]["installed"] is True
        assert d_w_on["web_autostart"]["enabled"] is True
        assert d_w_on["web_autostart"]["status"] == "Ready"
        assert all(tk["state"] == "Ready" for tk in d_w_on["scheduled_tasks"])

        # Uninstall scope="guardian" -> guardian tasks OFF, web_autostart stays ON!
        st_g_off, _, raw_g_off = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers=hdrs,
            json_body={"action": "uninstall", "scope": "guardian"},
        )
        assert st_g_off == 200
        d_g_off = json.loads(raw_g_off)
        assert d_g_off["ok"] is True
        assert all(tk["exists"] is False for tk in d_g_off["scheduled_tasks"])
        assert d_g_off["web_autostart"]["enabled"] is True

        # Re-install with omitted scope -> defaults to "guardian"
        st_g_def, _, raw_g_def = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers=hdrs,
            json_body={"action": "install"},
        )
        assert st_g_def == 200
        d_g_def = json.loads(raw_g_def)
        assert d_g_def["scope"] == "guardian"
        assert all(tk["exists"] is True for tk in d_g_def["scheduled_tasks"])
        assert d_g_def["web_autostart"]["enabled"] is True

        # Switch demo language to English and toggle web OFF -> zero CJK leaks
        st_en, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"profile": {"language": "en"}},
        )
        assert st_en == 200

        st_w_off, _, raw_w_off = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers=hdrs,
            json_body={"action": "uninstall", "scope": "web"},
        )
        assert st_w_off == 200
        d_w_off = json.loads(raw_w_off)
        assert d_w_off["web_autostart"]["installed"] is False
        assert d_w_off["web_autostart"]["enabled"] is False
        assert d_w_off["web_autostart"]["status"] == "missing"
        assert not cjk_re.search(d_w_off["message"])

        # Bootstrap reflects final state
        st_b2, _, raw_b2 = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b2 == 200
        boot2 = json.loads(raw_b2)
        assert boot2["web_autostart"]["enabled"] is False
        assert all(tk["exists"] is True for tk in boot2["tasks"])


# ---------------------------------------------------------------------------
# 2. Real Server + Mocked Dual Scheduler Provider Tests
# ---------------------------------------------------------------------------


def test_real_server_dual_autostart_api_and_sched_cfg_port_forwarding(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path, web_port=19876)
    sched = _DualAutostartScheduler(web_supported=True)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        bind_host="127.0.0.1",
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=sched,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, boot0 = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        assert boot0["web_autostart"]["supported"] is True
        assert boot0["web_autostart"]["installed"] is False
        assert boot0["web_autostart"]["enabled"] is False
        assert boot0["web_autostart"]["provider"] == "mock_dual_scheduler"

        # 1. Install scope="guardian" via POST /api/tasks
        st_g, _, raw_g = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers=hdrs,
            json_body={"action": "install", "scope": "guardian"},
        )
        assert st_g == 200
        data_g = json.loads(raw_g)
        assert data_g["ok"] is True
        assert data_g["message"] == "Installed guardian tasks"
        assert len(data_g["scheduled_tasks"]) == 2
        assert all(tk["state"] == "Ready" for tk in data_g["scheduled_tasks"])
        assert data_g["web_autostart"]["enabled"] is False
        assert sched.guardian_installed is True
        assert sched.web_installed is False

        # 2. Install scope="web" via POST /api/tasks -> forwards configured web_host & web_port!
        st_w, _, raw_w = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers=hdrs,
            json_body={"action": "install", "scope": "web"},
        )
        assert st_w == 200
        data_w = json.loads(raw_w)
        assert data_w["ok"] is True
        assert data_w["message"] == "Installed Web Console autostart task"
        assert data_w["web_autostart"]["installed"] is True
        assert data_w["web_autostart"]["enabled"] is True
        assert data_w["web_autostart"]["status"] == "Ready"
        assert sched.web_installed is True
        assert len(sched.web_calls) == 1
        call_action, passed_cfg = sched.web_calls[0]
        assert call_action == "install"
        assert passed_cfg["web_host"] == "127.0.0.1"
        assert passed_cfg["web_port"] == 19876
        assert passed_cfg["no_browser"] is True
        assert passed_cfg["config_path"] == str(cfg_path.resolve())

        # 3. Uninstall scope="web" via POST /api/tasks -> leaves guardian untouched
        st_wu, _, raw_wu = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers=hdrs,
            json_body={"action": "uninstall", "scope": "web"},
        )
        assert st_wu == 200
        data_wu = json.loads(raw_wu)
        assert data_wu["ok"] is True
        assert data_wu["web_autostart"]["installed"] is False
        assert data_wu["web_autostart"]["enabled"] is False
        assert sched.guardian_installed is True

        # 4. Backward-compatible POST /api/tasks/uninstall & /api/tasks/install still return
        #    both `tasks` and `scheduled_tasks` + `web_autostart`
        st_leg_off, _, raw_leg_off = _http(
            srv.port, "POST", "/api/tasks/uninstall", cookie=cookie, headers=hdrs
        )
        assert st_leg_off == 200
        leg_off = json.loads(raw_leg_off)
        assert leg_off["ok"] is True
        assert leg_off["tasks"] == leg_off["scheduled_tasks"]
        assert "web_autostart" in leg_off
        assert sched.guardian_installed is False


def test_real_server_unsupported_web_autostart_and_validation_errors(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    docker_sched = _DualAutostartScheduler(web_supported=False)

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=docker_sched,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, boot = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        assert boot["web_autostart"]["supported"] is False
        assert boot["web_autostart"]["enabled"] is False

        # Auth & CSRF enforcement on POST /api/tasks
        st_no_cookie, _, _ = _http(
            srv.port, "POST", "/api/tasks", json_body={"action": "install", "scope": "guardian"}
        )
        assert st_no_cookie == 401
        st_no_csrf, _, _ = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            json_body={"action": "install", "scope": "guardian"},
        )
        assert st_no_csrf == 403

        # Invalid scope -> 400
        for bad_scope in ("all", "desktop", "both", "unknown"):
            st_bs, _, raw_bs = _http(
                srv.port,
                "POST",
                "/api/tasks",
                cookie=cookie,
                headers=hdrs,
                json_body={"action": "install", "scope": bad_scope},
            )
            assert st_bs == 400
            err = json.loads(raw_bs)
            assert err["ok"] is False
            assert err["error"] == "invalid_scope"

        # Invalid action -> 400
        for bad_action in ("", "restart", "toggle", "enable"):
            st_ba, _, raw_ba = _http(
                srv.port,
                "POST",
                "/api/tasks",
                cookie=cookie,
                headers=hdrs,
                json_body={"action": bad_action, "scope": "guardian"},
            )
            assert st_ba == 400
            err = json.loads(raw_ba)
            assert err["ok"] is False
            assert err["error"] == "invalid_action"

        # Unsupported web_autostart install -> 400 with clean payload
        st_unsup, _, raw_unsup = _http(
            srv.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers=hdrs,
            json_body={"action": "install", "scope": "web"},
        )
        assert st_unsup == 400
        unsup = json.loads(raw_unsup)
        assert unsup["ok"] is False
        assert unsup["error"] == "web_autostart_unsupported"
        assert unsup["web_autostart"]["supported"] is False

    # Legacy scheduler subclass inheriting base SchedulerProvider defaults degrades gracefully
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_LegacySchedulerWithoutWeb(),
        write_meta_file=False,
    ) as srv_leg:
        cookie, csrf, boot_leg = _bootstrap_session(srv_leg.port)
        assert boot_leg["web_autostart"]["supported"] is False
        assert boot_leg["web_autostart"]["installed"] is False
        assert boot_leg["web_autostart"]["enabled"] is False

        st_miss, _, raw_miss = _http(
            srv_leg.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={"action": "install", "scope": "web"},
        )
        assert st_miss == 400
        miss_data = json.loads(raw_miss)
        assert miss_data["ok"] is False
        assert miss_data["error"] == "web_autostart_unsupported"

    # Real DaemonSchedulerProvider integration (Docker / container environment)
    from astrbot_deadman.core.scheduler import DaemonSchedulerProvider

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=DaemonSchedulerProvider(),
        write_meta_file=False,
    ) as srv_daemon:
        cookie, csrf, boot_d = _bootstrap_session(srv_daemon.port)
        assert boot_d["web_autostart"]["supported"] is False
        assert boot_d["web_autostart"]["provider"] == "daemon"

        st_d_web, _, raw_d_web = _http(
            srv_daemon.port,
            "POST",
            "/api/tasks",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={"action": "install", "scope": "web"},
        )
        assert st_d_web == 400
        d_web = json.loads(raw_d_web)
        assert d_web["ok"] is False
        assert d_web["error"] == "web_autostart_unsupported"


# ---------------------------------------------------------------------------
# 3. Static UI Quality Invariants (Zero Hexes, Zero innerHTML, Symmetric i18n)
# ---------------------------------------------------------------------------


def test_p75_ui_quality_invariants() -> None:
    # 1. Zero hardcoded hex/rgb/rgba/hsl color literals in layout.css
    layout_css = (UI_ROOT / "css" / "layout.css").read_text(encoding="utf-8")
    css_no_comments = re.sub(r"/\*.*?\*/", "", layout_css, flags=re.S)
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", css_no_comments)
    assert not re.search(r"\b(?:rgba?|hsla?)\s*\(", css_no_comments)

    # 2. Zero innerHTML in rules.js, api.js, i18n.js
    for rel in ("js/views/rules.js", "js/api.js", "js/i18n.js"):
        src = (UI_ROOT / rel).read_text(encoding="utf-8")
        assert "innerHTML" not in src, f"Found forbidden innerHTML in {rel}"

    # 3. index.html contains all dual-autostart, drawer, and pairing hint hooks
    html = (UI_ROOT / "index.html").read_text(encoding="utf-8")
    for required_id in (
        'id="sec-tasks"',
        'id="autostart-card-guardian"',
        'id="cfg-autostart-guardian"',
        'id="autostart-card-web"',
        'id="cfg-autostart-web"',
        'id="btn-toggle-tasks-details"',
        'id="tasks-details-drawer"',
        'id="btn-tasks-repair"',
        'id="webhook-keepalive-hint-drawer"',
        'id="btn-jump-web-autostart"',
    ):
        assert required_id in html, f"Missing {required_id} in index.html"

    # 4. 100% symmetric ZH / EN i18n key parity in i18n.js
    i18n_src = (UI_ROOT / "js" / "i18n.js").read_text(encoding="utf-8")
    zh_match = re.search(r"const DICT = \{\s*zh:\s*\{(.*?)\n  \},\s*en:\s*\{", i18n_src, flags=re.S)
    en_match = re.search(r"\n  \},\s*en:\s*\{(.*?)\n  \},\s*\};", i18n_src, flags=re.S)
    assert zh_match and en_match
    key_re = re.compile(r"^\s*'([^']+)':", flags=re.M)
    zh_keys = set(key_re.findall(zh_match.group(1)))
    en_keys = set(key_re.findall(en_match.group(1)))
    assert zh_keys == en_keys, (
        f"Asymmetric i18n keys! zh_only={sorted(zh_keys - en_keys)} "
        f"en_only={sorted(en_keys - zh_keys)}"
    )
