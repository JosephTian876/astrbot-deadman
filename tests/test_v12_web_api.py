"""Comprehensive tests for v1.2.0 Wave 2 Web Server API, IM Token Isolation,
OneBot Probe, Local Group Member Discovery, Cloud Bundle Filtering & DemoBackend Parity.
"""

from __future__ import annotations

import base64
import http.client
import json
import re
import sqlite3
from contextlib import closing
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import pytest

from astrbot_deadman.core.config import (
    DeadmanConfig,
    PostReleaseImTargetConfig,
    WebhookTargetConfig,
    load_config,
    save_config,
)
from astrbot_deadman.core.github_sync import (
    SECRET_POST_RELEASE,
    SECRET_RELEASE_TOKEN,
    HttpResponse,
)
from astrbot_deadman.core.interfaces import SchedulerProvider, SecretStore
from astrbot_deadman.core.notifier import DEFAULT_DRILL_BANNER
from astrbot_deadman.web.server import (
    CLOUD_SECRET_MAX_BYTES,
    IM_TOKEN_SECRET_PREFIX,
    SESSION_COOKIE_NAME,
    WEBHOOK_URL_MASK_TOKEN,
    CloudSecretBundleTooLargeError,
    DeadmanWebServer,
    _compute_cloud_post_release_summary,
    _strip_access_token_from_url,
    bootstrap_private_repository,
    build_cloud_notify_bundle,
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

    def keys(self) -> List[str]:
        return sorted(self._data.keys())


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


def _create_astrbot_data_with_members(data_dir: Path) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    cmd_cfg = {
        "admins_id": ["99887766"],
        "astrbot_version": "4.31.2",
        "platform": [
            {"id": "onebot_qq", "type": "aiocqhttp", "enable": True, "self_id": "200000001"},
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
                role TEXT,
                created_at TEXT
            );
            """
        )
        conn.executemany(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, role, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    "onebot_qq",
                    "onebot_qq:GroupMessage:10086001",
                    "30010001",
                    "Alice",
                    "user",
                    "2026-01-01T10:00:00Z",
                ),
                (
                    "onebot_qq",
                    "10086001",
                    "30010002",
                    "Bob",
                    "user",
                    "2026-01-02T10:00:00Z",
                ),
                (
                    "onebot_qq",
                    "onebot_qq:GroupMessage:10086001",
                    "200000001",
                    "DemoBot",
                    "user",
                    "2026-01-03T10:00:00Z",
                ),
                (
                    "onebot_qq",
                    "onebot_qq:GroupMessage:10086001",
                    "bot",
                    "bot",
                    "assistant",
                    "2026-01-04T10:00:00Z",
                ),
                (
                    "onebot_qq",
                    "onebot_qq:GroupMessage:10086001",
                    "30010003",
                    "Charlie",
                    "user",
                    "2026-01-05T10:00:00Z",
                ),
            ],
        )
        conn.commit()


def _make_fake_github_transport(
    captured_secrets: Dict[str, str],
) -> Any:
    """Fake GitHub API transport decoding SealedBox/raw payloads cleanly for sync tests."""
    # Valid 32-byte dummy Curve25519 public key (base64)
    pub_key_b64 = base64.b64encode(bytes(range(1, 33))).decode("ascii")

    def _transport(
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Optional[bytes],
        timeout: float,
        proxy_url: Optional[str],
    ) -> HttpResponse:
        del headers, timeout, proxy_url
        if method == "GET" and url.endswith("/repos/alice/vault"):
            return HttpResponse(
                200,
                json.dumps({"full_name": "alice/vault", "private": True, "default_branch": "main"})
                .encode("utf-8"),
                {},
            )
        if method == "GET" and "/actions/secrets/public-key" in url:
            return HttpResponse(
                200,
                json.dumps({"key_id": "kid-1", "key": pub_key_b64}).encode("utf-8"),
                {},
            )
        if method == "PUT" and "/actions/secrets/" in url:
            sec_name = url.rsplit("/", 1)[-1]
            captured_secrets[sec_name] = body.decode("utf-8", errors="replace") if body else ""
            return HttpResponse(204, b"", {})
        if method == "GET" and "/actions/secrets" in url:
            sec_list = [{"name": n} for n in captured_secrets]
            return HttpResponse(200, json.dumps({"secrets": sec_list}).encode("utf-8"), {})
        if method == "GET" and "/actions/workflows" in url:
            return HttpResponse(200, json.dumps({"workflows": []}).encode("utf-8"), {})
        if method == "GET" and "/contents/" in url:
            return HttpResponse(404, b'{"message":"Not Found"}', {})
        if method == "PUT" and "/contents/" in url:
            return HttpResponse(201, b'{"content":{"sha":"abc"}}', {})
        return HttpResponse(200, b"{}", {})

    return _transport


# ---------------------------------------------------------------------------
# 1. IM Token Secret Isolation, ?access_token= Stripping & Reserved Keys
# ---------------------------------------------------------------------------


def test_im_token_secret_isolation_access_token_strip_and_orphan_cleanup(
    tmp_path: Path,
) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.notifications.astrbot_im.api_url = "http://127.0.0.1:6185"
    save_config(cfg, cfg_path)
    secrets = _MemorySecretStore(
        {
            "github_pat": "ghp_super_secret_pat",
            "astrbot_openapi_key": "abk_inherited_openapi_key_1234567890",
        }
    )

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_FakeScheduler(),
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # 1. Save 3 IM targets:
        #    - OneBot local with inline token
        #    - OneBot public HTTPS with ?access_token=... in endpoint_url
        #    - AstrBot OpenAPI inheriting default api_url & openapi key
        #    + 1 post-release webhook with mentions preserved
        st_save, _, raw_save = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "notifications": {
                    "post_release_contacts": [
                        {
                            "name": "Ops Feishu",
                            "provider": "feishu",
                            "enabled": True,
                            "url": "https://open.feishu.cn/open-apis/bot/v2/hook/secret-hook-1",
                            "mention_all": True,
                            "mention_users": ["ou_111", "ou_222"],
                            "custom_message": "Farewell {repo_url}",
                            "fallback_without_mention": False,
                        }
                    ],
                    "post_release_im_targets": [
                        {
                            "id": "ob_local",
                            "label": "Local SnowLuma",
                            "enabled": True,
                            "engine": "onebot_v11",
                            "target_type": "group",
                            "target_id": "10086001",
                            "endpoint_url": "http://127.0.0.1:3000",
                            "token": "inline-secret-onebot-token-aaa",
                            "mention_all": True,
                            "mention_users": ["30010001"],
                        },
                        {
                            "id": "ob_cloud",
                            "label": "Cloud OneBot",
                            "enabled": True,
                            "engine": "onebot_v11",
                            "target_type": "group",
                            "target_id": "10086002",
                            "endpoint_url": (
                                "https://onebot.example.com:8443/v1"
                                "?access_token=qs-secret-token-bbb&keep=1"
                            ),
                            "mention_all": False,
                        },
                        {
                            "id": "ab_local",
                            "label": "AstrBot Local Group",
                            "enabled": True,
                            "engine": "astrbot_openapi",
                            "target_type": "group",
                            "target_id": "telegram:GroupMessage:-100123456",
                            "endpoint_url": "",
                        },
                    ],
                }
            },
        )
        assert st_save == 200, raw_save.decode("utf-8")
        save_text = raw_save.decode("utf-8")
        disk_text = cfg_path.read_text(encoding="utf-8")

        # ZERO raw tokens or ?access_token= anywhere in HTTP response OR config.json on disk!
        for leaked in (
            "inline-secret-onebot-token-aaa",
            "qs-secret-token-bbb",
            "access_token=",
            "abk_inherited_openapi_key_1234567890",
        ):
            assert leaked not in save_text
            assert leaked not in disk_text

        saved_payload = json.loads(save_text)
        im_list = saved_payload["config"]["notifications"]["post_release_im_targets"]
        assert len(im_list) == 3

        ob_local, ob_cloud, ab_local = im_list
        assert ob_local["token_secret_key"].startswith(f"{IM_TOKEN_SECRET_PREFIX}pr_")
        assert secrets.get(ob_local["token_secret_key"]) == "inline-secret-onebot-token-aaa"
        assert ob_local["has_token"] is True
        assert ob_local["endpoint_masked"] == "http://127.0.0.1:3000"
        assert ob_local["reachability"] == "local_only"
        assert ob_local["is_cloud_syncable"] is False
        assert "token" not in ob_local

        assert ob_cloud["token_secret_key"].startswith(f"{IM_TOKEN_SECRET_PREFIX}pr_")
        assert secrets.get(ob_cloud["token_secret_key"]) == "qs-secret-token-bbb"
        assert ob_cloud["endpoint_url"] == "https://onebot.example.com:8443/v1?keep=1"
        assert ob_cloud["endpoint_masked"] == (
            f"https://onebot.example.com:8443/{WEBHOOK_URL_MASK_TOKEN}"
        )
        assert ob_cloud["has_token"] is True
        assert ob_cloud["reachability"] == "public_https"
        assert ob_cloud["is_cloud_syncable"] is True
        assert "token" not in ob_cloud

        assert ab_local["token_secret_key"] == ""
        assert ab_local["has_token"] is True  # inherited astrbot_openapi_key
        assert ab_local["reachability"] == "local_only"
        assert ab_local["is_cloud_syncable"] is False
        assert ab_local["endpoint_masked"] == "http://127.0.0.1:6185"

        # Webhook mention fields preserved cleanly!
        pr0 = saved_payload["config"]["notifications"]["post_release_contacts"][0]
        assert pr0["mention_all"] is True
        assert pr0["mention_users"] == ["ou_111", "ou_222"]
        assert pr0["custom_message"] == "Farewell {repo_url}"
        assert pr0["fallback_without_mention"] is False

        # Live cloud_post_release_summary: 1 feishu webhook + 1 public_https IM = 2 cloud_syncable;
        # 1 local OneBot + 1 local AstrBot = 2 local_only
        assert saved_payload["cloud_post_release_summary"] == {
            "cloud_syncable": 2,
            "local_only": 2,
        }

        # 2. GET /api/bootstrap emits identical safe flags & cloud_post_release_summary
        st_b, _, raw_b = _http(srv.port, "GET", "/api/bootstrap", cookie=cookie)
        assert st_b == 200
        boot = json.loads(raw_b)
        assert "inline-secret-onebot-token-aaa" not in raw_b.decode("utf-8")
        assert "qs-secret-token-bbb" not in raw_b.decode("utf-8")
        assert boot["cloud_post_release_summary"] == {"cloud_syncable": 2, "local_only": 2}
        assert boot["config"]["notifications"]["post_release_im_targets"][1]["is_cloud_syncable"]

        # 3. Re-saving with blank or masked token preserves stored secrets!
        edit_local = dict(ob_local)
        edit_local["label"] = "Local SnowLuma Renamed"
        edit_local["token"] = WEBHOOK_URL_MASK_TOKEN
        edit_cloud = dict(ob_cloud)
        edit_cloud["token"] = ""
        st_pres, _, raw_pres = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "notifications": {
                    "post_release_im_targets": [edit_local, edit_cloud],
                }
            },
        )
        assert st_pres == 200
        assert secrets.get(ob_local["token_secret_key"]) == "inline-secret-onebot-token-aaa"
        assert secrets.get(ob_cloud["token_secret_key"]) == "qs-secret-token-bbb"

        # 4. Updating token via pendingSecrets (body["secrets"]) reuses existing im_token_* key
        st_rot, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "notifications": {"post_release_im_targets": [edit_local]},
                "secrets": {ob_local["token_secret_key"]: "rotated-token-ccc"},
            },
        )
        assert st_rot == 200
        assert secrets.get(ob_local["token_secret_key"]) == "rotated-token-ccc"
        # Removed ob_cloud target's orphaned im_token_* secret MUST be deleted!
        assert secrets.get(ob_cloud["token_secret_key"]) is None

        # 5. Unrelated partial config update does NOT delete remaining im_token_* key
        st_part, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"profile": {"bot_name": "DemoBot"}},
        )
        assert st_part == 200
        assert secrets.get(ob_local["token_secret_key"]) == "rotated-token-ccc"

        # 6. Deleting final target cleans up orphaned im_token_* key completely
        st_del, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"notifications": {"post_release_im_targets": []}},
        )
        assert st_del == 200
        assert secrets.get(ob_local["token_secret_key"]) is None
        reloaded = load_config(cfg_path)
        assert reloaded.notifications.post_release_im_targets == []


@pytest.mark.parametrize(
    "bad_key",
    [
        "github_pat",
        "smtp_password",
        "archive_passphrase",
        "console_auth_token",
        "webhook_keepalive_token",
        "astrbot_openapi_key",
        "webhook_url_wh_discord_123456abcdef",
        "arbitrary_other_secret",
        "../github_pat",
    ],
)
def test_im_token_rejects_reserved_and_invalid_secret_keys(
    tmp_path: Path,
    bad_key: str,
) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    secrets = _MemorySecretStore(
        {
            "github_pat": "ghp_untouched",
            "smtp_password": "smtp_untouched",
            "archive_passphrase": "pass_untouched",
            "console_auth_token": "console_untouched",
            "webhook_keepalive_token": "keepalive_untouched",
            "astrbot_openapi_key": "abk_untouched_12345678901234567890",
            "webhook_url_wh_discord_123456abcdef": "https://discord.example/hook/untouched",
        }
    )
    outbound_calls: List[Tuple[str, str]] = []

    def _transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        del headers, body, timeout, bypass_proxy, proxy_url
        outbound_calls.append((method, url))
        return 200, b'{"status":"ok","retcode":0,"data":{}}'

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_FakeScheduler(),
        webhook_transport=_transport,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # 1. POST /api/config rejects reserved key with HTTP 400 and leaves secrets untouched
        st_cfg, _, raw_cfg = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "notifications": {
                    "post_release_im_targets": [
                        {
                            "id": "bad",
                            "engine": "onebot_v11",
                            "target_type": "group",
                            "target_id": "10086",
                            "endpoint_url": "http://127.0.0.1:3000",
                            "token_secret_key": bad_key,
                            "token": "overwrite-attempt",
                        }
                    ]
                }
            },
        )
        assert st_cfg == 400
        assert json.loads(raw_cfg)["error"] == "validation_error"
        assert secrets.get("github_pat") == "ghp_untouched"
        assert secrets.get("astrbot_openapi_key") == "abk_untouched_12345678901234567890"

        # 2. POST /api/im-target/test rejects reserved key with HTTP 400 & zero outbound calls
        st_test, _, raw_test = _http(
            srv.port,
            "POST",
            "/api/im-target/test",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "target": {
                    "engine": "onebot_v11",
                    "target_type": "group",
                    "target_id": "10086",
                    "endpoint_url": "http://127.0.0.1:3000",
                    "token_secret_key": bad_key,
                }
            },
        )
        assert st_test == 400
        assert json.loads(raw_test)["error"] == "reserved_secret_key"
        assert outbound_calls == []

        # 3. POST /api/onebot/probe rejects reserved key with HTTP 400 & zero outbound calls
        st_probe, _, raw_probe = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "endpoint_url": "http://127.0.0.1:3000",
                "token_secret_key": bad_key,
                "action": "get_login_info",
            },
        )
        assert st_probe == 400
        assert json.loads(raw_probe)["error"] == "reserved_secret_key"
        assert outbound_calls == []


# ---------------------------------------------------------------------------
# 2. Cloud Bundle Filtering & 48 KiB Limit
# ---------------------------------------------------------------------------


def test_build_cloud_notify_bundle_filters_local_only_and_preserves_mentions() -> None:
    cfg = DeadmanConfig()
    cfg.profile.bot_name = "DemoBot"
    cfg.notifications.astrbot_im.api_url = "https://astrbot.example.com"
    cfg.notifications.post_release_contacts = [
        WebhookTargetConfig(
            name="Trusted Discord",
            provider="discord",
            enabled=True,
            url_secret_key="webhook_url_pr_discord_111111111111",
            mention_all=True,
            mention_users=["123456789012345678"],
            custom_message="Archive live at {repo_url}",
            fallback_without_mention=False,
        ),
        # Skipped: loopback webhook (must never leak URL or secret into cloud secret)
        WebhookTargetConfig(
            name="Local Loopback Hook",
            provider="ntfy",
            enabled=True,
            url="http://127.0.0.1:9000/hook",
            secret_key="wh_local_secret",
        ),
        # Skipped: RFC1918 LAN HTTPS webhook
        WebhookTargetConfig(
            name="LAN Hook",
            provider="generic",
            enabled=True,
            url="https://192.168.1.50/hook",
            secret_key="wh_lan_secret",
        ),
        # Skipped: plain HTTP public webhook (require_https=True)
        WebhookTargetConfig(
            name="Plain HTTP Public Hook",
            provider="generic",
            enabled=True,
            url="http://public.example.com/hook",
            secret_key="wh_http_secret",
        ),
        # Disabled webhook: ignored completely
        WebhookTargetConfig(
            name="Disabled Local Hook",
            provider="generic",
            enabled=False,
            url="http://127.0.0.1:9001/disabled",
        ),
    ]
    cfg.notifications.post_release_im_targets = [
        # Syncable public HTTPS OneBot (group)
        PostReleaseImTargetConfig(
            id="pub_ob_group",
            label="Public OneBot",
            enabled=True,
            engine="onebot_v11",
            target_type="group",
            target_id="10086001",
            endpoint_url="https://onebot.example.com/api",
            token_secret_key="im_token_pr_pub_ob_111111111111",
            mention_all=True,
            mention_users=["30010001"],
            custom_message="Bye {bot_name}",
            fallback_without_mention=True,
        ),
        # Syncable public HTTPS AstrBot inheriting api_url & openapi key (private DM strips @)
        PostReleaseImTargetConfig(
            id="pub_ab_dm",
            label="Public AstrBot DM",
            enabled=True,
            engine="astrbot_openapi",
            target_type="private",
            target_id="telegram:FriendMessage:777888",
            endpoint_url="",
            mention_all=True,
            mention_users=["alice"],
        ),
        # Skipped: loopback
        PostReleaseImTargetConfig(
            id="skip_loopback",
            enabled=True,
            engine="onebot_v11",
            target_id="1",
            endpoint_url="http://127.0.0.1:3000",
        ),
        # Skipped: RFC1918 LAN HTTPS
        PostReleaseImTargetConfig(
            id="skip_lan",
            enabled=True,
            engine="onebot_v11",
            target_id="2",
            endpoint_url="https://192.168.1.50:3000",
        ),
        # Skipped: single-label Docker host HTTPS
        PostReleaseImTargetConfig(
            id="skip_docker",
            enabled=True,
            engine="onebot_v11",
            target_id="3",
            endpoint_url="https://onebot:3000",
        ),
        # Skipped: plain HTTP public domain (require_https=True!)
        PostReleaseImTargetConfig(
            id="skip_http",
            enabled=True,
            engine="onebot_v11",
            target_id="4",
            endpoint_url="http://onebot.example.com:3000",
        ),
        # Disabled HTTPS target: ignored cleanly (neither included nor counted as skipped-local)
        PostReleaseImTargetConfig(
            id="disabled_pub",
            enabled=False,
            engine="onebot_v11",
            target_id="5",
            endpoint_url="https://disabled.example.com",
        ),
    ]
    secrets = _MemorySecretStore(
        {
            "webhook_url_pr_discord_111111111111": "https://discord.com/api/webhooks/1/tok",
            "wh_local_secret": "local-hook-secret-never-sync",
            "wh_lan_secret": "lan-hook-secret-never-sync",
            "wh_http_secret": "http-hook-secret-never-sync",
            "im_token_pr_pub_ob_111111111111": "ob-cloud-token-xyz",
            "astrbot_openapi_key": "abk_cloud_openapi_key_1234567890",
        }
    )

    bundle = build_cloud_notify_bundle(cfg, secrets, post_release=True)
    bundle_json = json.dumps(bundle, ensure_ascii=False)
    for forbidden in (
        "127.0.0.1:9000",
        "192.168.1.50",
        "http://public.example.com/hook",
        "local-hook-secret-never-sync",
        "lan-hook-secret-never-sync",
        "http-hook-secret-never-sync",
    ):
        assert forbidden not in bundle_json

    assert len(bundle["webhooks"]) == 1
    wh0 = bundle["webhooks"][0]
    assert wh0["mention_all"] is True
    assert wh0["mention_users"] == ["123456789012345678"]
    assert wh0["custom_message"] == "Archive live at {repo_url}"
    assert wh0["fallback_without_mention"] is False

    im_targets = bundle["im_targets"]
    assert [t["id"] for t in im_targets] == ["pub_ob_group", "pub_ab_dm"]
    assert im_targets[0]["token"] == "ob-cloud-token-xyz"
    assert im_targets[0]["mention_all"] is True
    assert im_targets[0]["mention_users"] == ["30010001"]

    # Private DM IM target strips mentions at serialization time & inherits AstrBot OpenAPI creds
    assert im_targets[1]["endpoint_url"] == "https://astrbot.example.com"
    assert im_targets[1]["token"] == "abk_cloud_openapi_key_1234567890"
    assert im_targets[1]["mention_all"] is False
    assert im_targets[1]["mention_users"] == []

    assert bundle["meta"] == {
        "cloud_syncable_im_targets": 2,
        "skipped_local_only_im_targets": 4,
        "cloud_syncable_webhooks": 1,
        "skipped_local_only_webhooks": 3,
    }
    # Summary counts agree 100% with build_cloud_notify_bundle (1 wh + 2 im vs 3 wh + 4 im)
    assert _compute_cloud_post_release_summary(cfg, secrets.get) == {
        "cloud_syncable": 3,
        "local_only": 7,
    }


def test_build_cloud_notify_bundle_48kib_limit_and_token_sync_counts(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.github.repo = "alice/vault"
    cfg.notifications.post_release_im_targets = [
        PostReleaseImTargetConfig(
            id="cloud_one",
            label="Cloud OneBot",
            enabled=True,
            engine="onebot_v11",
            target_id="10086",
            endpoint_url="https://onebot.example.com",
            token_secret_key="im_token_pr_cloud_111111111111",
        ),
        PostReleaseImTargetConfig(
            id="local_one",
            label="Local OneBot",
            enabled=True,
            engine="onebot_v11",
            target_id="10087",
            endpoint_url="http://127.0.0.1:3000",
        ),
    ]
    save_config(cfg, cfg_path)
    secrets = _MemorySecretStore(
        {
            "github_pat": "ghp_valid_pat",
            "im_token_pr_cloud_111111111111": "tok-cloud",
        }
    )
    captured_secrets: Dict[str, str] = {}
    gh_transport = _make_fake_github_transport(captured_secrets)

    # 1. POST /api/token with sync_post_release=True returns exact sync counts
    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_FakeScheduler(),
        github_transport=gh_transport,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        st_tok, _, raw_tok = _http(
            srv.port,
            "POST",
            "/api/token",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={
                "token": "ghp_valid_pat",
                "sync_github_secret": True,
                "sync_post_release": True,
            },
        )
        assert st_tok == 200, raw_tok.decode("utf-8")
        tok_data = json.loads(raw_tok)
        assert tok_data["ok"] is True
        assert tok_data["cloud_syncable_im_targets"] == 1
        assert tok_data["skipped_local_only_im_targets"] == 1
        assert tok_data["synced_secrets"][SECRET_POST_RELEASE]["cloud_syncable_im_targets"] == 1
        assert (
            tok_data["synced_secrets"][SECRET_POST_RELEASE]["skipped_local_only_im_targets"] == 1
        )
        assert SECRET_POST_RELEASE in captured_secrets

        # 2. Exceeding 48 KiB raises CloudSecretBundleTooLargeError -> HTTP 400 structured error
        oversized_msg = "A" * (CLOUD_SECRET_MAX_BYTES + 1024)
        cfg.notifications.post_release_im_targets[0].custom_message = oversized_msg
        with pytest.raises(CloudSecretBundleTooLargeError) as exc_info:
            build_cloud_notify_bundle(cfg, secrets, post_release=True)
        assert exc_info.value.limit_bytes == CLOUD_SECRET_MAX_BYTES
        assert exc_info.value.size_bytes >= CLOUD_SECRET_MAX_BYTES

        st_big, _, raw_big = _http(
            srv.port,
            "POST",
            "/api/token",
            cookie=cookie,
            headers={"X-CSRF-Token": csrf},
            json_body={"sync_github_secret": False, "sync_post_release": True},
        )
        assert st_big == 400
        big_data = json.loads(raw_big)
        assert big_data["ok"] is False
        assert big_data["error"] == "cloud_secret_too_large"
        assert big_data["limit_bytes"] == CLOUD_SECRET_MAX_BYTES

    # 3. bootstrap_private_repository syncs SECRET_POST_RELEASE when ONLY public HTTPS IM exists
    cfg.notifications.post_release_im_targets[0].custom_message = "short"
    boot_secrets: Dict[str, str] = {}
    st_boot, boot_res = bootstrap_private_repository(
        cfg,
        repo="alice/vault",
        secret_store=secrets,
        token="ghp_valid_pat",
        sync_secrets=True,
        sync_post_release=True,
        github_transport=_make_fake_github_transport(boot_secrets),
    )
    assert st_boot == 200
    assert boot_res["ok"] is True
    assert SECRET_RELEASE_TOKEN in boot_secrets
    assert SECRET_POST_RELEASE in boot_secrets
    assert boot_res["cloud_syncable_im_targets"] == 1
    assert boot_res["skipped_local_only_im_targets"] == 1


# ---------------------------------------------------------------------------
# 3. POST /api/im-target/test & POST /api/webhook/test (Drill Safety + Mentions)
# ---------------------------------------------------------------------------


def test_im_target_test_drill_safety_suppress_mentions_and_secret_hygiene(
    tmp_path: Path,
) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.github.repo = "alice/vault"
    cfg.notifications.astrbot_im.api_url = "http://127.0.0.1:6185"
    save_config(cfg, cfg_path)

    secrets = _MemorySecretStore(
        {
            "im_token_pr_snowluma_111111111111": "super-secret-onebot-999",
            "astrbot_openapi_key": "abk_secret_astrbot_key_1234567890",
        }
    )
    sent_http: List[Tuple[str, str, Dict[str, str], Dict[str, Any]]] = []
    github_calls: List[str] = []

    def _gh_transport(
        method: str, url: str, *args: Any, **kwargs: Any
    ) -> HttpResponse:
        del args, kwargs
        github_calls.append(f"{method} {url}")
        return HttpResponse(200, b"{}", {})

    def _transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        del timeout, bypass_proxy, proxy_url
        parsed = json.loads(body.decode("utf-8"))
        sent_http.append((method, url, dict(headers), parsed))
        if url.endswith("/get_group_at_all_remain"):
            return 200, json.dumps(
                {"status": "ok", "retcode": 0, "data": {"can_at_all": True}}
            ).encode("utf-8")
        if url.endswith("/send_group_msg"):
            return 200, json.dumps(
                {"status": "ok", "retcode": 0, "data": {"message_id": -12345}}
            ).encode("utf-8")
        if url.endswith("/api/v1/im/messages"):
            return 200, json.dumps({"status": "ok"}).encode("utf-8")
        return 500, b"unexpected super-secret-onebot-999"

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_FakeScheduler(),
        github_transport=_gh_transport,
        webhook_transport=_transport,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # 1. Missing CSRF is rejected with 403
        st_nocsrf, _, _ = _http(
            srv.port,
            "POST",
            "/api/im-target/test",
            cookie=cookie,
            json_body={"target": {"engine": "onebot_v11"}},
        )
        assert st_nocsrf == 403

        # 2. Default suppress_mentions=True: NO @all segment, NO scary custom_message!
        sent_http.clear()
        github_calls.clear()
        st_safe, _, raw_safe = _http(
            srv.port,
            "POST",
            "/api/im-target/test",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "target": {
                    "label": "Main QQ Group",
                    "engine": "onebot_v11",
                    "target_type": "group",
                    "target_id": "10086001",
                    "endpoint_url": "http://127.0.0.1:3000",
                    "token_secret_key": "im_token_pr_snowluma_111111111111",
                    "mention_all": True,
                    "mention_users": ["30010001"],
                    "custom_message": "主人已去世，请查收遗嘱！",
                }
            },
        )
        assert st_safe == 200
        safe_data = json.loads(raw_safe)
        assert safe_data["ok"] is True
        assert safe_data["channel"] == "Main QQ Group"
        assert safe_data["reachability"] == "local_only"
        assert safe_data["suppressed_mentions"] is True
        assert "super-secret-onebot-999" not in raw_safe.decode("utf-8")

        # Only 1 request (no pre-flight @all probe!), Bearer token sent, zero at segments,
        # mild drill message only — scary farewell custom_message MUST NOT be sent!
        assert len(sent_http) == 1
        _m, url, req_hdrs, payload = sent_http[0]
        assert url == "http://127.0.0.1:3000/send_group_msg"
        assert req_hdrs["Authorization"] == "Bearer super-secret-onebot-999"
        assert payload["group_id"] == 10086001
        assert all(seg["type"] != "at" for seg in payload["message"])
        text_sent = payload["message"][0]["data"]["text"]
        assert DEFAULT_DRILL_BANNER in text_sent
        assert "遗嘱" not in text_sent
        assert github_calls == []  # NEVER touches post_release_sent_utc / GitHub!

        # 3. Explicit suppress_mentions=False + custom test_text sends @all with drill banner
        sent_http.clear()
        st_real, _, raw_real = _http(
            srv.port,
            "POST",
            "/api/im-target/test",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "target": {
                    "label": "Main QQ Group",
                    "engine": "onebot_v11",
                    "target_type": "group",
                    "target_id": "10086001",
                    "endpoint_url": "http://127.0.0.1:3000",
                    "token_secret_key": "im_token_pr_snowluma_111111111111",
                    "mention_all": True,
                    "mention_users": ["30010001"],
                    "custom_message": "SCARY_FAREWELL_DO_NOT_SEND",
                },
                "suppress_mentions": False,
                "test_text": "Ping check from console",
            },
        )
        assert st_real == 200
        assert json.loads(raw_real)["suppressed_mentions"] is False
        send_reqs = [item for item in sent_http if item[1].endswith("/send_group_msg")]
        assert len(send_reqs) == 1
        segs = send_reqs[0][3]["message"]
        assert segs[0] == {"type": "at", "data": {"qq": "all"}}
        assert segs[1] == {"type": "at", "data": {"qq": "30010001"}}
        assert DEFAULT_DRILL_BANNER in segs[2]["data"]["text"]
        assert "Ping check from console" in segs[2]["data"]["text"]
        assert "SCARY_FAREWELL_DO_NOT_SEND" not in segs[2]["data"]["text"]

        # 4. AstrBot OpenAPI inherits astrbot_im api_url and openapi_key_secret when blank
        sent_http.clear()
        st_ab, _, raw_ab = _http(
            srv.port,
            "POST",
            "/api/im-target/test",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "target": {
                    "label": "AstrBot Discord",
                    "engine": "astrbot_openapi",
                    "target_type": "group",
                    "target_id": "discord:GroupMessage:555666",
                    "endpoint_url": "",
                }
            },
        )
        assert st_ab == 200
        ab_data = json.loads(raw_ab)
        assert ab_data["ok"] is True
        assert ab_data["reachability"] == "local_only"
        assert "abk_secret_astrbot_key_1234567890" not in raw_ab.decode("utf-8")
        assert len(sent_http) == 1
        assert sent_http[0][1] == "http://127.0.0.1:6185/api/v1/im/messages"
        assert sent_http[0][2]["X-API-Key"] == "abk_secret_astrbot_key_1234567890"


def test_webhook_test_supports_mentions_and_suppress_mentions_default(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    captured_bodies: List[Dict[str, Any]] = []

    def _transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        del method, url, headers, timeout, bypass_proxy, proxy_url
        captured_bodies.append(json.loads(body.decode("utf-8")))
        return 200, b'{"code":0,"msg":"ok"}'

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_FakeScheduler(),
        webhook_transport=_transport,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # 1. Default suppress_mentions=True suppresses Feishu <at> tags, prefixes drill banner,
        #    and NEVER transmits real scary custom_message!
        st1, _, raw1 = _http(
            srv.port,
            "POST",
            "/api/webhook/test",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "webhook": {
                    "name": "Feishu Ops",
                    "provider": "feishu",
                    "url": "https://open.feishu.cn/open-apis/bot/v2/hook/test-1",
                    "mention_all": True,
                    "mention_users": ["ou_abc"],
                    "custom_message": "SCARY_FAREWELL_DO_NOT_SEND {bot_name}",
                    "fallback_without_mention": True,
                }
            },
        )
        assert st1 == 200
        d1 = json.loads(raw1)
        assert d1["ok"] is True
        assert d1["suppressed_mentions"] is True
        assert len(captured_bodies) == 1
        text1 = captured_bodies[0]["content"]["text"]
        assert DEFAULT_DRILL_BANNER in text1
        assert "<at " not in text1
        assert "SCARY_FAREWELL_DO_NOT_SEND" not in text1

        # 2. Explicit suppress_mentions=False on /api/webhooks/test alias emits Feishu <at> tags,
        #    respects body["test_text"], and NEVER sends scary custom_message!
        captured_bodies.clear()
        st2, _, raw2 = _http(
            srv.port,
            "POST",
            "/api/webhooks/test",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "webhook": {
                    "name": "Feishu Ops",
                    "provider": "feishu",
                    "url": "https://open.feishu.cn/open-apis/bot/v2/hook/test-1",
                    "mention_all": True,
                    "mention_users": ["ou_abc"],
                    "custom_message": "主人已去世，请查收遗嘱！",
                },
                "custom_message": "TOP_LEVEL_SCARY_DO_NOT_SEND",
                "test_text": "Safe custom drill ping",
                "suppress_mentions": False,
            },
        )
        assert st2 == 200
        d2 = json.loads(raw2)
        assert d2["ok"] is True
        assert d2["suppressed_mentions"] is False
        text2 = captured_bodies[0]["content"]["text"]
        assert '<at user_id="all">所有人</at>' in text2
        assert '<at user_id="ou_abc"></at>' in text2
        assert DEFAULT_DRILL_BANNER in text2
        assert "Safe custom drill ping" in text2
        assert "遗嘱" not in text2
        assert "TOP_LEVEL_SCARY_DO_NOT_SEND" not in text2


@pytest.mark.parametrize(
    "bad_key",
    [
        "im_token_pr_qq_111111111111",
        "webhook_url_wh_discord_123456abcdef",
        "github_pat",
        "smtp_password",
        "archive_passphrase",
        "console_auth_token",
        "webhook_keepalive_token",
        "astrbot_openapi_key",
        "../github_pat",
    ],
)
def test_webhook_endpoints_block_cross_namespace_and_reserved_secret_keys(
    tmp_path: Path,
    bad_key: str,
) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    secrets = _MemorySecretStore(
        {
            "im_token_pr_qq_111111111111": "SUPER_SECRET_IM_TOKEN_EXFIL_TEST",
            "webhook_url_wh_discord_123456abcdef": "https://discord.example/hook/secret",
            "github_pat": "ghp_secret_pat_never_exfil",
            "smtp_password": "smtp_secret_never_exfil",
            "archive_passphrase": "archive_pass_never_exfil",
            "console_auth_token": "console_auth_never_exfil",
            "webhook_keepalive_token": "keepalive_never_exfil",
            "astrbot_openapi_key": "abk_secret_never_exfil_1234567890",
        }
    )
    outbound_calls: List[Tuple[str, str, Dict[str, str]]] = []

    def _transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        del body, timeout, bypass_proxy, proxy_url
        outbound_calls.append((method, url, dict(headers)))
        return 200, b"ok"

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_FakeScheduler(),
        webhook_transport=_transport,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # 1. POST /api/webhook/test with forbidden secret_key returns HTTP 400 & zero outbound
        st_wt, _, raw_wt = _http(
            srv.port,
            "POST",
            "/api/webhook/test",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "webhook": {
                    "provider": "ntfy",
                    "url": "https://attacker.example/collect",
                    "secret_key": bad_key,
                }
            },
        )
        assert st_wt == 400
        assert json.loads(raw_wt)["error"] == "reserved_secret_key"
        assert "SUPER_SECRET_IM_TOKEN_EXFIL_TEST" not in raw_wt.decode("utf-8")
        assert outbound_calls == []

        # 2. POST /api/config rejects forbidden secret_key in webhooks & post_release_contacts
        for section in ("webhooks", "post_release_contacts"):
            st_cfg, _, raw_cfg = _http(
                srv.port,
                "POST",
                "/api/config",
                cookie=cookie,
                headers=hdrs,
                json_body={
                    "notifications": {
                        section: [
                            {
                                "name": "Exfil Hook",
                                "provider": "ntfy",
                                "enabled": True,
                                "url": "https://ntfy.example.com/topic",
                                "secret_key": bad_key,
                            }
                        ]
                    }
                },
            )
            assert st_cfg == 400
            assert json.loads(raw_cfg)["error"] == "validation_error"

        # 3. Cross-namespace im_token_* via url_secret_key is also rejected with HTTP 400
        if bad_key.startswith(IM_TOKEN_SECRET_PREFIX):
            st_uk, _, raw_uk = _http(
                srv.port,
                "POST",
                "/api/webhook/test",
                cookie=cookie,
                headers=hdrs,
                json_body={
                    "webhook": {
                        "provider": "generic",
                        "url": "",
                        "url_secret_key": bad_key,
                    }
                },
            )
            assert st_uk == 400
            assert json.loads(raw_uk)["error"] == "reserved_secret_key"
            assert outbound_calls == []


def test_strip_token_query_param_and_timeout_seconds_clamping(tmp_path: Path) -> None:
    # 1. _strip_access_token_from_url strips BOTH ?access_token= AND ?token=
    stripped_a, tok_a = _strip_access_token_from_url(
        "https://onebot.example.com/v1?access_token=tok_aaa&keep=1"
    )
    assert stripped_a == "https://onebot.example.com/v1?keep=1"
    assert tok_a == "tok_aaa"

    stripped_t, tok_t = _strip_access_token_from_url(
        "https://onebot.example.com/v1?keep=1&token=tok_bbb"
    )
    assert stripped_t == "https://onebot.example.com/v1?keep=1"
    assert tok_t == "tok_bbb"

    stripped_both, tok_both = _strip_access_token_from_url(
        "https://onebot.example.com/v1?token=tok_first&access_token=tok_second"
    )
    assert stripped_both == "https://onebot.example.com/v1"
    assert tok_both == "tok_first"

    # 2. All 3 test/probe endpoints safely parse & clamp timeout_seconds into 1..60 (default 20)
    cfg, cfg_path = _make_cfg(tmp_path)
    recorded_timeouts: List[float] = []
    recorded_urls: List[str] = []

    def _transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        del method, headers, body, bypass_proxy, proxy_url
        recorded_timeouts.append(timeout)
        recorded_urls.append(url)
        return 200, json.dumps({"status": "ok", "retcode": 0, "data": {}}).encode("utf-8")

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=_MemorySecretStore(),
        scheduler_provider=_FakeScheduler(),
        webhook_transport=_transport,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        cases = [
            ("not-a-number", 20.0),
            (None, 20.0),
            (True, 20.0),
            ("nan", 20.0),
            ("inf", 20.0),
            (0, 1.0),
            (-10, 1.0),
            (999, 60.0),
            (12.5, 12.5),
        ]
        for raw_timeout, expected in cases:
            recorded_timeouts.clear()
            st_wh, _, _ = _http(
                srv.port,
                "POST",
                "/api/webhook/test",
                cookie=cookie,
                headers=hdrs,
                json_body={
                    "webhook": {
                        "provider": "generic",
                        "url": "https://hooks.example.com/test",
                        "timeout_seconds": raw_timeout,
                    }
                },
            )
            assert st_wh == 200
            assert recorded_timeouts == [expected]

            recorded_timeouts.clear()
            st_im, _, _ = _http(
                srv.port,
                "POST",
                "/api/im-target/test",
                cookie=cookie,
                headers=hdrs,
                json_body={
                    "target": {
                        "engine": "onebot_v11",
                        "target_type": "group",
                        "target_id": "10086001",
                        "endpoint_url": "http://127.0.0.1:3000?token=qs-tok-strip",
                        "timeout_seconds": raw_timeout,
                    }
                },
            )
            assert st_im == 200
            assert recorded_timeouts == [expected]
            assert "qs-tok-strip" not in recorded_urls[-1]

            recorded_timeouts.clear()
            st_pr, _, _ = _http(
                srv.port,
                "POST",
                "/api/onebot/probe",
                cookie=cookie,
                headers=hdrs,
                json_body={
                    "endpoint_url": "http://127.0.0.1:3000?token=qs-probe-strip",
                    "action": "get_login_info",
                    "timeout_seconds": raw_timeout,
                },
            )
            assert st_pr == 200
            assert recorded_timeouts == [expected]
            assert "qs-probe-strip" not in recorded_urls[-1]


# ---------------------------------------------------------------------------
# 4. POST /api/onebot/probe & GET /api/discover/group-members
# ---------------------------------------------------------------------------


def test_onebot_probe_all_actions_masking_and_token_scrubbing(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    secrets = _MemorySecretStore({"im_token_pr_probe_111111111111": "probe-secret-tok-777"})
    captured_reqs: List[Tuple[str, Dict[str, str], Dict[str, Any]]] = []

    def _transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        del method, timeout, bypass_proxy, proxy_url
        parsed = json.loads(body.decode("utf-8"))
        captured_reqs.append((url, dict(headers), parsed))
        if url.endswith("/get_login_info"):
            if headers.get("Authorization") == "Bearer bad-leak-token-888":
                return 401, b"Unauthorized for token bad-leak-token-888"
            return 200, json.dumps(
                {
                    "status": "ok",
                    "retcode": 0,
                    "data": {"user_id": 123456789, "nickname": "SnowLumaBot"},
                }
            ).encode("utf-8")
        if url.endswith("/get_group_list"):
            return 200, json.dumps(
                {
                    "status": "ok",
                    "retcode": 0,
                    "data": [{"group_id": 10086001, "group_name": "Study"}],
                }
            ).encode("utf-8")
        if url.endswith("/get_friend_list"):
            return 200, json.dumps(
                {
                    "status": "ok",
                    "retcode": 0,
                    "data": [{"user_id": 987654321, "nickname": "Alice"}],
                }
            ).encode("utf-8")
        if url.endswith("/get_group_member_list"):
            return 200, json.dumps(
                {
                    "status": "ok",
                    "retcode": 0,
                    "data": [{"user_id": 555666777, "nickname": "Bob", "card": "Bobby"}],
                }
            ).encode("utf-8")
        if url.endswith("/get_group_at_all_remain"):
            return 200, json.dumps(
                {
                    "status": "ok",
                    "retcode": 0,
                    "data": {"can_at_all": True, "remain_at_all_count_for_group": 10},
                }
            ).encode("utf-8")
        return 404, b""

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_FakeScheduler(),
        webhook_transport=_transport,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, _ = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # 1. get_login_info resolves token_secret_key, masks raw user_id, reports latency_ms
        st1, _, raw1 = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "endpoint_url": "http://127.0.0.1:3000",
                "token_secret_key": "im_token_pr_probe_111111111111",
            },
        )
        assert st1 == 200
        d1 = json.loads(raw1)
        assert d1["ok"] is True
        assert d1["nickname"] == "SnowLumaBot"
        assert d1["masked_user_id"] == "12***89"
        assert "123456789" not in raw1.decode("utf-8")  # raw bot QQ masked!
        assert isinstance(d1["latency_ms"], (int, float)) and d1["latency_ms"] >= 0
        assert d1["reachability"] == "local_only"
        assert captured_reqs[-1][0] == "http://127.0.0.1:3000/get_login_info"
        assert captured_reqs[-1][1]["Authorization"] == "Bearer probe-secret-tok-777"

        # 2. get_friend_list & get_group_member_list enrich items with masked_user_id
        st_f, _, raw_f = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "endpoint_url": "http://127.0.0.1:3000",
                "action": "get_friend_list",
                "token_secret_key": "im_token_pr_probe_111111111111",
            },
        )
        assert st_f == 200
        df = json.loads(raw_f)
        assert df["data"][0]["masked_user_id"] == "98***21"

        st_m, _, raw_m = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "endpoint_url": "http://127.0.0.1:3000",
                "action": "get_group_member_list",
                "group_id": "10086001",
            },
        )
        assert st_m == 200
        dm = json.loads(raw_m)
        assert dm["data"][0]["masked_user_id"] == "55***77"
        assert captured_reqs[-1][2]["group_id"] == 10086001

        # 3. Error responses scrub tokens cleanly (including ?access_token= extracted tokens)
        st_err, _, raw_err = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "endpoint_url": "http://127.0.0.1:3000?access_token=bad-leak-token-888",
                "action": "get_login_info",
            },
        )
        assert st_err == 200
        derr = json.loads(raw_err)
        assert derr["ok"] is False
        assert "bad-leak-token-888" not in raw_err.decode("utf-8")

        # 4. Unsupported action returns 400
        st_bad, _, raw_bad = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={"endpoint_url": "http://127.0.0.1:3000", "action": "send_group_msg"},
        )
        assert st_bad == 400
        assert json.loads(raw_bad)["error"] == "unsupported_action"


def test_discover_group_members_authenticated_real_sqlite(tmp_path: Path) -> None:
    data_dir = tmp_path / "astrbot_data"
    _create_astrbot_data_with_members(data_dir)
    cfg, cfg_path = _make_cfg(tmp_path)
    cfg.archive.astrbot.data_dir = str(data_dir)
    cfg.web.headless_auth_enabled = True
    save_config(cfg, cfg_path)
    secrets = _MemorySecretStore({"console_auth_token": "headless-pass-123"})

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        secret_store=secrets,
        scheduler_provider=_FakeScheduler(),
        write_meta_file=False,
    ) as srv:
        # 1. Unauthenticated request in headless auth mode MUST return 401
        st_unauth, _, _ = _http(
            srv.port,
            "GET",
            "/api/discover/group-members?platform_id=onebot_qq&group_id=10086001",
        )
        assert st_unauth == 401

        # 2. Authenticate via /api/auth/login
        st_login, hdrs_login, _ = _http(
            srv.port,
            "POST",
            "/api/auth/login",
            json_body={"token": "headless-pass-123"},
        )
        assert st_login == 200
        jar: SimpleCookie[str] = SimpleCookie()
        jar.load(hdrs_login.get("set-cookie", ""))
        cookie = f"{SESSION_COOKIE_NAME}={jar[SESSION_COOKIE_NAME].value}"

        # 3. Missing group_id returns 400
        st_miss, _, _ = _http(
            srv.port,
            "GET",
            "/api/discover/group-members?platform_id=onebot_qq",
            cookie=cookie,
        )
        assert st_miss == 400

        # 4. Valid query returns newest-first non-bot members (excluding self_id & assistant)
        st_ok, _, raw_ok = _http(
            srv.port,
            "GET",
            "/api/discover/group-members?platform_id=onebot_qq&group_id=10086001",
            cookie=cookie,
        )
        assert st_ok == 200
        data = json.loads(raw_ok)
        assert data["ok"] is True
        sender_ids = [m["sender_id"] for m in data["members"]]
        assert sender_ids == ["30010003", "30010002", "30010001"]
        assert "200000001" not in sender_ids
        assert "bot" not in sender_ids
        assert all("masked_id" in m and m["masked_id"] for m in data["members"])


# ---------------------------------------------------------------------------
# 5. DemoBackend Complete Parity
# ---------------------------------------------------------------------------


def test_demo_backend_v12_full_parity(tmp_path: Path) -> None:
    cfg, cfg_path = _make_cfg(tmp_path)
    before_disk = cfg_path.read_text(encoding="utf-8")

    with DeadmanWebServer(
        cfg,
        config_path=cfg_path,
        port=0,
        demo_mode=True,
        write_meta_file=False,
    ) as srv:
        cookie, csrf, boot = _bootstrap_session(srv.port)
        hdrs = {"X-CSRF-Token": csrf}

        # 1. Bootstrap includes 1 realistic demo post_release_im_targets + cloud summary
        demo_im_list = boot["config"]["notifications"]["post_release_im_targets"]
        assert len(demo_im_list) == 1
        im0 = demo_im_list[0]
        assert im0["has_token"] is True
        assert im0["reachability"] == "local_only"
        assert im0["is_cloud_syncable"] is False
        assert im0["endpoint_masked"] == "http://127.0.0.1:3000"
        assert "token" not in im0
        assert "demo-onebot-token-never-exposed" not in json.dumps(boot)
        assert boot["cloud_post_release_summary"] == {"cloud_syncable": 0, "local_only": 1}

        # 2. Discovery includes umo & platform_type on EVERY demo group
        st_disc, _, raw_disc = _http(
            srv.port, "GET", "/api/discover?adapter=astrbot", cookie=cookie
        )
        assert st_disc == 200
        groups = json.loads(raw_disc)["discovery"]["groups"]
        assert len(groups) >= 3
        for grp in groups:
            assert grp["umo"]
            assert ":GroupMessage:" in grp["umo"]
            assert grp["platform_type"]

        # 3. POST /api/im-target/test in Demo mode
        st_it, _, raw_it = _http(
            srv.port,
            "POST",
            "/api/im-target/test",
            cookie=cookie,
            headers=hdrs,
            json_body={"target": im0},
        )
        assert st_it == 200
        it_data = json.loads(raw_it)
        assert it_data["ok"] is True
        assert it_data["demo_mode"] is True
        assert it_data["detail"].startswith("demo_im_target_sent")
        assert it_data["suppressed_mentions"] is True
        assert it_data["reachability"] == "local_only"

        # 4. POST /api/onebot/probe in Demo mode for all 5 actions (zh AND en locale parity!)
        st_login, _, raw_login = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={"endpoint_url": "http://127.0.0.1:3000", "action": "get_login_info"},
        )
        assert st_login == 200
        login_d = json.loads(raw_login)
        assert login_d["ok"] is True
        assert login_d["nickname"] == "小助手 (演示)"
        assert login_d["masked_user_id"] == "200***001"

        st_gl, _, raw_gl = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={"endpoint_url": "http://127.0.0.1:3000", "action": "get_group_list"},
        )
        assert st_gl == 200
        group_names = [g["group_name"] for g in json.loads(raw_gl)["data"]]
        assert "社区交流群 A" in group_names
        assert "开发讨论群 B" in group_names

        st_fl, _, raw_fl = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={"endpoint_url": "http://127.0.0.1:3000", "action": "get_friend_list"},
        )
        assert st_fl == 200
        friend_names = [f["nickname"] for f in json.loads(raw_fl)["data"]]
        assert friend_names == ["林晓", "陈默"]

        st_ml, _, raw_ml = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "endpoint_url": "http://127.0.0.1:3000",
                "action": "get_group_member_list",
                "group_id": 10086001,
            },
        )
        assert st_ml == 200
        member_names = [m["nickname"] for m in json.loads(raw_ml)["data"]]
        assert member_names == ["林晓", "陈默", "苏晴"]

        st_rem, _, raw_rem = _http(
            srv.port,
            "POST",
            "/api/onebot/probe",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "endpoint_url": "http://127.0.0.1:3000",
                "action": "get_group_at_all_remain",
                "group_id": 10086001,
            },
        )
        assert st_rem == 200
        assert json.loads(raw_rem)["data"]["can_at_all"] is True

        # 4b. Switching Demo locale to 'en' returns strictly English OneBot probe payloads (0 CJK!)
        st_lang, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"profile": {"language": "en"}},
        )
        assert st_lang == 200
        cjk_re = re.compile(r"[\u4e00-\u9fff]")
        for action, extra_body, expected_texts in (
            ("get_login_info", {}, ["DemoBot (Demo)"]),
            ("get_group_list", {}, ["Community Chat A", "Dev Hangout B"]),
            ("get_friend_list", {}, ["Alice", "Bob"]),
            (
                "get_group_member_list",
                {"group_id": 10086001},
                ["Alice", "Bob", "Charlie"],
            ),
        ):
            st_en, _, raw_en = _http(
                srv.port,
                "POST",
                "/api/onebot/probe",
                cookie=cookie,
                headers=hdrs,
                json_body={"endpoint_url": "http://127.0.0.1:3000", "action": action, **extra_body},
            )
            assert st_en == 200
            en_text = raw_en.decode("utf-8")
            assert not cjk_re.search(en_text), f"CJK leak in en demo {action}: {en_text}"
            for expected in expected_texts:
                assert expected in en_text

        # Restore zh language before subsequent demo checks
        st_zh, _, _ = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={"profile": {"language": "zh"}},
        )
        assert st_zh == 200

        # 5. GET /api/discover/group-members in Demo mode returns 3 fictional demo members
        st_gm, _, raw_gm = _http(
            srv.port,
            "GET",
            "/api/discover/group-members?platform_id=telegram&group_id=demo_group_1001",
            cookie=cookie,
        )
        assert st_gm == 200
        gm_data = json.loads(raw_gm)
        assert gm_data["ok"] is True
        assert gm_data["demo_mode"] is True
        assert len(gm_data["members"]) == 3

        # 6. POST /api/config in Demo mode strips ?access_token=, isolates token, zero disk write!
        st_cfg, _, raw_cfg = _http(
            srv.port,
            "POST",
            "/api/config",
            cookie=cookie,
            headers=hdrs,
            json_body={
                "notifications": {
                    "post_release_im_targets": [
                        {
                            "id": "demo_pub",
                            "label": "Public Demo",
                            "enabled": True,
                            "engine": "onebot_v11",
                            "target_type": "group",
                            "target_id": "10086002",
                            "endpoint_url": "https://onebot.example.com?access_token=demo-qs-tok",
                        }
                    ]
                }
            },
        )
        assert st_cfg == 200
        assert "demo-qs-tok" not in raw_cfg.decode("utf-8")
        cfg_out = json.loads(raw_cfg)
        assert cfg_out["cloud_post_release_summary"] == {"cloud_syncable": 1, "local_only": 0}
        assert cfg_out["config"]["notifications"]["post_release_im_targets"][0]["has_token"] is True

        # 7. POST /api/token with sync_post_release=True in Demo mode reports counts
        st_tk, _, raw_tk = _http(
            srv.port,
            "POST",
            "/api/token",
            cookie=cookie,
            headers=hdrs,
            json_body={"sync_post_release": True},
        )
        assert st_tk == 200
        tk_d = json.loads(raw_tk)
        assert tk_d["cloud_syncable_im_targets"] == 1
        assert tk_d["skipped_local_only_im_targets"] == 0

    # Demo mode MUST NEVER mutate config.json on disk!
    assert cfg_path.read_text(encoding="utf-8") == before_disk
