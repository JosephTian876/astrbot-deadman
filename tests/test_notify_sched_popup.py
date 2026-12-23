"""Comprehensive unit tests for core.notifier, core.scheduler, and core.popup."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import plistlib
import shutil
import smtplib
import subprocess
import sys
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from astrbot_deadman.core.interfaces import NotifyChannel
from astrbot_deadman.core.models import ChannelResult, NotifyEvent
from astrbot_deadman.core.notifier import (
    SUPPORTED_WEBHOOK_PROVIDERS,
    AstrBotOpenApiChannel,
    DesktopNotifyChannel,
    NotificationHub,
    SmtpEmailChannel,
    UniversalWebhookChannel,
    compute_dingtalk_sign,
    compute_feishu_sign,
    is_loopback_url,
    scrub_secrets,
)
from astrbot_deadman.core.popup import (
    TEMPLATES_DIR,
    GraceWaitPopupProvider,
    LinuxPopupProvider,
    MacOSPopupProvider,
    WindowsWpfPopupProvider,
    create_popup_provider,
    map_popup_exit_code,
)
from astrbot_deadman.core.scheduler import (
    CronSchedulerProvider,
    DaemonSchedulerProvider,
    LinuxSystemdSchedulerProvider,
    MacOSLaunchdSchedulerProvider,
    WindowsTaskSchedulerProvider,
    create_scheduler_provider,
)

# ---------------------------------------------------------------------------
# Helpers & Mock Transports
# ---------------------------------------------------------------------------


def _sample_event(
    *,
    kind: str = "warning",
    severity: str = "warning",
    title: str = "Deadman Warning",
    body: str = "48 hours elapsed without owner activity.",
    remaining_hours: Optional[float] = 24.0,
) -> NotifyEvent:
    return NotifyEvent(
        kind=kind,  # type: ignore[arg-type]
        title=title,
        body=body,
        severity=severity,  # type: ignore[arg-type]
        repo="example/continuity-vault",
        repo_url="https://github.com/example/continuity-vault",
        remaining_hours=remaining_hours,
        extra={"cycle": "2026-05-01T00:00:00Z"},
    )


class RecordingTransport:
    """Injectable fake HTTP transport recording every call."""

    def __init__(
        self,
        responses: Optional[List[Any]] = None,
        default_response: Tuple[int, bytes] = (200, b'{"ok": true}'),
    ) -> None:
        self.calls: List[Dict[str, Any]] = []
        self._responses = list(responses or [])
        self._default = default_response

    def __call__(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": body,
                "timeout": timeout,
                "bypass_proxy": bypass_proxy,
                "proxy_url": proxy_url,
            }
        )
        if self._responses:
            nxt = self._responses.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt
        return self._default


class FakeSmtpServer:
    """Fake smtplib.SMTP / SMTP_SSL server capturing protocol calls."""

    instances: List["FakeSmtpServer"] = []
    raise_on_login: Optional[Exception] = None

    def __init__(
        self,
        host: str,
        port: int = 0,
        local_hostname: Optional[str] = None,
        timeout: float = 0,
        context: Any = None,
    ) -> None:
        self.host = host
        self.port = port
        self.local_hostname = local_hostname
        self.timeout = timeout
        self.context = context
        self.actions: List[Tuple[str, Any]] = []
        self.sent_messages: List[Tuple[str, List[str], str]] = []
        FakeSmtpServer.instances.append(self)

    def __enter__(self) -> "FakeSmtpServer":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.actions.append(("quit", None))

    def ehlo(self) -> None:
        self.actions.append(("ehlo", None))

    def starttls(self, context: Any = None) -> None:
        self.actions.append(("starttls", context is not None))

    def login(self, user: str, password: str) -> None:
        self.actions.append(("login", (user, password)))
        if FakeSmtpServer.raise_on_login is not None:
            raise FakeSmtpServer.raise_on_login

    def sendmail(self, from_addr: str, to_addrs: List[str], msg: str) -> Dict[str, Any]:
        self.sent_messages.append((from_addr, list(to_addrs), msg))
        self.actions.append(("sendmail", len(to_addrs)))
        return {}


# ---------------------------------------------------------------------------
# 1. UniversalWebhookChannel — All 10 Providers
# ---------------------------------------------------------------------------


def test_supported_webhook_providers_count_and_invalid_provider() -> None:
    assert len(SUPPORTED_WEBHOOK_PROVIDERS) == 10
    with pytest.raises(ValueError, match="Unsupported webhook provider"):
        UniversalWebhookChannel(provider="unknown_provider", url="https://example.invalid/hook")


def test_webhook_telegram() -> None:
    transport = RecordingTransport(default_response=(200, b'{"ok": true, "result": {}}'))
    ch = UniversalWebhookChannel(
        provider="telegram",
        url="12345:TEST_BOT_TOKEN",
        chat_id="987654",
        timeout_seconds=33.0,
        transport=transport,
    )
    res = ch.send(_sample_event())
    assert res.ok is True
    assert res.http_status == 200
    call = transport.calls[0]
    assert call["url"] == "https://api.telegram.org/bot12345:TEST_BOT_TOKEN/sendMessage"
    assert call["timeout"] == 33.0
    payload = json.loads(call["body"].decode("utf-8"))
    assert payload["chat_id"] == "987654"
    assert "Deadman Warning" in payload["text"]

    # Telegram HTTP 200 with ok:false must report failure
    transport_err = RecordingTransport(
        default_response=(200, b'{"ok": false, "description": "Bad Request: chat not found"}')
    )
    ch_err = UniversalWebhookChannel(
        provider="telegram",
        url="https://api.telegram.org/bot12345:TEST/sendMessage",
        chat_id="0",
        transport=transport_err,
    )
    res_err = ch_err.send(_sample_event())
    assert res_err.ok is False
    assert "telegram_error" in res_err.detail


def test_webhook_discord() -> None:
    transport = RecordingTransport(default_response=(204, b""))
    ch = UniversalWebhookChannel(
        provider="discord",
        url="https://discord.com/api/webhooks/12345/test-token",
        transport=transport,
    )
    res = ch.send(_sample_event(severity="critical", title="Vault Released"))
    assert res.ok is True
    assert res.http_status == 204
    payload = json.loads(transport.calls[0]["body"].decode("utf-8"))
    assert "Vault Released" in payload["content"]
    assert len(payload["embeds"]) == 1
    assert payload["embeds"][0]["color"] == 0xE74C3C
    assert payload["embeds"][0]["url"] == "https://github.com/example/continuity-vault"


def test_webhook_bark() -> None:
    transport = RecordingTransport(default_response=(200, b'{"code": 200, "message": "success"}'))
    ch = UniversalWebhookChannel(
        provider="bark",
        url="https://api.day.app/test-device-key",
        group="continuity-alerts",
        transport=transport,
    )
    res_warn = ch.send(_sample_event(severity="warning"))
    assert res_warn.ok is True
    payload_warn = json.loads(transport.calls[0]["body"].decode("utf-8"))
    assert payload_warn["title"] == "Deadman Warning"
    assert payload_warn["group"] == "continuity-alerts"
    assert payload_warn["level"] == "timeSensitive"

    res_crit = ch.send(_sample_event(severity="critical"))
    assert res_crit.ok is True
    payload_crit = json.loads(transport.calls[1]["body"].decode("utf-8"))
    assert payload_crit["level"] == "critical"


def test_webhook_serverchan() -> None:
    transport = RecordingTransport(default_response=(200, b'{"code": 0, "message": ""}'))
    ch = UniversalWebhookChannel(
        provider="serverchan",
        url="https://sctapi.ftqq.com/SCT_TEST_KEY.send",
        transport=transport,
    )
    res = ch.send(_sample_event())
    assert res.ok is True
    payload = json.loads(transport.calls[0]["body"].decode("utf-8"))
    assert payload["title"] == "Deadman Warning"
    assert "### [WARNING] Deadman Warning" in payload["desp"]


def test_webhook_pushplus() -> None:
    transport = RecordingTransport(default_response=(200, b'{"code": 200, "msg": "ok"}'))
    ch = UniversalWebhookChannel(
        provider="pushplus",
        secret="pushplus-test-token",
        transport=transport,
    )
    res = ch.send(_sample_event())
    assert res.ok is True
    call = transport.calls[0]
    assert call["url"] == "https://www.pushplus.plus/send"
    payload = json.loads(call["body"].decode("utf-8"))
    assert payload["token"] == "pushplus-test-token"
    assert payload["title"] == "Deadman Warning"
    assert payload["template"] == "markdown"
    assert "48 hours elapsed" in payload["content"]


def test_webhook_feishu_with_hmac_signature() -> None:
    fixed_ts = 1714521600.0
    secret = "feishu-hmac-secret"
    transport = RecordingTransport(default_response=(200, b'{"code": 0, "msg": "success"}'))
    ch = UniversalWebhookChannel(
        provider="feishu",
        url="https://open.feishu.cn/open-apis/bot/v2/hook/test-hook",
        secret=secret,
        transport=transport,
        clock_fn=lambda: fixed_ts,
    )
    res = ch.send(_sample_event())
    assert res.ok is True
    payload = json.loads(transport.calls[0]["body"].decode("utf-8"))
    assert payload["msg_type"] == "text"
    assert payload["timestamp"] == "1714521600"

    expected_sign = base64.b64encode(
        hmac.new(f"1714521600\n{secret}".encode("utf-8"), digestmod=hashlib.sha256).digest()
    ).decode("utf-8")
    assert payload["sign"] == expected_sign
    assert compute_feishu_sign("1714521600", secret) == expected_sign


def test_webhook_dingtalk_with_hmac_query_signature() -> None:
    fixed_ts = 1714521600.123
    secret = "SEC_TEST_DINGTALK"
    transport = RecordingTransport(default_response=(200, b'{"errcode": 0, "errmsg": "ok"}'))
    ch = UniversalWebhookChannel(
        provider="dingtalk",
        url="https://oapi.dingtalk.com/robot/send?access_token=test-tok",
        secret=secret,
        transport=transport,
        clock_fn=lambda: fixed_ts,
    )
    res = ch.send(_sample_event())
    assert res.ok is True
    call = transport.calls[0]
    parsed = urllib.parse.urlsplit(call["url"])
    qs = urllib.parse.parse_qs(parsed.query)
    assert qs["access_token"] == ["test-tok"]
    assert qs["timestamp"] == ["1714521600123"]

    expected_sign = base64.b64encode(
        hmac.new(
            secret.encode("utf-8"),
            f"1714521600123\n{secret}".encode("utf-8"),
            digestmod=hashlib.sha256,
        ).digest()
    ).decode("utf-8")
    assert qs["sign"] == [expected_sign]
    assert compute_dingtalk_sign("1714521600123", secret) == expected_sign

    payload = json.loads(call["body"].decode("utf-8"))
    assert payload["msgtype"] == "markdown"
    assert payload["markdown"]["title"] == "Deadman Warning"


def test_webhook_wecom() -> None:
    transport = RecordingTransport(default_response=(200, b'{"errcode": 0, "errmsg": "ok"}'))
    ch = UniversalWebhookChannel(
        provider="wecom",
        url="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key",
        transport=transport,
    )
    res = ch.send(_sample_event())
    assert res.ok is True
    payload = json.loads(transport.calls[0]["body"].decode("utf-8"))
    assert payload["msgtype"] == "markdown"
    assert "### [WARNING] Deadman Warning" in payload["markdown"]["content"]


def test_webhook_ntfy_headers_and_utf8_title() -> None:
    transport = RecordingTransport(default_response=(200, b'{"id": "123"}'))
    ch = UniversalWebhookChannel(
        provider="ntfy",
        url="https://ntfy.example.invalid/deadman-topic",
        secret="ntfy-bearer-secret",
        transport=transport,
    )
    res = ch.send(_sample_event(severity="critical", title="紧急告警 Deadman"))
    assert res.ok is True
    call = transport.calls[0]
    assert call["headers"]["Content-Type"] == "text/plain; charset=utf-8"
    assert call["headers"]["Priority"] == "urgent"
    assert call["headers"]["Authorization"] == "Bearer ntfy-bearer-secret"
    # Title header must be pure ASCII (RFC 2047 encoded) for http.client safety
    call["headers"]["Title"].encode("ascii")
    assert "紧急告警 Deadman" in call["body"].decode("utf-8")


def test_webhook_generic_payload_hmac_loopback_and_http_error() -> None:
    fixed_ts = 1714521600.0
    secret = "generic-signing-secret"
    transport = RecordingTransport(
        responses=[
            (200, b"ok"),
            (502, b"Bad Gateway secret=generic-signing-secret"),
        ]
    )
    ch = UniversalWebhookChannel(
        provider="generic",
        url="http://127.0.0.1:9000/hook",
        secret=secret,
        proxy_url="http://proxy.example.invalid:8080",
        bypass_proxy=False,
        transport=transport,
        clock_fn=lambda: fixed_ts,
    )
    res_ok = ch.send(_sample_event())
    assert res_ok.ok is True
    call = transport.calls[0]
    # Loopback URL MUST always force bypass_proxy=True
    assert call["bypass_proxy"] is True
    payload = json.loads(call["body"].decode("utf-8"))
    assert payload["event"] == "warning"
    assert payload["title"] == "Deadman Warning"
    assert payload["severity"] == "warning"
    assert payload["repo"] == "example/continuity-vault"
    assert payload["repo_url"] == "https://github.com/example/continuity-vault"
    assert payload["remaining_hours"] == 24.0
    assert payload["timestamp_utc"] == "2024-05-01T00:00:00Z"
    assert payload["extra"] == {"cycle": "2026-05-01T00:00:00Z"}
    expected_sig = hmac.new(secret.encode("utf-8"), call["body"], hashlib.sha256).hexdigest()
    assert call["headers"]["X-Deadman-Signature"] == f"sha256={expected_sig}"

    # HTTP 502 error scrubs secret from detail
    res_err = ch.send(_sample_event())
    assert res_err.ok is False
    assert res_err.http_status == 502
    assert secret not in res_err.detail
    assert "***" in res_err.detail


@pytest.mark.parametrize(
    ("provider", "url", "secret", "resp_body", "err_fragment"),
    [
        (
            "feishu",
            "https://open.feishu.cn/open-apis/bot/v2/hook/test",
            "",
            b'{"code": 19021, "msg": "sign match fail"}',
            "feishu_error",
        ),
        (
            "dingtalk",
            "https://oapi.dingtalk.com/robot/send?access_token=test",
            "",
            b'{"errcode": 310000, "errmsg": "keywords not in content"}',
            "dingtalk_error",
        ),
        (
            "wecom",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test",
            "",
            b'{"errcode": 93000, "errmsg": "invalid webhook"}',
            "wecom_error",
        ),
        (
            "pushplus",
            "",
            "test-tok",
            b'{"code": 900, "msg": "invalid token"}',
            "pushplus_error",
        ),
        (
            "serverchan",
            "https://sctapi.ftqq.com/SCT_TEST.send",
            "",
            b'{"code": 40001, "message": "bad sendkey"}',
            "serverchan_error",
        ),
        (
            "bark",
            "https://api.day.app/test-key",
            "",
            b'{"code": 400, "message": "device key missing"}',
            "bark_error",
        ),
    ],
)
def test_webhook_provider_json_errors_and_transport_exceptions(
    provider: str,
    url: str,
    secret: str,
    resp_body: bytes,
    err_fragment: str,
) -> None:
    ch = UniversalWebhookChannel(
        provider=provider,
        url=url,
        secret=secret,
        transport=RecordingTransport(default_response=(200, resp_body)),
    )
    res = ch.send(_sample_event())
    assert res.ok is False
    assert err_fragment in res.detail

    ch_exc = UniversalWebhookChannel(
        provider=provider,
        url=url,
        secret=secret,
        transport=RecordingTransport(responses=[TimeoutError("connect timed out")]),
    )
    res_exc = ch_exc.send(_sample_event())
    assert res_exc.ok is False
    assert "TimeoutError" in res_exc.detail


def test_loopback_detection_and_scrub() -> None:
    assert is_loopback_url("http://127.0.0.1:6185/api") is True
    assert is_loopback_url("http://localhost:8080/hook") is True
    assert is_loopback_url("http://[::1]:8080/hook") is True
    assert is_loopback_url("https://api.telegram.org/bot123/sendMessage") is False
    assert scrub_secrets("token=superSecret123!", ["superSecret123!"]) == "token=***"


# ---------------------------------------------------------------------------
# 2. AstrBotOpenApiChannel, DesktopNotifyChannel, SmtpEmailChannel, Hub
# ---------------------------------------------------------------------------


def test_astrbot_openapi_channel_retry_timeout_and_platform_agnostic_umo() -> None:
    sleeps: List[float] = []
    transport = RecordingTransport(
        responses=[
            urllib.error.URLError("temporary reset"),
            (503, b"service restarting"),
            (200, b'{"status": "ok"}'),
        ]
    )
    ch = AstrBotOpenApiChannel(
        api_url="http://127.0.0.1:6185",
        api_key="test-openapi-key",
        target_umo="telegram:FriendMessage:owner_handle",
        timeout_seconds=42.0,
        bypass_proxy=True,
        max_retries=2,
        retry_backoff_seconds=0.5,
        max_backoff_seconds=1.5,
        transport=transport,
        sleep_fn=sleeps.append,
    )
    res = ch.send(_sample_event())
    assert res.ok is True
    assert res.http_status == 200
    assert len(transport.calls) == 3
    assert sleeps == [0.5, 1.0]
    for call in transport.calls:
        assert call["url"] == "http://127.0.0.1:6185/api/v1/im/messages"
        assert call["timeout"] == 42.0  # Honors configured timeout without shrinking
        assert call["bypass_proxy"] is True
        assert call["headers"]["X-API-Key"] == "test-openapi-key"
    body = json.loads(transport.calls[0]["body"].decode("utf-8"))
    assert body["umo"] == "telegram:FriendMessage:owner_handle"
    assert body["unified_msg_origin"] == "telegram:FriendMessage:owner_handle"
    assert body["message"][0]["type"] == "plain"

    # AstrBot OpenAPI HTTP 200 error envelope must report failure and scrub api_key
    transport_api_err = RecordingTransport(
        responses=[(200, b'{"status": "error", "message": "Missing key: umo test-openapi-key"}')]
    )
    ch_api_err = AstrBotOpenApiChannel(
        api_url="http://127.0.0.1:6185/api/v1/im/messages",
        api_key="test-openapi-key",
        target_umo="discord:FriendMessage:user_99",
        max_retries=2,
        transport=transport_api_err,
        sleep_fn=sleeps.append,
    )
    res_api_err = ch_api_err.send(_sample_event())
    assert res_api_err.ok is False
    assert res_api_err.http_status == 200
    assert "astrbot_api_error" in res_api_err.detail
    assert "test-openapi-key" not in res_api_err.detail
    assert len(transport_api_err.calls) == 1

    # 401/403 must NOT retry and must scrub api_key from error body
    transport_401 = RecordingTransport(responses=[(401, b"invalid key test-openapi-key")])
    ch_401 = AstrBotOpenApiChannel(
        api_url="http://127.0.0.1:6185/api/v1/im/messages",
        api_key="test-openapi-key",
        target_umo="discord:FriendMessage:user_99",
        max_retries=3,
        transport=transport_401,
        sleep_fn=sleeps.append,
    )
    res_401 = ch_401.send(_sample_event())
    assert res_401.ok is False
    assert res_401.http_status == 401
    assert len(transport_401.calls) == 1
    assert "test-openapi-key" not in res_401.detail


def test_desktop_notify_channel_cross_platform_and_headless() -> None:
    # Headless Linux (no DISPLAY / WAYLAND_DISPLAY)
    linux_headless = DesktopNotifyChannel(platform_name="linux", env={})
    res_hl = linux_headless.send(_sample_event())
    assert res_hl.ok is False
    assert res_hl.detail == "headless_no_desktop"

    # Linux with DISPLAY + notify-send
    cmds: List[List[str]] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    linux_gui = DesktopNotifyChannel(
        platform_name="linux",
        env={"DISPLAY": ":0"},
        which_fn=lambda b: f"/usr/bin/{b}" if b == "notify-send" else None,
        run_fn=fake_run,
    )
    assert linux_gui.send(_sample_event(severity="critical")).ok is True
    assert cmds[-1][0] == "/usr/bin/notify-send"
    assert "critical" in cmds[-1]

    # macOS osascript
    mac = DesktopNotifyChannel(
        platform_name="darwin",
        env={},
        which_fn=lambda b: "/usr/bin/osascript" if b == "osascript" else None,
        run_fn=fake_run,
    )
    assert mac.send(_sample_event()).ok is True
    assert cmds[-1][0] == "/usr/bin/osascript"

    # Windows Session 0 headless
    win_svc = DesktopNotifyChannel(platform_name="win32", env={"SESSIONNAME": "Services"})
    res_svc = win_svc.send(_sample_event())
    assert res_svc.ok is False
    assert res_svc.detail == "headless_no_desktop"

    # Windows desktop passes title/body via env vars (injection-safe)
    win_envs: List[Dict[str, str]] = []

    def win_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        win_envs.append(dict(kwargs.get("env") or {}))
        cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    win_gui = DesktopNotifyChannel(
        platform_name="win32",
        env={"SESSIONNAME": "Console"},
        which_fn=lambda b: "powershell.exe" if "powershell" in b else None,
        run_fn=win_run,
    )
    res_win = win_gui.send(_sample_event(title="$(whoami) alert", body="safe body"))
    assert res_win.ok is True
    assert "$(whoami)" not in " ".join(cmds[-1])
    assert win_envs[-1]["DEADMAN_NOTIFY_TITLE"] == "$(whoami) alert"
    assert win_envs[-1]["DEADMAN_NOTIFY_ICON"] == "Warning"


def test_smtp_email_channel_ssl_starttls_utf8_and_error_scrubbing() -> None:
    FakeSmtpServer.instances.clear()
    FakeSmtpServer.raise_on_login = None

    # 1. SSL (port 465) with UTF-8 Chinese subject/body
    ssl_ch = SmtpEmailChannel(
        smtp_host="smtp.example.invalid",
        smtp_port=465,
        username="sender@example.invalid",
        password="my-secret-smtp-password",
        from_addr="sender@example.invalid",
        to_addrs=["owner@example.invalid"],
        use_ssl=True,
        use_starttls=False,
        timeout_seconds=31.0,
        smtp_ssl_cls=FakeSmtpServer,
    )
    res_ssl = ssl_ch.send(_sample_event(title="中文警告通知", body="测试正文 UTF-8"))
    assert res_ssl.ok is True
    srv = FakeSmtpServer.instances[-1]
    assert srv.port == 465
    assert srv.local_hostname == "localhost"
    assert srv.timeout == 31.0
    assert srv.context is not None
    assert ("login", ("sender@example.invalid", "my-secret-smtp-password")) in srv.actions
    assert "=?utf-8?" in srv.sent_messages[0][2].lower()

    # 2. STARTTLS (port 587)
    tls_ch = SmtpEmailChannel(
        smtp_host="smtp.example.invalid",
        smtp_port=587,
        username="sender@example.invalid",
        password="starttls-password",
        from_addr="sender@example.invalid",
        to_addrs=["a@example.invalid", "b@example.invalid"],
        use_ssl=False,
        use_starttls=True,
        timeout_seconds=27.0,
        smtp_cls=FakeSmtpServer,
    )
    res_tls = tls_ch.send(_sample_event())
    assert res_tls.ok is True
    srv_tls = FakeSmtpServer.instances[-1]
    assert srv_tls.port == 587
    assert srv_tls.local_hostname == "localhost"
    assert srv_tls.timeout == 27.0
    assert ("starttls", True) in srv_tls.actions

    # 3. Auth failure MUST scrub password from detail
    FakeSmtpServer.raise_on_login = smtplib.SMTPAuthenticationError(
        535, b"Auth failed for password starttls-password"
    )
    res_fail = tls_ch.send(_sample_event())
    FakeSmtpServer.raise_on_login = None
    assert res_fail.ok is False
    assert "starttls-password" not in res_fail.detail
    assert "***" in res_fail.detail


def test_notification_hub_fault_isolation_event_filter_and_post_release() -> None:
    class ExplodingChannel(NotifyChannel):
        name = "exploding"
        enabled = True
        events = ("warning",)

        def send(self, event: NotifyEvent) -> ChannelResult:
            raise RuntimeError("boom inside channel")

    class RecordingChannel(NotifyChannel):
        def __init__(
            self,
            name: str,
            enabled: bool = True,
            events: Optional[Tuple[str, ...]] = None,
        ) -> None:
            self._name = name
            self._enabled = enabled
            self.events = events
            self.received: List[NotifyEvent] = []

        @property
        def name(self) -> str:
            return self._name

        @property
        def enabled(self) -> bool:
            return self._enabled

        def send(self, event: NotifyEvent) -> ChannelResult:
            self.received.append(event)
            return ChannelResult(channel=self.name, ok=True, detail="delivered")

    healthy_all = RecordingChannel("healthy_all")
    pat_only = RecordingChannel("pat_only", events=("pat_expiry",))
    disabled_ch = RecordingChannel("disabled_ch", enabled=False)
    trusted_contact = RecordingChannel("trusted_friend")

    hub = NotificationHub(
        channels=[ExplodingChannel(), healthy_all, pat_only, disabled_ch],
        post_release_channels=[trusted_contact],
    )

    results = hub.dispatch(_sample_event(kind="warning"))
    by_name = {r.channel: r for r in results}
    assert set(by_name.keys()) == {"exploding", "healthy_all"}
    assert by_name["exploding"].ok is False
    assert "RuntimeError" in by_name["exploding"].detail
    assert by_name["healthy_all"].ok is True
    assert len(pat_only.received) == 0
    assert len(disabled_ch.received) == 0

    # Post-release notices go to post_release_channels
    pr_results = hub.send_post_release_notices(
        repo="example/vault",
        repo_url="https://github.com/example/vault",
    )
    assert len(pr_results) == 1
    assert pr_results[0].ok is True
    assert trusted_contact.received[0].kind == "triggered_public"
    assert trusted_contact.received[0].severity == "critical"


def test_notification_hub_from_config_duck_typed() -> None:
    transport = RecordingTransport(default_response=(200, b'{"ok": true}'))
    secrets = {
        "im_key": "secret-im-key",
        "wh_url": "https://ntfy.example.invalid/topic",
        "pr_url": "https://ntfy.example.invalid/trusted",
    }

    class FakeSecretStore:
        def get(self, key: str) -> Optional[str]:
            return secrets.get(key)

    cfg = {
        "profile": {"brand_name": "Demo Deadman"},
        "github": {"proxy_mode": "direct"},
        "notifications": {
            "astrbot_im": {
                "enabled": True,
                "api_url": "http://127.0.0.1:6185",
                "openapi_key_secret": "im_key",
                "target_umo": "onebot_qq:FriendMessage:10001",
                "timeout_seconds": 30,
                "bypass_proxy": True,
            },
            "desktop": {"enabled": False},
            "webhooks": [
                {
                    "name": "my-ntfy",
                    "provider": "ntfy",
                    "enabled": True,
                    "url_secret_key": "wh_url",
                    "events": ["warning", "test"],
                }
            ],
            "post_release_contacts": [
                {
                    "name": "friend-ntfy",
                    "provider": "ntfy",
                    "enabled": True,
                    "url_secret_key": "pr_url",
                }
            ],
        },
    }
    hub = NotificationHub.from_config(cfg, secret_store=FakeSecretStore(), transport=transport)
    res = hub.dispatch(_sample_event(kind="warning"))
    assert len(res) == 2
    assert all(r.ok for r in res)

    pr = hub.send_post_release_notices(repo="example/vault")
    assert len(pr) == 1 and pr[0].ok is True


def test_notification_hub_from_deadman_config_dataclass() -> None:
    from astrbot_deadman.core.config import DeadmanConfig, WebhookTargetConfig

    transport = RecordingTransport(default_response=(200, b'{"ok": true}'))
    FakeSmtpServer.instances.clear()
    cfg = DeadmanConfig()
    cfg.notifications.desktop.enabled = False
    cfg.notifications.email.enabled = False
    cfg.notifications.email.smtp_host = "smtp.example.invalid"
    cfg.notifications.email.from_addr = "bot@example.invalid"
    cfg.notifications.email.to_addrs = ["owner@example.invalid"]
    cfg.notifications.post_release_emails = ["friend@example.invalid"]
    cfg.notifications.webhooks.append(
        WebhookTargetConfig(
            name="",
            provider="generic",
            enabled=True,
            url="https://example.invalid/hook",
            events=["warning"],
        )
    )

    hub = NotificationHub.from_config(cfg, transport=transport)
    assert any(ch.name == "webhook:generic" for ch in hub.channels)
    assert any(ch.name == "post_release_email" for ch in hub.post_release_channels)
    res = hub.dispatch(_sample_event(kind="warning"))
    assert any(r.channel == "webhook:generic" and r.ok for r in res)


# ---------------------------------------------------------------------------
# 3. Scheduler Providers
# ---------------------------------------------------------------------------


def test_linux_systemd_scheduler_generation_install_linger_and_uninstall(tmp_path: Path) -> None:
    ran_cmds: List[List[str]] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        ran_cmds.append(cmd)
        if cmd[0].endswith("loginctl"):
            return subprocess.CompletedProcess(cmd, 0, stdout="no\n", stderr="")
        if "is-active" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="active\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    sched = LinuxSystemdSchedulerProvider(
        unit_dir=tmp_path / "systemd-user",
        python_exe="/usr/bin/python3",
        username="example",
        run_fn=fake_run,
        which_fn=lambda b: f"/usr/bin/{b}",
    )
    ok, msg = sched.install({"config_path": "/etc/deadman/config.json"})
    assert ok is True
    assert "loginctl enable-linger example" in msg

    tick_timer = (tmp_path / "systemd-user" / "astrbot-deadman-tick.timer").read_text("utf-8")
    backup_timer = (tmp_path / "systemd-user" / "astrbot-deadman-backup.timer").read_text("utf-8")
    tick_service = (tmp_path / "systemd-user" / "astrbot-deadman-tick.service").read_text("utf-8")
    assert "Persistent=true" in tick_timer
    assert "OnUnitActiveSec=15min" in tick_timer
    assert "Persistent=true" in backup_timer
    assert "OnCalendar=*-*-* 04:15:00" in backup_timer
    assert "-m astrbot_deadman tick --config /etc/deadman/config.json" in tick_service

    inspected = sched.inspect()
    assert len(inspected) == 2
    assert all(item["exists"] and item["status"] == "active" for item in inspected)
    assert inspected[0]["linger_enabled"] is False

    u_ok, _ = sched.uninstall({})
    assert u_ok is True
    assert not (tmp_path / "systemd-user" / "astrbot-deadman-tick.timer").exists()


def test_cron_scheduler_fenced_idempotency() -> None:
    crontab_store = {"text": "0 2 * * * /usr/local/bin/unrelated-job\n"}

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[-1] == "-l":
            return subprocess.CompletedProcess(cmd, 0, stdout=crontab_store["text"], stderr="")
        if cmd[-1] == "-":
            crontab_store["text"] = kwargs.get("input", "")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    cron = CronSchedulerProvider(
        python_exe="/usr/bin/python3",
        run_fn=fake_run,
        which_fn=lambda b: "/usr/bin/crontab",
    )

    # First install
    ok1, _ = cron.install({})
    assert ok1 is True
    first_text = crontab_store["text"]
    assert "# astrbot-deadman:begin" in first_text
    assert "# astrbot-deadman:end" in first_text
    assert "unrelated-job" in first_text
    assert "*/15 * * * *" in first_text
    assert "15 4 * * *" in first_text

    # Second install must be strictly idempotent (no duplicate blocks)
    ok2, _ = cron.install({})
    assert ok2 is True
    assert crontab_store["text"] == first_text
    assert crontab_store["text"].count("# astrbot-deadman:begin") == 1

    inspected = cron.inspect()
    assert inspected[0]["exists"] is True
    assert len(inspected[0]["entries"]) == 2

    # Uninstall removes fenced block while preserving unrelated user entry
    u_ok, _ = cron.uninstall({})
    assert u_ok is True
    assert "# astrbot-deadman:begin" not in crontab_store["text"]
    assert "unrelated-job" in crontab_store["text"]

    # Second uninstall is idempotent
    u_ok2, _ = cron.uninstall({})
    assert u_ok2 is True


def test_macos_launchd_scheduler_valid_plist_parsing(tmp_path: Path) -> None:
    ran: List[List[str]] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        ran.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    launchd = MacOSLaunchdSchedulerProvider(
        agents_dir=tmp_path / "LaunchAgents",
        python_exe="/usr/local/bin/python3",
        run_fn=fake_run,
        which_fn=lambda b: "/bin/launchctl",
    )
    ok, _ = launchd.install({"workdir": "/opt/deadman"})
    assert ok is True

    tick_plist_path = tmp_path / "LaunchAgents" / "io.astrbot-deadman.tick.plist"
    backup_plist_path = tmp_path / "LaunchAgents" / "io.astrbot-deadman.backup.plist"
    assert tick_plist_path.is_file()
    assert backup_plist_path.is_file()

    tick_data = plistlib.loads(tick_plist_path.read_bytes())
    backup_data = plistlib.loads(backup_plist_path.read_bytes())
    assert tick_data["Label"] == "io.astrbot-deadman.tick"
    assert tick_data["StartInterval"] == 900
    assert tick_data["ProgramArguments"] == [
        "/usr/local/bin/python3",
        "-m",
        "astrbot_deadman",
        "tick",
    ]
    assert tick_data["WorkingDirectory"] == "/opt/deadman"

    assert backup_data["Label"] == "io.astrbot-deadman.backup"
    assert backup_data["StartCalendarInterval"] == {"Hour": 4, "Minute": 15}
    assert backup_data["ProgramArguments"][-1] == "backup-sync"

    inspected = launchd.inspect()
    assert len(inspected) == 2 and all(i["exists"] for i in inspected)

    u_ok, _ = launchd.uninstall({})
    assert u_ok is True
    assert not tick_plist_path.exists()
    assert not backup_plist_path.exists()


def test_windows_task_scheduler_mock_commands_and_custom_prefix() -> None:
    ran: List[List[str]] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        ran.append(cmd)
        if "/Query" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="Status: Ready\nNext Run Time: 2026-05-01 04:15:00\nLast Run Time: N/A\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    win = WindowsTaskSchedulerProvider(
        task_prefix="CustomDeadman",
        python_exe=r"C:\Python312\python.exe",
        run_fn=fake_run,
        which_fn=lambda b: b,
    )
    script = win.build_register_script({"config_path": r"C:\deadman\config.json"})
    assert "-StartWhenAvailable" in script
    assert "CustomDeadmanTick" in script
    assert "CustomDeadmanBackupSync" in script
    assert "-m astrbot_deadman tick" in script
    assert "-m astrbot_deadman backup-sync" in script

    ok, msg = win.install({})
    assert ok is True
    assert "CustomDeadmanTick" in msg

    inspected = win.inspect()
    assert len(inspected) == 2
    assert inspected[0]["name"] == "CustomDeadmanTick"
    assert inspected[0]["exists"] is True
    assert inspected[0]["status"] == "Ready"

    u_ok, _ = win.uninstall({})
    assert u_ok is True
    assert any("/Delete" in cmd and "CustomDeadmanTick" in cmd for cmd in ran)


def test_windows_task_scheduler_gbk_output_no_unicode_decode_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression test: GBK schtasks.exe bytes (e.g. b'\\xb4\\xed\\xce\\xf3') never crash."""
    import locale

    win = WindowsTaskSchedulerProvider(which_fn=lambda b: b)

    # Verify platform-appropriate encoding and mandatory errors="replace"
    monkeypatch.setattr(sys, "platform", "linux")
    posix_kwargs = win._subprocess_kwargs()
    assert posix_kwargs["encoding"] == "utf-8"
    assert posix_kwargs["errors"] == "replace"

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(locale, "getpreferredencoding", lambda _do_setlocale=True: "cp936")
    win_kwargs = win._subprocess_kwargs()
    assert win_kwargs["encoding"] == "cp936"
    assert win_kwargs["errors"] == "replace"

    # Simulate UTF-8 mode (PYTHONUTF8=1) receiving raw GBK bytes b"\xb4\xed\xce\xf3" ("错误")
    monkeypatch.setattr(locale, "getpreferredencoding", lambda _do_setlocale=True: "utf-8")

    def real_gbk_stderr_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del cmd
        return subprocess.run(
            [
                sys.executable,
                "-c",
                r"import sys; sys.stderr.buffer.write(b'\xb4\xed\xce\xf3: missing\n'); sys.exit(1)",
            ],
            **kwargs,
        )

    win_utf8_mode = WindowsTaskSchedulerProvider(
        run_fn=real_gbk_stderr_run,
        which_fn=lambda b: b,
    )
    inspected = win_utf8_mode.inspect()
    assert len(inspected) == 2
    assert all(entry["exists"] is False and entry["status"] == "missing" for entry in inspected)

    # Under native GBK/cp936 locale, Chinese "找不到" decodes cleanly so missing task uninstalls OK
    monkeypatch.setattr(locale, "getpreferredencoding", lambda _do_setlocale=True: "gbk")

    def real_gbk_not_found_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del cmd
        gbk_msg = "错误: 系统找不到指定的文件。\n".encode("gbk")
        assert gbk_msg.startswith(b"\xb4\xed\xce\xf3")
        return subprocess.run(
            [
                sys.executable,
                "-c",
                f"import sys; sys.stderr.buffer.write({gbk_msg!r}); sys.exit(1)",
            ],
            **kwargs,
        )

    win_gbk_mode = WindowsTaskSchedulerProvider(
        run_fn=real_gbk_not_found_run,
        which_fn=lambda b: b,
    )
    ok, msg = win_gbk_mode.uninstall({})
    assert ok is True
    assert "none present" in msg


def test_windows_task_scheduler_chinese_localized_schtasks_inspect() -> None:
    """Localized Chinese schtasks output normalizes status to canonical 'Ready'."""

    def fake_zh_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        if "/Query" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "文件夹: \\\n"
                    "任务名: \\AstrBotDeadmanTick\n"
                    "下次运行时间: 2026/05/01 04:15:00\n"
                    "模式: 就绪\n"
                    "上次运行时间: 2026/05/01 04:00:00\n"
                ),
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    win = WindowsTaskSchedulerProvider(run_fn=fake_zh_run, which_fn=lambda b: b)
    inspected = win.inspect()
    assert len(inspected) == 2
    assert all(item["exists"] is True and item["status"] == "Ready" for item in inspected)
    assert inspected[0]["next_run"] == "2026/05/01 04:15:00"
    assert inspected[0]["last_run"] == "2026/05/01 04:00:00"


def test_daemon_scheduler_and_auto_detection(tmp_path: Path) -> None:
    pid_file = tmp_path / "daemon.pid"
    pid_file.write_text(str(os.getpid()), encoding="utf-8")
    daemon = DaemonSchedulerProvider(pid_file=pid_file)
    info = daemon.inspect()
    assert info[0]["running"] is True
    assert info[0]["pid"] == os.getpid()
    assert daemon.install({})[0] is True
    assert daemon.uninstall({})[0] is True

    dead_pid_file = tmp_path / "dead.pid"
    dead_pid_file.write_text("99999999", encoding="utf-8")
    dead_info = DaemonSchedulerProvider(pid_file=dead_pid_file).inspect()
    assert dead_info[0]["running"] is False

    # Auto-detection matrix
    assert isinstance(
        create_scheduler_provider(platform_name="win32", env={}, is_docker_fn=lambda: False),
        WindowsTaskSchedulerProvider,
    )
    assert isinstance(
        create_scheduler_provider(platform_name="darwin", env={}, is_docker_fn=lambda: False),
        MacOSLaunchdSchedulerProvider,
    )
    assert isinstance(
        create_scheduler_provider(
            platform_name="linux",
            env={"XDG_RUNTIME_DIR": "/run/user/1000"},
            which_fn=lambda b: "/usr/bin/systemctl" if b == "systemctl" else None,
            is_docker_fn=lambda: False,
        ),
        LinuxSystemdSchedulerProvider,
    )
    assert isinstance(
        create_scheduler_provider(
            platform_name="linux",
            env={},
            which_fn=lambda b: "/usr/bin/crontab" if b == "crontab" else None,
            is_docker_fn=lambda: False,
        ),
        CronSchedulerProvider,
    )
    assert isinstance(
        create_scheduler_provider(platform_name="linux", env={}, is_docker_fn=lambda: True),
        DaemonSchedulerProvider,
    )


# ---------------------------------------------------------------------------
# 4. Popup Providers & PowerShell Template Syntax Verification
# ---------------------------------------------------------------------------


def test_grace_wait_popup_early_cancel_and_timeout() -> None:
    # 1. Early cancellation after 2 slices
    notified: List[NotifyEvent] = []
    sleeps: List[float] = []
    polls = {"count": 0}

    def check_cancel() -> bool:
        polls["count"] += 1
        return polls["count"] >= 3  # initial check (1) + slice1 (2) + slice2 (3) -> cancel!

    grace = GraceWaitPopupProvider(
        notify_cb=notified.append,
        check_cancelled=check_cancel,
        poll_interval_seconds=5.0,
        sleep_fn=sleeps.append,
        repo="example/vault",
    )
    outcome, detail = grace.show_confirm(
        seconds=30,
        title="Release Imminent",
        subtitle="Send keepalive to cancel.",
        dry_run=False,
        lang="en",
    )
    assert outcome == "cancel"
    assert "cancelled" in detail
    assert len(notified) == 1
    assert notified[0].kind == "trigger_pending"
    assert notified[0].severity == "critical"
    assert sleeps == [5.0, 5.0]

    # 2. Full timeout without cancellation
    sleeps2: List[float] = []
    grace_timeout = GraceWaitPopupProvider(
        notify_cb=notified.append,
        check_cancelled=lambda: False,
        poll_interval_seconds=5.0,
        sleep_fn=sleeps2.append,
    )
    outcome_t, _ = grace_timeout.show_confirm(12, "Title", "Sub", dry_run=False)
    assert outcome_t == "timeout"
    assert sleeps2 == [5.0, 5.0, 2.0]

    # 3. Dry-run elapsed returns "dry_run"
    outcome_dry, _ = grace_timeout.show_confirm(5, "Title", "Sub", dry_run=True)
    assert outcome_dry == "dry_run"


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (0, "cancel"),
        (2, "snooze"),
        (10, "timeout"),
        (20, "dry_run"),
        (1, "error"),
        (99, "error"),
    ],
)
def test_windows_wpf_popup_exit_code_mapping(code: int, expected: str) -> None:
    assert map_popup_exit_code(code) == expected

    captured: List[List[str]] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured.append(cmd)
        return subprocess.CompletedProcess(cmd, code, stdout="", stderr="")

    popup = WindowsWpfPopupProvider(
        use_vbs_launcher=True,
        run_fn=fake_run,
        which_fn=lambda b: f"C:\\Windows\\System32\\{b}",
    )
    outcome, _ = popup.show_confirm(
        seconds=120,
        title="Confirm Activity",
        subtitle="Click Cancel to abort.",
        dry_run=(code == 20),
        lang="en",
    )
    assert outcome == expected
    assert captured[0][0].endswith("wscript.exe")
    assert "-Seconds" in captured[0] and "120" in captured[0]
    assert "-Lang" in captured[0] and "en" in captured[0]


def test_windows_wpf_popup_direct_ps_and_process_timeout_fail_safe() -> None:
    def raise_timeout(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=45)

    popup = WindowsWpfPopupProvider(
        use_vbs_launcher=False,
        run_fn=raise_timeout,
        which_fn=lambda b: "powershell.exe" if "powershell" in b else None,
    )
    cmd = popup.build_command(30, "T", "S", dry_run=True, lang="zh")
    assert cmd[0] == "powershell.exe"
    assert "-DryRun" in cmd
    # Process deadlock TimeoutExpired MUST return "error", NEVER trigger "timeout"!
    outcome, detail = popup.show_confirm(30, "T", "S", dry_run=False, lang="zh")
    assert outcome == "error"
    assert detail == "popup_process_timeout"


def test_macos_and_linux_popup_providers_and_auto_factory() -> None:
    # macOS osascript
    def mac_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, stdout="SNOOZE\n", stderr="")

    mac = MacOSPopupProvider(run_fn=mac_run, which_fn=lambda b: "/usr/bin/osascript")
    assert mac.show_confirm(60, "T", "S", dry_run=False)[0] == "snooze"

    # Linux zenity timeout (exit 5) -> timeout or dry_run
    def zenity_timeout(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert "--timeout" in cmd
        return subprocess.CompletedProcess(cmd, 5, stdout="", stderr="")

    linux_z = LinuxPopupProvider(
        run_fn=zenity_timeout,
        which_fn=lambda b: "/usr/bin/zenity" if b == "zenity" else None,
    )
    assert linux_z.show_confirm(60, "T", "S", dry_run=False)[0] == "timeout"
    assert linux_z.show_confirm(60, "T", "S", dry_run=True)[0] == "dry_run"

    # Linux kdialog snooze (exit 1) via GNU `timeout` wrapper (NEVER unsupported `--timeout`)
    def kdialog_snooze(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert cmd[0] == "/usr/bin/timeout"
        assert cmd[1] == "60"
        assert cmd[2] == "/usr/bin/kdialog"
        assert "--timeout" not in cmd
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    linux_k = LinuxPopupProvider(
        run_fn=kdialog_snooze,
        which_fn=lambda b: f"/usr/bin/{b}" if b in ("kdialog", "timeout") else None,
    )
    assert linux_k.show_confirm(60, "T", "S", dry_run=False)[0] == "snooze"

    # Factory auto-selection
    assert isinstance(
        create_popup_provider(platform_name="win32", env={}, is_docker_fn=lambda: False),
        WindowsWpfPopupProvider,
    )
    assert isinstance(
        create_popup_provider(
            platform_name="win32", env={"SESSIONNAME": "Services"}, is_docker_fn=lambda: False
        ),
        GraceWaitPopupProvider,
    )
    assert isinstance(
        create_popup_provider(platform_name="linux", env={}, is_docker_fn=lambda: False),
        GraceWaitPopupProvider,
    )
    assert isinstance(
        create_popup_provider(
            platform_name="linux",
            env={"DISPLAY": ":0"},
            which_fn=lambda b: "/usr/bin/zenity" if b == "zenity" else None,
            is_docker_fn=lambda: False,
        ),
        LinuxPopupProvider,
    )
    assert isinstance(
        create_popup_provider(
            platform_name="darwin",
            env={},
            which_fn=lambda b: "/usr/bin/osascript" if b == "osascript" else None,
            is_docker_fn=lambda: False,
        ),
        MacOSPopupProvider,
    )


def test_popup_templates_exist_and_powershell_syntax_valid() -> None:
    ps1_path = TEMPLATES_DIR / "popup_confirm.ps1"
    vbs_path = TEMPLATES_DIR / "launch_popup.vbs"
    assert ps1_path.is_file()
    assert vbs_path.is_file()

    ps1_text = ps1_path.read_text(encoding="utf-8")
    for required_param in ("$Title", "$Subtitle", "$Seconds", "$DryRun", "$Lang"):
        assert required_param in ps1_text
    assert "Topmost=\"True\"" in ps1_text
    assert "ProgressBar" in ps1_text

    vbs_text = vbs_path.read_text(encoding="utf-8")
    assert "popup_confirm.ps1" in vbs_text
    assert "WScript.Quit" in vbs_text

    if sys.platform.startswith("win"):
        ps_bin = shutil.which("powershell.exe") or shutil.which("pwsh")
        assert ps_bin is not None
        check_cmd = (
            "$t=$null; $e=$null; "
            f"[void][System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', "
            "[ref]$t, [ref]$e); "
            "if ($e.Count -gt 0) { $e | ForEach-Object { Write-Error $_.Message }; exit 1 }"
        )
        proc = subprocess.run(
            [ps_bin, "-NoProfile", "-NonInteractive", "-Command", check_cmd],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert proc.returncode == 0, f"PowerShell syntax errors: {proc.stderr}"

        # Also validate WindowsTaskSchedulerProvider generated registration script syntax!
        win_sched = WindowsTaskSchedulerProvider(python_exe=r"C:\Python312\python.exe")
        reg_script = win_sched.build_register_script({})
        parse_input_cmd = (
            "$t=$null; $e=$null; "
            "$src = [Console]::In.ReadToEnd(); "
            "[void][System.Management.Automation.Language.Parser]::ParseInput("
            "$src, [ref]$t, [ref]$e); "
            "if ($e.Count -gt 0) { $e | ForEach-Object { Write-Error $_.Message }; exit 1 }"
        )
        proc2 = subprocess.run(
            [ps_bin, "-NoProfile", "-NonInteractive", "-Command", parse_input_cmd],
            input=reg_script,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert proc2.returncode == 0, f"Scheduler PS syntax errors: {proc2.stderr}"
