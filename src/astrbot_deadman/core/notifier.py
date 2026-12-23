"""Cross-platform notification hub and 10-provider Universal Webhook layer.

Implemented strictly with Python stdlib (zero third-party dependencies).
Supports:
- AstrBotOpenApiChannel (any AstrBot platform UMO via /api/v1/im/messages)
- DesktopNotifyChannel (Windows NotifyIcon, macOS osascript, Linux notify-send)
- SmtpEmailChannel (SSL 465 & STARTTLS 587 with UTF-8 MIME headers)
- UniversalWebhookChannel (telegram, discord, bark, serverchan, pushplus,
  feishu, dingtalk, wecom, ntfy, generic)
- NotificationHub (parallel dispatch, event filtering, fault isolation,
  and post-release notifications)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import shutil
import smtplib
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate, make_msgid
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Type,
)

from astrbot_deadman.core.interfaces import NotifyChannel
from astrbot_deadman.core.models import (
    ChannelResult,
    NotifyEvent,
    format_utc_datetime,
    utc_now,
)

logger = logging.getLogger(__name__)

HttpTransport = Callable[
    [str, str, Dict[str, str], bytes, float, bool, Optional[str]],
    Tuple[int, bytes],
]

SUPPORTED_WEBHOOK_PROVIDERS: Tuple[str, ...] = (
    "telegram",
    "discord",
    "bark",
    "serverchan",
    "pushplus",
    "feishu",
    "dingtalk",
    "wecom",
    "ntfy",
    "generic",
)

_DISCORD_SEVERITY_COLORS: Dict[str, int] = {
    "info": 0x3498DB,
    "warning": 0xF39C12,
    "critical": 0xE74C3C,
}

_NTFY_PRIORITIES: Dict[str, str] = {
    "info": "default",
    "warning": "high",
    "critical": "urgent",
}

_NTFY_TAGS: Dict[str, str] = {
    "info": "information_source",
    "warning": "warning",
    "critical": "rotating_light",
}

_BARK_LEVELS: Dict[str, str] = {
    "info": "timeSensitive",
    "warning": "timeSensitive",
    "critical": "critical",
}


def is_loopback_url(url: str) -> bool:
    """Return True if the URL targets a loopback address (localhost, 127.0.0.0/8, ::1)."""
    if not url:
        return False
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in {"localhost", "ip6-localhost", "ip6-loopback"} or host.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return addr.is_loopback
    except ValueError:
        return False


def scrub_secrets(text: str, secrets: Iterable[Optional[str]]) -> str:
    """Redact any secret values (and URL-encoded variants) from error/diagnostic text."""
    result = text
    candidates: List[str] = []
    for item in secrets:
        if not item:
            continue
        raw = str(item)
        if len(raw) >= 3:
            candidates.append(raw)
            encoded = urllib.parse.quote(raw, safe="")
            if encoded != raw:
                candidates.append(encoded)
            quoted_plus = urllib.parse.quote_plus(raw)
            if quoted_plus not in (raw, encoded):
                candidates.append(quoted_plus)
    for secret in sorted(set(candidates), key=len, reverse=True):
        result = result.replace(secret, "***")
    return result


def build_http_opener(
    url: str,
    *,
    bypass_proxy: bool = False,
    proxy_url: Optional[str] = None,
) -> urllib.request.OpenerDirector:
    """Build a urllib opener honoring proxy settings while ALWAYS bypassing loopback."""
    if bypass_proxy or is_loopback_url(url):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    if proxy_url and proxy_url.strip():
        cleaned = proxy_url.strip()
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": cleaned, "https": cleaned})
        )
    return urllib.request.build_opener()


def default_http_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: bytes,
    timeout: float,
    bypass_proxy: bool,
    proxy_url: Optional[str],
) -> Tuple[int, bytes]:
    """Pure-stdlib HTTP transport returning (status_code, response_body)."""
    req = urllib.request.Request(url=url, data=body, headers=dict(headers), method=method.upper())
    opener = build_http_opener(url, bypass_proxy=bypass_proxy, proxy_url=proxy_url)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", resp.getcode() or 200))
            payload = resp.read()
            return status, payload
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read()
        except Exception:
            err_body = b""
        return int(exc.code), err_body


def _format_event_plain_text(event: NotifyEvent) -> str:
    """Format a NotifyEvent into readable multi-line plain text."""
    lines = [f"[{event.severity.upper()}] {event.title}"]
    if event.body:
        lines.append(event.body)
    meta: List[str] = []
    if event.repo:
        meta.append(f"Repo: {event.repo}")
    if event.repo_url:
        meta.append(f"URL: {event.repo_url}")
    if event.remaining_hours is not None:
        meta.append(f"Remaining: {event.remaining_hours:.1f}h")
    if meta:
        lines.append(" | ".join(meta))
    return "\n".join(lines)


def _format_event_markdown(event: NotifyEvent) -> str:
    """Format a NotifyEvent into concise Markdown for chat/push providers."""
    lines = [f"### [{event.severity.upper()}] {event.title}"]
    if event.body:
        lines.append("")
        lines.append(event.body)
    details: List[str] = []
    if event.repo:
        details.append(f"- **Repo**: `{event.repo}`")
    if event.repo_url:
        details.append(f"- **URL**: {event.repo_url}")
    if event.remaining_hours is not None:
        details.append(f"- **Remaining**: {event.remaining_hours:.1f}h")
    if details:
        lines.append("")
        lines.extend(details)
    return "\n".join(lines)


def _encode_http_header_value(value: str) -> str:
    """Encode an HTTP header value safely for http.client (RFC 2047 when non-ASCII)."""
    cleaned = value.replace("\r", " ").replace("\n", " ").strip()
    try:
        cleaned.encode("ascii")
        return cleaned
    except UnicodeEncodeError:
        return Header(cleaned, "utf-8").encode()


def _channel_accepts_event(events: Optional[Sequence[str]], event: NotifyEvent) -> bool:
    """Return True if an event filter permits dispatching event."""
    if not events:
        return True
    normalized = {str(item).strip().lower() for item in events if str(item).strip()}
    if not normalized or "*" in normalized or "all" in normalized:
        return True
    return event.kind.lower() in normalized


def _resolve_astrbot_messages_url(api_url: str) -> str:
    """Normalize AstrBot OpenAPI base URL or endpoint URL to /api/v1/im/messages."""
    base = api_url.strip().rstrip("/")
    if not base:
        return ""
    if base.endswith("/api/v1/im/messages"):
        return base
    if base.endswith("/api/v1"):
        return f"{base}/im/messages"
    return f"{base}/api/v1/im/messages"


def _append_query_params(url: str, params: Mapping[str, str]) -> str:
    """Safely append query parameters to an existing URL."""
    parts = urllib.parse.urlsplit(url)
    existing = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    for key, val in params.items():
        existing.append((key, val))
    new_query = urllib.parse.urlencode(existing)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, parts.path, new_query, parts.fragment)
    )


def compute_feishu_sign(timestamp: str, secret: str) -> str:
    """Compute Feishu custom bot HMAC-SHA256 signature (key = '<timestamp>\\n<secret>')."""
    string_to_sign = f"{timestamp}\n{secret}".encode("utf-8")
    digest = hmac.new(string_to_sign, digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


def compute_dingtalk_sign(timestamp_ms: str, secret: str) -> str:
    """Compute DingTalk robot HMAC-SHA256 signature (unquoted Base64 string)."""
    string_to_sign = f"{timestamp_ms}\n{secret}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), string_to_sign, digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


@dataclass(frozen=True)
class FormattedWebhookRequest:
    """Prepared HTTP request for a UniversalWebhookChannel provider."""

    url: str
    headers: Dict[str, str]
    body: bytes
    method: str = "POST"


WebhookFormatter = Callable[
    [NotifyEvent, str, str, str, str, float],
    FormattedWebhookRequest,
]


def _format_telegram(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del group, now_ts
    cleaned_url = url.strip()
    if cleaned_url.startswith(("http://", "https://")):
        endpoint = cleaned_url
    else:
        token = cleaned_url or secret.strip()
        endpoint = f"https://api.telegram.org/bot{token}/sendMessage"
    payload: Dict[str, Any] = {
        "chat_id": chat_id,
        "text": _format_event_plain_text(event),
        "disable_web_page_preview": True,
    }
    return FormattedWebhookRequest(
        url=endpoint,
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
    )


def _format_discord(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del secret, chat_id, group
    timestamp_iso = format_utc_datetime(datetime.fromtimestamp(now_ts, tz=timezone.utc)) or ""
    fields: List[Dict[str, Any]] = [{"name": "Event", "value": event.kind, "inline": True}]
    if event.repo:
        fields.append({"name": "Repository", "value": event.repo, "inline": True})
    if event.remaining_hours is not None:
        fields.append(
            {"name": "Remaining", "value": f"{event.remaining_hours:.1f}h", "inline": True}
        )
    embed: Dict[str, Any] = {
        "title": event.title[:256],
        "description": (event.body or "")[:4096],
        "color": _DISCORD_SEVERITY_COLORS.get(event.severity, _DISCORD_SEVERITY_COLORS["info"]),
        "timestamp": timestamp_iso,
        "fields": fields,
    }
    if event.repo_url:
        embed["url"] = event.repo_url
    payload: Dict[str, Any] = {
        "content": f"[{event.severity.upper()}] {event.title}",
        "embeds": [embed],
    }
    return FormattedWebhookRequest(
        url=url.strip(),
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
    )


def _format_bark(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del secret, chat_id, now_ts
    body_lines = [event.body] if event.body else []
    if event.repo:
        body_lines.append(f"Repo: {event.repo}")
    if event.remaining_hours is not None:
        body_lines.append(f"Remaining: {event.remaining_hours:.1f}h")
    payload: Dict[str, Any] = {
        "title": event.title,
        "body": "\n".join(body_lines) or event.title,
        "group": group or "astrbot-deadman",
        "level": _BARK_LEVELS.get(event.severity, "timeSensitive"),
    }
    if event.repo_url:
        payload["url"] = event.repo_url
    return FormattedWebhookRequest(
        url=url.strip(),
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
    )


def _format_serverchan(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del chat_id, group, now_ts
    cleaned_url = url.strip()
    if not cleaned_url.startswith(("http://", "https://")) and (cleaned_url or secret):
        sendkey = cleaned_url or secret.strip()
        cleaned_url = f"https://sctapi.ftqq.com/{sendkey}.send"
    payload = {
        "title": event.title[:100],
        "desp": _format_event_markdown(event),
    }
    return FormattedWebhookRequest(
        url=cleaned_url,
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
    )


def _format_pushplus(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del group, now_ts
    cleaned_url = url.strip()
    token = secret.strip()
    if cleaned_url.startswith(("http://", "https://")):
        endpoint = cleaned_url
        if not token:
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(cleaned_url).query)
            token = (qs.get("token") or [""])[0]
    else:
        endpoint = "https://www.pushplus.plus/send"
        token = token or cleaned_url
    payload: Dict[str, Any] = {
        "token": token,
        "title": event.title,
        "content": _format_event_markdown(event),
        "template": "markdown",
    }
    if chat_id:
        payload["topic"] = chat_id
    return FormattedWebhookRequest(
        url=endpoint,
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
    )


def _format_feishu(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del chat_id, group
    payload: Dict[str, Any] = {
        "msg_type": "text",
        "content": {"text": _format_event_plain_text(event)},
    }
    if secret.strip():
        ts = str(int(now_ts))
        payload["timestamp"] = ts
        payload["sign"] = compute_feishu_sign(ts, secret.strip())
    return FormattedWebhookRequest(
        url=url.strip(),
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
    )


def _format_dingtalk(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del chat_id, group
    endpoint = url.strip()
    if secret.strip():
        ts_ms = str(int(now_ts * 1000))
        sign = compute_dingtalk_sign(ts_ms, secret.strip())
        endpoint = _append_query_params(endpoint, {"timestamp": ts_ms, "sign": sign})
    payload: Dict[str, Any] = {
        "msgtype": "markdown",
        "markdown": {
            "title": event.title,
            "text": _format_event_markdown(event),
        },
    }
    return FormattedWebhookRequest(
        url=endpoint,
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
    )


def _format_wecom(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del secret, chat_id, group, now_ts
    payload: Dict[str, Any] = {
        "msgtype": "markdown",
        "markdown": {"content": _format_event_markdown(event)},
    }
    return FormattedWebhookRequest(
        url=url.strip(),
        headers={"Content-Type": "application/json; charset=utf-8"},
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
    )


def _format_ntfy(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del chat_id, group, now_ts
    headers: Dict[str, str] = {
        "Content-Type": "text/plain; charset=utf-8",
        "Title": _encode_http_header_value(event.title),
        "Priority": _NTFY_PRIORITIES.get(event.severity, "default"),
        "Tags": _NTFY_TAGS.get(event.severity, "information_source"),
    }
    if event.repo_url:
        headers["Click"] = _encode_http_header_value(event.repo_url)
    if secret.strip():
        headers["Authorization"] = f"Bearer {secret.strip()}"
    body_text = _format_event_plain_text(event)
    return FormattedWebhookRequest(
        url=url.strip(),
        headers=headers,
        body=body_text.encode("utf-8"),
    )


def _format_generic(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
) -> FormattedWebhookRequest:
    del chat_id, group
    ts_utc = format_utc_datetime(datetime.fromtimestamp(now_ts, tz=timezone.utc)) or ""
    payload: Dict[str, Any] = {
        "event": event.kind,
        "title": event.title,
        "body": event.body,
        "severity": event.severity,
        "repo": event.repo,
        "repo_url": event.repo_url,
        "remaining_hours": event.remaining_hours,
        "timestamp_utc": ts_utc,
        "extra": dict(event.extra),
    }
    raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers: Dict[str, str] = {"Content-Type": "application/json; charset=utf-8"}
    if secret.strip():
        sig = hmac.new(secret.strip().encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        headers["X-Deadman-Signature"] = f"sha256={sig}"
    return FormattedWebhookRequest(
        url=url.strip(),
        headers=headers,
        body=raw_body,
    )


WEBHOOK_FORMATTERS: Dict[str, WebhookFormatter] = {
    "telegram": _format_telegram,
    "discord": _format_discord,
    "bark": _format_bark,
    "serverchan": _format_serverchan,
    "pushplus": _format_pushplus,
    "feishu": _format_feishu,
    "dingtalk": _format_dingtalk,
    "wecom": _format_wecom,
    "ntfy": _format_ntfy,
    "generic": _format_generic,
}


def _check_provider_api_error(provider: str, resp_body: bytes) -> Optional[str]:
    """Inspect provider-specific JSON error payloads on HTTP 2xx responses."""
    if not resp_body:
        return None
    try:
        parsed = json.loads(resp_body.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    if provider == "telegram" and parsed.get("ok") is False:
        return f"telegram_error: {parsed.get('description', 'unknown')}"
    if provider == "feishu":
        code = parsed.get("code", parsed.get("StatusCode"))
        if code is not None and int(code) != 0:
            return f"feishu_error({code}): {parsed.get('msg', parsed.get('StatusMessage', ''))}"
    if provider in ("dingtalk", "wecom"):
        errcode = parsed.get("errcode")
        if errcode is not None and int(errcode) != 0:
            return f"{provider}_error({errcode}): {parsed.get('errmsg', '')}"
    if provider == "pushplus":
        code = parsed.get("code")
        if code is not None and int(code) != 200:
            return f"pushplus_error({code}): {parsed.get('msg', '')}"
    if provider == "serverchan":
        code = parsed.get("code")
        if code is not None and int(code) != 0:
            return f"serverchan_error({code}): {parsed.get('message', '')}"
    if provider == "bark":
        code = parsed.get("code")
        if code is not None and int(code) != 200:
            return f"bark_error({code}): {parsed.get('message', '')}"
    return None


def _check_astrbot_api_error(resp_body: bytes) -> Optional[str]:
    """Inspect AstrBot OpenAPI JSON error envelopes returned on HTTP 2xx responses."""
    if not resp_body:
        return None
    try:
        parsed = json.loads(resp_body.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    if str(parsed.get("status", "")).strip().lower() == "error":
        msg = str(parsed.get("message") or parsed.get("detail") or "unknown").strip()
        return f"astrbot_api_error: {msg[:240]}"
    return None


class AstrBotOpenApiChannel(NotifyChannel):
    """Send IM notifications through AstrBot OpenAPI /api/v1/im/messages to any platform UMO."""

    def __init__(
        self,
        *,
        api_url: str,
        api_key: str = "",
        target_umo: str = "",
        enabled: bool = True,
        timeout_seconds: float = 25.0,
        bypass_proxy: bool = True,
        proxy_url: Optional[str] = None,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.5,
        max_backoff_seconds: float = 4.0,
        events: Optional[Sequence[str]] = None,
        name: str = "astrbot_im",
        api_key_provider: Optional[Callable[[], Optional[str]]] = None,
        transport: Optional[HttpTransport] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._name = name
        self._enabled = bool(enabled)
        self.api_url = api_url
        self._api_key = api_key
        self._api_key_provider = api_key_provider
        self.target_umo = target_umo.strip()
        self.timeout_seconds = float(timeout_seconds)
        self.bypass_proxy = bool(bypass_proxy)
        self.proxy_url = proxy_url
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff_seconds = max(0.0, float(retry_backoff_seconds))
        self.max_backoff_seconds = max(0.0, float(max_backoff_seconds))
        self.events: Optional[Tuple[str, ...]] = tuple(events) if events else None
        self._transport = transport or default_http_transport
        self._sleep = sleep_fn

    @property
    def name(self) -> str:
        return self._name

    @property
    def enabled(self) -> bool:
        return self._enabled

    def accepts_event(self, event: NotifyEvent) -> bool:
        return _channel_accepts_event(self.events, event)

    def _resolve_api_key(self) -> str:
        if self._api_key:
            return self._api_key
        if self._api_key_provider is not None:
            val = self._api_key_provider()
            if val:
                return val.strip()
        return ""

    def send(self, event: NotifyEvent) -> ChannelResult:
        if not self._enabled:
            return ChannelResult(channel=self.name, ok=False, detail="disabled")

        endpoint = _resolve_astrbot_messages_url(self.api_url)
        api_key = self._resolve_api_key()
        if not endpoint:
            return ChannelResult(channel=self.name, ok=False, detail="missing_api_url")
        if not self.target_umo:
            return ChannelResult(channel=self.name, ok=False, detail="missing_target_umo")
        if not api_key:
            return ChannelResult(channel=self.name, ok=False, detail="missing_api_key")

        payload = {
            "umo": self.target_umo,
            "unified_msg_origin": self.target_umo,
            "message": [{"type": "plain", "text": _format_event_plain_text(event)}],
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "X-API-Key": api_key,
            "Authorization": f"Bearer {api_key}",
        }
        effective_bypass = self.bypass_proxy or is_loopback_url(endpoint)

        last_status: Optional[int] = None
        last_detail = "unknown_error"
        total_attempts = 1 + self.max_retries

        for attempt in range(total_attempts):
            try:
                status, resp_body = self._transport(
                    "POST",
                    endpoint,
                    headers,
                    body,
                    self.timeout_seconds,
                    effective_bypass,
                    self.proxy_url,
                )
                last_status = status
                if 200 <= status < 300:
                    api_err = _check_astrbot_api_error(resp_body)
                    if api_err is not None:
                        return ChannelResult(
                            channel=self.name,
                            ok=False,
                            detail=scrub_secrets(api_err, [api_key]),
                            http_status=status,
                        )
                    return ChannelResult(
                        channel=self.name,
                        ok=True,
                        detail=f"sent:{self.target_umo}",
                        http_status=status,
                    )
                snippet = scrub_secrets(
                    resp_body.decode("utf-8", errors="replace")[:240], [api_key]
                )
                last_detail = f"http_{status}: {snippet}" if snippet else f"http_{status}"
                # Never retry 4xx client errors except 429 rate limit.
                if 400 <= status < 500 and status != 429:
                    return ChannelResult(
                        channel=self.name,
                        ok=False,
                        detail=last_detail,
                        http_status=status,
                    )
            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                http.client.HTTPException,
            ) as exc:
                last_detail = scrub_secrets(
                    f"transport_error: {type(exc).__name__}: {exc}", [api_key]
                )

            if attempt + 1 < total_attempts:
                delay = min(self.retry_backoff_seconds * (2**attempt), self.max_backoff_seconds)
                if delay > 0:
                    self._sleep(delay)

        return ChannelResult(
            channel=self.name,
            ok=False,
            detail=last_detail,
            http_status=last_status,
        )


class DesktopNotifyChannel(NotifyChannel):
    """Cross-platform local desktop notification channel (Windows/macOS/Linux)."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        app_name: str = "AstrBot Deadman",
        timeout_seconds: float = 10.0,
        events: Optional[Sequence[str]] = None,
        name: str = "desktop",
        platform_name: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
        run_fn: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
    ) -> None:
        self._name = name
        self._enabled = bool(enabled)
        self.app_name = app_name
        self.timeout_seconds = float(timeout_seconds)
        self.events: Optional[Tuple[str, ...]] = tuple(events) if events else None
        self._platform = platform_name or sys.platform
        self._env = dict(env) if env is not None else dict(os.environ)
        self._which = which_fn
        self._run = run_fn or subprocess.run

    @property
    def name(self) -> str:
        return self._name

    @property
    def enabled(self) -> bool:
        return self._enabled

    def accepts_event(self, event: NotifyEvent) -> bool:
        return _channel_accepts_event(self.events, event)

    def send(self, event: NotifyEvent) -> ChannelResult:
        if not self._enabled:
            return ChannelResult(channel=self.name, ok=False, detail="disabled")
        if self._env.get("ASTRBOT_DEADMAN_HEADLESS") == "1":
            return ChannelResult(channel=self.name, ok=False, detail="headless_no_desktop")

        plat = self._platform.lower()
        if plat.startswith("win"):
            return self._send_windows(event)
        if plat == "darwin":
            return self._send_macos(event)
        return self._send_linux(event)

    def _send_windows(self, event: NotifyEvent) -> ChannelResult:
        if self._env.get("SESSIONNAME", "").strip().lower() == "services":
            return ChannelResult(channel=self.name, ok=False, detail="headless_no_desktop")
        ps = self._which("powershell.exe") or self._which("powershell")
        if not ps:
            return ChannelResult(channel=self.name, ok=False, detail="headless_no_desktop")

        icon_map = {"info": "Info", "warning": "Warning", "critical": "Error"}
        ps_script = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            "Add-Type -AssemblyName System.Drawing; "
            "$n = New-Object System.Windows.Forms.NotifyIcon; "
            "$n.Icon = [System.Drawing.SystemIcons]::Information; "
            "$n.Visible = $true; "
            "$n.BalloonTipIcon = [System.Enum]::Parse("
            "[System.Windows.Forms.ToolTipIcon], $env:DEADMAN_NOTIFY_ICON); "
            "$n.BalloonTipTitle = $env:DEADMAN_NOTIFY_TITLE; "
            "$n.BalloonTipText = $env:DEADMAN_NOTIFY_BODY; "
            "$n.ShowBalloonTip(5000); "
            "Start-Sleep -Milliseconds 4500; "
            "$n.Dispose()"
        )
        run_env = dict(self._env)
        run_env["DEADMAN_NOTIFY_TITLE"] = event.title[:63]
        run_env["DEADMAN_NOTIFY_BODY"] = (event.body or event.title)[:255]
        run_env["DEADMAN_NOTIFY_ICON"] = icon_map.get(event.severity, "Info")

        cmd = [
            ps,
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            ps_script,
        ]

        if self._run is subprocess.run:
            # Launch detached background PS process so the NotifyIcon stays alive
            # for 4.5s without stalling NotificationHub.dispatch().
            popen_kwargs: Dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "env": run_env,
            }
            if sys.platform.startswith("win"):
                flags = (
                    getattr(subprocess, "CREATE_NO_WINDOW", 0)
                    | getattr(subprocess, "DETACHED_PROCESS", 0)
                    | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                )
                if flags:
                    popen_kwargs["creationflags"] = flags
            try:
                subprocess.Popen(cmd, **popen_kwargs)
                return ChannelResult(channel=self.name, ok=True, detail="windows_balloon_sent")
            except Exception as exc:
                return ChannelResult(
                    channel=self.name,
                    ok=False,
                    detail=f"windows_notify_error: {type(exc).__name__}: {exc}",
                )

        kwargs: Dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": self.timeout_seconds,
            "env": run_env,
        }
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if create_no_window and sys.platform.startswith("win"):
            kwargs["creationflags"] = create_no_window

        try:
            proc = self._run(cmd, **kwargs)
            if proc.returncode == 0:
                return ChannelResult(channel=self.name, ok=True, detail="windows_balloon_sent")
            err = (proc.stderr or proc.stdout or "").strip()[:200]
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=f"windows_notify_failed({proc.returncode}): {err}",
            )
        except Exception as exc:
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=f"windows_notify_error: {type(exc).__name__}: {exc}",
            )

    def _send_macos(self, event: NotifyEvent) -> ChannelResult:
        osascript = self._which("osascript")
        if not osascript:
            return ChannelResult(channel=self.name, ok=False, detail="headless_no_desktop")
        cmd = [
            osascript,
            "-e",
            "on run argv",
            "-e",
            "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e",
            "end run",
            "--",
            event.title,
            event.body or event.title,
        ]
        try:
            proc = self._run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                env=self._env,
            )
            if proc.returncode == 0:
                return ChannelResult(channel=self.name, ok=True, detail="macos_notification_sent")
            err = (proc.stderr or proc.stdout or "").strip()[:200]
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=f"macos_notify_failed({proc.returncode}): {err}",
            )
        except Exception as exc:
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=f"macos_notify_error: {type(exc).__name__}: {exc}",
            )

    def _send_linux(self, event: NotifyEvent) -> ChannelResult:
        if not (self._env.get("DISPLAY") or self._env.get("WAYLAND_DISPLAY")):
            return ChannelResult(channel=self.name, ok=False, detail="headless_no_desktop")
        notify_send = self._which("notify-send")
        if not notify_send:
            return ChannelResult(channel=self.name, ok=False, detail="headless_no_desktop")
        urgency_map = {"info": "low", "warning": "normal", "critical": "critical"}
        cmd = [
            notify_send,
            "-u",
            urgency_map.get(event.severity, "normal"),
            "-a",
            self.app_name,
            "--",
            event.title,
            event.body or event.title,
        ]
        try:
            proc = self._run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                env=self._env,
            )
            if proc.returncode == 0:
                return ChannelResult(channel=self.name, ok=True, detail="linux_notify_sent")
            err = (proc.stderr or proc.stdout or "").strip()[:200]
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=f"linux_notify_failed({proc.returncode}): {err}",
            )
        except Exception as exc:
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=f"linux_notify_error: {type(exc).__name__}: {exc}",
            )


class SmtpEmailChannel(NotifyChannel):
    """Pure-stdlib SMTP email notifier supporting SSL (465) and STARTTLS (587) with UTF-8 MIME."""

    def __init__(
        self,
        *,
        smtp_host: str,
        smtp_port: int = 465,
        username: str = "",
        password: str = "",
        from_addr: str = "",
        to_addrs: Sequence[str] = (),
        use_ssl: bool = True,
        use_starttls: bool = False,
        timeout_seconds: float = 20.0,
        enabled: bool = True,
        from_display_name: str = "AstrBot Deadman",
        events: Optional[Sequence[str]] = None,
        name: str = "smtp_email",
        password_provider: Optional[Callable[[], Optional[str]]] = None,
        smtp_cls: Type[Any] = smtplib.SMTP,
        smtp_ssl_cls: Type[Any] = smtplib.SMTP_SSL,
    ) -> None:
        self._name = name
        self._enabled = bool(enabled)
        self.smtp_host = smtp_host.strip()
        self.smtp_port = int(smtp_port)
        self.username = username.strip()
        self._password = password
        self._password_provider = password_provider
        self.from_addr = (from_addr or username).strip()
        self.to_addrs = tuple(addr.strip() for addr in to_addrs if str(addr).strip())
        self.use_ssl = bool(use_ssl)
        self.use_starttls = bool(use_starttls)
        self.timeout_seconds = float(timeout_seconds)
        self.from_display_name = from_display_name.strip()
        self.events: Optional[Tuple[str, ...]] = tuple(events) if events else None
        self._smtp_cls = smtp_cls
        self._smtp_ssl_cls = smtp_ssl_cls

    @property
    def name(self) -> str:
        return self._name

    @property
    def enabled(self) -> bool:
        return self._enabled

    def accepts_event(self, event: NotifyEvent) -> bool:
        return _channel_accepts_event(self.events, event)

    def _resolve_password(self) -> str:
        if self._password:
            return self._password
        if self._password_provider is not None:
            val = self._password_provider()
            if val:
                return val
        return ""

    def build_message(self, event: NotifyEvent) -> MIMEText:
        """Build a properly encoded UTF-8 MIME email message."""
        body = _format_event_plain_text(event)
        msg = MIMEText(body, _subtype="plain", _charset="utf-8")
        msg["Subject"] = Header(event.title, "utf-8")
        if self.from_display_name:
            encoded_name = str(Header(self.from_display_name, "utf-8"))
            msg["From"] = formataddr((encoded_name, self.from_addr))
        else:
            msg["From"] = self.from_addr
        msg["To"] = ", ".join(self.to_addrs)
        msg["Date"] = formatdate(localtime=False)
        msgid_domain = self.from_addr.split("@", 1)[1].strip() if "@" in self.from_addr else ""
        msg["Message-ID"] = make_msgid(domain=msgid_domain or "localhost")
        return msg

    def send(self, event: NotifyEvent) -> ChannelResult:
        if not self._enabled:
            return ChannelResult(channel=self.name, ok=False, detail="disabled")
        if not self.smtp_host:
            return ChannelResult(channel=self.name, ok=False, detail="missing_smtp_host")
        if not self.from_addr:
            return ChannelResult(channel=self.name, ok=False, detail="missing_from_addr")
        if not self.to_addrs:
            return ChannelResult(channel=self.name, ok=False, detail="missing_to_addrs")

        password = self._resolve_password()
        msg = self.build_message(event)
        ssl_context = ssl.create_default_context()
        secrets_to_scrub: List[str] = [password]
        if password:
            secrets_to_scrub.append(base64.b64encode(password.encode("utf-8")).decode("ascii"))

        try:
            if self.use_ssl:
                client = self._smtp_ssl_cls(
                    self.smtp_host,
                    self.smtp_port,
                    local_hostname="localhost",
                    timeout=self.timeout_seconds,
                    context=ssl_context,
                )
            else:
                client = self._smtp_cls(
                    self.smtp_host,
                    self.smtp_port,
                    local_hostname="localhost",
                    timeout=self.timeout_seconds,
                )

            with client as conn:
                conn.ehlo()
                if not self.use_ssl and self.use_starttls:
                    conn.starttls(context=ssl_context)
                    conn.ehlo()
                if self.username:
                    conn.login(self.username, password)
                conn.sendmail(self.from_addr, list(self.to_addrs), msg.as_string())

            return ChannelResult(
                channel=self.name,
                ok=True,
                detail=f"smtp_sent:{len(self.to_addrs)}",
            )
        except Exception as exc:
            detail = scrub_secrets(
                f"smtp_error: {type(exc).__name__}: {exc}",
                secrets_to_scrub,
            )
            return ChannelResult(channel=self.name, ok=False, detail=detail)


class UniversalWebhookChannel(NotifyChannel):
    """Zero-dependency Universal Webhook channel supporting 10 popular notification platforms."""

    def __init__(
        self,
        *,
        provider: str,
        url: str = "",
        secret: str = "",
        chat_id: str = "",
        group: str = "astrbot-deadman",
        name: Optional[str] = None,
        enabled: bool = True,
        events: Optional[Sequence[str]] = None,
        timeout_seconds: float = 20.0,
        bypass_proxy: bool = False,
        proxy_url: Optional[str] = None,
        url_provider: Optional[Callable[[], Optional[str]]] = None,
        secret_provider: Optional[Callable[[], Optional[str]]] = None,
        transport: Optional[HttpTransport] = None,
        clock_fn: Callable[[], float] = time.time,
    ) -> None:
        normalized_provider = provider.strip().lower()
        if normalized_provider not in WEBHOOK_FORMATTERS:
            raise ValueError(
                f"Unsupported webhook provider {provider!r}; "
                f"supported: {', '.join(SUPPORTED_WEBHOOK_PROVIDERS)}"
            )
        self.provider = normalized_provider
        self._name = name or f"webhook:{normalized_provider}"
        self._enabled = bool(enabled)
        self._url = url
        self._secret = secret
        self._url_provider = url_provider
        self._secret_provider = secret_provider
        self.chat_id = str(chat_id).strip()
        self.group = group.strip() or "astrbot-deadman"
        self.events: Optional[Tuple[str, ...]] = tuple(events) if events else None
        self.timeout_seconds = float(timeout_seconds)
        self.bypass_proxy = bool(bypass_proxy)
        self.proxy_url = proxy_url
        self._transport = transport or default_http_transport
        self._clock = clock_fn

    @property
    def name(self) -> str:
        return self._name

    @property
    def enabled(self) -> bool:
        return self._enabled

    def accepts_event(self, event: NotifyEvent) -> bool:
        return _channel_accepts_event(self.events, event)

    def _resolve_url(self) -> str:
        if self._url_provider is not None:
            try:
                val = self._url_provider()
            except Exception as exc:
                logger.warning("Webhook '%s' url_provider lookup failed: %s", self._name, exc)
                val = None
            if val and str(val).strip():
                return str(val).strip()
        if self._url:
            return self._url.strip()
        return ""

    def _resolve_secret(self) -> str:
        if self._secret_provider is not None:
            try:
                val = self._secret_provider()
            except Exception as exc:
                logger.warning("Webhook '%s' secret_provider lookup failed: %s", self._name, exc)
                val = None
            if val and str(val).strip():
                return str(val).strip()
        if self._secret:
            return self._secret.strip()
        return ""

    def format_request(self, event: NotifyEvent) -> FormattedWebhookRequest:
        """Build the provider-specific URL, headers, and serialized request body."""
        formatter = WEBHOOK_FORMATTERS[self.provider]
        return formatter(
            event,
            self._resolve_url(),
            self._resolve_secret(),
            self.chat_id,
            self.group,
            self._clock(),
        )

    def send(self, event: NotifyEvent) -> ChannelResult:
        if not self._enabled:
            return ChannelResult(channel=self.name, ok=False, detail="disabled")

        url = self._resolve_url()
        secret = self._resolve_secret()
        if self.provider == "telegram" and not self.chat_id:
            return ChannelResult(channel=self.name, ok=False, detail="missing_chat_id")
        if self.provider == "pushplus" and not (secret or url):
            return ChannelResult(channel=self.name, ok=False, detail="missing_token")
        if self.provider not in ("pushplus", "telegram", "serverchan") and not url:
            return ChannelResult(channel=self.name, ok=False, detail="missing_url")
        if self.provider in ("telegram", "serverchan") and not (url or secret):
            return ChannelResult(channel=self.name, ok=False, detail="missing_url_or_token")

        prepared = self.format_request(event)
        if not prepared.url.startswith(("http://", "https://")):
            return ChannelResult(channel=self.name, ok=False, detail="invalid_webhook_url")

        effective_bypass = self.bypass_proxy or is_loopback_url(prepared.url)
        secrets_to_scrub = [secret, url, prepared.url]

        try:
            status, resp_body = self._transport(
                prepared.method,
                prepared.url,
                prepared.headers,
                prepared.body,
                self.timeout_seconds,
                effective_bypass,
                self.proxy_url,
            )
        except Exception as exc:
            detail = scrub_secrets(
                f"webhook_transport_error: {type(exc).__name__}: {exc}",
                secrets_to_scrub,
            )
            return ChannelResult(channel=self.name, ok=False, detail=detail)

        if not (200 <= status < 300):
            snippet = scrub_secrets(
                resp_body.decode("utf-8", errors="replace")[:240],
                secrets_to_scrub,
            )
            detail = f"http_{status}: {snippet}" if snippet else f"http_{status}"
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=detail,
                http_status=status,
            )

        api_error = _check_provider_api_error(self.provider, resp_body)
        if api_error:
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=scrub_secrets(api_error, secrets_to_scrub),
                http_status=status,
            )

        return ChannelResult(
            channel=self.name,
            ok=True,
            detail=f"sent:{self.provider}",
            http_status=status,
        )


def _get_field(obj: Any, key: str, default: Any = None) -> Any:
    """Read attribute or mapping key cleanly from duck-typed config objects."""
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _build_webhook_from_cfg(
    item: Any,
    *,
    secret_store: Optional[Any],
    proxy_url: Optional[str],
    transport: Optional[HttpTransport],
) -> UniversalWebhookChannel:
    url_secret_key = str(_get_field(item, "url_secret_key", "") or "").strip()
    secret_key = str(_get_field(item, "secret_key", "") or "").strip()
    raw_url = str(_get_field(item, "url", "") or "").strip()
    raw_secret = str(_get_field(item, "secret", "") or "").strip()

    def _url_provider() -> Optional[str]:
        if secret_store is not None and url_secret_key:
            return secret_store.get(url_secret_key)
        return None

    def _secret_provider() -> Optional[str]:
        if secret_store is not None and secret_key:
            return secret_store.get(secret_key)
        return None

    return UniversalWebhookChannel(
        provider=str(_get_field(item, "provider", "generic")),
        url=raw_url,
        secret=raw_secret,
        chat_id=str(_get_field(item, "chat_id", "") or ""),
        group=str(_get_field(item, "group", "astrbot-deadman") or "astrbot-deadman"),
        name=_get_field(item, "name", None),
        enabled=bool(_get_field(item, "enabled", True)),
        events=_get_field(item, "events", None),
        timeout_seconds=float(_get_field(item, "timeout_seconds", 20.0)),
        bypass_proxy=bool(_get_field(item, "bypass_proxy", False)),
        proxy_url=proxy_url,
        url_provider=_url_provider if (secret_store is not None and url_secret_key) else None,
        secret_provider=_secret_provider if (secret_store is not None and secret_key) else None,
        transport=transport,
    )


class NotificationHub:
    """Parallel notification dispatcher with event filtering and per-channel fault isolation."""

    def __init__(
        self,
        channels: Sequence[NotifyChannel] = (),
        *,
        post_release_channels: Sequence[NotifyChannel] = (),
        max_workers: int = 8,
    ) -> None:
        self._channels: List[NotifyChannel] = list(channels)
        self._post_release_channels: List[NotifyChannel] = list(post_release_channels)
        self.max_workers = max(1, int(max_workers))

    @property
    def channels(self) -> Tuple[NotifyChannel, ...]:
        return tuple(self._channels)

    @property
    def post_release_channels(self) -> Tuple[NotifyChannel, ...]:
        return tuple(self._post_release_channels)

    def add_channel(self, channel: NotifyChannel) -> None:
        self._channels.append(channel)

    def add_post_release_channel(self, channel: NotifyChannel) -> None:
        self._post_release_channels.append(channel)

    @staticmethod
    def _channel_matches(channel: NotifyChannel, event: NotifyEvent) -> bool:
        accepts = getattr(channel, "accepts_event", None)
        if callable(accepts):
            return bool(accepts(event))
        events = getattr(channel, "events", None)
        return _channel_accepts_event(events, event)

    def _dispatch_to_list(
        self,
        targets: Sequence[NotifyChannel],
        event: NotifyEvent,
        *,
        ignore_event_filter: bool = False,
    ) -> List[ChannelResult]:
        eligible: List[NotifyChannel] = []
        for ch in targets:
            try:
                if not ch.enabled:
                    continue
                if not ignore_event_filter and not self._channel_matches(ch, event):
                    continue
                eligible.append(ch)
            except Exception as exc:
                eligible.append(_BrokenChannelShim(getattr(ch, "name", "unknown"), exc))

        if not eligible:
            return []

        def _invoke(ch: NotifyChannel) -> ChannelResult:
            try:
                return ch.send(event)
            except Exception as exc:
                return ChannelResult(
                    channel=getattr(ch, "name", "unknown"),
                    ok=False,
                    detail=f"exception: {type(exc).__name__}: {exc}",
                )

        if len(eligible) == 1:
            return [_invoke(eligible[0])]

        workers = min(self.max_workers, len(eligible))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_invoke, ch) for ch in eligible]
            return [fut.result() for fut in futures]

    def dispatch(
        self,
        event: NotifyEvent,
        *,
        ignore_event_filter: bool = False,
    ) -> List[ChannelResult]:
        """Dispatch event across all enabled matching channels in parallel."""
        return self._dispatch_to_list(
            self._channels,
            event,
            ignore_event_filter=ignore_event_filter,
        )

    def send_post_release_notices(
        self,
        event: Optional[NotifyEvent] = None,
        *,
        repo: str = "",
        repo_url: str = "",
        title: str = "",
        body: str = "",
        extra: Optional[Dict[str, Any]] = None,
        channels: Optional[Sequence[NotifyChannel]] = None,
    ) -> List[ChannelResult]:
        """Dispatch post-release notices to trusted contacts/webhooks/emails."""
        if event is None:
            resolved_title = title or "Continuity Archive Released"
            resolved_body = body or (
                f"The continuity repository has been made public at {repo_url or repo}."
            )
            payload_extra = dict(extra or {})
            payload_extra.setdefault("released_at_utc", format_utc_datetime(utc_now()))
            event = NotifyEvent(
                kind="triggered_public",
                title=resolved_title,
                body=resolved_body,
                severity="critical",
                repo=repo,
                repo_url=repo_url,
                extra=payload_extra,
            )
        target_channels = (
            list(channels) if channels is not None else list(self._post_release_channels)
        )
        return self._dispatch_to_list(target_channels, event, ignore_event_filter=True)

    @classmethod
    def from_config(
        cls,
        cfg: Any,
        *,
        secret_store: Optional[Any] = None,
        transport: Optional[HttpTransport] = None,
    ) -> NotificationHub:
        """Build a NotificationHub from a duck-typed DeadmanConfig (or dict)."""
        notif = _get_field(cfg, "notifications", cfg)
        github_cfg = _get_field(cfg, "github", None)
        proxy_mode = str(_get_field(github_cfg, "proxy_mode", "system") or "system").lower()
        proxy_url: Optional[str] = None
        if proxy_mode == "custom":
            proxy_url = str(_get_field(github_cfg, "proxy_url", "") or "").strip() or None

        channels: List[NotifyChannel] = []
        post_release: List[NotifyChannel] = []

        # 1. AstrBot OpenAPI IM
        im_cfg = _get_field(notif, "astrbot_im", None)
        if im_cfg is not None:
            key_secret = str(_get_field(im_cfg, "openapi_key_secret", "") or "").strip()
            key_file = str(_get_field(im_cfg, "openapi_key_file", "") or "").strip()
            raw_key = str(_get_field(im_cfg, "api_key", "") or "").strip()

            def _im_key_provider(
                _secret_key: str = key_secret,
                _key_file: str = key_file,
            ) -> Optional[str]:
                if secret_store is not None and _secret_key:
                    found = secret_store.get(_secret_key)
                    if found:
                        return found
                if _key_file:
                    resolver = getattr(cfg, "resolve_path", None)
                    key_path = str(resolver(_key_file)) if callable(resolver) else _key_file
                    if os.path.isfile(key_path):
                        try:
                            with open(key_path, "r", encoding="utf-8-sig") as fh:
                                return fh.read().strip()
                        except OSError:
                            return None
                return None

            channels.append(
                AstrBotOpenApiChannel(
                    api_url=str(_get_field(im_cfg, "api_url", "") or ""),
                    api_key=raw_key,
                    target_umo=str(_get_field(im_cfg, "target_umo", "") or ""),
                    enabled=bool(_get_field(im_cfg, "enabled", False)),
                    timeout_seconds=float(_get_field(im_cfg, "timeout_seconds", 25.0)),
                    bypass_proxy=bool(_get_field(im_cfg, "bypass_proxy", True)),
                    proxy_url=proxy_url,
                    events=_get_field(im_cfg, "events", None),
                    api_key_provider=_im_key_provider,
                    transport=transport,
                )
            )

        # 2. Local Desktop
        desktop_cfg = _get_field(notif, "desktop", None)
        if desktop_cfg is not None:
            profile_cfg = _get_field(cfg, "profile", None)
            brand = str(
                _get_field(profile_cfg, "brand_name", "AstrBot Deadman") or "AstrBot Deadman"
            )
            channels.append(
                DesktopNotifyChannel(
                    enabled=bool(_get_field(desktop_cfg, "enabled", True)),
                    app_name=brand,
                    events=_get_field(desktop_cfg, "events", None),
                )
            )

        # 3. SMTP Email
        email_cfg = _get_field(notif, "email", None)
        smtp_password_provider: Optional[Callable[[], Optional[str]]] = None
        if email_cfg is not None:
            pw_key = str(
                _get_field(email_cfg, "password_secret_key", "smtp_password") or ""
            ).strip()
            if secret_store is not None and pw_key:

                def _smtp_pw_provider(_k: str = pw_key) -> Optional[str]:
                    return secret_store.get(_k)

                smtp_password_provider = _smtp_pw_provider
            channels.append(
                SmtpEmailChannel(
                    smtp_host=str(_get_field(email_cfg, "smtp_host", "") or ""),
                    smtp_port=int(_get_field(email_cfg, "smtp_port", 465)),
                    username=str(_get_field(email_cfg, "username", "") or ""),
                    password=str(_get_field(email_cfg, "password", "") or ""),
                    from_addr=str(_get_field(email_cfg, "from_addr", "") or ""),
                    to_addrs=list(_get_field(email_cfg, "to_addrs", ()) or ()),
                    use_ssl=bool(_get_field(email_cfg, "use_ssl", True)),
                    use_starttls=bool(_get_field(email_cfg, "use_starttls", False)),
                    timeout_seconds=float(_get_field(email_cfg, "timeout_seconds", 20.0)),
                    enabled=bool(_get_field(email_cfg, "enabled", False)),
                    events=_get_field(email_cfg, "events", None),
                    password_provider=smtp_password_provider,
                )
            )

        # 4. Universal Webhooks
        for wh_item in _get_field(notif, "webhooks", ()) or ():
            channels.append(
                _build_webhook_from_cfg(
                    wh_item,
                    secret_store=secret_store,
                    proxy_url=proxy_url,
                    transport=transport,
                )
            )

        # 5. Post-Release Contacts & Emails
        for pr_item in _get_field(notif, "post_release_contacts", ()) or ():
            post_release.append(
                _build_webhook_from_cfg(
                    pr_item,
                    secret_store=secret_store,
                    proxy_url=proxy_url,
                    transport=transport,
                )
            )

        pr_emails = [
            str(addr).strip()
            for addr in (_get_field(notif, "post_release_emails", ()) or ())
            if str(addr).strip()
        ]
        if pr_emails and email_cfg is not None and _get_field(email_cfg, "smtp_host", ""):
            post_release.append(
                SmtpEmailChannel(
                    name="post_release_email",
                    smtp_host=str(_get_field(email_cfg, "smtp_host", "") or ""),
                    smtp_port=int(_get_field(email_cfg, "smtp_port", 465)),
                    username=str(_get_field(email_cfg, "username", "") or ""),
                    password=str(_get_field(email_cfg, "password", "") or ""),
                    from_addr=str(_get_field(email_cfg, "from_addr", "") or ""),
                    to_addrs=pr_emails,
                    use_ssl=bool(_get_field(email_cfg, "use_ssl", True)),
                    use_starttls=bool(_get_field(email_cfg, "use_starttls", False)),
                    timeout_seconds=float(_get_field(email_cfg, "timeout_seconds", 20.0)),
                    enabled=True,
                    password_provider=smtp_password_provider,
                )
            )

        return cls(channels=channels, post_release_channels=post_release)


class _BrokenChannelShim(NotifyChannel):
    """Internal fault-isolation wrapper for channels whose property access raised."""

    def __init__(self, channel_name: str, exc: Exception) -> None:
        self._name = channel_name
        self._exc = exc

    @property
    def name(self) -> str:
        return self._name

    @property
    def enabled(self) -> bool:
        return True

    def send(self, event: NotifyEvent) -> ChannelResult:
        del event
        return ChannelResult(
            channel=self._name,
            ok=False,
            detail=f"exception: {type(self._exc).__name__}: {self._exc}",
        )


__all__ = [
    "AstrBotOpenApiChannel",
    "DesktopNotifyChannel",
    "FormattedWebhookRequest",
    "HttpTransport",
    "NotificationHub",
    "SUPPORTED_WEBHOOK_PROVIDERS",
    "SmtpEmailChannel",
    "UniversalWebhookChannel",
    "WEBHOOK_FORMATTERS",
    "build_http_opener",
    "compute_dingtalk_sign",
    "compute_feishu_sign",
    "default_http_transport",
    "is_loopback_url",
    "scrub_secrets",
]
