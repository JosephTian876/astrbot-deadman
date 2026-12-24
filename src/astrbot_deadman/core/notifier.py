"""Cross-platform notification hub, Universal OneBot v11, and 10-provider Webhook layer.

Implemented strictly with Python stdlib (zero third-party dependencies).
Supports:
- Strict cloud reachability classification (local_only / public_https / public_http / invalid)
- Single-pass allowlist post-release template rendering with safe drill banner prefixing
- OneBotV11Channel + probe_onebot_v11 (SnowLuma / NapCat / LLOneBot / Lagrange / go-cqhttp)
- AstrBotOpenApiChannel (any AstrBot platform UMO via /api/v1/im/messages)
- DesktopNotifyChannel (Windows NotifyIcon, macOS osascript, Linux notify-send)
- SmtpEmailChannel (SSL 465 & STARTTLS 587 with UTF-8 MIME headers)
- UniversalWebhookChannel (telegram, discord, bark, serverchan, pushplus,
  feishu, dingtalk, wecom, ntfy, generic) with per-provider mention support & fallback
- NotificationHub (parallel dispatch, event filtering, fault isolation,
  and post-release notifications)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import logging
import os
import re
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

SUPPORTED_ONEBOT_PROBE_ACTIONS: Tuple[str, ...] = (
    "get_login_info",
    "get_group_list",
    "get_friend_list",
    "get_group_member_list",
    "get_group_at_all_remain",
)

POST_RELEASE_TEMPLATE_VARS: Tuple[str, ...] = (
    "repo_url",
    "release_url",
    "restore_guide_url",
    "sealed_note",
    "bot_name",
    "released_at",
)
_POST_RELEASE_TEMPLATE_VAR_SET = frozenset(POST_RELEASE_TEMPLATE_VARS)
_TEMPLATE_VAR_RE = re.compile(r"\{([a-z_]+)\}")
DEFAULT_DRILL_BANNER = "[演练测试 / DRILL TEST]"

WEBHOOK_MENTION_CAPABILITIES: Dict[str, Dict[str, Any]] = {
    "feishu": {
        "supports_at_all": True,
        "supports_at_user": True,
        "cloud_syncable": True,
        "max_bytes": None,
        "user_id_hint": "open_id / user_id",
        "notes": 'Embeds <at user_id="all">所有人</at> and <at user_id="..."></at> in text.',
    },
    "dingtalk": {
        "supports_at_all": True,
        "supports_at_user": True,
        "cloud_syncable": True,
        "max_bytes": None,
        "user_id_hint": "mobile / userId",
        "notes": "Uses top-level at object and appends @id tokens inside markdown.text.",
    },
    "wecom": {
        "supports_at_all": True,
        "supports_at_user": True,
        "cloud_syncable": True,
        "max_bytes": 2048,
        "user_id_hint": "userid / mobile",
        "notes": "Auto-switches msgtype to text (<= 2048 UTF-8 bytes) when mentions are active.",
    },
    "discord": {
        "supports_at_all": True,
        "supports_at_user": True,
        "cloud_syncable": True,
        "max_bytes": 2000,
        "user_id_hint": "snowflake user ID or role:<id>",
        "notes": "Places mentions in top-level content with explicit allowed_mentions.",
    },
    "telegram": {
        "supports_at_all": False,
        "supports_at_user": True,
        "cloud_syncable": True,
        "max_bytes": 4096,
        "user_id_hint": "@username or numeric user_id",
        "notes": "No native @all; @username uses plain text and numeric user_id uses HTML link.",
    },
    "generic": {
        "supports_at_all": True,
        "supports_at_user": True,
        "cloud_syncable": True,
        "max_bytes": None,
        "user_id_hint": "arbitrary user identifier",
        "notes": "Includes structured mentions: {all, users} object in JSON payload.",
    },
    "bark": {
        "supports_at_all": False,
        "supports_at_user": False,
        "cloud_syncable": True,
        "max_bytes": None,
        "user_id_hint": "",
        "notes": "Personal iOS device push; mentions are N/A.",
    },
    "serverchan": {
        "supports_at_all": False,
        "supports_at_user": False,
        "cloud_syncable": True,
        "max_bytes": None,
        "user_id_hint": "",
        "notes": "Personal WeChat SendKey push; mentions are N/A.",
    },
    "pushplus": {
        "supports_at_all": False,
        "supports_at_user": False,
        "cloud_syncable": True,
        "max_bytes": None,
        "user_id_hint": "",
        "notes": "Topic broadcast push; mentions are N/A.",
    },
    "ntfy": {
        "supports_at_all": False,
        "supports_at_user": False,
        "cloud_syncable": True,
        "max_bytes": None,
        "user_id_hint": "",
        "notes": "Pub-sub topic push; mentions are N/A.",
    },
}

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_ULA_NETWORK = ipaddress.ip_network("fc00::/7")
_LOCAL_HOST_SUFFIXES: Tuple[str, ...] = (
    ".localhost",
    ".local",
    ".lan",
    ".internal",
    ".home.arpa",
    ".localdomain",
)
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "ip6-localhost", "ip6-loopback"})
_HOST_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_NUMERIC_IP_LABEL_RE = re.compile(r"^(?:[0-9]+|0[xX][0-9a-fA-F]+)$")
_CANONICAL_IPV4_LABEL_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")
_MOBILE_PHONE_RE = re.compile(r"^\+?\d{11,15}$")
_DIGITS_RE = re.compile(r"^[0-9]+$")
_TELEGRAM_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{5,32}$")
_SENSITIVE_REDIRECT_HEADERS = frozenset({"authorization", "x-api-key"})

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
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    if host in _LOOPBACK_HOSTNAMES or host.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(host.split("%", 1)[0])
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return addr.is_loopback
    except ValueError:
        return False


def classify_endpoint_reachability(url: str) -> str:
    """Classify an HTTP(S) endpoint URL for cloud vs local-only reachability.

    Returns one of:
    - "local_only": loopback, RFC1918, CGNAT/Tailscale (100.64/10), link-local,
      ULA (fc00::/7), unspecified, single-label Docker/LAN hostnames, or
      .local/.lan/.internal/.home.arpa/.localdomain suffixes.
    - "public_https": globally routable host over https://.
    - "public_http": globally routable host over cleartext http://.
    - "invalid": empty, malformed, unsupported scheme, or invalid port/host.
    """
    if not isinstance(url, str):
        return "invalid"
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return "invalid"
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            return "invalid"
        # Accessing .port validates numeric range 1..65535 and raises ValueError if invalid.
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            return "invalid"
        raw_host = parsed.hostname
    except ValueError:
        return "invalid"

    if not raw_host:
        return "invalid"

    host = raw_host.strip().lower().rstrip(".")
    if not host or len(host) > 253:
        return "invalid"

    # Reject zone-scoped IPv6 link-local addresses as local_only cleanly.
    ip_candidate = host.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(ip_candidate)
    except ValueError:
        addr = None

    if addr is not None:
        if isinstance(addr, ipaddress.IPv4Address):
            v4_parts = ip_candidate.split(".")
            if len(v4_parts) != 4 or any(
                not _CANONICAL_IPV4_LABEL_RE.match(part) for part in v4_parts
            ):
                return "invalid"
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if (
            not addr.is_global
            or addr.is_loopback
            or addr.is_private
            or addr.is_link_local
            or addr.is_unspecified
            or addr.is_multicast
            or addr.is_reserved
            or (isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK)
            or (isinstance(addr, ipaddress.IPv6Address) and addr in _ULA_NETWORK)
        ):
            return "local_only"
        return "public_https" if scheme == "https" else "public_http"

    # Non-IP hostname: validate structure (supporting IDNA domains cleanly).
    if ".." in host or host.startswith(".") or "%" in host:
        return "invalid"
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return "invalid"
    labels = ascii_host.split(".")
    if not labels or any(not _HOST_LABEL_RE.match(lbl) for lbl in labels):
        return "invalid"

    # Reject shorthand/octal/hex dotted IPv4 and bare numeric IPv4 (e.g. 127.1,
    # 0177.0.0.1, 0x7f.0.0.1, 192.168.1, 2130706433) that failed strict IPv4 parsing.
    if all(_NUMERIC_IP_LABEL_RE.match(lbl) for lbl in labels):
        return "invalid"

    if ascii_host in _LOOPBACK_HOSTNAMES or any(
        ascii_host.endswith(suffix) for suffix in _LOCAL_HOST_SUFFIXES
    ):
        return "local_only"

    # Single-label Docker/LAN hostnames (no '.') cannot be routed from cloud runners.
    if "." not in ascii_host:
        return "local_only"

    return "public_https" if scheme == "https" else "public_http"


def is_cloud_syncable_url(url: str, *, require_https: bool = True) -> bool:
    """Return True if url is globally routable from cloud workflows (HTTPS by default)."""
    reachability = classify_endpoint_reachability(url)
    if require_https:
        return reachability == "public_https"
    return reachability in ("public_https", "public_http")


def mask_numeric_id(value: Any) -> str:
    """Mask a numeric QQ/user ID for safe UI display (e.g. '123456789' -> '12***89')."""
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) <= 2:
        return "*" * len(text)
    if len(text) <= 4:
        return f"{text[0]}***{text[-1]}"
    return f"{text[:2]}***{text[-2:]}"


def build_template_variables(event: NotifyEvent) -> Dict[str, str]:
    """Extract the 6 allowlisted post-release template variables from a NotifyEvent."""
    extra = event.extra if isinstance(event.extra, Mapping) else {}
    repo_url = str(extra.get("repo_url") or event.repo_url or "").strip()
    if "release_url" in extra and extra.get("release_url") is not None:
        release_url = str(extra.get("release_url") or "").strip()
    else:
        release_url = f"{repo_url.rstrip('/')}/releases" if repo_url else ""
    restore_guide_url = str(extra.get("restore_guide_url") or "").strip()
    sealed_note = str(extra.get("sealed_note") or "")
    bot_name = str(extra.get("bot_name") or "").strip()
    released_at = str(
        extra.get("released_at")
        or extra.get("triggered_public_utc")
        or extra.get("released_at_utc")
        or ""
    ).strip()
    return {
        "repo_url": repo_url,
        "release_url": release_url,
        "restore_guide_url": restore_guide_url,
        "sealed_note": sealed_note,
        "bot_name": bot_name,
        "released_at": released_at,
    }


def render_post_release_template(
    template: str,
    variables: Mapping[str, Any],
    *,
    max_sealed_note_chars: int = 800,
    is_drill: bool = False,
    drill_banner: str = DEFAULT_DRILL_BANNER,
) -> str:
    """Safely render a post-release message template via single-pass allowlist regex.

    - Strictly allows only the 6 variables in POST_RELEASE_TEMPLATE_VARS.
    - Unknown placeholders (including attribute traversal like {bot_name.__class__} or
      format specs like {bot_name:999999}) are returned verbatim without exceptions.
    - Single-pass re.sub prevents second-order double expansion if {sealed_note}
      contains literal placeholders such as {repo_url}.
    - Caps {sealed_note} to max_sealed_note_chars characters.
    - When is_drill=True, prefixes drill_banner cleanly unless already present.
    """
    raw_template = str(template or "")

    def _cap_sealed_note(text: str) -> str:
        limit = int(max_sealed_note_chars)
        if limit <= 0:
            return ""
        if len(text) <= limit:
            return text
        if limit == 1:
            return text[:1]
        return text[: limit - 1].rstrip() + "…"

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in _POST_RELEASE_TEMPLATE_VAR_SET:
            return match.group(0)
        val = variables.get(key)
        rendered_val = "" if val is None else str(val)
        if key == "sealed_note":
            rendered_val = _cap_sealed_note(rendered_val)
        return rendered_val

    rendered = _TEMPLATE_VAR_RE.sub(_replace, raw_template)
    if is_drill:
        banner = str(drill_banner or "").strip()
        if banner:
            if not rendered:
                return banner
            if not rendered.startswith(banner):
                return f"{banner}\n{rendered}"
    return rendered


def _truncate_utf8_bytes(text: str, max_bytes: int, suffix: str = "…") -> str:
    """Truncate text cleanly to at most max_bytes UTF-8 bytes without splitting codepoints."""
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    suffix_bytes = suffix.encode("utf-8")
    if max_bytes <= len(suffix_bytes):
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    trimmed = encoded[: max_bytes - len(suffix_bytes)].decode("utf-8", errors="ignore")
    return trimmed + suffix


def _normalize_str_list(items: Optional[Sequence[Any]]) -> Tuple[str, ...]:
    """Strip, filter empty values, and deduplicate a list of user/target identifiers."""
    if not items:
        return ()
    seen = set()
    result: List[str] = []
    for raw in items:
        val = str(raw or "").strip()
        if not val or val in seen:
            continue
        seen.add(val)
        result.append(val)
    return tuple(result)


def _apply_drill_banner_if_needed(text: str, event: NotifyEvent) -> str:
    """Prefix drill banner when event.extra['is_drill'] is explicitly True."""
    extra = event.extra if isinstance(event.extra, Mapping) else {}
    if not extra.get("is_drill"):
        return text
    banner = str(extra.get("drill_banner") or DEFAULT_DRILL_BANNER).strip()
    if not banner:
        return text
    if not text:
        return banner
    if text.startswith(banner):
        return text
    return f"{banner}\n{text}"


def _render_channel_custom_text(
    custom_message: str,
    event: NotifyEvent,
    *,
    max_sealed_note_chars: int = 800,
) -> Optional[str]:
    """Render per-target custom_message if configured, honoring drill mode safely."""
    template = custom_message.strip()
    if not template:
        return None
    extra = event.extra if isinstance(event.extra, Mapping) else {}
    # Testing a custom farewell template defaults to drill mode unless explicitly opted out.
    if "is_drill" in extra:
        is_drill = bool(extra.get("is_drill"))
    else:
        is_drill = event.kind == "test"
    drill_banner = str(extra.get("drill_banner") or DEFAULT_DRILL_BANNER)
    return render_post_release_template(
        template,
        build_template_variables(event),
        max_sealed_note_chars=max_sealed_note_chars,
        is_drill=is_drill,
        drill_banner=drill_banner,
    )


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


def _url_origin(url: str) -> Tuple[str, str, int]:
    """Return normalized (scheme, host, port) origin tuple for redirect boundary checks."""
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == "https" else (80 if scheme == "http" else 0)
    return scheme, host, port


class _AuthStrippingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler that blocks non-HTTP(S) schemes and strips auth cross-origin."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Optional[urllib.request.Request]:
        new_parts = urllib.parse.urlsplit(newurl)
        if new_parts.scheme.lower() not in ("http", "https"):
            raise urllib.error.HTTPError(
                newurl,
                code,
                f"{msg} - Redirection to unsupported scheme is not allowed",
                headers,
                fp,
            )
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        if _url_origin(req.full_url) != _url_origin(new_req.full_url):
            for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                for key in [k for k in hdr_dict if k.lower() in _SENSITIVE_REDIRECT_HEADERS]:
                    del hdr_dict[key]
        return new_req


def build_http_opener(
    url: str,
    *,
    bypass_proxy: bool = False,
    proxy_url: Optional[str] = None,
) -> urllib.request.OpenerDirector:
    """Build a urllib opener honoring proxy settings while ALWAYS bypassing loopback."""
    redirect_handler = _AuthStrippingRedirectHandler()
    if bypass_proxy or is_loopback_url(url):
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), redirect_handler)
    if proxy_url and proxy_url.strip():
        cleaned = proxy_url.strip()
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": cleaned, "https": cleaned}),
            redirect_handler,
        )
    return urllib.request.build_opener(redirect_handler)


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
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise urllib.error.URLError(f"Unsupported URL scheme: {parsed.scheme!r}")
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
    """Normalize AstrBot OpenAPI base URL or endpoint URL to /api/v1/im/messages.

    Strictly enforces http:// or https:// scheme so non-HTTP schemes (file://, ftp://,
    data:, etc.) are rejected cleanly and never reach urllib's FileHandler.
    """
    raw = str(api_url or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            return ""
    except ValueError:
        return ""
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        return ""
    base_path = parsed.path.rstrip("/")
    if base_path.endswith("/api/v1/im/messages"):
        new_path = base_path
    elif base_path.endswith("/api/v1"):
        new_path = f"{base_path}/im/messages"
    else:
        new_path = f"{base_path}/api/v1/im/messages"
    return urllib.parse.urlunsplit((scheme, parsed.netloc, new_path, "", ""))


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


@dataclass(frozen=True)
class _WebhookMentionOptions:
    """Per-request mention and custom-body controls passed to webhook formatters."""

    mention_all: bool = False
    mention_users: Tuple[str, ...] = ()
    custom_text: Optional[str] = None


WebhookFormatter = Callable[..., FormattedWebhookRequest]


def _resolve_webhook_plain_body(
    event: NotifyEvent,
    mention_opts: Optional[_WebhookMentionOptions],
) -> str:
    if mention_opts is not None and mention_opts.custom_text is not None:
        return mention_opts.custom_text
    return _apply_drill_banner_if_needed(_format_event_plain_text(event), event)


def _resolve_webhook_markdown_body(
    event: NotifyEvent,
    mention_opts: Optional[_WebhookMentionOptions],
) -> str:
    if mention_opts is not None and mention_opts.custom_text is not None:
        return mention_opts.custom_text
    return _apply_drill_banner_if_needed(_format_event_markdown(event), event)


def _split_mobile_and_userid(users: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Split mention_users into (mobiles, user_ids) for DingTalk and WeCom."""
    mobiles: List[str] = []
    user_ids: List[str] = []
    seen_mobiles = set()
    seen_users = set()
    for raw in users:
        item = str(raw or "").strip()
        if not item:
            continue
        lower = item.lower()
        if lower.startswith("mobile:"):
            val = item[7:].strip()
            if val and val not in seen_mobiles:
                seen_mobiles.add(val)
                mobiles.append(val)
            continue
        if lower.startswith("userid:"):
            val = item[7:].strip()
            if val and val not in seen_users:
                seen_users.add(val)
                user_ids.append(val)
            continue
        if lower.startswith("user:"):
            val = item[5:].strip()
            if val and val not in seen_users:
                seen_users.add(val)
                user_ids.append(val)
            continue
        stripped = item.lstrip("@")
        if not stripped:
            continue
        if _MOBILE_PHONE_RE.match(stripped):
            if stripped not in seen_mobiles:
                seen_mobiles.add(stripped)
                mobiles.append(stripped)
        else:
            if stripped not in seen_users:
                seen_users.add(stripped)
                user_ids.append(stripped)
    return mobiles, user_ids


def _parse_discord_mentions(users: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Parse Discord mention_users into deduplicated (user_snowflakes, role_snowflakes)."""
    user_ids: List[str] = []
    role_ids: List[str] = []
    seen_users = set()
    seen_roles = set()
    for raw in users:
        item = str(raw or "").strip()
        if not item:
            continue
        lower = item.lower()
        if lower.startswith("role:"):
            rid = item[5:].strip()
            if _DIGITS_RE.match(rid) and rid not in seen_roles:
                seen_roles.add(rid)
                role_ids.append(rid)
            continue
        if lower.startswith("user:"):
            uid = item[5:].strip().lstrip("@").strip()
            if _DIGITS_RE.match(uid) and uid not in seen_users:
                seen_users.add(uid)
                user_ids.append(uid)
            continue
        if item.startswith("<@&") and item.endswith(">"):
            rid = item[3:-1].strip()
            if _DIGITS_RE.match(rid) and rid not in seen_roles:
                seen_roles.add(rid)
                role_ids.append(rid)
            continue
        if item.startswith("<@!") and item.endswith(">"):
            uid = item[3:-1].strip()
            if _DIGITS_RE.match(uid) and uid not in seen_users:
                seen_users.add(uid)
                user_ids.append(uid)
            continue
        if item.startswith("<@") and item.endswith(">"):
            uid = item[2:-1].strip()
            if _DIGITS_RE.match(uid) and uid not in seen_users:
                seen_users.add(uid)
                user_ids.append(uid)
            continue
        cleaned = item.lstrip("@")
        if _DIGITS_RE.match(cleaned) and cleaned not in seen_users:
            seen_users.add(cleaned)
            user_ids.append(cleaned)
    return user_ids[:100], role_ids[:100]


def _parse_telegram_mentions(users: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Split Telegram mention_users into (numeric_user_ids, usernames)."""
    numeric_ids: List[str] = []
    usernames: List[str] = []
    seen_num = set()
    seen_name = set()
    for raw in users:
        item = str(raw or "").strip()
        if not item:
            continue
        cleaned = item.lstrip("@").strip()
        if not cleaned:
            continue
        if _DIGITS_RE.match(cleaned):
            if cleaned not in seen_num:
                seen_num.add(cleaned)
                numeric_ids.append(cleaned)
        elif _TELEGRAM_USERNAME_RE.match(cleaned):
            if cleaned not in seen_name:
                seen_name.add(cleaned)
                usernames.append(cleaned)
    return numeric_ids, usernames


def _format_telegram(
    event: NotifyEvent,
    url: str,
    secret: str,
    chat_id: str,
    group: str,
    now_ts: float,
    mention_opts: Optional[_WebhookMentionOptions] = None,
) -> FormattedWebhookRequest:
    del group, now_ts
    cleaned_url = url.strip()
    if cleaned_url.startswith(("http://", "https://")):
        endpoint = cleaned_url
    else:
        token = cleaned_url or secret.strip()
        endpoint = f"https://api.telegram.org/bot{token}/sendMessage"

    base_text = _resolve_webhook_plain_body(event, mention_opts)
    # Telegram Bot API has no native @all; mention_all is ignored cleanly.
    users = mention_opts.mention_users if mention_opts is not None else ()
    numeric_ids, usernames = _parse_telegram_mentions(users)

    payload: Dict[str, Any] = {
        "chat_id": chat_id,
        "disable_web_page_preview": True,
    }
    if numeric_ids:
        mention_tags = [f'<a href="tg://user?id={uid}">@{uid}</a>' for uid in numeric_ids]
        mention_tags.extend(f"@{html.escape(uname, quote=True)}" for uname in usernames)
        escaped_body = html.escape(base_text, quote=True)
        payload["text"] = f"{' '.join(mention_tags)} {escaped_body}".strip()
        payload["parse_mode"] = "HTML"
    elif usernames:
        prefix = " ".join(f"@{uname}" for uname in usernames)
        payload["text"] = f"{prefix} {base_text}".strip()
    else:
        payload["text"] = base_text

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
    mention_opts: Optional[_WebhookMentionOptions] = None,
) -> FormattedWebhookRequest:
    del secret, chat_id, group
    timestamp_iso = format_utc_datetime(datetime.fromtimestamp(now_ts, tz=timezone.utc)) or ""
    custom_text = mention_opts.custom_text if mention_opts is not None else None
    mention_all = bool(mention_opts.mention_all) if mention_opts is not None else False
    raw_users = mention_opts.mention_users if mention_opts is not None else ()
    user_snowflakes, role_snowflakes = _parse_discord_mentions(raw_users)

    fields: List[Dict[str, Any]] = [{"name": "Event", "value": event.kind, "inline": True}]
    if event.repo:
        fields.append({"name": "Repository", "value": event.repo, "inline": True})
    if event.remaining_hours is not None:
        fields.append(
            {"name": "Remaining", "value": f"{event.remaining_hours:.1f}h", "inline": True}
        )

    description = (
        custom_text
        if custom_text is not None
        else _apply_drill_banner_if_needed(event.body or "", event)
    )
    embed: Dict[str, Any] = {
        "title": event.title[:256],
        "description": description[:4096],
        "color": _DISCORD_SEVERITY_COLORS.get(event.severity, _DISCORD_SEVERITY_COLORS["info"]),
        "timestamp": timestamp_iso,
        "fields": fields,
    }
    if event.repo_url:
        embed["url"] = event.repo_url

    mention_tokens: List[str] = []
    if mention_all:
        mention_tokens.append("@everyone")
    for uid in user_snowflakes:
        mention_tokens.append(f"<@{uid}>")
    for rid in role_snowflakes:
        mention_tokens.append(f"<@&{rid}>")

    base_content = (
        custom_text
        if custom_text is not None
        else _apply_drill_banner_if_needed(f"[{event.severity.upper()}] {event.title}", event)
    )
    if mention_tokens:
        content = f"{' '.join(mention_tokens)} {base_content}".strip()
    else:
        content = base_content
    if len(content) > 2000:
        content = content[:1999].rstrip() + "…"

    # NEVER put "users" or "roles" in parse alongside explicit arrays (HTTP 400 50035 trap).
    # Emitting {"parse": []} when mentions are off also blocks @everyone injection via sealed_note.
    allowed_mentions: Dict[str, Any] = {
        "parse": ["everyone"] if mention_all else [],
    }
    if user_snowflakes:
        allowed_mentions["users"] = user_snowflakes
    if role_snowflakes:
        allowed_mentions["roles"] = role_snowflakes

    payload: Dict[str, Any] = {
        "content": content,
        "embeds": [embed],
        "allowed_mentions": allowed_mentions,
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
    mention_opts: Optional[_WebhookMentionOptions] = None,
) -> FormattedWebhookRequest:
    del secret, chat_id, now_ts
    if mention_opts is not None and mention_opts.custom_text is not None:
        body_text = mention_opts.custom_text or event.title
    else:
        body_lines = [event.body] if event.body else []
        if event.repo:
            body_lines.append(f"Repo: {event.repo}")
        if event.remaining_hours is not None:
            body_lines.append(f"Remaining: {event.remaining_hours:.1f}h")
        body_text = _apply_drill_banner_if_needed("\n".join(body_lines) or event.title, event)
    payload: Dict[str, Any] = {
        "title": event.title,
        "body": body_text,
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
    mention_opts: Optional[_WebhookMentionOptions] = None,
) -> FormattedWebhookRequest:
    del chat_id, group, now_ts
    cleaned_url = url.strip()
    if not cleaned_url.startswith(("http://", "https://")) and (cleaned_url or secret):
        sendkey = cleaned_url or secret.strip()
        cleaned_url = f"https://sctapi.ftqq.com/{sendkey}.send"
    payload = {
        "title": event.title[:100],
        "desp": _resolve_webhook_markdown_body(event, mention_opts),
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
    mention_opts: Optional[_WebhookMentionOptions] = None,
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
        "content": _resolve_webhook_markdown_body(event, mention_opts),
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
    mention_opts: Optional[_WebhookMentionOptions] = None,
) -> FormattedWebhookRequest:
    del chat_id, group
    base_text = _resolve_webhook_plain_body(event, mention_opts)
    mention_tags: List[str] = []
    if mention_opts is not None:
        if mention_opts.mention_all:
            mention_tags.append('<at user_id="all">所有人</at>')
        for uid in mention_opts.mention_users:
            cleaned_uid = uid.lstrip("@").strip()
            if cleaned_uid:
                safe_uid = html.escape(cleaned_uid, quote=True)
                mention_tags.append(f'<at user_id="{safe_uid}"></at>')
    final_text = f"{' '.join(mention_tags)} {base_text}".strip() if mention_tags else base_text

    payload: Dict[str, Any] = {
        "msg_type": "text",
        "content": {"text": final_text},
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
    mention_opts: Optional[_WebhookMentionOptions] = None,
) -> FormattedWebhookRequest:
    del chat_id, group
    endpoint = url.strip()
    if secret.strip():
        ts_ms = str(int(now_ts * 1000))
        sign = compute_dingtalk_sign(ts_ms, secret.strip())
        endpoint = _append_query_params(endpoint, {"timestamp": ts_ms, "sign": sign})

    md_text = _resolve_webhook_markdown_body(event, mention_opts)
    mention_all = bool(mention_opts.mention_all) if mention_opts is not None else False
    raw_users = mention_opts.mention_users if mention_opts is not None else ()
    at_mobiles, at_user_ids = _split_mobile_and_userid(raw_users)

    # DingTalk markdown requires verbatim @<mobile> / @<userId> tokens inside markdown.text.
    missing_at_tokens: List[str] = []
    for target_id in (*at_mobiles, *at_user_ids):
        token = f"@{target_id}"
        if token not in md_text:
            missing_at_tokens.append(token)
    if missing_at_tokens:
        suffix = " ".join(missing_at_tokens)
        md_text = f"{md_text}\n\n{suffix}" if md_text else suffix

    payload: Dict[str, Any] = {
        "msgtype": "markdown",
        "markdown": {
            "title": event.title,
            "text": md_text,
        },
    }
    if mention_all or at_mobiles or at_user_ids:
        payload["at"] = {
            "isAtAll": mention_all,
            "atMobiles": at_mobiles,
            "atUserIds": at_user_ids,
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
    mention_opts: Optional[_WebhookMentionOptions] = None,
) -> FormattedWebhookRequest:
    del secret, chat_id, group, now_ts
    mention_all = bool(mention_opts.mention_all) if mention_opts is not None else False
    raw_users = mention_opts.mention_users if mention_opts is not None else ()
    mobiles, user_ids = _split_mobile_and_userid(raw_users)

    if mention_all or mobiles or user_ids:
        # WeCom markdown does NOT support mentioned_list or @all; auto-switch to text (<= 2048B).
        mentioned_list: List[str] = []
        if mention_all:
            mentioned_list.append("@all")
        for uid in user_ids:
            if uid != "@all" and uid not in mentioned_list:
                mentioned_list.append(uid)
        plain_body = _resolve_webhook_plain_body(event, mention_opts)
        text_obj: Dict[str, Any] = {
            "content": _truncate_utf8_bytes(plain_body, 2048),
        }
        if mentioned_list:
            text_obj["mentioned_list"] = mentioned_list
        if mobiles:
            text_obj["mentioned_mobile_list"] = mobiles
        payload: Dict[str, Any] = {
            "msgtype": "text",
            "text": text_obj,
        }
    else:
        payload = {
            "msgtype": "markdown",
            "markdown": {"content": _resolve_webhook_markdown_body(event, mention_opts)},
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
    mention_opts: Optional[_WebhookMentionOptions] = None,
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
    body_text = _resolve_webhook_plain_body(event, mention_opts)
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
    mention_opts: Optional[_WebhookMentionOptions] = None,
) -> FormattedWebhookRequest:
    del chat_id, group
    ts_utc = format_utc_datetime(datetime.fromtimestamp(now_ts, tz=timezone.utc)) or ""
    body_text = (
        mention_opts.custom_text
        if (mention_opts is not None and mention_opts.custom_text is not None)
        else _apply_drill_banner_if_needed(event.body, event)
    )
    mention_all = bool(mention_opts.mention_all) if mention_opts is not None else False
    mention_users = list(mention_opts.mention_users) if mention_opts is not None else []
    payload: Dict[str, Any] = {
        "event": event.kind,
        "title": event.title,
        "body": body_text,
        "severity": event.severity,
        "repo": event.repo,
        "repo_url": event.repo_url,
        "remaining_hours": event.remaining_hours,
        "timestamp_utc": ts_utc,
        "extra": dict(event.extra),
        "mentions": {
            "all": mention_all,
            "users": mention_users,
        },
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


def _is_provider_error_code(code: Any, *, expected_ok: int) -> bool:
    """Return True if a provider JSON code/errcode/StatusCode indicates an error."""
    if code is None:
        return False
    if isinstance(code, bool):
        return True
    try:
        return int(code) != expected_ok
    except (TypeError, ValueError):
        return str(code).strip() not in ("", str(expected_ok))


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
        code = parsed.get("code")
        if code is None:
            code = parsed.get("StatusCode")
        if _is_provider_error_code(code, expected_ok=0):
            return f"feishu_error({code}): {parsed.get('msg', parsed.get('StatusMessage', ''))}"
    if provider in ("dingtalk", "wecom"):
        errcode = parsed.get("errcode")
        if _is_provider_error_code(errcode, expected_ok=0):
            return f"{provider}_error({errcode}): {parsed.get('errmsg', '')}"
    if provider == "pushplus":
        code = parsed.get("code")
        if _is_provider_error_code(code, expected_ok=200):
            return f"pushplus_error({code}): {parsed.get('msg', '')}"
    if provider == "serverchan":
        code = parsed.get("code")
        if _is_provider_error_code(code, expected_ok=0):
            return f"serverchan_error({code}): {parsed.get('message', '')}"
    if provider == "bark":
        code = parsed.get("code")
        if _is_provider_error_code(code, expected_ok=200):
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


def _infer_astrbot_target_type(target_type: str, target_umo: str) -> str:
    """Resolve target_type ('group' | 'private' | '') from explicit setting or UMO."""
    cleaned = str(target_type or "").strip().lower()
    if cleaned in ("group", "private"):
        return cleaned
    parts = target_umo.split(":", 2)
    if len(parts) >= 2:
        msg_type = parts[1].strip().lower()
        if "group" in msg_type:
            return "group"
        if "friend" in msg_type or "private" in msg_type:
            return "private"
    return ""


def _infer_astrbot_platform_type(platform_type: str, target_umo: str) -> str:
    """Normalize AstrBot platform type from explicit platform_type or UMO prefix."""
    raw = str(platform_type or "").strip().lower()
    if not raw and ":" in target_umo:
        raw = target_umo.split(":", 1)[0].strip().lower()
    if "discord" in raw:
        return "discord"
    if "slack" in raw:
        return "slack"
    if raw == "tg" or "telegram" in raw or raw.startswith("tg_") or raw.startswith("tg-"):
        return "telegram"
    if "aiocqhttp" in raw or "onebot" in raw or "qq" in raw:
        return "aiocqhttp"
    if "lark" in raw or "feishu" in raw:
        return "lark"
    if "dingtalk" in raw:
        return "dingtalk"
    if "wecom" in raw:
        return "wecom"
    return raw


def _build_astrbot_plain_mention_prefix(
    platform_type: str,
    *,
    mention_all: bool,
    mention_users: Sequence[str],
) -> str:
    """Build native plain-text mention prefixes for platforms supporting Plain mentions.

    Stock AstrBot 4.30.5 strictly rejects {"type": "at"} with HTTP 400.
    On Discord, Slack, and Telegram, plain text mentions trigger native notifications.
    On all other platforms (aiocqhttp/lark/dingtalk/wecom/etc.), returns "" so clean
    plain text is delivered without HTTP 400 crashes.
    """
    tokens: List[str] = []
    if platform_type == "discord":
        if mention_all:
            tokens.append("@everyone")
        user_ids, role_ids = _parse_discord_mentions(mention_users)
        tokens.extend(f"<@{uid}>" for uid in user_ids)
        tokens.extend(f"<@&{rid}>" for rid in role_ids)
        # Preserve any non-numeric Discord handle if explicitly provided
        for raw in mention_users:
            cleaned = str(raw or "").strip()
            if not cleaned:
                continue
            low = cleaned.lower()
            if low.startswith(("role:", "user:", "<@")) or _DIGITS_RE.match(cleaned.lstrip("@")):
                continue
            tok = f"@{cleaned.lstrip('@')}"
            if tok not in tokens:
                tokens.append(tok)
    elif platform_type == "slack":
        if mention_all:
            tokens.append("<!channel>")
        for raw in mention_users:
            cleaned = str(raw or "").strip()
            if not cleaned:
                continue
            if cleaned.startswith("<@") and cleaned.endswith(">"):
                tok = cleaned
            else:
                tok = f"<@{cleaned.lstrip('@')}>"
            if tok not in tokens:
                tokens.append(tok)
    elif platform_type == "telegram":
        # Telegram has no native @all; @username plain mentions work natively on AstrBot.
        for raw in mention_users:
            cleaned = str(raw or "").strip().lstrip("@")
            if not cleaned or _DIGITS_RE.match(cleaned) or not _TELEGRAM_USERNAME_RE.match(cleaned):
                continue
            tok = f"@{cleaned}"
            if tok not in tokens:
                tokens.append(tok)
    return " ".join(tokens)


class AstrBotOpenApiChannel(NotifyChannel):
    """Send IM notifications through AstrBot OpenAPI /api/v1/im/messages to any platform UMO."""

    def __init__(
        self,
        *,
        api_url: str,
        api_key: str = "",
        target_umo: str = "",
        target_type: str = "",
        platform_type: str = "",
        mention_all: bool = False,
        mention_users: Sequence[str] = (),
        custom_message: str = "",
        fallback_without_mention: bool = True,
        suppress_mentions: bool = False,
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
        self.target_type = str(target_type or "").strip().lower()
        self.platform_type = str(platform_type or "").strip().lower()
        self.mention_all = bool(mention_all)
        self.mention_users: Tuple[str, ...] = _normalize_str_list(mention_users)
        self.custom_message = str(custom_message or "")
        self.fallback_without_mention = bool(fallback_without_mention)
        self.suppress_mentions = bool(suppress_mentions)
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

    @property
    def reachability(self) -> str:
        return classify_endpoint_reachability(self.api_url)

    @property
    def is_cloud_syncable(self) -> bool:
        return is_cloud_syncable_url(self.api_url, require_https=True)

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

    def _format_text(self, event: NotifyEvent, *, include_mentions: bool) -> Tuple[str, bool]:
        custom_text = _render_channel_custom_text(self.custom_message, event)
        base_text = (
            custom_text
            if custom_text is not None
            else _apply_drill_banner_if_needed(_format_event_plain_text(event), event)
        )
        if not include_mentions:
            return base_text, False
        effective_target_type = _infer_astrbot_target_type(self.target_type, self.target_umo)
        if effective_target_type == "private":
            return base_text, False
        effective_platform = _infer_astrbot_platform_type(self.platform_type, self.target_umo)
        prefix = _build_astrbot_plain_mention_prefix(
            effective_platform,
            mention_all=self.mention_all,
            mention_users=self.mention_users,
        )
        if prefix:
            return f"{prefix} {base_text}".strip(), True
        return base_text, False

    def _post_plain_message(
        self,
        *,
        endpoint: str,
        api_key: str,
        text: str,
        effective_bypass: bool,
    ) -> Tuple[bool, Optional[int], str]:
        payload = {
            "umo": self.target_umo,
            "unified_msg_origin": self.target_umo,
            "message": [{"type": "plain", "text": text}],
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "X-API-Key": api_key,
            "Authorization": f"Bearer {api_key}",
        }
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
                        return False, status, scrub_secrets(api_err, [api_key])
                    return True, status, f"sent:{self.target_umo}"
                snippet = scrub_secrets(
                    resp_body.decode("utf-8", errors="replace")[:240], [api_key]
                )
                last_detail = f"http_{status}: {snippet}" if snippet else f"http_{status}"
                # Never retry 4xx client errors except 429 rate limit.
                if 400 <= status < 500 and status != 429:
                    return False, status, last_detail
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

        return False, last_status, last_detail

    def send(self, event: NotifyEvent) -> ChannelResult:
        if not self._enabled:
            return ChannelResult(channel=self.name, ok=False, detail="disabled")

        raw_api_url = str(self.api_url or "").strip()
        if not raw_api_url:
            return ChannelResult(channel=self.name, ok=False, detail="missing_api_url")
        endpoint = _resolve_astrbot_messages_url(raw_api_url)
        if not endpoint:
            return ChannelResult(channel=self.name, ok=False, detail="invalid_api_url")
        api_key = self._resolve_api_key()
        if not self.target_umo:
            return ChannelResult(channel=self.name, ok=False, detail="missing_target_umo")
        if not api_key:
            return ChannelResult(channel=self.name, ok=False, detail="missing_api_key")

        extra = event.extra if isinstance(event.extra, Mapping) else {}
        effective_suppress = bool(self.suppress_mentions or extra.get("suppress_mentions", False))
        text, used_mentions = self._format_text(event, include_mentions=not effective_suppress)
        effective_bypass = self.bypass_proxy or is_loopback_url(endpoint)

        ok, status, detail = self._post_plain_message(
            endpoint=endpoint,
            api_key=api_key,
            text=text,
            effective_bypass=effective_bypass,
        )
        if ok:
            return ChannelResult(channel=self.name, ok=True, detail=detail, http_status=status)

        # Optional one-time fallback without mentions on HTTP 400 (never on 401/403 or timeout).
        if used_mentions and self.fallback_without_mention and status == 400:
            plain_text, _ = self._format_text(event, include_mentions=False)
            fb_ok, fb_status, fb_detail = self._post_plain_message(
                endpoint=endpoint,
                api_key=api_key,
                text=plain_text,
                effective_bypass=effective_bypass,
            )
            if fb_ok:
                return ChannelResult(
                    channel=self.name,
                    ok=True,
                    detail=f"sent_fallback_without_mention:{self.target_umo}",
                    http_status=fb_status,
                )
            return ChannelResult(
                channel=self.name, ok=False, detail=fb_detail, http_status=fb_status
            )

        return ChannelResult(channel=self.name, ok=False, detail=detail, http_status=status)


def _resolve_onebot_action_url(endpoint_url: str, action: str) -> Tuple[str, List[str]]:
    """Build POST <base_url>/<action>, stripping any query tokens so they never appear in URL."""
    cleaned = str(endpoint_url or "").strip()
    if not cleaned:
        return "", []
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return "", []
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return "", []
    extracted_secrets: List[str] = []
    if parsed.query:
        for key, val in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            if key.lower() in ("access_token", "token") and val:
                extracted_secrets.append(val)
    base_path = parsed.path.rstrip("/")
    action_path = f"{base_path}/{action.lstrip('/')}"
    clean_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, action_path, "", ""))
    return clean_url, extracted_secrets


def _parse_positive_int_id(value: Any) -> Optional[int]:
    """Parse a positive integer OneBot group_id/user_id (Lagrange C# uint/ulong compatibility)."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    text = str(value).strip()
    if not _DIGITS_RE.match(text):
        return None
    num = int(text)
    return num if num > 0 else None


def _normalize_onebot_uids(users: Optional[Sequence[Any]]) -> Tuple[str, ...]:
    """Normalize OneBot user IDs for at segments into deduplicated numeric strings."""
    if not users:
        return ()
    seen = set()
    result: List[str] = []
    for raw in users:
        if raw is None or isinstance(raw, bool):
            continue
        cleaned = str(raw).strip().lstrip("@").strip()
        if not _DIGITS_RE.match(cleaned):
            continue
        if int(cleaned) <= 0 or cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(cleaned)
    return tuple(result)


def _build_onebot_segments(
    body_text: str,
    *,
    include_at_all: bool,
    mention_users: Sequence[str],
) -> List[Dict[str, Any]]:
    """Build OneBot v11 message segment array with str 'qq' IDs and non-empty text segments."""
    segments: List[Dict[str, Any]] = []
    if include_at_all:
        segments.append({"type": "at", "data": {"qq": "all"}})
    for uid in mention_users:
        segments.append({"type": "at", "data": {"qq": str(uid)}})
    if body_text:
        text_val = body_text if (not segments or body_text.startswith(" ")) else f" {body_text}"
        segments.append({"type": "text", "data": {"text": text_val}})
    return segments


@dataclass(frozen=True)
class _OneBotResponse:
    ok: bool
    http_status: int
    retcode: Optional[int]
    ob_status: str
    data: Any
    wording: str
    is_auth_error: bool
    is_not_found: bool
    is_protocol_error: bool


def _parse_onebot_response(status: int, resp_body: bytes) -> _OneBotResponse:
    """Parse a OneBot v11 HTTP response across SnowLuma/NapCat/LLOneBot/Lagrange/go-cqhttp."""
    if status in (401, 403):
        snippet = resp_body.decode("utf-8", errors="replace").strip()[:240]
        return _OneBotResponse(
            ok=False,
            http_status=status,
            retcode=None,
            ob_status="",
            data=None,
            wording=snippet or f"http_{status}",
            is_auth_error=True,
            is_not_found=False,
            is_protocol_error=False,
        )
    if status == 404:
        snippet = resp_body.decode("utf-8", errors="replace").strip()[:240]
        return _OneBotResponse(
            ok=False,
            http_status=status,
            retcode=None,
            ob_status="",
            data=None,
            wording=snippet or "http_404",
            is_auth_error=False,
            is_not_found=True,
            is_protocol_error=False,
        )
    if status != 200:
        snippet = resp_body.decode("utf-8", errors="replace").strip()[:240]
        return _OneBotResponse(
            ok=False,
            http_status=status,
            retcode=None,
            ob_status="",
            data=None,
            wording=snippet or f"http_{status}",
            is_auth_error=False,
            is_not_found=False,
            is_protocol_error=False,
        )

    try:
        parsed = json.loads(resp_body.decode("utf-8", errors="replace"))
    except ValueError:
        return _OneBotResponse(
            ok=False,
            http_status=status,
            retcode=None,
            ob_status="",
            data=None,
            wording="invalid_onebot_json_response",
            is_auth_error=False,
            is_not_found=False,
            is_protocol_error=False,
        )
    if not isinstance(parsed, dict):
        return _OneBotResponse(
            ok=False,
            http_status=status,
            retcode=None,
            ob_status="",
            data=None,
            wording="invalid_onebot_json_response",
            is_auth_error=False,
            is_not_found=False,
            is_protocol_error=False,
        )

    ob_status = str(parsed.get("status", "")).strip().lower()
    raw_retcode = parsed.get("retcode")
    retcode: Optional[int] = None
    if raw_retcode is not None and not isinstance(raw_retcode, bool):
        try:
            retcode = int(raw_retcode)
        except (TypeError, ValueError):
            retcode = None
    data = parsed.get("data")
    wording = str(parsed.get("wording") or parsed.get("message") or parsed.get("msg") or "").strip()

    # Success strictly requires HTTP 200 AND status in ("ok", "async") AND retcode == 0.
    # Never require message_id > 0 (NTQQ/SnowLuma emit negative int32 message_id values).
    if ob_status in ("ok", "async") and retcode == 0:
        return _OneBotResponse(
            ok=True,
            http_status=status,
            retcode=0,
            ob_status=ob_status,
            data=data,
            wording=wording,
            is_auth_error=False,
            is_not_found=False,
            is_protocol_error=False,
        )

    if retcode in (1401, 1403):
        return _OneBotResponse(
            ok=False,
            http_status=status,
            retcode=retcode,
            ob_status=ob_status,
            data=data,
            wording=wording or f"onebot_auth_failed({retcode})",
            is_auth_error=True,
            is_not_found=False,
            is_protocol_error=False,
        )

    if retcode == 1404:
        return _OneBotResponse(
            ok=False,
            http_status=status,
            retcode=retcode,
            ob_status=ob_status,
            data=data,
            wording=wording or "onebot_action_not_found(1404)",
            is_auth_error=False,
            is_not_found=True,
            is_protocol_error=False,
        )

    return _OneBotResponse(
        ok=False,
        http_status=status,
        retcode=retcode,
        ob_status=ob_status,
        data=data,
        wording=wording or f"onebot_error(status={ob_status or 'unknown'},retcode={retcode})",
        is_auth_error=False,
        is_not_found=False,
        is_protocol_error=True,
    )


def probe_onebot_v11(
    endpoint_url: str,
    token: str = "",
    *,
    action: str = "get_login_info",
    params: Optional[Mapping[str, Any]] = None,
    timeout_seconds: float = 10.0,
    bypass_proxy: bool = True,
    proxy_url: Optional[str] = None,
    transport: Optional[HttpTransport] = None,
) -> Dict[str, Any]:
    """Call a read-only OneBot v11 probe/discovery action over POST <base_url>/<action>.

    Supports:
    - get_login_info (also returns top-level nickname, user_id, masked_user_id)
    - get_group_list
    - get_friend_list
    - get_group_member_list (requires positive int group_id)
    - get_group_at_all_remain (requires positive int group_id)

    Always sends Authorization: Bearer <token> header (never ?access_token= in URL)
    and scrubs secrets from all error details.
    """
    norm_action = str(action or "").strip().lstrip("/")
    if norm_action not in SUPPORTED_ONEBOT_PROBE_ACTIONS:
        return {
            "ok": False,
            "action": norm_action,
            "http_status": None,
            "retcode": None,
            "data": None,
            "detail": f"unsupported_onebot_probe_action: {norm_action}",
        }

    action_url, extracted_secrets = _resolve_onebot_action_url(endpoint_url, norm_action)
    cleaned_token = str(token or "").strip()
    secrets_to_scrub = [cleaned_token, *extracted_secrets]
    if not action_url:
        return {
            "ok": False,
            "action": norm_action,
            "http_status": None,
            "retcode": None,
            "data": None,
            "detail": "invalid_endpoint_url",
        }

    payload: Dict[str, Any] = dict(params) if isinstance(params, Mapping) else {}
    if norm_action == "get_group_list":
        payload.setdefault("no_cache", False)
    elif norm_action in ("get_group_member_list", "get_group_at_all_remain"):
        gid = _parse_positive_int_id(payload.get("group_id"))
        if gid is None:
            return {
                "ok": False,
                "action": norm_action,
                "http_status": None,
                "retcode": None,
                "data": None,
                "detail": "invalid_group_id",
            }
        payload["group_id"] = gid
        if norm_action == "get_group_member_list":
            payload.setdefault("no_cache", False)

    headers: Dict[str, str] = {"Content-Type": "application/json; charset=utf-8"}
    if cleaned_token:
        headers["Authorization"] = f"Bearer {cleaned_token}"
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    effective_bypass = bool(bypass_proxy) or is_loopback_url(action_url)
    http_fn = transport or default_http_transport

    try:
        status, resp_body = http_fn(
            "POST",
            action_url,
            headers,
            body,
            float(timeout_seconds),
            effective_bypass,
            proxy_url,
        )
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        return {
            "ok": False,
            "action": norm_action,
            "http_status": None,
            "retcode": None,
            "data": None,
            "detail": scrub_secrets(
                f"onebot_transport_error: {type(exc).__name__}: {exc}",
                secrets_to_scrub,
            ),
        }

    parsed = _parse_onebot_response(status, resp_body)
    if not parsed.ok:
        detail = scrub_secrets(
            f"onebot_probe_failed(http={parsed.http_status},retcode={parsed.retcode}): "
            f"{parsed.wording[:240]}",
            secrets_to_scrub,
        )
        return {
            "ok": False,
            "action": norm_action,
            "http_status": parsed.http_status,
            "retcode": parsed.retcode,
            "data": None,
            "detail": detail,
        }

    result: Dict[str, Any] = {
        "ok": True,
        "action": norm_action,
        "http_status": parsed.http_status,
        "retcode": parsed.retcode,
        "data": parsed.data,
        "detail": f"ok:{norm_action}",
    }
    if norm_action == "get_login_info" and isinstance(parsed.data, Mapping):
        uid = parsed.data.get("user_id")
        result["user_id"] = uid
        result["masked_user_id"] = mask_numeric_id(uid)
        result["nickname"] = str(parsed.data.get("nickname") or "")
    return result


class OneBotV11Channel(NotifyChannel):
    """Universal OneBot v11 HTTP notification channel.

    Compatible with SnowLuma, NapCat, LLOneBot, Lagrange.OneBot, and go-cqhttp:
    - Always POST <base_url>/<action> with JSON body and Authorization: Bearer <token>.
    - Top-level group_id/user_id are always JSON integers (Lagrange C# compatibility).
    - at segment data.qq is always JSON string ("all" or "<uid_digits>").
    - Accepts negative int32 message_id values (NTQQ/SnowLuma compatibility).
    - Deterministic two-layer @all auto-fallback (Layer 1 pre-flight + Layer 2 reactive)
      that never retries on HTTP 401/403 auth errors or transport timeouts.
    """

    def __init__(
        self,
        *,
        endpoint_url: str,
        token: str = "",
        target_type: str = "group",
        target_id: Any = "",
        mention_all: bool = False,
        mention_users: Sequence[str] = (),
        custom_message: str = "",
        fallback_without_mention: bool = True,
        suppress_mentions: bool = False,
        enabled: bool = True,
        timeout_seconds: float = 20.0,
        preflight_timeout_seconds: float = 4.0,
        bypass_proxy: bool = True,
        proxy_url: Optional[str] = None,
        events: Optional[Sequence[str]] = None,
        name: str = "onebot_v11",
        token_provider: Optional[Callable[[], Optional[str]]] = None,
        transport: Optional[HttpTransport] = None,
    ) -> None:
        self._name = name
        self._enabled = bool(enabled)
        self.endpoint_url = str(endpoint_url or "").strip()
        self._token = str(token or "").strip()
        self._token_provider = token_provider
        self.target_type = str(target_type or "group").strip().lower()
        self.target_id = target_id
        self.mention_all = bool(mention_all)
        self.mention_users: Tuple[str, ...] = _normalize_onebot_uids(mention_users)
        self.custom_message = str(custom_message or "")
        self.fallback_without_mention = bool(fallback_without_mention)
        self.suppress_mentions = bool(suppress_mentions)
        self.timeout_seconds = float(timeout_seconds)
        self.preflight_timeout_seconds = max(0.5, float(preflight_timeout_seconds))
        self.bypass_proxy = bool(bypass_proxy)
        self.proxy_url = proxy_url
        self.events: Optional[Tuple[str, ...]] = tuple(events) if events else None
        self._transport = transport or default_http_transport

    @property
    def name(self) -> str:
        return self._name

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def reachability(self) -> str:
        return classify_endpoint_reachability(self.endpoint_url)

    @property
    def is_cloud_syncable(self) -> bool:
        return is_cloud_syncable_url(self.endpoint_url, require_https=True)

    def accepts_event(self, event: NotifyEvent) -> bool:
        return _channel_accepts_event(self.events, event)

    def _resolve_token(self) -> str:
        if self._token_provider is not None:
            try:
                val = self._token_provider()
            except Exception as exc:
                logger.warning("OneBot '%s' token_provider lookup failed: %s", self._name, exc)
                val = None
            if val and str(val).strip():
                return str(val).strip()
        return self._token

    def _format_body_text(self, event: NotifyEvent) -> str:
        custom_text = _render_channel_custom_text(self.custom_message, event)
        if custom_text is not None:
            return custom_text
        return _apply_drill_banner_if_needed(_format_event_plain_text(event), event)

    def _call_action(
        self,
        action: str,
        payload: Mapping[str, Any],
        *,
        token: str,
        timeout: float,
    ) -> Tuple[Optional[_OneBotResponse], Optional[str]]:
        action_url, extracted_secrets = _resolve_onebot_action_url(self.endpoint_url, action)
        secrets_to_scrub = [token, *extracted_secrets]
        if not action_url:
            return None, "invalid_endpoint_url"

        headers: Dict[str, str] = {"Content-Type": "application/json; charset=utf-8"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        effective_bypass = self.bypass_proxy or is_loopback_url(action_url)

        try:
            status, resp_body = self._transport(
                "POST",
                action_url,
                headers,
                body,
                timeout,
                effective_bypass,
                self.proxy_url,
            )
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            http.client.HTTPException,
        ) as exc:
            err = scrub_secrets(
                f"onebot_transport_error: {type(exc).__name__}: {exc}",
                secrets_to_scrub,
            )
            return None, err

        return _parse_onebot_response(status, resp_body), None

    def _format_error(self, resp: _OneBotResponse, secrets: Sequence[str]) -> str:
        msg = (
            f"onebot_failed(http={resp.http_status},retcode={resp.retcode}): "
            f"{resp.wording[:240]}"
        )
        return scrub_secrets(msg, secrets)

    def send(self, event: NotifyEvent) -> ChannelResult:
        if not self._enabled:
            return ChannelResult(channel=self.name, ok=False, detail="disabled")
        if self.target_type not in ("group", "private"):
            return ChannelResult(channel=self.name, ok=False, detail="invalid_target_type")

        target_int = _parse_positive_int_id(self.target_id)
        if target_int is None:
            return ChannelResult(channel=self.name, ok=False, detail="invalid_target_id")

        action = "send_group_msg" if self.target_type == "group" else "send_private_msg"
        action_url, extracted_secrets = _resolve_onebot_action_url(self.endpoint_url, action)
        if not action_url:
            return ChannelResult(channel=self.name, ok=False, detail="invalid_endpoint_url")

        token = self._resolve_token()
        secrets_to_scrub = [token, *extracted_secrets]
        body_text = self._format_body_text(event)

        # Private messages never carry @all or @user segments.
        if self.target_type == "private":
            segments = _build_onebot_segments(body_text, include_at_all=False, mention_users=())
            payload: Dict[str, Any] = {
                "user_id": target_int,
                "message": segments,
                "auto_escape": False,
            }
            resp, transport_err = self._call_action(
                "send_private_msg",
                payload,
                token=token,
                timeout=self.timeout_seconds,
            )
            if transport_err is not None or resp is None:
                return ChannelResult(
                    channel=self.name, ok=False, detail=transport_err or "transport_error"
                )
            if resp.ok:
                return ChannelResult(
                    channel=self.name,
                    ok=True,
                    detail=f"sent_private:{target_int}",
                    http_status=resp.http_status,
                )
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=self._format_error(resp, secrets_to_scrub),
                http_status=resp.http_status,
            )

        # Group message path with two-layer deterministic @all auto-fallback.
        extra = event.extra if isinstance(event.extra, Mapping) else {}
        effective_suppress = bool(self.suppress_mentions or extra.get("suppress_mentions", False))
        want_at_all = bool(self.mention_all) and not effective_suppress
        want_users: Tuple[str, ...] = () if effective_suppress else self.mention_users

        use_at_all = want_at_all
        preflight_fallback = False

        # Layer 1 (Pre-flight, 4s timeout): check get_group_at_all_remain before sending @all.
        if want_at_all and self.fallback_without_mention:
            pf_timeout = min(self.preflight_timeout_seconds, self.timeout_seconds)
            pf_resp, pf_err = self._call_action(
                "get_group_at_all_remain",
                {"group_id": target_int},
                token=token,
                timeout=pf_timeout,
            )
            if pf_err is None and pf_resp is not None:
                if pf_resp.is_auth_error:
                    # Never retry or proceed after an explicit 401/403/1401/1403 auth failure.
                    return ChannelResult(
                        channel=self.name,
                        ok=False,
                        detail=self._format_error(pf_resp, secrets_to_scrub),
                        http_status=pf_resp.http_status,
                    )
                if pf_resp.ok and isinstance(pf_resp.data, Mapping):
                    can_at_all = pf_resp.data.get("can_at_all")
                    rem_group = pf_resp.data.get("remain_at_all_count_for_group")
                    rem_uin = pf_resp.data.get("remain_at_all_count_for_uin")
                    group_exhausted = (
                        isinstance(rem_group, (int, float))
                        and not isinstance(rem_group, bool)
                        and rem_group <= 0
                    )
                    uin_exhausted = (
                        isinstance(rem_uin, (int, float))
                        and not isinstance(rem_uin, bool)
                        and rem_uin <= 0
                    )
                    if can_at_all is False or group_exhausted or uin_exhausted:
                        use_at_all = False
                        preflight_fallback = True
                # Ignore 404/1404/other non-auth errors and proceed cleanly to Layer 2.

        def _send_group(
            inc_at_all: bool,
            users: Sequence[str],
        ) -> Tuple[Optional[_OneBotResponse], Optional[str]]:
            segs = _build_onebot_segments(
                body_text,
                include_at_all=inc_at_all,
                mention_users=users,
            )
            if not segs:
                fallback_text = _apply_drill_banner_if_needed(
                    _format_event_plain_text(event), event
                )
                segs = _build_onebot_segments(
                    fallback_text,
                    include_at_all=False,
                    mention_users=(),
                )
            req_payload: Dict[str, Any] = {
                "group_id": target_int,
                "message": segs,
                "auto_escape": False,
            }
            return self._call_action(
                "send_group_msg",
                req_payload,
                token=token,
                timeout=self.timeout_seconds,
            )

        # Layer 2: Primary send + reactive fallback on explicit non-auth, non-404 protocol error.
        first_resp, first_err = _send_group(use_at_all, want_users)
        if first_err is not None or first_resp is None:
            # NEVER retry on network timeout / URLError / transport error!
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=first_err or "onebot_transport_error",
            )
        if first_resp.ok:
            detail = (
                f"sent_group:{target_int}:fallback:preflight_at_all_unavailable"
                if preflight_fallback
                else f"sent_group:{target_int}"
            )
            return ChannelResult(
                channel=self.name,
                ok=True,
                detail=detail,
                http_status=first_resp.http_status,
            )

        # Never retry auth errors, 404/1404, non-200 HTTP, or when fallback is disabled.
        if (
            not self.fallback_without_mention
            or first_resp.is_auth_error
            or first_resp.is_not_found
            or not first_resp.is_protocol_error
        ):
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=self._format_error(first_resp, secrets_to_scrub),
                http_status=first_resp.http_status,
            )

        orig_retcode = first_resp.retcode

        # Reactive step A: strip at(all), keep specific @uid mentions (or text-only if none).
        if use_at_all:
            fb1_resp, fb1_err = _send_group(False, want_users)
            if fb1_err is not None or fb1_resp is None:
                return ChannelResult(
                    channel=self.name,
                    ok=False,
                    detail=fb1_err or "onebot_transport_error",
                )
            if fb1_resp.ok:
                return ChannelResult(
                    channel=self.name,
                    ok=True,
                    detail=f"sent_fallback_no_at_all(orig_retcode={orig_retcode})",
                    http_status=fb1_resp.http_status,
                )
            if (
                not want_users
                or fb1_resp.is_auth_error
                or fb1_resp.is_not_found
                or not fb1_resp.is_protocol_error
            ):
                return ChannelResult(
                    channel=self.name,
                    ok=False,
                    detail=self._format_error(fb1_resp, secrets_to_scrub),
                    http_status=fb1_resp.http_status,
                )
            # Reactive step B: @uid still failed with protocol error -> final text-only retry.
            fb2_resp, fb2_err = _send_group(False, ())
            if fb2_err is not None or fb2_resp is None:
                return ChannelResult(
                    channel=self.name,
                    ok=False,
                    detail=fb2_err or "onebot_transport_error",
                )
            if fb2_resp.ok:
                return ChannelResult(
                    channel=self.name,
                    ok=True,
                    detail=f"sent_fallback_text_only(orig_retcode={orig_retcode})",
                    http_status=fb2_resp.http_status,
                )
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=self._format_error(fb2_resp, secrets_to_scrub),
                http_status=fb2_resp.http_status,
            )

        # No at(all) was sent (either mention_all=False or preflight skipped it), but @uid failed.
        if want_users:
            fb_text_resp, fb_text_err = _send_group(False, ())
            if fb_text_err is not None or fb_text_resp is None:
                return ChannelResult(
                    channel=self.name,
                    ok=False,
                    detail=fb_text_err or "onebot_transport_error",
                )
            if fb_text_resp.ok:
                suffix = (
                    f"fallback:preflight_at_all_unavailable,orig_retcode={orig_retcode}"
                    if preflight_fallback
                    else f"orig_retcode={orig_retcode}"
                )
                return ChannelResult(
                    channel=self.name,
                    ok=True,
                    detail=f"sent_fallback_text_only({suffix})",
                    http_status=fb_text_resp.http_status,
                )
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=self._format_error(fb_text_resp, secrets_to_scrub),
                http_status=fb_text_resp.http_status,
            )

        return ChannelResult(
            channel=self.name,
            ok=False,
            detail=self._format_error(first_resp, secrets_to_scrub),
            http_status=first_resp.http_status,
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

    @property
    def is_cloud_syncable(self) -> bool:
        return False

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

    @property
    def is_cloud_syncable(self) -> bool:
        host = self.smtp_host.strip()
        if not host:
            return False
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return classify_endpoint_reachability(f"https://{host}") == "public_https"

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
        mention_all: bool = False,
        mention_users: Sequence[str] = (),
        custom_message: str = "",
        fallback_without_mention: bool = True,
        suppress_mentions: bool = False,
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
        self.mention_all = bool(mention_all)
        self.mention_users: Tuple[str, ...] = _normalize_str_list(mention_users)
        self.custom_message = str(custom_message or "")
        self.fallback_without_mention = bool(fallback_without_mention)
        self.suppress_mentions = bool(suppress_mentions)
        self._transport = transport or default_http_transport
        self._clock = clock_fn

    @property
    def name(self) -> str:
        return self._name

    @property
    def enabled(self) -> bool:
        return self._enabled

    def _effective_endpoint_url(self) -> str:
        url = self._resolve_url()
        secret = self._resolve_secret()
        if url.startswith(("http://", "https://")):
            return url
        if self.provider == "pushplus" and (secret or url):
            return "https://www.pushplus.plus/send"
        if self.provider == "telegram" and (url or secret):
            return f"https://api.telegram.org/bot{url or secret}/sendMessage"
        if self.provider == "serverchan" and (url or secret):
            return f"https://sctapi.ftqq.com/{url or secret}.send"
        return url

    @property
    def reachability(self) -> str:
        return classify_endpoint_reachability(self._effective_endpoint_url())

    @property
    def is_cloud_syncable(self) -> bool:
        return is_cloud_syncable_url(self._effective_endpoint_url(), require_https=True)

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

    def _build_mention_options(
        self,
        event: NotifyEvent,
        *,
        suppress_override: Optional[bool] = None,
    ) -> _WebhookMentionOptions:
        extra = event.extra if isinstance(event.extra, Mapping) else {}
        if suppress_override is not None:
            suppressed = bool(suppress_override)
        else:
            suppressed = bool(self.suppress_mentions or extra.get("suppress_mentions", False))
        custom_text = _render_channel_custom_text(self.custom_message, event)
        if suppressed:
            return _WebhookMentionOptions(
                mention_all=False,
                mention_users=(),
                custom_text=custom_text,
            )
        return _WebhookMentionOptions(
            mention_all=self.mention_all,
            mention_users=self.mention_users,
            custom_text=custom_text,
        )

    def _mentions_active_for_fallback(self, opts: _WebhookMentionOptions) -> bool:
        if self.provider in ("feishu", "dingtalk", "wecom"):
            return bool(opts.mention_all or opts.mention_users)
        if self.provider == "discord":
            u_ids, r_ids = _parse_discord_mentions(opts.mention_users)
            return bool(opts.mention_all or u_ids or r_ids)
        if self.provider == "telegram":
            n_ids, unames = _parse_telegram_mentions(opts.mention_users)
            return bool(n_ids or unames)
        return False

    def format_request(
        self,
        event: NotifyEvent,
        *,
        suppress_mentions: Optional[bool] = None,
    ) -> FormattedWebhookRequest:
        """Build the provider-specific URL, headers, and serialized request body."""
        formatter = WEBHOOK_FORMATTERS[self.provider]
        mention_opts = self._build_mention_options(event, suppress_override=suppress_mentions)
        return formatter(
            event,
            self._resolve_url(),
            self._resolve_secret(),
            self.chat_id,
            self.group,
            self._clock(),
            mention_opts,
        )

    def _dispatch_prepared(
        self,
        prepared: FormattedWebhookRequest,
        secrets_to_scrub: Sequence[str],
    ) -> Tuple[bool, Optional[int], str, bool]:
        """Send one prepared webhook request.

        Returns (ok, http_status, detail, can_fallback_retry).
        Transport exceptions and HTTP 401/403 auth errors ALWAYS set can_fallback_retry=False.
        """
        effective_bypass = self.bypass_proxy or is_loopback_url(prepared.url)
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
            return False, None, detail, False

        if not (200 <= status < 300):
            snippet = scrub_secrets(
                resp_body.decode("utf-8", errors="replace")[:240],
                secrets_to_scrub,
            )
            detail = f"http_{status}: {snippet}" if snippet else f"http_{status}"
            # Never fallback-retry on auth errors (401/403); allow on 400 for telegram/discord.
            can_retry = status == 400 and self.provider in ("telegram", "discord")
            return False, status, detail, can_retry

        api_error = _check_provider_api_error(self.provider, resp_body)
        if api_error:
            can_retry = self.provider in ("feishu", "dingtalk", "wecom", "telegram")
            return False, status, scrub_secrets(api_error, secrets_to_scrub), can_retry

        return True, status, f"sent:{self.provider}", False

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

        mention_opts = self._build_mention_options(event)
        prepared = WEBHOOK_FORMATTERS[self.provider](
            event,
            url,
            secret,
            self.chat_id,
            self.group,
            self._clock(),
            mention_opts,
        )
        if not prepared.url.startswith(("http://", "https://")):
            return ChannelResult(channel=self.name, ok=False, detail="invalid_webhook_url")

        secrets_to_scrub = [secret, url, prepared.url]
        ok, status, detail, can_retry = self._dispatch_prepared(prepared, secrets_to_scrub)
        if ok:
            return ChannelResult(channel=self.name, ok=True, detail=detail, http_status=status)

        if (
            can_retry
            and self.fallback_without_mention
            and self._mentions_active_for_fallback(mention_opts)
        ):
            fallback_opts = _WebhookMentionOptions(
                mention_all=False,
                mention_users=(),
                custom_text=mention_opts.custom_text,
            )
            fallback_req = WEBHOOK_FORMATTERS[self.provider](
                event,
                url,
                secret,
                self.chat_id,
                self.group,
                self._clock(),
                fallback_opts,
            )
            fb_secrets = [secret, url, fallback_req.url]
            fb_ok, fb_status, fb_detail, _ = self._dispatch_prepared(fallback_req, fb_secrets)
            if fb_ok:
                return ChannelResult(
                    channel=self.name,
                    ok=True,
                    detail=f"sent:{self.provider}:fallback_without_mention",
                    http_status=fb_status,
                )
            return ChannelResult(
                channel=self.name,
                ok=False,
                detail=fb_detail,
                http_status=fb_status,
            )

        return ChannelResult(
            channel=self.name,
            ok=False,
            detail=detail,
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
        mention_all=bool(_get_field(item, "mention_all", False)),
        mention_users=list(_get_field(item, "mention_users", ()) or ()),
        custom_message=str(_get_field(item, "custom_message", "") or ""),
        fallback_without_mention=bool(_get_field(item, "fallback_without_mention", True)),
        suppress_mentions=bool(_get_field(item, "suppress_mentions", False)),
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
        default_astrbot_api_url = ""
        default_astrbot_raw_key = ""
        default_astrbot_key_provider: Optional[Callable[[], Optional[str]]] = None
        if im_cfg is not None:
            key_secret = str(_get_field(im_cfg, "openapi_key_secret", "") or "").strip()
            key_file = str(_get_field(im_cfg, "openapi_key_file", "") or "").strip()
            raw_key = str(_get_field(im_cfg, "api_key", "") or "").strip()
            default_astrbot_api_url = str(_get_field(im_cfg, "api_url", "") or "").strip()
            default_astrbot_raw_key = raw_key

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

            default_astrbot_key_provider = _im_key_provider

            channels.append(
                AstrBotOpenApiChannel(
                    api_url=default_astrbot_api_url,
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

        # 5. Post-Release IM Targets (OneBot v11 & AstrBot OpenAPI)
        for idx, im_target in enumerate(_get_field(notif, "post_release_im_targets", ()) or ()):
            engine = (
                str(_get_field(im_target, "engine", "astrbot_openapi") or "astrbot_openapi")
                .strip()
                .lower()
            )
            item_id = str(_get_field(im_target, "id", "") or "").strip()
            label = str(_get_field(im_target, "label", "") or "").strip()
            ch_name = label or (f"im:{item_id}" if item_id else f"im:{engine}:{idx + 1}")
            target_type = str(_get_field(im_target, "target_type", "group") or "group").strip()
            target_id = _get_field(im_target, "target_id", "")
            endpoint_url = str(_get_field(im_target, "endpoint_url", "") or "").strip()
            token_secret_key = str(_get_field(im_target, "token_secret_key", "") or "").strip()
            raw_token = str(_get_field(im_target, "token", "") or "").strip()
            mention_all = bool(_get_field(im_target, "mention_all", False))
            mention_users = list(_get_field(im_target, "mention_users", ()) or ())
            custom_message = str(_get_field(im_target, "custom_message", "") or "")
            fallback_without_mention = bool(_get_field(im_target, "fallback_without_mention", True))
            suppress_mentions = bool(_get_field(im_target, "suppress_mentions", False))
            enabled = bool(_get_field(im_target, "enabled", True))
            timeout_seconds = float(_get_field(im_target, "timeout_seconds", 20.0))
            bypass_proxy = bool(_get_field(im_target, "bypass_proxy", True))
            platform_type = str(_get_field(im_target, "platform_type", "") or "").strip()

            if engine == "onebot_v11":

                def _onebot_token_provider(
                    _k: str = token_secret_key,
                ) -> Optional[str]:
                    if secret_store is not None and _k:
                        return secret_store.get(_k)
                    return None

                post_release.append(
                    OneBotV11Channel(
                        endpoint_url=endpoint_url,
                        token=raw_token,
                        target_type=target_type,
                        target_id=target_id,
                        mention_all=mention_all,
                        mention_users=mention_users,
                        custom_message=custom_message,
                        fallback_without_mention=fallback_without_mention,
                        suppress_mentions=suppress_mentions,
                        enabled=enabled,
                        timeout_seconds=timeout_seconds,
                        bypass_proxy=bypass_proxy,
                        proxy_url=proxy_url,
                        name=ch_name,
                        token_provider=(
                            _onebot_token_provider
                            if (secret_store is not None and token_secret_key)
                            else None
                        ),
                        transport=transport,
                    )
                )
            elif engine == "astrbot_openapi":
                effective_api_url = endpoint_url or default_astrbot_api_url

                def _pr_astrbot_key_provider(
                    _k: str = token_secret_key,
                    _fallback: Optional[Callable[[], Optional[str]]] = default_astrbot_key_provider,
                ) -> Optional[str]:
                    if secret_store is not None and _k:
                        found = secret_store.get(_k)
                        if found:
                            return found
                    if _fallback is not None:
                        return _fallback()
                    return None

                effective_raw_key = raw_token or (
                    "" if token_secret_key else default_astrbot_raw_key
                )
                post_release.append(
                    AstrBotOpenApiChannel(
                        api_url=effective_api_url,
                        api_key=effective_raw_key,
                        target_umo=str(target_id or "").strip(),
                        target_type=target_type,
                        platform_type=platform_type,
                        mention_all=mention_all,
                        mention_users=mention_users,
                        custom_message=custom_message,
                        fallback_without_mention=fallback_without_mention,
                        suppress_mentions=suppress_mentions,
                        enabled=enabled,
                        timeout_seconds=timeout_seconds,
                        bypass_proxy=bypass_proxy,
                        proxy_url=proxy_url,
                        name=ch_name,
                        api_key_provider=_pr_astrbot_key_provider,
                        transport=transport,
                    )
                )
            else:
                logger.warning(
                    "Ignoring unknown post_release_im_targets[%d] engine '%s'.",
                    idx,
                    engine,
                )

        # 6. Post-Release Contacts & Emails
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
    "DEFAULT_DRILL_BANNER",
    "DesktopNotifyChannel",
    "FormattedWebhookRequest",
    "HttpTransport",
    "NotificationHub",
    "OneBotV11Channel",
    "POST_RELEASE_TEMPLATE_VARS",
    "SUPPORTED_ONEBOT_PROBE_ACTIONS",
    "SUPPORTED_WEBHOOK_PROVIDERS",
    "SmtpEmailChannel",
    "UniversalWebhookChannel",
    "WEBHOOK_FORMATTERS",
    "WEBHOOK_MENTION_CAPABILITIES",
    "build_http_opener",
    "build_template_variables",
    "classify_endpoint_reachability",
    "compute_dingtalk_sign",
    "compute_feishu_sign",
    "default_http_transport",
    "is_cloud_syncable_url",
    "is_loopback_url",
    "mask_numeric_id",
    "probe_onebot_v11",
    "render_post_release_template",
    "scrub_secrets",
]
