"""Cross-platform Web Console HTTP backend for astrbot-deadman.

Pure-stdlib ``ThreadingHTTPServer`` implementing the full locked REST + SSE API
contract shared with ``web/ui/*``, including:
- Host-header allowlist (anti-DNS-rebinding) & strict CSP / security headers
- One-time launch tokens -> ``HttpOnly; SameSite=Strict`` session cookies + CSRF
- Optional headless token login mode (``headless_auth_enabled=True``)
- Rate-limited Bearer-authenticated ``POST /api/webhooks/keepalive``
- Background ``JobManager`` with Server-Sent Events (SSE) log streaming
- Pure-API private repo bootstrap, SealedBox secret syncing, 10-provider webhook test
- Self-contained zero-mutation Demo Mode (``demo_mode=True``)
"""

from __future__ import annotations

import argparse
import copy
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.parse
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import (
    Any,
    Callable,
    Collection,
    Deque,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from astrbot_deadman import APP_NAME, __version__
from astrbot_deadman.adapters.astrbot.discovery import (
    discover_astrbot,
    discover_group_recent_members,
)
from astrbot_deadman.adapters.astrbot.umo import is_private_whitelisted, mask_private_id
from astrbot_deadman.adapters.folder import FolderAdapter
from astrbot_deadman.core.config import (
    CLOUD_CHECK_INTERVALS,
    IM_TARGET_ENGINES,
    IM_TARGET_TYPES,
    ConfigValidationError,
    DeadmanConfig,
    PostReleaseImTargetConfig,
    load_config,
    save_config,
)
from astrbot_deadman.core.controller import DeadmanController
from astrbot_deadman.core.github_sync import (
    SECRET_CLOUD_NOTIFY,
    SECRET_POST_RELEASE,
    SECRET_RELEASE_TOKEN,
    GitHubSyncClient,
    clear_pat_no_secrets_scope_cache,
    detect_system_proxy,
    is_loopback_host,
    resolve_github_proxy,
    validate_repo_slug,
)
from astrbot_deadman.core.interfaces import (
    PopupProvider,
    SchedulerProvider,
    SecretStore,
)
from astrbot_deadman.core.logging_utils import (
    DEFAULT_LOG_LOGGER,
    attach_file_logging,
    detach_file_logging,
)
from astrbot_deadman.core.models import (
    AuditGateResult,
    AuditReport,
    ChannelResult,
    CloudState,
    DiscoveredGroup,
    DiscoveredPlugin,
    DiscoveredPrivateChat,
    DiscoverySummary,
    HeartbeatState,
    NotifyEvent,
    RemoteRepoSnapshot,
    format_utc_datetime,
    parse_utc_datetime,
    utc_now,
)
from astrbot_deadman.core.notifier import (
    DEFAULT_DRILL_BANNER,
    SUPPORTED_ONEBOT_PROBE_ACTIONS,
    SUPPORTED_WEBHOOK_PROVIDERS,
    AstrBotOpenApiChannel,
    OneBotV11Channel,
    UniversalWebhookChannel,
    classify_endpoint_reachability,
    is_cloud_syncable_url,
    mask_numeric_id,
    probe_onebot_v11,
)
from astrbot_deadman.core.notifier import scrub_secrets as scrub_notifier_secrets
from astrbot_deadman.core.runtime import bundle_asset_path, is_frozen, runtime_base_dir
from astrbot_deadman.core.scheduler import create_scheduler_provider
from astrbot_deadman.core.secret_store import create_default_secret_store, scrub_secret
from astrbot_deadman.crypto.aead import assess_passphrase_strength
from astrbot_deadman.templates.workflow_renderer import render_deadman_workflow

logger = logging.getLogger(__name__)

UI_DIR = bundle_asset_path("web", "ui")
SESSION_COOKIE_NAME = "deadman_session"
SESSION_TTL_SECONDS = 12 * 3600
SESSION_MAX_LIFETIME_SECONDS = 24 * 3600
MAX_ACTIVE_SESSIONS = 256
ONE_TIME_TOKEN_TTL_SECONDS = 300
MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024
REMOTE_CACHE_TTL_SECONDS = 30.0
TASKS_CACHE_TTL_SECONDS = 60.0
DISCOVER_CACHE_TTL_SECONDS = 15.0
DISCOVER_CACHE_MAX_ENTRIES = 32
REQUEST_SOCKET_TIMEOUT_SECONDS = 30.0
DEMO_SSE_STEP_DELAY_SECONDS = 0.32
CONSOLE_SERVER_META_FILENAME = "console_server.json"
WEBHOOK_URL_MASK_TOKEN = "••••"
WEBHOOK_URL_SECRET_PREFIX = "webhook_url_"
IM_TOKEN_SECRET_PREFIX = "im_token_"
CLOUD_SECRET_MAX_BYTES = 48 * 1024
_WEBHOOK_COMPUTED_KEYS = frozenset({"url_masked", "has_url", "has_secret"})
_IM_TARGET_COMPUTED_KEYS = frozenset(
    {"has_token", "endpoint_masked", "reachability", "is_cloud_syncable", "token"}
)
_DEFAULT_RESERVED_IM_SECRET_KEYS = frozenset(
    {
        "github_pat",
        "smtp_password",
        "archive_passphrase",
        "console_auth_token",
        "webhook_keepalive_token",
        "astrbot_openapi_key",
    }
)
_SECRET_KEY_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_WEBHOOK_SLUG_RE = re.compile(r"[^a-z0-9]+")


class CloudSecretBundleTooLargeError(ValueError):
    """Raised when a serialized GitHub Actions secret JSON exceeds the 48 KiB limit."""

    def __init__(self, size_bytes: int, limit_bytes: int = CLOUD_SECRET_MAX_BYTES) -> None:
        self.size_bytes = int(size_bytes)
        self.limit_bytes = int(limit_bytes)
        self.error_code = "cloud_secret_too_large"
        super().__init__(
            f"Serialized cloud secret JSON ({self.size_bytes} bytes) exceeds "
            f"the GitHub Actions secret limit of {self.limit_bytes} bytes (48 KiB)."
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": False,
            "error": self.error_code,
            "detail": str(self),
            "size_bytes": self.size_bytes,
            "limit_bytes": self.limit_bytes,
        }

ARM_CONFIRM_PHRASES = frozenset({"确认启用", "confirm arm"})
UNLOCK_CONFIRM_PHRASES = frozenset({"确认解除锁定", "unlock", "unlock-post-trigger"})

STATIC_ASSET_TYPES: Mapping[str, str] = {
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "i18n.js": "application/javascript; charset=utf-8",
    "favicon.svg": "image/svg+xml",
    "favicon.ico": "image/x-icon",
    "manifest.json": "application/json; charset=utf-8",
}

STATIC_EXTENSION_TYPES: Mapping[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".ico": "image/x-icon",
    ".png": "image/png",
}

STATIC_ALLOWED_SUBDIRS: frozenset[str] = frozenset({"css", "js"})

_CONFIG_REPLACE_PATHS: frozenset[Tuple[str, ...]] = frozenset(
    {
        ("archive", "astrbot", "plugin_policies"),
        ("archive", "astrbot", "whitelist_groups"),
        ("archive", "astrbot", "private_whitelist"),
    }
)


def get_bundle_ui_dir() -> Path:
    """Resolve the bundled ``web/ui`` asset root for source and frozen PyInstaller builds."""
    return bundle_asset_path("web", "ui") if is_frozen() else UI_DIR


def _parse_bool_flag(raw: Optional[str]) -> bool:
    """Parse common truthy query/form flags (``1``, ``true``, ``yes``)."""
    return (raw or "").strip().lower() in ("1", "true", "yes")


def _clamp_timeout_seconds(
    raw_value: Any,
    *,
    default: float = 20.0,
    minimum: float = 1.0,
    maximum: float = 60.0,
) -> float:
    """Safely parse and clamp HTTP timeout_seconds into ``[minimum, maximum]``."""
    if raw_value is None or isinstance(raw_value, bool) or raw_value == "":
        return float(default)
    try:
        parsed = float(raw_value)
    except (TypeError, ValueError):
        return float(default)
    if not math.isfinite(parsed):
        return float(default)
    return max(float(minimum), min(float(maximum), parsed))


def _decode_and_check_static_path(raw_path: str) -> Tuple[Optional[Tuple[str, ...]], int, str]:
    """Validate and normalize a static asset URL path under ``UI_DIR``.

    Returns ``(segments, 200, "")`` when valid, or ``(None, status, error_code)``
    where traversal / hidden-segment / drive-escape attempts fail closed with 403
    and normal missing/disallowed routes fail cleanly with 404.
    """
    decoded_stages: List[str] = [raw_path]
    cur = raw_path
    for _ in range(3):
        nxt = urllib.parse.unquote(cur)
        decoded_stages.append(nxt)
        if nxt == cur:
            break
        cur = nxt

    for stage in decoded_stages:
        if ".." in stage or "\\" in stage or "\x00" in stage:
            return None, 403, "path_traversal_blocked"

    unquoted = decoded_stages[1]
    if not unquoted.startswith("/"):
        return None, 403, "path_traversal_blocked"

    rel = unquoted.lstrip("/")
    if not rel or rel.endswith("/"):
        return None, 404, "not_found"

    segments = rel.split("/")
    if any(seg == "" for seg in segments):
        return None, 404, "not_found"

    for seg in segments:
        if seg in (".", ".."):
            return None, 403, "path_traversal_blocked"
        if seg.startswith("."):
            return None, 403, "forbidden_static_path"
        if ":" in seg or any(ord(ch) < 32 for ch in seg):
            return None, 403, "path_traversal_blocked"

    if len(segments) > 1 and segments[0] not in STATIC_ALLOWED_SUBDIRS:
        return None, 404, "not_found"

    ext = Path(segments[-1]).suffix.lower()
    if ext not in STATIC_EXTENSION_TYPES:
        return None, 404, "not_found"

    return tuple(segments), 200, ""

COMPUTED_CONFIG_KEYS = frozenset(
    {
        "has_github_pat",
        "has_smtp_password",
        "has_archive_passphrase",
        "has_webhook_keepalive_token",
        "has_astrbot_openapi_key",
        "has_console_auth_token",
        "detected_system_proxy",
        "effective_proxy",
        "has_secrets",
        "sync_cloud",
        "secrets",
        "smtp_password",
        "webhook_keepalive_token",
        "astrbot_openapi_key",
        "console_auth_token",
    }
)

CSP_HEADER_VALUE = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

FALLBACK_INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>AstrBot Deadman Console</title>
</head>
<body>
  <main id="app">
    <h1>AstrBot Deadman Console</h1>
    <p>Web Console backend is running. UI assets are loaded from <code>web/ui/</code>.</p>
  </main>
</body>
</html>
"""

DEFAULT_MESSAGE_ZH = (
    "# 致亲友与社区成员\n\n"
    "如果你看到这封公开留言，说明我已长时间未能回应生存确认。\n"
    "本仓库的 Releases 中附带了经过隐私脱敏与 7 项零泄露核验的延续归档，"
    "以及详细的 `RESTORE-GUIDE.md` 恢复指南。\n\n"
    "感谢一路相伴，愿大家珍重。\n"
)

DEFAULT_MESSAGE_EN = (
    "# Message to Friends and Community\n\n"
    "If you are reading this public message, I have been unable to confirm activity "
    "within the configured window.\n"
    "The repository Releases contain a privacy-sanitized, zero-leak audited continuity "
    "archive along with `RESTORE-GUIDE.md`.\n\n"
    "Thank you for everything, and take care.\n"
)

DEFAULT_REPO_GITIGNORE = (
    "# Local runtime & secret files (never commit)\n"
    ".env\n"
    ".env.*\n"
    "*.dpapi\n"
    "*.sec\n"
    "*.key\n"
    "*.pem\n"
    "state/local_state.json\n"
    "state/console_server.json\n"
    "state/secrets/\n"
    "output/\n"
    "__pycache__/\n"
)


# ---------------------------------------------------------------------------
# Security & Rate-Limiting Helpers
# ---------------------------------------------------------------------------


def _parse_host_header(raw_host: str) -> Tuple[str, Optional[int]]:
    """Parse and validate an HTTP Host header into ``(canonical_host, optional_port)``.

    Rejects malformed IPv6 brackets (including trailing garbage like
    ``[::1]evil.com``), non-numeric or out-of-range ports, and illegal characters.
    """
    text = (raw_host or "").strip().lower()
    if not text or any(ch.isspace() or ord(ch) < 32 or ch in "/\\@?" for ch in text):
        return "", None

    port: Optional[int] = None
    if text.startswith("["):
        end = text.find("]")
        if end <= 1:
            return "", None
        host = text[1:end]
        rest = text[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                return "", None
            port_str = rest[1:]
            if not port_str.isdigit():
                return "", None
            port = int(port_str)
            if not (1 <= port <= 65535):
                return "", None
        try:
            host = str(ipaddress.IPv6Address(host))
        except ValueError:
            return "", None
        return host, port

    if "[" in text or "]" in text:
        return "", None

    colon_count = text.count(":")
    if colon_count == 1:
        host_part, port_str = text.split(":", 1)
        if not host_part or not port_str.isdigit():
            return "", None
        port = int(port_str)
        if not (1 <= port <= 65535):
            return "", None
        host = host_part
    elif colon_count > 1:
        try:
            host = str(ipaddress.IPv6Address(text))
        except ValueError:
            return "", None
    else:
        host = text

    return host.rstrip("."), port


def _normalize_host_header(raw_host: str) -> str:
    """Extract canonical lowercased hostname (without port or trailing dot) from Host header."""
    host, _port = _parse_host_header(raw_host)
    return host


def _mask_webhook_url(raw_url: str) -> str:
    """Return a host-only masked preview ``<scheme>://<host>/••••`` for a webhook URL."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return ""
    if WEBHOOK_URL_MASK_TOKEN in cleaned:
        return cleaned
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return WEBHOOK_URL_MASK_TOKEN
    scheme = (parsed.scheme or "").lower()
    hostname = parsed.hostname
    if scheme in ("http", "https") and hostname:
        host_display = f"[{hostname}]" if ":" in hostname else hostname
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port is not None:
            host_display = f"{host_display}:{port}"
        return f"{scheme}://{host_display}/{WEBHOOK_URL_MASK_TOKEN}"
    return WEBHOOK_URL_MASK_TOKEN


def _is_masked_webhook_url(raw_url: str) -> bool:
    """Return True if a submitted webhook URL is a masked placeholder rather than a raw URL."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return False
    return WEBHOOK_URL_MASK_TOKEN in cleaned or cleaned == "..." or cleaned.endswith("/...")


def _is_valid_secret_key(key: str) -> bool:
    return bool(key) and ".." not in key and bool(_SECRET_KEY_SAFE_RE.match(key))


def _make_webhook_url_secret_key(section_tag: str, provider: str, name: str) -> str:
    raw_slug = f"{provider}_{name}".lower()
    slug = _WEBHOOK_SLUG_RE.sub("_", raw_slug).strip("_")[:32] or "hook"
    return f"{WEBHOOK_URL_SECRET_PREFIX}{section_tag}_{slug}_{secrets.token_hex(6)}"


def _collect_existing_webhook_url_keys(cfg: DeadmanConfig) -> set[str]:
    keys: set[str] = set()
    for target in (*cfg.notifications.webhooks, *cfg.notifications.post_release_contacts):
        key = (target.url_secret_key or "").strip()
        if key:
            keys.add(key)
    return keys


def _reserved_non_webhook_secret_keys_for_cfg(cfg: DeadmanConfig) -> frozenset[str]:
    """Return all non-webhook secret keys (core secrets + IM token keys) blocked for webhooks."""
    keys: set[str] = set(_DEFAULT_RESERVED_IM_SECRET_KEYS)
    for k in (
        cfg.github.token_secret_key,
        cfg.notifications.email.password_secret_key,
        cfg.archive.encryption_passphrase_key,
        cfg.activity.webhook_keepalive_token_key,
        cfg.notifications.astrbot_im.openapi_key_secret,
        cfg.web.auth_token_secret_key,
    ):
        cleaned = (k or "").strip()
        if cleaned:
            keys.add(cleaned)
    for im_target in cfg.notifications.post_release_im_targets:
        cleaned = (im_target.token_secret_key or "").strip()
        if cleaned:
            keys.add(cleaned)
    return frozenset(keys)


def _is_valid_webhook_secret_key(key: str, reserved_keys: Collection[str]) -> bool:
    """Return True iff key is safe for webhook ``secret_key`` (blocks core, IM & URL namespaces)."""
    cleaned = (key or "").strip()
    if not cleaned:
        return False
    if not _is_valid_secret_key(cleaned):
        return False
    if cleaned in reserved_keys or cleaned in _DEFAULT_RESERVED_IM_SECRET_KEYS:
        return False
    if cleaned.startswith(IM_TOKEN_SECRET_PREFIX):
        return False
    if cleaned.startswith(WEBHOOK_URL_SECRET_PREFIX):
        return False
    return True


def _is_valid_webhook_url_secret_key(
    key: str,
    reserved_keys: Collection[str],
    existing_url_keys: Collection[str] = (),
) -> bool:
    """Return True iff key is safe for webhook ``url_secret_key``."""
    cleaned = (key or "").strip()
    if not cleaned:
        return False
    if not _is_valid_secret_key(cleaned):
        return False
    if cleaned in reserved_keys or cleaned in _DEFAULT_RESERVED_IM_SECRET_KEYS:
        return False
    if cleaned.startswith(IM_TOKEN_SECRET_PREFIX):
        return False
    if cleaned.startswith(WEBHOOK_URL_SECRET_PREFIX):
        return True
    return cleaned in existing_url_keys


def _resolve_webhook_effective_url(
    provider: str,
    resolved_url: str,
    resolved_secret: str,
) -> str:
    """Resolve effective outbound URL for a webhook target (matches UniversalWebhookChannel)."""
    url = (resolved_url or "").strip()
    secret = (resolved_secret or "").strip()
    prov = (provider or "generic").strip().lower()
    if url.startswith(("http://", "https://")) or "://" in url:
        return url
    if prov == "pushplus" and (secret or url):
        return "https://www.pushplus.plus/send"
    if prov == "telegram" and (url or secret):
        return f"https://api.telegram.org/bot{url or secret}/sendMessage"
    if prov == "serverchan" and (url or secret):
        return f"https://sctapi.ftqq.com/{url or secret}.send"
    return url


def _serialize_webhook_targets(
    raw_items: Sequence[Mapping[str, Any]],
    lookup_secret: Callable[[str], Optional[str]],
    *,
    reserved_keys: Collection[str] = (),
) -> List[Dict[str, Any]]:
    """Return API-safe webhook dicts: raw URL is never returned, only host-masked preview."""
    result: List[Dict[str, Any]] = []
    for item in raw_items:
        entry = dict(item)
        raw_url = str(entry.get("url") or "").strip()
        url_secret_key = str(entry.get("url_secret_key") or "").strip()
        effective_url = raw_url
        if not effective_url and url_secret_key:
            if _is_valid_webhook_url_secret_key(
                url_secret_key, reserved_keys, (url_secret_key,)
            ):
                effective_url = (lookup_secret(url_secret_key) or "").strip()
            else:
                entry["url_secret_key"] = ""
        entry["url"] = ""
        entry["url_masked"] = _mask_webhook_url(effective_url) if effective_url else ""
        entry["has_url"] = bool(effective_url)
        entry["mention_all"] = bool(entry.get("mention_all", False))
        raw_users = entry.get("mention_users")
        entry["mention_users"] = list(raw_users) if isinstance(raw_users, (list, tuple)) else []
        entry["custom_message"] = str(entry.get("custom_message") or "")
        entry["fallback_without_mention"] = bool(entry.get("fallback_without_mention", True))
        result.append(entry)
    return result


def _strip_access_token_from_url(raw_url: str) -> Tuple[str, str]:
    """Strip any ``?access_token=...`` or ``?token=...`` query param from an endpoint URL."""
    cleaned = str(raw_url or "").strip()
    if not cleaned:
        return "", ""
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return cleaned, ""
    if not parsed.query:
        return cleaned, ""
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    kept: List[Tuple[str, str]] = []
    extracted = ""
    found_param = False
    for key, val in pairs:
        if key.lower() in ("access_token", "token"):
            found_param = True
            if val.strip() and not extracted:
                extracted = val.strip()
        else:
            kept.append((key, val))
    if not found_param:
        return cleaned, ""
    new_query = urllib.parse.urlencode(kept)
    stripped_url = urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment)
    )
    return stripped_url, extracted


def _is_masked_secret_token(raw_token: str) -> bool:
    """Return True if a submitted token is a masked UI placeholder rather than a raw token."""
    cleaned = (raw_token or "").strip()
    if not cleaned:
        return False
    if WEBHOOK_URL_MASK_TOKEN in cleaned or cleaned == "...":
        return True
    return len(cleaned) >= 4 and set(cleaned) <= {"*", "•"}


def _mask_endpoint_url(raw_url: str) -> str:
    """Return a clean scheme://host[:port][/••••] preview with zero query/userinfo secrets."""
    cleaned, _qtok = _strip_access_token_from_url(raw_url)
    if not cleaned:
        return ""
    if WEBHOOK_URL_MASK_TOKEN in cleaned:
        return cleaned
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return WEBHOOK_URL_MASK_TOKEN
    scheme = (parsed.scheme or "").lower()
    hostname = parsed.hostname
    if scheme in ("http", "https") and hostname:
        host_display = f"[{hostname}]" if ":" in hostname else hostname
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port is not None:
            host_display = f"{host_display}:{port}"
        path_clean = (parsed.path or "").strip()
        if path_clean and path_clean != "/":
            return f"{scheme}://{host_display}/{WEBHOOK_URL_MASK_TOKEN}"
        return f"{scheme}://{host_display}"
    return WEBHOOK_URL_MASK_TOKEN


def _make_im_token_secret_key(engine: str, label_or_id: str) -> str:
    raw_slug = f"{engine}_{label_or_id}".lower()
    slug = _WEBHOOK_SLUG_RE.sub("_", raw_slug).strip("_")[:32] or "im"
    return f"{IM_TOKEN_SECRET_PREFIX}pr_{slug}_{secrets.token_hex(6)}"


def _collect_existing_im_token_keys(cfg: DeadmanConfig) -> set[str]:
    keys: set[str] = set()
    for target in cfg.notifications.post_release_im_targets:
        key = (target.token_secret_key or "").strip()
        if key:
            keys.add(key)
    return keys


def _reserved_non_im_secret_keys_for_cfg(cfg: DeadmanConfig) -> frozenset[str]:
    keys: set[str] = set(_DEFAULT_RESERVED_IM_SECRET_KEYS)
    for k in (
        cfg.github.token_secret_key,
        cfg.notifications.email.password_secret_key,
        cfg.archive.encryption_passphrase_key,
        cfg.activity.webhook_keepalive_token_key,
        cfg.notifications.astrbot_im.openapi_key_secret,
        cfg.web.auth_token_secret_key,
    ):
        cleaned = (k or "").strip()
        if cleaned:
            keys.add(cleaned)
    for wh in (*cfg.notifications.webhooks, *cfg.notifications.post_release_contacts):
        for k in (wh.url_secret_key, wh.secret_key):
            cleaned = (k or "").strip()
            if cleaned:
                keys.add(cleaned)
    return frozenset(keys)


def _is_valid_im_token_secret_key(key: str, reserved_keys: Collection[str]) -> bool:
    """Return True iff key is a safe, non-reserved ``im_token_*`` secret store key."""
    cleaned = (key or "").strip()
    if not cleaned:
        return False
    if not _is_valid_secret_key(cleaned):
        return False
    if cleaned in reserved_keys:
        return False
    if cleaned.startswith(WEBHOOK_URL_SECRET_PREFIX):
        return False
    return cleaned.startswith(IM_TOKEN_SECRET_PREFIX)


def _resolve_astrbot_openapi_key(
    cfg: DeadmanConfig,
    secret_store: SecretStore,
) -> str:
    """Resolve the configured AstrBot OpenAPI key from SecretStore or optional key file."""
    im_cfg = cfg.notifications.astrbot_im
    key_secret = (im_cfg.openapi_key_secret or "").strip()
    if key_secret:
        found = (secret_store.get(key_secret) or "").strip()
        if found:
            return found
    key_file = (im_cfg.openapi_key_file or "").strip()
    if key_file:
        try:
            key_path = cfg.resolve_path(key_file)
            if key_path.is_file():
                return key_path.read_text(encoding="utf-8-sig").strip()
        except OSError:
            pass
    return ""


def _serialize_im_targets(
    raw_items: Sequence[Mapping[str, Any]],
    lookup_secret: Callable[[str], Optional[str]],
    *,
    default_astrbot_api_url: str = "",
    default_astrbot_has_key: bool = False,
    reserved_keys: Collection[str] = (),
) -> List[Dict[str, Any]]:
    """Return API-safe IM target dicts: ZERO raw tokens or ?access_token= ever returned."""
    default_clean_api_url, _ = _strip_access_token_from_url(default_astrbot_api_url)
    result: List[Dict[str, Any]] = []
    for item in raw_items:
        entry = dict(item)
        entry.pop("token", None)
        engine = str(entry.get("engine") or "astrbot_openapi").strip().lower()
        raw_ep = str(entry.get("endpoint_url") or "").strip()
        clean_ep, legacy_qtok = _strip_access_token_from_url(raw_ep)
        entry["endpoint_url"] = clean_ep

        effective_ep = clean_ep
        if not effective_ep and engine == "astrbot_openapi":
            effective_ep = default_clean_api_url

        token_secret_key = str(entry.get("token_secret_key") or "").strip()
        stored_token = ""
        if token_secret_key and _is_valid_im_token_secret_key(token_secret_key, reserved_keys):
            stored_token = (lookup_secret(token_secret_key) or "").strip()
        elif token_secret_key and not _is_valid_im_token_secret_key(
            token_secret_key, reserved_keys
        ):
            entry["token_secret_key"] = ""
            token_secret_key = ""

        has_token = bool(stored_token or legacy_qtok)
        if not has_token and engine == "astrbot_openapi" and not token_secret_key:
            has_token = bool(default_astrbot_has_key)

        reachability = classify_endpoint_reachability(effective_ep)
        entry["has_token"] = has_token
        entry["endpoint_masked"] = _mask_endpoint_url(effective_ep) if effective_ep else ""
        entry["reachability"] = reachability
        entry["is_cloud_syncable"] = is_cloud_syncable_url(effective_ep, require_https=True)
        result.append(entry)
    return result


def _prepare_im_targets_for_save(
    merged_dict: Dict[str, Any],
    existing_cfg: DeadmanConfig,
    reserved_keys: Collection[str],
    *,
    raw_secrets_in: Optional[Mapping[str, str]] = None,
) -> Tuple[Dict[str, str], set[str]]:
    """Sanitize ``notifications.post_release_im_targets`` in-place and isolate tokens.

    - Strips any ``?access_token=...`` from ``endpoint_url`` and treats it as submitted token.
    - Rejects reserved non-IM secret keys (raises ``ConfigValidationError``).
    - Moves non-empty, non-masked tokens into ``secret_writes`` under ``im_token_pr_*`` keys
      (or existing valid ``im_token_*`` keys), stripping raw ``token`` before config persistence.
    """
    notif = merged_dict.get("notifications")
    if not isinstance(notif, dict):
        return {}, _collect_existing_im_token_keys(existing_cfg)

    raw_list = notif.get("post_release_im_targets")
    if not isinstance(raw_list, list):
        return {}, _collect_existing_im_token_keys(existing_cfg)

    secret_writes: Dict[str, str] = {}
    used_keys: set[str] = set()
    cleaned_list: List[Any] = []
    pending_secrets = raw_secrets_in or {}

    for idx, item in enumerate(raw_list):
        if not isinstance(item, Mapping):
            cleaned_list.append(item)
            continue

        raw_ep = str(item.get("endpoint_url") or "").strip()
        clean_ep, query_token = _strip_access_token_from_url(raw_ep)
        submitted_inline_token = str(item.get("token") or "").strip()
        submitted_key = str(item.get("token_secret_key") or "").strip()

        if submitted_key and not _is_valid_im_token_secret_key(submitted_key, reserved_keys):
            raise ConfigValidationError(
                f"notifications.post_release_im_targets[{idx}].token_secret_key "
                f"rejects reserved or invalid secret key {submitted_key!r}; "
                f"must be empty or start with '{IM_TOKEN_SECRET_PREFIX}'."
            )

        entry = {k: v for k, v in item.items() if k not in _IM_TARGET_COMPUTED_KEYS}
        entry["endpoint_url"] = clean_ep
        engine = str(entry.get("engine") or "astrbot_openapi").strip().lower() or "astrbot_openapi"
        label_or_id = str(
            entry.get("label") or entry.get("target_id") or entry.get("id") or engine
        ).strip()

        effective_token = ""
        if submitted_inline_token and not _is_masked_secret_token(submitted_inline_token):
            effective_token = submitted_inline_token
        elif query_token and not _is_masked_secret_token(query_token):
            effective_token = query_token
        elif submitted_key and submitted_key in pending_secrets:
            cand = str(pending_secrets.get(submitted_key) or "").strip()
            if cand and not _is_masked_secret_token(cand):
                effective_token = cand

        if effective_token:
            key = submitted_key if (submitted_key and submitted_key not in used_keys) else ""
            if not key:
                key = _make_im_token_secret_key(engine, label_or_id)
            secret_writes[key] = effective_token
            entry["token_secret_key"] = key
            used_keys.add(key)
        elif submitted_key:
            entry["token_secret_key"] = submitted_key
            used_keys.add(submitted_key)
        else:
            # Migrate any legacy ?access_token= embedded in existing config.json
            legacy_qtok = ""
            if idx < len(existing_cfg.notifications.post_release_im_targets):
                cand_existing = existing_cfg.notifications.post_release_im_targets[idx]
                _, extracted = _strip_access_token_from_url(cand_existing.endpoint_url)
                if extracted:
                    legacy_qtok = extracted
            if legacy_qtok:
                key = _make_im_token_secret_key(engine, label_or_id)
                secret_writes[key] = legacy_qtok
                entry["token_secret_key"] = key
                used_keys.add(key)
            else:
                entry["token_secret_key"] = ""

        cleaned_list.append(entry)

    notif["post_release_im_targets"] = cleaned_list
    return secret_writes, used_keys


def _compute_cloud_post_release_summary(
    cfg: DeadmanConfig,
    lookup_secret: Callable[[str], Optional[str]],
) -> Dict[str, int]:
    """Compute live counts of cloud-syncable vs local-only post-release targets."""
    cloud_syncable = 0
    local_only = 0
    reserved_wh_keys = _reserved_non_webhook_secret_keys_for_cfg(cfg)
    configured_url_keys = _collect_existing_webhook_url_keys(cfg)

    for target in cfg.notifications.post_release_contacts:
        if not target.enabled:
            continue
        resolved_url = target.url.strip()
        ukey = target.url_secret_key.strip()
        if (
            not resolved_url
            and ukey
            and _is_valid_webhook_url_secret_key(ukey, reserved_wh_keys, configured_url_keys)
        ):
            resolved_url = (lookup_secret(ukey) or "").strip()
        resolved_secret = ""
        skey = target.secret_key.strip()
        if skey and _is_valid_webhook_secret_key(skey, reserved_wh_keys):
            resolved_secret = (lookup_secret(skey) or "").strip()
        if not resolved_url and not resolved_secret:
            continue
        effective_url = _resolve_webhook_effective_url(
            target.provider, resolved_url, resolved_secret
        )
        if is_cloud_syncable_url(effective_url, require_https=True):
            cloud_syncable += 1
        else:
            local_only += 1

    email_cfg = cfg.notifications.email
    pr_emails = [addr.strip() for addr in cfg.notifications.post_release_emails if addr.strip()]
    if pr_emails and email_cfg.smtp_host.strip():
        cloud_syncable += len(pr_emails)

    default_ab_url, _ = _strip_access_token_from_url(cfg.notifications.astrbot_im.api_url)
    for im_target in cfg.notifications.post_release_im_targets:
        if not im_target.enabled:
            continue
        clean_ep, _ = _strip_access_token_from_url(im_target.endpoint_url)
        if not clean_ep and im_target.engine == "astrbot_openapi":
            clean_ep = default_ab_url
        if is_cloud_syncable_url(clean_ep, require_https=True):
            cloud_syncable += 1
        else:
            local_only += 1

    return {
        "cloud_syncable": cloud_syncable,
        "local_only": local_only,
    }


def _prepare_webhook_targets_for_save(
    merged_dict: Dict[str, Any],
    existing_cfg: DeadmanConfig,
    reserved_keys: Collection[str],
) -> Tuple[Dict[str, str], set[str]]:
    """Sanitize webhook lists in-place, moving raw URLs into secret_store updates.

    Raises ``ConfigValidationError`` if ``secret_key`` or ``url_secret_key`` attempts to
    reference reserved core secrets or cross-namespace ``im_token_*`` / ``webhook_url_*`` keys.
    Returns ``(secret_writes, active_url_secret_keys)``. Callers must apply
    ``secret_writes`` only after ``DeadmanConfig.validate()`` succeeds.
    """
    notif = merged_dict.get("notifications")
    if not isinstance(notif, dict):
        return {}, _collect_existing_webhook_url_keys(existing_cfg)

    existing_keys = _collect_existing_webhook_url_keys(existing_cfg)
    secret_writes: Dict[str, str] = {}
    used_keys: set[str] = set()

    sections = (
        ("webhooks", "wh", existing_cfg.notifications.webhooks),
        ("post_release_contacts", "pr", existing_cfg.notifications.post_release_contacts),
    )
    for field_name, section_tag, existing_targets in sections:
        raw_list = notif.get(field_name)
        if not isinstance(raw_list, list):
            continue
        cleaned_list: List[Any] = []
        for idx, item in enumerate(raw_list):
            if not isinstance(item, Mapping):
                cleaned_list.append(item)
                continue
            entry = {k: v for k, v in item.items() if k not in _WEBHOOK_COMPUTED_KEYS}
            submitted_url = str(entry.get("url") or "").strip()
            submitted_key = str(entry.get("url_secret_key") or "").strip()
            submitted_secret_key = str(entry.get("secret_key") or "").strip()
            provider = str(entry.get("provider") or "generic").strip().lower() or "generic"
            name = str(entry.get("name") or provider).strip()

            if submitted_secret_key and not _is_valid_webhook_secret_key(
                submitted_secret_key, reserved_keys
            ):
                raise ConfigValidationError(
                    f"notifications.{field_name}[{idx}].secret_key rejects reserved "
                    f"or cross-namespace secret key {submitted_secret_key!r}."
                )
            entry["secret_key"] = submitted_secret_key

            if submitted_key and (
                not _is_valid_secret_key(submitted_key)
                or submitted_key in reserved_keys
                or submitted_key in _DEFAULT_RESERVED_IM_SECRET_KEYS
                or submitted_key.startswith(IM_TOKEN_SECRET_PREFIX)
            ):
                raise ConfigValidationError(
                    f"notifications.{field_name}[{idx}].url_secret_key rejects reserved "
                    f"or cross-namespace secret key {submitted_key!r}."
                )

            if submitted_key and (
                submitted_key not in existing_keys
                and not submitted_key.startswith(WEBHOOK_URL_SECRET_PREFIX)
            ):
                submitted_key = ""

            if submitted_url and not _is_masked_webhook_url(submitted_url):
                key = submitted_key if (submitted_key and submitted_key not in used_keys) else ""
                if not key:
                    key = _make_webhook_url_secret_key(section_tag, provider, name)
                secret_writes[key] = submitted_url
                entry["url_secret_key"] = key
                entry["url"] = ""
                used_keys.add(key)
            else:
                if submitted_key:
                    entry["url_secret_key"] = submitted_key
                    entry["url"] = ""
                    used_keys.add(submitted_key)
                else:
                    # Migrate legacy plaintext URL from existing config if user didn't re-enter it.
                    legacy_url = ""
                    if idx < len(existing_targets):
                        cand = existing_targets[idx]
                        if (cand.url or "").strip() and (
                            cand.provider == provider or cand.name == name
                        ):
                            legacy_url = cand.url.strip()
                    if not legacy_url:
                        for cand in existing_targets:
                            if (
                                (cand.url or "").strip()
                                and cand.provider == provider
                                and cand.name == name
                            ):
                                legacy_url = cand.url.strip()
                                break
                    if legacy_url:
                        key = _make_webhook_url_secret_key(section_tag, provider, name)
                        secret_writes[key] = legacy_url
                        entry["url_secret_key"] = key
                        entry["url"] = ""
                        used_keys.add(key)
                    else:
                        entry["url_secret_key"] = ""
                        entry["url"] = ""
            cleaned_list.append(entry)
        notif[field_name] = cleaned_list

    return secret_writes, used_keys


def build_allowed_hosts(cfg: DeadmanConfig, bind_host: Optional[str] = None) -> frozenset[str]:
    """Build the normalized Host-header allowlist for anti-DNS-rebinding checks."""
    allowed = {"127.0.0.1", "localhost", "::1"}
    for item in cfg.web.allowed_hosts:
        cleaned = str(item or "").strip()
        if cleaned == "*":
            allowed.add("*")
            continue
        norm = _normalize_host_header(cleaned)
        if norm:
            allowed.add(norm)
    effective_bind = (bind_host or cfg.web.bind_host or "").strip()
    if effective_bind and effective_bind not in ("0.0.0.0", "::", ""):
        norm_bind = _normalize_host_header(effective_bind)
        if norm_bind:
            allowed.add(norm_bind)
    return frozenset(allowed)


def is_host_allowed(raw_host: str, allowed_hosts: frozenset[str]) -> bool:
    """Return True if raw Host header matches the configured allowlist."""
    if not raw_host:
        return False
    norm = _normalize_host_header(raw_host)
    if not norm:
        return False
    if "*" in allowed_hosts:
        return True
    return norm in allowed_hosts


def _write_json_owner_only(path: Path, payload: Mapping[str, Any]) -> None:
    """Atomically write a JSON file with 0o600 permissions on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    raw = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        fd = os.open(
            str(tmp),
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        if os.name != "nt":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, path)
        if os.name != "nt":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    finally:
        if tmp.exists():
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-key sliding-window rate limiter with periodic pruning."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        *,
        prune_interval_seconds: Optional[float] = None,
        max_buckets: int = 4096,
    ) -> None:
        self._max_requests = max(1, int(max_requests))
        self._window = max(1.0, float(window_seconds))
        self._prune_interval = (
            max(1.0, float(prune_interval_seconds))
            if prune_interval_seconds is not None
            else max(self._window, 60.0)
        )
        self._max_buckets = max(16, int(max_buckets))
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = {}
        self._last_prune: Optional[float] = None

    def _prune_expired_locked(self, cutoff: float, now: float) -> None:
        stale_keys: List[str] = []
        for k, dq in self._buckets.items():
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                stale_keys.append(k)
        for k in stale_keys:
            self._buckets.pop(k, None)
        self._last_prune = now

    def allow(self, key: str, now: Optional[float] = None) -> bool:
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self._window
        with self._lock:
            if self._last_prune is None:
                self._last_prune = ts
            elif (
                (ts - self._last_prune) >= self._prune_interval
                or ts < self._last_prune
                or len(self._buckets) > self._max_buckets
            ):
                self._prune_expired_locked(cutoff, ts)
                if len(self._buckets) > self._max_buckets:
                    overflow = len(self._buckets) - self._max_buckets
                    # Evict by most-recent activity inside each bucket, NOT by
                    # dict insertion order: a long-lived but still-active key
                    # inserted early would otherwise lose its rate-limit state
                    # (fresh budget) on every overflow eviction.
                    ranked = sorted(
                        self._buckets.items(),
                        key=lambda kv: max(kv[1]) if kv[1] else 0.0,
                    )
                    for stale_key, _ in ranked[:overflow]:
                        self._buckets.pop(stale_key, None)

            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                return False
            bucket.append(ts)
            return True


@dataclass
class SessionRecord:
    """Active authenticated browser session with bound CSRF token."""

    session_id: str
    csrf_token: str
    created_at: float
    expires_at: float
    absolute_expires_at: float = 0.0

    def __post_init__(self) -> None:
        if self.absolute_expires_at <= 0.0:
            self.absolute_expires_at = self.created_at + SESSION_MAX_LIFETIME_SECONDS


class SessionManager:
    """Thread-safe manager for one-time launch tokens and bounded LRU session cookies."""

    def __init__(
        self,
        *,
        session_ttl_seconds: float = SESSION_TTL_SECONDS,
        max_lifetime_seconds: float = SESSION_MAX_LIFETIME_SECONDS,
        token_ttl_seconds: float = ONE_TIME_TOKEN_TTL_SECONDS,
        max_sessions: int = MAX_ACTIVE_SESSIONS,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self._session_ttl = float(session_ttl_seconds)
        self._max_lifetime = float(max_lifetime_seconds)
        self._token_ttl = float(token_ttl_seconds)
        self._max_sessions = max(1, int(max_sessions))
        self._clock: Callable[[], float] = clock or time.monotonic
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, SessionRecord] = OrderedDict()
        self._one_time_tokens: Dict[str, float] = {}

    def _prune_locked(self, now: float) -> None:
        expired_sids = [
            sid
            for sid, rec in self._sessions.items()
            if rec.expires_at <= now or rec.absolute_expires_at <= now
        ]
        for sid in expired_sids:
            self._sessions.pop(sid, None)
        expired_toks = [tok for tok, exp in self._one_time_tokens.items() if exp <= now]
        for tok in expired_toks:
            self._one_time_tokens.pop(tok, None)

    def mint_one_time_token(self) -> str:
        now = self._clock()
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._prune_locked(now)
            self._one_time_tokens[token] = now + self._token_ttl
            while len(self._one_time_tokens) > self._max_sessions:
                oldest_tok = next(iter(self._one_time_tokens))
                self._one_time_tokens.pop(oldest_tok, None)
        return token

    def consume_one_time_token(self, token: str) -> Optional[SessionRecord]:
        """Atomically consume a one-time token and issue a fresh session."""
        cleaned = (token or "").strip()
        if not cleaned:
            return None
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            exp = self._one_time_tokens.pop(cleaned, None)
            if exp is None or exp <= now:
                return None
            return self._create_session_locked(now)

    def _create_session_locked(self, now: float) -> SessionRecord:
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        abs_exp = now + self._max_lifetime
        rec = SessionRecord(
            session_id=sid,
            csrf_token=csrf,
            created_at=now,
            expires_at=min(now + self._session_ttl, abs_exp),
            absolute_expires_at=abs_exp,
        )
        self._sessions[sid] = rec
        self._sessions.move_to_end(sid)
        while len(self._sessions) > self._max_sessions:
            self._sessions.popitem(last=False)
        return rec

    def create_session(self) -> SessionRecord:
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            return self._create_session_locked(now)

    def get_session(self, session_id: Optional[str]) -> Optional[SessionRecord]:
        if not session_id:
            return None
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            rec = self._sessions.get(session_id)
            if rec is None:
                return None
            rec.expires_at = min(now + self._session_ttl, rec.absolute_expires_at)
            self._sessions.move_to_end(session_id)
            return rec

    def revoke_session(self, session_id: Optional[str]) -> bool:
        """Immediately revoke a single session by ID."""
        if not session_id:
            return False
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def revoke_all(self) -> int:
        """Immediately revoke all active sessions (e.g. after auth token rotation)."""
        with self._lock:
            count = len(self._sessions)
            self._sessions.clear()
            return count

    def validate_csrf(self, session: Optional[SessionRecord], header_token: Optional[str]) -> bool:
        if session is None or not header_token:
            return False
        return hmac.compare_digest(session.csrf_token, header_token.strip())


# ---------------------------------------------------------------------------
# Background Job Manager & SSE Streaming
# ---------------------------------------------------------------------------


@dataclass
class BackgroundJob:
    """State and event log of one asynchronous background task (e.g. backup-sync)."""

    job_id: str
    kind: str
    status: str = "running"
    created_at_utc: str = ""
    finished_at_utc: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    events: List[Dict[str, Any]] = field(default_factory=list)
    condition: threading.Condition = field(default_factory=threading.Condition, repr=False)

    def append_event(self, event_type: str, data: Mapping[str, Any]) -> int:
        with self.condition:
            seq = len(self.events) + 1
            entry = {
                "seq": seq,
                "event": event_type,
                "timestamp_utc": format_utc_datetime(utc_now()),
                "data": dict(data),
            }
            self.events.append(entry)
            self.condition.notify_all()
            return seq

    def finish(
        self,
        *,
        ok: bool,
        result: Optional[Dict[str, Any]] = None,
        error: Optional[str] = None,
    ) -> None:
        with self.condition:
            self.status = "succeeded" if ok else "failed"
            self.finished_at_utc = format_utc_datetime(utc_now())
            self.result = result
            self.error = error
            seq = len(self.events) + 1
            self.events.append(
                {
                    "seq": seq,
                    "event": "done",
                    "timestamp_utc": self.finished_at_utc,
                    "data": {
                        "ok": ok,
                        "status": self.status,
                        "result": result,
                        "error": error,
                    },
                }
            )
            self.condition.notify_all()

    def summary(self) -> Dict[str, Any]:
        with self.condition:
            return {
                "job_id": self.job_id,
                "kind": self.kind,
                "status": self.status,
                "created_at_utc": self.created_at_utc,
                "finished_at_utc": self.finished_at_utc,
                "event_count": len(self.events),
                "result": self.result,
                "error": self.error,
            }


class JobManager:
    """Thread-safe background job runner supporting live SSE log streaming."""

    def __init__(self, max_history: int = 20) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, BackgroundJob] = {}
        self._order: Deque[str] = deque()
        self._max_history = max(5, int(max_history))

    def get_job(self, job_id: str) -> Optional[BackgroundJob]:
        with self._lock:
            return self._jobs.get(job_id)

    def active_job_summary(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            for jid in reversed(self._order):
                job = self._jobs.get(jid)
                if job is not None and job.status == "running":
                    return job.summary()
        return None

    def start_job(
        self,
        kind: str,
        worker: Callable[[BackgroundJob], Dict[str, Any]],
        *,
        allow_concurrent_same_kind: bool = False,
        start_message: Optional[str] = None,
    ) -> Tuple[Optional[BackgroundJob], Optional[Dict[str, Any]]]:
        """Start a background job; returns (job, None) or (None, active_job_summary)."""
        with self._lock:
            if not allow_concurrent_same_kind:
                for existing in self._jobs.values():
                    if existing.kind == kind and existing.status == "running":
                        return None, existing.summary()

            job_id = f"{kind}-{secrets.token_hex(6)}"
            job = BackgroundJob(
                job_id=job_id,
                kind=kind,
                status="running",
                created_at_utc=format_utc_datetime(utc_now()) or "",
            )
            self._jobs[job_id] = job
            self._order.append(job_id)
            while len(self._order) > self._max_history:
                old_id = self._order.popleft()
                old_job = self._jobs.get(old_id)
                if old_job is not None and old_job.status != "running":
                    self._jobs.pop(old_id, None)

        initial_msg = start_message if start_message is not None else f"Started job '{kind}'."

        def _runner() -> None:
            job.append_event("log", {"stage": "start", "message": initial_msg})
            try:
                res = worker(job)
                ok = bool(res.get("ok", True)) if isinstance(res, Mapping) else True
                err = None if ok else str(res.get("detail") or res.get("reason") or "Job failed")
                job.finish(ok=ok, result=dict(res) if isinstance(res, Mapping) else None, error=err)
            except Exception as exc:
                logger.exception("Background job '%s' failed with exception", job.job_id)
                job.append_event(
                    "log", {"stage": "error", "message": f"{type(exc).__name__}: {exc}"}
                )
                job.finish(ok=False, result=None, error=f"{type(exc).__name__}: {exc}")

        thread = threading.Thread(
            target=_runner,
            name=f"deadman-job-{job_id}",
            daemon=True,
        )
        thread.start()
        return job, None


# ---------------------------------------------------------------------------
# Discovery, Repo Content & Cloud Secret Payload Helpers
# ---------------------------------------------------------------------------


def _looks_like_astrbot_data_dir(path: Path) -> bool:
    if not path.is_dir():
        return False
    markers = ("cmd_config.json", "data_v4.db", "plugins", "config", "plugin_data")
    return any((path / marker).exists() for marker in markers)


def auto_detect_astrbot_candidates(cfg: DeadmanConfig) -> List[str]:
    """Safely detect candidate AstrBot data directories across Win/macOS/Linux/Docker."""
    candidates: List[Path] = []
    seen: set[str] = set()

    def _add(p: Optional[Union[str, Path]]) -> None:
        if not p:
            return
        try:
            resolved = Path(p).expanduser().resolve()
        except OSError:
            return
        key = str(resolved).lower() if os.name == "nt" else str(resolved)
        if key not in seen:
            seen.add(key)
            candidates.append(resolved)

    if cfg.archive.astrbot.data_dir.strip():
        _add(cfg.resolve_path(cfg.archive.astrbot.data_dir))

    env_dir = os.environ.get("ASTRBOT_DATA_DIR", "").strip()
    if env_dir:
        _add(env_dir)

    base_dir = runtime_base_dir()
    cwd = Path.cwd()
    home = Path.home()
    probes: List[Path] = [
        base_dir / "data",
        base_dir / "AstrBot" / "data",
        cwd / "data",
        cwd / "AstrBot" / "data",
        home / "AstrBot" / "data",
        home / "astrbot" / "data",
        home / ".astrbot" / "data",
    ]
    if os.name != "nt":
        probes.extend(
            [
                Path("/AstrBot/data"),
                Path("/app/data"),
                Path("/data"),
                Path("/opt/astrbot/data"),
                Path("/srv/astrbot/data"),
            ]
        )
    else:
        for env_key in ("LOCALAPPDATA", "APPDATA", "ProgramData"):
            base = os.environ.get(env_key, "").strip()
            if base:
                probes.append(Path(base) / "AstrBot" / "data")

    for probe in probes:
        if _looks_like_astrbot_data_dir(probe):
            _add(probe)

    return [str(p) for p in candidates if p.is_dir()]


def discover_source(
    cfg: DeadmanConfig,
    *,
    adapter_id: Optional[str] = None,
    path_override: Optional[str] = None,
    include_private_chats: bool = False,
) -> Tuple[List[str], DiscoverySummary]:
    """Run read-only source discovery for 'astrbot' or 'folder' adapters."""
    chosen_adapter = (adapter_id or cfg.archive.adapter or "astrbot").strip().lower()
    if chosen_adapter not in ("astrbot", "folder"):
        raise ValueError(
            f"Unsupported adapter: {chosen_adapter!r} (expected 'astrbot' or 'folder')"
        )

    tmp_cfg = DeadmanConfig.from_dict(cfg.to_dict(), base_dir=cfg.base_dir)
    tmp_cfg.archive.adapter = chosen_adapter

    if chosen_adapter == "astrbot":
        candidates = auto_detect_astrbot_candidates(cfg)
        target_raw = (path_override or "").strip() or cfg.archive.astrbot.data_dir.strip()
        if not target_raw and candidates:
            target_raw = candidates[0]
        if target_raw:
            resolved_target = str(cfg.resolve_path(target_raw))
            if resolved_target not in candidates and Path(resolved_target).is_dir():
                candidates.insert(0, resolved_target)
            tmp_cfg.archive.astrbot.data_dir = resolved_target
            summary = discover_astrbot(
                tmp_cfg,
                include_private_chats=include_private_chats,
            )
            return candidates, summary

        return candidates, DiscoverySummary(
            adapter_id="astrbot",
            source_dir="",
            detected_version="unknown",
            warnings=[
                "No AstrBot data directory detected automatically. "
                "Enter the path to your AstrBot data/ directory manually."
            ],
            raw_metadata={
                "structured_warnings": [{"code": "data_dir_missing", "params": {"path": ""}}]
            },
        )

    # Generic folder adapter
    candidates = []
    if cfg.archive.folder.source_dir.strip():
        resolved_cfg_dir = cfg.resolve_path(cfg.archive.folder.source_dir)
        if resolved_cfg_dir.is_dir():
            candidates.append(str(resolved_cfg_dir))

    target_raw = (path_override or "").strip() or cfg.archive.folder.source_dir.strip()
    if target_raw:
        resolved_target = str(cfg.resolve_path(target_raw))
        if resolved_target not in candidates and Path(resolved_target).is_dir():
            candidates.insert(0, resolved_target)
        tmp_cfg.archive.folder.source_dir = resolved_target
        summary = FolderAdapter().discover(tmp_cfg)
        return candidates, summary

    return candidates, DiscoverySummary(
        adapter_id="folder",
        source_dir="",
        warnings=["Specify a folder source directory to inspect."],
    )


def render_vault_readme(cfg: DeadmanConfig, message_text: str, lang: Optional[str] = None) -> str:
    """Render a clean continuity repository README.md embedding MESSAGE.md."""
    use_lang = (lang or cfg.profile.language or "zh").strip().lower()
    brand = cfg.profile.brand_name.strip() or "AstrBot Deadman"
    bot = cfg.profile.bot_name.strip() or "Companion"
    msg_clean = (message_text or "").strip()

    if use_lang.startswith("en"):
        return (
            f"# {brand} — Continuity Vault\n\n"
            f"This repository stores the sanitized continuity archive and release instructions "
            f"for **{bot}**.\n\n"
            "## Quick Links\n\n"
            "- **Owner Message**: [`MESSAGE.md`](./MESSAGE.md)\n"
            "- **Latest Backup Archive & Restore Guide**: Check the **Releases** tab "
            "(`latest-backup` tag) for `RESTORE-GUIDE.md`, `SHA256SUMS.txt`, "
            "and `audit-report.json`.\n\n"
            "---\n\n"
            f"{msg_clean or DEFAULT_MESSAGE_EN.strip()}\n"
        )

    return (
        f"# {brand} — 延续归档仓库\n\n"
        f"本仓库用于保存 **{bot}** 的脱敏延续归档与恢复指引。\n\n"
        "## 快速指引\n\n"
        "- **主人留言**：查看 [`MESSAGE.md`](./MESSAGE.md)\n"
        "- **最新备份与恢复教程**：前往本仓库 **Releases** 页面（`latest-backup` 标签），"
        "下载归档包、`RESTORE-GUIDE.md`、`SHA256SUMS.txt` 与 `audit-report.json`。\n\n"
        "---\n\n"
        f"{msg_clean or DEFAULT_MESSAGE_ZH.strip()}\n"
    )


def build_cloud_notify_bundle(
    cfg: DeadmanConfig,
    secret_store: SecretStore,
    *,
    post_release: bool = False,
) -> Dict[str, Any]:
    """Build JSON payload for DEADMAN_CLOUD_NOTIFY_JSON or DEADMAN_POST_RELEASE_JSON.

    Enforces strict cloud reachability filtering (``is_cloud_syncable_url(..., require_https=True)``
    for webhooks and ``post_release_im_targets``), blocks cross-namespace/reserved secret keys,
    and validates that the serialized JSON payload stays strictly below the 48 KiB GitHub Secret
    limit.
    """
    targets = (
        cfg.notifications.post_release_contacts if post_release else cfg.notifications.webhooks
    )
    reserved_wh_keys = _reserved_non_webhook_secret_keys_for_cfg(cfg)
    configured_url_keys = _collect_existing_webhook_url_keys(cfg)
    serialized_webhooks: List[Dict[str, Any]] = []
    cloud_syncable_webhooks = 0
    skipped_local_only_webhooks = 0
    for target in targets:
        if not target.enabled:
            continue
        resolved_url = target.url.strip()
        ukey = target.url_secret_key.strip()
        if (
            not resolved_url
            and ukey
            and _is_valid_webhook_url_secret_key(ukey, reserved_wh_keys, configured_url_keys)
        ):
            resolved_url = (secret_store.get(ukey) or "").strip()
        resolved_secret = ""
        skey = target.secret_key.strip()
        if skey and _is_valid_webhook_secret_key(skey, reserved_wh_keys):
            resolved_secret = (secret_store.get(skey) or "").strip()
        if not resolved_url and not resolved_secret:
            continue
        effective_url = _resolve_webhook_effective_url(
            target.provider, resolved_url, resolved_secret
        )
        if not is_cloud_syncable_url(effective_url, require_https=True):
            skipped_local_only_webhooks += 1
            continue
        serialized_webhooks.append(
            {
                "name": target.name or target.provider,
                "provider": target.provider,
                "enabled": True,
                "url": resolved_url,
                "secret": resolved_secret,
                "chat_id": target.chat_id,
                "events": list(target.events),
                "timeout_seconds": int(target.timeout_seconds),
                "mention_all": bool(target.mention_all),
                "mention_users": list(target.mention_users),
                "custom_message": str(target.custom_message or ""),
                "fallback_without_mention": bool(target.fallback_without_mention),
            }
        )
        cloud_syncable_webhooks += 1

    bundle: Dict[str, Any] = {"webhooks": serialized_webhooks}
    email_cfg = cfg.notifications.email
    to_addrs = (
        list(cfg.notifications.post_release_emails) if post_release else list(email_cfg.to_addrs)
    )
    email_active = bool(to_addrs and email_cfg.smtp_host.strip()) and (
        post_release or email_cfg.enabled
    )
    if email_active:
        smtp_pw = (secret_store.get(email_cfg.password_secret_key) or "").strip()
        bundle["email"] = {
            "enabled": True,
            "smtp_host": email_cfg.smtp_host,
            "smtp_port": int(email_cfg.smtp_port),
            "use_ssl": bool(email_cfg.use_ssl),
            "use_starttls": bool(email_cfg.use_starttls),
            "username": email_cfg.username,
            "password": smtp_pw,
            "from_addr": email_cfg.from_addr or email_cfg.username,
            "to_addrs": to_addrs,
            "timeout_seconds": int(email_cfg.timeout_seconds),
        }

    if post_release:
        reserved_keys = _reserved_non_im_secret_keys_for_cfg(cfg)
        default_ab_url, default_ab_qtok = _strip_access_token_from_url(
            cfg.notifications.astrbot_im.api_url
        )
        default_ab_key = _resolve_astrbot_openapi_key(cfg, secret_store) or default_ab_qtok
        serialized_im_targets: List[Dict[str, Any]] = []
        cloud_syncable_im_targets = 0
        skipped_local_only_im_targets = 0

        for im_target in cfg.notifications.post_release_im_targets:
            if not im_target.enabled:
                continue
            clean_ep, query_tok = _strip_access_token_from_url(im_target.endpoint_url)
            if not clean_ep and im_target.engine == "astrbot_openapi":
                clean_ep = default_ab_url
            if not is_cloud_syncable_url(clean_ep, require_https=True):
                skipped_local_only_im_targets += 1
                continue

            resolved_token = ""
            tok_key = (im_target.token_secret_key or "").strip()
            if tok_key and _is_valid_im_token_secret_key(tok_key, reserved_keys):
                resolved_token = (secret_store.get(tok_key) or "").strip()
            if not resolved_token and query_tok:
                resolved_token = query_tok
            if not resolved_token and im_target.engine == "astrbot_openapi" and not tok_key:
                resolved_token = default_ab_key

            serialized_im_targets.append(
                {
                    "id": im_target.id,
                    "label": im_target.label or im_target.target_id or im_target.engine,
                    "enabled": True,
                    "engine": im_target.engine,
                    "target_type": im_target.target_type,
                    "target_id": im_target.target_id,
                    "endpoint_url": clean_ep,
                    "token": resolved_token,
                    "mention_all": bool(im_target.effective_mention_all),
                    "mention_users": list(im_target.effective_mention_users),
                    "custom_message": str(im_target.custom_message or ""),
                    "fallback_without_mention": bool(im_target.fallback_without_mention),
                    "timeout_seconds": int(im_target.timeout_seconds),
                }
            )
            cloud_syncable_im_targets += 1

        bundle["im_targets"] = serialized_im_targets
        if cfg.profile.bot_name.strip():
            bundle["bot_name"] = cfg.profile.bot_name.strip()
        if cfg.github.release_tag.strip():
            bundle["release_tag"] = cfg.github.release_tag.strip()
        if cfg.archive.restore_guide_name.strip():
            bundle["restore_guide_name"] = cfg.archive.restore_guide_name.strip()
        bundle["meta"] = {
            "cloud_syncable_im_targets": cloud_syncable_im_targets,
            "skipped_local_only_im_targets": skipped_local_only_im_targets,
            "cloud_syncable_webhooks": cloud_syncable_webhooks,
            "skipped_local_only_webhooks": skipped_local_only_webhooks,
        }

    encoded_size = len(json.dumps(bundle, ensure_ascii=False).encode("utf-8"))
    if encoded_size >= CLOUD_SECRET_MAX_BYTES:
        raise CloudSecretBundleTooLargeError(encoded_size, CLOUD_SECRET_MAX_BYTES)

    return bundle


def _deep_merge_dict(
    base: Dict[str, Any],
    overlay: Mapping[str, Any],
    *,
    replace_paths: Collection[Tuple[str, ...]] = (),
    _prefix: Tuple[str, ...] = (),
) -> Dict[str, Any]:
    merged = copy.deepcopy(base)
    replace_set = set(replace_paths)
    for key, val in overlay.items():
        path = (*_prefix, str(key))
        if (
            path not in replace_set
            and isinstance(val, Mapping)
            and isinstance(merged.get(key), dict)
        ):
            merged[key] = _deep_merge_dict(
                merged[key],
                val,
                replace_paths=replace_set,
                _prefix=path,
            )
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def _normalize_task_entries(raw_tasks: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    normalized: List[Dict[str, Any]] = []
    for item in raw_tasks:
        entry = dict(item)
        status_val = str(entry.get("status") or entry.get("state") or "unknown")
        state_val = str(entry.get("state") or status_val)
        entry["name"] = str(entry.get("name") or "task")
        entry["state"] = state_val
        entry["status"] = status_val
        entry["last_run"] = str(entry.get("last_run") or "")
        entry["next_run"] = str(entry.get("next_run") or "")
        normalized.append(entry)
    return normalized


def _normalize_web_autostart(
    raw: Optional[Mapping[str, Any]],
    *,
    provider_name: str = "unknown",
) -> Dict[str, Any]:
    """Normalize scheduler.inspect_web_autostart() into the locked API contract."""
    if not isinstance(raw, Mapping):
        return {
            "supported": False,
            "installed": False,
            "enabled": False,
            "status": "unsupported",
            "name": "AstrBotDeadmanWebConsole",
            "provider": provider_name,
            "detail": "",
        }
    supported = bool(raw.get("supported", True))
    installed = bool(raw.get("installed", False)) if supported else False
    enabled = bool(raw.get("enabled", installed)) if supported else False
    default_status = ("Ready" if enabled else "missing") if supported else "unsupported"
    result: Dict[str, Any] = {
        "supported": supported,
        "installed": installed,
        "enabled": enabled,
        "status": str(raw.get("status") or default_status),
        "name": str(raw.get("name") or "AstrBotDeadmanWebConsole"),
        "provider": str(raw.get("provider") or provider_name),
        "detail": str(raw.get("detail") or ""),
    }
    if "last_run" in raw:
        result["last_run"] = str(raw.get("last_run") or "")
    if "next_run" in raw:
        result["next_run"] = str(raw.get("next_run") or "")
    return result


def build_bootstrap_files(
    cfg: DeadmanConfig,
    *,
    message_text: str,
    interval_hours: int,
    lang: str,
    now: Optional[datetime] = None,
) -> Dict[str, str]:
    """Render the complete set of files pushed to a private continuity repository."""
    now_dt = now or utc_now()
    now_iso = format_utc_datetime(now_dt) or ""
    msg = (message_text or "").strip() or (
        DEFAULT_MESSAGE_EN if lang.startswith("en") else DEFAULT_MESSAGE_ZH
    )
    if not msg.endswith("\n"):
        msg += "\n"

    readme_text = render_vault_readme(cfg, msg, lang=lang)
    hb = HeartbeatState(
        schema_version=2,
        armed=False,
        paused=False,
        paused_updated_at_utc=None,
        warning_hours=float(cfg.timing.warning_hours),
        trigger_hours=float(cfg.timing.trigger_hours),
        popup_seconds=int(cfg.timing.popup_seconds),
        cloud_grace_minutes=int(cfg.timing.cloud_grace_minutes),
        backup_interval_days=int(cfg.timing.backup_interval_days),
        last_alive_utc=now_iso,
        last_alive_source="bootstrap",
        snooze_until_utc=None,
        last_backup_utc=None,
        last_backup_sha256=None,
        last_backup_audit_passed=False,
        triggered_public_utc=None,
        trigger_locked=False,
        updated_by="bootstrap",
        updated_at_utc=now_iso,
    )
    cs = CloudState(schema_version=1, last_check_utc=now_iso)
    wf_name = (
        f"{cfg.profile.brand_name} Cloud Watchdog"
        if lang.startswith("en")
        else f"{cfg.profile.brand_name} 云端看门狗"
    )
    workflow_yaml = render_deadman_workflow(
        workflow_name=wf_name,
        interval_hours=interval_hours,
        lang="en" if lang.startswith("en") else "zh",
    )

    return {
        "README.md": readme_text,
        "MESSAGE.md": msg,
        cfg.github.heartbeat_path: json.dumps(hb.to_dict(), indent=2, ensure_ascii=False) + "\n",
        cfg.github.cloud_state_path: json.dumps(cs.to_dict(), indent=2, ensure_ascii=False) + "\n",
        ".github/workflows/deadman-watch.yml": workflow_yaml,
        ".gitignore": DEFAULT_REPO_GITIGNORE,
    }


def bootstrap_private_repository(
    cfg: DeadmanConfig,
    *,
    repo: str,
    secret_store: SecretStore,
    token: Optional[str] = None,
    message: Optional[str] = None,
    interval_hours: Optional[int] = None,
    lang: Optional[str] = None,
    sync_secrets: bool = True,
    sync_cloud_notify: bool = False,
    sync_post_release: bool = False,
    config_path: Optional[Path] = None,
    github_transport: Optional[Any] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Fail-closed private repo bootstrap shared by Web Console API and CLI."""
    try:
        clean_repo = validate_repo_slug(repo)
    except ValueError as exc:
        return 400, {"ok": False, "error": "invalid_repo", "detail": str(exc)}

    eff_interval = (
        int(interval_hours)
        if interval_hours is not None
        else int(cfg.timing.cloud_check_interval_hours)
    )
    if eff_interval not in CLOUD_CHECK_INTERVALS:
        return 400, {
            "ok": False,
            "error": "invalid_interval_hours",
            "detail": f"interval_hours must be one of {CLOUD_CHECK_INTERVALS}",
        }

    eff_lang = (lang or cfg.profile.language or "zh").strip().lower()
    if eff_lang not in ("zh", "en"):
        return 400, {
            "ok": False,
            "error": "invalid_language",
            "detail": "lang must be 'zh' or 'en'",
        }

    supplied_token = (token or "").strip()
    if supplied_token:
        secret_store.set(cfg.github.token_secret_key, supplied_token)
        clear_pat_no_secrets_scope_cache()

    tmp_cfg = DeadmanConfig.from_dict(cfg.to_dict(), base_dir=cfg.base_dir)
    tmp_cfg.github.repo = clean_repo
    tmp_cfg.timing.cloud_check_interval_hours = eff_interval
    tmp_cfg.profile.language = eff_lang

    client = GitHubSyncClient(
        tmp_cfg,
        token=supplied_token or None,
        secret_store=secret_store,
        transport=github_transport,
    )
    active_token, _auth_src = client.resolve_token()
    if not active_token:
        return 400, {
            "ok": False,
            "error": "missing_token",
            "detail": "A GitHub Personal Access Token is required to bootstrap the repository.",
        }

    msg_text = (message or "").strip()
    if not msg_text:
        local_msg_path = cfg.resolve_path(cfg.state_dir) / "MESSAGE.md"
        if local_msg_path.is_file():
            try:
                msg_text = local_msg_path.read_text(encoding="utf-8-sig").strip()
            except OSError:
                msg_text = ""

    files = build_bootstrap_files(
        tmp_cfg,
        message_text=msg_text,
        interval_hours=eff_interval,
        lang=eff_lang,
    )

    boot_res = client.bootstrap_private_repo(
        files,
        commit_message="chore(deadman): bootstrap private continuity repository",
    )
    if not boot_res.ok:
        detail_lower = (boot_res.detail or "").lower()
        if "private is not true" in detail_lower:
            return 400, {
                "ok": False,
                "error": "repo_not_private",
                "detail": boot_res.detail,
                "bootstrap_result": boot_res.to_dict(),
            }
        status_code = 502 if boot_res.http_status in (None, 0, 500, 502, 503, 504) else 400
        return status_code, {
            "ok": False,
            "error": "bootstrap_failed",
            "detail": boot_res.detail,
            "bootstrap_result": boot_res.to_dict(),
        }

    # Persist updated repo/schedule/language & local MESSAGE.md copy.
    cfg.github.repo = clean_repo
    cfg.timing.cloud_check_interval_hours = eff_interval
    cfg.profile.language = eff_lang
    if config_path is not None:
        save_config(cfg, config_path, validate=False)
    local_msg_path = cfg.resolve_path(cfg.state_dir) / "MESSAGE.md"
    local_msg_path.parent.mkdir(parents=True, exist_ok=True)
    local_msg_path.write_text(files["MESSAGE.md"], encoding="utf-8", newline="\n")

    secret_results: Dict[str, Any] = {}
    pr_sync_meta: Dict[str, int] = {}
    if sync_secrets:
        rel_res = client.set_actions_secret(SECRET_RELEASE_TOKEN, active_token)
        secret_results[SECRET_RELEASE_TOKEN] = rel_res.to_dict()
        if sync_cloud_notify:
            try:
                notify_bundle = build_cloud_notify_bundle(cfg, secret_store, post_release=False)
            except CloudSecretBundleTooLargeError as exc:
                return 400, exc.to_dict()
            if notify_bundle.get("webhooks") or notify_bundle.get("email"):
                cn_res = client.set_actions_secret(
                    SECRET_CLOUD_NOTIFY,
                    json.dumps(notify_bundle, ensure_ascii=False),
                )
                secret_results[SECRET_CLOUD_NOTIFY] = cn_res.to_dict()
        if sync_post_release:
            try:
                pr_bundle = build_cloud_notify_bundle(cfg, secret_store, post_release=True)
            except CloudSecretBundleTooLargeError as exc:
                return 400, exc.to_dict()
            bundle_meta = (
                pr_bundle.get("meta") if isinstance(pr_bundle.get("meta"), Mapping) else {}
            )
            pr_sync_meta = {
                "cloud_syncable_im_targets": int(
                    bundle_meta.get("cloud_syncable_im_targets", 0)
                ),
                "skipped_local_only_im_targets": int(
                    bundle_meta.get("skipped_local_only_im_targets", 0)
                ),
                "cloud_syncable_webhooks": int(
                    bundle_meta.get("cloud_syncable_webhooks", 0)
                ),
                "skipped_local_only_webhooks": int(
                    bundle_meta.get("skipped_local_only_webhooks", 0)
                ),
            }
            if (
                pr_bundle.get("webhooks")
                or pr_bundle.get("email")
                or pr_bundle.get("im_targets")
            ):
                pr_res = client.set_actions_secret(
                    SECRET_POST_RELEASE,
                    json.dumps(pr_bundle, ensure_ascii=False),
                )
                secret_results[SECRET_POST_RELEASE] = {
                    **pr_res.to_dict(),
                    **pr_sync_meta,
                }

    snapshot = client.inspect_remote()
    result_payload: Dict[str, Any] = {
        "ok": True,
        "repo": clean_repo,
        "files_bootstrapped": sorted(files.keys()),
        "bootstrap_result": boot_res.to_dict(),
        "secrets": secret_results,
        "remote": snapshot.to_dict(),
    }
    if pr_sync_meta:
        result_payload.update(pr_sync_meta)
    return 200, result_payload


# ---------------------------------------------------------------------------
# Self-Contained Zero-Mutation Demo Backend
# ---------------------------------------------------------------------------


class DemoBackend:
    """In-memory safe rehearsal backend with ZERO disk or GitHub mutations."""

    def __init__(self, initial_cfg: Optional[DeadmanConfig] = None) -> None:
        self._lock = threading.RLock()
        cfg = (
            DeadmanConfig.from_dict(initial_cfg.to_dict())
            if initial_cfg is not None
            else DeadmanConfig()
        )
        cfg.profile.demo_mode = True
        if not cfg.github.repo:
            cfg.github.repo = "demo-owner/continuity-vault"
        if not cfg.archive.astrbot.data_dir:
            cfg.archive.astrbot.data_dir = "/demo/astrbot/data"
        if not cfg.archive.astrbot.whitelist_groups:
            cfg.archive.astrbot.whitelist_groups = ["demo_group_1001"]
        cfg.archive.astrbot.plugin_policies.setdefault("memory_companion", "rule")
        cfg.archive.astrbot.plugin_policies.setdefault("custom_notes_plugin", "holdback")
        cfg.archive.astrbot.plugin_policies.setdefault("weather_widget", "generic_scrub")
        cfg.archive.astrbot.plugin_policies.setdefault("private_vault_plugin", "exclude")
        self._webhook_urls: Dict[str, str] = {}
        self._im_tokens: Dict[str, str] = {}
        for section_tag, items in (
            ("wh", cfg.notifications.webhooks),
            ("pr", cfg.notifications.post_release_contacts),
        ):
            for target in items:
                raw_u = (target.url or "").strip()
                if raw_u and not _is_masked_webhook_url(raw_u):
                    key = (target.url_secret_key or "").strip()
                    if not key or not _is_valid_secret_key(key):
                        key = _make_webhook_url_secret_key(
                            section_tag, target.provider or "generic", target.name or "hook"
                        )
                    self._webhook_urls[key] = raw_u
                    target.url_secret_key = key
                    target.url = ""
        is_en_init = str(cfg.profile.language or "zh").strip().lower().startswith("en")
        self._demo_im_default_label_customized: bool = bool(
            cfg.notifications.post_release_im_targets
        )
        if not cfg.notifications.post_release_im_targets:
            demo_im_key = "im_token_pr_demo_onebot_000001"
            self._im_tokens[demo_im_key] = "demo-onebot-token-never-exposed"
            cfg.notifications.post_release_im_targets = [
                PostReleaseImTargetConfig(
                    id="demo_im_1",
                    label=(
                        "Community Chat A (Demo)"
                        if is_en_init
                        else "社区交流群 A（演示）"
                    ),
                    enabled=True,
                    engine="onebot_v11",
                    target_type="group",
                    target_id="10086001",
                    endpoint_url="http://127.0.0.1:3000",
                    token_secret_key=demo_im_key,
                    mention_all=True,
                    mention_users=[],
                    custom_message="",
                    fallback_without_mention=True,
                    timeout_seconds=20,
                    bypass_proxy=True,
                )
            ]
        else:
            reserved_init = _reserved_non_im_secret_keys_for_cfg(cfg)
            for im_t in cfg.notifications.post_release_im_targets:
                clean_ep, qtok = _strip_access_token_from_url(im_t.endpoint_url)
                im_t.endpoint_url = clean_ep
                if qtok:
                    key = (im_t.token_secret_key or "").strip()
                    if not _is_valid_im_token_secret_key(key, reserved_init):
                        key = _make_im_token_secret_key(
                            im_t.engine or "onebot_v11", im_t.label or im_t.target_id or "im"
                        )
                    self._im_tokens[key] = qtok
                    im_t.token_secret_key = key
        self.cfg = cfg

        now = utc_now()
        self.last_alive_dt: datetime = now - timedelta(minutes=8)
        self.last_alive_source: str = "demo_os_idle"
        self.last_backup_dt: datetime = now - timedelta(days=2, hours=4)
        self.last_backup_sha256: str = "a" * 64
        self.last_backup_size_bytes: int = 42_860_544
        self.trigger_locked: bool = False
        self.triggered_public_utc: Optional[str] = None
        self.workflow_state: str = "active"
        self.has_github_pat: bool = True
        self.has_smtp_password: bool = False
        self.has_archive_passphrase: bool = False
        self.has_webhook_keepalive_token: bool = True
        self.has_astrbot_openapi_key: bool = True
        self.message_customized: bool = False
        self.message_source: str = "local"
        self.message_text: str = self.default_message_for_language()
        self.tasks: List[Dict[str, Any]] = [
            {
                "name": "AstrBotDeadmanTick",
                "state": "Ready",
                "status": "Ready",
                "exists": True,
                "last_run": format_utc_datetime(now - timedelta(minutes=5)) or "",
                "next_run": format_utc_datetime(now + timedelta(minutes=10)) or "",
                "provider": "demo",
            },
            {
                "name": "AstrBotDeadmanBackupSync",
                "state": "Ready",
                "status": "Ready",
                "exists": True,
                "last_run": format_utc_datetime(self.last_backup_dt) or "",
                "next_run": format_utc_datetime(now + timedelta(hours=14)) or "",
                "provider": "demo",
            },
        ]
        self.web_autostart: Dict[str, Any] = {
            "supported": True,
            "installed": False,
            "enabled": False,
            "status": "missing",
            "name": "AstrBotDeadmanWebConsole",
            "provider": "demo_scheduler",
            "detail": "",
        }

    def is_english(self) -> bool:
        return str(self.cfg.profile.language or "zh").strip().lower().startswith("en")

    def tr(self, zh: str, en: str) -> str:
        return en if self.is_english() else zh

    def default_message_for_language(self) -> str:
        return DEFAULT_MESSAGE_EN if self.is_english() else DEFAULT_MESSAGE_ZH

    def get_message_text(self) -> str:
        with self._lock:
            if self.message_customized:
                return self.message_text
            return self.default_message_for_language()

    def set_message(self, text: str, *, source: Optional[str] = None) -> None:
        with self._lock:
            self.message_text = text
            self.message_customized = True
            if source is not None:
                self.message_source = source

    def sync_language_defaults(self) -> None:
        with self._lock:
            if not self.message_customized:
                self.message_text = self.default_message_for_language()
            if not self._demo_im_default_label_customized:
                for item in self.cfg.notifications.post_release_im_targets:
                    if item.id == "demo_im_1" and item.label in (
                        "社区交流群 A（演示）",
                        "Community Chat A (Demo)",
                    ):
                        item.label = self.tr(
                            "社区交流群 A（演示）",
                            "Community Chat A (Demo)",
                        )

    def _build_demo_private_chats(self) -> List[DiscoveredPrivateChat]:
        priv_wl = list(self.cfg.archive.astrbot.private_whitelist)
        owner_umo = "onebot_qq:FriendMessage:demo_owner_0001"
        friend_umo = "telegram:FriendMessage:demo_friend_0002"
        webchat_sid = "webchat!demo_user!demo_cid_0003"
        webchat_umo = f"webchat:FriendMessage:{webchat_sid}"
        return [
            DiscoveredPrivateChat(
                umo=owner_umo,
                platform_id="onebot_qq",
                platform_type="aiocqhttp",
                session_id="demo_owner_0001",
                masked_id=mask_private_id("demo_owner_0001"),
                display_name=self.tr("主人私聊（演示）", "Owner DM (Demo)"),
                message_count=2480,
                conversation_count=14,
                is_owner=True,
                is_webchat=False,
                whitelisted=is_private_whitelisted(
                    owner_umo, priv_wl, platform_id="onebot_qq"
                ),
            ),
            DiscoveredPrivateChat(
                umo=friend_umo,
                platform_id="telegram",
                platform_type="telegram",
                session_id="demo_friend_0002",
                masked_id=mask_private_id("demo_friend_0002"),
                display_name=self.tr("好友私聊 · 小林（演示）", "Friend DM · Alex (Demo)"),
                message_count=318,
                conversation_count=4,
                is_owner=False,
                is_webchat=False,
                whitelisted=is_private_whitelisted(
                    friend_umo, priv_wl, platform_id="telegram"
                ),
            ),
            DiscoveredPrivateChat(
                umo=webchat_umo,
                platform_id="webchat",
                platform_type="webchat",
                session_id=webchat_sid,
                masked_id=mask_private_id("demo_cid_0003"),
                display_name=self.tr(
                    "WebChat 网页会话 · 夜间随记（演示）",
                    "WebChat Thread · Late Notes (Demo)",
                ),
                message_count=96,
                conversation_count=3,
                is_owner=False,
                is_webchat=True,
                whitelisted=is_private_whitelisted(
                    webchat_umo, priv_wl, platform_id="webchat"
                ),
            ),
        ]

    def _mock_audit(self) -> Dict[str, Any]:
        priv_policy = self.cfg.archive.astrbot.private_chat_policy
        all_priv = self._build_demo_private_chats()
        if priv_policy == "keep_all":
            retained_count = len(all_priv)
            gate3_detail = self.tr(
                f"已按「保留全部私聊」策略保留全部 {retained_count} 个私聊会话"
                "（API 密钥、管理员权限与本机路径仍保持 100% 严格清除）。",
                f"Private chats intentionally retained by user policy (keep_all, "
                f"retained={retained_count}); secrets, admin IDs, and OS paths remain 100% strict.",
            )
        elif priv_policy == "whitelist_only":
            retained_count = sum(1 for item in all_priv if item.whitelisted)
            if retained_count > 0:
                gate3_detail = self.tr(
                    f"已按「仅保留白名单私聊」策略仅保留 {retained_count} 个白名单私聊，"
                    "其余非白名单私聊与陌生人标识 0 泄露。",
                    f"Policy whitelist_only verified: {retained_count} whitelisted private "
                    "chat(s) retained; zero non-whitelisted private UMOs or stranger IDs leaked.",
                )
            else:
                gate3_detail = self.tr(
                    "已按「仅保留白名单私聊」策略核验（白名单为空，保留 0 个私聊）；"
                    "未检测到任何私聊 UMO 或主人标识信息。",
                    "Policy whitelist_only verified (empty whitelist, retained=0); "
                    "zero private UMOs or owner identifiers detected.",
                )
        else:
            retained_count = 0
            gate3_detail = self.tr(
                "已按「清除全部私聊」策略核验：未检测到任何私聊 UMO 或主人标识信息。",
                "Zero private UMOs or owner identifiers detected (strip_all).",
            )

        gates = [
            AuditGateResult(
                gate_id="gate_manifest_checksums",
                passed=True,
                hits=0,
                detail=self.tr(
                    "全部清单 SHA-256 校验和已核验通过。",
                    "All manifest SHA-256 checksums verified.",
                ),
            ),
            AuditGateResult(
                gate_id="gate_excluded_paths",
                passed=True,
                hits=0,
                detail=self.tr(
                    "未发现已排除插件、.env、密钥或 WAL 附属文件。",
                    "No excluded plugins, .env, keys, or WAL sidecars found.",
                ),
            ),
            AuditGateResult(
                gate_id="gate_owner_and_private_identity",
                passed=True,
                hits=0,
                detail=gate3_detail,
            ),
            AuditGateResult(
                gate_id="gate_secrets_and_relays",
                passed=True,
                hits=0,
                detail=self.tr(
                    "未检测到任何 API 密钥、令牌、Webhook 或中转端点。",
                    "Zero API keys, tokens, webhooks, or relay endpoints detected.",
                ),
            ),
            AuditGateResult(
                gate_id="gate_sqlite_integrity_and_fts",
                passed=True,
                hits=0,
                detail=self.tr(
                    "全部 SQLite 文件已通过完整性检查与原始字节空闲页扫描。",
                    "All SQLite files passed integrity_check and raw byte freelist scan.",
                ),
            ),
            AuditGateResult(
                gate_id="gate_os_paths_and_denylist",
                passed=True,
                hits=0,
                detail=self.tr(
                    "未发现本机用户主目录路径或自定义黑名单命中。",
                    "Zero OS user home paths or custom denylist matches found.",
                ),
            ),
            AuditGateResult(
                gate_id="gate_main_db_invariants",
                passed=True,
                hits=0,
                detail=self.tr(
                    "会话事件链与主数据库不变量校验通过。",
                    "Conversation event chains and main_db invariants verified.",
                ),
            ),
        ]
        report = AuditReport(
            passed=True,
            total_hits=0,
            gates=gates,
            scanned_files=148,
            scanned_sqlite_files=3,
            archive_sha256=self.last_backup_sha256,
            created_at_utc=format_utc_datetime(self.last_backup_dt),
            encrypted=self.cfg.archive.encryption_enabled,
            private_chat_policy=priv_policy,
            retained_private_chat_count=retained_count,
        )
        return {"available": True, **report.to_dict()}

    def bootstrap_payload(
        self, csrf_token: str, active_job: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        with self._lock:
            now = utc_now()
            idle_hours = max(0.0, (now - self.last_alive_dt).total_seconds() / 3600.0)
            warn_h = float(self.cfg.timing.warning_hours)
            trig_h = float(self.cfg.timing.trigger_hours)
            stage = (
                "trigger_locked"
                if self.trigger_locked
                else (
                    "paused"
                    if self.cfg.paused
                    else ("warning" if idle_hours >= warn_h else "active")
                )
            )
            pat_exp = now + timedelta(days=120, hours=12)
            cfg_dict = self.cfg.to_dict()
            reserved_im_keys = _reserved_non_im_secret_keys_for_cfg(self.cfg)
            reserved_wh_keys = _reserved_non_webhook_secret_keys_for_cfg(self.cfg)
            notif_dict = cfg_dict.get("notifications")
            if isinstance(notif_dict, dict):
                notif_dict["webhooks"] = _serialize_webhook_targets(
                    notif_dict.get("webhooks") or (),
                    self._webhook_urls.get,
                    reserved_keys=reserved_wh_keys,
                )
                notif_dict["post_release_contacts"] = _serialize_webhook_targets(
                    notif_dict.get("post_release_contacts") or (),
                    self._webhook_urls.get,
                    reserved_keys=reserved_wh_keys,
                )
                notif_dict["post_release_im_targets"] = _serialize_im_targets(
                    notif_dict.get("post_release_im_targets") or (),
                    self._im_tokens.get,
                    default_astrbot_api_url=self.cfg.notifications.astrbot_im.api_url,
                    default_astrbot_has_key=self.has_astrbot_openapi_key,
                    reserved_keys=reserved_im_keys,
                )
            cfg_dict.update(
                {
                    "has_github_pat": self.has_github_pat,
                    "has_smtp_password": self.has_smtp_password,
                    "has_archive_passphrase": self.has_archive_passphrase,
                    "has_webhook_keepalive_token": self.has_webhook_keepalive_token,
                    "has_astrbot_openapi_key": self.has_astrbot_openapi_key,
                    "has_console_auth_token": False,
                    "detected_system_proxy": "",
                    "effective_proxy": "direct",
                }
            )
            cloud_pr_summary = _compute_cloud_post_release_summary(
                self.cfg,
                self._webhook_urls.get,
            )
            return {
                "ok": True,
                "csrf_token": csrf_token,
                "auth_required": False,
                "demo_mode": True,
                "version": __version__,
                "platform": sys.platform,
                "needs_onboarding": False,
                "profile": {
                    "brand_name": self.cfg.profile.brand_name,
                    "bot_name": self.cfg.profile.bot_name,
                    "language": self.cfg.profile.language,
                },
                "status": {
                    "armed": self.cfg.armed,
                    "paused": self.cfg.paused,
                    "trigger_locked": self.trigger_locked,
                    "triggered_public_utc": self.triggered_public_utc,
                    "stage": stage,
                    "idle_hours": round(idle_hours, 2),
                    "warning_hours": warn_h,
                    "trigger_hours": trig_h,
                    "popup_seconds": int(self.cfg.timing.popup_seconds),
                    "snooze_hours": float(self.cfg.timing.snooze_hours),
                    "cloud_grace_minutes": int(self.cfg.timing.cloud_grace_minutes),
                    "backup_interval_days": int(self.cfg.timing.backup_interval_days),
                    "cloud_check_interval_hours": int(self.cfg.timing.cloud_check_interval_hours),
                    "remaining_to_warning_hours": round(max(0.0, warn_h - idle_hours), 2),
                    "remaining_to_trigger_hours": round(max(0.0, trig_h - idle_hours), 2),
                    "last_alive_utc": format_utc_datetime(self.last_alive_dt),
                    "last_alive_source": self.last_alive_source,
                    "last_backup_utc": format_utc_datetime(self.last_backup_dt),
                    "next_backup_due_utc": format_utc_datetime(
                        self.last_backup_dt
                        + timedelta(days=int(self.cfg.timing.backup_interval_days))
                    ),
                    "last_backup_sha256": self.last_backup_sha256,
                    "last_backup_size_bytes": self.last_backup_size_bytes,
                    "last_backup_audit_passed": True,
                    "activity_signals": [
                        {
                            "source": "demo_os_idle",
                            "healthy": True,
                            "idle_seconds": round(idle_hours * 3600.0, 1),
                            "detail": self.tr(
                                "模拟桌面键鼠输入信号（演示模式）",
                                "Simulated desktop input signal (Demo Mode)",
                            ),
                        },
                        {
                            "source": "astrbot_chat",
                            "healthy": True,
                            "idle_seconds": 1420.0,
                            "detail": self.tr(
                                "模拟主人私聊 turn.started 信号（演示模式）",
                                "Simulated owner DM turn.started (Demo Mode)",
                            ),
                        },
                    ],
                },
                "repo": {
                    "slug": self.cfg.github.repo,
                    "branch": self.cfg.github.branch,
                    "reachable": True,
                    "is_private": True,
                    "has_cloud_release_secret": self.has_github_pat,
                    "has_cloud_notify_secret": True,
                    "has_post_release_secret": False,
                    "github_auth_source": "demo_memory",
                    "workflow_state": self.workflow_state,
                    "last_workflow_run_utc": format_utc_datetime(
                        now - timedelta(hours=1, minutes=12)
                    ),
                    "pat_expiry": {
                        "expires_at_utc": format_utc_datetime(pat_exp),
                        "days_remaining": 120.5,
                        "stage": "ok",
                    },
                    "detail": self.tr(
                        "演示模式模拟私有仓库",
                        "Demo mode simulated private repository",
                    ),
                },
                "config": cfg_dict,
                "cloud_post_release_summary": cloud_pr_summary,
                "message": {"text": self.get_message_text(), "source": self.message_source},
                "audit": self._mock_audit(),
                "tasks": list(self.tasks),
                "web_autostart": dict(self.web_autostart),
                "active_job": active_job,
            }

    def discover_payload(
        self,
        adapter: str = "astrbot",
        *,
        include_private: bool = False,
    ) -> Dict[str, Any]:
        with self._lock:
            wl = {entry.strip().lower() for entry in self.cfg.archive.astrbot.whitelist_groups}
            policies = self.cfg.archive.astrbot.plugin_policies
            default_unknown = self.cfg.archive.astrbot.default_unknown_plugin_policy
            if adapter == "folder":
                summary = DiscoverySummary(
                    adapter_id="folder",
                    source_dir="/demo/continuity-folder",
                    detected_version=None,
                    owner_count=0,
                    plugins=[],
                    groups=[],
                    estimated_size_bytes=18_432_000,
                    warnings=[
                        self.tr(
                            "演示模式：只读模拟文件夹清单。",
                            "Demo mode: read-only simulated folder inventory.",
                        )
                    ],
                    raw_metadata={"demo_mode": True, "structured_warnings": []},
                    private_chat_count=0,
                    private_chats=[],
                )
                return {
                    "ok": True,
                    "candidates": ["/demo/continuity-folder"],
                    "discovery": summary.to_dict(),
                }

            def _is_group_wl(gid: str, zh_name: str, en_name: str) -> bool:
                return any(
                    cand.lower() in wl for cand in (gid, zh_name, en_name) if cand
                )

            groups = [
                DiscoveredGroup(
                    platform_id="telegram",
                    group_id="demo_group_1001",
                    display_name=self.tr("社区学习群", "Community Study Group"),
                    message_count=1284,
                    whitelisted=_is_group_wl(
                        "demo_group_1001", "社区学习群", "Community Study Group"
                    ),
                    platform_enabled=True,
                    is_inactive=False,
                    umo="telegram:GroupMessage:demo_group_1001",
                    platform_type="telegram",
                ),
                DiscoveredGroup(
                    platform_id="discord",
                    group_id="demo_group_1002",
                    display_name=self.tr("项目开发交流群", "Project Dev Lounge"),
                    message_count=412,
                    whitelisted=_is_group_wl(
                        "demo_group_1002", "项目开发交流群", "Project Dev Lounge"
                    ),
                    platform_enabled=True,
                    is_inactive=False,
                    umo="discord:GroupMessage:demo_group_1002",
                    platform_type="discord",
                ),
                DiscoveredGroup(
                    platform_id="qq_official_disabled",
                    group_id="demo_group_legacy_9001",
                    display_name=self.tr("历史停用测试群", "Archived Disabled Group"),
                    message_count=0,
                    whitelisted=_is_group_wl(
                        "demo_group_legacy_9001",
                        "历史停用测试群",
                        "Archived Disabled Group",
                    ),
                    platform_enabled=False,
                    is_inactive=True,
                    umo="qq_official_disabled:GroupMessage:demo_group_legacy_9001",
                    platform_type="qq_official",
                ),
            ]
            plugins = [
                DiscoveredPlugin(
                    plugin_id="memory_companion",
                    display_name=self.tr("我会牢牢记住你", "Memory Companion"),
                    display_name_en="Memory Companion",
                    description=self.tr(
                        "按人组织的长期记忆（人物卡、关系与对话沉淀）",
                        "Person-centric long-term memory (profiles, relationships, and context)",
                    ),
                    author="StarfallMark",
                    version="2.6.16",
                    i18n={
                        "zh-CN": {
                            "display_name": "我会牢牢记住你",
                            "description": "按人组织的长期记忆（人物卡、关系与对话沉淀）",
                        },
                        "en-US": {
                            "display_name": "Memory Companion",
                            "description": (
                                "Person-centric long-term memory "
                                "(profiles, relationships, and context)"
                            ),
                        },
                    },
                    has_code=True,
                    has_config=True,
                    has_data=True,
                    data_size_bytes=8_388_608,
                    is_orphan_data=False,
                    data_summary={
                        "file_count": 5,
                        "db_count": 2,
                        "json_count": 2,
                        "media_count": 1,
                        "archive_count": 0,
                        "other_count": 0,
                        "total_bytes": 8_388_608,
                        "top_files": [
                            {
                                "name": "memory_companion.db",
                                "size_bytes": 6_291_456,
                                "kind": "db",
                            },
                            {
                                "name": "embeddings.sqlite3",
                                "size_bytes": 1_572_864,
                                "kind": "db",
                            },
                            {
                                "name": "personas.json",
                                "size_bytes": 393_216,
                                "kind": "json",
                            },
                            {
                                "name": "relations.json",
                                "size_bytes": 65_536,
                                "kind": "json",
                            },
                            {
                                "name": "avatar_card.webp",
                                "size_bytes": 65_536,
                                "kind": "media",
                            },
                        ],
                        "truncated_count": 0,
                    },
                    matched_rule="memory_companion",
                    recommended_policy="rule",
                    effective_policy=policies.get("memory_companion", "rule"),  # type: ignore[arg-type]
                ),
                DiscoveredPlugin(
                    plugin_id="custom_notes_plugin",
                    display_name=self.tr("星光备忘笔记", "Starlight Notes"),
                    display_name_en="Starlight Notes",
                    description=self.tr(
                        "群聊与日常随手记、待办提醒与关键词检索",
                        "Group memos, to-do reminders, and keyword lookup",
                    ),
                    author="CommunityDev",
                    version="1.4.2",
                    i18n={
                        "zh-CN": {
                            "display_name": "星光备忘笔记",
                            "description": "群聊与日常随手记、待办提醒与关键词检索",
                        },
                        "en-US": {
                            "display_name": "Starlight Notes",
                            "description": "Group memos, to-do reminders, and keyword lookup",
                        },
                    },
                    has_code=True,
                    has_config=True,
                    has_data=True,
                    data_size_bytes=2_097_152,
                    is_orphan_data=False,
                    data_summary={
                        "file_count": 4,
                        "db_count": 1,
                        "json_count": 2,
                        "media_count": 0,
                        "archive_count": 0,
                        "other_count": 1,
                        "total_bytes": 2_097_152,
                        "top_files": [
                            {"name": "notes.db", "size_bytes": 1_835_008, "kind": "db"},
                            {"name": "tags.json", "size_bytes": 131_072, "kind": "json"},
                            {
                                "name": "settings_cache.json",
                                "size_bytes": 65_536,
                                "kind": "json",
                            },
                            {"name": "index.bin", "size_bytes": 65_536, "kind": "other"},
                        ],
                        "truncated_count": 0,
                    },
                    matched_rule=None,
                    recommended_policy="holdback",
                    effective_policy=policies.get("custom_notes_plugin", default_unknown),  # type: ignore[arg-type]
                ),
                DiscoveredPlugin(
                    plugin_id="weather_widget",
                    display_name=self.tr("晴雨天气卡片", "Weather Widget"),
                    display_name_en="Weather Widget",
                    description=self.tr(
                        "多城市天气预报与群内定时早报卡片",
                        "Multi-city weather forecasts and scheduled morning cards",
                    ),
                    author="SkylineLabs",
                    version="1.1.0",
                    i18n={
                        "zh-CN": {
                            "display_name": "晴雨天气卡片",
                            "description": "多城市天气预报与群内定时早报卡片",
                        },
                        "en-US": {
                            "display_name": "Weather Widget",
                            "description": (
                                "Multi-city weather forecasts and scheduled morning cards"
                            ),
                        },
                    },
                    has_code=True,
                    has_config=True,
                    has_data=True,
                    data_size_bytes=524_288,
                    is_orphan_data=False,
                    data_summary={
                        "file_count": 3,
                        "db_count": 0,
                        "json_count": 2,
                        "media_count": 1,
                        "archive_count": 0,
                        "other_count": 0,
                        "total_bytes": 524_288,
                        "top_files": [
                            {
                                "name": "city_subscriptions.json",
                                "size_bytes": 262_144,
                                "kind": "json",
                            },
                            {
                                "name": "forecast_cache.json",
                                "size_bytes": 131_072,
                                "kind": "json",
                            },
                            {"name": "card_bg.png", "size_bytes": 131_072, "kind": "media"},
                        ],
                        "truncated_count": 0,
                    },
                    matched_rule=None,
                    recommended_policy="holdback",
                    effective_policy=policies.get("weather_widget", default_unknown),  # type: ignore[arg-type]
                ),
                DiscoveredPlugin(
                    plugin_id="private_vault_plugin",
                    display_name=self.tr("本地私密保险箱", "Private Vault Plugin"),
                    display_name_en="Private Vault Plugin",
                    description=self.tr(
                        "含本地个人凭证与私密收藏夹，建议彻底排除",
                        "Stores personal local secrets and bookmarks; exclude from public archive",
                    ),
                    author="VaultOps",
                    version="0.9.5",
                    i18n={
                        "zh-CN": {
                            "display_name": "本地私密保险箱",
                            "description": "含本地个人凭证与私密收藏夹，建议彻底排除",
                        },
                        "en-US": {
                            "display_name": "Private Vault Plugin",
                            "description": (
                                "Stores personal local secrets and bookmarks; "
                                "exclude from public archive"
                            ),
                        },
                    },
                    has_code=True,
                    has_config=True,
                    has_data=True,
                    data_size_bytes=1_048_576,
                    is_orphan_data=False,
                    data_summary={
                        "file_count": 2,
                        "db_count": 1,
                        "json_count": 1,
                        "media_count": 0,
                        "archive_count": 0,
                        "other_count": 0,
                        "total_bytes": 1_048_576,
                        "top_files": [
                            {"name": "vault.sqlite3", "size_bytes": 917_504, "kind": "db"},
                            {"name": "bookmarks.json", "size_bytes": 131_072, "kind": "json"},
                        ],
                        "truncated_count": 0,
                    },
                    matched_rule=None,
                    recommended_policy="holdback",
                    effective_policy=policies.get("private_vault_plugin", default_unknown),  # type: ignore[arg-type]
                ),
                DiscoveredPlugin(
                    plugin_id="legacy_livingmemory_orphan",
                    display_name=self.tr(
                        "旧版记忆残留 (legacy_livingmemory_orphan)",
                        "Legacy Memory Leftover (legacy_livingmemory_orphan)",
                    ),
                    display_name_en="Legacy Memory Leftover",
                    description=self.tr(
                        "已卸载插件残留的 plugin_data 目录，建议排除",
                        "Uninstalled plugin leftover directory in plugin_data/; safe to exclude",
                    ),
                    author="",
                    version="",
                    i18n={
                        "zh-CN": {
                            "display_name": "旧版记忆残留",
                            "description": "已卸载插件残留的 plugin_data 目录，建议排除",
                        },
                        "en-US": {
                            "display_name": "Legacy Memory Leftover",
                            "description": (
                                "Uninstalled plugin leftover directory in plugin_data/; "
                                "safe to exclude"
                            ),
                        },
                    },
                    has_code=False,
                    has_config=False,
                    has_data=True,
                    data_size_bytes=15_728_640,
                    is_orphan_data=True,
                    data_summary={
                        "file_count": 4,
                        "db_count": 2,
                        "json_count": 1,
                        "media_count": 0,
                        "archive_count": 1,
                        "other_count": 0,
                        "total_bytes": 15_728_640,
                        "top_files": [
                            {
                                "name": "old_memories.db",
                                "size_bytes": 10_485_760,
                                "kind": "db",
                            },
                            {
                                "name": "vector_index.db",
                                "size_bytes": 4_194_304,
                                "kind": "db",
                            },
                            {
                                "name": "snapshot.zip",
                                "size_bytes": 786_432,
                                "kind": "archive",
                            },
                            {"name": "state.json", "size_bytes": 262_144, "kind": "json"},
                        ],
                        "truncated_count": 0,
                    },
                    matched_rule=None,
                    recommended_policy="holdback",
                    effective_policy=policies.get("legacy_livingmemory_orphan", default_unknown),  # type: ignore[arg-type]
                ),
                DiscoveredPlugin(
                    plugin_id="retired_imagehub_orphan",
                    display_name=self.tr(
                        "旧图床缓存残留 (retired_imagehub_orphan)",
                        "Retired ImageHub Leftover (retired_imagehub_orphan)",
                    ),
                    display_name_en="Retired ImageHub Leftover",
                    description=self.tr(
                        "已卸载图床插件遗留的媒体缓存目录",
                        "Leftover media cache directory from an uninstalled plugin",
                    ),
                    author="",
                    version="",
                    i18n={
                        "zh-CN": {
                            "display_name": "旧图床缓存残留",
                            "description": "已卸载图床插件遗留的媒体缓存目录",
                        },
                        "en-US": {
                            "display_name": "Retired ImageHub Leftover",
                            "description": (
                                "Leftover media cache directory from an uninstalled plugin"
                            ),
                        },
                    },
                    has_code=False,
                    has_config=False,
                    has_data=True,
                    data_size_bytes=3_670_016,
                    is_orphan_data=True,
                    data_summary={
                        "file_count": 18,
                        "db_count": 0,
                        "json_count": 1,
                        "media_count": 17,
                        "archive_count": 0,
                        "other_count": 0,
                        "total_bytes": 3_670_016,
                        "top_files": [
                            {
                                "name": "cache_01.webp",
                                "size_bytes": 629_145,
                                "kind": "media",
                            },
                            {
                                "name": "cache_02.png",
                                "size_bytes": 524_288,
                                "kind": "media",
                            },
                            {"name": "manifest.json", "size_bytes": 32_768, "kind": "json"},
                        ],
                        "truncated_count": 15,
                    },
                    matched_rule=None,
                    recommended_policy="holdback",
                    effective_policy=policies.get("retired_imagehub_orphan", default_unknown),  # type: ignore[arg-type]
                ),
            ]
            all_priv = self._build_demo_private_chats()
            orphan_plugins = [p for p in plugins if p.is_orphan_data]
            orphan_mib = round(
                sum(p.data_size_bytes for p in orphan_plugins) / (1024 * 1024), 1
            )
            holdback_unknown = [
                p.plugin_id
                for p in plugins
                if p.matched_rule is None and p.has_data and p.effective_policy == "holdback"
            ]
            structured_warnings: List[Dict[str, Any]] = []
            warnings: List[str] = []
            if holdback_unknown:
                warnings.append(
                    self.tr(
                        f"发现 {len(holdback_unknown)} 个含存档数据的未知插件，已默认采用安全"
                        "「仅留插件」策略（演示模式）。",
                        f"{len(holdback_unknown)} unknown plugin(s) with runtime data defaulted "
                        "to safe 'holdback' policy (Demo Mode).",
                    )
                )
                structured_warnings.append(
                    {
                        "code": "unknown_plugins_holdback",
                        "params": {
                            "count": len(holdback_unknown),
                            "plugins": holdback_unknown[:8],
                            "more_count": max(0, len(holdback_unknown) - 8),
                            "orphan_count": len(orphan_plugins),
                        },
                    }
                )
            if orphan_plugins:
                warnings.append(
                    self.tr(
                        f"检测到 {len(orphan_plugins)} 个已卸载插件的残留数据目录"
                        f"（共 {orphan_mib:.1f} MiB，演示模式）。",
                        f"Found {len(orphan_plugins)} uninstalled leftover plugin_data/ "
                        f"folder(s) ({orphan_mib:.1f} MiB, Demo Mode).",
                    )
                )
                structured_warnings.append(
                    {
                        "code": "orphan_plugin_data",
                        "params": {
                            "count": len(orphan_plugins),
                            "size": f"{orphan_mib:.1f} MiB",
                            "total_bytes": sum(p.data_size_bytes for p in orphan_plugins),
                        },
                    }
                )

            summary = DiscoverySummary(
                adapter_id="astrbot",
                source_dir=self.cfg.archive.astrbot.data_dir or "/demo/astrbot/data",
                detected_version="4.31.2",
                owner_count=1,
                plugins=plugins,
                groups=groups,
                estimated_size_bytes=42_860_544,
                warnings=warnings,
                raw_metadata={
                    "demo_mode": True,
                    "platform_count": 3,
                    "abconf_count": 1,
                    "private_chat_count": len(all_priv),
                    "inactive_group_count": sum(1 for g in groups if g.is_inactive),
                    "orphan_plugin_count": len(orphan_plugins),
                    "structured_warnings": structured_warnings,
                },
                private_chat_count=len(all_priv),
                private_chats=all_priv if include_private else [],
            )
            return {
                "ok": True,
                "candidates": ["/demo/astrbot/data"],
                "discovery": summary.to_dict(),
            }

    def discover_group_members_payload(
        self,
        *,
        platform_id: str,
        group_id: str,
        limit: int = 50,
    ) -> Dict[str, Any]:
        with self._lock:
            members = [
                {
                    "sender_id": "demo_member_101",
                    "sender_name": self.tr("小林（演示）", "Alex (Demo)"),
                    "masked_id": mask_private_id("demo_member_101"),
                },
                {
                    "sender_id": "demo_member_102",
                    "sender_name": self.tr("小雨（演示）", "Mina (Demo)"),
                    "masked_id": mask_private_id("demo_member_102"),
                },
                {
                    "sender_id": "demo_member_103",
                    "sender_name": self.tr("阿哲（演示）", "Ken (Demo)"),
                    "masked_id": mask_private_id("demo_member_103"),
                },
            ]
            return {
                "ok": True,
                "demo_mode": True,
                "platform_id": platform_id or "telegram",
                "group_id": group_id,
                "members": members[: max(1, int(limit))],
            }

    def probe_onebot_payload(
        self,
        *,
        action: str,
        endpoint_url: str,
        group_id: Any = None,
    ) -> Dict[str, Any]:
        with self._lock:
            clean_ep, _ = _strip_access_token_from_url(endpoint_url)
            reachability = classify_endpoint_reachability(clean_ep) if clean_ep else "local_only"
            base: Dict[str, Any] = {
                "ok": True,
                "demo_mode": True,
                "action": action,
                "http_status": 200,
                "retcode": 0,
                "latency_ms": 12.4,
                "reachability": reachability,
                "detail": f"ok:{action} (demo)",
            }
            if action == "get_login_info":
                bot_nick = self.tr("小助手 (演示)", "DemoBot (Demo)")
                base.update(
                    {
                        "nickname": bot_nick,
                        "masked_user_id": "200***001",
                        "data": {
                            "nickname": bot_nick,
                            "masked_user_id": "200***001",
                        },
                    }
                )
                return base
            if action == "get_group_list":
                base["data"] = [
                    {
                        "group_id": 10086001,
                        "group_name": self.tr("社区交流群 A", "Community Chat A"),
                        "member_count": 42,
                        "max_member_count": 200,
                    },
                    {
                        "group_id": 10086002,
                        "group_name": self.tr("开发讨论群 B", "Dev Hangout B"),
                        "member_count": 18,
                        "max_member_count": 200,
                    },
                ]
                return base
            if action == "get_friend_list":
                base["data"] = [
                    {
                        "user_id": 30010001,
                        "masked_user_id": "300***001",
                        "nickname": self.tr("林晓", "Alice"),
                        "remark": self.tr("好友 · 林晓", "Friend · Alice"),
                    },
                    {
                        "user_id": 30010002,
                        "masked_user_id": "300***002",
                        "nickname": self.tr("陈默", "Bob"),
                        "remark": self.tr("好友 · 陈默", "Friend · Bob"),
                    },
                ]
                return base

            gid_int: Optional[int] = None
            if group_id is not None and not isinstance(group_id, bool):
                gid_text = str(group_id).strip()
                if gid_text.isdigit() and int(gid_text) > 0:
                    gid_int = int(gid_text)
            if gid_int is None:
                return {
                    "ok": False,
                    "demo_mode": True,
                    "action": action,
                    "http_status": None,
                    "retcode": None,
                    "latency_ms": 1.0,
                    "reachability": reachability,
                    "data": None,
                    "detail": "invalid_group_id",
                }
            if action == "get_group_member_list":
                base["data"] = [
                    {
                        "group_id": gid_int,
                        "user_id": 30010001,
                        "masked_user_id": "300***001",
                        "nickname": self.tr("林晓", "Alice"),
                        "card": self.tr("林晓", "Alice"),
                        "role": "admin",
                    },
                    {
                        "group_id": gid_int,
                        "user_id": 30010002,
                        "masked_user_id": "300***002",
                        "nickname": self.tr("陈默", "Bob"),
                        "card": self.tr("陈默", "Bob"),
                        "role": "member",
                    },
                    {
                        "group_id": gid_int,
                        "user_id": 30010003,
                        "masked_user_id": "300***003",
                        "nickname": self.tr("苏晴", "Charlie"),
                        "card": self.tr("苏晴", "Charlie"),
                        "role": "member",
                    },
                ]
                return base
            base["data"] = {
                "can_at_all": True,
                "remain_at_all_count_for_group": 10,
                "remain_at_all_count_for_uin": 10,
            }
            return base


# ---------------------------------------------------------------------------
# Web Console Server & Request Handler
# ---------------------------------------------------------------------------


class _DeadmanHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bound to a DeadmanWebServer runtime controller."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, server_address: Tuple[str, int], app: DeadmanWebServer) -> None:
        self.app = app
        super().__init__(server_address, _DeadmanRequestHandler)

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, _CLIENT_DISCONNECT_ERRORS):
            logger.debug("Client %s disconnected or timed out: %s", client_address, exc)
            return
        super().handle_error(request, client_address)


_CLIENT_DISCONNECT_ERRORS = (
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
    TimeoutError,
    socket.timeout,
)


class _DeadmanRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler enforcing Host allowlist, auth, CSRF, and REST/SSE routes."""

    protocol_version = "HTTP/1.1"
    timeout = REQUEST_SOCKET_TIMEOUT_SECONDS

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logger.debug("HTTP %s - %s", self.address_string(), format % args)

    def handle(self) -> None:
        try:
            super().handle()
        except _CLIENT_DISCONNECT_ERRORS as exc:
            logger.debug("Client connection closed or timed out: %s", exc)
            self.close_connection = True

    def finish(self) -> None:
        try:
            super().finish()
        except _CLIENT_DISCONNECT_ERRORS:
            for stream in (getattr(self, "wfile", None), getattr(self, "rfile", None)):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass

    @property
    def app(self) -> DeadmanWebServer:
        return self.server.app  # type: ignore[attr-defined]

    def _client_ip(self) -> str:
        addr = self.client_address
        return str(addr[0]) if addr else "unknown"

    def _send_security_headers(self, *, is_static_or_html: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP_HEADER_VALUE)
        if is_static_or_html:
            self.send_header("Cache-Control", "no-cache")
        else:
            self.send_header("Cache-Control", "no-store")

    def _send_json(
        self,
        status: int,
        payload: Mapping[str, Any],
        *,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._send_security_headers(is_static_or_html=False)
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)
        except _CLIENT_DISCONNECT_ERRORS as exc:
            logger.debug("Client disconnected while writing JSON response: %s", exc)
            self.close_connection = True

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        is_static_or_html: bool = True,
        extra_headers: Optional[Sequence[Tuple[str, str]]] = None,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers(is_static_or_html=is_static_or_html)
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        except _CLIENT_DISCONNECT_ERRORS as exc:
            logger.debug("Client disconnected while writing response bytes: %s", exc)
            self.close_connection = True

    def _cookie_header_for_session(self, session: SessionRecord) -> Tuple[str, str]:
        parts = [
            f"{SESSION_COOKIE_NAME}={session.session_id}",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/",
        ]
        if (self.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https":
            parts.append("Secure")
        return ("Set-Cookie", "; ".join(parts))

    def _clear_session_cookie_header(self) -> Tuple[str, str]:
        parts = [
            f"{SESSION_COOKIE_NAME}=",
            "HttpOnly",
            "SameSite=Strict",
            "Path=/",
            "Max-Age=0",
            "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
        ]
        if (self.headers.get("X-Forwarded-Proto") or "").strip().lower() == "https":
            parts.append("Secure")
        return ("Set-Cookie", "; ".join(parts))

    def _check_login_content_type_and_origin(self) -> bool:
        """Enforce application/json Content-Type and same-origin Origin/Sec-Fetch-Site on login."""
        raw_ct = (self.headers.get("Content-Type") or "").strip()
        media_type = raw_ct.split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            self._send_json(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {
                    "ok": False,
                    "error": "unsupported_media_type",
                    "detail": "Content-Type must be application/json.",
                },
            )
            return False

        sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch_site and sec_fetch_site != "same-origin":
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "ok": False,
                    "error": "forbidden_origin",
                    "detail": "Cross-site login request rejected.",
                },
            )
            return False

        raw_origin = (self.headers.get("Origin") or "").strip()
        if raw_origin:
            if raw_origin.lower() == "null":
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "ok": False,
                        "error": "forbidden_origin",
                        "detail": "Null Origin header rejected.",
                    },
                )
                return False
            try:
                parsed_origin = urllib.parse.urlsplit(raw_origin)
            except ValueError:
                parsed_origin = None
            if (
                parsed_origin is None
                or parsed_origin.scheme.lower() not in ("http", "https")
                or not parsed_origin.netloc
                or parsed_origin.path not in ("", "/")
                or parsed_origin.query
                or parsed_origin.fragment
                or parsed_origin.username is not None
                or parsed_origin.password is not None
            ):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "ok": False,
                        "error": "forbidden_origin",
                        "detail": "Invalid Origin header.",
                    },
                )
                return False
            orig_host, orig_port = _parse_host_header(parsed_origin.netloc)
            req_host, req_port = _parse_host_header(self.headers.get("Host", ""))
            default_port = 443 if parsed_origin.scheme.lower() == "https" else 80
            eff_orig_port = orig_port if orig_port is not None else default_port
            eff_req_port = req_port if req_port is not None else default_port
            if not orig_host or orig_host != req_host or eff_orig_port != eff_req_port:
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "ok": False,
                        "error": "forbidden_origin",
                        "detail": "Origin header does not match Host.",
                    },
                )
                return False

        return True

    def _get_session_from_cookie(self) -> Optional[SessionRecord]:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        jar: SimpleCookie[str] = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        morsel = jar.get(SESSION_COOKIE_NAME)
        if morsel is None or not morsel.value:
            return None
        return self.app.sessions.get_session(morsel.value)

    def _check_host_header(self) -> bool:
        raw_host = self.headers.get("Host", "")
        if not is_host_allowed(raw_host, self.app.allowed_hosts):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "ok": False,
                    "error": "forbidden_host",
                    "detail": "Host header is not in web.allowed_hosts.",
                },
            )
            return False
        return True

    def _read_json_body(
        self,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[int, Dict[str, Any]]]]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None or raw_len.strip() == "":
            return {}, None
        try:
            length = int(raw_len.strip())
        except ValueError:
            return None, (
                400,
                {
                    "ok": False,
                    "error": "invalid_content_length",
                    "detail": "Invalid Content-Length header.",
                },
            )
        if length < 0:
            return None, (
                400,
                {
                    "ok": False,
                    "error": "invalid_content_length",
                    "detail": "Negative Content-Length.",
                },
            )
        if length > MAX_REQUEST_BODY_BYTES:
            return None, (
                413,
                {
                    "ok": False,
                    "error": "payload_too_large",
                    "detail": "Request body exceeds 2 MiB limit.",
                },
            )
        if length == 0:
            return {}, None
        data = self.rfile.read(length)
        if not data.strip():
            return {}, None
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, (
                400,
                {"ok": False, "error": "invalid_json", "detail": f"Invalid JSON body: {exc}"},
            )
        if not isinstance(parsed, dict):
            return None, (
                400,
                {"ok": False, "error": "invalid_json", "detail": "JSON body must be an object."},
            )
        return parsed, None

    def _require_internal_secret(self) -> bool:
        provided = (self.headers.get("X-Instance-Secret") or "").strip()
        if not provided or not hmac.compare_digest(provided, self.app.instance_secret):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "ok": False,
                    "error": "forbidden_internal",
                    "detail": "Invalid X-Instance-Secret.",
                },
            )
            return False
        return True

    def _require_post_session_and_csrf(self) -> Optional[SessionRecord]:
        session = self._get_session_from_cookie()
        if session is None:
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {
                    "ok": False,
                    "error": "auth_required",
                    "auth_required": True,
                    "detail": "Valid session cookie required.",
                },
            )
            return None
        csrf_hdr = self.headers.get("X-CSRF-Token", "")
        if not self.app.sessions.validate_csrf(session, csrf_hdr):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "ok": False,
                    "error": "invalid_csrf_token",
                    "detail": "Missing or invalid X-CSRF-Token header.",
                },
            )
            return None
        return session

    def _serve_index_html(self) -> None:
        index_path = self.app.ui_dir / "index.html"
        if index_path.is_file():
            try:
                content = index_path.read_bytes()
            except OSError:
                content = FALLBACK_INDEX_HTML.encode("utf-8")
        else:
            content = FALLBACK_INDEX_HTML.encode("utf-8")
        self._send_bytes(200, content, "text/html; charset=utf-8", is_static_or_html=True)

    def _serve_static_asset(self, raw_path: str) -> None:
        segments, err_status, err_code = _decode_and_check_static_path(raw_path)
        if segments is None:
            self._send_json(err_status, {"ok": False, "error": err_code})
            return

        base_resolved = self.app.ui_dir.resolve()
        candidate_raw = base_resolved.joinpath(*segments)
        try:
            candidate = candidate_raw.resolve()
        except OSError:
            self._send_json(403, {"ok": False, "error": "path_traversal_blocked"})
            return

        if not candidate.is_relative_to(base_resolved):
            self._send_json(403, {"ok": False, "error": "path_traversal_blocked"})
            return
        if not candidate.is_file():
            self._send_json(404, {"ok": False, "error": "not_found"})
            return

        ext = candidate.suffix.lower()
        content_type = STATIC_EXTENSION_TYPES.get(ext)
        if content_type is None:
            self._send_json(404, {"ok": False, "error": "not_found"})
            return
        try:
            data = candidate.read_bytes()
        except OSError:
            self._send_json(404, {"ok": False, "error": "not_found"})
            return
        self._send_bytes(200, data, content_type, is_static_or_html=True)

    def _handle_sse_job_stream(self, job_id: str) -> None:
        if self.app.is_headless_auth_required() and self._get_session_from_cookie() is None:
            self._send_json(401, {"ok": False, "error": "auth_required", "auth_required": True})
            return

        job = self.app.jobs.get_job(job_id)
        if job is None:
            self._send_json(
                404, {"ok": False, "error": "job_not_found", "detail": f"Unknown job {job_id}"}
            )
            return

        last_seq = 0
        raw_last_id = self.headers.get("Last-Event-ID", "").strip()
        if raw_last_id.isdigit():
            last_seq = int(raw_last_id)

        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self._send_security_headers(is_static_or_html=False)
            self.end_headers()
            self.close_connection = True

            while True:
                with job.condition:
                    pending = job.events[last_seq:]
                    done = job.status != "running"
                    if not pending and not done:
                        job.condition.wait(timeout=10.0)
                        pending = job.events[last_seq:]
                        done = job.status != "running"

                if not pending and not done:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue

                for ev in pending:
                    last_seq = ev["seq"]
                    frame = (
                        f"id: {ev['seq']}\n"
                        f"event: {ev['event']}\n"
                        f"data: {json.dumps(ev['data'], ensure_ascii=False)}\n\n"
                    ).encode("utf-8")
                    self.wfile.write(frame)
                self.wfile.flush()

                if done:
                    break
        except (*_CLIENT_DISCONNECT_ERRORS, OSError):
            self.close_connection = True
            return

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host_header():
            return

        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        try:
            if path in ("/health", "/api/health"):
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "app": APP_NAME,
                        "version": __version__,
                        "pid": os.getpid(),
                        "demo_mode": self.app.demo_mode,
                    },
                )
                return

            if path == "/" or path == "/index.html":
                token_vals = qs.get("token")
                if token_vals:
                    session = self.app.sessions.consume_one_time_token(token_vals[0])
                    if session is None:
                        self._send_json(
                            403,
                            {
                                "ok": False,
                                "error": "invalid_or_used_token",
                                "detail": (
                                    "One-time access token is invalid, expired, or already used."
                                ),
                            },
                        )
                        return
                    self.send_response(302)
                    self.send_header("Location", "/")
                    self.send_header("Content-Length", "0")
                    k, v = self._cookie_header_for_session(session)
                    self.send_header(k, v)
                    self._send_security_headers(is_static_or_html=False)
                    self.end_headers()
                    return
                self._serve_index_html()
                return

            if path == "/api/bootstrap":
                refresh = _parse_bool_flag(qs.get("refresh", ["0"])[0])
                session = self._get_session_from_cookie()
                extra_headers: List[Tuple[str, str]] = []
                if session is None:
                    if self.app.is_headless_auth_required():
                        self._send_json(200, self.app.get_unauthenticated_bootstrap())
                        return
                    session = self.app.sessions.create_session()
                    extra_headers.append(self._cookie_header_for_session(session))
                payload = self.app.handle_bootstrap(csrf_token=session.csrf_token, refresh=refresh)
                self._send_json(200, payload, extra_headers=extra_headers)
                return

            if path == "/api/discover":
                if self.app.is_headless_auth_required() and self._get_session_from_cookie() is None:
                    self._send_json(
                        401, {"ok": False, "error": "auth_required", "auth_required": True}
                    )
                    return
                adapter = (qs.get("adapter", [""])[0] or "").strip() or None
                src_path = (
                    (qs.get("path", [""])[0] or "").strip()
                    or (qs.get("data_dir", [""])[0] or "").strip()
                    or None
                )
                include_private = _parse_bool_flag(qs.get("include_private", ["0"])[0])
                refresh = _parse_bool_flag(qs.get("refresh", ["0"])[0])
                status, payload = self.app.handle_discover(
                    adapter=adapter,
                    path=src_path,
                    include_private=include_private,
                    refresh=refresh,
                )
                self._send_json(status, payload)
                return

            if path == "/api/discover/group-members":
                if self.app.is_headless_auth_required() and self._get_session_from_cookie() is None:
                    self._send_json(
                        401, {"ok": False, "error": "auth_required", "auth_required": True}
                    )
                    return
                platform_id = (qs.get("platform_id", [""])[0] or "").strip()
                group_id = (qs.get("group_id", [""])[0] or "").strip()
                src_path = (
                    (qs.get("path", [""])[0] or "").strip()
                    or (qs.get("data_dir", [""])[0] or "").strip()
                    or None
                )
                raw_limit = (qs.get("limit", [""])[0] or "").strip()
                limit = 50
                if raw_limit:
                    try:
                        limit = max(1, min(200, int(raw_limit)))
                    except ValueError:
                        limit = 50
                status, payload = self.app.handle_discover_group_members(
                    platform_id=platform_id,
                    group_id=group_id,
                    path=src_path,
                    limit=limit,
                )
                self._send_json(status, payload)
                return

            if path.startswith("/api/jobs/"):
                rest = path[len("/api/jobs/") :]
                if rest.endswith("/stream"):
                    job_id = rest[: -len("/stream")].strip("/")
                    self._handle_sse_job_stream(job_id)
                    return
                if self.app.is_headless_auth_required() and self._get_session_from_cookie() is None:
                    self._send_json(
                        401, {"ok": False, "error": "auth_required", "auth_required": True}
                    )
                    return
                job_id = rest.strip("/")
                job = self.app.jobs.get_job(job_id)
                if job is None:
                    self._send_json(404, {"ok": False, "error": "job_not_found"})
                    return
                self._send_json(200, {"ok": True, "job": job.summary()})
                return

            if path.startswith("/api/"):
                self._send_json(404, {"ok": False, "error": "not_found"})
                return

            self._serve_static_asset(path)
        except _CLIENT_DISCONNECT_ERRORS as exc:
            logger.debug("Client disconnected during GET %s: %s", path, exc)
            self.close_connection = True
        except Exception:
            logger.exception("Unhandled GET error on %s", path)
            self._send_json(
                500,
                {
                    "ok": False,
                    "error": "internal_error",
                    "detail": "Internal server error.",
                },
            )

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_host_header():
            return

        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        try:
            # 1. Internal launcher IPC endpoints (X-Instance-Secret auth)
            if path == "/internal/mint-token":
                if not self._require_internal_secret():
                    return
                token = self.app.sessions.mint_one_time_token()
                host_display = (
                    "127.0.0.1"
                    if self.app.bind_host in ("0.0.0.0", "::", "")
                    else self.app.bind_host
                )
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "token": token,
                        "url": f"http://{host_display}:{self.app.port}/?token={token}",
                    },
                )
                return

            if path == "/internal/shutdown":
                if not self._require_internal_secret():
                    return
                self._send_json(200, {"ok": True, "stopping": True})
                threading.Thread(target=self.app.stop, daemon=True, name="deadman-shutdown").start()
                return

            # 2. Headless login (exempt from session/CSRF; enforces JSON + same-origin)
            if path == "/api/auth/login":
                if not self._check_login_content_type_and_origin():
                    return
                if not self.app.login_limiter.allow(self._client_ip()):
                    self._send_json(
                        429,
                        {
                            "ok": False,
                            "error": "rate_limited",
                            "detail": "Too many login attempts.",
                        },
                    )
                    return
                body, err = self._read_json_body()
                if err is not None:
                    self._send_json(err[0], err[1])
                    return
                assert body is not None
                status, payload, session = self.app.handle_auth_login(body)
                extra = [self._cookie_header_for_session(session)] if session is not None else None
                self._send_json(status, payload, extra_headers=extra)
                return

            body, err = self._read_json_body()
            if err is not None:
                self._send_json(err[0], err[1])
                return
            assert body is not None

            # 3. External machine keepalive webhook (Bearer token auth, exempt from session/CSRF)
            if path == "/api/webhooks/keepalive":
                if not self.app.keepalive_limiter.allow(self._client_ip()):
                    self._send_json(
                        429,
                        {
                            "ok": False,
                            "error": "rate_limited",
                            "detail": "Keepalive rate limit exceeded.",
                        },
                    )
                    return
                auth_header = self.headers.get("Authorization", "")
                status, payload = self.app.handle_webhook_keepalive(auth_header, body)
                self._send_json(status, payload)
                return

            # 4. All remaining POST /api/* strictly require session cookie + X-CSRF-Token
            if not path.startswith("/api/"):
                self._send_json(404, {"ok": False, "error": "not_found"})
                return

            session = self._require_post_session_and_csrf()
            if session is None:
                return

            if path == "/api/auth/logout":
                self.app.sessions.revoke_session(session.session_id)
                self._send_json(
                    200,
                    {"ok": True, "logged_out": True},
                    extra_headers=[self._clear_session_cookie_header()],
                )
                return

            status, payload = self.app.dispatch_api_post(path, body)
            self._send_json(status, payload)
        except _CLIENT_DISCONNECT_ERRORS as exc:
            logger.debug("Client disconnected during POST %s: %s", path, exc)
            self.close_connection = True
        except Exception:
            logger.exception("Unhandled POST error on %s", path)
            self._send_json(
                500,
                {
                    "ok": False,
                    "error": "internal_error",
                    "detail": "Internal server error.",
                },
            )


class DeadmanWebServer:
    """High-level Web Console backend coordinating controller, auth, jobs, and demo mode."""

    def __init__(
        self,
        cfg: DeadmanConfig,
        *,
        config_path: Optional[Union[str, Path]] = None,
        bind_host: Optional[str] = None,
        port: Optional[int] = None,
        demo_mode: Optional[bool] = None,
        headless_auth_token: Optional[str] = None,
        ui_dir: Optional[Path] = None,
        controller: Optional[DeadmanController] = None,
        secret_store: Optional[SecretStore] = None,
        scheduler_provider: Optional[SchedulerProvider] = None,
        popup_provider: Optional[PopupProvider] = None,
        github_transport: Optional[Any] = None,
        webhook_transport: Optional[Any] = None,
        write_meta_file: bool = True,
    ) -> None:
        self.cfg = cfg
        self.config_path: Optional[Path] = (
            Path(config_path).expanduser().resolve() if config_path is not None else None
        )
        self.demo_mode: bool = (
            bool(demo_mode) if demo_mode is not None else bool(cfg.profile.demo_mode)
        )
        self.bind_host: str = (
            bind_host if bind_host is not None else cfg.web.bind_host
        ).strip() or "127.0.0.1"
        self._requested_port: int = int(port if port is not None else cfg.web.port)
        self.allowed_hosts: frozenset[str] = build_allowed_hosts(cfg, bind_host=self.bind_host)
        self.ui_dir: Path = Path(ui_dir) if ui_dir is not None else get_bundle_ui_dir()
        self.write_meta_file: bool = bool(write_meta_file)

        self._github_transport = github_transport
        self._webhook_transport = webhook_transport
        self._state_lock = threading.RLock()
        self._remote_cache_lock = threading.Lock()
        self._remote_cache: Optional[Tuple[float, RemoteRepoSnapshot]] = None
        self._remote_cache_gen: int = 0
        self._remote_cache_populated_gen: int = -1
        self._remote_refresh_inflight: Optional[threading.Event] = None
        self._tasks_cache_lock = threading.Lock()
        self._tasks_cache: Optional[
            Tuple[float, List[Dict[str, Any]], Dict[str, Any]]
        ] = None
        self._tasks_cache_gen: int = 0
        self._tasks_cache_populated_gen: int = -1
        self._tasks_refresh_inflight: Optional[threading.Event] = None
        self._discover_cache_lock = threading.Lock()
        self._discover_cache: Dict[
            Tuple[str, str, bool], Tuple[float, int, Dict[str, Any]]
        ] = {}
        self._discover_cache_gen: int = 0

        self.instance_secret: str = secrets.token_urlsafe(32)
        self.sessions = SessionManager()
        self.jobs = JobManager()
        self.login_limiter = SlidingWindowRateLimiter(max_requests=12, window_seconds=60.0)
        self.keepalive_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60.0)

        self.secret_store: SecretStore = secret_store or (
            controller.secret_store
            if controller is not None
            else create_default_secret_store(cfg.resolve_path(cfg.secrets_dir))
        )
        self._explicit_auth_token: Optional[str] = (
            headless_auth_token.strip()
            if headless_auth_token and headless_auth_token.strip()
            else None
        )

        self.demo: Optional[DemoBackend] = DemoBackend(cfg) if self.demo_mode else None

        if controller is not None:
            self.controller: Optional[DeadmanController] = controller
        elif not self.demo_mode:
            gh_client = (
                GitHubSyncClient(
                    cfg,
                    secret_store=self.secret_store,
                    transport=self._github_transport,
                )
                if cfg.github.repo.strip()
                else None
            )
            self.controller = DeadmanController(
                cfg,
                config_path=self.config_path,
                secret_store=self.secret_store,
                github_sync=gh_client,
                popup_provider=popup_provider,
            )
        else:
            self.controller = None

        self.scheduler_provider: SchedulerProvider = (
            scheduler_provider
            or create_scheduler_provider(pid_file=cfg.resolve_path(cfg.state_dir) / "daemon.pid")
        )
        self._popup_provider_override: Optional[PopupProvider] = popup_provider

        self._httpd: Optional[_DeadmanHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._meta_path: Optional[Path] = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._requested_port

    @property
    def base_url(self) -> str:
        host = "127.0.0.1" if self.bind_host in ("0.0.0.0", "::", "") else self.bind_host
        return f"http://{host}:{self.port}"

    def is_headless_auth_required(self) -> bool:
        if self.demo_mode:
            return False
        if self.cfg.web.headless_auth_enabled:
            return True
        return not is_loopback_host(self.bind_host)

    def _reserved_non_webhook_secret_keys(
        self, cfg: Optional[DeadmanConfig] = None
    ) -> frozenset[str]:
        return _reserved_non_webhook_secret_keys_for_cfg(cfg or self.cfg)

    def ensure_headless_auth_token(self) -> Optional[str]:
        """Return configured headless auth token, preferring SecretStore over cached fallback."""
        with self._state_lock:
            key = self.cfg.web.auth_token_secret_key
            stored = self.secret_store.get(key)
            if stored and stored.strip():
                cleaned = stored.strip()
                if self._explicit_auth_token and self._explicit_auth_token != cleaned:
                    self._explicit_auth_token = None
                return cleaned
            if self._explicit_auth_token:
                return self._explicit_auth_token
            if self.is_headless_auth_required():
                generated = secrets.token_urlsafe(24)
                try:
                    self.secret_store.set(key, generated)
                except Exception:
                    self._explicit_auth_token = generated
                    return generated
                if not (self.secret_store.get(key) or "").strip():
                    self._explicit_auth_token = generated
                return generated
            return None

    def _invalidate_remote_cache(self) -> None:
        with self._remote_cache_lock:
            self._remote_cache = None
            self._remote_cache_gen += 1

    def _invalidate_tasks_cache(self) -> None:
        with self._tasks_cache_lock:
            self._tasks_cache = None
            self._tasks_cache_gen += 1

    def _invalidate_discover_cache(self) -> None:
        with self._discover_cache_lock:
            self._discover_cache.clear()
            self._discover_cache_gen += 1

    def _snapshot_github_sync(self) -> Optional[GitHubSyncClient]:
        ctrl = self.controller
        if ctrl is None:
            return None
        with ctrl._state_lock:
            return ctrl.github_sync

    def _rebuild_controller_for_cfg(self) -> None:
        if self.demo_mode or self.controller is None:
            return
        from astrbot_deadman.core.notifier import NotificationHub
        from astrbot_deadman.core.popup import create_popup_provider

        ctrl = self.controller
        with self._state_lock:
            with ctrl._state_lock:
                self.allowed_hosts = build_allowed_hosts(self.cfg, bind_host=self.bind_host)
                ctrl.cfg = self.cfg
                if self.cfg.github.repo.strip():
                    ctrl.github_sync = GitHubSyncClient(
                        self.cfg,
                        secret_store=self.secret_store,
                        transport=self._github_transport,
                    )
                else:
                    ctrl.github_sync = None
                ctrl.notifier = NotificationHub.from_config(
                    self.cfg,
                    secret_store=self.secret_store,
                    transport=self._webhook_transport,
                )
                if hasattr(ctrl, "_build_default_activity_provider"):
                    ctrl.activity_provider = ctrl._build_default_activity_provider()
                if self._popup_provider_override is not None:
                    ctrl.popup_provider = self._popup_provider_override
                else:
                    ctrl.popup_provider = create_popup_provider(
                        notify_cb=None,
                        check_cancelled=ctrl._is_active_confirm_cancelled,
                        repo=self.cfg.github.repo,
                        repo_url=ctrl._repo_url(),
                    )
                self._invalidate_remote_cache()
                self._invalidate_discover_cache()

    def _get_remote_snapshot(self, *, refresh: bool = False) -> Optional[RemoteRepoSnapshot]:
        gh = self._snapshot_github_sync()
        if gh is None:
            return None
        min_gen = -1
        if refresh:
            with self._remote_cache_lock:
                self._remote_cache = None
                self._remote_cache_gen += 1
                min_gen = self._remote_cache_gen
        while True:
            now = time.monotonic()
            with self._remote_cache_lock:
                if self._remote_cache is not None:
                    ts, cached = self._remote_cache
                    if not refresh and (now - ts) < REMOTE_CACHE_TTL_SECONDS:
                        return cached
                    if refresh and self._remote_cache_populated_gen >= min_gen:
                        return cached
                if self._remote_refresh_inflight is not None:
                    wait_ev = self._remote_refresh_inflight
                    is_leader = False
                else:
                    wait_ev = threading.Event()
                    self._remote_refresh_inflight = wait_ev
                    start_gen = self._remote_cache_gen
                    fetch_started_at = now
                    is_leader = True

            if not is_leader:
                wait_ev.wait(timeout=30.0)
                gh = self._snapshot_github_sync()
                if gh is None:
                    return None
                continue

            try:
                snap = gh.inspect_remote()
                with self._remote_cache_lock:
                    if self._remote_cache_gen == start_gen:
                        self._remote_cache = (fetch_started_at, snap)
                        self._remote_cache_populated_gen = start_gen
                return snap
            finally:
                with self._remote_cache_lock:
                    if self._remote_refresh_inflight is wait_ev:
                        self._remote_refresh_inflight = None
                    wait_ev.set()

    def _get_tasks_and_autostart(
        self, *, refresh: bool = False
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """Return cached (60s TTL) scheduled tasks and web_autostart inspection results."""
        min_gen = -1
        if refresh:
            with self._tasks_cache_lock:
                self._tasks_cache = None
                self._tasks_cache_gen += 1
                min_gen = self._tasks_cache_gen
        while True:
            now = time.monotonic()
            with self._tasks_cache_lock:
                if self._tasks_cache is not None:
                    ts, cached_tasks, cached_web = self._tasks_cache
                    if not refresh and (now - ts) < TASKS_CACHE_TTL_SECONDS:
                        return [dict(t) for t in cached_tasks], dict(cached_web)
                    if refresh and self._tasks_cache_populated_gen >= min_gen:
                        return [dict(t) for t in cached_tasks], dict(cached_web)
                if self._tasks_refresh_inflight is not None:
                    wait_ev = self._tasks_refresh_inflight
                    is_leader = False
                else:
                    wait_ev = threading.Event()
                    self._tasks_refresh_inflight = wait_ev
                    start_gen = self._tasks_cache_gen
                    fetch_started_at = now
                    is_leader = True

            if not is_leader:
                wait_ev.wait(timeout=30.0)
                continue

            try:
                inspect_ok = True
                try:
                    tasks = _normalize_task_entries(self.scheduler_provider.inspect())
                except Exception as exc:
                    inspect_ok = False
                    tasks = [
                        {
                            "name": "scheduler",
                            "state": f"error: {exc}",
                            "last_run": "",
                            "next_run": "",
                        }
                    ]
                web_autostart = self._inspect_web_autostart()
                if inspect_ok:
                    with self._tasks_cache_lock:
                        if self._tasks_cache_gen == start_gen:
                            self._tasks_cache = (
                                fetch_started_at,
                                [dict(t) for t in tasks],
                                dict(web_autostart),
                            )
                            self._tasks_cache_populated_gen = start_gen
                return [dict(t) for t in tasks], dict(web_autostart)
            finally:
                with self._tasks_cache_lock:
                    if self._tasks_refresh_inflight is wait_ev:
                        self._tasks_refresh_inflight = None
                    wait_ev.set()

    def _serialize_config_with_flags(self) -> Dict[str, Any]:
        with self._state_lock:
            cfg = self.cfg
            cfg_dict = cfg.to_dict()
        reserved_im_keys = _reserved_non_im_secret_keys_for_cfg(cfg)
        reserved_wh_keys = _reserved_non_webhook_secret_keys_for_cfg(cfg)
        has_astrbot_key = bool(_resolve_astrbot_openapi_key(cfg, self.secret_store))
        notif_dict = cfg_dict.get("notifications")
        if isinstance(notif_dict, dict):
            notif_dict["webhooks"] = _serialize_webhook_targets(
                notif_dict.get("webhooks") or (),
                self.secret_store.get,
                reserved_keys=reserved_wh_keys,
            )
            notif_dict["post_release_contacts"] = _serialize_webhook_targets(
                notif_dict.get("post_release_contacts") or (),
                self.secret_store.get,
                reserved_keys=reserved_wh_keys,
            )
            notif_dict["post_release_im_targets"] = _serialize_im_targets(
                notif_dict.get("post_release_im_targets") or (),
                self.secret_store.get,
                default_astrbot_api_url=cfg.notifications.astrbot_im.api_url,
                default_astrbot_has_key=has_astrbot_key,
                reserved_keys=reserved_im_keys,
            )
        detected_proxy = detect_system_proxy()
        try:
            effective_proxy = resolve_github_proxy(cfg.github.proxy_mode, cfg.github.proxy_url)
        except ValueError:
            effective_proxy = ""
        has_flags = {
            "has_github_pat": bool(self.secret_store.exists(cfg.github.token_secret_key)),
            "has_smtp_password": bool(
                self.secret_store.exists(cfg.notifications.email.password_secret_key)
            ),
            "has_archive_passphrase": bool(
                self.secret_store.exists(cfg.archive.encryption_passphrase_key)
            ),
            "has_webhook_keepalive_token": bool(
                self.secret_store.exists(cfg.activity.webhook_keepalive_token_key)
            ),
            "has_astrbot_openapi_key": bool(
                self.secret_store.exists(cfg.notifications.astrbot_im.openapi_key_secret)
            ),
            "has_console_auth_token": bool(
                self.secret_store.exists(cfg.web.auth_token_secret_key)
            ),
        }
        cfg_dict.update(has_flags)
        cfg_dict["detected_system_proxy"] = detected_proxy
        cfg_dict["effective_proxy"] = effective_proxy or "direct"
        return cfg_dict

    def _read_message_state(self, *, refresh: bool = False) -> Dict[str, Any]:
        with self._state_lock:
            cfg = self.cfg
        local_msg_path = cfg.resolve_path(cfg.state_dir) / "MESSAGE.md"
        gh = self._snapshot_github_sync()
        if refresh and gh is not None:
            try:
                tok, _src = gh.resolve_token()
                repo = validate_repo_slug(cfg.github.repo)
                content, _sha, status, _detail = gh._fetch_repo_file_content(
                    repo, "MESSAGE.md", tok
                )
                if status == 200 and content is not None:
                    return {"text": content, "source": "remote"}
            except Exception:
                pass
        if local_msg_path.is_file():
            try:
                return {"text": local_msg_path.read_text(encoding="utf-8-sig"), "source": "local"}
            except OSError:
                pass
        default_msg = (
            DEFAULT_MESSAGE_EN
            if str(cfg.profile.language).lower().startswith("en")
            else DEFAULT_MESSAGE_ZH
        )
        return {"text": default_msg, "source": "default"}

    def _read_audit_state(self) -> Dict[str, Any]:
        audit_path = (
            self.cfg.resolve_path(self.cfg.archive.output_dir) / self.cfg.archive.audit_report_name
        )
        if audit_path.is_file():
            try:
                raw = json.loads(audit_path.read_text(encoding="utf-8-sig"))
                if isinstance(raw, Mapping):
                    report = AuditReport.from_dict(raw)
                    return {"available": True, **report.to_dict()}
            except Exception:
                pass
        return {
            "available": False,
            "passed": False,
            "total_hits": 0,
            "scanned_files": 0,
            "scanned_sqlite_files": 0,
            "encrypted": False,
            "private_chat_policy": self.cfg.archive.astrbot.private_chat_policy,
            "retained_private_chat_count": 0,
            "gates": [],
            "created_at_utc": None,
        }

    def _compute_backup_size_bytes(self) -> int:
        out_dir = self.cfg.resolve_path(self.cfg.archive.output_dir)
        if not out_dir.is_dir():
            return 0
        archive_base = self.cfg.archive.archive_name
        total = 0
        for child in out_dir.iterdir():
            if not child.is_file():
                continue
            name = child.name
            if name == archive_base or name.startswith(archive_base + "."):
                try:
                    total += child.stat().st_size
                except OSError:
                    continue
        return total

    def get_unauthenticated_bootstrap(self) -> Dict[str, Any]:
        return {
            "ok": True,
            "csrf_token": "",
            "auth_required": True,
            "demo_mode": self.demo_mode,
            "version": __version__,
            "platform": sys.platform,
            "needs_onboarding": False,
            "profile": {
                "brand_name": self.cfg.profile.brand_name,
                "bot_name": self.cfg.profile.bot_name,
                "language": self.cfg.profile.language,
            },
        }

    def handle_bootstrap(self, *, csrf_token: str, refresh: bool = False) -> Dict[str, Any]:
        if self.demo is not None:
            return self.demo.bootstrap_payload(
                csrf_token=csrf_token,
                active_job=self.jobs.active_job_summary(),
            )

        assert self.controller is not None
        status_raw = self.controller.get_status(
            include_remote=False,
            include_live_activity=True,
        )
        signal_dicts = list(status_raw.get("activity_signals") or [])

        last_backup_utc = status_raw["backup"]["last_backup_sync_utc"]
        next_backup_due_utc: Optional[str] = None
        if last_backup_utc:
            dt = parse_utc_datetime(last_backup_utc)
            if dt is not None:
                next_backup_due_utc = format_utc_datetime(
                    dt + timedelta(days=int(self.cfg.timing.backup_interval_days))
                )

        status_payload = {
            "armed": bool(status_raw["armed"]),
            "paused": bool(status_raw["paused"]),
            "trigger_locked": bool(status_raw["trigger_locked"]),
            "triggered_public_utc": status_raw["triggered_public_utc"],
            "snoozed": bool(status_raw["snoozed"]),
            "snooze_until_utc": status_raw["snooze_until_utc"],
            "stage": status_raw["stage"],
            "idle_hours": status_raw["idle_hours"],
            "warning_hours": float(self.cfg.timing.warning_hours),
            "trigger_hours": float(self.cfg.timing.trigger_hours),
            "popup_seconds": int(self.cfg.timing.popup_seconds),
            "snooze_hours": float(self.cfg.timing.snooze_hours),
            "cloud_grace_minutes": int(self.cfg.timing.cloud_grace_minutes),
            "backup_interval_days": int(self.cfg.timing.backup_interval_days),
            "cloud_check_interval_hours": int(self.cfg.timing.cloud_check_interval_hours),
            "remaining_to_warning_hours": status_raw["remaining_to_warning_hours"],
            "remaining_to_trigger_hours": status_raw["remaining_to_trigger_hours"],
            "last_alive_utc": status_raw["last_alive_utc"],
            "last_alive_source": status_raw["last_alive_source"],
            "last_backup_utc": last_backup_utc,
            "next_backup_due_utc": next_backup_due_utc,
            "last_backup_sha256": status_raw["backup"]["last_backup_sha256"],
            "last_backup_size_bytes": self._compute_backup_size_bytes(),
            "last_backup_audit_passed": bool(status_raw["backup"]["last_backup_audit_passed"]),
            "last_cloud_sync_utc": status_raw["cloud"]["last_cloud_sync_utc"],
            "last_error": status_raw["last_error"],
            "activity_signals": signal_dicts,
        }

        snap = self._get_remote_snapshot(refresh=refresh)
        if snap is not None:
            repo_payload: Dict[str, Any] = {
                "slug": self.cfg.github.repo,
                "branch": self.cfg.github.branch,
                "reachable": snap.reachable,
                "is_private": snap.is_private,
                "has_cloud_release_secret": snap.has_cloud_release_secret,
                "has_cloud_notify_secret": snap.has_cloud_notify_secret,
                "has_post_release_secret": snap.has_post_release_secret,
                "github_auth_source": snap.github_auth_source,
                "workflow_state": snap.workflow_state,
                "last_workflow_run_utc": snap.last_workflow_run_utc,
                "pat_expiry": snap.pat_expiry.to_dict() if snap.pat_expiry else None,
                "detail": snap.detail,
            }
        else:
            auth_src = (
                self.secret_store.source_of(self.cfg.github.token_secret_key)
                if hasattr(self.secret_store, "source_of")
                else (
                    "secret_store"
                    if self.secret_store.exists(self.cfg.github.token_secret_key)
                    else "none"
                )
            )
            repo_payload = {
                "slug": self.cfg.github.repo,
                "branch": self.cfg.github.branch,
                "reachable": False,
                "is_private": None,
                "has_cloud_release_secret": False,
                "has_cloud_notify_secret": False,
                "has_post_release_secret": False,
                "github_auth_source": auth_src,
                "workflow_state": "unconfigured",
                "last_workflow_run_utc": None,
                "pat_expiry": None,
                "detail": "GitHub repository not configured",
            }

        source_missing = (
            self.cfg.archive.adapter == "astrbot" and not self.cfg.archive.astrbot.data_dir.strip()
        ) or (
            self.cfg.archive.adapter == "folder" and not self.cfg.archive.folder.source_dir.strip()
        )
        needs_onboarding = (not self.cfg.github.repo.strip()) or source_missing

        tasks, web_autostart = self._get_tasks_and_autostart(refresh=refresh)

        return {
            "ok": True,
            "csrf_token": csrf_token,
            "auth_required": False,
            "demo_mode": False,
            "version": __version__,
            "platform": sys.platform,
            "needs_onboarding": needs_onboarding,
            "profile": {
                "brand_name": self.cfg.profile.brand_name,
                "bot_name": self.cfg.profile.bot_name,
                "language": self.cfg.profile.language,
            },
            "status": status_payload,
            "repo": repo_payload,
            "config": self._serialize_config_with_flags(),
            "cloud_post_release_summary": _compute_cloud_post_release_summary(
                self.cfg, self.secret_store.get
            ),
            "message": self._read_message_state(refresh=refresh),
            "audit": self._read_audit_state(),
            "tasks": tasks,
            "web_autostart": web_autostart,
            "active_job": self.jobs.active_job_summary(),
        }

    def _normalize_discover_cache_key(
        self,
        adapter: Optional[str],
        path: Optional[str],
        include_private: bool,
    ) -> Tuple[str, str, bool]:
        with self._state_lock:
            cfg = self.cfg
            chosen = (adapter or cfg.archive.adapter or "astrbot").strip().lower()
            raw_path = (path or "").strip()
            if not raw_path:
                raw_path = (
                    cfg.archive.astrbot.data_dir.strip()
                    if chosen == "astrbot"
                    else cfg.archive.folder.source_dir.strip()
                )
            if raw_path:
                try:
                    norm_path = str(cfg.resolve_path(raw_path))
                except OSError:
                    norm_path = raw_path
                if os.name == "nt":
                    norm_path = norm_path.lower()
            else:
                norm_path = ""
        return (chosen, norm_path, bool(include_private))

    def handle_discover(
        self,
        *,
        adapter: Optional[str] = None,
        path: Optional[str] = None,
        include_private: bool = False,
        refresh: bool = False,
    ) -> Tuple[int, Dict[str, Any]]:
        if self.demo is not None:
            chosen = (adapter or self.demo.cfg.archive.adapter or "astrbot").strip().lower()
            if chosen not in ("astrbot", "folder"):
                return 400, {
                    "ok": False,
                    "error": "invalid_adapter",
                    "detail": f"Unsupported adapter: {chosen}",
                }
            return 200, self.demo.discover_payload(
                adapter=chosen,
                include_private=include_private,
            )

        cache_key = self._normalize_discover_cache_key(adapter, path, include_private)
        now = time.monotonic()
        with self._discover_cache_lock:
            if refresh:
                self._discover_cache.pop(cache_key, None)
            else:
                cached_entry = self._discover_cache.get(cache_key)
                if cached_entry is not None:
                    ts, cached_status, cached_payload = cached_entry
                    if (now - ts) < DISCOVER_CACHE_TTL_SECONDS:
                        return cached_status, copy.deepcopy(cached_payload)
                    self._discover_cache.pop(cache_key, None)
            start_gen = self._discover_cache_gen
            fetch_ts = now

        with self._state_lock:
            cfg_snap = self.cfg
        try:
            candidates, summary = discover_source(
                cfg_snap,
                adapter_id=adapter,
                path_override=path,
                include_private_chats=include_private,
            )
        except ValueError as exc:
            return 400, {"ok": False, "error": "invalid_adapter", "detail": str(exc)}
        payload: Dict[str, Any] = {
            "ok": True,
            "candidates": candidates,
            "discovery": summary.to_dict(),
        }
        with self._discover_cache_lock:
            if self._discover_cache_gen == start_gen:
                cutoff = time.monotonic() - DISCOVER_CACHE_TTL_SECONDS
                expired_keys = [
                    k
                    for k, (entry_ts, _st, _pl) in self._discover_cache.items()
                    if entry_ts <= cutoff
                ]
                for k in expired_keys:
                    self._discover_cache.pop(k, None)
                while len(self._discover_cache) >= DISCOVER_CACHE_MAX_ENTRIES:
                    oldest_k = next(iter(self._discover_cache))
                    self._discover_cache.pop(oldest_k, None)
                self._discover_cache[cache_key] = (fetch_ts, 200, copy.deepcopy(payload))
        return 200, payload

    def handle_discover_group_members(
        self,
        *,
        platform_id: str,
        group_id: str,
        path: Optional[str] = None,
        limit: int = 50,
    ) -> Tuple[int, Dict[str, Any]]:
        clean_pid = (platform_id or "").strip()
        clean_gid = (group_id or "").strip()
        if not clean_gid:
            return 400, {
                "ok": False,
                "error": "missing_group_id",
                "detail": "Query parameter 'group_id' is required.",
            }
        if not clean_pid and ":" not in clean_gid:
            return 400, {
                "ok": False,
                "error": "missing_platform_id",
                "detail": "Query parameter 'platform_id' is required when group_id is not a UMO.",
            }

        cap = max(1, min(200, int(limit)))
        if self.demo is not None:
            return 200, self.demo.discover_group_members_payload(
                platform_id=clean_pid,
                group_id=clean_gid,
                limit=cap,
            )

        with self._state_lock:
            cfg = self.cfg
            raw_dir = (path or "").strip() or cfg.archive.astrbot.data_dir.strip()
            resolved_dir = cfg.resolve_path(raw_dir) if raw_dir else None

        if resolved_dir is None or not resolved_dir.is_dir():
            return 200, {
                "ok": True,
                "platform_id": clean_pid,
                "group_id": clean_gid,
                "members": [],
            }

        members = discover_group_recent_members(
            resolved_dir,
            clean_pid,
            clean_gid,
            limit=cap,
        )
        return 200, {
            "ok": True,
            "platform_id": clean_pid,
            "group_id": clean_gid,
            "members": members,
        }

    def handle_auth_login(
        self,
        body: Mapping[str, Any],
    ) -> Tuple[int, Dict[str, Any], Optional[SessionRecord]]:
        supplied = str(body.get("token") or "").strip()
        if not self.is_headless_auth_required():
            session = self.sessions.create_session()
            return 200, {"ok": True, "csrf_token": session.csrf_token}, session

        expected = self.ensure_headless_auth_token()
        if not expected:
            return (
                503,
                {
                    "ok": False,
                    "error": "auth_token_not_configured",
                    "detail": "Console auth token is not set.",
                },
                None,
            )
        if not supplied or not hmac.compare_digest(supplied, expected):
            return (
                401,
                {
                    "ok": False,
                    "error": "invalid_credentials",
                    "detail": "Invalid authentication token.",
                },
                None,
            )

        session = self.sessions.create_session()
        return 200, {"ok": True, "csrf_token": session.csrf_token}, session

    def handle_webhook_keepalive(
        self,
        auth_header: str,
        body: Mapping[str, Any],
    ) -> Tuple[int, Dict[str, Any]]:
        if self.demo is not None:
            if not auth_header.strip().lower().startswith("bearer "):
                return 401, {
                    "ok": False,
                    "error": "invalid_bearer_token",
                    "detail": "Bearer token required.",
                }
            supplied = auth_header.strip()[7:].strip()
            if not hmac.compare_digest(supplied, "demo-keepalive-token"):
                return 401, {
                    "ok": False,
                    "error": "invalid_bearer_token",
                    "detail": "Invalid Bearer token.",
                }
            self.demo.last_alive_dt = utc_now()
            self.demo.last_alive_source = str(body.get("source") or "webhook_keepalive")
            return 200, {
                "ok": True,
                "last_alive_utc": format_utc_datetime(self.demo.last_alive_dt),
                "last_alive_source": self.demo.last_alive_source,
                "demo_mode": True,
            }

        if not self.cfg.activity.webhook_keepalive_enabled:
            return 403, {
                "ok": False,
                "error": "webhook_keepalive_disabled",
                "detail": "Webhook keepalive is disabled in configuration.",
            }

        expected = (
            self.secret_store.get(self.cfg.activity.webhook_keepalive_token_key) or ""
        ).strip()
        if not expected:
            return 503, {
                "ok": False,
                "error": "webhook_token_not_configured",
                "detail": "Webhook keepalive token has not been configured in SecretStore.",
            }

        hdr = (auth_header or "").strip()
        if not hdr.lower().startswith("bearer "):
            return 401, {
                "ok": False,
                "error": "invalid_bearer_token",
                "detail": "Authorization: Bearer <token> required.",
            }
        supplied = hdr[7:].strip()
        if not supplied or not hmac.compare_digest(supplied, expected):
            return 401, {
                "ok": False,
                "error": "invalid_bearer_token",
                "detail": "Invalid Bearer token.",
            }

        assert self.controller is not None
        source = str(body.get("source") or "webhook_keepalive").strip()[:64] or "webhook_keepalive"
        note = str(body.get("note") or "").strip()[:160]
        res = self.controller.record_keepalive(source=source, push_cloud=True, note=note)
        if not res.ok:
            return 409 if res.trigger_locked else 500, {"ok": False, **res.to_dict()}
        return 200, {
            "ok": True,
            "last_alive_utc": res.last_alive_utc,
            "last_alive_source": res.last_alive_source,
            "pushed_to_cloud": res.pushed_to_cloud,
            "detail": res.detail,
        }

    def dispatch_api_post(self, path: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if path == "/api/discover":
            return self._handle_post_discover(body)
        if path == "/api/config":
            return self._handle_post_config(body)
        if path == "/api/message":
            return self._handle_post_message(body)
        if path == "/api/token":
            return self._handle_post_token(body)
        if path == "/api/crypto/passphrase":
            return self._handle_post_crypto_passphrase(body)
        if path == "/api/repo/bootstrap":
            return self._handle_post_repo_bootstrap(body)
        if path == "/api/action/keepalive":
            return self._handle_post_keepalive(body)
        if path == "/api/action/pause":
            return self._handle_post_pause(True)
        if path == "/api/action/resume":
            return self._handle_post_pause(False)
        if path == "/api/action/preview-popup":
            return self._handle_post_preview_popup(body)
        if path == "/api/action/test-notify":
            return self._handle_post_test_notify()
        if path == "/api/action/test-github":
            return self._handle_post_test_github(body)
        if path in ("/api/webhook/test", "/api/webhooks/test"):
            return self._handle_post_webhook_test(body)
        if path == "/api/im-target/test":
            return self._handle_post_im_target_test(body)
        if path == "/api/onebot/probe":
            return self._handle_post_onebot_probe(body)
        if path == "/api/workflow/enable":
            return self._handle_post_workflow_enable(body)
        if path == "/api/action/backup-sync":
            return self._handle_post_backup_sync(body)
        if path == "/api/arm":
            return self._handle_post_arm(body)
        if path == "/api/disarm":
            return self._handle_post_disarm(body)
        if path == "/api/unlock-trigger":
            return self._handle_post_unlock_trigger(body)
        if path == "/api/tasks":
            return self._handle_post_tasks_unified(body)
        if path == "/api/tasks/install":
            return self._handle_post_tasks(
                install=True,
                scope=str(body.get("scope") or "guardian").strip().lower(),
            )
        if path == "/api/tasks/uninstall":
            return self._handle_post_tasks(
                install=False,
                scope=str(body.get("scope") or "guardian").strip().lower(),
            )
        return 404, {"ok": False, "error": "not_found"}

    # --- Individual POST Handlers ---

    def _handle_post_discover(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        adapter = str(body.get("adapter") or "").strip() or None
        src_path = (
            str(body.get("path") or "").strip()
            or str(body.get("data_dir") or "").strip()
            or None
        )
        raw_inc = body.get("include_private", False)
        include_private = (
            raw_inc if isinstance(raw_inc, bool) else _parse_bool_flag(str(raw_inc))
        )
        raw_ref = body.get("refresh", False)
        refresh = raw_ref if isinstance(raw_ref, bool) else _parse_bool_flag(str(raw_ref))
        return self.handle_discover(
            adapter=adapter,
            path=src_path,
            include_private=include_private,
            refresh=refresh,
        )

    def _handle_post_config(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        sync_cloud = bool(body.get("sync_cloud", False))

        raw_secrets_in: Dict[str, str] = {}
        raw_secrets = body.get("secrets")
        if isinstance(raw_secrets, Mapping):
            for k, v in raw_secrets.items():
                if isinstance(v, str) and v.strip():
                    raw_secrets_in[str(k)] = v.strip()

        clean_patch = {k: v for k, v in body.items() if k not in COMPUTED_CONFIG_KEYS}
        if isinstance(clean_patch.get("config"), Mapping):
            clean_patch = {
                k: v for k, v in clean_patch["config"].items() if k not in COMPUTED_CONFIG_KEYS
            }

        if self.demo is not None:
            with self._state_lock:
                with self.demo._lock:
                    old_url_keys = _collect_existing_webhook_url_keys(self.demo.cfg)
                    old_im_keys = _collect_existing_im_token_keys(self.demo.cfg)
                    reserved_im_keys = _reserved_non_im_secret_keys_for_cfg(self.demo.cfg)
                    merged_dict = _deep_merge_dict(
                        self.demo.cfg.to_dict(),
                        clean_patch,
                        replace_paths=_CONFIG_REPLACE_PATHS,
                    )
                    try:
                        webhook_url_writes, active_url_keys = _prepare_webhook_targets_for_save(
                            merged_dict,
                            self.demo.cfg,
                            self._reserved_non_webhook_secret_keys(self.demo.cfg),
                        )
                        im_token_writes, active_im_keys = _prepare_im_targets_for_save(
                            merged_dict,
                            self.demo.cfg,
                            reserved_im_keys,
                            raw_secrets_in=raw_secrets_in,
                        )
                        new_cfg = DeadmanConfig.from_dict(
                            merged_dict, base_dir=self.demo.cfg.base_dir
                        )
                        new_cfg.validate()
                        post_reserved_wh = _reserved_non_webhook_secret_keys_for_cfg(new_cfg)
                        for wh_item in (
                            *new_cfg.notifications.webhooks,
                            *new_cfg.notifications.post_release_contacts,
                        ):
                            skey = (wh_item.secret_key or "").strip()
                            if skey and not _is_valid_webhook_secret_key(skey, post_reserved_wh):
                                raise ConfigValidationError(
                                    f"Webhook secret_key {skey!r} conflicts with "
                                    "a reserved secret key."
                                )
                    except ConfigValidationError as exc:
                        return 400, {
                            "ok": False,
                            "error": "validation_error",
                            "detail": str(exc),
                        }

                    for wk, wv in webhook_url_writes.items():
                        self.demo._webhook_urls[wk] = wv
                    for orphan_key in old_url_keys - active_url_keys:
                        if orphan_key.startswith(WEBHOOK_URL_SECRET_PREFIX):
                            self.demo._webhook_urls.pop(orphan_key, None)
                    for ik, iv in im_token_writes.items():
                        self.demo._im_tokens[ik] = iv
                    for orphan_im in old_im_keys - active_im_keys:
                        if orphan_im.startswith(IM_TOKEN_SECRET_PREFIX):
                            self.demo._im_tokens.pop(orphan_im, None)
                    if (
                        isinstance(clean_patch.get("notifications"), Mapping)
                        and "post_release_im_targets" in clean_patch["notifications"]
                    ):
                        self.demo._demo_im_default_label_customized = True
                    new_cfg.profile.demo_mode = True
                    self.demo.cfg = new_cfg
                    self.demo.sync_language_defaults()
                    self.cfg = new_cfg
                    demo_boot = self.demo.bootstrap_payload("", None)
                    demo_cfg_out = demo_boot["config"]
                    demo_pr_summary = demo_boot["cloud_post_release_summary"]
                    demo_detail = self.demo.tr(
                        "演示模式：配置仅在内存中更新（未写入磁盘）。",
                        "Demo mode: config updated in memory only.",
                    )
            return 200, {
                "ok": True,
                "demo_mode": True,
                "config": demo_cfg_out,
                "cloud_post_release_summary": demo_pr_summary,
                "cloud_synced": False,
                "cloud_detail": demo_detail,
            }

        gh_for_sync: Optional[GitHubSyncClient] = None
        hb_for_sync: Optional[HeartbeatState] = None
        wf_yaml_for_sync: Optional[str] = None

        with self._state_lock:
            ctrl = self.controller
            lock_ctx = ctrl._state_lock if ctrl is not None else self._state_lock
            with lock_ctx:
                old_url_keys = _collect_existing_webhook_url_keys(self.cfg)
                old_im_keys = _collect_existing_im_token_keys(self.cfg)
                reserved_keys = self._reserved_non_webhook_secret_keys(self.cfg)
                reserved_im_keys = _reserved_non_im_secret_keys_for_cfg(self.cfg)
                merged_dict = _deep_merge_dict(
                    self.cfg.to_dict(),
                    clean_patch,
                    replace_paths=_CONFIG_REPLACE_PATHS,
                )
                try:
                    webhook_url_writes, active_url_keys = _prepare_webhook_targets_for_save(
                        merged_dict,
                        self.cfg,
                        reserved_keys,
                    )
                    im_token_writes, active_im_keys = _prepare_im_targets_for_save(
                        merged_dict,
                        self.cfg,
                        reserved_im_keys,
                        raw_secrets_in=raw_secrets_in,
                    )
                    new_cfg = DeadmanConfig.from_dict(merged_dict, base_dir=self.cfg.base_dir)
                    new_cfg.validate()
                    post_reserved_wh = _reserved_non_webhook_secret_keys_for_cfg(new_cfg)
                    for wh_item in (
                        *new_cfg.notifications.webhooks,
                        *new_cfg.notifications.post_release_contacts,
                    ):
                        skey = (wh_item.secret_key or "").strip()
                        if skey and not _is_valid_webhook_secret_key(skey, post_reserved_wh):
                            raise ConfigValidationError(
                                f"Webhook secret_key {skey!r} conflicts with a reserved secret key."
                            )
                except ConfigValidationError as exc:
                    return 400, {"ok": False, "error": "validation_error", "detail": str(exc)}

                secret_updates: Dict[str, str] = {
                    k: v
                    for k, v in raw_secrets_in.items()
                    if not k.startswith(IM_TOKEN_SECRET_PREFIX)
                }
                for top_key, cfg_secret_key in (
                    ("smtp_password", new_cfg.notifications.email.password_secret_key),
                    ("webhook_keepalive_token", new_cfg.activity.webhook_keepalive_token_key),
                    ("astrbot_openapi_key", new_cfg.notifications.astrbot_im.openapi_key_secret),
                    ("console_auth_token", new_cfg.web.auth_token_secret_key),
                ):
                    val = body.get(top_key)
                    if isinstance(val, str) and val.strip():
                        secret_updates[cfg_secret_key] = val.strip()

                auth_key_old = self.cfg.web.auth_token_secret_key
                auth_key_new = new_cfg.web.auth_token_secret_key
                prev_auth_token = (
                    (self.secret_store.get(auth_key_old) or "").strip()
                    or self._explicit_auth_token
                )

                for sec_key, sec_val in secret_updates.items():
                    self.secret_store.set(sec_key, sec_val)
                for wh_key, wh_url in webhook_url_writes.items():
                    self.secret_store.set(wh_key, wh_url)
                for orphan_key in old_url_keys - active_url_keys:
                    if orphan_key.startswith(WEBHOOK_URL_SECRET_PREFIX):
                        try:
                            self.secret_store.delete(orphan_key)
                        except Exception:
                            pass
                for im_key, im_tok in im_token_writes.items():
                    self.secret_store.set(im_key, im_tok)
                for orphan_im in old_im_keys - active_im_keys:
                    if orphan_im.startswith(IM_TOKEN_SECRET_PREFIX):
                        try:
                            self.secret_store.delete(orphan_im)
                        except Exception:
                            pass

                rotated_auth = secret_updates.get(auth_key_new) or secret_updates.get(auth_key_old)
                if rotated_auth is not None:
                    self._explicit_auth_token = None
                    if prev_auth_token is None or not hmac.compare_digest(
                        prev_auth_token, rotated_auth
                    ):
                        self.sessions.revoke_all()

                old_interval = self.cfg.timing.cloud_check_interval_hours
                old_lang = self.cfg.profile.language
                self.cfg = new_cfg
                if self.config_path is not None:
                    save_config(self.cfg, self.config_path, validate=True)
                self._rebuild_controller_for_cfg()
                self._invalidate_discover_cache()

                if sync_cloud and ctrl is not None and ctrl.github_sync is not None:
                    gh_for_sync = ctrl.github_sync
                    state = ctrl.state_store.load()
                    now_iso = format_utc_datetime(utc_now()) or ""
                    hb_for_sync = ctrl._build_heartbeat_state(
                        state, now_iso=now_iso, updated_by="web_config_sync"
                    )
                    if (
                        self.cfg.timing.cloud_check_interval_hours != old_interval
                        or self.cfg.profile.language != old_lang
                    ):
                        wf_lang = "en" if self.cfg.profile.language == "en" else "zh"
                        wf_name = (
                            f"{self.cfg.profile.brand_name} Cloud Watchdog"
                            if wf_lang == "en"
                            else f"{self.cfg.profile.brand_name} 云端看门狗"
                        )
                        wf_yaml_for_sync = render_deadman_workflow(
                            workflow_name=wf_name,
                            interval_hours=self.cfg.timing.cloud_check_interval_hours,
                            lang=wf_lang,
                        )

        cloud_synced = False
        cloud_detail = ""
        if sync_cloud and gh_for_sync is not None and hb_for_sync is not None:
            hb_res = gh_for_sync.push_heartbeat(
                hb_for_sync, commit_message="chore(deadman): sync config thresholds [skip ci]"
            )
            cloud_synced = hb_res.ok
            cloud_detail = hb_res.detail
            if hb_res.ok and wf_yaml_for_sync is not None:
                wf_res = gh_for_sync.bootstrap_private_repo(
                    {".github/workflows/deadman-watch.yml": wf_yaml_for_sync},
                    commit_message="chore(deadman): update cloud watchdog schedule [skip ci]",
                )
                if not wf_res.ok:
                    cloud_detail = f"Heartbeat synced, workflow update skipped: {wf_res.detail}"

        return 200, {
            "ok": True,
            "config": self._serialize_config_with_flags(),
            "cloud_post_release_summary": _compute_cloud_post_release_summary(
                self.cfg, self.secret_store.get
            ),
            "cloud_synced": cloud_synced,
            "cloud_detail": cloud_detail,
        }

    def _handle_post_message(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        raw_text = body.get("text")
        if not isinstance(raw_text, str) or not raw_text.strip():
            return 400, {
                "ok": False,
                "error": "empty_message",
                "detail": "Message text must be non-empty.",
            }
        push_to_repo = bool(body.get("push_to_repo", True))
        text = raw_text.rstrip() + "\n"

        if self.demo is not None:
            src = "remote" if push_to_repo else "local"
            self.demo.set_message(text, source=src)
            return 200, {
                "ok": True,
                "demo_mode": True,
                "pushed": push_to_repo,
                "source": src,
                "message": {"text": text, "source": src},
                "detail": self.demo.tr(
                    "演示模式：留言仅在内存中更新。",
                    "Demo mode: updated message in memory only.",
                ),
            }

        local_msg_path = self.cfg.resolve_path(self.cfg.state_dir) / "MESSAGE.md"
        local_msg_path.parent.mkdir(parents=True, exist_ok=True)
        local_msg_path.write_text(text, encoding="utf-8", newline="\n")

        pushed = False
        detail = "Saved locally."
        gh = self._snapshot_github_sync()
        if push_to_repo and gh is not None:
            readme = render_vault_readme(self.cfg, text)
            res = gh.bootstrap_private_repo(
                {"MESSAGE.md": text, "README.md": readme},
                commit_message="chore(deadman): update owner message [skip ci]",
            )
            if not res.ok:
                return 502, {
                    "ok": False,
                    "error": "remote_push_failed",
                    "pushed": False,
                    "detail": f"Saved locally, but remote push failed: {res.detail}",
                    "message": {"text": text, "source": "local"},
                }
            pushed = True
            detail = "Saved locally and pushed MESSAGE.md & README.md to private repository."

        src = "remote" if pushed else "local"
        return 200, {
            "ok": True,
            "pushed": pushed,
            "source": src,
            "detail": detail,
            "message": {"text": text, "source": src},
        }

    def _handle_post_token(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        token = str(body.get("token") or "").strip()
        sync_release = bool(body.get("sync_github_secret", True))
        sync_cloud_notify = bool(body.get("sync_cloud_notify", False))
        sync_post_release = bool(body.get("sync_post_release", False))

        if self.demo is not None:
            if token:
                self.demo.has_github_pat = True
            snap = self.demo.bootstrap_payload("", None)["repo"]
            demo_synced: Dict[str, Any] = {}
            demo_pr_meta: Dict[str, int] = {}
            if sync_release:
                demo_synced[SECRET_RELEASE_TOKEN] = {
                    "ok": True,
                    "detail": self.demo.tr(
                        "演示模式模拟同步完成",
                        "Demo mode simulated sync",
                    ),
                }
            if sync_post_release:
                c_wh = 0
                s_wh = 0
                reserved_demo_wh = _reserved_non_webhook_secret_keys_for_cfg(self.demo.cfg)
                configured_demo_urls = _collect_existing_webhook_url_keys(self.demo.cfg)
                for wh_t in self.demo.cfg.notifications.post_release_contacts:
                    if not wh_t.enabled:
                        continue
                    r_url = wh_t.url.strip()
                    uk = wh_t.url_secret_key.strip()
                    if (
                        not r_url
                        and uk
                        and _is_valid_webhook_url_secret_key(
                            uk, reserved_demo_wh, configured_demo_urls
                        )
                    ):
                        r_url = (self.demo._webhook_urls.get(uk) or "").strip()
                    if not r_url:
                        continue
                    eff_u = _resolve_webhook_effective_url(wh_t.provider, r_url, "")
                    if is_cloud_syncable_url(eff_u, require_https=True):
                        c_wh += 1
                    else:
                        s_wh += 1
                default_ab_url, _ = _strip_access_token_from_url(
                    self.demo.cfg.notifications.astrbot_im.api_url
                )
                c_im = 0
                s_im = 0
                for im_t in self.demo.cfg.notifications.post_release_im_targets:
                    if not im_t.enabled:
                        continue
                    c_ep, _ = _strip_access_token_from_url(im_t.endpoint_url)
                    if not c_ep and im_t.engine == "astrbot_openapi":
                        c_ep = default_ab_url
                    if is_cloud_syncable_url(c_ep, require_https=True):
                        c_im += 1
                    else:
                        s_im += 1
                demo_pr_meta = {
                    "cloud_syncable_im_targets": c_im,
                    "skipped_local_only_im_targets": s_im,
                    "cloud_syncable_webhooks": c_wh,
                    "skipped_local_only_webhooks": s_wh,
                }
                demo_synced[SECRET_POST_RELEASE] = {
                    "ok": True,
                    "detail": self.demo.tr(
                        "演示模式模拟同步完成",
                        "Demo mode simulated sync",
                    ),
                    **demo_pr_meta,
                }
            resp_demo: Dict[str, Any] = {
                "ok": True,
                "demo_mode": True,
                "stored": bool(token),
                "synced_secrets": demo_synced,
                "repo": snap,
                "pat_expiry": snap["pat_expiry"],
            }
            if demo_pr_meta:
                resp_demo.update(demo_pr_meta)
            return 200, resp_demo

        stored = False
        if token:
            self.secret_store.set(self.cfg.github.token_secret_key, token)
            clear_pat_no_secrets_scope_cache()
            stored = True
            self._rebuild_controller_for_cfg()

        active_token = (
            token or (self.secret_store.get(self.cfg.github.token_secret_key) or "").strip()
        )
        if not active_token:
            return 400, {
                "ok": False,
                "error": "missing_token",
                "detail": "Provide a GitHub Personal Access Token.",
            }

        synced: Dict[str, Any] = {}
        pr_sync_meta: Dict[str, int] = {}
        repo_dict: Optional[Dict[str, Any]] = None
        pat_expiry_dict: Optional[Dict[str, Any]] = None

        gh = self._snapshot_github_sync()
        if gh is not None:
            if sync_release:
                res = gh.set_actions_secret(SECRET_RELEASE_TOKEN, active_token)
                synced[SECRET_RELEASE_TOKEN] = res.to_dict()
            if sync_cloud_notify:
                try:
                    bundle = build_cloud_notify_bundle(
                        self.cfg, self.secret_store, post_release=False
                    )
                except CloudSecretBundleTooLargeError as exc:
                    return 400, exc.to_dict()
                res = gh.set_actions_secret(
                    SECRET_CLOUD_NOTIFY, json.dumps(bundle, ensure_ascii=False)
                )
                synced[SECRET_CLOUD_NOTIFY] = res.to_dict()
            if sync_post_release:
                try:
                    bundle = build_cloud_notify_bundle(
                        self.cfg, self.secret_store, post_release=True
                    )
                except CloudSecretBundleTooLargeError as exc:
                    return 400, exc.to_dict()
                bundle_meta = (
                    bundle.get("meta") if isinstance(bundle.get("meta"), Mapping) else {}
                )
                pr_sync_meta = {
                    "cloud_syncable_im_targets": int(
                        bundle_meta.get("cloud_syncable_im_targets", 0)
                    ),
                    "skipped_local_only_im_targets": int(
                        bundle_meta.get("skipped_local_only_im_targets", 0)
                    ),
                    "cloud_syncable_webhooks": int(
                        bundle_meta.get("cloud_syncable_webhooks", 0)
                    ),
                    "skipped_local_only_webhooks": int(
                        bundle_meta.get("skipped_local_only_webhooks", 0)
                    ),
                }
                res = gh.set_actions_secret(
                    SECRET_POST_RELEASE, json.dumps(bundle, ensure_ascii=False)
                )
                synced[SECRET_POST_RELEASE] = {
                    **res.to_dict(),
                    **pr_sync_meta,
                }

            self._invalidate_remote_cache()
            snap = self._get_remote_snapshot(refresh=True)
            if snap is not None:
                repo_dict = {
                    "slug": self.cfg.github.repo,
                    "branch": self.cfg.github.branch,
                    **snap.to_dict(),
                }
                pat_expiry_dict = snap.pat_expiry.to_dict() if snap.pat_expiry else None

        all_sync_ok = all(item.get("ok", False) for item in synced.values()) if synced else True
        resp_payload: Dict[str, Any] = {
            "ok": all_sync_ok,
            "stored": stored,
            "synced_secrets": synced,
            "repo": repo_dict,
            "pat_expiry": pat_expiry_dict,
            "detail": (
                "Token saved and secrets synchronized."
                if all_sync_ok
                else "Token saved, but one or more Actions secrets failed to sync."
            ),
        }
        if pr_sync_meta:
            resp_payload.update(pr_sync_meta)
        return 200, resp_payload

    def _handle_post_crypto_passphrase(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        clear = bool(body.get("clear", False))
        if clear:
            if self.demo is not None:
                self.demo.has_archive_passphrase = False
            else:
                self.secret_store.delete(self.cfg.archive.encryption_passphrase_key)
            return 200, {
                "ok": True,
                "cleared": True,
                "has_passphrase": False,
                "strength": None,
            }

        raw_pass = body.get("passphrase")
        if not isinstance(raw_pass, str):
            return 400, {
                "ok": False,
                "error": "invalid_passphrase",
                "detail": "Passphrase must be a string.",
            }

        strength = assess_passphrase_strength(raw_pass)
        if not strength["ok"]:
            return 400, {
                "ok": False,
                "error": "weak_passphrase",
                "detail": "; ".join(strength.get("warnings") or ["Passphrase rejected."]),
                "strength": strength,
            }

        if self.demo is not None:
            self.demo.has_archive_passphrase = True
        else:
            self.secret_store.set(self.cfg.archive.encryption_passphrase_key, raw_pass)

        return 200, {
            "ok": True,
            "cleared": False,
            "has_passphrase": True,
            "strength": strength,
        }

    def _handle_post_repo_bootstrap(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        repo = str(body.get("repo") or self.cfg.github.repo or "").strip()
        if self.demo is not None:
            try:
                clean_repo = validate_repo_slug(repo)
            except ValueError as exc:
                return 400, {"ok": False, "error": "invalid_repo", "detail": str(exc)}
            self.demo.cfg.github.repo = clean_repo
            if body.get("message"):
                self.demo.set_message(str(body["message"]), source="remote")
            return 200, {
                "ok": True,
                "demo_mode": True,
                "repo": clean_repo,
                "files_bootstrapped": [
                    ".github/workflows/deadman-watch.yml",
                    ".gitignore",
                    "MESSAGE.md",
                    "README.md",
                    "state/cloud_state.json",
                    "state/heartbeat.json",
                ],
                "detail": self.demo.tr(
                    "演示模式：已模拟初始化私有延续仓库。",
                    "Demo mode: simulated private repo bootstrap.",
                ),
            }

        status, payload = bootstrap_private_repository(
            self.cfg,
            repo=repo,
            secret_store=self.secret_store,
            token=str(body.get("token") or "").strip() or None,
            message=str(body.get("message") or "") or None,
            interval_hours=int(body["interval_hours"])
            if body.get("interval_hours") is not None
            else None,
            lang=str(body.get("lang") or "") or None,
            sync_secrets=bool(body.get("sync_secrets", True)),
            sync_cloud_notify=bool(body.get("sync_cloud_notify", False)),
            sync_post_release=bool(body.get("sync_post_release", False)),
            config_path=self.config_path,
            github_transport=self._github_transport,
        )
        if status == 200:
            self._rebuild_controller_for_cfg()
        return status, payload

    def _handle_post_keepalive(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        note = str(body.get("note") or "").strip()[:160]
        if self.demo is not None:
            if self.demo.trigger_locked:
                return 409, {
                    "ok": False,
                    "error": "trigger_locked",
                    "detail": self.demo.tr(
                        "演示模式：触发后只读锁定已激活。",
                        "Demo trigger lock is active.",
                    ),
                }
            self.demo.last_alive_dt = utc_now()
            self.demo.last_alive_source = "web_console"
            return 200, {
                "ok": True,
                "demo_mode": True,
                "action": "keepalive",
                "last_alive_utc": format_utc_datetime(self.demo.last_alive_dt),
                "last_alive_source": "web_console",
                "pushed_to_cloud": True,
                "detail": self.demo.tr("演示模式：倒计时已重置。", "Demo mode: timer reset."),
            }

        assert self.controller is not None
        res = self.controller.record_keepalive(source="web_console", push_cloud=True, note=note)
        self._invalidate_remote_cache()
        if not res.ok:
            return 409 if res.trigger_locked else 500, {"ok": False, **res.to_dict()}
        return 200, {"ok": True, **res.to_dict()}

    def _handle_post_pause(self, paused: bool) -> Tuple[int, Dict[str, Any]]:
        if self.demo is not None:
            self.demo.cfg.paused = paused
            if not paused:
                self.demo.last_alive_dt = utc_now()
                self.demo.last_alive_source = "local_resume"
            return 200, {
                "ok": True,
                "demo_mode": True,
                "action": "set_paused",
                "paused": paused,
                "detail": self.demo.tr(
                    "演示模式：监控已暂停。" if paused else "演示模式：监控已恢复。",
                    f"Demo mode: monitoring {'paused' if paused else 'resumed'}.",
                ),
            }

        assert self.controller is not None
        res = self.controller.set_paused(paused, push_cloud=True)
        self._invalidate_remote_cache()
        return 200, {"ok": res.ok, **res.to_dict()}

    def _handle_post_preview_popup(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        raw_secs = body.get("seconds", 15)
        try:
            secs = max(5, min(300, int(raw_secs)))
        except (TypeError, ValueError):
            secs = 15

        if self.demo is not None:
            return 200, {
                "ok": True,
                "demo_mode": True,
                "outcome": "dry_run",
                "provider": "demo",
                "detail": self.demo.tr(
                    "演示模式：确认倒计时演练已安全完成（不会公开仓库）。",
                    "Demo mode: confirmation countdown preview completed safely "
                    "(no public release).",
                ),
            }

        assert self.controller is not None
        provider = self._popup_provider_override or self.controller.popup_provider
        if provider.name == "grace_wait":
            return 200, {
                "ok": True,
                "outcome": "dry_run",
                "provider": provider.name,
                "detail": (
                    "Headless environment uses grace-period notification alerts "
                    "instead of desktop popups."
                ),
            }
        lang = "en" if str(self.cfg.profile.language).lower().startswith("en") else "zh"
        title = (
            f"{self.cfg.profile.brand_name} — Preview Confirmation"
            if lang == "en"
            else f"{self.cfg.profile.brand_name} — 演练确认窗预览"
        )
        subtitle = (
            "Preview rehearsal only. Repository visibility will NOT change."
            if lang == "en"
            else "仅用于演练预览，倒计时结束不会公开仓库。"
        )
        outcome, detail = provider.show_confirm(
            seconds=secs, title=title, subtitle=subtitle, dry_run=True, lang=lang
        )
        return 200, {
            "ok": outcome != "error",
            "outcome": outcome,
            "provider": provider.name,
            "detail": detail,
        }

    def _handle_post_test_notify(self) -> Tuple[int, Dict[str, Any]]:
        if self.demo is not None:
            return 200, {
                "ok": True,
                "demo_mode": True,
                "results": [
                    {
                        "channel": "desktop",
                        "ok": True,
                        "detail": self.demo.tr(
                            "演示桌面通知已模拟发送",
                            "Demo notification simulated",
                        ),
                        "http_status": None,
                    },
                    {
                        "channel": "webhook:telegram",
                        "ok": True,
                        "detail": self.demo.tr(
                            "演示 Webhook 已模拟发送",
                            "Demo webhook simulated",
                        ),
                        "http_status": 200,
                    },
                ],
                "detail": self.demo.tr(
                    "演示模式：模拟测试通知已发送。",
                    "Demo mode: simulated test notifications sent.",
                ),
            }

        assert self.controller is not None
        lang = "en" if str(self.cfg.profile.language).lower().startswith("en") else "zh"
        event = NotifyEvent(
            kind="test",
            title=(
                f"[{self.cfg.profile.brand_name}] Test Notification"
                if lang == "en"
                else f"[{self.cfg.profile.brand_name}] 测试通知"
            ),
            body=(
                "Notification pipeline test from AstrBot Deadman Web Console."
                if lang == "en"
                else "来自 AstrBot Deadman 控制台的测试通知。"
            ),
            severity="info",
            repo=self.cfg.github.repo,
            repo_url=f"https://github.com/{self.cfg.github.repo}" if self.cfg.github.repo else "",
        )
        results = self.controller.notifier.dispatch(event, ignore_event_filter=True)
        if not results:
            return 200, {
                "ok": False,
                "error": "no_enabled_channels",
                "results": [],
                "detail": "No notification channels are currently enabled.",
            }
        any_ok = any(r.ok for r in results)
        return 200, {
            "ok": any_ok,
            "results": [r.to_dict() for r in results],
            "detail": f"{sum(1 for r in results if r.ok)}/{len(results)} channel(s) succeeded.",
        }

    def _handle_post_test_github(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if self.demo is not None:
            return 200, {
                "ok": True,
                "demo_mode": True,
                "latency_ms": 42.5,
                "proxy_used": "direct",
                "http_status": 200,
                "is_private": True,
                "auth_source": "demo_memory",
                "repo": self.demo.cfg.github.repo,
                "detail": self.demo.tr("连通正常（演示模式）", "ok (demo mode)"),
            }

        tmp_cfg = DeadmanConfig.from_dict(self.cfg.to_dict(), base_dir=self.cfg.base_dir)
        if isinstance(body.get("proxy_mode"), str) and body["proxy_mode"].strip():
            tmp_cfg.github.proxy_mode = body["proxy_mode"].strip()
        if isinstance(body.get("proxy_url"), str):
            tmp_cfg.github.proxy_url = body["proxy_url"].strip()
        if isinstance(body.get("repo"), str) and body["repo"].strip():
            tmp_cfg.github.repo = body["repo"].strip()

        try:
            client = GitHubSyncClient(
                tmp_cfg,
                secret_store=self.secret_store,
                transport=self._github_transport,
            )
            res = client.test_connectivity()
        except ValueError as exc:
            return 400, {"ok": False, "error": "invalid_github_settings", "detail": str(exc)}
        return 200, res.to_dict()

    def _handle_post_webhook_test(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        wh = body.get("webhook")
        if not isinstance(wh, Mapping):
            return 400, {
                "ok": False,
                "error": "missing_webhook",
                "detail": "Expected 'webhook' object in body.",
            }

        provider = str(wh.get("provider") or "generic").strip().lower()
        if provider not in SUPPORTED_WEBHOOK_PROVIDERS:
            return 400, {
                "ok": False,
                "error": "unsupported_provider",
                "detail": f"Unsupported webhook provider {provider!r}.",
            }

        if "suppress_mentions" in body and body["suppress_mentions"] is not None:
            suppress_mentions = bool(body["suppress_mentions"])
        elif "suppress_mentions" in wh and wh["suppress_mentions"] is not None:
            suppress_mentions = bool(wh["suppress_mentions"])
        else:
            suppress_mentions = True

        mention_all = bool(
            wh["mention_all"] if "mention_all" in wh else body.get("mention_all", False)
        )
        raw_mention_users = (
            wh["mention_users"] if "mention_users" in wh else body.get("mention_users", ())
        )
        if isinstance(raw_mention_users, str):
            mention_users = [u.strip() for u in raw_mention_users.split(",") if u.strip()]
        elif isinstance(raw_mention_users, (list, tuple)):
            mention_users = [str(u).strip() for u in raw_mention_users if str(u).strip()]
        else:
            mention_users = []
        fallback_without_mention = bool(
            wh["fallback_without_mention"]
            if "fallback_without_mention" in wh
            else body.get("fallback_without_mention", True)
        )

        raw_url = str(wh.get("url") or "").strip()
        if _is_masked_webhook_url(raw_url):
            raw_url = ""
        raw_secret = str(wh.get("secret") or "").strip()
        url_secret_key = str(wh.get("url_secret_key") or "").strip()
        secret_key = str(wh.get("secret_key") or "").strip()

        with self._state_lock:
            cfg = self.demo.cfg if self.demo is not None else self.cfg
            reserved_keys = self._reserved_non_webhook_secret_keys(cfg)
            configured_url_keys = _collect_existing_webhook_url_keys(cfg)

        if secret_key and not _is_valid_webhook_secret_key(secret_key, reserved_keys):
            return 400, {
                "ok": False,
                "error": "reserved_secret_key",
                "detail": (
                    f"Reserved or cross-namespace webhook secret_key {secret_key!r} "
                    "is not allowed."
                ),
            }
        if url_secret_key and url_secret_key.startswith(IM_TOKEN_SECRET_PREFIX):
            return 400, {
                "ok": False,
                "error": "reserved_secret_key",
                "detail": (
                    f"Cross-namespace webhook url_secret_key {url_secret_key!r} "
                    "is not allowed."
                ),
            }
        if url_secret_key and not _is_valid_webhook_url_secret_key(
            url_secret_key, reserved_keys, configured_url_keys
        ):
            url_secret_key = ""

        if self.demo is not None:
            res = ChannelResult(
                channel=str(wh.get("name") or f"webhook:{provider}"),
                ok=True,
                detail=self.demo.tr(
                    f"演示模式：已模拟发送 {provider} Webhook",
                    f"demo_sent:{provider}",
                ),
                http_status=200,
            )
            return 200, {
                "ok": True,
                "demo_mode": True,
                "suppressed_mentions": suppress_mentions,
                "result": res.to_dict(),
                **res.to_dict(),
            }

        def _url_provider() -> Optional[str]:
            return self.secret_store.get(url_secret_key) if url_secret_key else None

        def _secret_provider() -> Optional[str]:
            return self.secret_store.get(secret_key) if secret_key else None

        proxy_url: Optional[str] = None
        if cfg.github.proxy_mode == "custom" and cfg.github.proxy_url.strip():
            proxy_url = cfg.github.proxy_url.strip()

        raw_timeout = (
            wh["timeout_seconds"] if "timeout_seconds" in wh else body.get("timeout_seconds")
        )
        timeout_seconds = _clamp_timeout_seconds(raw_timeout, default=20.0)

        # NEVER pass real farewell custom_message during drill tests; always send mild drill copy.
        channel = UniversalWebhookChannel(
            provider=provider,
            url=raw_url,
            secret=raw_secret,
            chat_id=str(wh.get("chat_id") or "").strip(),
            group=str(wh.get("group") or cfg.profile.brand_name or "astrbot-deadman"),
            name=str(wh.get("name") or f"webhook:{provider}"),
            enabled=True,
            timeout_seconds=timeout_seconds,
            proxy_url=proxy_url,
            mention_all=mention_all,
            mention_users=mention_users,
            custom_message="",
            fallback_without_mention=fallback_without_mention,
            suppress_mentions=suppress_mentions,
            url_provider=_url_provider if url_secret_key else None,
            secret_provider=_secret_provider if secret_key else None,
            transport=self._webhook_transport,
        )
        lang = "en" if str(cfg.profile.language).lower().startswith("en") else "zh"
        repo_url = f"https://github.com/{cfg.github.repo}" if cfg.github.repo else ""
        raw_test_text = body.get("test_text")
        supplied_test_text = str(raw_test_text).strip() if isinstance(raw_test_text, str) else ""
        if supplied_test_text:
            drill_body = supplied_test_text
        elif lang == "en":
            drill_body = "Connection & delivery test (test)"
        else:
            drill_body = "连接与发送测试 (test)"
        event = NotifyEvent(
            kind="test",
            title=(
                f"[{cfg.profile.brand_name}] Webhook Drill Test ({provider})"
                if lang == "en"
                else f"[{cfg.profile.brand_name}] Webhook 连通测试 ({provider})"
            ),
            body=drill_body,
            severity="info",
            repo=cfg.github.repo,
            repo_url=repo_url,
            extra={
                "is_drill": True,
                "suppress_mentions": suppress_mentions,
                "repo_url": repo_url,
                "release_url": f"{repo_url}/releases" if repo_url else "",
                "restore_guide_url": (
                    f"{repo_url}/releases/latest/download/{cfg.archive.restore_guide_name}"
                    if repo_url
                    else ""
                ),
                "bot_name": cfg.profile.bot_name,
                "sealed_note": "",
                "released_at": format_utc_datetime(utc_now()) or "",
            },
        )
        result = channel.send(event)
        return 200, {
            "ok": result.ok,
            "suppressed_mentions": suppress_mentions,
            "result": result.to_dict(),
            **result.to_dict(),
        }

    def _handle_post_im_target_test(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        target = body.get("target")
        if not isinstance(target, Mapping):
            return 400, {
                "ok": False,
                "error": "missing_target",
                "detail": "Expected 'target' object in body.",
            }

        engine = str(target.get("engine") or "astrbot_openapi").strip().lower()
        if engine not in IM_TARGET_ENGINES:
            return 400, {
                "ok": False,
                "error": "unsupported_engine",
                "detail": f"Unsupported IM engine {engine!r}; expected one of {IM_TARGET_ENGINES}.",
            }
        target_type = str(target.get("target_type") or "group").strip().lower()
        if target_type not in IM_TARGET_TYPES:
            return 400, {
                "ok": False,
                "error": "invalid_target_type",
                "detail": (
                    f"Invalid target_type {target_type!r}; expected one of {IM_TARGET_TYPES}."
                ),
            }

        if "suppress_mentions" in body and body["suppress_mentions"] is not None:
            suppress_mentions = bool(body["suppress_mentions"])
        elif "suppress_mentions" in target and target["suppress_mentions"] is not None:
            suppress_mentions = bool(target["suppress_mentions"])
        else:
            suppress_mentions = True

        with self._state_lock:
            cfg = self.demo.cfg if self.demo is not None else self.cfg
            reserved_im_keys = _reserved_non_im_secret_keys_for_cfg(cfg)

        token_secret_key = str(
            target.get("token_secret_key") or body.get("token_secret_key") or ""
        ).strip()
        if token_secret_key and not _is_valid_im_token_secret_key(
            token_secret_key, reserved_im_keys
        ):
            return 400, {
                "ok": False,
                "error": "reserved_secret_key",
                "detail": (
                    f"Reserved or invalid IM token_secret_key {token_secret_key!r}; "
                    f"must be empty or start with '{IM_TOKEN_SECRET_PREFIX}'."
                ),
            }

        raw_ep = str(target.get("endpoint_url") or "").strip()
        if not raw_ep and engine == "astrbot_openapi":
            raw_ep = (cfg.notifications.astrbot_im.api_url or "").strip()
        clean_ep, query_tok = _strip_access_token_from_url(raw_ep)
        reachability = classify_endpoint_reachability(clean_ep)

        ch_name = (
            str(target.get("label") or "").strip()
            or str(target.get("id") or "").strip()
            or f"im:{engine}"
        )

        if self.demo is not None:
            detail_msg = self.demo.tr(
                f"demo_im_target_sent ({engine}) 演练测试已模拟发送",
                f"demo_im_target_sent ({engine})",
            )
            res = ChannelResult(channel=ch_name, ok=True, detail=detail_msg, http_status=200)
            return 200, {
                "ok": True,
                "demo_mode": True,
                "channel": ch_name,
                "detail": detail_msg,
                "http_status": 200,
                "reachability": reachability,
                "suppressed_mentions": suppress_mentions,
                "result": res.to_dict(),
            }

        raw_tok = body.get("token") if body.get("token") is not None else target.get("token")
        submitted_token = str(raw_tok or "").strip()
        if _is_masked_secret_token(submitted_token):
            submitted_token = ""
        if not submitted_token and query_tok and not _is_masked_secret_token(query_tok):
            submitted_token = query_tok

        resolved_token = submitted_token
        if not resolved_token and token_secret_key:
            resolved_token = (self.secret_store.get(token_secret_key) or "").strip()
        if not resolved_token and engine == "astrbot_openapi" and not token_secret_key:
            resolved_token = _resolve_astrbot_openapi_key(cfg, self.secret_store)

        secrets_to_scrub = [resolved_token, submitted_token, query_tok]

        lang = "en" if str(cfg.profile.language).lower().startswith("en") else "zh"
        raw_test_text = body.get("test_text")
        supplied_test_text = str(raw_test_text).strip() if isinstance(raw_test_text, str) else ""
        # Always send a mild safe drill message; NEVER send scary farewell text on drill tests.
        if supplied_test_text:
            drill_body = supplied_test_text
        elif lang == "en":
            drill_body = f"{DEFAULT_DRILL_BANNER} Connection & delivery test (test)"
        else:
            drill_body = f"{DEFAULT_DRILL_BANNER} 连接与发送测试 (test)"

        repo_url = f"https://github.com/{cfg.github.repo}" if cfg.github.repo else ""
        event = NotifyEvent(
            kind="test",
            title=(
                f"[{cfg.profile.brand_name}] IM Drill Test"
                if lang == "en"
                else f"[{cfg.profile.brand_name}] IM 连通演练测试"
            ),
            body=drill_body,
            severity="info",
            repo=cfg.github.repo,
            repo_url=repo_url,
            extra={
                "is_drill": True,
                "suppress_mentions": suppress_mentions,
                "repo_url": repo_url,
                "release_url": f"{repo_url}/releases" if repo_url else "",
                "restore_guide_url": (
                    f"{repo_url}/releases/latest/download/{cfg.archive.restore_guide_name}"
                    if repo_url
                    else ""
                ),
                "bot_name": cfg.profile.bot_name,
                "sealed_note": "",
                "released_at": format_utc_datetime(utc_now()) or "",
            },
        )

        proxy_url: Optional[str] = None
        if cfg.github.proxy_mode == "custom" and cfg.github.proxy_url.strip():
            proxy_url = cfg.github.proxy_url.strip()

        raw_mention_users = target.get("mention_users")
        if isinstance(raw_mention_users, str):
            mention_users = [u.strip() for u in raw_mention_users.split(",") if u.strip()]
        elif isinstance(raw_mention_users, (list, tuple)):
            mention_users = [str(u).strip() for u in raw_mention_users if str(u).strip()]
        else:
            mention_users = []

        raw_timeout = (
            target["timeout_seconds"]
            if "timeout_seconds" in target
            else body.get("timeout_seconds")
        )
        timeout_seconds = _clamp_timeout_seconds(raw_timeout, default=20.0)

        if engine == "onebot_v11":
            channel: Any = OneBotV11Channel(
                endpoint_url=clean_ep,
                token=resolved_token,
                target_type=target_type,
                target_id=target.get("target_id", ""),
                mention_all=bool(target.get("mention_all", False)),
                mention_users=mention_users,
                custom_message=drill_body,
                fallback_without_mention=bool(target.get("fallback_without_mention", True)),
                suppress_mentions=suppress_mentions,
                enabled=True,
                timeout_seconds=timeout_seconds,
                bypass_proxy=bool(target.get("bypass_proxy", True)),
                proxy_url=proxy_url,
                name=ch_name,
                transport=self._webhook_transport,
            )
        else:
            channel = AstrBotOpenApiChannel(
                api_url=clean_ep,
                api_key=resolved_token,
                target_umo=str(target.get("target_id") or "").strip(),
                target_type=target_type,
                platform_type=str(target.get("platform_type") or "").strip(),
                mention_all=bool(target.get("mention_all", False)),
                mention_users=mention_users,
                custom_message=drill_body,
                fallback_without_mention=bool(target.get("fallback_without_mention", True)),
                suppress_mentions=suppress_mentions,
                enabled=True,
                timeout_seconds=timeout_seconds,
                bypass_proxy=bool(target.get("bypass_proxy", True)),
                proxy_url=proxy_url,
                name=ch_name,
                transport=self._webhook_transport,
            )

        result = channel.send(event)
        safe_detail = scrub_notifier_secrets(result.detail, secrets_to_scrub)
        safe_res = {**result.to_dict(), "detail": safe_detail}
        return 200, {
            "ok": result.ok,
            "channel": result.channel,
            "detail": safe_detail,
            "http_status": result.http_status,
            "reachability": reachability,
            "suppressed_mentions": suppress_mentions,
            "result": safe_res,
        }

    def _handle_post_onebot_probe(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        action = str(body.get("action") or "get_login_info").strip().lstrip("/")
        if action not in SUPPORTED_ONEBOT_PROBE_ACTIONS:
            return 400, {
                "ok": False,
                "error": "unsupported_action",
                "detail": (
                    f"Unsupported OneBot probe action {action!r}; "
                    f"expected one of {SUPPORTED_ONEBOT_PROBE_ACTIONS}."
                ),
            }

        with self._state_lock:
            cfg = self.demo.cfg if self.demo is not None else self.cfg
            reserved_im_keys = _reserved_non_im_secret_keys_for_cfg(cfg)

        token_secret_key = str(body.get("token_secret_key") or "").strip()
        if token_secret_key and not _is_valid_im_token_secret_key(
            token_secret_key, reserved_im_keys
        ):
            return 400, {
                "ok": False,
                "error": "reserved_secret_key",
                "detail": (
                    f"Reserved or invalid IM token_secret_key {token_secret_key!r}; "
                    f"must be empty or start with '{IM_TOKEN_SECRET_PREFIX}'."
                ),
            }

        raw_ep = str(body.get("endpoint_url") or "").strip()
        clean_ep, query_tok = _strip_access_token_from_url(raw_ep)
        group_id = body.get("group_id")

        if self.demo is not None:
            return 200, self.demo.probe_onebot_payload(
                action=action,
                endpoint_url=clean_ep,
                group_id=group_id,
            )

        if not clean_ep:
            return 400, {
                "ok": False,
                "error": "missing_endpoint_url",
                "detail": "Field 'endpoint_url' is required.",
            }

        submitted_token = str(body.get("token") or "").strip()
        if _is_masked_secret_token(submitted_token):
            submitted_token = ""
        if not submitted_token and query_tok and not _is_masked_secret_token(query_tok):
            submitted_token = query_tok

        effective_token = submitted_token
        if not effective_token and token_secret_key:
            effective_token = (self.secret_store.get(token_secret_key) or "").strip()

        bypass_proxy = bool(body.get("bypass_proxy", True))
        proxy_url: Optional[str] = None
        if not bypass_proxy and cfg.github.proxy_mode == "custom" and cfg.github.proxy_url.strip():
            proxy_url = cfg.github.proxy_url.strip()

        params: Optional[Dict[str, Any]] = {"group_id": group_id} if group_id is not None else None
        reachability = classify_endpoint_reachability(clean_ep)
        timeout_seconds = _clamp_timeout_seconds(body.get("timeout_seconds"), default=20.0)
        t0 = time.perf_counter()
        raw_res = probe_onebot_v11(
            clean_ep,
            effective_token,
            action=action,
            params=params,
            timeout_seconds=timeout_seconds,
            bypass_proxy=bypass_proxy,
            proxy_url=proxy_url,
            transport=self._webhook_transport,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        secrets_to_scrub = [effective_token, submitted_token, query_tok]
        resp: Dict[str, Any] = dict(raw_res)
        resp["detail"] = scrub_notifier_secrets(str(resp.get("detail") or ""), secrets_to_scrub)
        resp["latency_ms"] = latency_ms
        resp["reachability"] = reachability

        if action == "get_login_info":
            raw_uid = resp.pop("user_id", None)
            masked_uid = str(resp.get("masked_user_id") or "")
            if not masked_uid and raw_uid is not None:
                masked_uid = mask_numeric_id(raw_uid)
            if masked_uid:
                resp["masked_user_id"] = masked_uid
            if isinstance(resp.get("data"), Mapping):
                safe_data = {k: v for k, v in resp["data"].items() if k != "user_id"}
                if masked_uid:
                    safe_data["masked_user_id"] = masked_uid
                resp["data"] = safe_data
        elif action in ("get_friend_list", "get_group_member_list") and isinstance(
            resp.get("data"), list
        ):
            masked_items: List[Any] = []
            for item in resp["data"]:
                if isinstance(item, Mapping):
                    copy_item = dict(item)
                    if "user_id" in copy_item and "masked_user_id" not in copy_item:
                        copy_item["masked_user_id"] = mask_numeric_id(copy_item["user_id"])
                    masked_items.append(copy_item)
                else:
                    masked_items.append(item)
            resp["data"] = masked_items

        return 200, resp

    def _handle_post_workflow_enable(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        if self.demo is not None:
            self.demo.workflow_state = "active"
            return 200, {
                "ok": True,
                "demo_mode": True,
                "action": "enable_workflow",
                "workflow_state": "active",
                "detail": self.demo.tr(
                    "演示模式：云端看门狗工作流已重新启用。",
                    "Demo mode: cloud watchdog workflow re-enabled.",
                ),
            }

        gh = self._snapshot_github_sync()
        if gh is None:
            return 400, {
                "ok": False,
                "error": "repo_not_configured",
                "detail": "GitHub repository is not configured.",
            }

        wf_name = str(body.get("workflow_filename") or "").strip() or None
        res = gh.enable_workflow(workflow_filename=wf_name)
        self._invalidate_remote_cache()
        if not res.ok:
            status = (
                502 if res.http_status in (None, 0, 500, 502, 503, 504) else int(res.http_status)
            )
            return status, {"ok": False, **res.to_dict()}
        return 200, {"ok": True, "workflow_state": "active", **res.to_dict()}

    def _handle_post_backup_sync(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        force = bool(body.get("force", True))

        if self.demo is not None:
            demo_backend = self.demo
            is_en = demo_backend.is_english()

            def _demo_worker(job: BackgroundJob) -> Dict[str, Any]:
                if is_en:
                    steps = [
                        ("discover", "Scanning AstrBot data directory (read-only)..."),
                        (
                            "build",
                            "Building sanitized ZIP64 archive (4-tier plugin rules applied)...",
                        ),
                        ("audit", "Running 7-gate independent zero-leak auditor..."),
                        ("audit", "7/7 gates PASSED (0 hits, 148 files, 3 SQLite DBs verified)."),
                        ("upload", "Simulating atomic upload-before-delete Release sync..."),
                    ]
                    done_detail = (
                        "Demo mode: simulated backup sync completed with 7/7 audit PASS."
                    )
                else:
                    steps = [
                        ("discover", "正在只读扫描 AstrBot 数据目录..."),
                        ("build", "正在构建脱敏 ZIP64 归档（应用 4 级插件策略）..."),
                        ("audit", "正在运行 7 项独立零泄露审计门禁..."),
                        (
                            "audit",
                            "7/7 项审计门禁全部通过（0 命中，已核验 148 个文件与 "
                            "3 个 SQLite 数据库）。",
                        ),
                        ("upload", "正在模拟先上传后删除的原子 Release 同步..."),
                    ]
                    done_detail = "演示模式：模拟备份同步已完成，7/7 项零泄露审计通过。"
                for stage, msg in steps:
                    job.append_event("log", {"stage": stage, "message": msg})
                    time.sleep(DEMO_SSE_STEP_DELAY_SECONDS)
                demo_backend.last_backup_dt = utc_now()
                return {
                    "ok": True,
                    "demo_mode": True,
                    "uploaded": True,
                    "archive_sha256": demo_backend.last_backup_sha256,
                    "detail": done_detail,
                }

            start_msg = (
                "Started job 'backup_sync'."
                if is_en
                else "已启动演示模式备份同步任务。"
            )
            job, active = self.jobs.start_job(
                "backup_sync",
                _demo_worker,
                start_message=start_msg,
            )
            if job is None:
                return 409, {
                    "ok": False,
                    "error": "job_already_running",
                    "active_job": active,
                    "detail": demo_backend.tr(
                        "演示模式：已有备份同步任务正在运行中。",
                        "A backup-sync job is already running.",
                    ),
                }
            return 202, {"ok": True, "job_id": job.job_id, "job": job.summary()}

        assert self.controller is not None
        controller = self.controller

        def _real_worker(job: BackgroundJob) -> Dict[str, Any]:
            def _progress(*args: Any, **kwargs: Any) -> None:
                if len(args) == 3 and isinstance(args[1], int) and isinstance(args[2], int):
                    asset, done_b, total_b = args
                    pct = round((done_b / total_b) * 100.0, 1) if total_b > 0 else 100.0
                    job.append_event(
                        "progress",
                        {
                            "stage": "upload",
                            "asset": str(asset),
                            "bytes": done_b,
                            "total_bytes": total_b,
                            "percent": pct,
                            "message": f"Uploading {asset}: {pct}%",
                        },
                    )
                elif len(args) >= 2:
                    job.append_event("log", {"stage": str(args[0]), "message": str(args[1])})
                elif len(args) == 1:
                    job.append_event("log", {"stage": "progress", "message": str(args[0])})
                elif kwargs:
                    job.append_event("log", dict(kwargs))

            res = controller.run_backup_sync(force=force, progress_cb=_progress)
            self._invalidate_remote_cache()
            return res.to_dict()

        job, active = self.jobs.start_job("backup_sync", _real_worker)
        if job is None:
            return 409, {
                "ok": False,
                "error": "job_already_running",
                "active_job": active,
                "detail": "A backup-sync job is already running.",
            }
        return 202, {"ok": True, "job_id": job.job_id, "job": job.summary()}

    def _handle_post_arm(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        confirm = str(body.get("confirm_text") or "").strip()
        if confirm.lower() not in ARM_CONFIRM_PHRASES:
            return 400, {
                "ok": False,
                "error": "invalid_confirm_text",
                "detail": "Confirmation text must be '确认启用' or 'CONFIRM ARM'.",
            }
        local_only_ok = bool(body.get("local_only_ok", False))

        if self.demo is not None:
            if self.demo.trigger_locked:
                return 409, {
                    "ok": False,
                    "error": "trigger_locked",
                    "detail": self.demo.tr(
                        "演示模式：触发后只读锁定已激活。",
                        "Demo trigger lock is active.",
                    ),
                }
            self.demo.cfg.armed = True
            return 200, {
                "ok": True,
                "demo_mode": True,
                "armed": True,
                "detail": self.demo.tr(
                    "演示模式：开关已在安全演练内存中启用。",
                    "Demo mode: switch armed in safe rehearsal memory only.",
                ),
            }

        assert self.controller is not None
        state = self.controller.state_store.load()
        if state.trigger_locked or state.triggered_public_utc:
            return 409, {
                "ok": False,
                "error": "trigger_locked",
                "detail": "Post-trigger read-only lock is active; unlock before arming.",
            }

        if not local_only_ok:
            if self._snapshot_github_sync() is None:
                return 400, {
                    "ok": False,
                    "error": "repo_not_configured",
                    "detail": (
                        "Configure a private GitHub repository first "
                        "(or pass local_only_ok=true)."
                    ),
                }
            snap = self._get_remote_snapshot(refresh=True)
            if snap is None or not snap.reachable:
                remote_detail = snap.detail if snap is not None else "GitHub API unreachable"
                return 502, {
                    "ok": False,
                    "error": "remote_unreachable",
                    "remote_detail": remote_detail,
                    "detail": (
                        "Cannot verify remote repository because GitHub is unreachable: "
                        f"{remote_detail}"
                    ),
                    "repo": snap.to_dict() if snap is not None else None,
                }
            if snap.is_private is not True:
                return 400, {
                    "ok": False,
                    "error": "repo_not_private",
                    "detail": "Refused to arm: repository is not private.",
                    "repo": snap.to_dict(),
                }
            if not snap.has_cloud_release_secret:
                return 400, {
                    "ok": False,
                    "error": "missing_release_secret",
                    "detail": "DEADMAN_RELEASE_TOKEN secret is missing from the repository.",
                    "repo": snap.to_dict(),
                }

        res = self.controller.set_armed(True, force_local_only=local_only_ok)
        self._invalidate_remote_cache()
        if not res.ok:
            status = 409 if res.trigger_locked else 502
            return status, {
                "ok": False,
                "error": "arm_failed",
                "remote_detail": res.detail,
                **res.to_dict(),
            }
        return 200, {"ok": True, **res.to_dict()}

    def _handle_post_disarm(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        local_only = bool(body.get("local_only_ok", False))
        if self.demo is not None:
            self.demo.cfg.armed = False
            return 200, {
                "ok": True,
                "demo_mode": True,
                "armed": False,
                "detail": self.demo.tr("演示模式：开关已解除武装。", "Demo mode: switch disarmed."),
            }

        assert self.controller is not None
        res = self.controller.set_armed(False, force_local_only=local_only)
        self._invalidate_remote_cache()
        return 200, {"ok": res.ok, **res.to_dict()}

    def _handle_post_unlock_trigger(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        confirm = str(body.get("confirm_text") or "").strip()
        if confirm.lower() not in UNLOCK_CONFIRM_PHRASES:
            return 400, {
                "ok": False,
                "error": "invalid_confirm_text",
                "detail": "Confirmation text must be '确认解除锁定' or 'UNLOCK'.",
            }

        if self.demo is not None:
            self.demo.trigger_locked = False
            self.demo.triggered_public_utc = None
            self.demo.cfg.armed = False
            self.demo.last_alive_dt = utc_now()
            return 200, {
                "ok": True,
                "demo_mode": True,
                "trigger_locked": False,
                "armed": False,
                "detail": self.demo.tr(
                    "演示模式：触发后只读锁定已解除。",
                    "Demo mode: post-trigger lock cleared.",
                ),
            }

        assert self.controller is not None
        res = self.controller.unlock_post_trigger("UNLOCK", push_cloud=True)
        self._invalidate_remote_cache()
        return (200 if res.ok else 400), {"ok": res.ok, **res.to_dict()}

    def _build_sched_cfg(self) -> Dict[str, Any]:
        web_host = (self.bind_host or self.cfg.web.bind_host or "127.0.0.1").strip() or "127.0.0.1"
        web_port = self._requested_port if self._requested_port > 0 else int(self.cfg.web.port)
        return {
            "python_exe": sys.executable,
            "config_path": str(self.config_path) if self.config_path else None,
            "workdir": str(self.cfg.base_dir) if self.cfg.base_dir else str(runtime_base_dir()),
            "web_host": web_host,
            "web_port": web_port,
            "no_browser": True,
        }

    def _inspect_web_autostart(self) -> Dict[str, Any]:
        provider_name = str(getattr(self.scheduler_provider, "name", "unknown"))
        inspect_fn = getattr(self.scheduler_provider, "inspect_web_autostart", None)
        if not callable(inspect_fn):
            return _normalize_web_autostart(None, provider_name=provider_name)
        try:
            raw = inspect_fn()
        except Exception as exc:
            return {
                "supported": False,
                "installed": False,
                "enabled": False,
                "status": f"error: {exc}",
                "name": "AstrBotDeadmanWebConsole",
                "provider": provider_name,
                "detail": str(exc),
            }
        return _normalize_web_autostart(raw, provider_name=provider_name)

    def _handle_post_tasks_unified(self, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        raw_action = str(body.get("action") or "").strip().lower()
        if raw_action not in ("install", "uninstall"):
            return 400, {
                "ok": False,
                "error": "invalid_action",
                "message": "Field 'action' must be 'install' or 'uninstall'.",
                "detail": "Field 'action' must be 'install' or 'uninstall'.",
            }
        raw_scope = str(body.get("scope") or "guardian").strip().lower()
        return self._handle_post_tasks(install=(raw_action == "install"), scope=raw_scope)

    def _handle_post_tasks(
        self,
        *,
        install: bool,
        scope: str = "guardian",
    ) -> Tuple[int, Dict[str, Any]]:
        action = "install" if install else "uninstall"
        norm_scope = (scope or "guardian").strip().lower()
        if norm_scope not in ("guardian", "web"):
            return 400, {
                "ok": False,
                "error": "invalid_scope",
                "message": f"Invalid task scope {scope!r}; expected 'guardian' or 'web'.",
                "detail": f"Invalid task scope {scope!r}; expected 'guardian' or 'web'.",
            }

        if self.demo is not None:
            with self.demo._lock:
                if norm_scope == "web":
                    if install:
                        self.demo.web_autostart = {
                            "supported": True,
                            "installed": True,
                            "enabled": True,
                            "status": "Ready",
                            "name": "AstrBotDeadmanWebConsole",
                            "provider": "demo_scheduler",
                            "detail": self.demo.tr(
                                "演示模式：已启用登录静默启动 Web 控制台（不弹窗）。",
                                "Demo mode: silent login autostart enabled for Web Console.",
                            ),
                        }
                        msg = self.demo.tr(
                            "演示模式：开机静默启动 Web 控制台已开启。",
                            "Demo mode: silent boot Web Console enabled.",
                        )
                    else:
                        self.demo.web_autostart = {
                            "supported": True,
                            "installed": False,
                            "enabled": False,
                            "status": "missing",
                            "name": "AstrBotDeadmanWebConsole",
                            "provider": "demo_scheduler",
                            "detail": "",
                        }
                        msg = self.demo.tr(
                            "演示模式：开机静默启动 Web 控制台已关闭。",
                            "Demo mode: silent boot Web Console disabled.",
                        )
                else:
                    state_str = "Ready" if install else "Not Installed"
                    for t in self.demo.tasks:
                        t["state"] = state_str
                        t["status"] = state_str
                        t["exists"] = install
                    msg = self.demo.tr(
                        "演示模式：开机静默守护任务已开启。"
                        if install
                        else "演示模式：开机静默守护任务已卸载。",
                        f"Demo mode: guardian scheduled tasks "
                        f"{'installed' if install else 'uninstalled'}.",
                    )
                tasks_copy = [dict(t) for t in self.demo.tasks]
                web_copy = dict(self.demo.web_autostart)
            return 200, {
                "ok": True,
                "demo_mode": True,
                "scope": norm_scope,
                "action": action,
                "message": msg,
                "detail": msg,
                "tasks": tasks_copy,
                "scheduled_tasks": tasks_copy,
                "web_autostart": web_copy,
            }

        sched_cfg = self._build_sched_cfg()
        if norm_scope == "web":
            fn_name = "install_web_autostart" if install else "uninstall_web_autostart"
            web_fn = getattr(self.scheduler_provider, fn_name, None)
            if not callable(web_fn):
                self._invalidate_tasks_cache()
                tasks = _normalize_task_entries(self.scheduler_provider.inspect())
                web_autostart = self._inspect_web_autostart()
                msg = "Web console autostart is not supported by the active scheduler provider."
                return 400, {
                    "ok": False,
                    "error": "web_autostart_unsupported",
                    "scope": norm_scope,
                    "action": action,
                    "message": msg,
                    "detail": msg,
                    "tasks": tasks,
                    "scheduled_tasks": tasks,
                    "web_autostart": web_autostart,
                }
            ok, detail = web_fn(sched_cfg)
        else:
            if install:
                ok, detail = self.scheduler_provider.install(sched_cfg)
            else:
                ok, detail = self.scheduler_provider.uninstall(sched_cfg)

        self._invalidate_tasks_cache()
        tasks = _normalize_task_entries(self.scheduler_provider.inspect())
        web_autostart = self._inspect_web_autostart()
        payload: Dict[str, Any] = {
            "ok": ok,
            "scope": norm_scope,
            "action": action,
            "message": detail,
            "detail": detail,
            "tasks": tasks,
            "scheduled_tasks": tasks,
            "web_autostart": web_autostart,
        }
        if ok:
            status_code = 200
        elif norm_scope == "web" and not web_autostart.get("supported", True):
            status_code = 400
            payload["error"] = "web_autostart_unsupported"
        else:
            status_code = 500
        return status_code, payload

    # --- Lifecycle Management ---

    def _write_server_metadata(self) -> None:
        if not self.write_meta_file:
            return
        meta_path = self.cfg.resolve_path(self.cfg.state_dir) / CONSOLE_SERVER_META_FILENAME
        payload = {
            "pid": os.getpid(),
            "host": self.bind_host,
            "port": self.port,
            "instance_secret": self.instance_secret,
            "demo_mode": self.demo_mode,
            "started_at_utc": format_utc_datetime(utc_now()),
        }
        _write_json_owner_only(meta_path, payload)
        self._meta_path = meta_path

    def _cleanup_server_metadata(self) -> None:
        meta_path = self._meta_path
        if meta_path is None or not meta_path.is_file():
            return
        try:
            raw = json.loads(meta_path.read_text(encoding="utf-8"))
            if (
                isinstance(raw, Mapping)
                and raw.get("pid") == os.getpid()
                and raw.get("instance_secret") == self.instance_secret
            ):
                for attempt in range(5):
                    try:
                        meta_path.unlink(missing_ok=True)
                        break
                    except PermissionError:
                        time.sleep(0.02 * (attempt + 1))
        except OSError:
            pass
        except ValueError:
            pass

    def bind(self) -> _DeadmanHTTPServer:
        if self._httpd is None:
            self.ensure_headless_auth_token()
            self._httpd = _DeadmanHTTPServer((self.bind_host, self._requested_port), self)
            self._write_server_metadata()
        return self._httpd

    def start_in_thread(self) -> DeadmanWebServer:
        httpd = self.bind()
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.1},
                name=f"deadman-web-{self.port}",
                daemon=True,
            )
            self._thread.start()
        return self

    def serve_forever(self) -> None:
        httpd = self.bind()
        try:
            httpd.serve_forever(poll_interval=0.2)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self) -> None:
        httpd = self._httpd
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        self._cleanup_server_metadata()

    def __enter__(self) -> DeadmanWebServer:
        return self.start_in_thread()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def create_web_server(
    config_path: Optional[Union[str, Path]] = None,
    *,
    host: Optional[str] = None,
    port: Optional[int] = None,
    demo_mode: Optional[bool] = None,
    **kwargs: Any,
) -> DeadmanWebServer:
    """Load config and construct a ready-to-bind DeadmanWebServer."""
    resolved = Path(config_path).expanduser().resolve() if config_path is not None else None
    cfg = load_config(resolved, missing_ok=True)
    return DeadmanWebServer(
        cfg,
        config_path=resolved,
        bind_host=host,
        port=port,
        demo_mode=demo_mode,
        **kwargs,
    )


def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run astrbot-deadman Web Console HTTP server.")
    parser.add_argument("--config", type=Path, default=None, help="Path to DeadmanConfig JSON.")
    parser.add_argument("--host", default=None, help="Bind host override.")
    parser.add_argument("--port", type=int, default=None, help="Bind port override.")
    parser.add_argument("--demo", action="store_true", help="Run in safe in-memory Demo Mode.")
    args = parser.parse_args(argv)

    server = create_web_server(
        config_path=args.config,
        host=args.host,
        port=args.port,
        demo_mode=True if args.demo else None,
    )
    file_handler: Optional[logging.Handler] = None
    owns_file_handler = False
    if not server.demo_mode:
        log_path = server.cfg.resolved_log_file()
        if log_path is not None:
            pkg_logger = logging.getLogger(DEFAULT_LOG_LOGGER)
            pre_existing = set(pkg_logger.handlers)
            file_handler = attach_file_logging(log_path, level=logging.INFO)
            owns_file_handler = file_handler is not None and file_handler not in pre_existing

    try:
        server.bind()
        if not server.demo_mode:
            logger.info("Web Console serving at %s/", server.base_url)
        if server.is_headless_auth_required():
            tok = server.ensure_headless_auth_token()
            if tok:
                logger.info(
                    "Headless auth enabled on %s (token stored in SecretStore key '%s').",
                    server.base_url,
                    server.cfg.web.auth_token_secret_key,
                )
                # Never log raw token if scrubbing is active, only print hint when interactive.
                _ = scrub_secret("", tok)
        server.serve_forever()
    finally:
        if not server.demo_mode:
            logger.info("Web Console stopped.")
        if owns_file_handler:
            detach_file_logging(file_handler)
    return 0


__all__ = [
    "ARM_CONFIRM_PHRASES",
    "BackgroundJob",
    "CLOUD_SECRET_MAX_BYTES",
    "CONSOLE_SERVER_META_FILENAME",
    "CSP_HEADER_VALUE",
    "CloudSecretBundleTooLargeError",
    "DeadmanWebServer",
    "DemoBackend",
    "IM_TOKEN_SECRET_PREFIX",
    "JobManager",
    "SESSION_COOKIE_NAME",
    "STATIC_ALLOWED_SUBDIRS",
    "STATIC_ASSET_TYPES",
    "STATIC_EXTENSION_TYPES",
    "SessionManager",
    "SessionRecord",
    "SlidingWindowRateLimiter",
    "UNLOCK_CONFIRM_PHRASES",
    "WEBHOOK_URL_MASK_TOKEN",
    "WEBHOOK_URL_SECRET_PREFIX",
    "auto_detect_astrbot_candidates",
    "bootstrap_private_repository",
    "build_allowed_hosts",
    "build_bootstrap_files",
    "build_cloud_notify_bundle",
    "create_web_server",
    "discover_source",
    "get_bundle_ui_dir",
    "is_host_allowed",
    "render_vault_readme",
]

if __name__ == "__main__":
    raise SystemExit(_main())
