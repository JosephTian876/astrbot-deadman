"""Three-layer schema-aware universal configuration scrubber for AstrBot.

Layers:
1. **Schema-driven**: Statically parses AstrBot's ``CONFIG_METADATA_2`` /
   ``PERSONAL_WECHAT_CONFIG_METADATA`` (via ``ast.parse``, never executing user
   code) AND every plugin's ``_conf_schema.json`` (``"secret": true``) so even
   brand-new unknown plugins have declared credentials redacted automatically.
2. **18-platform key / URL / identity / location / OS-path classifier**: Scrubs
   ``cmd_config.json`` AND every multi-profile ``config/abconf_<uuid>.json``,
   all 18 platform credential suites, custom relay/proxy URLs (preserving
   official API hosts), owner/admin/whitelist lists, GPS/home locations, and OS
   user home paths (``C:\\Users\\*``, ``/home/*``, ``/Users/*``).
3. **Value token regexes + owner IDs + private UMOs + custom denylist**:
   Catches embedded API keys, GitHub/Slack/Telegram/Discord/AWS/Lark/HF tokens,
   JWTs, PEM headers, credentialed URLs, webhook secrets, owner IDs, private
   UMOs, and user denylist terms anywhere inside config values.

Security guarantee: ``RedactionEntry`` records ONLY ``(file_path, key_path,
reason, value_type)`` and NEVER stores raw secret values.
"""

from __future__ import annotations

import ast
import copy
import functools
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    Any,
    Collection,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)
from urllib.parse import urlparse

from astrbot_deadman.adapters.astrbot.plugin_rules.loader import PluginRule
from astrbot_deadman.adapters.astrbot.umo import (
    compute_anon_group_id,
    extract_group_id,
    extract_sender_id_from_umo,
    extract_webchat_cid,
    is_group_whitelisted,
    is_private_umo,
    is_private_whitelisted,
    parse_umo,
    rewrite_group_umo,
)
from astrbot_deadman.core.models import (
    PRIVATE_CHAT_POLICIES,
    PrivateChatPolicy,
    RedactionEntry,
)

logger = logging.getLogger(__name__)

# Built-in official public API / messaging / package hosts that are safe to preserve.
DEFAULT_OFFICIAL_API_HOSTS: FrozenSet[str] = frozenset(
    {
        # LLM & embedding official APIs
        "api.openai.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "api.deepseek.com",
        "dashscope.aliyuncs.com",
        "ark.cn-beijing.volces.com",
        "open.bigmodel.cn",
        "api.moonshot.cn",
        "api.moonshot.ai",
        "api.groq.com",
        "api.mistral.ai",
        "api.cohere.com",
        "api.x.ai",
        "api.siliconflow.cn",
        "openrouter.ai",
        "api.minimax.chat",
        "api.minimaxi.com",
        "api.stepfun.com",
        "api.lingyiwanwu.com",
        "api.baichuan-ai.com",
        "api.hunyuan.cloud.tencent.com",
        "aip.baidubce.com",
        "qianfan.baidubce.com",
        "api.fireworks.ai",
        "api.together.xyz",
        "api.perplexity.ai",
        "api.cerebras.ai",
        "api.sambanova.ai",
        "api.githubcopilot.com",
        "models.inference.ai.azure.com",
        "aistudio.google.com",
        "api.fish.audio",
        "fish.audio",
        "api.github.com",
        "github.com",
        "huggingface.co",
        "api-inference.huggingface.co",
        # Official messaging platform APIs
        "open.feishu.cn",
        "open.larksuite.com",
        "api.telegram.org",
        "discord.com",
        "api.weixin.qq.com",
        "qyapi.weixin.qq.com",
        "ilinkai.weixin.qq.com",
        "openws.work.weixin.qq.com",
        "api.dingtalk.com",
        "oapi.dingtalk.com",
        "slack.com",
        "api.line.me",
        "www.kookapp.cn",
        # Official AstrBot & Python package hosts
        "cloud.astrbot.app",
        "mirrors.aliyun.com",
        "pypi.org",
        # Safe documentation / example / loopback hosts
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "example.com",
        ".example.com",
        "example.org",
        ".example.org",
        "example.net",
        ".example.net",
        "misskey.example",
        "chat.example.com",
    }
)

# Built-in fallback set of AstrBot schema keys marked "secret": True in default.py,
# used even when app_dir is absent (e.g. Docker data/-only mounts).
BUILTIN_ASTRBOT_SCHEMA_SECRET_KEYS: FrozenSet[str] = frozenset(
    {
        "api_key",
        "app_secret",
        "app_token",
        "bot_token",
        "channel_access_token",
        "channel_secret",
        "client_secret",
        "cua_api_key",
        "discord_token",
        "encoding_aes_key",
        "jwt_secret",
        "key",
        "kook_bot_token",
        "lark_encrypt_key",
        "lark_verification_token",
        "mattermost_bot_token",
        "misskey_token",
        "moonshotai_api_key",
        "password",
        "pbkdf2_password",
        "recovery_code_hash",
        "satori_token",
        "secret",
        "secret_key",
        "shipyard_access_token",
        "shipyard_neo_access_token",
        "signing_secret",
        "telegram_token",
        "token",
        "wecomaibot_encoding_aes_key",
        "wecomaibot_token",
        "wecomaibot_ws_secret",
        "websearch_anysearch_key",
        "websearch_baidu_app_builder_key",
        "websearch_bocha_key",
        "websearch_brave_key",
        "websearch_deepseek_key",
        "websearch_exa_key",
        "websearch_firecrawl_key",
        "websearch_serpapi_key",
        "websearch_tavily_key",
        "weixin_oc_token",
        "ws_reverse_token",
    }
)

# Explicit platform / sandbox / credential keys across all 18 AstrBot platforms
# (including non-"secret" IDs & runtime session tokens that identify the instance).
PLATFORM_AND_CREDENTIAL_EXACT_KEYS: FrozenSet[str] = frozenset(
    {
        "appid",
        "app_id",
        "corpid",
        "corp_id",
        "client_id",
        "webhook_uuid",
        "msg_push_webhook_url",
        "weixin_oc_account_id",
        "weixin_oc_sync_buf",
        "weixin_oc_context_tokens",
        "wecomaibot_ws_bot_id",
        "card_template_id",
        "shipyard_endpoint",
        "shipyard_neo_endpoint",
        "shipyard_access_token",
        "shipyard_neo_access_token",
        "cua_api_key",
        "moonshotai_api_key",
        "sessdata",
        "bili_jct",
        "dedeuserid",
        "cookie",
        "cookies",
        "cert_file",
        "key_file",
        "ca_certs",
    }
)

# Harmless configuration keys whose names contain substrings like "token"/"auth"/"password".
SAFE_METADATA_KEY_NAMES: FrozenSet[str] = frozenset(
    {
        "auth_rate_limit",
        "enable_auth",
        "max_context_tokens",
        "max_output_tokens",
        "max_tokens",
        "password_change_required",
        "password_storage_upgraded",
        "show_token",
        "token_count",
        "token_limit",
        "token_usage",
        "use_file_service",
    }
)

_SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:"
    r"api_?key|access_?key|secret_?key|private_?key|encrypt_?key|aes_?key|signing_?key|"
    r"secret|token|tokens|password|passwd|pwd|credential|credentials|bearer|jwt|"
    r"totp_?secret|cookie|cookies|sessdata|bili_jct|dedeuserid|webhook_uuid|webhook_url|"
    r"push_url|corpid|corp_id|appid|app_id|client_id|ws_bot_id|context_tokens|sync_buf|"
    r"service_account|auth_header|authorization"
    r")$",
    re.IGNORECASE,
)

_IDENTITY_KEY_RE = re.compile(
    r"(?:^|_)(?:"
    r"owner_?id|owner_?ids|owner_?umo|admin_?id|admin_?ids|admins_?id|admin_?list|"
    r"admins|superusers|master_?id|master_?qq|user_?whitelist|private_?whitelist|"
    r"private_?umos|allow_?users|notify_?users|target_?umo|report_?target|creator"
    r")$",
    re.IGNORECASE,
)

_LOCATION_KEY_RE = re.compile(
    r"(?:^|_)(?:"
    r"lat|lng|latitude|longitude|home_?lat|home_?lng|home_?city|home_?address|"
    r"home_?location|owner_?location|real_?location|gps|coordinates"
    r")$",
    re.IGNORECASE,
)

_URL_KEY_RE = re.compile(
    r"(?:^|_)(?:"
    r"url|uri|endpoint|api_?base|base_?url|api_?base_?url|proxy|http_?proxy|"
    r"discord_?proxy|domain|callback_?api_?base|instance_?url"
    r")$",
    re.IGNORECASE,
)

_PATH_KEY_RE = re.compile(
    r"(?:^|_)(?:path|dir|directory|folder|file|cert_file|key_file|ca_certs|workspace_path)$",
    re.IGNORECASE,
)

# Value-level token patterns (prefixes split cleanly so leak scanners never self-trigger).
VALUE_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("api_key_sk", re.compile(r"\b" + "sk" + r"-(?:proj-|ant-|bay-)?[A-Za-z0-9_-]{16,}\b")),
    ("google_api_key", re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_-]{35}\b")),
    ("github_token", re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}\b")),
    ("slack_token", re.compile(r"\b" + "xo" + r"x[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("slack_app_token", re.compile(r"\b" + "xa" + r"pp-[0-9A-Za-z-]{10,}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    (
        "discord_bot_token",
        re.compile(r"\b[MN][A-Za-z0-9]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b"),
    ),
    ("aws_access_key", re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b")),
    ("lark_app_id", re.compile(r"\bcli_[a-f0-9]{16,}\b")),
    ("huggingface_token", re.compile(r"\b" + "hf" + r"_[A-Za-z0-9]{20,}\b")),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?"
            + "PRIVATE"
            + r" KEY-----(?:[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH )?"
            + "PRIVATE"
            + r" KEY-----)?"
        ),
    ),
    ("credentialed_url", re.compile(r"(?i)\b(?:https?|wss?|socks5h?)://[^/\s:@]{1,128}:[^/\s@]{1,256}@[^\s]{1,512}")),
    (
        "discord_webhook",
        re.compile(r"discord(?:app)?\.com/api/webhooks/\d{10,}/[A-Za-z0-9_-]{20,}"),
    ),
    (
        "slack_webhook",
        re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"),
    ),
    (
        "feishu_webhook",
        re.compile(r"open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9-]{16,}"),
    ),
    (
        "dingtalk_webhook",
        re.compile(r"oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9]{16,}"),
    ),
    (
        "wecom_webhook",
        re.compile(r"qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9-]{16,}"),
    ),
    ("cookie_sessdata", re.compile(r"(?i)\bSESSDATA=[^;\s\"']+")),
)

# 100%-sound C-speed literal substring pre-checks for VALUE_SECRET_PATTERNS
# (avoids running 20 full regex passes over multi-MB base64/text payloads).
_VALUE_SECRET_FAST_HINTS: Mapping[str, Tuple[str, ...]] = {
    "api_key_sk": ("sk" + "-",),
    "google_api_key": ("AI" + "za",),
    "github_token": ("_",),
    "github_fine_pat": ("github_" + "pat_",),
    "slack_token": ("xo" + "x", "-"),
    "slack_app_token": ("xa" + "pp-",),
    "telegram_bot_token": (":",),
    "discord_bot_token": (".",),
    "aws_access_key": ("AK" + "IA",),
    "lark_app_id": ("cli_",),
    "huggingface_token": ("hf" + "_",),
    "jwt_token": ("eyJ", ".eyJ"),
    "pem_private_key": ("-----BEGIN ",),
    "credentialed_url": ("://", "@"),
    "discord_webhook": ("/api/webhooks/",),
    "slack_webhook": ("hooks.slack.com/services/",),
    "feishu_webhook": ("open.feishu.cn/open-apis/",),
    "dingtalk_webhook": ("oapi.dingtalk.com/robot/",),
    "wecom_webhook": ("qyapi.weixin.qq.com/cgi-bin/",),
    "cookie_sessdata": ("=",),
}

# Sound any-of literal prefix pre-checks for multi-prefix rules.
_VALUE_SECRET_ANY_HINTS: Mapping[str, Tuple[str, ...]] = {
    "github_token": (
        "gh" + "p_",
        "gh" + "o_",
        "gh" + "u_",
        "gh" + "s_",
        "gh" + "r_",
    ),
    "slack_token": (
        "xo" + "xb-",
        "xo" + "xa-",
        "xo" + "xp-",
        "xo" + "xr-",
        "xo" + "xs-",
    ),
}

# Anchor metadata for lossless local-window scanning on large (> 4 KiB) payloads:
# rule_name -> (anchors, lookback_chars, lookahead_chars, extend_to_token_boundary)
_LOCAL_SLICE_SECRET_SPECS: Mapping[str, Tuple[Tuple[str, ...], int, int, bool]] = {
    "api_key_sk": (("sk" + "-",), 16, 512, True),
    "google_api_key": (("AI" + "za",), 16, 64, False),
    "github_token": (
        ("gh" + "p_", "gh" + "o_", "gh" + "u_", "gh" + "s_", "gh" + "r_"),
        16,
        512,
        True,
    ),
    "github_fine_pat": (("github_" + "pat_",), 16, 512, True),
    "slack_token": (
        ("xo" + "xb-", "xo" + "xa-", "xo" + "xp-", "xo" + "xr-", "xo" + "xs-"),
        16,
        512,
        True,
    ),
    "slack_app_token": (("xa" + "pp-",), 16, 512, True),
    "telegram_bot_token": ((":",), 16, 64, False),
    "discord_bot_token": ((".",), 32, 512, True),
    "aws_access_key": (("AK" + "IA",), 16, 32, False),
    "lark_app_id": (("cli_",), 16, 128, True),
    "huggingface_token": (("hf" + "_",), 16, 256, True),
    "credentialed_url": (("://",), 16, 1024, True),
    "discord_webhook": (("/api/webhooks/",), 32, 512, True),
    "slack_webhook": (("hooks.slack.com/services/",), 16, 512, True),
    "feishu_webhook": (("open.feishu.cn/open-apis/",), 16, 512, True),
    "dingtalk_webhook": (("oapi.dingtalk.com/robot/",), 16, 512, True),
    "wecom_webhook": (("qyapi.weixin.qq.com/cgi-bin/",), 16, 512, True),
}

_LOCAL_SLICE_THRESHOLD = 4096
_LOCAL_SLICE_STOP_RE: re.Pattern[str] = re.compile(r'[\s"\'<>`,;()\[\]{}\\]')
_TG_ANCHOR_RE: re.Pattern[str] = re.compile(r"\d{8,10}:")
_DISCORD_ANCHOR_RE: re.Pattern[str] = re.compile(
    r"[MN][A-Za-z0-9]{23,28}\.[A-Za-z0-9_-]{6}\."
)
_SESSDATA_HINT_RE: re.Pattern[str] = re.compile(r"(?i)sessdata=")
_MAX_LOCAL_ANCHOR_PROBES = 64
_MAX_LOCAL_WINDOWS = 512


def _has_sessdata_cookie(text: str) -> bool:
    """Fast zero-allocation check for case-insensitive ``sessdata=`` (handles 22 MB base64)."""
    if "=" not in text:
        return False
    if "SESSDATA=" in text or "sessdata=" in text:
        return True
    if len(text) <= _LOCAL_SLICE_THRESHOLD:
        return "sessdata=" in text.lower()
    # Scan only occurrences of 'a=' or 'A=' (1-2 hits max at base64 padding end!) instead of
    # allocating a 22 MB .lower() copy or running an unanchored (?i) regex over 22 MB.
    for tail in ("a=", "A="):
        probes = 0
        pos = text.find(tail)
        while pos != -1:
            probes += 1
            if probes > _MAX_LOCAL_ANCHOR_PROBES:
                return _SESSDATA_HINT_RE.search(text, max(0, pos - 7)) is not None
            if pos >= 7 and text[pos - 7 : pos + 2].lower() == "sessdata=":
                return True
            pos = text.find(tail, pos + 2)
    return False


def _scrub_secret_pattern_local_windows(
    current: str,
    rule_name: str,
    pattern: re.Pattern[str],
    spec: Tuple[Tuple[str, ...], int, int, bool],
    harvested_secrets_sink: Optional[Set[str]],
) -> Tuple[str, bool]:
    """Scan local anchor windows on strings > 4 KiB (100% lossless & strict O(N))."""
    anchors, back, fwd, extend_right = spec
    text_len = len(current)
    raw_windows: List[Tuple[int, int]] = []
    fallback_full = False

    def _run_full_scan() -> Tuple[str, bool]:
        matches = list(pattern.finditer(current))
        if not matches:
            return current, False
        if harvested_secrets_sink is not None:
            for m in matches:
                if is_harvestable_secret(m.group(0)):
                    harvested_secrets_sink.add(m.group(0))
        return pattern.sub("<REDACTED_SECRET>", current), True

    if rule_name == "telegram_bot_token":
        # Fast path for sparse-colon blobs (e.g. 22 MB data:audio/wav;base64,... with 1 colon);
        # switch to C-speed _TG_ANCHOR_RE after 64 probes to stay O(N) on ":" * 200_000!
        pos = current.find(":")
        probes = 0
        while pos != -1:
            probes += 1
            if probes > _MAX_LOCAL_ANCHOR_PROBES:
                scan_from = pos - 10 if pos > 10 else 0
                for m in _TG_ANCHOR_RE.finditer(current, scan_from):
                    ws = m.start() - 2 if m.start() > 2 else 0
                    we = m.end() + fwd if (m.end() + fwd) < text_len else text_len
                    raw_windows.append((ws, we))
                    if len(raw_windows) > _MAX_LOCAL_WINDOWS:
                        fallback_full = True
                        break
                break
            if (
                pos >= 8
                and current[pos - 1].isdigit()
                and current[pos - 8 : pos].isdigit()
            ):
                ws = pos - back if pos > back else 0
                we = pos + fwd if (pos + fwd) < text_len else text_len
                raw_windows.append((ws, we))
            pos = current.find(":", pos + 1)
    elif rule_name == "discord_bot_token":
        # C-speed anchor regex eliminates O(N^2) on repeated '.' while preserving 100% recall.
        for m in _DISCORD_ANCHOR_RE.finditer(current):
            ws = m.start() - 2 if m.start() > 2 else 0
            we = m.end() + fwd if (m.end() + fwd) < text_len else text_len
            if we < text_len:
                stop_m = _LOCAL_SLICE_STOP_RE.search(current, we)
                we = (stop_m.start() + 1) if stop_m is not None else text_len
            raw_windows.append((ws, we))
            if len(raw_windows) > _MAX_LOCAL_WINDOWS:
                fallback_full = True
                break
    else:
        for anchor in anchors:
            alen = len(anchor)
            pos = current.find(anchor)
            while pos != -1:
                win_start = pos - back if pos > back else 0
                win_end = pos + fwd if (pos + fwd) < text_len else text_len
                if extend_right and win_end < text_len:
                    stop_m = _LOCAL_SLICE_STOP_RE.search(current, win_end)
                    win_end = (stop_m.start() + 1) if stop_m is not None else text_len
                raw_windows.append((win_start, win_end))
                if len(raw_windows) > _MAX_LOCAL_WINDOWS:
                    fallback_full = True
                    break
                # For extend_right rules, win_end ends right after a stop/whitespace char so no
                # match can straddle win_end — advancing past win_end guarantees strict O(N)!
                next_pos = win_end if (extend_right and win_end > pos + alen) else (pos + alen)
                pos = current.find(anchor, next_pos)
            if fallback_full:
                break

    if fallback_full:
        return _run_full_scan()

    if not raw_windows:
        return current, False

    if len(raw_windows) > 1:
        raw_windows.sort()
    merged: List[Tuple[int, int]] = []
    total_win_chars = 0
    for ws, we in raw_windows:
        if merged and ws <= merged[-1][1]:
            if we > merged[-1][1]:
                total_win_chars += we - merged[-1][1]
                merged[-1] = (merged[-1][0], we)
        else:
            merged.append((ws, we))
            total_win_chars += we - ws

    if total_win_chars * 2 >= text_len:
        return _run_full_scan()

    match_spans: List[Tuple[int, int]] = []
    for ws, we in merged:
        scan_end = we + 1 if we < text_len else we
        for m in pattern.finditer(current, ws, scan_end):
            ms, me = m.start(), m.end()
            if match_spans and ms < match_spans[-1][1]:
                continue
            match_spans.append((ms, me))

    if not match_spans:
        return current, False

    out_parts: List[str] = []
    cursor = 0
    for ms, me in match_spans:
        if harvested_secrets_sink is not None:
            matched_str = current[ms:me]
            if is_harvestable_secret(matched_str):
                harvested_secrets_sink.add(matched_str)
        out_parts.append(current[cursor:ms])
        out_parts.append("<REDACTED_SECRET>")
        cursor = me
    out_parts.append(current[cursor:])
    return "".join(out_parts), True

_WINDOWS_HOME_RE = re.compile(
    r"(?i)[A-Za-z]:(?:\\+|/)Users(?:\\+|/)([A-Za-z0-9._-]+)(?:(?:\\+|/)[^\s\"'`,;)]*)?"
)
_MACOS_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9_])/Users/([A-Za-z0-9._-]+)(?:/[^\s\"'`,;)]*)?"
)
_LINUX_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9_])/home/([A-Za-z0-9._-]+)(?:/[^\s\"'`,;)]*)?"
)
# Linear-time, boundary-anchored, length-bounded inline private UMO regex (zero O(L^2) ReDoS).
# Excludes backslash (JSON escapes \" / \n), brackets, and CJK/fullwidth punctuation so
# retained UMOs followed by escaped quotes, newlines, or Chinese punctuation stay intact.
_PRIVATE_UMO_INLINE_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{1,64}:(?:FriendMessage|OtherMessage):"
    r"[^\s\"'<>`,;()\[\]{}\\\u3000-\u303f\uff00-\uffef]{1,256}"
    r"|(?<![A-Za-z0-9_.-])webchat!"
    r"[^\s\"'<>`,;()\[\]{}\\\u3000-\u303f\uff00-\uffef!]{1,128}"
    r"![^\s\"'<>`,;()\[\]{}\\\u3000-\u303f\uff00-\uffef]{1,256}"
)
_URL_SCHEME_RE = re.compile(r"(?i)^(?:https?|wss?|socks5h?)://")

# Common benign placeholder values excluded from global secret harvesting & doc-path scrubbing.
_SAFE_HARVEST_PLACEHOLDERS: FrozenSet[str] = frozenset(
    {
        "astrbot",
        "changeme",
        "change_me",
        "default",
        "example",
        "example.com",
        "example.org",
        "false",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "none",
        "null",
        "placeholder",
        "redacted",
        "true",
        "your-api-key",
        "your_api_key",
    }
)

# Benign documentation/example usernames left untouched when scrubbing third-party plugin code/docs.
BENIGN_DOC_PLACEHOLDER_USERS: FrozenSet[str] = frozenset(
    {
        "admin",
        "administrator",
        "alice",
        "bob",
        "charlie",
        "default",
        "demo",
        "example",
        "guest",
        "me",
        "name",
        "owner",
        "placeholder",
        "public",
        "redacted",
        "redacted_path",
        "root",
        "runner",
        "test",
        "testuser",
        "ubuntu",
        "user",
        "username",
        "xxx",
        "your-user",
        "your_name",
        "your_user",
        "yourname",
    }
)


def is_harvestable_secret(value: str) -> bool:
    """Return True iff ``value`` is suitable for global substring secret harvesting/scrubbing.

    Requires ``len >= 8`` and rejects pure-digit numeric strings (ports, timestamps,
    numeric app/group IDs) and benign placeholders so harvesting a secret key field
    never causes false self-collisions against unrelated numeric fields.
    """
    cleaned = value.strip()
    if len(cleaned) < 8:
        return False
    if cleaned.isdigit():
        return False
    lower = cleaned.lower()
    if lower in _SAFE_HARVEST_PLACEHOLDERS:
        return False
    if lower.startswith(("<redacted", "[redacted")):
        return False
    return True


def _normalize_relay_host(raw: str) -> Optional[str]:
    text = str(raw).strip().lower()
    if not text:
        return None
    if "://" in text:
        host = _extract_host(text)
    else:
        host = text.split("/", 1)[0].split(":", 1)[0].strip().lower()
    if not host or len(host) < 4:
        return None
    if host in _SAFE_HARVEST_PLACEHOLDERS or _is_official_host(host, DEFAULT_OFFICIAL_API_HOSTS):
        return None
    return host


def _value_type_name(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    if value is None:
        return "null"
    return "string"


def _empty_like(value: Any) -> Any:
    if isinstance(value, list):
        return []
    if isinstance(value, dict):
        return {}
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return 0
    return ""


def _is_non_empty_value(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict)):
        return len(value) > 0
    return True


def _sanitize_key_segment(segment: str, owner_ids: Collection[str]) -> str:
    """Prevent accidental leakage of secret tokens or owner IDs inside key_path metadata."""
    cleaned = str(segment)
    for _name, pattern in VALUE_SECRET_PATTERNS:
        if pattern.search(cleaned):
            return "<redacted_key>"
    if cleaned in owner_ids:
        return "<owner_key>"
    if parse_umo(cleaned) is not None and is_private_umo(cleaned):
        return "<private_umo_key>"
    return cleaned


def _harvest_strings(value: Any, target: Set[str]) -> None:
    """Harvest non-trivial, non-pure-digit secret strings into in-memory set (never serialized)."""
    if isinstance(value, str):
        cleaned = value.strip()
        if is_harvestable_secret(cleaned):
            target.add(cleaned)
    elif isinstance(value, list):
        for item in value:
            _harvest_strings(item, target)
    elif isinstance(value, Mapping):
        for v in value.values():
            _harvest_strings(v, target)


def _extract_host(url: str) -> Optional[str]:
    try:
        parsed = urlparse(url.strip())
        return (parsed.hostname or "").lower() or None
    except ValueError:
        return None


def _is_official_host(host: str, official_hosts: FrozenSet[str]) -> bool:
    norm = host.strip().lower()
    if norm in official_hosts:
        return True
    for allowed in official_hosts:
        if allowed.startswith(".") and norm.endswith(allowed):
            return True
    return False


def _has_webhook_or_cred_secret(url: str) -> bool:
    for name, pattern in VALUE_SECRET_PATTERNS:
        if name in (
            "credentialed_url",
            "discord_webhook",
            "slack_webhook",
            "feishu_webhook",
            "dingtalk_webhook",
            "wecom_webhook",
            "telegram_bot_token",
        ) and pattern.search(url):
            return True
    return False


# ---------------------------------------------------------------------------
# Layer 1: Static schema-driven secret key discovery
# ---------------------------------------------------------------------------


def _ast_extract_secret_keys_from_dict(node: ast.Dict, out: Set[str]) -> None:
    """Recursively inspect an AST Dict literal for entries marking ``'secret': True``."""
    for key_node, val_node in zip(node.keys, node.values, strict=False):
        if isinstance(val_node, ast.Dict):
            # Check if this dict itself contains "secret": True
            is_secret = False
            for sub_k, sub_v in zip(val_node.keys, val_node.values, strict=False):
                if (
                    isinstance(sub_k, ast.Constant)
                    and sub_k.value == "secret"
                    and isinstance(sub_v, ast.Constant)
                    and sub_v.value is True
                ):
                    is_secret = True
                    break
            if is_secret and isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                raw_key = key_node.value.strip()
                if raw_key:
                    out.add(raw_key)
                    if "." in raw_key:
                        out.add(raw_key.rsplit(".", 1)[-1])
            _ast_extract_secret_keys_from_dict(val_node, out)
        elif isinstance(val_node, (ast.List, ast.Tuple)):
            for elem in val_node.elts:
                if isinstance(elem, ast.Dict):
                    _ast_extract_secret_keys_from_dict(elem, out)


def extract_astrbot_schema_secret_keys(app_dir: Optional[Path] = None) -> Set[str]:
    """Extract all ``secret: True`` config keys from AstrBot ``default.py`` via static AST.

    Always unions with ``BUILTIN_ASTRBOT_SCHEMA_SECRET_KEYS`` so Docker users
    without host ``app_dir`` remain fully protected.
    """
    keys: Set[str] = set(BUILTIN_ASTRBOT_SCHEMA_SECRET_KEYS)
    if app_dir is None:
        return keys

    app_path = Path(app_dir)
    candidates = (
        app_path / "astrbot" / "core" / "config" / "default.py",
        app_path / "backend" / "app" / "astrbot" / "core" / "config" / "default.py",
        app_path / "core" / "config" / "default.py",
    )
    for default_py in candidates:
        if not default_py.is_file():
            continue
        try:
            source = default_py.read_text(encoding="utf-8-sig")
            tree = ast.parse(source, filename=str(default_py))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                _ast_extract_secret_keys_from_dict(node, keys)
        break
    return keys


def _walk_plugin_schema(
    obj: Any,
    out: Set[str],
    prefix: str = "",
) -> None:
    """Recursively extract secret/password keys from ``_conf_schema.json``."""
    if not isinstance(obj, Mapping):
        return
    for key, val in obj.items():
        if not isinstance(val, Mapping):
            continue
        dotted = f"{prefix}.{key}" if prefix else str(key)
        is_secret = (
            val.get("secret") is True
            or str(val.get("type") or "").strip().lower() == "password"
            or str(val.get("format") or "").strip().lower() == "password"
        )
        if is_secret:
            out.add(str(key))
            out.add(dotted)
        # Recurse into AstrBot object items / JSON Schema properties
        for container_key in ("items", "properties", "fields"):
            sub = val.get(container_key)
            if isinstance(sub, Mapping):
                _walk_plugin_schema(sub, out, prefix=dotted)


def extract_plugin_schema_secret_keys(plugin_dir: Optional[Path]) -> Set[str]:
    """Parse ``<plugin_dir>/_conf_schema.json`` and return all secret field names/paths."""
    keys: Set[str] = set()
    if plugin_dir is None:
        return keys
    schema_path = Path(plugin_dir) / "_conf_schema.json"
    if not schema_path.is_file():
        return keys
    try:
        raw = schema_path.read_text(encoding="utf-8-sig")
        data = json.loads(raw) if raw.strip() else {}
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return keys
    _walk_plugin_schema(data, keys)
    return keys


# ---------------------------------------------------------------------------
# Layer 3: Reusable value/text scrubbing helper
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=2048)
def _compile_id_boundary_re(identifier: str) -> re.Pattern[str]:
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(identifier) + r"(?![A-Za-z0-9])")


@functools.lru_cache(maxsize=512)
def _compile_host_boundary_re(host: str) -> re.Pattern[str]:
    return re.compile(r"(?<![A-Za-z0-9-])" + re.escape(host) + r"(?![A-Za-z0-9-])", re.IGNORECASE)


def _replace_owner_ids_in_text(text: str, owner_ids: Collection[str]) -> Tuple[str, bool]:
    hits = [s for x in owner_ids if (s := str(x).strip()) and s in text]
    if not hits:
        return text, False
    changed = False
    result = text
    for oid in sorted(set(hits), key=len, reverse=True):
        if oid not in result:
            continue
        if result == oid:
            return "<REDACTED_OWNER>", True
        # Long unique IDs (9+ chars, or 8+ non-numeric chars) use direct substring
        # replacement so composite keys with alphanumeric prefixes (e.g. a<id>, 8<id>)
        # never survive raw-byte SQLite scans; shorter IDs stay boundary-guarded.
        if len(oid) >= 9 or (len(oid) >= 8 and not oid.isdigit()):
            result = result.replace(oid, "<REDACTED_OWNER>")
            changed = True
            continue
        pattern = _compile_id_boundary_re(oid)
        new_text, count = pattern.subn("<REDACTED_OWNER>", result)
        if count > 0:
            result = new_text
            changed = True
    return result, changed


def scrub_known_indicators_in_text(
    text: str,
    *,
    owner_ids: Collection[str] = (),
    harvested_secrets: Collection[str] = (),
    relay_hosts: Collection[str] = (),
) -> Tuple[str, List[str]]:
    """Scrub known harvested secrets, custom relay hosts, and owner/private IDs from code/text.

    Leaves unrelated code tokens, synthetic test syntax, and official vendor hosts intact.
    """
    if not text:
        return text, []

    current = text
    reasons: List[str] = []

    if harvested_secrets:
        secret_hits = [
            s
            for raw_s in harvested_secrets
            if isinstance(raw_s, str)
            and is_harvestable_secret(raw_s)
            and (s := raw_s.strip()) in current
        ]
        for secret in sorted(set(secret_hits), key=len, reverse=True):
            if secret in current:
                current = current.replace(secret, "<REDACTED_SECRET>")
                reasons.append("harvested_secret")

    if relay_hosts:
        norm_hosts = sorted(
            {
                norm
                for raw_h in relay_hosts
                if (norm := _normalize_relay_host(raw_h)) is not None
            },
            key=len,
            reverse=True,
        )
        if norm_hosts:
            lower_current = current.lower()
            for host in norm_hosts:
                if host not in lower_current:
                    continue
                new_text, count = _compile_host_boundary_re(host).subn("<REDACTED_HOST>", current)
                if count > 0:
                    current = new_text
                    lower_current = current.lower()
                    reasons.append("relay_host")

    if owner_ids:
        current, owner_hit = _replace_owner_ids_in_text(current, owner_ids)
        if owner_hit:
            reasons.append("owner_id")

    return current, reasons


def _harvest_os_username_from_path(value: Any, harvested_os_usernames: Set[str]) -> None:
    """Extract an OS username from a structured filesystem path configuration field."""
    if not isinstance(value, str) or not value.strip():
        return
    for path_re in (_WINDOWS_HOME_RE, _MACOS_HOME_RE, _LINUX_HOME_RE):
        match = path_re.search(value)
        if match:
            uname = match.group(1).strip()
            if uname:
                harvested_os_usernames.add(uname)
            return


def scrub_os_home_paths(
    text: str,
    *,
    os_usernames: Collection[str] = (),
    harvested_os_usernames: Optional[Set[str]] = None,
    preserve_placeholder_users: bool = True,
) -> Tuple[str, List[str]]:
    """Scrub OS user home paths while optionally preserving benign doc placeholder usernames.

    Any username explicitly listed in ``os_usernames`` is ALWAYS scrubbed (even if it
    overlaps with a placeholder name). When ``preserve_placeholder_users=True``,
    benign documentation examples (e.g. ``/home/user``, ``C:\\Users\\alice``) are left
    intact while real/non-placeholder usernames are scrubbed to ``<REDACTED_PATH>``.
    """
    if not text:
        return text, []

    explicit_lower = {
        str(u).strip().lower() for u in os_usernames if str(u).strip()
    }
    current = text
    reasons: List[str] = []

    has_win_hint = ":\\" in current or ":/" in current
    has_mac_hint = "/Users/" in current
    has_linux_hint = "/home/" in current

    def _make_replacer(os_label: str) -> Any:
        hit_flag = False

        def _replace(match: re.Match[str]) -> str:
            nonlocal hit_flag
            uname = match.group(1).strip()
            uname_lower = uname.lower()
            if uname_lower in explicit_lower:
                hit_flag = True
                if harvested_os_usernames is not None and uname:
                    harvested_os_usernames.add(uname)
                return "<REDACTED_PATH>"
            if preserve_placeholder_users and uname_lower in BENIGN_DOC_PLACEHOLDER_USERS:
                return match.group(0)
            hit_flag = True
            if (
                harvested_os_usernames is not None
                and uname
                and uname_lower not in BENIGN_DOC_PLACEHOLDER_USERS
            ):
                harvested_os_usernames.add(uname)
            return "<REDACTED_PATH>"

        return _replace, lambda: hit_flag

    for os_label, hint, path_re in (
        ("windows", has_win_hint, _WINDOWS_HOME_RE),
        ("macos", has_mac_hint, _MACOS_HOME_RE),
        ("linux", has_linux_hint, _LINUX_HOME_RE),
    ):
        if not hint:
            continue
        replacer, did_hit = _make_replacer(os_label)
        updated = path_re.sub(replacer, current)
        if did_hit():
            current = updated
            reasons.append(f"os_home_path:{os_label}")

    # Also catch explicit tilde home references (~<real_user>/...) when os_usernames is provided.
    if explicit_lower and "~" in current:
        for uname in sorted(
            {str(u).strip() for u in os_usernames if str(u).strip()},
            key=len,
            reverse=True,
        ):
            tilde_re = re.compile(
                r"(?<![A-Za-z0-9_])~" + re.escape(uname) + r"(?:/[^\s\"'`,;)]*)?",
                re.IGNORECASE,
            )
            new_text, count = tilde_re.subn("<REDACTED_PATH>", current)
            if count > 0:
                current = new_text
                reasons.append("os_home_path:tilde")

    return current, reasons


def _normalize_private_policy(policy: str) -> PrivateChatPolicy:
    cleaned = str(policy or "strip_all").strip() or "strip_all"
    if cleaned not in PRIVATE_CHAT_POLICIES:
        raise ValueError(
            f"private_chat_policy must be one of {PRIVATE_CHAT_POLICIES}, got {policy!r}"
        )
    return cleaned  # type: ignore[return-value]


def _is_private_umo_retained(
    raw_umo: str,
    *,
    private_chat_policy: PrivateChatPolicy,
    retained_private_umos: Collection[str],
    private_whitelist: Collection[str],
    platform_types: Optional[Mapping[str, str]],
) -> bool:
    if private_chat_policy == "strip_all":
        return False
    if private_chat_policy == "keep_all":
        return True
    cleaned = str(raw_umo or "").strip()
    if not cleaned:
        return False
    if retained_private_umos and cleaned in retained_private_umos:
        return True
    if private_whitelist and is_private_whitelisted(
        cleaned,
        private_whitelist,
        platform_types=platform_types,
    ):
        return True
    if retained_private_umos and is_private_whitelisted(
        cleaned,
        retained_private_umos,
        platform_types=platform_types,
    ):
        return True
    return False


def _effective_forbidden_owner_ids(
    owner_ids: Collection[str],
    *,
    private_chat_policy: PrivateChatPolicy,
    retained_private_umos: Collection[str],
    private_whitelist: Collection[str],
    platform_types: Optional[Mapping[str, str]],
) -> Set[str]:
    """Return owner/private IDs that remain forbidden for text/key scrubbing under policy."""
    if not owner_ids:
        return set()
    if private_chat_policy == "keep_all":
        return set()
    cleaned_ids = {str(x).strip() for x in owner_ids if str(x).strip()}
    if private_chat_policy == "strip_all":
        return cleaned_ids
    retained_ids: Set[str] = set()
    for item in (*retained_private_umos, *private_whitelist):
        raw = str(item or "").strip()
        if not raw:
            continue
        retained_ids.add(raw)
        parsed = parse_umo(raw)
        if parsed is not None:
            retained_ids.add(parsed.session_id)
            sender = extract_sender_id_from_umo(parsed, platform_types=platform_types)
            if sender and not parsed.is_webchat:
                retained_ids.add(sender)
            wc_cid = extract_webchat_cid(parsed)
            if wc_cid:
                retained_ids.add(wc_cid)
        elif raw.startswith("webchat!"):
            wc_cid = extract_webchat_cid(raw)
            if wc_cid:
                retained_ids.add(wc_cid)
        elif ":" in raw and not raw.startswith("@"):
            _, rest = raw.split(":", 1)
            if rest.strip():
                retained_ids.add(rest.strip())
    return cleaned_ids - retained_ids


class CompiledTextScrubber:
    """Pre-compiled text scrubber avoiding per-cell sorting/parsing across millions of rows."""

    __slots__ = (
        "policy",
        "valid_secrets",
        "norm_relay_hosts",
        "os_usernames_lower",
        "os_tilde_patterns",
        "preserve_placeholder_home_paths",
        "retained_private_umos",
        "private_whitelist",
        "platform_types",
        "effective_owners",
        "denylist_patterns",
    )

    def __init__(
        self,
        *,
        owner_ids: Collection[str] = (),
        custom_denylist: Sequence[str] = (),
        harvested_secrets: Optional[Collection[str]] = None,
        relay_hosts: Collection[str] = (),
        os_usernames: Collection[str] = (),
        preserve_placeholder_home_paths: bool = False,
        private_chat_policy: PrivateChatPolicy = "strip_all",
        retained_private_umos: Collection[str] = (),
        private_whitelist: Collection[str] = (),
        platform_types: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.policy: PrivateChatPolicy = _normalize_private_policy(private_chat_policy)
        self.preserve_placeholder_home_paths = bool(preserve_placeholder_home_paths)
        self.platform_types: Mapping[str, str] = dict(platform_types) if platform_types else {}
        self.retained_private_umos: FrozenSet[str] = frozenset(
            str(u).strip() for u in retained_private_umos if str(u).strip()
        )
        self.private_whitelist: Tuple[str, ...] = tuple(
            str(w).strip() for w in private_whitelist if str(w).strip()
        )

        self.valid_secrets: Tuple[str, ...] = (
            tuple(
                sorted(
                    {
                        s.strip()
                        for s in harvested_secrets
                        if isinstance(s, str) and is_harvestable_secret(s)
                    },
                    key=len,
                    reverse=True,
                )
            )
            if harvested_secrets
            else ()
        )

        norm_hosts = sorted(
            {
                norm
                for raw_h in relay_hosts
                if (norm := _normalize_relay_host(raw_h)) is not None
            },
            key=len,
            reverse=True,
        )
        self.norm_relay_hosts: Tuple[Tuple[str, re.Pattern[str]], ...] = tuple(
            (host, _compile_host_boundary_re(host)) for host in norm_hosts
        )

        clean_os_users = sorted(
            {str(u).strip() for u in os_usernames if str(u).strip()},
            key=len,
            reverse=True,
        )
        self.os_usernames_lower: FrozenSet[str] = frozenset(u.lower() for u in clean_os_users)
        self.os_tilde_patterns: Tuple[re.Pattern[str], ...] = tuple(
            re.compile(
                r"(?<![A-Za-z0-9_])~" + re.escape(uname) + r"(?:/[^\s\"'`,;)]*)?",
                re.IGNORECASE,
            )
            for uname in clean_os_users
        )

        eff_owner_set = _effective_forbidden_owner_ids(
            owner_ids,
            private_chat_policy=self.policy,
            retained_private_umos=self.retained_private_umos,
            private_whitelist=self.private_whitelist,
            platform_types=self.platform_types,
        )
        owner_entries: List[Tuple[str, bool, Optional[re.Pattern[str]]]] = []
        for oid in sorted(eff_owner_set, key=len, reverse=True):
            is_direct = len(oid) >= 9 or (len(oid) >= 8 and not oid.isdigit())
            owner_entries.append(
                (oid, is_direct, None if is_direct else _compile_id_boundary_re(oid))
            )
        self.effective_owners: Tuple[Tuple[str, bool, Optional[re.Pattern[str]]], ...] = tuple(
            owner_entries
        )

        deny_entries: List[Tuple[str, re.Pattern[str]]] = []
        seen_deny: Set[str] = set()
        for word in custom_denylist:
            cleaned = str(word).strip()
            if not cleaned:
                continue
            low = cleaned.lower()
            if low in seen_deny:
                continue
            seen_deny.add(low)
            deny_entries.append((low, re.compile(re.escape(cleaned), re.IGNORECASE)))
        self.denylist_patterns: Tuple[Tuple[str, re.Pattern[str]], ...] = tuple(deny_entries)

    def scrub(
        self,
        text: str,
        *,
        harvested_secrets_sink: Optional[Set[str]] = None,
        harvested_os_usernames_sink: Optional[Set[str]] = None,
    ) -> Tuple[str, List[str]]:
        if not text:
            return text, []

        current = text
        reasons: List[str] = []

        # 1. Secret token / credential / webhook regexes (shortest match across all rules is 10)
        if len(current) >= 10:
            for rule_name, pattern in VALUE_SECRET_PATTERNS:
                hints = _VALUE_SECRET_FAST_HINTS.get(rule_name)
                if hints and not all(h in current for h in hints):
                    continue
                any_hints = _VALUE_SECRET_ANY_HINTS.get(rule_name)
                if any_hints and not any(h in current for h in any_hints):
                    continue
                if rule_name == "cookie_sessdata" and not _has_sessdata_cookie(current):
                    continue
                if len(current) > _LOCAL_SLICE_THRESHOLD:
                    spec = _LOCAL_SLICE_SECRET_SPECS.get(rule_name)
                    if spec is not None:
                        updated, matched = _scrub_secret_pattern_local_windows(
                            current,
                            rule_name,
                            pattern,
                            spec,
                            harvested_secrets_sink,
                        )
                        if matched:
                            current = updated
                            reasons.append(f"value_token:{rule_name}")
                        continue
                matches = list(pattern.finditer(current))
                if matches:
                    if harvested_secrets_sink is not None:
                        for m in matches:
                            if is_harvestable_secret(m.group(0)):
                                harvested_secrets_sink.add(m.group(0))
                    current = pattern.sub("<REDACTED_SECRET>", current)
                    reasons.append(f"value_token:{rule_name}")

        # 1b. Pre-sorted harvested secrets
        for secret in self.valid_secrets:
            if secret in current:
                current = current.replace(secret, "<REDACTED_SECRET>")
                reasons.append("harvested_secret")

        # 1c. Pre-compiled custom relay / proxy hostnames
        lower_current: Optional[str] = None
        if self.norm_relay_hosts:
            lower_current = current.lower()
            for host, host_re in self.norm_relay_hosts:
                if host not in lower_current:
                    continue
                new_text, count = host_re.subn("<REDACTED_HOST>", current)
                if count > 0:
                    current = new_text
                    lower_current = current.lower()
                    reasons.append("relay_host")

        # 2. OS user home paths (fast C-level literal pre-check skips ~99.9% of cells cleanly)
        has_win = ":\\" in current or ":/" in current
        has_mac = "/Users/" in current
        has_lin = "/home/" in current
        has_tilde = bool(self.os_tilde_patterns) and "~" in current
        if has_win or has_mac or has_lin or has_tilde:
            if has_win or has_mac or has_lin:
                explicit_lower = self.os_usernames_lower
                preserve_ph = self.preserve_placeholder_home_paths
                for os_label, hint, path_re in (
                    ("windows", has_win, _WINDOWS_HOME_RE),
                    ("macos", has_mac, _MACOS_HOME_RE),
                    ("linux", has_lin, _LINUX_HOME_RE),
                ):
                    if not hint:
                        continue
                    hit_flag = False

                    def _replace_home(
                        match: re.Match[str],
                        _explicit: FrozenSet[str] = explicit_lower,
                        _preserve: bool = preserve_ph,
                    ) -> str:
                        nonlocal hit_flag
                        uname = match.group(1).strip()
                        uname_lower = uname.lower()
                        if uname_lower in _explicit:
                            hit_flag = True
                            if harvested_os_usernames_sink is not None and uname:
                                harvested_os_usernames_sink.add(uname)
                            return "<REDACTED_PATH>"
                        if _preserve and uname_lower in BENIGN_DOC_PLACEHOLDER_USERS:
                            return match.group(0)
                        hit_flag = True
                        if (
                            harvested_os_usernames_sink is not None
                            and uname
                            and uname_lower not in BENIGN_DOC_PLACEHOLDER_USERS
                        ):
                            harvested_os_usernames_sink.add(uname)
                        return "<REDACTED_PATH>"

                    updated = path_re.sub(_replace_home, current)
                    if hit_flag:
                        current = updated
                        lower_current = None
                        reasons.append(f"os_home_path:{os_label}")

            if has_tilde:
                for tilde_re in self.os_tilde_patterns:
                    new_text, count = tilde_re.subn("<REDACTED_PATH>", current)
                    if count > 0:
                        current = new_text
                        lower_current = None
                        reasons.append("os_home_path:tilde")

        # 3. Private UMOs (FriendMessage / OtherMessage / webchat!...)
        if self.policy != "keep_all" and (
            ":FriendMessage:" in current
            or ":OtherMessage:" in current
            or "webchat!" in current
        ):
            if self.policy == "strip_all":
                if _PRIVATE_UMO_INLINE_RE.search(current):
                    current = _PRIVATE_UMO_INLINE_RE.sub("<REDACTED_PRIVATE_UMO>", current)
                    lower_current = None
                    reasons.append("private_umo")
            else:
                replaced_any = False

                def _replace_non_retained_umo(match: re.Match[str]) -> str:
                    nonlocal replaced_any
                    matched = match.group(0)
                    if _is_private_umo_retained(
                        matched,
                        private_chat_policy=self.policy,
                        retained_private_umos=self.retained_private_umos,
                        private_whitelist=self.private_whitelist,
                        platform_types=self.platform_types,
                    ):
                        return matched
                    replaced_any = True
                    return "<REDACTED_PRIVATE_UMO>"

                updated_umo = _PRIVATE_UMO_INLINE_RE.sub(_replace_non_retained_umo, current)
                if replaced_any:
                    current = updated_umo
                    lower_current = None
                    reasons.append("private_umo")

        # 4. Pre-computed forbidden owner / private IDs
        if self.effective_owners:
            owner_hit = False
            for oid, is_direct, boundary_re in self.effective_owners:
                if oid not in current:
                    continue
                if current == oid:
                    current = "<REDACTED_OWNER>"
                    owner_hit = True
                    break
                if is_direct:
                    current = current.replace(oid, "<REDACTED_OWNER>")
                    owner_hit = True
                elif boundary_re is not None:
                    new_text, count = boundary_re.subn("<REDACTED_OWNER>", current)
                    if count > 0:
                        current = new_text
                        owner_hit = True
            if owner_hit:
                lower_current = None
                reasons.append("owner_id")

        # 5. Pre-compiled custom denylist
        if self.denylist_patterns:
            if lower_current is None:
                lower_current = current.lower()
            for word_lower, word_re in self.denylist_patterns:
                if word_lower not in lower_current:
                    continue
                new_text, count = word_re.subn("<REDACTED>", current)
                if count > 0:
                    current = new_text
                    lower_current = current.lower()
                    reasons.append("custom_denylist")

        return current, reasons


def scrub_text_value(
    text: str,
    *,
    owner_ids: Collection[str] = (),
    custom_denylist: Sequence[str] = (),
    harvested_secrets: Optional[Collection[str]] = None,
    relay_hosts: Collection[str] = (),
    os_usernames: Collection[str] = (),
    harvested_os_usernames: Optional[Set[str]] = None,
    preserve_placeholder_home_paths: bool = False,
    private_chat_policy: PrivateChatPolicy = "strip_all",
    retained_private_umos: Collection[str] = (),
    private_whitelist: Collection[str] = (),
    platform_types: Optional[Mapping[str, str]] = None,
) -> Tuple[str, List[str]]:
    """Scrub secrets, relay hosts, OS home paths, private UMOs, owner IDs, and denylist words.

    ``harvested_secrets`` may be any ``Collection[str]`` of previously harvested
    secrets to scrub out of ``text``; if it is a mutable ``set``, newly matched
    regex secrets are also added to it in-place for downstream auditing.

    Returns ``(scrubbed_text, list_of_reasons)``.
    """
    policy = _normalize_private_policy(private_chat_policy)
    if not text:
        return text, []

    compiled = CompiledTextScrubber(
        owner_ids=owner_ids,
        custom_denylist=custom_denylist,
        harvested_secrets=harvested_secrets,
        relay_hosts=relay_hosts,
        os_usernames=os_usernames,
        preserve_placeholder_home_paths=preserve_placeholder_home_paths,
        private_chat_policy=policy,
        retained_private_umos=retained_private_umos,
        private_whitelist=private_whitelist,
        platform_types=platform_types,
    )
    return compiled.scrub(
        text,
        harvested_secrets_sink=harvested_secrets if isinstance(harvested_secrets, set) else None,
        harvested_os_usernames_sink=harvested_os_usernames,
    )


# ---------------------------------------------------------------------------
# Result container & recursive scrubber engine
# ---------------------------------------------------------------------------


@dataclass
class ConfigScrubResult:
    """Result of scrubbing one configuration object."""

    data: Dict[str, Any]
    redactions: List[RedactionEntry] = field(default_factory=list)
    harvested_secrets: Set[str] = field(default_factory=set)
    harvested_relay_hosts: Set[str] = field(default_factory=set)
    harvested_os_usernames: Set[str] = field(default_factory=set)


def _record_redaction(
    redactions: List[RedactionEntry],
    *,
    file_path: str,
    key_path: str,
    reason: str,
    value_type: str,
) -> None:
    redactions.append(
        RedactionEntry(
            file_path=file_path,
            key_path=key_path,
            reason=reason,
            value_type=value_type,
        )
    )


def _filter_group_list(
    items: Sequence[Any],
    *,
    whitelist_groups: Collection[str],
    owner_ids: Collection[str],
    platform_types: Mapping[str, str],
    salt: str,
    keep_non_whitelisted_anon: bool = False,
    private_chat_policy: PrivateChatPolicy = "strip_all",
    private_whitelist: Collection[str] = (),
    retained_private_umos: Collection[str] = (),
) -> Tuple[List[Any], bool]:
    """Filter a list of group/session IDs or UMOs according to group & private chat policies."""
    policy = _normalize_private_policy(private_chat_policy)
    forbidden_owners = _effective_forbidden_owner_ids(
        owner_ids,
        private_chat_policy=policy,
        retained_private_umos=retained_private_umos,
        private_whitelist=private_whitelist,
        platform_types=platform_types,
    )
    result: List[Any] = []
    changed = False
    for item in items:
        if not isinstance(item, (str, int)):
            changed = True
            continue
        raw = str(item).strip()
        if not raw:
            continue

        parsed = parse_umo(raw)
        if parsed is not None:
            if is_private_umo(parsed, platform_types=platform_types):
                if _is_private_umo_retained(
                    parsed.canonical,
                    private_chat_policy=policy,
                    retained_private_umos=retained_private_umos,
                    private_whitelist=private_whitelist,
                    platform_types=platform_types,
                ):
                    result.append(parsed.canonical)
                else:
                    changed = True
                continue
            gid = extract_group_id(parsed, owner_ids, platform_types=platform_types)
            if gid is None:
                changed = True
                continue
            if is_group_whitelisted(gid, whitelist_groups, platform_id=parsed.platform_id):
                rewritten = rewrite_group_umo(parsed, gid) or raw
                if rewritten != raw:
                    changed = True
                result.append(rewritten)
            elif keep_non_whitelisted_anon:
                anon = compute_anon_group_id(gid, salt)
                rewritten = rewrite_group_umo(parsed, anon)
                if rewritten:
                    result.append(rewritten)
                changed = True
            else:
                changed = True
            continue

        if raw.startswith("webchat!"):
            if _is_private_umo_retained(
                raw,
                private_chat_policy=policy,
                retained_private_umos=retained_private_umos,
                private_whitelist=private_whitelist,
                platform_types=platform_types,
            ):
                result.append(raw)
            else:
                changed = True
            continue

        if raw in forbidden_owners:
            changed = True
            continue

        if policy != "strip_all" and (
            (policy == "keep_all" and raw in owner_ids)
            or is_private_whitelisted(raw, private_whitelist, platform_types=platform_types)
            or (
                retained_private_umos
                and is_private_whitelisted(
                    raw, retained_private_umos, platform_types=platform_types
                )
            )
        ):
            result.append(item)
            continue

        if is_group_whitelisted(raw, whitelist_groups):
            result.append(item)
        elif keep_non_whitelisted_anon:
            anon = compute_anon_group_id(raw, salt)
            result.append(int(anon) if isinstance(item, int) and anon.isdigit() else anon)
            changed = True
        else:
            changed = True

    return result, changed


def _filter_private_list(
    items: Sequence[Any],
    *,
    private_chat_policy: PrivateChatPolicy,
    private_whitelist: Collection[str],
    retained_private_umos: Collection[str],
    platform_types: Mapping[str, str],
) -> Tuple[List[Any], bool]:
    """Filter a plugin config's private-chat whitelist according to ``private_chat_policy``."""
    policy = _normalize_private_policy(private_chat_policy)
    if policy == "strip_all":
        return [], bool(items)

    result: List[Any] = []
    changed = False
    for item in items:
        if not isinstance(item, (str, int)):
            changed = True
            continue
        raw = str(item).strip()
        if not raw:
            changed = True
            continue
        if policy == "keep_all":
            result.append(item)
            continue
        if _is_private_umo_retained(
            raw,
            private_chat_policy=policy,
            retained_private_umos=retained_private_umos,
            private_whitelist=private_whitelist,
            platform_types=platform_types,
        ):
            result.append(item)
        else:
            changed = True
    return result, changed


def _apply_dotted_clear(
    obj: Any,
    parts: Sequence[str],
    *,
    file_path: str,
    prefix: str,
    reason: str,
    redactions: List[RedactionEntry],
    harvested_secrets: Set[str],
) -> None:
    if not parts:
        return
    head, tail = parts[0], parts[1:]
    if isinstance(obj, dict):
        keys = list(obj.keys()) if head == "*" else ([head] if head in obj else [])
        for k in keys:
            path = f"{prefix}.{k}" if prefix else k
            if not tail:
                old = obj[k]
                if _is_non_empty_value(old):
                    _harvest_strings(old, harvested_secrets)
                    obj[k] = _empty_like(old)
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=path,
                        reason=reason,
                        value_type=_value_type_name(old),
                    )
            else:
                _apply_dotted_clear(
                    obj[k],
                    tail,
                    file_path=file_path,
                    prefix=path,
                    reason=reason,
                    redactions=redactions,
                    harvested_secrets=harvested_secrets,
                )
    elif isinstance(obj, list) and head == "*":
        for idx, elem in enumerate(obj):
            path = f"{prefix}[{idx}]"
            if not tail:
                if _is_non_empty_value(elem):
                    _harvest_strings(elem, harvested_secrets)
                    obj[idx] = _empty_like(elem)
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=path,
                        reason=reason,
                        value_type=_value_type_name(elem),
                    )
            else:
                _apply_dotted_clear(
                    elem,
                    tail,
                    file_path=file_path,
                    prefix=path,
                    reason=reason,
                    redactions=redactions,
                    harvested_secrets=harvested_secrets,
                )


def _apply_dotted_reset(
    obj: Dict[str, Any],
    dotted_path: str,
    new_value: Any,
    *,
    file_path: str,
    redactions: List[RedactionEntry],
) -> None:
    parts = [p for p in dotted_path.split(".") if p]
    if not parts:
        return
    cursor: Any = obj
    for seg in parts[:-1]:
        if not isinstance(cursor, dict) or seg not in cursor:
            return
        cursor = cursor[seg]
    leaf = parts[-1]
    if isinstance(cursor, dict) and leaf in cursor and cursor[leaf] != new_value:
        old = cursor[leaf]
        cursor[leaf] = copy.deepcopy(new_value)
        _record_redaction(
            redactions,
            file_path=file_path,
            key_path=dotted_path,
            reason="plugin_rule_reset",
            value_type=_value_type_name(old),
        )


def _apply_dotted_group_filter(
    obj: Dict[str, Any],
    dotted_path: str,
    *,
    file_path: str,
    whitelist_groups: Collection[str],
    owner_ids: Collection[str],
    platform_types: Mapping[str, str],
    salt: str,
    redactions: List[RedactionEntry],
) -> None:
    parts = [p for p in dotted_path.split(".") if p]
    if not parts:
        return
    cursor: Any = obj
    for seg in parts[:-1]:
        if not isinstance(cursor, dict) or seg not in cursor:
            return
        cursor = cursor[seg]
    leaf = parts[-1]
    if isinstance(cursor, dict) and isinstance(cursor.get(leaf), list):
        filtered, changed = _filter_group_list(
            cursor[leaf],
            whitelist_groups=whitelist_groups,
            owner_ids=owner_ids,
            platform_types=platform_types,
            salt=salt,
            keep_non_whitelisted_anon=False,
        )
        if changed:
            cursor[leaf] = filtered
            _record_redaction(
                redactions,
                file_path=file_path,
                key_path=dotted_path,
                reason="group_whitelist_filtered",
                value_type="array",
            )


def _apply_dotted_private_filter(
    obj: Dict[str, Any],
    dotted_path: str,
    *,
    file_path: str,
    private_chat_policy: PrivateChatPolicy,
    private_whitelist: Collection[str],
    retained_private_umos: Collection[str],
    platform_types: Mapping[str, str],
    redactions: List[RedactionEntry],
) -> bool:
    """Filter a private whitelist list at ``dotted_path``; return True if target existed."""
    parts = [p for p in dotted_path.split(".") if p]
    if not parts:
        return False
    cursor: Any = obj
    for seg in parts[:-1]:
        if not isinstance(cursor, dict) or seg not in cursor:
            return False
        cursor = cursor[seg]
    leaf = parts[-1]
    if isinstance(cursor, dict) and isinstance(cursor.get(leaf), list):
        filtered, changed = _filter_private_list(
            cursor[leaf],
            private_chat_policy=private_chat_policy,
            private_whitelist=private_whitelist,
            retained_private_umos=retained_private_umos,
            platform_types=platform_types,
        )
        if changed:
            cursor[leaf] = filtered
            _record_redaction(
                redactions,
                file_path=file_path,
                key_path=dotted_path,
                reason="private_whitelist_filtered",
                value_type="array",
            )
        return True
    return False


def _scrub_generic_node(
    node: Any,
    *,
    file_path: str,
    key_path: str,
    key_name: str,
    schema_secret_keys: Set[str],
    plugin_schema_secret_keys: Set[str],
    owner_ids: Collection[str],
    whitelist_groups: Collection[str],
    platform_types: Mapping[str, str],
    official_hosts: FrozenSet[str],
    custom_denylist: Sequence[str],
    salt: str,
    redactions: List[RedactionEntry],
    harvested_secrets: Set[str],
    harvested_relay_hosts: Set[str],
    harvested_os_usernames: Set[str],
    private_chat_policy: PrivateChatPolicy = "strip_all",
    private_whitelist: Collection[str] = (),
    retained_private_umos: Collection[str] = (),
    preserved_private_paths: Collection[str] = (),
) -> Any:
    """Recursively apply Layers 1, 2, and 3 across an arbitrary JSON config tree."""
    lower_key = key_name.lower()
    policy = _normalize_private_policy(private_chat_policy)
    forbidden_owners = _effective_forbidden_owner_ids(
        owner_ids,
        private_chat_policy=policy,
        retained_private_umos=retained_private_umos,
        private_whitelist=private_whitelist,
        platform_types=platform_types,
    )

    # Check key-level redaction before descending into scalar/list/dict leaves.
    if key_name:
        # Layer 1a: Plugin _conf_schema.json declared secret
        if key_name in plugin_schema_secret_keys or key_path in plugin_schema_secret_keys:
            if _is_non_empty_value(node):
                _harvest_strings(node, harvested_secrets)
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path=key_path,
                    reason="plugin_schema_secret",
                    value_type=_value_type_name(node),
                )
            return _empty_like(node)

        # Layer 1b: AstrBot CONFIG_METADATA_2 declared secret
        if (
            (key_name in schema_secret_keys or key_path in schema_secret_keys)
            and lower_key not in SAFE_METADATA_KEY_NAMES
            and not isinstance(node, bool)
        ):
            if _is_non_empty_value(node):
                _harvest_strings(node, harvested_secrets)
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path=key_path,
                    reason="astrbot_schema_secret",
                    value_type=_value_type_name(node),
                )
            return _empty_like(node)

        # Layer 2a: Explicit 18-platform & sandbox credential keys
        if lower_key in PLATFORM_AND_CREDENTIAL_EXACT_KEYS and not isinstance(node, bool):
            if _is_non_empty_value(node):
                _harvest_strings(node, harvested_secrets)
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path=key_path,
                    reason="platform_credential",
                    value_type=_value_type_name(node),
                )
            return _empty_like(node)

        # Layer 2b: Generic secret/token/auth key-name classifier
        if (
            lower_key not in SAFE_METADATA_KEY_NAMES
            and _SECRET_KEY_RE.search(lower_key)
            and not isinstance(node, (bool, int, float))
        ):
            if _is_non_empty_value(node):
                _harvest_strings(node, harvested_secrets)
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path=key_path,
                    reason="secret_key_name",
                    value_type=_value_type_name(node),
                )
            return _empty_like(node)

        # Layer 2c: Owner / admin / private whitelist fields
        # (Explicit filter_whitelist_private paths are preserved when policy != 'strip_all',
        #  while admin/owner/superuser fields are ALWAYS cleared.)
        if (
            _IDENTITY_KEY_RE.search(lower_key)
            and not isinstance(node, bool)
            and not (policy != "strip_all" and key_path in preserved_private_paths)
        ):
            if _is_non_empty_value(node):
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path=key_path,
                    reason="identity_or_admin_field",
                    value_type=_value_type_name(node),
                )
            return _empty_like(node)

        # Layer 2d: Location / GPS / home coordinates fields
        if _LOCATION_KEY_RE.search(lower_key) and not isinstance(node, bool):
            if _is_non_empty_value(node):
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path=key_path,
                    reason="location_privacy",
                    value_type=_value_type_name(node),
                )
            return _empty_like(node)

        # Layer 2e: URL / relay / proxy / endpoint classifier
        if isinstance(node, str) and node.strip() and _URL_KEY_RE.search(lower_key):
            raw_url = node.strip()
            if _has_webhook_or_cred_secret(raw_url):
                if is_harvestable_secret(raw_url):
                    harvested_secrets.add(raw_url)
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path=key_path,
                    reason="webhook_or_credentialed_url",
                    value_type="string",
                )
                return ""
            if _URL_SCHEME_RE.match(raw_url):
                host = _extract_host(raw_url)
                if host and not _is_official_host(host, official_hosts):
                    harvested_relay_hosts.add(host)
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=key_path,
                        reason="custom_relay_or_private_endpoint",
                        value_type="string",
                    )
                    return ""

        # Layer 2f: File/directory path fields containing OS user home paths
        if isinstance(node, str) and node.strip() and _PATH_KEY_RE.search(lower_key):
            for path_re in (_WINDOWS_HOME_RE, _MACOS_HOME_RE, _LINUX_HOME_RE):
                match = path_re.search(node)
                if match:
                    harvested_os_usernames.add(match.group(1).strip())
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=key_path,
                        reason="os_home_path",
                        value_type="string",
                    )
                    return ""

    # Recurse into dicts
    if isinstance(node, dict):
        new_dict: Dict[str, Any] = {}
        for k, v in node.items():
            k_str = str(k)
            # Drop dict entries keyed directly by forbidden private UMOs or owner IDs
            parsed_k = parse_umo(k_str)
            is_priv_k = parsed_k is not None and is_private_umo(
                parsed_k, platform_types=platform_types
            )
            drop_key = False
            if k_str in forbidden_owners:
                drop_key = True
            elif is_priv_k or k_str.startswith("webchat!"):
                if not _is_private_umo_retained(
                    parsed_k.canonical if parsed_k is not None else k_str,
                    private_chat_policy=policy,
                    retained_private_umos=retained_private_umos,
                    private_whitelist=private_whitelist,
                    platform_types=platform_types,
                ):
                    drop_key = True

            if drop_key:
                safe_seg = _sanitize_key_segment(k_str, owner_ids)
                child_path = f"{key_path}.{safe_seg}" if key_path else safe_seg
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path=child_path,
                    reason="private_or_owner_map_key",
                    value_type=_value_type_name(v),
                )
                continue

            out_key = k_str
            if parsed_k is not None and parsed_k.is_group and not is_priv_k:
                gid = extract_group_id(parsed_k, owner_ids, platform_types=platform_types)
                if gid is None:
                    safe_seg = _sanitize_key_segment(k_str, owner_ids)
                    child_path = f"{key_path}.{safe_seg}" if key_path else safe_seg
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=child_path,
                        reason="private_or_owner_map_key",
                        value_type=_value_type_name(v),
                    )
                    continue
                target_gid = (
                    gid
                    if is_group_whitelisted(
                        gid, whitelist_groups, platform_id=parsed_k.platform_id
                    )
                    else compute_anon_group_id(gid, salt)
                )
                rewritten_k = rewrite_group_umo(parsed_k, target_gid)
                if rewritten_k and rewritten_k != k_str:
                    out_key = rewritten_k
                    safe_seg = _sanitize_key_segment(out_key, owner_ids)
                    child_path = f"{key_path}.{safe_seg}" if key_path else safe_seg
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=child_path,
                        reason="group_umo_key_anonymized",
                        value_type=_value_type_name(v),
                    )

            safe_seg = _sanitize_key_segment(out_key, owner_ids)
            child_path = f"{key_path}.{safe_seg}" if key_path else safe_seg
            new_dict[out_key] = _scrub_generic_node(
                v,
                file_path=file_path,
                key_path=child_path,
                key_name=out_key,
                schema_secret_keys=schema_secret_keys,
                plugin_schema_secret_keys=plugin_schema_secret_keys,
                owner_ids=owner_ids,
                whitelist_groups=whitelist_groups,
                platform_types=platform_types,
                official_hosts=official_hosts,
                custom_denylist=custom_denylist,
                salt=salt,
                redactions=redactions,
                harvested_secrets=harvested_secrets,
                harvested_relay_hosts=harvested_relay_hosts,
                harvested_os_usernames=harvested_os_usernames,
                private_chat_policy=policy,
                private_whitelist=private_whitelist,
                retained_private_umos=retained_private_umos,
                preserved_private_paths=preserved_private_paths,
            )
        return new_dict

    # Recurse into lists
    if isinstance(node, list):
        new_list: List[Any] = []
        for idx, elem in enumerate(node):
            elem_path = f"{key_path}[{idx}]" if key_path else f"[{idx}]"
            new_list.append(
                _scrub_generic_node(
                    elem,
                    file_path=file_path,
                    key_path=elem_path,
                    key_name="",
                    schema_secret_keys=schema_secret_keys,
                    plugin_schema_secret_keys=plugin_schema_secret_keys,
                    owner_ids=owner_ids,
                    whitelist_groups=whitelist_groups,
                    platform_types=platform_types,
                    official_hosts=official_hosts,
                    custom_denylist=custom_denylist,
                    salt=salt,
                    redactions=redactions,
                    harvested_secrets=harvested_secrets,
                    harvested_relay_hosts=harvested_relay_hosts,
                    harvested_os_usernames=harvested_os_usernames,
                    private_chat_policy=policy,
                    private_whitelist=private_whitelist,
                    retained_private_umos=retained_private_umos,
                    preserved_private_paths=preserved_private_paths,
                )
            )
        return new_list

    # Layer 3: Scalar string value scrubbing (tokens, URLs, OS paths, UMOs, owners, denylist).
    if isinstance(node, str) and node:
        scrubbed, reasons = scrub_text_value(
            node,
            owner_ids=owner_ids,
            custom_denylist=custom_denylist,
            harvested_secrets=harvested_secrets,
            relay_hosts=harvested_relay_hosts,
            harvested_os_usernames=harvested_os_usernames,
            private_chat_policy=policy,
            retained_private_umos=retained_private_umos,
            private_whitelist=private_whitelist,
            platform_types=platform_types,
        )
        if reasons:
            _record_redaction(
                redactions,
                file_path=file_path,
                key_path=key_path or "<root>",
                reason=",".join(dict.fromkeys(reasons)),
                value_type="string",
            )
            return scrubbed

    return node


def _scrub_residual_harvested_in_tree(
    node: Any,
    *,
    file_path: str,
    key_path: str,
    harvested_secrets: Collection[str],
    relay_hosts: Collection[str],
    redactions: List[RedactionEntry],
    private_chat_policy: PrivateChatPolicy = "strip_all",
    retained_private_umos: Collection[str] = (),
    private_whitelist: Collection[str] = (),
    platform_types: Optional[Mapping[str, str]] = None,
) -> Any:
    """Second lightweight pass guaranteeing zero self-collision of harvested secrets/relays."""
    if not harvested_secrets and not relay_hosts:
        return node
    if isinstance(node, dict):
        return {
            k: _scrub_residual_harvested_in_tree(
                v,
                file_path=file_path,
                key_path=f"{key_path}.{k}" if key_path else str(k),
                harvested_secrets=harvested_secrets,
                relay_hosts=relay_hosts,
                redactions=redactions,
                private_chat_policy=private_chat_policy,
                retained_private_umos=retained_private_umos,
                private_whitelist=private_whitelist,
                platform_types=platform_types,
            )
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [
            _scrub_residual_harvested_in_tree(
                elem,
                file_path=file_path,
                key_path=f"{key_path}[{idx}]" if key_path else f"[{idx}]",
                harvested_secrets=harvested_secrets,
                relay_hosts=relay_hosts,
                redactions=redactions,
                private_chat_policy=private_chat_policy,
                retained_private_umos=retained_private_umos,
                private_whitelist=private_whitelist,
                platform_types=platform_types,
            )
            for idx, elem in enumerate(node)
        ]
    if isinstance(node, str) and node:
        cleaned, reasons = scrub_text_value(
            node,
            harvested_secrets=harvested_secrets,
            relay_hosts=relay_hosts,
            private_chat_policy=private_chat_policy,
            retained_private_umos=retained_private_umos,
            private_whitelist=private_whitelist,
            platform_types=platform_types,
        )
        if reasons and cleaned != node:
            _record_redaction(
                redactions,
                file_path=file_path,
                key_path=key_path or "<root>",
                reason=",".join(dict.fromkeys(reasons)),
                value_type="string",
            )
            return cleaned
    return node


def scrub_astrbot_main_config(
    raw_config: Mapping[str, Any],
    *,
    file_path: str = "config/cmd_config.json",
    owner_ids: Collection[str] = (),
    whitelist_groups: Collection[str] = (),
    platform_types: Optional[Mapping[str, str]] = None,
    excluded_plugins: Collection[str] = (),
    extra_official_api_hosts: Iterable[str] = (),
    astrbot_schema_secret_keys: Optional[Set[str]] = None,
    app_dir: Optional[Path] = None,
    custom_denylist: Sequence[str] = (),
    known_secrets: Collection[str] = (),
    known_relay_hosts: Collection[str] = (),
    salt: str = "astrbot-deadman",
    private_chat_policy: PrivateChatPolicy = "strip_all",
    private_whitelist: Collection[str] = (),
    retained_private_umos: Collection[str] = (),
) -> ConfigScrubResult:
    """Scrub AstrBot ``cmd_config.json`` or any multi-profile ``config/abconf_<uuid>.json``."""
    policy = _normalize_private_policy(private_chat_policy)
    data: Dict[str, Any] = copy.deepcopy(dict(raw_config))
    redactions: List[RedactionEntry] = []
    harvested_secrets: Set[str] = set()
    harvested_relay_hosts: Set[str] = set()
    harvested_os_usernames: Set[str] = set()

    schema_keys = (
        set(astrbot_schema_secret_keys)
        if astrbot_schema_secret_keys is not None
        else extract_astrbot_schema_secret_keys(app_dir)
    )
    official_hosts = DEFAULT_OFFICIAL_API_HOSTS | frozenset(
        h.strip().lower() for h in extra_official_api_hosts if h and h.strip()
    )
    ptypes = dict(platform_types or {})
    excluded_norm = {p.strip().lower() for p in excluded_plugins if p and p.strip()}

    # 1. Reset admins_id to AstrBot's safe default placeholder ["astrbot"] (ALWAYS strict!).
    if "admins_id" in data:
        raw_admins = data.get("admins_id")
        non_default = [
            str(x).strip()
            for x in (raw_admins if isinstance(raw_admins, list) else [])
            if str(x).strip() and str(x).strip().lower() != "astrbot"
        ]
        if non_default:
            _record_redaction(
                redactions,
                file_path=file_path,
                key_path="admins_id",
                reason="owner_admin_ids",
                value_type="array",
            )
        data["admins_id"] = ["astrbot"]

    # 2. Reset dashboard credentials & 2FA secrets cleanly for recipient onboarding (ALWAYS!).
    if isinstance(data.get("dashboard"), dict):
        dash = data["dashboard"]
        if dash.get("username") not in (None, "", "astrbot"):
            _record_redaction(
                redactions,
                file_path=file_path,
                key_path="dashboard.username",
                reason="dashboard_credential",
                value_type="string",
            )
            dash["username"] = "astrbot"
        for field_name in ("password", "pbkdf2_password", "jwt_secret"):
            if _is_non_empty_value(dash.get(field_name)):
                _harvest_strings(dash[field_name], harvested_secrets)
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path=f"dashboard.{field_name}",
                    reason="dashboard_credential",
                    value_type=_value_type_name(dash[field_name]),
                )
                dash[field_name] = ""
        if isinstance(dash.get("totp"), dict):
            totp = dash["totp"]
            if totp.get("enable"):
                totp["enable"] = False
            for tfield in ("secret", "recovery_code_hash"):
                if _is_non_empty_value(totp.get(tfield)):
                    _harvest_strings(totp[tfield], harvested_secrets)
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=f"dashboard.totp.{tfield}",
                        reason="dashboard_totp_secret",
                        value_type="string",
                    )
                    totp[tfield] = ""
        if isinstance(dash.get("ssl"), dict):
            ssl_cfg = dash["ssl"]
            for sfield in ("cert_file", "key_file", "ca_certs"):
                if _is_non_empty_value(ssl_cfg.get(sfield)):
                    _harvest_os_username_from_path(ssl_cfg.get(sfield), harvested_os_usernames)
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=f"dashboard.ssl.{sfield}",
                        reason="ssl_path",
                        value_type="string",
                    )
                    ssl_cfg[sfield] = ""
        dash["password_change_required"] = True

    # 3. Disable all messaging platforms after scrubbing credentials so first boot is clean.
    if isinstance(data.get("platform"), list):
        for idx, entry in enumerate(data["platform"]):
            if not isinstance(entry, dict):
                continue
            if entry.get("enable") is True:
                entry["enable"] = False
            # Capture explicit custom URLs on self-hosted platforms (Misskey/Mattermost/Satori)
            for url_key in (
                "misskey_instance_url",
                "mattermost_url",
                "satori_api_base_url",
                "satori_endpoint",
            ):
                val = entry.get(url_key)
                if isinstance(val, str) and val.strip():
                    host = _extract_host(val)
                    if host and not _is_official_host(host, official_hosts):
                        harvested_relay_hosts.add(host)
                        _record_redaction(
                            redactions,
                            file_path=file_path,
                            key_path=f"platform[{idx}].{url_key}",
                            reason="custom_platform_instance_url",
                            value_type="string",
                        )
                        entry[url_key] = ""

    # 4. Filter platform_settings.id_whitelist / id_blacklist / path_mapping.
    if isinstance(data.get("platform_settings"), dict):
        ps = data["platform_settings"]
        for list_field in ("id_whitelist", "id_blacklist"):
            if isinstance(ps.get(list_field), list):
                filtered, changed = _filter_group_list(
                    ps[list_field],
                    whitelist_groups=whitelist_groups,
                    owner_ids=owner_ids,
                    platform_types=ptypes,
                    salt=salt,
                    keep_non_whitelisted_anon=False,
                    private_chat_policy=policy,
                    private_whitelist=private_whitelist,
                    retained_private_umos=retained_private_umos,
                )
                if changed:
                    ps[list_field] = filtered
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=f"platform_settings.{list_field}",
                        reason="group_whitelist_filtered",
                        value_type="array",
                    )

    # 5. Filter provider_ltm_settings.active_reply.whitelist.
    ltm = data.get("provider_ltm_settings")
    if isinstance(ltm, dict) and isinstance(ltm.get("active_reply"), dict):
        ar = ltm["active_reply"]
        if isinstance(ar.get("whitelist"), list):
            filtered, changed = _filter_group_list(
                ar["whitelist"],
                whitelist_groups=whitelist_groups,
                owner_ids=owner_ids,
                platform_types=ptypes,
                salt=salt,
                keep_non_whitelisted_anon=False,
                private_chat_policy=policy,
                private_whitelist=private_whitelist,
                retained_private_umos=retained_private_umos,
            )
            if changed:
                ar["whitelist"] = filtered
                _record_redaction(
                    redactions,
                    file_path=file_path,
                    key_path="provider_ltm_settings.active_reply.whitelist",
                    reason="group_whitelist_filtered",
                    value_type="array",
                )

    # 6. Strip excluded plugins from disabled_plugins / plugin_set.
    if excluded_norm:
        for plist_key in ("disabled_plugins", "plugin_set"):
            if isinstance(data.get(plist_key), list):
                cleaned_list = [
                    p for p in data[plist_key] if str(p).strip().lower() not in excluded_norm
                ]
                if len(cleaned_list) != len(data[plist_key]):
                    data[plist_key] = cleaned_list
                    _record_redaction(
                        redactions,
                        file_path=file_path,
                        key_path=plist_key,
                        reason="excluded_plugin_removed",
                        value_type="array",
                    )

    # 7. Clear local backup_dir / http_proxy / callback_api_base if populated.
    for top_key, reason in (
        ("http_proxy", "proxy_url"),
        ("callback_api_base", "callback_url"),
        ("backup_dir", "local_path"),
    ):
        if _is_non_empty_value(data.get(top_key)):
            raw_val = str(data[top_key])
            if top_key == "backup_dir":
                _harvest_os_username_from_path(raw_val, harvested_os_usernames)
            host = _extract_host(raw_val)
            if host and not _is_official_host(host, official_hosts):
                harvested_relay_hosts.add(host)
            _record_redaction(
                redactions,
                file_path=file_path,
                key_path=top_key,
                reason=reason,
                value_type=_value_type_name(data[top_key]),
            )
            data[top_key] = ""

    # 8. Run full recursive 3-layer scrub over the entire config tree (covers
    #    provider_sources, provider, provider_settings.sandbox.*, websearch_*_key,
    #    file_extract.moonshotai_api_key, all 18 platform dicts, content_safety, etc.).
    scrubbed = _scrub_generic_node(
        data,
        file_path=file_path,
        key_path="",
        key_name="",
        schema_secret_keys=schema_keys,
        plugin_schema_secret_keys=set(),
        owner_ids=owner_ids,
        whitelist_groups=whitelist_groups,
        platform_types=ptypes,
        official_hosts=official_hosts,
        custom_denylist=custom_denylist,
        salt=salt,
        redactions=redactions,
        harvested_secrets=harvested_secrets,
        harvested_relay_hosts=harvested_relay_hosts,
        harvested_os_usernames=harvested_os_usernames,
        private_chat_policy=policy,
        private_whitelist=private_whitelist,
        retained_private_umos=retained_private_umos,
    )

    # Restore safe placeholder admin ID after generic recursion (admins_id matches identity RE).
    if "admins_id" in raw_config:
        scrubbed["admins_id"] = ["astrbot"]
    if isinstance(scrubbed.get("dashboard"), dict) and "username" in (
        raw_config.get("dashboard") or {}
    ):
        scrubbed["dashboard"]["username"] = "astrbot"

    all_secrets = harvested_secrets | {
        s.strip() for s in known_secrets if isinstance(s, str) and is_harvestable_secret(s)
    }
    all_relays = harvested_relay_hosts | {
        h
        for raw_h in known_relay_hosts
        if (h := _normalize_relay_host(raw_h)) is not None
        and not _is_official_host(h, official_hosts)
    }
    if all_secrets or all_relays:
        scrubbed = _scrub_residual_harvested_in_tree(
            scrubbed,
            file_path=file_path,
            key_path="",
            harvested_secrets=all_secrets,
            relay_hosts=all_relays,
            redactions=redactions,
            private_chat_policy=policy,
            retained_private_umos=retained_private_umos,
            private_whitelist=private_whitelist,
            platform_types=ptypes,
        )

    return ConfigScrubResult(
        data=scrubbed,
        redactions=redactions,
        harvested_secrets=harvested_secrets,
        harvested_relay_hosts=harvested_relay_hosts,
        harvested_os_usernames=harvested_os_usernames,
    )


def scrub_plugin_config(
    raw_config: Mapping[str, Any],
    *,
    file_path: str,
    plugin_dir: Optional[Path] = None,
    plugin_rule: Optional[PluginRule] = None,
    plugin_schema_secret_keys: Optional[Set[str]] = None,
    owner_ids: Collection[str] = (),
    whitelist_groups: Collection[str] = (),
    platform_types: Optional[Mapping[str, str]] = None,
    extra_official_api_hosts: Iterable[str] = (),
    custom_denylist: Sequence[str] = (),
    known_secrets: Collection[str] = (),
    known_relay_hosts: Collection[str] = (),
    salt: str = "astrbot-deadman",
    private_chat_policy: PrivateChatPolicy = "strip_all",
    private_whitelist: Collection[str] = (),
    retained_private_umos: Collection[str] = (),
) -> ConfigScrubResult:
    """Scrub a plugin's configuration JSON using schema + declarative rule + 3-layer engine."""
    policy = _normalize_private_policy(private_chat_policy)
    data: Dict[str, Any] = copy.deepcopy(dict(raw_config))
    redactions: List[RedactionEntry] = []
    harvested_secrets: Set[str] = set()
    harvested_relay_hosts: Set[str] = set()
    harvested_os_usernames: Set[str] = set()
    preserved_private_paths: Set[str] = set()

    plugin_schema_keys = (
        set(plugin_schema_secret_keys)
        if plugin_schema_secret_keys is not None
        else extract_plugin_schema_secret_keys(plugin_dir)
    )
    official_hosts = DEFAULT_OFFICIAL_API_HOSTS | frozenset(
        h.strip().lower() for h in extra_official_api_hosts if h and h.strip()
    )
    ptypes = dict(platform_types or {})

    # Apply declarative PluginRule.config_rules first when present.
    if plugin_rule is not None:
        cfg_rule = plugin_rule.config_rules
        for clear_path in cfg_rule.clear_paths:
            parts = [p for p in clear_path.split(".") if p]
            _apply_dotted_clear(
                data,
                parts,
                file_path=file_path,
                prefix="",
                reason="plugin_rule_clear",
                redactions=redactions,
                harvested_secrets=harvested_secrets,
            )
        for reset_path, reset_val in cfg_rule.effective_reset_values(policy).items():
            _apply_dotted_reset(
                data,
                reset_path,
                reset_val,
                file_path=file_path,
                redactions=redactions,
            )
        for group_path in cfg_rule.filter_whitelist_groups:
            _apply_dotted_group_filter(
                data,
                group_path,
                file_path=file_path,
                whitelist_groups=whitelist_groups,
                owner_ids=owner_ids,
                platform_types=ptypes,
                salt=salt,
                redactions=redactions,
            )
        for priv_path in cfg_rule.filter_whitelist_private:
            existed = _apply_dotted_private_filter(
                data,
                priv_path,
                file_path=file_path,
                private_chat_policy=policy,
                private_whitelist=private_whitelist,
                retained_private_umos=retained_private_umos,
                platform_types=ptypes,
                redactions=redactions,
            )
            if existed and policy != "strip_all":
                preserved_private_paths.add(priv_path)

    # Apply full 3-layer recursive scrub (Layer 1 _conf_schema.json + Layer 2 + Layer 3).
    scrubbed = _scrub_generic_node(
        data,
        file_path=file_path,
        key_path="",
        key_name="",
        schema_secret_keys=set(),
        plugin_schema_secret_keys=plugin_schema_keys,
        owner_ids=owner_ids,
        whitelist_groups=whitelist_groups,
        platform_types=ptypes,
        official_hosts=official_hosts,
        custom_denylist=custom_denylist,
        salt=salt,
        redactions=redactions,
        harvested_secrets=harvested_secrets,
        harvested_relay_hosts=harvested_relay_hosts,
        harvested_os_usernames=harvested_os_usernames,
        private_chat_policy=policy,
        private_whitelist=private_whitelist,
        retained_private_umos=retained_private_umos,
        preserved_private_paths=preserved_private_paths,
    )

    all_secrets = harvested_secrets | {
        s.strip() for s in known_secrets if isinstance(s, str) and is_harvestable_secret(s)
    }
    all_relays = harvested_relay_hosts | {
        h
        for raw_h in known_relay_hosts
        if (h := _normalize_relay_host(raw_h)) is not None
        and not _is_official_host(h, official_hosts)
    }
    if all_secrets or all_relays:
        scrubbed = _scrub_residual_harvested_in_tree(
            scrubbed,
            file_path=file_path,
            key_path="",
            harvested_secrets=all_secrets,
            relay_hosts=all_relays,
            redactions=redactions,
            private_chat_policy=policy,
            retained_private_umos=retained_private_umos,
            private_whitelist=private_whitelist,
            platform_types=ptypes,
        )

    return ConfigScrubResult(
        data=scrubbed,
        redactions=redactions,
        harvested_secrets=harvested_secrets,
        harvested_relay_hosts=harvested_relay_hosts,
        harvested_os_usernames=harvested_os_usernames,
    )


def scrub_config_file(
    src_path: Path,
    dst_path: Path,
    *,
    archive_rel_path: str,
    is_main_config: bool = False,
    plugin_dir: Optional[Path] = None,
    plugin_rule: Optional[PluginRule] = None,
    owner_ids: Collection[str] = (),
    whitelist_groups: Collection[str] = (),
    platform_types: Optional[Mapping[str, str]] = None,
    excluded_plugins: Collection[str] = (),
    extra_official_api_hosts: Iterable[str] = (),
    astrbot_schema_secret_keys: Optional[Set[str]] = None,
    app_dir: Optional[Path] = None,
    custom_denylist: Sequence[str] = (),
    known_secrets: Collection[str] = (),
    known_relay_hosts: Collection[str] = (),
    salt: str = "astrbot-deadman",
    private_chat_policy: PrivateChatPolicy = "strip_all",
    private_whitelist: Collection[str] = (),
    retained_private_umos: Collection[str] = (),
    strict_json: bool = False,
) -> ConfigScrubResult:
    """Read, scrub, and write a JSON configuration file cleanly."""
    raw_text = src_path.read_text(encoding="utf-8-sig")
    try:
        parsed = json.loads(raw_text) if raw_text.strip() else {}
    except json.JSONDecodeError as exc:
        if strict_json or src_path.name == "cmd_config.json":
            raise
        logger.warning(
            "Skipping corrupt optional JSON config '%s' (%s): %s",
            src_path,
            archive_rel_path,
            exc,
        )
        return ConfigScrubResult(data={})
    if not isinstance(parsed, dict):
        parsed = {}

    if is_main_config or src_path.name == "cmd_config.json" or src_path.name.startswith("abconf_"):
        result = scrub_astrbot_main_config(
            parsed,
            file_path=archive_rel_path,
            owner_ids=owner_ids,
            whitelist_groups=whitelist_groups,
            platform_types=platform_types,
            excluded_plugins=excluded_plugins,
            extra_official_api_hosts=extra_official_api_hosts,
            astrbot_schema_secret_keys=astrbot_schema_secret_keys,
            app_dir=app_dir,
            custom_denylist=custom_denylist,
            known_secrets=known_secrets,
            known_relay_hosts=known_relay_hosts,
            salt=salt,
            private_chat_policy=private_chat_policy,
            private_whitelist=private_whitelist,
            retained_private_umos=retained_private_umos,
        )
    else:
        result = scrub_plugin_config(
            parsed,
            file_path=archive_rel_path,
            plugin_dir=plugin_dir,
            plugin_rule=plugin_rule,
            owner_ids=owner_ids,
            whitelist_groups=whitelist_groups,
            platform_types=platform_types,
            extra_official_api_hosts=extra_official_api_hosts,
            custom_denylist=custom_denylist,
            known_secrets=known_secrets,
            known_relay_hosts=known_relay_hosts,
            salt=salt,
            private_chat_policy=private_chat_policy,
            private_whitelist=private_whitelist,
            retained_private_umos=retained_private_umos,
        )

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_text(
        json.dumps(result.data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return result


__all__ = [
    "BENIGN_DOC_PLACEHOLDER_USERS",
    "BUILTIN_ASTRBOT_SCHEMA_SECRET_KEYS",
    "CompiledTextScrubber",
    "ConfigScrubResult",
    "DEFAULT_OFFICIAL_API_HOSTS",
    "PLATFORM_AND_CREDENTIAL_EXACT_KEYS",
    "VALUE_SECRET_PATTERNS",
    "extract_astrbot_schema_secret_keys",
    "extract_plugin_schema_secret_keys",
    "is_harvestable_secret",
    "scrub_astrbot_main_config",
    "scrub_config_file",
    "scrub_known_indicators_in_text",
    "scrub_os_home_paths",
    "scrub_plugin_config",
    "scrub_text_value",
]
