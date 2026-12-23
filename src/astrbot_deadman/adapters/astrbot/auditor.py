"""Independent black-box zero-leak auditor for AstrBot continuity archives.

Verifies a built ZIP archive (or reassembled split parts) across 7 independent
hard-fail audit gates before any upload or public release is permitted:

1. ``gate_manifest_checksums`` — ZIP duplicate-member check, ``manifest.json``
   schema version >= 1.1, and constant-time SHA-256 verification for every
   archived member.
2. ``gate_excluded_paths`` — Blocks unsafe path traversal, excluded plugin
   paths, credential files (``.env``, ``*.dpapi``, ``*.pem``, ``*.key``),
   SQLite journal artifacts (``*-wal``, ``*-shm``, ``*-journal``), and runtime
   SQLite databases inside ``directories/plugins/``.
3. ``gate_owner_and_private_identity`` — Scans all text, JSON, config, and
   SQLite files (detected by the 16-byte ``SQLite format 3\\x00`` header,
   including inside ``directories/plugins/``) for platform-agnostic owner IDs,
   private UMOs (``FriendMessage`` / ``webchat!``), private session IDs, and
   non-whitelisted raw private chat records.
4. ``gate_secrets_and_relays`` — Scans all text, JSON, config, and SQLite files
   (including ``directories/plugins/``) for harvested secrets, relay hosts, and
   universal credential/token regexes.
5. ``gate_sqlite_integrity_and_fts`` — Opens every SQLite database read-only,
   runs ``PRAGMA integrity_check`` and ``PRAGMA foreign_key_check``, inspects
   FTS5 shadow tables (``*_content`` / ``*_data``), and scans raw SQLite binary
   bytes for deleted freelist residue left behind when ``PRAGMA secure_delete``
   + ``VACUUM`` were omitted.
6. ``gate_os_paths_and_denylist`` — Scans for OS user home paths
   (``C:\\Users\\<user>``, ``/home/<user>``, ``/Users/<user>``) and every
   user-configured ``custom_denylist`` keyword.
7. ``gate_main_db_invariants`` — Parses ``databases/main_db.json`` and verifies
   sensitive tables are clean, zero private/WebChat UMOs remain in conversation
   or message history tables, and ``conversation_events`` chains maintain valid
   non-null payloads and pointer integrity.

All sensitive hits are masked in ``AuditGateResult.samples`` so audit reports
never re-leak raw credentials, owner IDs, or denylist terms.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import shutil
import sqlite3
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    Any,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)
from urllib.parse import urlparse

from astrbot_deadman.core.models import (
    AuditGateResult,
    AuditReport,
    format_utc_datetime,
    utc_now,
)

SQLITE_MAGIC: bytes = b"SQLite format 3\x00"
MIN_MANIFEST_VERSION: Tuple[int, int] = (1, 1)
STREAM_CHUNK_BYTES: int = 1024 * 1024
TEXT_CHUNK_BYTES: int = 1024 * 1024
TEXT_OVERLAP_BYTES: int = 4096
SQLITE_TEXT_BATCH_CHARS: int = 65536
RAW_SQLITE_CHUNK_BYTES: int = 4 * 1024 * 1024
RAW_SQLITE_OVERLAP_BYTES: int = 4096

GATE_IDS: Tuple[str, ...] = (
    "gate_manifest_checksums",
    "gate_excluded_paths",
    "gate_owner_and_private_identity",
    "gate_secrets_and_relays",
    "gate_sqlite_integrity_and_fts",
    "gate_os_paths_and_denylist",
    "gate_main_db_invariants",
)

# Extensions treated as binary media/executables when null bytes are present.
BINARY_MEDIA_EXTENSIONS: Set[str] = {
    ".7z",
    ".avi",
    ".bmp",
    ".dll",
    ".exe",
    ".flac",
    ".gif",
    ".gz",
    ".ico",
    ".jpeg",
    ".jpg",
    ".mkv",
    ".mov",
    ".mp3",
    ".mp4",
    ".ogg",
    ".otf",
    ".pdf",
    ".png",
    ".pyc",
    ".pyd",
    ".pyo",
    ".so",
    ".tar",
    ".ttf",
    ".wav",
    ".webm",
    ".webp",
    ".whl",
    ".woff",
    ".woff2",
    ".zip",
}

CODE_EXTENSIONS: Set[str] = {
    ".c",
    ".cc",
    ".cjs",
    ".cpp",
    ".cs",
    ".css",
    ".cts",
    ".go",
    ".h",
    ".hpp",
    ".html",
    ".java",
    ".js",
    ".jsx",
    ".mjs",
    ".mts",
    ".php",
    ".py",
    ".pyi",
    ".rb",
    ".rs",
    ".sh",
    ".ts",
    ".tsx",
    ".vue",
}

PLUGIN_DOC_EXTENSIONS: Set[str] = {
    ".csv",
    ".md",
    ".rst",
    ".txt",
}

FORBIDDEN_FILE_SUFFIXES: Tuple[str, ...] = (
    ".dpapi",
    ".pem",
    ".key",
    "-wal",
    "-shm",
    "-journal",
)

RUNTIME_DB_SUFFIX_RE = re.compile(r"(?i)\.(?:db|db3|s3db|sqlite\d*)$")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
SPLIT_PART_RE = re.compile(r"^(?P<base>.+)\.part(?P<num>\d+)$", re.IGNORECASE)

# Universal private UMO patterns (all 18 AstrBot platforms + custom platforms).
# Bounded lookbehind + length caps eliminate O(L^2) quadratic ReDoS on long strings.
_PRIVATE_UMO_INLINE_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{1,64}:(?:FriendMessage|OtherMessage):"
    r"[^\s\"'<>`,;)\]}>]{1,256}"
)
_PRIVATE_WEBCHAT_UMO_RE = re.compile(
    r"(?i)webchat![^\s\"'<>`,;)\]}>!]{1,128}![^\s\"'<>`,;)\]}>]{1,256}"
)

STRICT_PRIVATE_UMO_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("private_umo_friend", _PRIVATE_UMO_INLINE_RE),
    ("private_umo_webchat", _PRIVATE_WEBCHAT_UMO_RE),
)

DATA_PRIVATE_UMO_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "private_umo_friend_marker",
        re.compile(r":(?:FriendMessage|OtherMessage):"),
    ),
    (
        "private_umo_webchat_marker",
        re.compile(r"(?i)(?<![A-Za-z0-9_])webchat![^\s\"'<>`,;)\]}>]{1,256}"),
    ),
    (
        "private_json_chat_record",
        re.compile(
            r'["\'](?:message_type|msg_type|chat_type|session_type)["\']'
            r'\s*:\s*["\'](?:FriendMessage|OtherMessage|private|direct|dm)["\']',
            re.IGNORECASE,
        ),
    ),
    (
        "private_json_webchat_platform",
        re.compile(r'["\']platform_id["\']\s*:\s*["\']webchat["\']', re.IGNORECASE),
    ),
)

SQLITE_PRIVATE_TYPE_COLUMNS: Set[str] = {
    "message_type",
    "msg_type",
    "chat_type",
    "session_type",
}
SQLITE_PRIVATE_TYPE_VALUES: Set[str] = {
    "friendmessage",
    "friend",
    "private",
    "direct",
    "dm",
    "othermessage",
}
SQLITE_PLATFORM_COLUMNS: Set[str] = {"platform_id", "platform"}

# Known prefixes preserved cleanly during secret masking (never exposes secret body).
KNOWN_SECRET_PREFIXES: Tuple[str, ...] = (
    "github_" + "pat_",
    "sk" + "-",
    "AI" + "za",
    "gh" + "p_",
    "gh" + "o_",
    "gh" + "u_",
    "gh" + "s_",
    "gh" + "r_",
    "AK" + "IA",
    "AS" + "IA",
    "xo" + "xb-",
    "xo" + "xp-",
    "xo" + "xa-",
    "xo" + "xr-",
    "xo" + "xs-",
    "hf" + "_",
    "eyJ",
)

# Universal secret & webhook patterns (prefixes split so repo leak checks never self-trigger).
UNIVERSAL_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "api_secret_sk",
        re.compile(
            r"\b" + "sk" + r"-(?:proj-|ant-(?:api\d+-)?|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}\b"
        ),
    ),
    (
        "google_api_key",
        re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "github_token",
        re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "github_fine_grained_pat",
        re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "slack_token",
        re.compile(r"\b" + "xo" + r"x[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    (
        "telegram_bot_token",
        re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:" + "AK" + r"IA|" + "AS" + r"IA)[0-9A-Z]{16}\b"),
    ),
    (
        "huggingface_token",
        re.compile(r"\b" + "hf" + r"_[A-Za-z0-9]{24,}\b"),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{32,}\b"),
    ),
    (
        "pem_private_key",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?" + "PRIVATE" + r" KEY-----"),
    ),
    (
        "basic_auth_url",
        re.compile(
            r"(?i)\b(?:https?|socks5h?|ftp|redis|postgres(?:ql)?|mysql|mongodb(?:\+srv)?)"
            r"://[^/\s:@\"']+:[^/\s@\"']+@[^\s\"']+"
        ),
    ),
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
        re.compile(
            r"open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/[A-Za-z0-9-]{20,}"
        ),
    ),
    (
        "dingtalk_webhook",
        re.compile(r"oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9]{20,}"),
    ),
    (
        "wecom_webhook",
        re.compile(r"qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9-]{20,}"),
    ),
    (
        "generic_webhook_key",
        re.compile(
            r"(?i)webhook[^\s\"']{0,80}[?&](?:key|token|access_token|secret)=[A-Za-z0-9_-]{16,}"
        ),
    ),
)

def _build_combined_prefilter(
    patterns: Sequence[Tuple[str, re.Pattern[str]]],
) -> re.Pattern[str]:
    """Combine multiple patterns into one alternation regex preserving per-branch flags."""
    branches: List[str] = []
    for _rule_id, pat in patterns:
        raw = pat.pattern
        if pat.flags & re.IGNORECASE:
            if raw.startswith("(?i)"):
                raw = raw[4:]
            branches.append(f"(?i:{raw})")
        else:
            branches.append(f"(?:{raw})")
    return re.compile("|".join(branches))


_COMBINED_SECRET_PREFILTER_RE: re.Pattern[str] = _build_combined_prefilter(
    UNIVERSAL_SECRET_PATTERNS
)
_UNIVERSAL_SECRET_BY_ID: Dict[str, re.Pattern[str]] = dict(UNIVERSAL_SECRET_PATTERNS)

# Necessary C-speed literal substring triggers for every rule in UNIVERSAL_SECRET_PATTERNS.
# Eliminates O(N) word-boundary regex overhead on clean chunks while preserving 100% recall.
_SECRET_RULE_LITERAL_TRIGGERS: Dict[str, Tuple[str, ...]] = {
    "api_secret_sk": ("sk" + "-",),
    "google_api_key": ("AI" + "za",),
    "github_token": (
        "gh" + "p_",
        "gh" + "o_",
        "gh" + "u_",
        "gh" + "s_",
        "gh" + "r_",
    ),
    "github_fine_grained_pat": ("github_" + "pat_",),
    "slack_token": ("xo" + "x",),
    "telegram_bot_token": (":",),
    "aws_access_key": ("AK" + "IA", "AS" + "IA"),
    "huggingface_token": ("hf" + "_",),
    "jwt_token": ("eyJ",),
    "pem_private_key": ("PRIVATE" + " KEY",),
    "basic_auth_url": ("://",),
    "discord_webhook": ("webhooks/",),
    "slack_webhook": ("hooks.slack.com",),
    "feishu_webhook": ("/bot/v2/hook/",),
    "dingtalk_webhook": ("oapi.dingtalk.com",),
    "wecom_webhook": ("qyapi.weixin.qq.com",),
}


def _iter_universal_secret_matches(
    text: str,
    text_lower: str,
) -> Iterable[Tuple[str, re.Match[str]]]:
    """Yield ``(rule_id, match)`` for all universal secret hits using C-speed pre-filters."""
    for rule_id, pattern in UNIVERSAL_SECRET_PATTERNS:
        if rule_id == "generic_webhook_key":
            if "webhook" not in text_lower:
                continue
        elif rule_id == "basic_auth_url":
            if "://" not in text or "@" not in text:
                continue
        else:
            triggers = _SECRET_RULE_LITERAL_TRIGGERS.get(rule_id)
            if triggers is not None and not any(t in text for t in triggers):
                continue
        for match in pattern.finditer(text):
            yield rule_id, match

# Fast byte prefixes for C-speed raw SQLite binary residue pre-filtering.
_RAW_SECRET_BYTE_TRIGGERS: Tuple[Tuple[bytes, Tuple[str, ...]], ...] = (
    (b"sk" + b"-", ("api_secret_sk",)),
    (b"AI" + b"za", ("google_api_key",)),
    (b"gh" + b"p_", ("github_token",)),
    (b"gh" + b"o_", ("github_token",)),
    (b"gh" + b"u_", ("github_token",)),
    (b"gh" + b"s_", ("github_token",)),
    (b"gh" + b"r_", ("github_token",)),
    (b"github_" + b"pat_", ("github_fine_grained_pat",)),
    (b"xo" + b"x", ("slack_token",)),
    (b"AK" + b"IA", ("aws_access_key",)),
    (b"AS" + b"IA", ("aws_access_key",)),
    (b"hf" + b"_", ("huggingface_token",)),
    (b"eyJ", ("jwt_token",)),
    (b"PRIVATE" + b" KEY", ("pem_private_key",)),
    (b"webhooks/", ("discord_webhook",)),
    (b"hooks.slack.com/services/", ("slack_webhook",)),
    (b"/open-apis/bot/v2/hook/", ("feishu_webhook",)),
    (b"oapi.dingtalk.com/robot/send", ("dingtalk_webhook",)),
    (b"qyapi.weixin.qq.com/cgi-bin/webhook/send", ("wecom_webhook",)),
)
_RAW_BASIC_AUTH_BYTES_RE = re.compile(
    rb"(?i)\b(?:https?|socks5h?|ftp|redis|postgres(?:ql)?|mysql|mongodb(?:\+srv)?)"
    rb"://[^/\s:@\"']{1,128}:[^/\s@\"']{1,256}@[^\s\"']{1,256}"
)
_RAW_WEBHOOK_KEY_BYTES_RE = re.compile(
    rb"(?i)webhook[^\s\"']{0,80}[?&](?:key|token|access_token|secret)=[A-Za-z0-9_-]{16,}"
)
_RAW_TG_TOKEN_PREFILTER_RE = re.compile(rb"[0-9]{8,10}:[A-Za-z0-9_-]{35}")
_RAW_WEBCHAT_MARKERS: Tuple[bytes, ...] = (b"webchat!", b"WEBCHAT!", b"WebChat!")

# OS user home path patterns capturing the username segment.
OS_HOME_PATH_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "windows_home_path",
        re.compile(r"(?i)[A-Za-z]:(?:\\+|/)Users(?:\\+|/)([A-Za-z0-9._-]+)"),
    ),
    (
        "macos_home_path",
        re.compile(r"(?<![A-Za-z0-9_])/Users/([A-Za-z0-9._-]+)"),
    ),
    (
        "linux_home_path",
        re.compile(r"(?<![A-Za-z0-9_])/home/([A-Za-z0-9._-]+)"),
    ),
)

_PEM_PRIVATE_KEY_BODY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?"
    + "PRIVATE"
    + r" KEY-----(?:[\r\n\s]+|\\n|\\r\\n)[A-Za-z0-9+/=]{16,}"
)

_SAFE_BASIC_AUTH_PASSWORD_MARKERS: FrozenSet[str] = frozenset(
    {
        "redacted",
        "redacted_path",
        "redacted_secret",
        "placeholder",
        "***",
        "****",
    }
)

SAFE_BASIC_AUTH_CREDENTIAL_PAIRS: FrozenSet[Tuple[str, str]] = frozenset(
    {
        ("user", "pass"),
        ("user", "password"),
        ("username", "pass"),
        ("username", "password"),
        ("foo", "bar"),
        ("your_user", "your_pass"),
        ("your_user", "your_password"),
        ("your-user", "your-pass"),
        ("your-user", "your-password"),
        ("demo", "demo"),
        ("proxy_user", "proxy_pass"),
        ("proxy_user", "proxy_password"),
        ("proxy-user", "proxy-pass"),
        ("proxyuser", "proxypass"),
    }
)

# Explicit redaction markers and standard documentation/test placeholder usernames.
# Real OS usernames detected from host/source paths in AuditContext.os_usernames
# are NEVER exempted by this set.
SAFE_REDACTION_PLACEHOLDERS: Set[str] = {
    "redacted",
    "redacted_path",
    "placeholder",
    "***",
    "****",
    "user",
    "username",
    "yourname",
    "your_name",
    "your-name",
    "your_user",
    "your-user",
    "alice",
    "bob",
    "admin",
    "administrator",
    "ubuntu",
    "runner",
    "example",
    "test",
    "testuser",
    "demo",
    "owner",
    "root",
    "guest",
    "me",
    "name",
    "xxx",
    "<user>",
    "<username>",
}

# Tables in databases/main_db.json that must always be empty in a sanitized export.
MUST_BE_CLEAN_MAIN_DB_TABLES: Tuple[str, ...] = (
    "webchat_threads",
    "api_keys",
    "attachments",
    "chatui_projects",
    "interactive_views",
    "interactive_view_actions",
    "session_project_relations",
    "dashboard_trusted_devices",
)


def mask_sensitive(value: str) -> str:
    """Return a strictly masked preview so raw secrets never appear in audit reports."""
    text = value.strip()
    if not text:
        return "****"
    if text.startswith("-----BEGIN "):
        return "-----BEGIN ****...****-----"
    for prefix in KNOWN_SECRET_PREFIXES:
        if text.startswith(prefix):
            short = prefix if len(prefix) <= 4 else prefix[:4]
            return f"{short}****...****"
    if len(text) <= 6:
        return "****"
    prefix_len = min(3, max(1, len(text) // 4))
    return f"{text[:prefix_len]}****...****"


def _mask_os_path_match(rule_id: str) -> str:
    if rule_id == "windows_home_path":
        return "<DRIVE>:\\Users\\****...****"
    if rule_id == "macos_home_path":
        return "/Users/****...****"
    if rule_id == "linux_home_path":
        return "/home/****...****"
    return "<HOME_PATH>/****...****"


def _normalize_zip_path(raw_path: str) -> str:
    normalized = raw_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def _normalize_relay_host(raw: str) -> str:
    text = raw.strip().lower()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        host = (parsed.hostname or "").strip().lower()
        return host
    host = text.split("/", 1)[0].split(":", 1)[0].strip().lower()
    return host


def _parse_manifest_sha256(expected_val: Any) -> Optional[str]:
    """Parse ``sha256:<64-hex>`` (official AstrBot format) or legacy bare ``<64-hex>``."""
    if not isinstance(expected_val, str):
        return None
    cleaned = expected_val.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :].strip()
    if len(cleaned) != 64 or any(c not in "0123456789abcdef" for c in cleaned):
        return None
    return cleaned


def _parse_version_tuple(raw: Any) -> Optional[Tuple[int, ...]]:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lstrip("vV")
    if not cleaned:
        return None
    parts: List[int] = []
    for seg in cleaned.split("."):
        match = re.match(r"^(\d+)", seg.strip())
        if not match:
            return None
        parts.append(int(match.group(1)))
    if not parts:
        return None
    if len(parts) == 1:
        parts.append(0)
    return tuple(parts)


def _compile_alnum_boundary_pattern(
    term: str, *, case_insensitive: bool = False
) -> re.Pattern[str]:
    escaped = re.escape(term)
    prefix = r"(?<![A-Za-z0-9])" if term[0].isalnum() else ""
    suffix = r"(?![A-Za-z0-9])" if term[-1].isalnum() else ""
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile(prefix + escaped + suffix, flags)


def _compile_host_pattern(host: str) -> re.Pattern[str]:
    return re.compile(r"(?<![A-Za-z0-9-])" + re.escape(host) + r"(?![A-Za-z0-9-])", re.IGNORECASE)


def _is_basic_auth_placeholder(matched: str) -> bool:
    try:
        creds = matched.split("://", 1)[1].split("@", 1)[0]
        raw_user, raw_pass = creds.split(":", 1)
    except ValueError:
        return False
    stripped_pass = raw_pass.strip()
    if (
        (stripped_pass.startswith("<") and stripped_pass.endswith(">"))
        or (stripped_pass.startswith("${") and stripped_pass.endswith("}"))
        or (stripped_pass.startswith("{{") and stripped_pass.endswith("}}"))
    ):
        return True
    user_norm = raw_user.strip().strip("<>").lower()
    pass_norm = stripped_pass.strip("<>").lower()
    if pass_norm in _SAFE_BASIC_AUTH_PASSWORD_MARKERS:
        return True
    return (user_norm, pass_norm) in SAFE_BASIC_AUTH_CREDENTIAL_PAIRS


def _is_under_plugins_dir(norm_path: str) -> bool:
    lower = norm_path.lower()
    return lower.startswith("directories/plugins/") or lower.startswith("plugins/")


def _is_code_member(norm_path: str) -> bool:
    suffix = Path(norm_path).suffix.lower()
    return suffix in CODE_EXTENSIONS


def _looks_like_text(sample_bytes: bytes, norm_path: str) -> bool:
    if sample_bytes.startswith(SQLITE_MAGIC):
        return False
    suffix = Path(norm_path).suffix.lower()
    if b"\x00" in sample_bytes:
        return False
    if suffix in BINARY_MEDIA_EXTENSIONS:
        return False
    return True


def _quote_sqlite_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def reassemble_split_parts(parts: Sequence[Path], dst: Path) -> str:
    """Reassemble ordered split archive parts into ``dst`` and return its SHA-256 hex digest."""
    if not parts:
        raise ValueError("Split parts sequence must not be empty.")
    hasher = hashlib.sha256()
    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("wb") as out_fh:
        for part in parts:
            part_path = Path(part)
            if not part_path.is_file():
                raise FileNotFoundError(f"Split archive part does not exist: {part_path}")
            with part_path.open("rb") as in_fh:
                while True:
                    chunk = in_fh.read(STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    out_fh.write(chunk)
                    hasher.update(chunk)
    return hasher.hexdigest()


def _discover_contiguous_split_parts(first_part: Path) -> List[Path]:
    match = SPLIT_PART_RE.match(first_part.name)
    if not match:
        return [first_part]
    base_name = match.group("base")
    width = len(match.group("num"))
    found: List[Path] = []
    idx = 1
    while True:
        candidate = first_part.with_name(f"{base_name}.part{idx:0{width}d}")
        if not candidate.is_file():
            break
        found.append(candidate)
        idx += 1
    return found if found else [first_part]


def _compute_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


@dataclass
class AuditContext:
    """Expected privacy & hygiene boundary context for zero-leak auditing."""

    owner_ids: Set[str] = field(default_factory=set)
    private_umos: Set[str] = field(default_factory=set)
    private_session_ids: Set[str] = field(default_factory=set)
    webchat_cids: Set[str] = field(default_factory=set)
    private_only_session_ids: Set[str] = field(default_factory=set)
    harvested_secrets: Set[str] = field(default_factory=set)
    relay_hosts: Set[str] = field(default_factory=set)
    os_usernames: Set[str] = field(default_factory=set)
    excluded_plugins: Set[str] = field(default_factory=set)
    custom_denylist: List[str] = field(default_factory=list)
    whitelisted_group_ids: Set[str] = field(default_factory=set)
    require_manifest: bool = True

    def __post_init__(self) -> None:
        self.owner_ids = {str(x).strip() for x in self.owner_ids if str(x).strip()}
        self.private_umos = {str(x).strip() for x in self.private_umos if str(x).strip()}
        self.private_session_ids = {
            str(x).strip() for x in self.private_session_ids if str(x).strip()
        }
        self.webchat_cids = {str(x).strip() for x in self.webchat_cids if str(x).strip()}
        self.private_only_session_ids = {
            str(x).strip() for x in self.private_only_session_ids if str(x).strip()
        }
        # Never treat pure-digit numeric IDs as harvested secret strings (avoids self-collision).
        self.harvested_secrets = {
            cleaned
            for x in self.harvested_secrets
            if (cleaned := str(x).strip()) and not cleaned.isdigit()
        }
        self.relay_hosts = {
            norm
            for x in self.relay_hosts
            if (norm := _normalize_relay_host(str(x)))
        }
        self.os_usernames = {str(x).strip() for x in self.os_usernames if str(x).strip()}
        self.excluded_plugins = {
            str(x).strip() for x in self.excluded_plugins if str(x).strip()
        }
        self.custom_denylist = [
            str(x).strip() for x in self.custom_denylist if str(x).strip()
        ]
        self.whitelisted_group_ids = {
            str(x).strip() for x in self.whitelisted_group_ids if str(x).strip()
        }

    def strict_private_session_ids(self) -> Set[str]:
        """Return all strictly forbidden private session IDs (WebChat + private-only + explicit)."""
        return self.webchat_cids | self.private_only_session_ids | self.private_session_ids


class _GateCollector:
    """Accumulates findings for one audit gate while capping sample count."""

    def __init__(self, gate_id: str, max_samples: int = 20) -> None:
        self.gate_id = gate_id
        self.max_samples = max_samples
        self.hits = 0
        self.samples: List[str] = []

    def add(self, sample: str, count: int = 1) -> None:
        self.hits += max(1, count)
        if len(self.samples) < self.max_samples:
            self.samples.append(sample)

    def build(self, ok_detail: str = "OK") -> AuditGateResult:
        passed = self.hits == 0
        detail = ok_detail if passed else f"Failed with {self.hits} violation(s)."
        return AuditGateResult(
            gate_id=self.gate_id,
            passed=passed,
            hits=self.hits,
            detail=detail,
            samples=list(self.samples),
        )


class _CompiledPatterns:
    """Pre-compiled context matchers shared across all audit gates."""

    def __init__(self, context: AuditContext) -> None:
        strict_private_sids = context.strict_private_session_ids()
        self.owner_patterns: List[Tuple[str, re.Pattern[str]]] = [
            (oid, _compile_alnum_boundary_pattern(oid))
            for oid in sorted(context.owner_ids, key=len, reverse=True)
        ]
        self.numeric_owner_ids: FrozenSet[str] = frozenset(
            oid for oid in context.owner_ids if oid.isdigit()
        )
        self.private_umo_literals: List[str] = sorted(
            context.private_umos, key=len, reverse=True
        )
        self.private_session_patterns: List[Tuple[str, re.Pattern[str]]] = [
            (sid, _compile_alnum_boundary_pattern(sid))
            for sid in sorted(strict_private_sids, key=len, reverse=True)
        ]
        self.numeric_private_sessions: FrozenSet[str] = frozenset(
            sid for sid in strict_private_sids if sid.isdigit()
        )
        self.harvested_secrets: List[str] = sorted(
            (s for s in context.harvested_secrets if len(s) >= 4 and not s.isdigit()),
            key=len,
            reverse=True,
        )
        self.relay_host_patterns: List[Tuple[str, re.Pattern[str]]] = [
            (host, _compile_host_pattern(host))
            for host in sorted(context.relay_hosts, key=len, reverse=True)
        ]
        self.os_usernames_lower: FrozenSet[str] = frozenset(
            uname.lower() for uname in context.os_usernames
        )
        self.os_username_path_patterns: List[Tuple[str, str, re.Pattern[str]]] = [
            (
                uname,
                uname.lower(),
                re.compile(
                    r"(?i)(?:(?:Users|home)(?:\\+|/)|~)"
                    + re.escape(uname)
                    + r"(?:$|\\|/|[\s\"',;)\]}>])"
                ),
            )
            for uname in sorted(context.os_usernames, key=len, reverse=True)
        ]
        self.custom_denylist_lower: List[Tuple[str, str]] = [
            (term, term.lower()) for term in context.custom_denylist
        ]
        self.raw_sqlite_needles: List[Tuple[str, str, bytes, bytes, Optional[bytes]]] = (
            self._build_raw_needles(context, strict_private_sids)
        )
        self.has_raw_ci_needles: bool = any(
            ci is not None for _cat, _orig, _u8, _u16, ci in self.raw_sqlite_needles
        )

    @staticmethod
    def _build_raw_needles(
        context: AuditContext,
        strict_private_sids: Set[str],
    ) -> List[Tuple[str, str, bytes, bytes, Optional[bytes]]]:
        needles: List[Tuple[str, str, bytes, bytes, Optional[bytes]]] = []
        seen: Set[Tuple[str, str]] = set()

        def _add(
            category: str,
            items: Iterable[str],
            *,
            min_len: int = 4,
            case_insensitive: bool = False,
        ) -> None:
            for item in items:
                if len(item) < min_len:
                    continue
                key = (category, item)
                if key in seen:
                    continue
                seen.add(key)
                u8 = item.encode("utf-8")
                needles.append(
                    (
                        category,
                        item,
                        u8,
                        item.encode("utf-16le"),
                        u8.lower() if case_insensitive else None,
                    )
                )

        _add("owner_id", context.owner_ids, min_len=4)
        _add("private_umo", context.private_umos, min_len=4)
        _add("private_session_id", strict_private_sids, min_len=4)
        _add("harvested_secret", context.harvested_secrets, min_len=4)
        _add("relay_host", context.relay_hosts, min_len=4, case_insensitive=True)
        _add("custom_denylist", context.custom_denylist, min_len=4, case_insensitive=True)
        return needles


class ZeroLeakAuditor:
    """Independent 7-gate black-box auditor for sanitized AstrBot ZIP archives."""

    def __init__(self, max_samples_per_gate: int = 20) -> None:
        self.max_samples_per_gate = max(1, int(max_samples_per_gate))

    def audit(
        self,
        archive_path: Union[Path, str, Sequence[Union[Path, str]]],
        context: AuditContext,
        workdir: Optional[Path] = None,
        *,
        encrypted: bool = False,
    ) -> AuditReport:
        """Run all 7 independent audit gates against a ZIP archive or split parts."""
        created_at = format_utc_datetime(utc_now())
        base_dir: Optional[str] = None
        if workdir is not None:
            workdir_path = Path(workdir)
            workdir_path.mkdir(parents=True, exist_ok=True)
            base_dir = str(workdir_path)

        tmp_root = Path(tempfile.mkdtemp(prefix="deadman_audit_", dir=base_dir))
        try:
            resolved_zip, archive_sha256, open_error = self._resolve_archive_input(
                archive_path, tmp_root
            )
            if open_error is not None or resolved_zip is None:
                return self._fail_closed_unopenable(
                    error=open_error or "Archive could not be opened.",
                    archive_sha256=archive_sha256,
                    created_at=created_at,
                    encrypted=encrypted,
                )

            try:
                zf_ctx = zipfile.ZipFile(resolved_zip, "r")
            except (zipfile.BadZipFile, OSError) as exc:
                return self._fail_closed_unopenable(
                    error=f"Invalid or unreadable ZIP archive: {exc}",
                    archive_sha256=archive_sha256,
                    created_at=created_at,
                    encrypted=encrypted,
                )

            with zf_ctx as zf:
                return self._run_all_gates(
                    zf=zf,
                    context=context,
                    tmp_root=tmp_root,
                    archive_sha256=archive_sha256,
                    created_at=created_at,
                    encrypted=encrypted,
                )
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)

    def _resolve_archive_input(
        self,
        archive_path: Union[Path, str, Sequence[Union[Path, str]]],
        tmp_root: Path,
    ) -> Tuple[Optional[Path], str, Optional[str]]:
        try:
            if isinstance(archive_path, (str, Path)):
                single = Path(archive_path)
                if not single.is_file():
                    return None, "", f"Archive file does not exist: {single}"
                if SPLIT_PART_RE.match(single.name):
                    parts = _discover_contiguous_split_parts(single)
                    reassembled = tmp_root / "reassembled.zip"
                    sha = reassemble_split_parts(parts, reassembled)
                    return reassembled, sha, None
                sha = _compute_file_sha256(single)
                return single, sha, None

            parts_list = [Path(p) for p in archive_path]
            if not parts_list:
                return None, "", "No archive files supplied to auditor."
            if len(parts_list) == 1 and not SPLIT_PART_RE.match(parts_list[0].name):
                single = parts_list[0]
                if not single.is_file():
                    return None, "", f"Archive file does not exist: {single}"
                return single, _compute_file_sha256(single), None

            reassembled = tmp_root / "reassembled.zip"
            sha = reassemble_split_parts(parts_list, reassembled)
            return reassembled, sha, None
        except OSError as exc:
            return None, "", f"Failed preparing archive for audit: {exc}"

    def _fail_closed_unopenable(
        self,
        *,
        error: str,
        archive_sha256: str,
        created_at: Optional[str],
        encrypted: bool,
    ) -> AuditReport:
        gates: List[AuditGateResult] = [
            AuditGateResult(
                gate_id=GATE_IDS[0],
                passed=False,
                hits=1,
                detail=error,
                samples=[error],
            )
        ]
        for gate_id in GATE_IDS[1:]:
            gates.append(
                AuditGateResult(
                    gate_id=gate_id,
                    passed=False,
                    hits=0,
                    detail="Skipped: archive could not be opened.",
                    samples=[],
                )
            )
        return AuditReport(
            passed=False,
            total_hits=1,
            gates=gates,
            scanned_files=0,
            scanned_sqlite_files=0,
            archive_sha256=archive_sha256,
            created_at_utc=created_at,
            encrypted=encrypted,
        )

    def _run_all_gates(
        self,
        *,
        zf: zipfile.ZipFile,
        context: AuditContext,
        tmp_root: Path,
        archive_sha256: str,
        created_at: Optional[str],
        encrypted: bool,
    ) -> AuditReport:
        g1 = _GateCollector("gate_manifest_checksums", self.max_samples_per_gate)
        g2 = _GateCollector("gate_excluded_paths", self.max_samples_per_gate)
        g3 = _GateCollector("gate_owner_and_private_identity", self.max_samples_per_gate)
        g4 = _GateCollector("gate_secrets_and_relays", self.max_samples_per_gate)
        g5 = _GateCollector("gate_sqlite_integrity_and_fts", self.max_samples_per_gate)
        g6 = _GateCollector("gate_os_paths_and_denylist", self.max_samples_per_gate)
        g7 = _GateCollector("gate_main_db_invariants", self.max_samples_per_gate)

        compiled = _CompiledPatterns(context)
        sqlite_dir = tmp_root / "sqlite"
        sqlite_dir.mkdir(parents=True, exist_ok=True)

        infos = [info for info in zf.infolist() if not info.is_dir()]

        # Track streaming hashes, manifest occurrences, extracted SQLite files, and main_db.json.
        member_hashes: Dict[str, str] = {}
        member_counts: Dict[str, int] = {}
        manifest_indices: List[int] = []
        manifest_bytes: Optional[bytes] = None
        main_db_bytes: Optional[bytes] = None
        sqlite_entries: List[Tuple[str, Path]] = []
        scanned_files = 0

        for idx, info in enumerate(infos):
            scanned_files += 1
            raw_name = info.filename
            norm_path = _normalize_zip_path(raw_name)

            # Gate 1: Track occurrences for duplicate detection.
            member_counts[norm_path] = member_counts.get(norm_path, 0) + 1
            if norm_path == "manifest.json":
                manifest_indices.append(idx)

            # Single streaming read: compute SHA-256 and sniff first 8 KiB.
            hasher = hashlib.sha256()
            head_buf = bytearray()
            is_sqlite = False
            sqlite_out_path: Optional[Path] = None
            sqlite_fh = None

            try:
                with zf.open(info, "r") as zfh:
                    first_chunk = zfh.read(STREAM_CHUNK_BYTES)
                    hasher.update(first_chunk)
                    head_buf.extend(first_chunk[:8192])

                    if bytes(head_buf[: len(SQLITE_MAGIC)]) == SQLITE_MAGIC:
                        is_sqlite = True
                        sqlite_out_path = sqlite_dir / f"db_{len(sqlite_entries):04d}.sqlite"
                        sqlite_fh = sqlite_out_path.open("wb")
                        sqlite_fh.write(first_chunk)
                        while True:
                            chunk = zfh.read(STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            hasher.update(chunk)
                            sqlite_fh.write(chunk)
                    elif norm_path in ("manifest.json", "databases/main_db.json"):
                        chunks = [first_chunk]
                        while True:
                            chunk = zfh.read(STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            hasher.update(chunk)
                            chunks.append(chunk)
                        full_bytes = b"".join(chunks)
                        if norm_path == "manifest.json":
                            manifest_bytes = full_bytes
                        else:
                            main_db_bytes = full_bytes
                    else:
                        while True:
                            chunk = zfh.read(STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            hasher.update(chunk)
            finally:
                if sqlite_fh is not None:
                    sqlite_fh.close()

            member_hashes[norm_path] = hasher.hexdigest()

            # Gate 2: Excluded paths & forbidden runtime files.
            self._check_excluded_path(
                raw_name=raw_name,
                norm_path=norm_path,
                is_sqlite=is_sqlite,
                context=context,
                collector=g2,
            )

            if is_sqlite and sqlite_out_path is not None:
                sqlite_entries.append((norm_path, sqlite_out_path))
                continue

            # Gates 3, 4, 6 on every non-SQLite text/JSON/config member (including plugins!).
            if _looks_like_text(bytes(head_buf), norm_path):
                self._scan_text_member(
                    zf=zf,
                    info=info,
                    norm_path=norm_path,
                    compiled=compiled,
                    g3=g3,
                    g4=g4,
                    g6=g6,
                )

        # Gate 1: Verify duplicates, manifest version >= 1.1, and constant-time checksums.
        self._check_manifest_and_checksums(
            total_members=len(infos),
            member_counts=member_counts,
            manifest_indices=manifest_indices,
            manifest_bytes=manifest_bytes,
            member_hashes=member_hashes,
            context=context,
            collector=g1,
        )

        # Gates 3, 4, 5, 6 on EVERY SQLite file discovered anywhere in the ZIP.
        for norm_path, db_path in sqlite_entries:
            self._audit_sqlite_file(
                norm_path=norm_path,
                db_path=db_path,
                compiled=compiled,
                g3=g3,
                g4=g4,
                g5=g5,
                g6=g6,
            )

        # Gate 7: databases/main_db.json structural & privacy invariants.
        self._check_main_db_invariants(
            main_db_bytes=main_db_bytes,
            context=context,
            compiled=compiled,
            collector=g7,
        )

        gates = [
            g1.build("Manifest schema and all member SHA-256 checksums verified."),
            g2.build("No excluded plugins, credential files, or runtime plugin DBs found."),
            g3.build("Zero owner IDs, private UMOs, or private session identities found."),
            g4.build("Zero harvested secrets, relay hosts, or credential tokens found."),
            g5.build(
                f"All {len(sqlite_entries)} SQLite file(s) passed integrity, FK, FTS, "
                "and raw-byte residue checks."
            ),
            g6.build("Zero OS user home paths or custom denylist hits found."),
            g7.build("databases/main_db.json table cleanliness and event chains verified."),
        ]
        total_hits = sum(g.hits for g in gates)
        passed = all(g.passed for g in gates) and total_hits == 0

        return AuditReport(
            passed=passed,
            total_hits=total_hits,
            gates=gates,
            scanned_files=scanned_files,
            scanned_sqlite_files=len(sqlite_entries),
            archive_sha256=archive_sha256,
            created_at_utc=created_at,
            encrypted=encrypted,
        )

    # ------------------------------------------------------------------
    # Gate 1: Manifest & Checksums
    # ------------------------------------------------------------------
    def _check_manifest_and_checksums(
        self,
        *,
        total_members: int,
        member_counts: Mapping[str, int],
        manifest_indices: Sequence[int],
        manifest_bytes: Optional[bytes],
        member_hashes: Mapping[str, str],
        context: AuditContext,
        collector: _GateCollector,
    ) -> None:
        for path, count in sorted(member_counts.items()):
            if count <= 1:
                continue
            if (
                path == "manifest.json"
                and count == 2
                and len(manifest_indices) == 2
                and manifest_indices[-1] == total_members - 1
            ):
                # Optional trailing manifest update is permitted.
                continue
            collector.add(f"duplicate member: {path} (count={count})")

        if manifest_bytes is None:
            if context.require_manifest:
                collector.add("missing required manifest.json")
            return

        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            collector.add(f"manifest.json is not valid UTF-8 JSON: {exc}")
            return

        if not isinstance(manifest, dict):
            collector.add("manifest.json top-level value must be a JSON object")
            return

        raw_version = manifest.get("version")
        parsed_version = _parse_version_tuple(raw_version)
        if parsed_version is None or parsed_version < MIN_MANIFEST_VERSION:
            collector.add(
                f"manifest.json version must be >= 1.1 (got {raw_version!r})"
            )

        checksums = manifest.get("checksums")
        if not isinstance(checksums, dict):
            collector.add("manifest.json is missing a valid 'checksums' object")
            return

        non_manifest_members = {p for p in member_hashes if p != "manifest.json"}
        if non_manifest_members and not checksums:
            collector.add("manifest.json 'checksums' map is empty while archive has files")
            return

        listed_paths: Set[str] = set()
        for raw_member_path, expected_val in checksums.items():
            norm_member = _normalize_zip_path(str(raw_member_path))
            listed_paths.add(norm_member)

            if not isinstance(expected_val, str):
                collector.add(f"invalid checksum type for member: {norm_member}")
                continue
            expected_hex = _parse_manifest_sha256(expected_val)
            if expected_hex is None:
                collector.add(f"malformed SHA-256 digest in manifest for: {norm_member}")
                continue

            actual_hex = member_hashes.get(norm_member)
            if actual_hex is None:
                collector.add(f"manifest checksum refers to missing member: {norm_member}")
                continue

            if not hmac.compare_digest(actual_hex.lower(), expected_hex):
                collector.add(f"SHA-256 checksum mismatch: {norm_member}")

        for member_path in sorted(non_manifest_members - listed_paths):
            collector.add(f"unlisted member missing from manifest checksums: {member_path}")

    # ------------------------------------------------------------------
    # Gate 2: Excluded Paths & Forbidden Runtime Files
    # ------------------------------------------------------------------
    def _check_excluded_path(
        self,
        *,
        raw_name: str,
        norm_path: str,
        is_sqlite: bool,
        context: AuditContext,
        collector: _GateCollector,
    ) -> None:
        if "\x00" in raw_name:
            collector.add(f"unsafe null byte in path: {norm_path}")
            return
        if raw_name.startswith(("/", "\\")) or WINDOWS_DRIVE_RE.match(raw_name):
            collector.add(f"unsafe absolute path in ZIP: {norm_path}")

        segments = [seg for seg in norm_path.split("/") if seg]
        if any(seg == ".." for seg in segments):
            collector.add(f"unsafe path traversal segment '..': {norm_path}")

        lower_segments = [seg.lower() for seg in segments]
        basename_lower = lower_segments[-1] if lower_segments else ""

        # Excluded plugin checks (directory segment or <plugin>_config.json / <plugin>.json).
        for exc_plugin in sorted(context.excluded_plugins):
            exc_lower = exc_plugin.lower()
            matched_excluded = any(seg == exc_lower for seg in lower_segments)
            if not matched_excluded and basename_lower in {
                f"{exc_lower}_config.json",
                f"{exc_lower}.json",
            }:
                matched_excluded = True
            if not matched_excluded and basename_lower.startswith(f"{exc_lower}_config."):
                matched_excluded = True
            if matched_excluded:
                collector.add(f"excluded plugin artifact: {norm_path}")
                break

        # Forbidden credential & SQLite WAL/SHM/journal files anywhere in the archive.
        if (
            basename_lower == ".env"
            or basename_lower.startswith(".env.")
            or basename_lower.endswith(".env")
        ):
            collector.add(f"forbidden .env file: {norm_path}")

        for suffix in FORBIDDEN_FILE_SUFFIXES:
            if basename_lower.endswith(suffix):
                collector.add(f"forbidden sensitive/journal file ({suffix}): {norm_path}")
                break

        # Runtime SQLite databases inside directories/plugins/ (code directory).
        if _is_under_plugins_dir(norm_path):
            if RUNTIME_DB_SUFFIX_RE.search(basename_lower) or is_sqlite:
                collector.add(f"forbidden runtime database inside plugins dir: {norm_path}")

    # ------------------------------------------------------------------
    # Gates 3, 4, 6: Streaming Text / JSON / Config Scanning
    # ------------------------------------------------------------------
    def _scan_text_member(
        self,
        *,
        zf: zipfile.ZipFile,
        info: zipfile.ZipInfo,
        norm_path: str,
        compiled: _CompiledPatterns,
        g3: _GateCollector,
        g4: _GateCollector,
        g6: _GateCollector,
    ) -> None:
        is_code = _is_code_member(norm_path)
        in_plugins_dir = _is_under_plugins_dir(norm_path)
        prev_tail = ""

        with zf.open(info, "r") as zfh:
            while True:
                raw_chunk = zfh.read(TEXT_CHUNK_BYTES)
                if not raw_chunk:
                    break
                text_chunk = raw_chunk.decode("utf-8", errors="replace")
                window = prev_tail + text_chunk
                overlap_len = len(prev_tail)

                self._scan_text_window(
                    location=norm_path,
                    text=window,
                    overlap_len=overlap_len,
                    is_code=is_code,
                    in_plugins_dir=in_plugins_dir,
                    compiled=compiled,
                    g3=g3,
                    g4=g4,
                    g6=g6,
                )
                prev_tail = (
                    window[-TEXT_OVERLAP_BYTES:]
                    if len(window) > TEXT_OVERLAP_BYTES
                    else window
                )

    def _scan_text_window(
        self,
        *,
        location: str,
        text: str,
        overlap_len: int,
        is_code: bool,
        compiled: _CompiledPatterns,
        g3: _GateCollector,
        g4: _GateCollector,
        g6: _GateCollector,
        in_plugins_dir: bool = False,
    ) -> None:
        if not text:
            return
        text_lower = text.lower()

        def _after_overlap(match_end: int) -> bool:
            return match_end > overlap_len

        # --- Gate 3: Owner IDs, Private UMOs, Private Session IDs ---
        for oid, pattern in compiled.owner_patterns:
            if oid not in text:
                continue
            for match in pattern.finditer(text):
                if _after_overlap(match.end()):
                    g3.add(f"{location} [owner_id]: {mask_sensitive(match.group(0))}")

        for umo in compiled.private_umo_literals:
            if umo not in text:
                continue
            start = 0
            while True:
                pos = text.find(umo, start)
                if pos == -1:
                    break
                end = pos + len(umo)
                if _after_overlap(end):
                    g3.add(f"{location} [private_umo]: {mask_sensitive(umo)}")
                start = end

        # For code/doc files under directories/plugins/, real private UMO / owner / private-session
        # leaks are caught by compiled.owner_patterns, compiled.private_umo_literals, and
        # compiled.private_session_patterns; skip generic UMO regexes on synthetic example strings
        # like "qq:FriendMessage:u1" in plugin source/README/docs.
        skip_generic_umo = in_plugins_dir and (
            is_code or Path(location).suffix.lower() in PLUGIN_DOC_EXTENSIONS
        )
        if not skip_generic_umo:
            has_friend_or_other = ":FriendMessage:" in text or ":OtherMessage:" in text
            has_webchat_bang = "webchat!" in text_lower
            has_json_private_hint = (
                not is_code
                and (
                    "message_type" in text_lower
                    or "msg_type" in text_lower
                    or "chat_type" in text_lower
                    or "session_type" in text_lower
                    or ("platform_id" in text_lower and "webchat" in text_lower)
                )
            )
            if has_friend_or_other or has_webchat_bang or has_json_private_hint:
                umo_rules = STRICT_PRIVATE_UMO_PATTERNS if is_code else (
                    STRICT_PRIVATE_UMO_PATTERNS + DATA_PRIVATE_UMO_PATTERNS
                )
                seen_umo_spans: Set[Tuple[int, int]] = set()
                for rule_id, pattern in umo_rules:
                    if rule_id in ("private_umo_friend", "private_umo_friend_marker"):
                        if not has_friend_or_other:
                            continue
                    elif rule_id in ("private_umo_webchat", "private_umo_webchat_marker"):
                        if not has_webchat_bang:
                            continue
                    elif not has_json_private_hint:
                        continue
                    for match in pattern.finditer(text):
                        if not _after_overlap(match.end()):
                            continue
                        span = match.span()
                        if any(s <= span[0] and span[1] <= e for s, e in seen_umo_spans):
                            continue
                        seen_umo_spans.add(span)
                        g3.add(f"{location} [{rule_id}]: {mask_sensitive(match.group(0))}")

        for sid, pattern in compiled.private_session_patterns:
            if sid not in text:
                continue
            for match in pattern.finditer(text):
                if _after_overlap(match.end()):
                    g3.add(f"{location} [private_session_id]: {mask_sensitive(match.group(0))}")

        # --- Gate 4: Harvested Secrets, Relay Hosts, Universal Token Regexes ---
        for secret in compiled.harvested_secrets:
            if secret not in text:
                continue
            start = 0
            while True:
                pos = text.find(secret, start)
                if pos == -1:
                    break
                end = pos + len(secret)
                if _after_overlap(end):
                    g4.add(f"{location} [harvested_secret]: {mask_sensitive(secret)}")
                start = end

        for host, pattern in compiled.relay_host_patterns:
            if host not in text_lower:
                continue
            for match in pattern.finditer(text):
                if _after_overlap(match.end()):
                    g4.add(f"{location} [relay_host]: {mask_sensitive(match.group(0))}")

        # Fast per-rule C-speed literal pre-filter for all 17 universal secret regexes.
        require_pem_body = in_plugins_dir and (
            is_code or location.lower().endswith("/_conf_schema.json")
        )
        for rule_id, match in _iter_universal_secret_matches(text, text_lower):
            if rule_id == "pem_private_key" and require_pem_body:
                body_match = _PEM_PRIVATE_KEY_BODY_RE.match(text, match.start())
                if body_match is None or not _after_overlap(body_match.end()):
                    continue
                g4.add(f"{location} [{rule_id}]: {mask_sensitive(match.group(0))}")
                continue
            if not _after_overlap(match.end()):
                continue
            matched_text = match.group(0)
            if rule_id == "basic_auth_url" and _is_basic_auth_placeholder(matched_text):
                continue
            g4.add(f"{location} [{rule_id}]: {mask_sensitive(matched_text)}")

        # --- Gate 6: OS Home Paths & Custom Denylist ---
        if "users" in text_lower or "/home/" in text_lower:
            for rule_id, pattern in OS_HOME_PATH_PATTERNS:
                for match in pattern.finditer(text):
                    if not _after_overlap(match.end()):
                        continue
                    username = match.group(1).strip().lower()
                    if (
                        username in SAFE_REDACTION_PLACEHOLDERS
                        and username not in compiled.os_usernames_lower
                    ):
                        continue
                    g6.add(f"{location} [{rule_id}]: {_mask_os_path_match(rule_id)}")

        if compiled.os_username_path_patterns and (
            "users" in text_lower or "home" in text_lower or "~" in text
        ):
            for uname, uname_lower, pattern in compiled.os_username_path_patterns:
                if uname_lower not in text_lower:
                    continue
                for match in pattern.finditer(text):
                    if _after_overlap(match.end()):
                        g6.add(f"{location} [os_username_path]: {mask_sensitive(uname)}")

        for orig_term, term_lower in compiled.custom_denylist_lower:
            if term_lower not in text_lower:
                continue
            start = 0
            while True:
                pos = text_lower.find(term_lower, start)
                if pos == -1:
                    break
                end = pos + len(term_lower)
                if _after_overlap(end):
                    g6.add(f"{location} [custom_denylist]: {mask_sensitive(orig_term)}")
                start = end

    # ------------------------------------------------------------------
    # Gates 3, 4, 5, 6: Read-Only SQLite Inspection + Forensic Raw Scan
    # ------------------------------------------------------------------
    def _audit_sqlite_file(
        self,
        *,
        norm_path: str,
        db_path: Path,
        compiled: _CompiledPatterns,
        g3: _GateCollector,
        g4: _GateCollector,
        g5: _GateCollector,
        g6: _GateCollector,
    ) -> None:
        conn: Optional[sqlite3.Connection] = None
        try:
            uri = db_path.resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=5.0)
            # Tolerate binary / non-UTF-8 bytes stored in TEXT-affinity columns (e.g. hashes).
            conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
            conn.execute("PRAGMA query_only = ON")

            # Gate 5.1: PRAGMA integrity_check
            integrity_rows = conn.execute("PRAGMA integrity_check").fetchall()
            if not integrity_rows or any(
                str(row[0]).strip().lower() != "ok" for row in integrity_rows
            ):
                for row in integrity_rows or [("empty integrity_check result",)]:
                    g5.add(f"{norm_path} [integrity_check]: {str(row[0])[:120]}")

            # Gate 5.2: PRAGMA foreign_key_check
            fk_rows = conn.execute("PRAGMA foreign_key_check").fetchall()
            for fk in fk_rows:
                tbl, rowid, parent, fkid = fk
                g5.add(
                    f"{norm_path} [foreign_key_check]: "
                    f"table={tbl} rowid={rowid} parent={parent} fkid={fkid}"
                )

            # Inspect all user tables (regular + FTS shadow tables).
            tables = conn.execute(
                "SELECT name, sql FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name"
            ).fetchall()

            for table_name, table_sql in tables:
                is_fts_shadow = table_name.endswith(("_content", "_data"))
                is_virtual = isinstance(table_sql, str) and "virtual table" in table_sql.lower()
                self._scan_sqlite_table(
                    conn=conn,
                    norm_path=norm_path,
                    table_name=table_name,
                    is_fts_shadow=is_fts_shadow,
                    is_virtual=is_virtual,
                    compiled=compiled,
                    g3=g3,
                    g4=g4,
                    g5=g5,
                    g6=g6,
                )
        except sqlite3.DatabaseError as exc:
            g5.add(f"{norm_path} [sqlite_error]: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass

        # Gate 5.4: Raw binary SQLite scan for un-vacuumed freelist/cell residue.
        self._scan_raw_sqlite_bytes(
            norm_path=norm_path,
            db_path=db_path,
            compiled=compiled,
            collector=g5,
        )

    def _flush_sqlite_text_batch(
        self,
        *,
        norm_path: str,
        table_name: str,
        batch_cells: Sequence[Tuple[str, str]],
        is_fts_shadow: bool,
        compiled: _CompiledPatterns,
        g3: _GateCollector,
        g4: _GateCollector,
        g5: _GateCollector,
        g6: _GateCollector,
    ) -> None:
        """Scan a ~64 KiB batch of SQLite text cells once; pinpoint cell locations only on hit."""
        if not batch_cells:
            return
        if len(batch_cells) == 1:
            col_name, text_val = batch_cells[0]
            location = f"{norm_path}::{table_name}.{col_name}"
            self._scan_text_window(
                location=location,
                text=text_val,
                overlap_len=0,
                is_code=False,
                compiled=compiled,
                g3=g3,
                g4=g4,
                g6=g6,
            )
            if is_fts_shadow:
                self._scan_text_for_fts_residue(
                    location=location,
                    text=text_val,
                    compiled=compiled,
                    collector=g5,
                )
            return

        combined = "\n".join(text for _col, text in batch_cells)
        p3 = _GateCollector("p3", max_samples=1)
        p4 = _GateCollector("p4", max_samples=1)
        p5 = _GateCollector("p5", max_samples=1)
        p6 = _GateCollector("p6", max_samples=1)

        self._scan_text_window(
            location=f"{norm_path}::{table_name}",
            text=combined,
            overlap_len=0,
            is_code=False,
            compiled=compiled,
            g3=p3,
            g4=p4,
            g6=p6,
        )
        if is_fts_shadow:
            self._scan_text_for_fts_residue(
                location=f"{norm_path}::{table_name}",
                text=combined,
                compiled=compiled,
                collector=p5,
            )

        if (p3.hits | p4.hits | p5.hits | p6.hits) == 0:
            return

        # Slow path (rare): pinpoint exact table.column for each cell in the hit batch.
        need_text_gates = (p3.hits | p4.hits | p6.hits) > 0
        need_fts_gate = is_fts_shadow and p5.hits > 0
        for col_name, text_val in batch_cells:
            location = f"{norm_path}::{table_name}.{col_name}"
            if need_text_gates:
                self._scan_text_window(
                    location=location,
                    text=text_val,
                    overlap_len=0,
                    is_code=False,
                    compiled=compiled,
                    g3=g3,
                    g4=g4,
                    g6=g6,
                )
            if need_fts_gate:
                self._scan_text_for_fts_residue(
                    location=location,
                    text=text_val,
                    compiled=compiled,
                    collector=g5,
                )

    def _scan_sqlite_table(
        self,
        *,
        conn: sqlite3.Connection,
        norm_path: str,
        table_name: str,
        is_fts_shadow: bool,
        is_virtual: bool,
        compiled: _CompiledPatterns,
        g3: _GateCollector,
        g4: _GateCollector,
        g5: _GateCollector,
        g6: _GateCollector,
    ) -> None:
        quoted = _quote_sqlite_ident(table_name)
        try:
            cursor = conn.execute(f"SELECT * FROM {quoted}")
        except sqlite3.DatabaseError as exc:
            if is_virtual:
                # Virtual FTS tables using custom tokenizers may not open directly,
                # while their *_content / *_data shadow tables are scanned explicitly.
                return
            g5.add(f"{norm_path}::{table_name} [table_read_error]: {exc}")
            return

        col_names = [desc[0] for desc in (cursor.description or ())]
        col_is_private_type = [c.lower() in SQLITE_PRIVATE_TYPE_COLUMNS for c in col_names]
        col_is_platform = [c.lower() in SQLITE_PLATFORM_COLUMNS for c in col_names]
        has_numeric_targets = bool(compiled.numeric_owner_ids or compiled.numeric_private_sessions)

        batch_cells: List[Tuple[str, str]] = []
        batch_chars = 0

        while True:
            rows = cursor.fetchmany(512)
            if not rows:
                break
            for row in rows:
                for col_idx, val in enumerate(row):
                    if val is None or isinstance(val, (bool, float)):
                        continue

                    if isinstance(val, int):
                        if has_numeric_targets:
                            s_val = str(val)
                            if s_val in compiled.numeric_owner_ids:
                                col_name = (
                                    col_names[col_idx]
                                    if col_idx < len(col_names)
                                    else f"col{col_idx}"
                                )
                                loc = f"{norm_path}::{table_name}.{col_name}"
                                g3.add(f"{loc} [owner_id]: {mask_sensitive(s_val)}")
                                if is_fts_shadow:
                                    g5.add(f"{loc} [fts_owner_residue]: {mask_sensitive(s_val)}")
                            if s_val in compiled.numeric_private_sessions:
                                col_name = (
                                    col_names[col_idx]
                                    if col_idx < len(col_names)
                                    else f"col{col_idx}"
                                )
                                loc = f"{norm_path}::{table_name}.{col_name}"
                                g3.add(f"{loc} [private_session_id]: {mask_sensitive(s_val)}")
                                if is_fts_shadow:
                                    g5.add(f"{loc} [fts_private_session]: {mask_sensitive(s_val)}")
                        continue

                    col_name = (
                        col_names[col_idx] if col_idx < len(col_names) else f"col{col_idx}"
                    )

                    if isinstance(val, str):
                        text_val = val
                    elif isinstance(val, (bytes, bytearray, memoryview)):
                        raw_blob = bytes(val)
                        if is_fts_shadow:
                            self._scan_blob_for_fts_residue(
                                location=f"{norm_path}::{table_name}.{col_name}",
                                blob=raw_blob,
                                compiled=compiled,
                                collector=g5,
                            )
                        if b"\x00" in raw_blob:
                            continue
                        try:
                            text_val = raw_blob.decode("utf-8")
                        except UnicodeDecodeError:
                            continue
                    else:
                        text_val = str(val)

                    if not text_val:
                        continue

                    if col_idx < len(col_names):
                        if col_is_private_type[col_idx]:
                            if text_val.strip().lower() in SQLITE_PRIVATE_TYPE_VALUES:
                                g3.add(
                                    f"{norm_path}::{table_name}.{col_name} "
                                    f"[sqlite_private_chat_record]: {mask_sensitive(text_val)}"
                                )
                        elif col_is_platform[col_idx]:
                            if text_val.strip().lower() == "webchat":
                                g3.add(
                                    f"{norm_path}::{table_name}.{col_name} "
                                    "[sqlite_webchat_record]: webchat"
                                )

                    cell_len = len(text_val)
                    if cell_len >= SQLITE_TEXT_BATCH_CHARS:
                        if batch_cells:
                            self._flush_sqlite_text_batch(
                                norm_path=norm_path,
                                table_name=table_name,
                                batch_cells=batch_cells,
                                is_fts_shadow=is_fts_shadow,
                                compiled=compiled,
                                g3=g3,
                                g4=g4,
                                g5=g5,
                                g6=g6,
                            )
                            batch_cells.clear()
                            batch_chars = 0
                        self._flush_sqlite_text_batch(
                            norm_path=norm_path,
                            table_name=table_name,
                            batch_cells=[(col_name, text_val)],
                            is_fts_shadow=is_fts_shadow,
                            compiled=compiled,
                            g3=g3,
                            g4=g4,
                            g5=g5,
                            g6=g6,
                        )
                    else:
                        batch_cells.append((col_name, text_val))
                        batch_chars += cell_len + 1
                        if batch_chars >= SQLITE_TEXT_BATCH_CHARS:
                            self._flush_sqlite_text_batch(
                                norm_path=norm_path,
                                table_name=table_name,
                                batch_cells=batch_cells,
                                is_fts_shadow=is_fts_shadow,
                                compiled=compiled,
                                g3=g3,
                                g4=g4,
                                g5=g5,
                                g6=g6,
                            )
                            batch_cells.clear()
                            batch_chars = 0

        if batch_cells:
            self._flush_sqlite_text_batch(
                norm_path=norm_path,
                table_name=table_name,
                batch_cells=batch_cells,
                is_fts_shadow=is_fts_shadow,
                compiled=compiled,
                g3=g3,
                g4=g4,
                g5=g5,
                g6=g6,
            )

    def _scan_text_for_fts_residue(
        self,
        *,
        location: str,
        text: str,
        compiled: _CompiledPatterns,
        collector: _GateCollector,
    ) -> None:
        if not text:
            return
        text_lower = text.lower()
        for oid, pattern in compiled.owner_patterns:
            if oid not in text:
                continue
            for match in pattern.finditer(text):
                collector.add(f"{location} [fts_owner_residue]: {mask_sensitive(match.group(0))}")
        for umo in compiled.private_umo_literals:
            if umo in text:
                collector.add(f"{location} [fts_private_umo]: {mask_sensitive(umo)}")
        if (
            ":FriendMessage:" in text
            or ":OtherMessage:" in text
            or "webchat!" in text_lower
            or "message_type" in text_lower
            or "platform_id" in text_lower
        ):
            for rule_id, pattern in STRICT_PRIVATE_UMO_PATTERNS + DATA_PRIVATE_UMO_PATTERNS:
                if pattern.search(text):
                    collector.add(f"{location} [fts_{rule_id}]: ****...****")
                    break
        for sid, pattern in compiled.private_session_patterns:
            if sid not in text:
                continue
            for match in pattern.finditer(text):
                collector.add(
                    f"{location} [fts_private_session]: {mask_sensitive(match.group(0))}"
                )
        for secret in compiled.harvested_secrets:
            if secret in text:
                collector.add(f"{location} [fts_secret_residue]: {mask_sensitive(secret)}")
        for host, pattern in compiled.relay_host_patterns:
            if host not in text_lower:
                continue
            for match in pattern.finditer(text):
                collector.add(f"{location} [fts_relay_residue]: {mask_sensitive(match.group(0))}")
        for rule_id, match in _iter_universal_secret_matches(text, text_lower):
            matched = match.group(0)
            if rule_id == "basic_auth_url" and _is_basic_auth_placeholder(matched):
                continue
            collector.add(f"{location} [fts_{rule_id}]: {mask_sensitive(matched)}")
        for orig_term, term_lower in compiled.custom_denylist_lower:
            if term_lower in text_lower:
                collector.add(f"{location} [fts_denylist]: {mask_sensitive(orig_term)}")

    def _scan_blob_for_fts_residue(
        self,
        *,
        location: str,
        blob: bytes,
        compiled: _CompiledPatterns,
        collector: _GateCollector,
    ) -> None:
        if not blob:
            return
        blob_lower: Optional[bytes] = None
        for category, orig, needle_utf8, needle_utf16, needle_ci in compiled.raw_sqlite_needles:
            matched = needle_utf8 in blob or needle_utf16 in blob
            if not matched and needle_ci is not None:
                if blob_lower is None:
                    blob_lower = blob.lower()
                matched = needle_ci in blob_lower
            if matched:
                collector.add(
                    f"{location} [fts_blob_{category}]: {mask_sensitive(orig)}"
                )

    def _scan_raw_sqlite_bytes(
        self,
        *,
        norm_path: str,
        db_path: Path,
        compiled: _CompiledPatterns,
        collector: _GateCollector,
    ) -> None:
        prev_tail = b""
        seen_hits: Set[Tuple[str, str]] = set()

        def _record_raw_hit(rule_id: str, matched: str) -> None:
            key = (rule_id, matched)
            if key in seen_hits:
                return
            seen_hits.add(key)
            collector.add(
                f"{norm_path} [raw_sqlite_residue:{rule_id}]: {mask_sensitive(matched)}"
            )

        with db_path.open("rb") as fh:
            while True:
                chunk = fh.read(RAW_SQLITE_CHUNK_BYTES)
                if not chunk:
                    break
                window = prev_tail + chunk
                window_lower: Optional[bytes] = None

                # 1. Exact C-speed byte needle scans (UTF-8, UTF-16LE, case-insensitive denylist).
                for (
                    category,
                    orig,
                    needle_utf8,
                    needle_utf16,
                    needle_ci,
                ) in compiled.raw_sqlite_needles:
                    key = (category, orig)
                    if key in seen_hits:
                        continue
                    found = needle_utf8 in window or needle_utf16 in window
                    if not found and needle_ci is not None:
                        if window_lower is None:
                            window_lower = window.lower()
                        found = needle_ci in window_lower
                    if found:
                        seen_hits.add(key)
                        collector.add(
                            f"{norm_path} [raw_sqlite_residue:{category}]: "
                            f"{mask_sensitive(orig)}"
                        )

                # 2. Fast C-speed byte-prefix scans for universal secret tokens (local slice only).
                for trigger_bytes, rule_ids in _RAW_SECRET_BYTE_TRIGGERS:
                    pos = window.find(trigger_bytes)
                    while pos != -1:
                        snippet = window[max(0, pos - 64) : pos + 384].decode(
                            "utf-8", errors="ignore"
                        )
                        for rule_id in rule_ids:
                            pat = _UNIVERSAL_SECRET_BY_ID[rule_id]
                            for match in pat.finditer(snippet):
                                _record_raw_hit(rule_id, match.group(0))
                        pos = window.find(trigger_bytes, pos + len(trigger_bytes))

                # 3. Local-slice scans for non-fixed-prefix tokens (only when hinted).
                if b"://" in window and b"@" in window:
                    pos = window.find(b"://")
                    while pos != -1:
                        local = window[max(0, pos - 16) : pos + 512]
                        if b"@" in local:
                            for bmatch in _RAW_BASIC_AUTH_BYTES_RE.finditer(local):
                                matched = bmatch.group(0).decode("utf-8", errors="ignore")
                                if not _is_basic_auth_placeholder(matched):
                                    _record_raw_hit("basic_auth_url", matched)
                        pos = window.find(b"://", pos + 3)

                for wh_marker in (b"webhook", b"WEBHOOK", b"Webhook"):
                    pos = window.find(wh_marker)
                    while pos != -1:
                        local = window[pos : pos + 256]
                        for bmatch in _RAW_WEBHOOK_KEY_BYTES_RE.finditer(local):
                            matched = bmatch.group(0).decode("utf-8", errors="ignore")
                            _record_raw_hit("generic_webhook_key", matched)
                        pos = window.find(wh_marker, pos + len(wh_marker))

                if b":" in window:
                    tg_pat = _UNIVERSAL_SECRET_BY_ID["telegram_bot_token"]
                    for bmatch in _RAW_TG_TOKEN_PREFILTER_RE.finditer(window):
                        start = bmatch.start()
                        snippet = window[max(0, start - 2) : bmatch.end() + 2].decode(
                            "utf-8", errors="ignore"
                        )
                        for match in tg_pat.finditer(snippet):
                            _record_raw_hit("telegram_bot_token", match.group(0))

                # 4. Fast C-speed private UMO byte scans (FriendMessage / OtherMessage / webchat!).
                for marker in (b"FriendMessage", b"OtherMessage"):
                    pos = window.find(marker)
                    while pos != -1:
                        snippet = window[max(0, pos - 80) : pos + 320].decode(
                            "utf-8", errors="ignore"
                        )
                        for match in _PRIVATE_UMO_INLINE_RE.finditer(snippet):
                            _record_raw_hit("private_umo_friend", match.group(0))
                        pos = window.find(marker, pos + len(marker))

                for wc_marker in _RAW_WEBCHAT_MARKERS:
                    pos = window.find(wc_marker)
                    while pos != -1:
                        snippet = window[max(0, pos - 16) : pos + 384].decode(
                            "utf-8", errors="ignore"
                        )
                        for match in _PRIVATE_WEBCHAT_UMO_RE.finditer(snippet):
                            _record_raw_hit("private_umo_webchat", match.group(0))
                        pos = window.find(wc_marker, pos + len(wc_marker))

                prev_tail = (
                    chunk[-RAW_SQLITE_OVERLAP_BYTES:]
                    if len(chunk) > RAW_SQLITE_OVERLAP_BYTES
                    else chunk
                )

    # ------------------------------------------------------------------
    # Gate 7: databases/main_db.json Invariants
    # ------------------------------------------------------------------
    def _check_main_db_invariants(
        self,
        *,
        main_db_bytes: Optional[bytes],
        context: AuditContext,
        compiled: _CompiledPatterns,
        collector: _GateCollector,
    ) -> None:
        if main_db_bytes is None:
            collector.add("databases/main_db.json is missing from archive")
            return

        try:
            parsed = json.loads(main_db_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            collector.add(f"databases/main_db.json is not valid UTF-8 JSON: {exc}")
            return

        if not isinstance(parsed, dict):
            collector.add("databases/main_db.json top-level value must be a JSON object")
            return

        tables: Mapping[str, Any] = (
            parsed["tables"] if isinstance(parsed.get("tables"), Mapping) else parsed
        )

        # 1. Required empty tables.
        for tbl_name in MUST_BE_CLEAN_MAIN_DB_TABLES:
            if tbl_name not in tables:
                continue
            rows = tables[tbl_name]
            if not isinstance(rows, list):
                collector.add(f"main_db.json table '{tbl_name}' must be a list")
            elif len(rows) > 0:
                collector.add(
                    f"main_db.json table '{tbl_name}' must be empty (found {len(rows)} row(s))",
                    count=len(rows),
                )

        # 2. conversations_v3: zero FriendMessage / webchat! / private sessions.
        conv_map: Dict[str, Mapping[str, Any]] = {}
        id_to_conv_key: Dict[str, str] = {}
        cid_to_conv_key: Dict[str, str] = {}
        conv_table_present = "conversations_v3" in tables
        if conv_table_present:
            conv_rows = tables["conversations_v3"]
            if not isinstance(conv_rows, list):
                collector.add("main_db.json table 'conversations_v3' must be a list")
            else:
                for idx, row in enumerate(conv_rows):
                    if not isinstance(row, Mapping):
                        collector.add(f"conversations_v3[{idx}] is not a JSON object")
                        continue
                    row_id = row.get("id")
                    row_cid = row.get("cid") or row.get("conversation_id")
                    conv_key: Optional[str] = None
                    if row_id is not None:
                        conv_key = str(row_id)
                        id_to_conv_key[str(row_id)] = conv_key
                    elif row_cid is not None:
                        conv_key = str(row_cid)
                    if conv_key is not None:
                        conv_map[conv_key] = row
                        if row_cid is not None:
                            cid_to_conv_key[str(row_cid)] = conv_key
                    self._check_main_db_row_privacy(
                        table_name="conversations_v3",
                        row_idx=idx,
                        row=row,
                        context=context,
                        compiled=compiled,
                        collector=collector,
                    )

        # 3. platform_message_history: zero FriendMessage / webchat / private rows.
        if "platform_message_history" in tables:
            hist_rows = tables["platform_message_history"]
            if not isinstance(hist_rows, list):
                collector.add("main_db.json table 'platform_message_history' must be a list")
            else:
                for idx, row in enumerate(hist_rows):
                    if not isinstance(row, Mapping):
                        collector.add(f"platform_message_history[{idx}] is not a JSON object")
                        continue
                    self._check_main_db_row_privacy(
                        table_name="platform_message_history",
                        row_idx=idx,
                        row=row,
                        context=context,
                        compiled=compiled,
                        collector=collector,
                    )

        # 4. Secondary identity/session/preference tables if present.
        for aux_table in ("platform_sessions", "umo_aliases", "umo_senders", "cron_jobs"):
            if aux_table not in tables:
                continue
            aux_rows = tables[aux_table]
            if not isinstance(aux_rows, list):
                collector.add(f"main_db.json table '{aux_table}' must be a list")
                continue
            for idx, row in enumerate(aux_rows):
                if isinstance(row, Mapping):
                    self._check_main_db_row_privacy(
                        table_name=aux_table,
                        row_idx=idx,
                        row=row,
                        context=context,
                        compiled=compiled,
                        collector=collector,
                    )

        if "preferences" in tables and isinstance(tables["preferences"], list):
            for idx, row in enumerate(tables["preferences"]):
                if not isinstance(row, Mapping):
                    continue
                scope = str(row.get("scope") or "").strip().lower()
                scope_id = str(row.get("scope_id") or "")
                if scope == "umop" and self._is_private_identity_string(scope_id, context):
                    collector.add(
                        f"preferences[{idx}] contains private umop scope_id: "
                        f"{mask_sensitive(scope_id)}"
                    )

        # 5. conversation_events payload & parent/head chain invariants.
        if "conversation_events" in tables:
            event_rows = tables["conversation_events"]
            if not isinstance(event_rows, list):
                collector.add("main_db.json table 'conversation_events' must be a list")
            else:
                self._check_conversation_event_chains(
                    event_rows=event_rows,
                    conv_map=conv_map,
                    id_to_conv_key=id_to_conv_key,
                    cid_to_conv_key=cid_to_conv_key,
                    conv_table_present=conv_table_present,
                    collector=collector,
                )

    def _is_private_identity_string(self, value: str, context: AuditContext) -> bool:
        if not value:
            return False
        if ":FriendMessage:" in value or value.endswith(":FriendMessage"):
            return True
        if ":OtherMessage:" in value or value.endswith(":OtherMessage"):
            return True
        if "webchat!" in value.lower():
            return True
        if value in context.owner_ids:
            return True
        if value in context.private_umos:
            return True
        if (
            value in context.webchat_cids
            or value in context.private_only_session_ids
            or value in context.private_session_ids
        ):
            return True
        return False

    def _check_main_db_row_privacy(
        self,
        *,
        table_name: str,
        row_idx: int,
        row: Mapping[str, Any],
        context: AuditContext,
        compiled: _CompiledPatterns,
        collector: _GateCollector,
    ) -> None:
        platform_id = str(row.get("platform_id") or "").strip().lower()
        if platform_id == "webchat":
            collector.add(f"{table_name}[{row_idx}] contains webchat platform_id")

        for key in (
            "user_id",
            "sender_id",
            "unified_msg_origin",
            "umo",
            "target_umo",
            "session_id",
            "creator_id",
        ):
            raw_val = row.get(key)
            if raw_val is None:
                continue
            text = str(raw_val).strip()
            if not text:
                continue
            if self._is_private_identity_string(text, context):
                collector.add(
                    f"{table_name}[{row_idx}].{key} contains private identity: "
                    f"{mask_sensitive(text)}"
                )
                continue
            for oid, pat in compiled.owner_patterns:
                if oid in text and pat.search(text):
                    collector.add(
                        f"{table_name}[{row_idx}].{key} contains owner ID: "
                        f"{mask_sensitive(text)}"
                    )
                    break

    def _check_conversation_event_chains(
        self,
        *,
        event_rows: Sequence[Any],
        conv_map: Mapping[str, Mapping[str, Any]],
        id_to_conv_key: Mapping[str, str],
        cid_to_conv_key: Mapping[str, str],
        conv_table_present: bool,
        collector: _GateCollector,
    ) -> None:
        events_by_cid: Dict[str, List[Mapping[str, Any]]] = {}
        ids_by_cid: Dict[str, Set[str]] = {}
        seqs_by_cid: Dict[str, Set[int]] = {}
        parents_by_cid: Dict[str, Dict[str, Optional[str]]] = {}

        for idx, row in enumerate(event_rows):
            if not isinstance(row, Mapping):
                collector.add(f"conversation_events[{idx}] is not a JSON object")
                continue

            cid = ""
            if "conversation_ref" in row and row["conversation_ref"] is not None:
                ref_str = str(row["conversation_ref"])
                resolved = id_to_conv_key.get(ref_str) or cid_to_conv_key.get(ref_str)
                if resolved is not None:
                    cid = resolved
                elif conv_table_present:
                    collector.add(
                        f"conversation_events[{idx}] references missing conversation "
                        f"conversation_ref={ref_str!r}"
                    )
                    cid = ref_str
                else:
                    cid = ref_str
            else:
                cid_raw = row.get("cid") if "cid" in row else row.get("conversation_id")
                cid_str = str(cid_raw) if cid_raw is not None else ""
                if cid_str:
                    resolved = cid_to_conv_key.get(cid_str) or id_to_conv_key.get(cid_str)
                    if resolved is not None:
                        cid = resolved
                    elif conv_table_present:
                        collector.add(
                            f"conversation_events[{idx}] references missing conversation "
                            f"cid={cid_str!r}"
                        )
                        cid = cid_str
                    else:
                        cid = cid_str

            # Validate payload is non-null and valid JSON if serialized as string.
            payload_key: Optional[str] = None
            if "payload" in row:
                payload_key = "payload"
            elif "payload_json" in row:
                payload_key = "payload_json"

            if payload_key is None:
                collector.add(f"conversation_events[{idx}] is missing payload field")
            else:
                payload_val = row[payload_key]
                parsed_payload: Any = payload_val
                if payload_val is None:
                    collector.add(f"conversation_events[{idx}] has null {payload_key}")
                elif isinstance(payload_val, str):
                    stripped = payload_val.strip()
                    if not stripped or stripped.lower() == "null":
                        collector.add(
                            f"conversation_events[{idx}] has empty/null {payload_key}"
                        )
                    else:
                        try:
                            parsed_payload = json.loads(stripped)
                        except json.JSONDecodeError:
                            collector.add(
                                f"conversation_events[{idx}] has invalid JSON in {payload_key}"
                            )
                        else:
                            if parsed_payload is None:
                                collector.add(
                                    f"conversation_events[{idx}] decoded to null {payload_key}"
                                )

                ev_type = str(row.get("type") or "").strip()
                if ev_type == "context.rebased" and not isinstance(parsed_payload, Mapping):
                    collector.add(
                        f"conversation_events[{idx}] context.rebased must have an object payload"
                    )

            # Validate seq uniqueness and non-negativity.
            if "seq" in row and row["seq"] is not None:
                seq_val = row["seq"]
                if isinstance(seq_val, bool) or not isinstance(seq_val, int) or seq_val < 0:
                    collector.add(
                        f"conversation_events[{idx}] has invalid seq={seq_val!r}"
                    )
                elif cid:
                    cid_seqs = seqs_by_cid.setdefault(cid, set())
                    if seq_val in cid_seqs:
                        collector.add(
                            f"conversation_events[{idx}] duplicate seq={seq_val} in cid={cid!r}"
                        )
                    cid_seqs.add(seq_val)

            ev_id_raw = row.get("event_id") if "event_id" in row else row.get("id")
            ev_id = str(ev_id_raw) if ev_id_raw is not None and str(ev_id_raw) else ""
            parent_raw = row.get("parent_event_id")
            parent_id = str(parent_raw) if parent_raw is not None and str(parent_raw) else None

            if cid:
                events_by_cid.setdefault(cid, []).append(row)
                if ev_id:
                    cid_ids = ids_by_cid.setdefault(cid, set())
                    if ev_id in cid_ids:
                        collector.add(
                            f"conversation_events[{idx}] duplicate event_id={ev_id!r}"
                        )
                    cid_ids.add(ev_id)
                    parents_by_cid.setdefault(cid, {})[ev_id] = parent_id

        # Verify parent links and absence of cycles within each conversation.
        for cid, parent_map in parents_by_cid.items():
            valid_ids = ids_by_cid.get(cid, set())
            for ev_id, parent_id in parent_map.items():
                if parent_id is None:
                    continue
                if parent_id == ev_id:
                    collector.add(
                        f"conversation_events cid={cid!r} event={ev_id!r} self-references parent"
                    )
                elif parent_id not in valid_ids:
                    collector.add(
                        f"conversation_events cid={cid!r} event={ev_id!r} "
                        f"has dangling parent_event_id={parent_id!r}"
                    )

            # Cycle check along parent_event_id chain.
            for start_id in parent_map:
                visited: Set[str] = set()
                cur: Optional[str] = start_id
                while cur is not None and cur in parent_map:
                    if cur in visited:
                        collector.add(
                            f"conversation_events cid={cid!r} has cycle at event_id={cur!r}"
                        )
                        break
                    visited.add(cur)
                    cur = parent_map.get(cur)

        # Verify conversations_v3 head_seq / leaf_event_id / replay_from_event_id pointers.
        for cid, conv_row in conv_map.items():
            valid_ids = ids_by_cid.get(cid, set())
            leaf_id = conv_row.get("leaf_event_id")
            if leaf_id is not None and str(leaf_id).strip():
                if str(leaf_id) not in valid_ids:
                    collector.add(
                        f"conversations_v3 cid={cid!r} has dangling leaf_event_id={leaf_id!r}"
                    )

            replay_id = conv_row.get("replay_from_event_id")
            if replay_id is not None and str(replay_id).strip():
                if str(replay_id) not in valid_ids:
                    collector.add(
                        f"conversations_v3 cid={cid!r} has dangling "
                        f"replay_from_event_id={replay_id!r}"
                    )

            head_seq = conv_row.get("head_seq")
            cid_seqs = seqs_by_cid.get(cid, set())
            if head_seq is not None and cid_seqs:
                if isinstance(head_seq, bool) or not isinstance(head_seq, int):
                    collector.add(
                        f"conversations_v3 cid={cid!r} has non-integer head_seq={head_seq!r}"
                    )
                elif head_seq < max(cid_seqs):
                    collector.add(
                        f"conversations_v3 cid={cid!r} head_seq={head_seq} < max event seq="
                        f"{max(cid_seqs)}"
                    )


__all__ = [
    "AuditContext",
    "GATE_IDS",
    "SQLITE_MAGIC",
    "ZeroLeakAuditor",
    "mask_sensitive",
    "reassemble_split_parts",
]
