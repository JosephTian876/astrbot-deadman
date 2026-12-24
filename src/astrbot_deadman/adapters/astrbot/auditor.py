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

import base64
import codecs
import hashlib
import hmac
import json
import re
import shutil
import sqlite3
import struct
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
from urllib.parse import unquote, urlparse

from astrbot_deadman.adapters.astrbot.umo import (
    extract_sender_id_from_umo,
    extract_webchat_cid,
    is_private_umo,
    is_private_whitelisted,
    parse_umo,
)
from astrbot_deadman.adapters.base import detect_text_encoding
from astrbot_deadman.core.models import (
    PRIVATE_CHAT_POLICIES,
    AuditGateResult,
    AuditReport,
    PrivateChatPolicy,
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
# Excludes backslash (JSON escapes \" / \n), brackets, and CJK/fullwidth punctuation.
_PRIVATE_UMO_INLINE_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{1,64}:(?:FriendMessage|OtherMessage):"
    r"[^\s\"'<>`,;()\[\]{}\\\u3000-\u303f\uff00-\uffef]{1,256}"
)
_PRIVATE_WEBCHAT_UMO_RE = re.compile(
    r"(?i)webchat![^\s\"'<>`,;()\[\]{}\\\u3000-\u303f\uff00-\uffef!]{1,128}"
    r"![^\s\"'<>`,;()\[\]{}\\\u3000-\u303f\uff00-\uffef]{1,256}"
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
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])webchat!"
            r"[^\s\"'<>`,;()\[\]{}\\\u3000-\u303f\uff00-\uffef]{1,256}"
        ),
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
    "abk" + "_",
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
        "astrbot_openapi_key",
        re.compile(r"\b" + "abk" + r"_[A-Za-z0-9_-]{20,}\b"),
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
    "astrbot_openapi_key": ("abk" + "_",),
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
    (b"abk" + b"_", ("astrbot_openapi_key",)),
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
_RAW_TG_TOKEN_U16LE_RE = re.compile(
    rb"(?:[0-9]\x00){8,10}:\x00(?:[A-Za-z0-9_-]\x00){35}"
)
_RAW_TG_TOKEN_U16BE_RE = re.compile(
    rb"(?:\x00[0-9]){8,10}\x00:(?:\x00[A-Za-z0-9_-]){35}"
)
_RAW_SECRET_BYTE_TRIGGERS_U16LE: Tuple[Tuple[bytes, Tuple[str, ...]], ...] = tuple(
    (tb.decode("ascii").encode("utf-16le"), rids) for tb, rids in _RAW_SECRET_BYTE_TRIGGERS
)
_RAW_SECRET_BYTE_TRIGGERS_U16BE: Tuple[Tuple[bytes, Tuple[str, ...]], ...] = tuple(
    (tb.decode("ascii").encode("utf-16be"), rids) for tb, rids in _RAW_SECRET_BYTE_TRIGGERS
)
_RAW_HOME_PATH_UTF8_TRIGGERS: Tuple[bytes, ...] = (b"users\\", b"users/", b"/home/")
_RAW_HOME_PATH_U16LE_TRIGGERS: Tuple[bytes, ...] = (
    "users\\".encode("utf-16le"),
    "users/".encode("utf-16le"),
    "/home/".encode("utf-16le"),
)
_RAW_HOME_PATH_U16BE_TRIGGERS: Tuple[bytes, ...] = (
    "users\\".encode("utf-16be"),
    "users/".encode("utf-16be"),
    "/home/".encode("utf-16be"),
)
_PCT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_RAW_WEBCHAT_MARKERS: Tuple[bytes, ...] = (b"webchat!", b"WEBCHAT!", b"WebChat!")
_RAW_WEBCHAT_MARKERS_U16LE: Tuple[bytes, ...] = tuple(
    m.decode("ascii").encode("utf-16le") for m in _RAW_WEBCHAT_MARKERS
)
_RAW_WEBCHAT_MARKERS_U16BE: Tuple[bytes, ...] = tuple(
    m.decode("ascii").encode("utf-16be") for m in _RAW_WEBCHAT_MARKERS
)
_RAW_UMO_MARKERS_U16LE: Tuple[bytes, ...] = (
    "FriendMessage".encode("utf-16le"),
    "OtherMessage".encode("utf-16le"),
)
_RAW_UMO_MARKERS_U16BE: Tuple[bytes, ...] = (
    "FriendMessage".encode("utf-16be"),
    "OtherMessage".encode("utf-16be"),
)
_RAW_UMO_CONT_BYTES: FrozenSet[int] = frozenset(
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_.-"
)


def _ascii_clean_binary_snippet(raw_slice: bytes, encoding: str) -> str:
    """Decode raw binary slice, turning non-ASCII/control chars into spaces for regex ``\\b``."""
    if encoding in ("utf-16le", "utf-16be"):
        raw_slice = raw_slice[: len(raw_slice) & ~1]
    decoded = raw_slice.decode(encoding, errors="replace")
    return "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in decoded)


def _invariant_b64_needles(raw_text: str) -> Tuple[str, ...]:
    """Return alignment-invariant Base64/URL-safe Base64 substrings for ``raw_text``.

    By comparing ``b64encode(0x00*pad + raw + 0x00)`` against
    ``b64encode(0xff*pad + raw + 0xff)`` for ``pad in (0, 1, 2)``, every returned
    substring is guaranteed to appear regardless of arbitrary surrounding bytes.
    """
    raw = raw_text.encode("utf-8")
    if len(raw) < 8:
        return ()
    out: List[str] = []
    seen: Set[str] = set()
    for encoder in (base64.b64encode, base64.urlsafe_b64encode):
        for pad in (0, 1, 2):
            a = encoder(b"\x00" * pad + raw + b"\x00").decode("ascii")
            b = encoder(b"\xff" * pad + raw + b"\xff").decode("ascii")
            start = 0
            n = min(len(a), len(b))
            while start < n and a[start] != b[start]:
                start += 1
            end = start
            while end < n and a[end] == b[end]:
                end += 1
            sub = a[start:end]
            if len(sub) >= 8 and sub not in seen:
                seen.add(sub)
                out.append(sub)
    return tuple(out)


def _is_abconf_member(norm_path: str) -> bool:
    lower = norm_path.lower()
    if not lower.endswith(".json"):
        return False
    return lower.startswith("directories/config/abconf_") or lower.startswith("config/abconf_")


def _iter_sqlite_freelist_pages(db_path: Path) -> List[bytes]:
    """Read raw SQLite freelist trunk & leaf page bytes directly from the DB header."""
    pages: List[bytes] = []
    try:
        file_size = db_path.stat().st_size
        if file_size < 100:
            return pages
        with db_path.open("rb") as fh:
            header = fh.read(100)
            if not header.startswith(SQLITE_MAGIC):
                return pages
            raw_psize = struct.unpack(">H", header[16:18])[0]
            page_size = 65536 if raw_psize == 1 else raw_psize
            if page_size < 512 or page_size > 65536:
                return pages
            trunk_pg = struct.unpack(">I", header[32:36])[0]
            freelist_total = struct.unpack(">I", header[36:40])[0]
            if trunk_pg == 0 or freelist_total == 0:
                return pages
            max_pages = min(freelist_total + 4, 4096)
            visited: Set[int] = set()
            while trunk_pg > 0 and trunk_pg not in visited and len(pages) < max_pages:
                visited.add(trunk_pg)
                offset = (trunk_pg - 1) * page_size
                if offset < 0 or offset + page_size > file_size:
                    break
                fh.seek(offset)
                trunk_data = fh.read(page_size)
                if len(trunk_data) < 8:
                    break
                pages.append(trunk_data)
                next_trunk, leaf_cnt = struct.unpack(">II", trunk_data[:8])
                max_leaves = min(leaf_cnt, (len(trunk_data) - 8) // 4)
                for idx in range(max_leaves):
                    if len(pages) >= max_pages:
                        break
                    leaf_pg = struct.unpack(">I", trunk_data[8 + idx * 4 : 12 + idx * 4])[0]
                    if leaf_pg <= 0 or leaf_pg in visited:
                        continue
                    visited.add(leaf_pg)
                    leaf_off = (leaf_pg - 1) * page_size
                    if leaf_off < 0 or leaf_off + page_size > file_size:
                        continue
                    fh.seek(leaf_off)
                    leaf_data = fh.read(page_size)
                    if leaf_data:
                        pages.append(leaf_data)
                trunk_pg = next_trunk
    except OSError:
        return pages
    return pages
_SQLITE_SERIAL_FIXED_LENS: Tuple[int, ...] = (0, 1, 2, 3, 4, 6, 8, 8, 0, 0)


def _encode_sqlite_varint(value: int) -> bytes:
    """Encode a non-negative integer in SQLite's big-endian 7-bit varint format."""
    if value < 0x80:
        return bytes((value,))
    chunks: List[int] = [value & 0x7F]
    value >>= 7
    while value > 0:
        chunks.append((value & 0x7F) | 0x80)
        value >>= 7
    chunks.reverse()
    return bytes(chunks)


def _read_sqlite_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    """Decode one SQLite big-endian 7-bit varint (up to 9 bytes) at ``pos``."""
    buf_len = len(buf)
    if pos < 0 or pos >= buf_len:
        return -1, pos
    val = 0
    for idx in range(8):
        cur = pos + idx
        if cur >= buf_len:
            return -1, pos
        byte = buf[cur]
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            return val, cur + 1
    if pos + 8 >= buf_len:
        return -1, pos
    val = (val << 8) | buf[pos + 8]
    return val, pos + 9


def _matches_sqlite_record_at(
    buf: bytes,
    rec_start: int,
    u_start: int,
    u_end: int,
    *,
    allow_umo_prefix: bool = False,
) -> bool:
    """Return True iff ``buf[rec_start:]`` is a valid SQLite cell whose column ends at ``u_end``.

    Verifies BOTH:
    1. A valid record header ``[hdr_len, serial_types...]`` containing a TEXT/BLOB column
       that terminates at exact byte offset ``u_end`` (either spanning the full column
       ``val_pos == u_start`` or ending cleanly as a suffix after a non-identifier byte
       such as ``' '`` or ``':'``, e.g. ``"私聊 <umo>"`` or ``webchat:FriendMessage:...``).
    2. An exact SQLite cell prefix immediately preceding ``rec_start`` whose ``payload_size``
       varint (or ``[payload_size][rowid]`` for table leaf cells) equals
       ``hdr_len + sum(column_lengths)``.
    """
    hdr_len, hp = _read_sqlite_varint(buf, rec_start)
    if hdr_len < 2 or hdr_len > 256:
        return False
    hdr_end = rec_start + hdr_len
    if hdr_end > u_start or hdr_end > len(buf):
        return False

    val_pos = hdr_end
    matched = False
    total_payload = hdr_len
    while hp < hdr_end:
        st, hp = _read_sqlite_varint(buf, hp)
        if st < 0:
            return False
        if st < 10:
            col_len = _SQLITE_SERIAL_FIXED_LENS[st]
        elif st >= 12:
            col_len = (st - 12) >> 1
        else:
            return False
        col_end = val_pos + col_len
        if col_end == u_end and st >= 12:
            if val_pos == u_start:
                matched = True
            elif val_pos < u_start:
                if buf[u_start - 1] not in _RAW_UMO_CONT_BYTES:
                    matched = True
                elif allow_umo_prefix:
                    pfx = buf[val_pos:u_start].lower()
                    if pfx.endswith((b":friendmessage:", b":othermessage:")):
                        matched = True
        val_pos = col_end
        total_payload += col_len

    if hp != hdr_end or not matched:
        return False

    # Verify SQLite B-tree cell prefix directly before rec_start:
    # - Index / WITHOUT ROWID cell: [varint(payload_size)]
    # - Table leaf cell:            [varint(payload_size)][varint(rowid)]
    for back in range(1, 19):
        p0 = rec_start - back
        if p0 < 0:
            break
        psize, p1 = _read_sqlite_varint(buf, p0)
        if psize != total_payload:
            continue
        if p1 == rec_start:
            return True
        if p1 < rec_start:
            _rowid, p2 = _read_sqlite_varint(buf, p1)
            if p2 == rec_start:
                return True
    return False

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

# Tables in databases/main_db.json that MUST ALWAYS be empty in ALL private_chat_policy modes.
SECURITY_MUST_BE_CLEAN_MAIN_DB_TABLES: Tuple[str, ...] = (
    "api_keys",
    "attachments",
    "interactive_views",
    "interactive_view_actions",
    "dashboard_trusted_devices",
)

# Tables holding WebChat/ChatUI private thread & project metadata (policy-dependent).
PRIVATE_MAIN_DB_TABLES: Tuple[str, ...] = (
    "webchat_threads",
    "chatui_projects",
    "session_project_relations",
)

# Tables in databases/main_db.json that must be empty under default strip_all.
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


def _detect_text_encoding(sample_bytes: bytes, norm_path: str) -> Optional[str]:
    if sample_bytes.startswith(SQLITE_MAGIC):
        return None
    suffix = Path(norm_path).suffix.lower()
    if suffix in BINARY_MEDIA_EXTENSIONS:
        return None
    return detect_text_encoding(sample_bytes)


def _looks_like_text(sample_bytes: bytes, norm_path: str) -> bool:
    return _detect_text_encoding(sample_bytes, norm_path) is not None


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
    private_chat_policy: PrivateChatPolicy = "strip_all"
    platform_types: Dict[str, str] = field(default_factory=dict)
    retained_private_umos: Set[str] = field(default_factory=set)
    retained_private_session_ids: Set[str] = field(default_factory=set)
    retained_webchat_cids: Set[str] = field(default_factory=set)
    retained_private_pairs: Set[Tuple[str, str]] = field(default_factory=set)
    harvested_secrets: Set[str] = field(default_factory=set)
    relay_hosts: Set[str] = field(default_factory=set)
    os_usernames: Set[str] = field(default_factory=set)
    excluded_plugins: Set[str] = field(default_factory=set)
    custom_denylist: List[str] = field(default_factory=list)
    whitelisted_group_ids: Set[str] = field(default_factory=set)
    require_manifest: bool = True
    _explicit_bare_retained_sids: Set[str] = field(default_factory=set, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.private_chat_policy not in PRIVATE_CHAT_POLICIES:
            raise ValueError(
                f"private_chat_policy must be one of {PRIVATE_CHAT_POLICIES}, "
                f"got {self.private_chat_policy!r}"
            )
        self.owner_ids = {str(x).strip() for x in self.owner_ids if str(x).strip()}
        self.private_umos = {str(x).strip() for x in self.private_umos if str(x).strip()}
        self.private_session_ids = {
            str(x).strip() for x in self.private_session_ids if str(x).strip()
        }
        self.webchat_cids = {str(x).strip() for x in self.webchat_cids if str(x).strip()}
        self.private_only_session_ids = {
            str(x).strip() for x in self.private_only_session_ids if str(x).strip()
        }
        self.platform_types = {
            str(k).strip(): str(v).strip()
            for k, v in (self.platform_types or {}).items()
            if str(k).strip() and str(v).strip()
        }
        self.retained_private_umos = {
            str(x).strip() for x in self.retained_private_umos if str(x).strip()
        }
        caller_sids = {
            str(x).strip() for x in self.retained_private_session_ids if str(x).strip()
        }
        self.retained_private_session_ids = set(caller_sids)
        self.retained_webchat_cids = {
            str(x).strip() for x in self.retained_webchat_cids if str(x).strip()
        }
        self.retained_private_pairs = {
            (str(pid).strip(), str(sid).strip())
            for pid, sid in self.retained_private_pairs
            if str(pid).strip() and str(sid).strip()
        }
        # Derive platform-scoped (platform_id, session_id) pairs from retained_private_umos.
        for umo in list(self.retained_private_umos):
            parsed = parse_umo(umo)
            if parsed is not None:
                self.retained_private_pairs.add((parsed.platform_id, parsed.session_id))
                self.retained_private_session_ids.add(parsed.session_id)
                if parsed.is_webchat:
                    wc_cid = extract_webchat_cid(parsed)
                    if wc_cid:
                        self.retained_webchat_cids.add(wc_cid)
                        self.retained_private_session_ids.add(wc_cid)
                        self.retained_private_pairs.add(("webchat", wc_cid))
                else:
                    sender = extract_sender_id_from_umo(
                        parsed, platform_types=self.platform_types
                    )
                    if sender:
                        self.retained_private_session_ids.add(sender)
                        self.retained_private_pairs.add((parsed.platform_id, sender))
            elif umo.startswith("webchat!"):
                self.retained_private_session_ids.add(umo)
                self.retained_private_pairs.add(("webchat", umo))
                wc_cid = extract_webchat_cid(umo)
                if wc_cid:
                    self.retained_webchat_cids.add(wc_cid)
                    self.retained_private_session_ids.add(wc_cid)
                    self.retained_private_pairs.add(("webchat", wc_cid))
        for sid in list(self.retained_private_session_ids):
            if sid.startswith("webchat!"):
                self.retained_private_pairs.add(("webchat", sid))
                wc_cid = extract_webchat_cid(sid)
                if wc_cid:
                    self.retained_webchat_cids.add(wc_cid)
                    self.retained_private_session_ids.add(wc_cid)
                    self.retained_private_pairs.add(("webchat", wc_cid))
        for cid in list(self.retained_webchat_cids):
            self.retained_private_session_ids.add(cid)
            self.retained_private_pairs.add(("webchat", cid))

        # Only bare IDs explicitly passed WITHOUT a platform qualifier are globally bare-retained;
        # IDs derived from platform-scoped UMOs/pairs stay strictly platform-scoped (H-6)!
        scoped_pair_sids = {sid for _pid, sid in self.retained_private_pairs}
        self._explicit_bare_retained_sids = {
            sid
            for sid in caller_sids
            if sid and not sid.startswith("webchat!") and sid not in scoped_pair_sids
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
        """Return all discovered private session IDs (WebChat + private-only + explicit)."""
        return self.webchat_cids | self.private_only_session_ids | self.private_session_ids

    def scoped_retained_session_ids(self) -> Set[str]:
        """Bare IDs retained ONLY within matching platform/UMO scope under ``whitelist_only``."""
        if self.private_chat_policy != "whitelist_only":
            return set()
        return (
            {sid for _pid, sid in self.retained_private_pairs}
            - self._explicit_bare_retained_sids
            - self.retained_webchat_cids
        )

    def forbidden_owner_ids(self) -> Set[str]:
        if self.private_chat_policy == "keep_all":
            return set()
        if self.private_chat_policy == "strip_all":
            return set(self.owner_ids)
        # Never globally strip a platform-scoped whitelisted ID from owner_ids (H-6):
        # bare owner IDs remain forbidden in unscoped files and non-matching platforms.
        return self.owner_ids - self._explicit_bare_retained_sids - self.retained_webchat_cids

    def forbidden_private_umos(self) -> Set[str]:
        if self.private_chat_policy == "keep_all":
            return set()
        if self.private_chat_policy == "strip_all":
            return set(self.private_umos)
        return self.private_umos - self.retained_private_umos

    def forbidden_private_session_ids(self) -> Set[str]:
        if self.private_chat_policy == "keep_all":
            return set()
        strict = self.strict_private_session_ids()
        if self.private_chat_policy == "strip_all":
            return strict
        return strict - self._explicit_bare_retained_sids - self.retained_webchat_cids

    def has_retained_webchat(self) -> bool:
        if self.private_chat_policy == "strip_all":
            return False
        if self.private_chat_policy == "keep_all":
            return True
        if self.retained_webchat_cids:
            return True
        for umo in self.retained_private_umos:
            parsed = parse_umo(umo)
            if (parsed is not None and parsed.is_webchat) or umo.lower().startswith(
                ("webchat:", "webchat!")
            ):
                return True
        return any(s.lower().startswith("webchat!") for s in self.retained_private_session_ids)

    def effective_retained_private_count(self) -> int:
        if self.private_chat_policy == "strip_all":
            return 0
        if self.private_chat_policy == "whitelist_only":
            if self.retained_private_umos:
                return len(self.retained_private_umos)
            return len(self.retained_private_session_ids | self.retained_webchat_cids)
        # keep_all
        all_umos = self.retained_private_umos | self.private_umos
        if all_umos:
            return len(all_umos)
        return len(
            self.retained_private_session_ids
            | self.retained_webchat_cids
            | self.strict_private_session_ids()
        )

    def _pair_whitelist_entries(self) -> Set[str]:
        entries = set(self.retained_private_umos)
        for pid, sid in self.retained_private_pairs:
            entries.add(f"{pid}:{sid}")
        return entries

    def retained_bare_ids_for_platform(self, platform_id: str) -> Set[str]:
        """Return bare session IDs legitimately retained for ``platform_id``."""
        pid = str(platform_id or "").strip()
        if not pid or self.private_chat_policy != "whitelist_only":
            return set()
        allowed: Set[str] = set()
        wl_entries = self._pair_whitelist_entries()
        for _rp, sid in self.retained_private_pairs:
            if (pid, sid) in self.retained_private_pairs or (
                wl_entries
                and is_private_whitelisted(
                    sid,
                    wl_entries,
                    platform_id=pid,
                    platform_types=self.platform_types,
                )
            ):
                allowed.add(sid)
        return allowed

    def retained_bare_ids_for_umo(self, raw_umo: str) -> Set[str]:
        """Return bare session/sender IDs legitimately scoped to a retained private UMO."""
        if self.private_chat_policy != "whitelist_only":
            return set()
        cleaned = str(raw_umo or "").strip()
        if not cleaned or not self.is_retained_private_value(cleaned):
            return set()
        out: Set[str] = set()
        parsed = parse_umo(cleaned)
        if parsed is not None:
            out.add(parsed.session_id)
            if parsed.is_webchat:
                wc_cid = extract_webchat_cid(parsed)
                if wc_cid:
                    out.add(wc_cid)
            else:
                sender = extract_sender_id_from_umo(parsed, platform_types=self.platform_types)
                if sender:
                    out.add(sender)
        elif cleaned.startswith("webchat!"):
            out.add(cleaned)
            wc_cid = extract_webchat_cid(cleaned)
            if wc_cid:
                out.add(wc_cid)
        return out

    def is_retained_private_value(self, value: str, *, platform_id: str = "") -> bool:
        """Return True iff ``value`` matches a retained private UMO/session/WebChat CID."""
        if self.private_chat_policy == "strip_all":
            return False
        if self.private_chat_policy == "keep_all":
            return True
        cleaned = str(value or "").strip()
        if not cleaned:
            return False
        if cleaned in self.retained_private_umos:
            return True
        wl_entries = self._pair_whitelist_entries()
        parsed = parse_umo(cleaned)
        if parsed is not None:
            if parsed.canonical in self.retained_private_umos:
                return True
            if (parsed.platform_id, parsed.session_id) in self.retained_private_pairs:
                return True
            if wl_entries and is_private_whitelisted(
                parsed, wl_entries, platform_types=self.platform_types
            ):
                return True
            if parsed.is_webchat:
                wc_cid = extract_webchat_cid(parsed)
                if wc_cid and wc_cid in self.retained_webchat_cids:
                    return True
            if parsed.session_id in self._explicit_bare_retained_sids:
                return True
            return False
        if cleaned.startswith("webchat!"):
            if ("webchat", cleaned) in self.retained_private_pairs:
                return True
            wc_cid = extract_webchat_cid(cleaned)
            if wc_cid and wc_cid in self.retained_webchat_cids:
                return True
            if wl_entries and is_private_whitelisted(
                cleaned,
                wl_entries,
                platform_id="webchat",
                platform_types=self.platform_types,
            ):
                return True
            return False
        pid = str(platform_id or "").strip()
        if pid.lower() == "webchat":
            wc_cid = extract_webchat_cid(cleaned) or cleaned
            if wc_cid in self.retained_webchat_cids:
                return True
            if wl_entries and is_private_whitelisted(
                cleaned,
                wl_entries,
                platform_id="webchat",
                platform_types=self.platform_types,
            ):
                return True
            return False
        if pid:
            if (pid, cleaned) in self.retained_private_pairs:
                return True
            if cleaned in self._explicit_bare_retained_sids:
                return True
            if wl_entries:
                return is_private_whitelisted(
                    cleaned,
                    wl_entries,
                    platform_id=pid,
                    platform_types=self.platform_types,
                )
            return False
        # Without platform context, ONLY explicitly unscoped bare IDs or WebChat CIDs match!
        return (
            cleaned in self._explicit_bare_retained_sids
            or cleaned in self.retained_webchat_cids
        )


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
        self.context = context
        self.private_chat_policy: PrivateChatPolicy = context.private_chat_policy
        forbidden_owners = context.forbidden_owner_ids()
        forbidden_umos = context.forbidden_private_umos()
        forbidden_sids = context.forbidden_private_session_ids()

        self.owner_patterns: List[Tuple[str, re.Pattern[str]]] = [
            (oid, _compile_alnum_boundary_pattern(oid))
            for oid in sorted(forbidden_owners, key=len, reverse=True)
        ]
        self.numeric_owner_ids: FrozenSet[str] = frozenset(
            oid for oid in forbidden_owners if oid.isdigit()
        )
        self.private_umo_literals: List[str] = sorted(
            forbidden_umos, key=len, reverse=True
        )
        self.private_session_patterns: List[Tuple[str, re.Pattern[str]]] = [
            (sid, _compile_alnum_boundary_pattern(sid))
            for sid in sorted(forbidden_sids, key=len, reverse=True)
        ]
        self.numeric_private_sessions: FrozenSet[str] = frozenset(
            sid for sid in forbidden_sids if sid.isdigit()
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
        self.scoped_retained_sids: FrozenSet[str] = frozenset(
            context.scoped_retained_session_ids()
        )
        self.retained_umo_literals: Tuple[str, ...] = (
            tuple(sorted(context.retained_private_umos, key=len, reverse=True))
            if context.private_chat_policy == "whitelist_only"
            else ()
        )
        self.custom_denylist_lower: List[Tuple[str, str]] = [
            (term, term.lower()) for term in context.custom_denylist
        ]
        # Precompute alignment-invariant Base64 needles for harvested secrets & forbidden UMOs.
        b64_sec: List[Tuple[str, str]] = []
        for sec in self.harvested_secrets:
            if len(sec) >= 8:
                for needle in _invariant_b64_needles(sec):
                    b64_sec.append((sec, needle))
        self.b64_secret_needles: Tuple[Tuple[str, str], ...] = tuple(b64_sec)

        b64_umos: List[Tuple[str, str]] = []
        for umo in self.private_umo_literals:
            if len(umo) >= 8:
                for needle in _invariant_b64_needles(umo):
                    b64_umos.append((umo, needle))
        self.b64_private_umo_needles: Tuple[Tuple[str, str], ...] = tuple(b64_umos)

        self.raw_sqlite_needles: List[Tuple[str, str, bytes, bytes, bytes, Optional[bytes]]] = (
            self._build_raw_needles(
                context,
                forbidden_owners=forbidden_owners,
                forbidden_umos=forbidden_umos,
                forbidden_sids=forbidden_sids,
            )
        )
        self.has_raw_ci_needles: bool = any(
            ci is not None for _cat, _orig, _u8, _u16le, _u16be, ci in self.raw_sqlite_needles
        )
        # Precompute exact UTF-8 byte spans + SQLite serial-type varints of retained private UMOs
        # for raw SQLite page checks (verifies trailing boundary or exact SQLite cell record).
        self.retained_raw_marker_spans: Dict[bytes, List[Tuple[bytes, int, Tuple[bytes, ...]]]] = {
            b"FriendMessage": [],
            b"OtherMessage": [],
        }
        wc_bytes_map: Dict[bytes, Set[bytes]] = {}
        if context.private_chat_policy == "whitelist_only":
            for umo in context.retained_private_umos:
                u8 = umo.encode("utf-8")
                st_u8 = _encode_sqlite_varint(2 * len(u8) + 13)
                for marker in (b"FriendMessage", b"OtherMessage"):
                    off = u8.find(marker)
                    if off != -1:
                        self.retained_raw_marker_spans[marker].append((u8, off, (st_u8,)))
                wc_pos = umo.lower().find("webchat!")
                if wc_pos != -1:
                    wb = umo[wc_pos:].lower().encode("utf-8")
                    st_wb = _encode_sqlite_varint(2 * len(wb) + 13)
                    wc_bytes_map.setdefault(wb, set()).update((st_wb, st_u8))
            for sid in context.retained_private_session_ids:
                if sid.lower().startswith("webchat!"):
                    wb = sid.lower().encode("utf-8")
                    wc_bytes_map.setdefault(wb, set()).add(
                        _encode_sqlite_varint(2 * len(wb) + 13)
                    )
        self.retained_raw_webchat_spans: List[Tuple[bytes, Tuple[bytes, ...]]] = sorted(
            ((wb, tuple(sorted(sts))) for wb, sts in wc_bytes_map.items()),
            key=lambda pair: len(pair[0]),
            reverse=True,
        )

    @staticmethod
    def _build_raw_needles(
        context: AuditContext,
        *,
        forbidden_owners: Set[str],
        forbidden_umos: Set[str],
        forbidden_sids: Set[str],
    ) -> List[Tuple[str, str, bytes, bytes, bytes, Optional[bytes]]]:
        needles: List[Tuple[str, str, bytes, bytes, bytes, Optional[bytes]]] = []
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
                        item.encode("utf-16be"),
                        u8.lower() if case_insensitive else None,
                    )
                )

        _add("owner_id", forbidden_owners, min_len=4)
        _add("private_umo", forbidden_umos, min_len=4)
        _add("private_session_id", forbidden_sids, min_len=4)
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
                    context=context,
                )

            try:
                zf_ctx = zipfile.ZipFile(resolved_zip, "r")
            except (zipfile.BadZipFile, OSError) as exc:
                return self._fail_closed_unopenable(
                    error=f"Invalid or unreadable ZIP archive: {exc}",
                    archive_sha256=archive_sha256,
                    created_at=created_at,
                    encrypted=encrypted,
                    context=context,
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
        context: Optional[AuditContext] = None,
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
            private_chat_policy=(
                context.private_chat_policy if context is not None else "strip_all"
            ),
            retained_private_chat_count=(
                context.effective_retained_private_count() if context is not None else 0
            ),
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
        cmd_config_bytes: Optional[bytes] = None
        abconf_bytes_map: Dict[str, bytes] = {}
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

            # SINGLE streaming zf.open() pass: compute SHA-256 while extracting SQLite /
            # capturing special JSONs / streaming text or binary security scans (zero double read!).
            hasher = hashlib.sha256()
            is_sqlite = False
            sqlite_out_path: Optional[Path] = None
            sqlite_fh = None
            is_special_json = norm_path in (
                "manifest.json",
                "databases/main_db.json",
                "config/cmd_config.json",
            ) or _is_abconf_member(norm_path)
            special_full_bytes: Optional[bytes] = None
            is_code = _is_code_member(norm_path)
            in_plugins_dir = _is_under_plugins_dir(norm_path)
            suffix_lower = Path(norm_path).suffix.lower()

            try:
                with zf.open(info, "r") as zfh:
                    first_chunk = zfh.read(STREAM_CHUNK_BYTES)
                    hasher.update(first_chunk)
                    head_bytes = first_chunk[:8192]

                    if head_bytes[: len(SQLITE_MAGIC)] == SQLITE_MAGIC:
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
                    elif is_special_json:
                        chunks = [first_chunk]
                        while True:
                            chunk = zfh.read(STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            hasher.update(chunk)
                            chunks.append(chunk)
                        special_full_bytes = b"".join(chunks)
                        if norm_path == "manifest.json":
                            manifest_bytes = special_full_bytes
                        elif norm_path == "databases/main_db.json":
                            main_db_bytes = special_full_bytes
                        elif norm_path == "config/cmd_config.json":
                            cmd_config_bytes = special_full_bytes
                        else:
                            abconf_bytes_map[norm_path] = special_full_bytes
                    else:
                        text_enc = _detect_text_encoding(head_bytes, norm_path)
                        if text_enc is not None:
                            decoder = codecs.getincrementaldecoder(text_enc)(errors="replace")
                            prev_tail = ""
                            first_text = decoder.decode(first_chunk, final=False)
                            if first_text.startswith("\ufeff"):
                                first_text = first_text[1:]
                            if first_text:
                                self._scan_text_window(
                                    location=norm_path,
                                    text=first_text,
                                    overlap_len=0,
                                    is_code=is_code,
                                    in_plugins_dir=in_plugins_dir,
                                    compiled=compiled,
                                    g3=g3,
                                    g4=g4,
                                    g6=g6,
                                )
                                prev_tail = (
                                    first_text[-TEXT_OVERLAP_BYTES:]
                                    if len(first_text) > TEXT_OVERLAP_BYTES
                                    else first_text
                                )
                            while True:
                                chunk = zfh.read(TEXT_CHUNK_BYTES)
                                if not chunk:
                                    break
                                hasher.update(chunk)
                                decoded_chunk = decoder.decode(chunk, final=False)
                                if not decoded_chunk:
                                    continue
                                window = prev_tail + decoded_chunk
                                self._scan_text_window(
                                    location=norm_path,
                                    text=window,
                                    overlap_len=len(prev_tail),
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
                            trailing = decoder.decode(b"", final=True)
                            if trailing:
                                window = prev_tail + trailing
                                self._scan_text_window(
                                    location=norm_path,
                                    text=window,
                                    overlap_len=len(prev_tail),
                                    is_code=is_code,
                                    in_plugins_dir=in_plugins_dir,
                                    compiled=compiled,
                                    g3=g3,
                                    g4=g4,
                                    g6=g6,
                                )
                        elif suffix_lower not in BINARY_MEDIA_EXTENSIONS:
                            # Unknown non-media binary blob containing NULs: scan raw UTF-8
                            # + UTF-16LE/BE bytes in-flight so NULs can never hide leaks (H-4)!
                            bin_seen: Set[Tuple[str, str]] = set()
                            prev_raw = b""
                            cur_raw = first_chunk
                            while True:
                                if cur_raw:
                                    self._scan_unknown_binary_window(
                                        location=norm_path,
                                        window=prev_raw + cur_raw,
                                        compiled=compiled,
                                        seen_hits=bin_seen,
                                        g3=g3,
                                        g4=g4,
                                        g6=g6,
                                    )
                                    prev_raw = (
                                        cur_raw[-RAW_SQLITE_OVERLAP_BYTES:]
                                        if len(cur_raw) > RAW_SQLITE_OVERLAP_BYTES
                                        else cur_raw
                                    )
                                nxt = zfh.read(STREAM_CHUNK_BYTES)
                                if not nxt:
                                    break
                                hasher.update(nxt)
                                cur_raw = nxt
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

            # Scan already-buffered special JSON files directly in memory (zero ZIP reopen!).
            if special_full_bytes is not None:
                if (
                    norm_path == "databases/main_db.json"
                    and compiled.private_chat_policy == "whitelist_only"
                    and compiled.scoped_retained_sids
                ):
                    self._scan_main_db_json_scoped(
                        main_db_bytes=special_full_bytes,
                        compiled=compiled,
                        g3=g3,
                        g4=g4,
                        g6=g6,
                    )
                else:
                    spec_enc = _detect_text_encoding(special_full_bytes[:8192], norm_path)
                    if spec_enc is not None:
                        self._scan_text_bytes(
                            norm_path=norm_path,
                            raw_bytes=special_full_bytes,
                            encoding=spec_enc,
                            is_code=is_code,
                            in_plugins_dir=in_plugins_dir,
                            compiled=compiled,
                            g3=g3,
                            g4=g4,
                            g6=g6,
                        )
                    else:
                        self._scan_unknown_binary_window(
                            location=norm_path,
                            window=special_full_bytes,
                            compiled=compiled,
                            seen_hits=set(),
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

        # Gate 7: databases/main_db.json, cmd_config.json, & abconf_*.json invariants.
        self._check_main_db_invariants(
            main_db_bytes=main_db_bytes,
            cmd_config_bytes=cmd_config_bytes,
            abconf_bytes_map=abconf_bytes_map,
            context=context,
            compiled=compiled,
            collector=g7,
        )

        retained_count = context.effective_retained_private_count()
        if context.private_chat_policy == "keep_all":
            g3_ok_detail = (
                f"Private chats intentionally retained by user policy "
                f"(keep_all, retained={retained_count}); secrets/paths remain 100% strict."
            )
        elif context.private_chat_policy == "whitelist_only":
            g3_ok_detail = (
                f"Only whitelisted private chat(s) retained "
                f"(whitelist_only, retained={retained_count}); "
                "zero stray owner/private identities found."
            )
        else:
            g3_ok_detail = "Zero owner IDs, private UMOs, or private session identities found."

        gates = [
            g1.build("Manifest schema and all member SHA-256 checksums verified."),
            g2.build("No excluded plugins, credential files, or runtime plugin DBs found."),
            g3.build(g3_ok_detail),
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
            private_chat_policy=context.private_chat_policy,
            retained_private_chat_count=retained_count,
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
    # Gates 3, 4, 6: Streaming Text / JSON / Config / Binary Scanning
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
        encoding: str = "utf-8",
    ) -> None:
        is_code = _is_code_member(norm_path)
        in_plugins_dir = _is_under_plugins_dir(norm_path)
        decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
        prev_tail = ""
        first = True

        with zf.open(info, "r") as zfh:
            while True:
                raw_chunk = zfh.read(TEXT_CHUNK_BYTES)
                if not raw_chunk:
                    break
                text_chunk = decoder.decode(raw_chunk, final=False)
                if first:
                    first = False
                    if text_chunk.startswith("\ufeff"):
                        text_chunk = text_chunk[1:]
                if not text_chunk:
                    continue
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
            trailing = decoder.decode(b"", final=True)
            if trailing:
                window = prev_tail + trailing
                self._scan_text_window(
                    location=norm_path,
                    text=window,
                    overlap_len=len(prev_tail),
                    is_code=is_code,
                    in_plugins_dir=in_plugins_dir,
                    compiled=compiled,
                    g3=g3,
                    g4=g4,
                    g6=g6,
                )

    def _scan_text_bytes(
        self,
        *,
        norm_path: str,
        raw_bytes: bytes,
        encoding: str,
        is_code: bool,
        in_plugins_dir: bool,
        compiled: _CompiledPatterns,
        g3: _GateCollector,
        g4: _GateCollector,
        g6: _GateCollector,
    ) -> None:
        if not raw_bytes:
            return
        decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
        prev_tail = ""
        offset = 0
        total = len(raw_bytes)
        first = True
        while offset < total:
            chunk = raw_bytes[offset : offset + TEXT_CHUNK_BYTES]
            offset += len(chunk)
            text_chunk = decoder.decode(chunk, final=(offset >= total))
            if first:
                first = False
                if text_chunk.startswith("\ufeff"):
                    text_chunk = text_chunk[1:]
            if not text_chunk:
                continue
            window = prev_tail + text_chunk
            self._scan_text_window(
                location=norm_path,
                text=window,
                overlap_len=len(prev_tail),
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

    def _scan_main_db_json_scoped(
        self,
        *,
        main_db_bytes: bytes,
        compiled: _CompiledPatterns,
        g3: _GateCollector,
        g4: _GateCollector,
        g6: _GateCollector,
    ) -> None:
        """Scan ``databases/main_db.json`` row-by-row with strict platform/UMO scoping (H-6)."""
        try:
            parsed = json.loads(main_db_bytes.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._scan_text_bytes(
                norm_path="databases/main_db.json",
                raw_bytes=main_db_bytes,
                encoding="utf-8",
                is_code=False,
                in_plugins_dir=False,
                compiled=compiled,
                g3=g3,
                g4=g4,
                g6=g6,
            )
            return

        if not isinstance(parsed, Mapping):
            self._scan_text_bytes(
                norm_path="databases/main_db.json",
                raw_bytes=main_db_bytes,
                encoding="utf-8",
                is_code=False,
                in_plugins_dir=False,
                compiled=compiled,
                g3=g3,
                g4=g4,
                g6=g6,
            )
            return

        tables: Mapping[str, Any] = (
            parsed["tables"] if isinstance(parsed.get("tables"), Mapping) else parsed
        )
        context = compiled.context

        # Map conversations_v3 id / conversation_id -> retained bare IDs for event inheritance.
        conv_allowed_by_key: Dict[str, FrozenSet[str]] = {}
        conv_rows = tables.get("conversations_v3")
        if isinstance(conv_rows, list):
            for row in conv_rows:
                if not isinstance(row, Mapping):
                    continue
                umo_val = str(row.get("umo") or row.get("unified_msg_origin") or "").strip()
                allowed = frozenset(context.retained_bare_ids_for_umo(umo_val))
                if not allowed:
                    continue
                for k_field in ("id", "cid", "conversation_id"):
                    kv = row.get(k_field)
                    if kv is not None and str(kv).strip():
                        conv_allowed_by_key[str(kv).strip()] = allowed

        for tbl_name, rows in tables.items():
            if not isinstance(rows, list):
                row_txt = json.dumps(rows, ensure_ascii=False)
                self._scan_text_window(
                    location=f"databases/main_db.json::{tbl_name}",
                    text=row_txt,
                    overlap_len=0,
                    is_code=False,
                    compiled=compiled,
                    g3=g3,
                    g4=g4,
                    g6=g6,
                )
                continue

            for idx, row in enumerate(rows):
                row_allowed: Set[str] = set()
                if isinstance(row, Mapping):
                    if tbl_name == "conversation_events":
                        for ref_k in ("conversation_ref", "conversation_id", "cid"):
                            rv = row.get(ref_k)
                            if rv is not None:
                                inherited = conv_allowed_by_key.get(str(rv).strip())
                                if inherited:
                                    row_allowed.update(inherited)
                                    break
                    raw_plat = str(row.get("platform_id") or row.get("platform") or "").strip()
                    if raw_plat:
                        row_allowed.update(context.retained_bare_ids_for_platform(raw_plat))
                    for u_key in (
                        "umo",
                        "unified_msg_origin",
                        "target_umo",
                        "scope_id",
                        "user_id",
                        "session_id",
                    ):
                        u_val = row.get(u_key)
                        if isinstance(u_val, str) and u_val.strip():
                            row_allowed.update(context.retained_bare_ids_for_umo(u_val))
                    payload_val = row.get("payload")
                    if isinstance(payload_val, Mapping):
                        for p_key in (
                            "umo",
                            "target_umo",
                            "unified_msg_origin",
                            "session",
                            "session_id",
                        ):
                            pv = payload_val.get(p_key)
                            if isinstance(pv, str) and pv.strip():
                                row_allowed.update(context.retained_bare_ids_for_umo(pv))

                row_txt = json.dumps(row, ensure_ascii=False)
                self._scan_text_window(
                    location=f"databases/main_db.json::{tbl_name}[{idx}]",
                    text=row_txt,
                    overlap_len=0,
                    is_code=False,
                    compiled=compiled,
                    g3=g3,
                    g4=g4,
                    g6=g6,
                    row_allowed_sids=frozenset(row_allowed),
                )

    def _scan_unknown_binary_window(
        self,
        *,
        location: str,
        window: bytes,
        compiled: _CompiledPatterns,
        seen_hits: Set[Tuple[str, str]],
        g3: _GateCollector,
        g4: _GateCollector,
        g6: _GateCollector,
    ) -> None:
        """Scan an unknown non-media binary blob for UTF-8 + UTF-16LE/BE leaks (H-4)."""
        if not window:
            return
        window_lower: Optional[bytes] = None

        def _emit(gate: _GateCollector, tag: str, raw_val: str) -> None:
            key = (tag, raw_val)
            if key in seen_hits:
                return
            seen_hits.add(key)
            gate.add(f"{location} [binary_{tag}]: {mask_sensitive(raw_val)}")

        for category, orig, u8, u16le, u16be, ci in compiled.raw_sqlite_needles:
            key = (category, orig)
            if key in seen_hits:
                continue
            found = u8 in window or u16le in window or u16be in window
            if not found and ci is not None:
                if window_lower is None:
                    window_lower = window.lower()
                found = ci in window_lower
            if not found:
                continue
            if category in ("owner_id", "private_umo", "private_session_id"):
                _emit(g3, category, orig)
            elif category in ("harvested_secret", "relay_host"):
                _emit(g4, category, orig)
            else:
                _emit(g6, category, orig)

        # Universal secret token triggers across UTF-8, UTF-16LE, and UTF-16BE.
        for enc_name, triggers in (
            ("utf-8", _RAW_SECRET_BYTE_TRIGGERS),
            ("utf-16le", _RAW_SECRET_BYTE_TRIGGERS_U16LE),
            ("utf-16be", _RAW_SECRET_BYTE_TRIGGERS_U16BE),
        ):
            step = 1 if enc_name == "utf-8" else 2
            for trig, rule_ids in triggers:
                pos = window.find(trig)
                while pos != -1:
                    start = pos - 64 if pos >= 64 else (pos & 1 if step == 2 else 0)
                    snippet = _ascii_clean_binary_snippet(window[start : pos + 512], enc_name)
                    for rid in rule_ids:
                        pat = _UNIVERSAL_SECRET_BY_ID[rid]
                        for m in pat.finditer(snippet):
                            _emit(g4, rid, m.group(0))
                    pos = window.find(trig, pos + len(trig))

        # Private UMO markers across UTF-8, UTF-16LE, and UTF-16BE.
        if compiled.private_chat_policy != "keep_all":
            for enc_name, markers, is_wc in (
                ("utf-8", (b"FriendMessage", b"OtherMessage"), False),
                ("utf-16le", _RAW_UMO_MARKERS_U16LE, False),
                ("utf-16be", _RAW_UMO_MARKERS_U16BE, False),
                ("utf-8", _RAW_WEBCHAT_MARKERS, True),
                ("utf-16le", _RAW_WEBCHAT_MARKERS_U16LE, True),
                ("utf-16be", _RAW_WEBCHAT_MARKERS_U16BE, True),
            ):
                step = 1 if enc_name == "utf-8" else 2
                umo_re = _PRIVATE_WEBCHAT_UMO_RE if is_wc else _PRIVATE_UMO_INLINE_RE
                tag = "private_umo_webchat" if is_wc else "private_umo_friend"
                for marker in markers:
                    pos = window.find(marker)
                    while pos != -1:
                        start = pos - 80 if pos >= 80 else (pos & 1 if step == 2 else 0)
                        end = pos + 384
                        raw_slice = window[start:end]
                        if step == 2:
                            raw_slice = raw_slice[: len(raw_slice) & ~1]
                        snippet = raw_slice.decode(enc_name, errors="ignore")
                        for m in umo_re.finditer(snippet):
                            matched_umo = m.group(0)
                            if (
                                compiled.private_chat_policy == "whitelist_only"
                                and compiled.context.is_retained_private_value(
                                    matched_umo,
                                    platform_id="webchat" if is_wc else "",
                                )
                            ):
                                continue
                            _emit(g3, tag, matched_umo)
                        pos = window.find(marker, pos + len(marker))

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
        row_allowed_sids: FrozenSet[str] = frozenset(),
    ) -> None:
        if not text:
            return
        text_lower = text.lower()

        def _after_overlap(match_end: int) -> bool:
            return match_end > overlap_len

        retained_umo_spans_cache: Optional[List[Tuple[int, int]]] = None

        def _is_inside_retained_umo(span_start: int, span_end: int) -> bool:
            nonlocal retained_umo_spans_cache
            if not compiled.retained_umo_literals:
                return False
            if retained_umo_spans_cache is None:
                spans: List[Tuple[int, int]] = []
                for r_umo in compiled.retained_umo_literals:
                    if r_umo not in text:
                        continue
                    r_len = len(r_umo)
                    p = text.find(r_umo)
                    while p != -1:
                        spans.append((p, p + r_len))
                        p = text.find(r_umo, p + r_len)
                retained_umo_spans_cache = spans
            return any(rs <= span_start and span_end <= re_ for rs, re_ in retained_umo_spans_cache)

        # --- Gate 3: Owner IDs, Private UMOs, Private Session IDs ---
        policy = compiled.private_chat_policy
        for oid, pattern in compiled.owner_patterns:
            if oid in row_allowed_sids or oid not in text:
                continue
            is_scoped = oid in compiled.scoped_retained_sids
            for match in pattern.finditer(text):
                if not _after_overlap(match.end()):
                    continue
                if is_scoped and _is_inside_retained_umo(match.start(), match.end()):
                    continue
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

        # Base64-encoded forbidden private UMOs (M-6).
        for orig_umo, b64_needle in compiled.b64_private_umo_needles:
            if b64_needle not in text:
                continue
            pos = text.find(b64_needle)
            if pos != -1 and _after_overlap(pos + len(b64_needle)):
                g3.add(f"{location} [b64_private_umo]: {mask_sensitive(orig_umo)}")

        # For code/doc files under directories/plugins/, real private UMO / owner / private-session
        # leaks are caught by compiled.owner_patterns, compiled.private_umo_literals, and
        # compiled.private_session_patterns; skip generic UMO regexes on synthetic example strings
        # like "qq:FriendMessage:u1" in plugin source/README/docs.
        skip_generic_umo = (
            policy == "keep_all"
            or (
                in_plugins_dir
                and (is_code or Path(location).suffix.lower() in PLUGIN_DOC_EXTENSIONS)
            )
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
                if policy == "strip_all":
                    umo_rules = STRICT_PRIVATE_UMO_PATTERNS if is_code else (
                        STRICT_PRIVATE_UMO_PATTERNS + DATA_PRIVATE_UMO_PATTERNS
                    )
                else:
                    # whitelist_only: inspect every concrete inline UMO & reject any non-retained
                    # private/WebChat UMO; also reject webchat platform JSON if 0 webchat retained.
                    extra_wl_rules: List[Tuple[str, re.Pattern[str]]] = []
                    if not is_code:
                        for rid, pat in DATA_PRIVATE_UMO_PATTERNS:
                            if rid in ("private_umo_friend_marker", "private_umo_webchat_marker"):
                                extra_wl_rules.append((rid, pat))
                            elif (
                                rid == "private_json_webchat_platform"
                                and not compiled.context.has_retained_webchat()
                            ):
                                extra_wl_rules.append((rid, pat))
                    umo_rules = STRICT_PRIVATE_UMO_PATTERNS + tuple(extra_wl_rules)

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
                        matched_val = match.group(0)
                        if policy == "whitelist_only" and rule_id in (
                            "private_umo_friend",
                            "private_umo_webchat",
                            "private_umo_webchat_marker",
                        ):
                            if compiled.context.is_retained_private_value(matched_val):
                                continue
                        g3.add(f"{location} [{rule_id}]: {mask_sensitive(matched_val)}")

        for sid, pattern in compiled.private_session_patterns:
            if sid in row_allowed_sids or sid not in text:
                continue
            is_scoped = sid in compiled.scoped_retained_sids
            for match in pattern.finditer(text):
                if not _after_overlap(match.end()):
                    continue
                if is_scoped and _is_inside_retained_umo(match.start(), match.end()):
                    continue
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

        # Base64-encoded harvested known secrets (M-6).
        for orig_secret, b64_needle in compiled.b64_secret_needles:
            if b64_needle not in text:
                continue
            pos = text.find(b64_needle)
            if pos != -1 and _after_overlap(pos + len(b64_needle)):
                g4.add(f"{location} [b64_harvested_secret]: {mask_sensitive(orig_secret)}")

        for host, pattern in compiled.relay_host_patterns:
            if host not in text_lower:
                continue
            for match in pattern.finditer(text):
                if _after_overlap(match.end()):
                    g4.add(f"{location} [relay_host]: {mask_sensitive(match.group(0))}")

        # Fast per-rule C-speed literal pre-filter for all 18 universal secret regexes.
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

        # URL-decoded local-window scan for encoded secrets / private UMOs / owners (M-6).
        if "%" in text and _PCT_HEX_RE.search(text):
            self._scan_url_decoded_slices(
                location=location,
                text=text,
                overlap_len=overlap_len,
                skip_generic_umo=skip_generic_umo,
                require_pem_body=require_pem_body,
                compiled=compiled,
                g3=g3,
                g4=g4,
                row_allowed_sids=row_allowed_sids,
            )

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

    def _scan_url_decoded_slices(
        self,
        *,
        location: str,
        text: str,
        overlap_len: int,
        skip_generic_umo: bool,
        require_pem_body: bool,
        compiled: _CompiledPatterns,
        g3: _GateCollector,
        g4: _GateCollector,
        row_allowed_sids: FrozenSet[str] = frozenset(),
    ) -> None:
        """Decode merged local slices around ``%XX`` escapes and scan for hidden leaks (M-6)."""
        text_len = len(text)
        windows: List[Tuple[int, int]] = []
        for m in _PCT_HEX_RE.finditer(text):
            ws = max(0, m.start() - 128)
            we = min(text_len, m.end() + 256)
            if windows and ws <= windows[-1][1]:
                if we > windows[-1][1]:
                    windows[-1] = (windows[-1][0], we)
            else:
                windows.append((ws, we))

        policy = compiled.private_chat_policy
        for ws, we in windows:
            if we <= overlap_len:
                continue
            raw_slice = text[ws:we]
            decoded = unquote(raw_slice)
            if decoded == raw_slice:
                continue
            decoded_lower = decoded.lower()

            # Gate 3: URL-encoded private UMOs & owner/session IDs.
            for umo in compiled.private_umo_literals:
                if umo in decoded and umo not in raw_slice:
                    g3.add(f"{location} [url_decoded_private_umo]: {mask_sensitive(umo)}")

            if not skip_generic_umo and (
                ":FriendMessage:" in decoded
                or ":OtherMessage:" in decoded
                or "webchat!" in decoded_lower
            ):
                for rule_id, pat in STRICT_PRIVATE_UMO_PATTERNS:
                    for m in pat.finditer(decoded):
                        mv = m.group(0)
                        if mv in raw_slice:
                            continue
                        if (
                            policy == "whitelist_only"
                            and compiled.context.is_retained_private_value(mv)
                        ):
                            continue
                        g3.add(f"{location} [url_decoded_{rule_id}]: {mask_sensitive(mv)}")

            for oid, pat in compiled.owner_patterns:
                if oid in row_allowed_sids or oid not in decoded or oid in raw_slice:
                    continue
                for m in pat.finditer(decoded):
                    g3.add(
                        f"{location} [url_decoded_owner_id]: {mask_sensitive(m.group(0))}"
                    )

            for sid, pat in compiled.private_session_patterns:
                if sid in row_allowed_sids or sid not in decoded or sid in raw_slice:
                    continue
                for m in pat.finditer(decoded):
                    g3.add(
                        f"{location} [url_decoded_private_session]: "
                        f"{mask_sensitive(m.group(0))}"
                    )

            # Gate 4: URL-encoded harvested secrets, relay hosts, and universal tokens.
            for secret in compiled.harvested_secrets:
                if secret in decoded and secret not in raw_slice:
                    g4.add(
                        f"{location} [url_decoded_harvested_secret]: {mask_sensitive(secret)}"
                    )

            for host, pat in compiled.relay_host_patterns:
                if host not in decoded_lower or host in raw_slice.lower():
                    continue
                for m in pat.finditer(decoded):
                    g4.add(
                        f"{location} [url_decoded_relay_host]: {mask_sensitive(m.group(0))}"
                    )

            for rule_id, match in _iter_universal_secret_matches(decoded, decoded_lower):
                matched_text = match.group(0)
                if matched_text in raw_slice:
                    continue
                if rule_id == "pem_private_key" and require_pem_body:
                    if _PEM_PRIVATE_KEY_BODY_RE.match(decoded, match.start()) is None:
                        continue
                if rule_id == "basic_auth_url" and _is_basic_auth_placeholder(matched_text):
                    continue
                g4.add(f"{location} [url_decoded_{rule_id}]: {mask_sensitive(matched_text)}")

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
        freelist_count = 0
        live_retained_bare_ids: Set[str] = set()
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

            try:
                fl_row = conn.execute("PRAGMA freelist_count").fetchone()
                if fl_row and fl_row[0]:
                    freelist_count = int(fl_row[0])
            except sqlite3.DatabaseError:
                freelist_count = 0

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
                    live_retained_bare_ids=live_retained_bare_ids,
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
            live_retained_bare_ids=frozenset(live_retained_bare_ids),
            freelist_count=freelist_count,
        )

    @staticmethod
    def _sqlite_row_allowed_sids(
        *,
        row: Sequence[Any],
        col_names: Sequence[str],
        context: AuditContext,
    ) -> FrozenSet[str]:
        """Compute bare session/owner IDs legitimately allowed on THIS SQLite row (H-6)."""
        if context.private_chat_policy != "whitelist_only":
            return frozenset()
        if not context.scoped_retained_session_ids():
            return frozenset()

        allowed: Set[str] = set()
        for idx, cname in enumerate(col_names):
            if idx >= len(row):
                break
            raw_val = row[idx]
            if raw_val is None or isinstance(raw_val, bool):
                continue
            cname_l = cname.lower()
            if cname_l in SQLITE_PLATFORM_COLUMNS:
                pval = str(raw_val).strip()
                if pval:
                    allowed.update(context.retained_bare_ids_for_platform(pval))
            elif isinstance(raw_val, str) and (
                ":FriendMessage:" in raw_val
                or ":OtherMessage:" in raw_val
                or "webchat!" in raw_val.lower()
            ):
                sval = raw_val.strip()
                allowed.update(context.retained_bare_ids_for_umo(sval))
        return frozenset(allowed)

    def _flush_sqlite_text_batch(
        self,
        *,
        norm_path: str,
        table_name: str,
        col_names: Sequence[str],
        batch_cells: Sequence[Tuple[str, str, Sequence[Any]]],
        is_fts_shadow: bool,
        compiled: _CompiledPatterns,
        g3: _GateCollector,
        g4: _GateCollector,
        g5: _GateCollector,
        g6: _GateCollector,
        live_retained_bare_ids: Set[str],
    ) -> None:
        """Scan a ~64 KiB batch of SQLite text cells once; pinpoint cell locations only on hit."""
        if not batch_cells:
            return
        if len(batch_cells) == 1:
            col_name, text_val, row_obj = batch_cells[0]
            row_allowed = self._sqlite_row_allowed_sids(
                row=row_obj, col_names=col_names, context=compiled.context
            )
            if row_allowed:
                live_retained_bare_ids.update(row_allowed)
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
                row_allowed_sids=row_allowed,
            )
            if is_fts_shadow:
                self._scan_text_for_fts_residue(
                    location=location,
                    text=text_val,
                    compiled=compiled,
                    collector=g5,
                    row_allowed_sids=row_allowed,
                )
            return

        combined = "\n".join(text for _col, text, _row in batch_cells)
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

        # Slow path (rare): pinpoint exact table.column with per-row platform/UMO scoping.
        need_text_gates = (p3.hits | p4.hits | p6.hits) > 0
        need_fts_gate = is_fts_shadow and p5.hits > 0
        row_allowed_cache: Dict[int, FrozenSet[str]] = {}
        for col_name, text_val, row_obj in batch_cells:
            rid = id(row_obj)
            row_allowed = row_allowed_cache.get(rid)
            if row_allowed is None:
                row_allowed = self._sqlite_row_allowed_sids(
                    row=row_obj, col_names=col_names, context=compiled.context
                )
                row_allowed_cache[rid] = row_allowed
                if row_allowed:
                    live_retained_bare_ids.update(row_allowed)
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
                    row_allowed_sids=row_allowed,
                )
            if need_fts_gate:
                self._scan_text_for_fts_residue(
                    location=location,
                    text=text_val,
                    compiled=compiled,
                    collector=g5,
                    row_allowed_sids=row_allowed,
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
        live_retained_bare_ids: Set[str],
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

        batch_cells: List[Tuple[str, str, Sequence[Any]]] = []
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
                            if (
                                s_val in compiled.numeric_owner_ids
                                or s_val in compiled.numeric_private_sessions
                            ):
                                row_allowed = self._sqlite_row_allowed_sids(
                                    row=row, col_names=col_names, context=compiled.context
                                )
                                if s_val in row_allowed:
                                    live_retained_bare_ids.add(s_val)
                                    continue
                                col_name = (
                                    col_names[col_idx]
                                    if col_idx < len(col_names)
                                    else f"col{col_idx}"
                                )
                                loc = f"{norm_path}::{table_name}.{col_name}"
                                if s_val in compiled.numeric_owner_ids:
                                    g3.add(f"{loc} [owner_id]: {mask_sensitive(s_val)}")
                                    if is_fts_shadow:
                                        g5.add(
                                            f"{loc} [fts_owner_residue]: {mask_sensitive(s_val)}"
                                        )
                                if s_val in compiled.numeric_private_sessions:
                                    g3.add(f"{loc} [private_session_id]: {mask_sensitive(s_val)}")
                                    if is_fts_shadow:
                                        g5.add(
                                            f"{loc} [fts_private_session]: {mask_sensitive(s_val)}"
                                        )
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
                                live_retained_bare_ids=frozenset(live_retained_bare_ids),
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

                    if compiled.scoped_retained_sids:
                        if col_idx < len(col_names) and col_is_platform[col_idx]:
                            plat_allowed = compiled.context.retained_bare_ids_for_platform(
                                text_val
                            )
                            if plat_allowed:
                                row_joined = " ".join(str(c) for c in row if c is not None)
                                for sid in plat_allowed:
                                    if sid in row_joined:
                                        live_retained_bare_ids.add(sid)
                        elif compiled.retained_umo_literals and (
                            ":FriendMessage:" in text_val
                            or ":OtherMessage:" in text_val
                            or "webchat!" in text_val.lower()
                        ):
                            for r_umo in compiled.retained_umo_literals:
                                if r_umo in text_val:
                                    live_retained_bare_ids.update(
                                        compiled.context.retained_bare_ids_for_umo(r_umo)
                                    )

                    if col_idx < len(col_names) and compiled.private_chat_policy != "keep_all":
                        if col_is_private_type[col_idx]:
                            if text_val.strip().lower() in SQLITE_PRIVATE_TYPE_VALUES:
                                if (
                                    compiled.private_chat_policy == "strip_all"
                                    or not self._sqlite_row_has_retained_private_identity(
                                        row=row,
                                        col_names=col_names,
                                        context=compiled.context,
                                    )
                                ):
                                    g3.add(
                                        f"{norm_path}::{table_name}.{col_name} "
                                        f"[sqlite_private_chat_record]: {mask_sensitive(text_val)}"
                                    )
                        elif col_is_platform[col_idx]:
                            if text_val.strip().lower() == "webchat":
                                if (
                                    compiled.private_chat_policy == "strip_all"
                                    or not compiled.context.has_retained_webchat()
                                    or not self._sqlite_row_has_retained_private_identity(
                                        row=row,
                                        col_names=col_names,
                                        context=compiled.context,
                                    )
                                ):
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
                                col_names=col_names,
                                batch_cells=batch_cells,
                                is_fts_shadow=is_fts_shadow,
                                compiled=compiled,
                                g3=g3,
                                g4=g4,
                                g5=g5,
                                g6=g6,
                                live_retained_bare_ids=live_retained_bare_ids,
                            )
                            batch_cells.clear()
                            batch_chars = 0
                        self._flush_sqlite_text_batch(
                            norm_path=norm_path,
                            table_name=table_name,
                            col_names=col_names,
                            batch_cells=[(col_name, text_val, row)],
                            is_fts_shadow=is_fts_shadow,
                            compiled=compiled,
                            g3=g3,
                            g4=g4,
                            g5=g5,
                            g6=g6,
                            live_retained_bare_ids=live_retained_bare_ids,
                        )
                    else:
                        batch_cells.append((col_name, text_val, row))
                        batch_chars += cell_len + 1
                        if batch_chars >= SQLITE_TEXT_BATCH_CHARS:
                            self._flush_sqlite_text_batch(
                                norm_path=norm_path,
                                table_name=table_name,
                                col_names=col_names,
                                batch_cells=batch_cells,
                                is_fts_shadow=is_fts_shadow,
                                compiled=compiled,
                                g3=g3,
                                g4=g4,
                                g5=g5,
                                g6=g6,
                                live_retained_bare_ids=live_retained_bare_ids,
                            )
                            batch_cells.clear()
                            batch_chars = 0

        if batch_cells:
            self._flush_sqlite_text_batch(
                norm_path=norm_path,
                table_name=table_name,
                col_names=col_names,
                batch_cells=batch_cells,
                is_fts_shadow=is_fts_shadow,
                compiled=compiled,
                g3=g3,
                g4=g4,
                g5=g5,
                g6=g6,
                live_retained_bare_ids=live_retained_bare_ids,
            )

    @staticmethod
    def _sqlite_row_has_retained_private_identity(
        *,
        row: Sequence[Any],
        col_names: Sequence[str],
        context: AuditContext,
    ) -> bool:
        """Verify that a SQLite private/webchat row belongs to a retained private session."""
        if context.private_chat_policy == "keep_all":
            return True
        if context.private_chat_policy == "strip_all":
            return False

        row_plat = ""
        for idx, cname in enumerate(col_names):
            if idx < len(row) and cname.lower() in SQLITE_PLATFORM_COLUMNS:
                val = str(row[idx] or "").strip()
                if val:
                    row_plat = val
                    break

        id_cols = {
            "umo",
            "unified_msg_origin",
            "session_umo",
            "session_id",
            "source_key",
            "namespace_scope",
            "scope_id",
            "user_id",
            "native_scope_id",
            "native_account_id",
            "account_id",
            "subject_id",
            "owner_id",
            "sender_id",
            "actor",
            "thread_id",
            "parent_session_id",
        }
        saw_private_umo = False
        for idx, cname in enumerate(col_names):
            if idx >= len(row) or cname.lower() not in id_cols:
                continue
            raw_val = row[idx]
            if raw_val is None or isinstance(raw_val, bool):
                continue
            sval = str(raw_val).strip()
            if not sval:
                continue
            parsed = parse_umo(sval)
            if parsed is not None and is_private_umo(parsed):
                saw_private_umo = True
                if context.is_retained_private_value(parsed.canonical):
                    return True
            elif sval.startswith("webchat!"):
                saw_private_umo = True
                if context.is_retained_private_value(sval, platform_id="webchat"):
                    return True
            elif context.is_retained_private_value(sval, platform_id=row_plat):
                return True

        return False if saw_private_umo else False

    def _scan_text_for_fts_residue(
        self,
        *,
        location: str,
        text: str,
        compiled: _CompiledPatterns,
        collector: _GateCollector,
        row_allowed_sids: FrozenSet[str] = frozenset(),
    ) -> None:
        if not text:
            return
        text_lower = text.lower()
        policy = compiled.private_chat_policy

        retained_spans: Optional[List[Tuple[int, int]]] = None

        def _in_retained_umo(ms: int, me: int) -> bool:
            nonlocal retained_spans
            if not compiled.retained_umo_literals:
                return False
            if retained_spans is None:
                spans: List[Tuple[int, int]] = []
                for r_umo in compiled.retained_umo_literals:
                    if r_umo not in text:
                        continue
                    r_len = len(r_umo)
                    p = text.find(r_umo)
                    while p != -1:
                        spans.append((p, p + r_len))
                        p = text.find(r_umo, p + r_len)
                retained_spans = spans
            return any(rs <= ms and me <= re_ for rs, re_ in retained_spans)

        for oid, pattern in compiled.owner_patterns:
            if oid in row_allowed_sids or oid not in text:
                continue
            is_scoped = oid in compiled.scoped_retained_sids
            for match in pattern.finditer(text):
                if is_scoped and _in_retained_umo(match.start(), match.end()):
                    continue
                collector.add(f"{location} [fts_owner_residue]: {mask_sensitive(match.group(0))}")
        for umo in compiled.private_umo_literals:
            if umo in text:
                collector.add(f"{location} [fts_private_umo]: {mask_sensitive(umo)}")
        if policy != "keep_all" and (
            ":FriendMessage:" in text
            or ":OtherMessage:" in text
            or "webchat!" in text_lower
            or "message_type" in text_lower
            or "platform_id" in text_lower
        ):
            if policy == "strip_all":
                for rule_id, pattern in STRICT_PRIVATE_UMO_PATTERNS + DATA_PRIVATE_UMO_PATTERNS:
                    if pattern.search(text):
                        collector.add(f"{location} [fts_{rule_id}]: ****...****")
                        break
            else:
                for rule_id, pattern in STRICT_PRIVATE_UMO_PATTERNS:
                    for match in pattern.finditer(text):
                        if not compiled.context.is_retained_private_value(match.group(0)):
                            collector.add(
                                f"{location} [fts_{rule_id}]: {mask_sensitive(match.group(0))}"
                            )
                            break
        for sid, pattern in compiled.private_session_patterns:
            if sid in row_allowed_sids or sid not in text:
                continue
            is_scoped = sid in compiled.scoped_retained_sids
            for match in pattern.finditer(text):
                if is_scoped and _in_retained_umo(match.start(), match.end()):
                    continue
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
        live_retained_bare_ids: FrozenSet[str] = frozenset(),
    ) -> None:
        if not blob:
            return
        blob_lower: Optional[bytes] = None
        for (
            category,
            orig,
            needle_utf8,
            needle_utf16le,
            needle_utf16be,
            needle_ci,
        ) in compiled.raw_sqlite_needles:
            if orig in compiled.scoped_retained_sids and orig in live_retained_bare_ids:
                continue
            matched = (
                needle_utf8 in blob or needle_utf16le in blob or needle_utf16be in blob
            )
            if not matched and needle_ci is not None:
                if blob_lower is None:
                    blob_lower = blob.lower()
                matched = needle_ci in blob_lower
            if matched:
                collector.add(
                    f"{location} [fts_blob_{category}]: {mask_sensitive(orig)}"
                )

    @staticmethod
    def _is_raw_retained_span_valid(
        window: bytes,
        u_start: int,
        u_end: int,
        serial_type_candidates: Sequence[bytes],
        *,
        allow_umo_prefix: bool = False,
    ) -> bool:
        """Verify trailing boundary of a retained UMO in raw SQLite bytes.

        Prevents prefix-colliding stray DMs (e.g. ``123456789`` when ``123456`` is
        retained) from bypassing section-4 scanning while still allowing SQLite's
        zero-delimiter packed B-tree table/index records and overflowing cells.
        """
        # 1. Clean leading & trailing boundaries (delimiter, JSON escape, whitespace, NUL, EOF)
        clean_left = u_start == 0 or window[u_start - 1] not in _RAW_UMO_CONT_BYTES
        clean_right = u_end >= len(window) or window[u_end] not in _RAW_UMO_CONT_BYTES
        if clean_left and clean_right:
            return True
        # 2. Fast path: SQLite record header sits within 256B before u_start (typical table/index).
        fast_lo = max(0, u_start - 256)
        for rec_start in range(u_start - 2, fast_lo - 1, -1):
            if _matches_sqlite_record_at(
                window,
                rec_start,
                u_start,
                u_end,
                allow_umo_prefix=allow_umo_prefix,
            ):
                return True
        # 3. Extended path: large preceding column (up to 4 KiB) — locate serial-type varint first.
        #    Keep search_end = u_start (no Step 2 <-> Step 3 dead zone when st_pos >= fast_lo
        #    while rec_start < fast_lo!) and skip rec_start >= fast_lo already checked in Step 2.
        ext_lo = max(0, u_start - RAW_SQLITE_OVERLAP_BYTES)
        if ext_lo < fast_lo:
            checked_starts: Set[int] = set()
            for st_bytes in serial_type_candidates:
                search_end = u_start
                for _ in range(32):
                    st_pos = window.rfind(st_bytes, ext_lo, search_end)
                    if st_pos == -1:
                        break
                    cand_hi = min(st_pos - 1, fast_lo - 1)
                    cand_lo = max(ext_lo, st_pos - 256)
                    for rec_start in range(cand_hi, cand_lo - 1, -1):
                        if rec_start in checked_starts:
                            continue
                        checked_starts.add(rec_start)
                        if _matches_sqlite_record_at(
                            window,
                            rec_start,
                            u_start,
                            u_end,
                            allow_umo_prefix=allow_umo_prefix,
                        ):
                            return True
                    search_end = st_pos
        return False

    def _scan_raw_sqlite_bytes(
        self,
        *,
        norm_path: str,
        db_path: Path,
        compiled: _CompiledPatterns,
        collector: _GateCollector,
        live_retained_bare_ids: FrozenSet[str] = frozenset(),
        freelist_count: int = 0,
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

        def _scan_home_path_snippet(snippet: str) -> None:
            if not snippet:
                return
            for rule_id, pat in OS_HOME_PATH_PATTERNS:
                for match in pat.finditer(snippet):
                    username = match.group(1).strip().lower()
                    if (
                        username in SAFE_REDACTION_PLACEHOLDERS
                        and username not in compiled.os_usernames_lower
                    ):
                        continue
                    key = (rule_id, username)
                    if key not in seen_hits:
                        seen_hits.add(key)
                        collector.add(
                            f"{norm_path} [raw_sqlite_residue:{rule_id}]: "
                            f"{_mask_os_path_match(rule_id)}"
                        )
            if compiled.os_username_path_patterns:
                snip_lower = snippet.lower()
                for uname, uname_lower, pat in compiled.os_username_path_patterns:
                    if uname_lower in snip_lower and pat.search(snippet):
                        _record_raw_hit("os_username_path", uname)

        with db_path.open("rb") as fh:
            while True:
                chunk = fh.read(RAW_SQLITE_CHUNK_BYTES)
                if not chunk:
                    break
                window = prev_tail + chunk
                window_lower: Optional[bytes] = None
                has_nul = b"\x00" in window

                # 1. Exact C-speed byte needle scans (UTF-8, UTF-16LE, UTF-16BE, CI denylist).
                for (
                    category,
                    orig,
                    needle_utf8,
                    needle_utf16le,
                    needle_utf16be,
                    needle_ci,
                ) in compiled.raw_sqlite_needles:
                    # On live pages, a platform-scoped bare ID verified present in retained
                    # live rows of this DB is allowed (freelist pages still scanned strictly).
                    if orig in compiled.scoped_retained_sids and orig in live_retained_bare_ids:
                        continue
                    key = (category, orig)
                    if key in seen_hits:
                        continue
                    found = (
                        needle_utf8 in window
                        or (has_nul and (needle_utf16le in window or needle_utf16be in window))
                    )
                    if not found and needle_ci is not None:
                        if window_lower is None:
                            window_lower = window.lower()
                        found = needle_ci in window_lower or (
                            has_nul
                            and (
                                orig.lower().encode("utf-16le") in window_lower
                                or orig.lower().encode("utf-16be") in window_lower
                            )
                        )
                    if found:
                        seen_hits.add(key)
                        collector.add(
                            f"{norm_path} [raw_sqlite_residue:{category}]: "
                            f"{mask_sensitive(orig)}"
                        )

                # 2. Fast C-speed byte-prefix scans for universal secrets (UTF-8 + UTF-16LE/BE).
                for trigger_bytes, rule_ids in _RAW_SECRET_BYTE_TRIGGERS:
                    pos = window.find(trigger_bytes)
                    while pos != -1:
                        snippet = _ascii_clean_binary_snippet(
                            window[max(0, pos - 64) : pos + 384], "utf-8"
                        )
                        for rule_id in rule_ids:
                            pat = _UNIVERSAL_SECRET_BY_ID[rule_id]
                            for match in pat.finditer(snippet):
                                _record_raw_hit(rule_id, match.group(0))
                        pos = window.find(trigger_bytes, pos + len(trigger_bytes))

                if has_nul:
                    for enc_name, trig_table in (
                        ("utf-16le", _RAW_SECRET_BYTE_TRIGGERS_U16LE),
                        ("utf-16be", _RAW_SECRET_BYTE_TRIGGERS_U16BE),
                    ):
                        for trigger_bytes, rule_ids in trig_table:
                            pos = window.find(trigger_bytes)
                            while pos != -1:
                                start = pos - 64 if pos >= 64 else (pos & 1)
                                snippet = _ascii_clean_binary_snippet(
                                    window[start : pos + 512], enc_name
                                )
                                for rule_id in rule_ids:
                                    pat = _UNIVERSAL_SECRET_BY_ID[rule_id]
                                    for match in pat.finditer(snippet):
                                        _record_raw_hit(rule_id, match.group(0))
                                pos = window.find(trigger_bytes, pos + len(trigger_bytes))

                # 3. Local-slice scans for non-fixed-prefix tokens (UTF-8 + UTF-16LE/BE).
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
                    if has_nul:
                        for enc_name, tg_u16_re in (
                            ("utf-16le", _RAW_TG_TOKEN_U16LE_RE),
                            ("utf-16be", _RAW_TG_TOKEN_U16BE_RE),
                        ):
                            for bmatch in tg_u16_re.finditer(window):
                                start = bmatch.start()
                                raw_slice = window[max(0, start - 4) : bmatch.end() + 4]
                                snippet = raw_slice[: len(raw_slice) & ~1].decode(
                                    enc_name, errors="ignore"
                                )
                                for match in tg_pat.finditer(snippet):
                                    _record_raw_hit("telegram_bot_token", match.group(0))

                # 4. Private UMO byte scans (UTF-8 + UTF-16LE/BE).
                if compiled.private_chat_policy != "keep_all":
                    for marker in (b"FriendMessage", b"OtherMessage"):
                        retained_spans = compiled.retained_raw_marker_spans.get(marker, ())
                        pos = window.find(marker)
                        while pos != -1:
                            if compiled.private_chat_policy == "whitelist_only" and any(
                                pos >= off
                                and window[pos - off : pos - off + len(u8)] == u8
                                and self._is_raw_retained_span_valid(
                                    window,
                                    pos - off,
                                    pos - off + len(u8),
                                    st_cands,
                                )
                                for u8, off, st_cands in retained_spans
                            ):
                                pos = window.find(marker, pos + len(marker))
                                continue
                            snippet = window[max(0, pos - 80) : pos + 320].decode(
                                "utf-8", errors="ignore"
                            )
                            for match in _PRIVATE_UMO_INLINE_RE.finditer(snippet):
                                matched_umo = match.group(0)
                                if (
                                    compiled.private_chat_policy == "whitelist_only"
                                    and compiled.context.is_retained_private_value(matched_umo)
                                ):
                                    continue
                                _record_raw_hit("private_umo_friend", matched_umo)
                            pos = window.find(marker, pos + len(marker))

                    for wc_marker in _RAW_WEBCHAT_MARKERS:
                        pos = window.find(wc_marker)
                        while pos != -1:
                            if compiled.private_chat_policy == "whitelist_only" and any(
                                window[pos : pos + len(wb)].lower() == wb
                                and self._is_raw_retained_span_valid(
                                    window,
                                    pos,
                                    pos + len(wb),
                                    st_cands,
                                    allow_umo_prefix=True,
                                )
                                for wb, st_cands in compiled.retained_raw_webchat_spans
                            ):
                                pos = window.find(wc_marker, pos + len(wc_marker))
                                continue
                            snippet = window[max(0, pos - 16) : pos + 384].decode(
                                "utf-8", errors="ignore"
                            )
                            for match in _PRIVATE_WEBCHAT_UMO_RE.finditer(snippet):
                                matched_wc = match.group(0)
                                if (
                                    compiled.private_chat_policy == "whitelist_only"
                                    and compiled.context.is_retained_private_value(
                                        matched_wc, platform_id="webchat"
                                    )
                                ):
                                    continue
                                _record_raw_hit("private_umo_webchat", matched_wc)
                            pos = window.find(wc_marker, pos + len(wc_marker))

                    if has_nul:
                        for enc_name, markers, is_wc in (
                            ("utf-16le", _RAW_UMO_MARKERS_U16LE, False),
                            ("utf-16be", _RAW_UMO_MARKERS_U16BE, False),
                            ("utf-16le", _RAW_WEBCHAT_MARKERS_U16LE, True),
                            ("utf-16be", _RAW_WEBCHAT_MARKERS_U16BE, True),
                        ):
                            umo_re = (
                                _PRIVATE_WEBCHAT_UMO_RE if is_wc else _PRIVATE_UMO_INLINE_RE
                            )
                            tag = "private_umo_webchat" if is_wc else "private_umo_friend"
                            for marker in markers:
                                pos = window.find(marker)
                                while pos != -1:
                                    start = pos - 128 if pos >= 128 else (pos & 1)
                                    raw_slice = window[start : pos + 512]
                                    snippet = raw_slice[: len(raw_slice) & ~1].decode(
                                        enc_name, errors="ignore"
                                    )
                                    for match in umo_re.finditer(snippet):
                                        matched_u = match.group(0)
                                        if (
                                            compiled.private_chat_policy == "whitelist_only"
                                            and compiled.context.is_retained_private_value(
                                                matched_u,
                                                platform_id="webchat" if is_wc else "",
                                            )
                                        ):
                                            continue
                                        _record_raw_hit(tag, matched_u)
                                    pos = window.find(marker, pos + len(marker))

                # 5. OS home paths & os_usernames in raw SQLite bytes (UTF-8 + UTF-16, M-6).
                if window_lower is None:
                    window_lower = window.lower()
                for hp_trig in _RAW_HOME_PATH_UTF8_TRIGGERS:
                    pos = window_lower.find(hp_trig)
                    while pos != -1:
                        snippet = window[max(0, pos - 32) : pos + 256].decode(
                            "utf-8", errors="ignore"
                        )
                        _scan_home_path_snippet(snippet)
                        pos = window_lower.find(hp_trig, pos + len(hp_trig))

                if has_nul:
                    for enc_name, hp_trigs in (
                        ("utf-16le", _RAW_HOME_PATH_U16LE_TRIGGERS),
                        ("utf-16be", _RAW_HOME_PATH_U16BE_TRIGGERS),
                    ):
                        for hp_trig in hp_trigs:
                            pos = window_lower.find(hp_trig)
                            while pos != -1:
                                start = pos - 32 if pos >= 32 else (pos & 1)
                                raw_slice = window[start : pos + 384]
                                snippet = raw_slice[: len(raw_slice) & ~1].decode(
                                    enc_name, errors="ignore"
                                )
                                _scan_home_path_snippet(snippet)
                                pos = window_lower.find(hp_trig, pos + len(hp_trig))

                prev_tail = (
                    chunk[-RAW_SQLITE_OVERLAP_BYTES:]
                    if len(chunk) > RAW_SQLITE_OVERLAP_BYTES
                    else chunk
                )

        # 6. Strict freelist-page scan for platform-scoped bare IDs when DB was not vacuumed!
        if freelist_count > 0 and compiled.scoped_retained_sids and live_retained_bare_ids:
            scoped_needles = [
                n
                for n in compiled.raw_sqlite_needles
                if n[1] in compiled.scoped_retained_sids and n[1] in live_retained_bare_ids
            ]
            if scoped_needles:
                for page in _iter_sqlite_freelist_pages(db_path):
                    page_has_nul = b"\x00" in page
                    for category, orig, u8, u16le, u16be, _ci in scoped_needles:
                        key = (category, orig)
                        if key in seen_hits:
                            continue
                        if u8 in page or (page_has_nul and (u16le in page or u16be in page)):
                            seen_hits.add(key)
                            collector.add(
                                f"{norm_path} [raw_sqlite_freelist:{category}]: "
                                f"{mask_sensitive(orig)}"
                            )

    # ------------------------------------------------------------------
    # Gate 7: databases/main_db.json, cmd_config.json & abconf_*.json Invariants
    # ------------------------------------------------------------------
    @staticmethod
    def _check_config_admins_invariant(
        member_path: str,
        raw_bytes: bytes,
        collector: _GateCollector,
    ) -> None:
        """Enforce non-negotiable ``admins_id == ['astrbot']`` on core & profile configs (H-5)."""
        try:
            cfg_obj = json.loads(raw_bytes.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            collector.add(f"{member_path} is not valid UTF-8 JSON: {exc}")
            return
        if not isinstance(cfg_obj, Mapping):
            collector.add(f"{member_path} top-level value must be a JSON object")
            return
        if "admins_id" not in cfg_obj:
            return
        admins_val = cfg_obj.get("admins_id")
        if not isinstance(admins_val, list):
            collector.add(f"{member_path} admins_id must be a list")
            return
        bad_admins = [
            str(x).strip()
            for x in admins_val
            if str(x).strip() and str(x).strip().lower() != "astrbot"
        ]
        if bad_admins:
            collector.add(
                f"{member_path} admins_id must be reset to ['astrbot'] "
                f"(found {len(bad_admins)} non-placeholder admin ID(s))",
                count=len(bad_admins),
            )

    def _check_main_db_invariants(
        self,
        *,
        main_db_bytes: Optional[bytes],
        cmd_config_bytes: Optional[bytes],
        abconf_bytes_map: Optional[Mapping[str, bytes]] = None,
        context: AuditContext,
        compiled: _CompiledPatterns,
        collector: _GateCollector,
    ) -> None:
        # 0. Non-negotiable: config/cmd_config.json AND every directories/config/abconf_*.json
        #    must NEVER contain real admin/owner IDs in ANY private_chat_policy mode (H-5).
        if cmd_config_bytes is not None:
            self._check_config_admins_invariant(
                "config/cmd_config.json", cmd_config_bytes, collector
            )
        if abconf_bytes_map:
            for ab_path, ab_bytes in sorted(abconf_bytes_map.items()):
                self._check_config_admins_invariant(ab_path, ab_bytes, collector)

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
        policy = context.private_chat_policy

        # 1a. Security tables MUST ALWAYS be empty in all 3 modes.
        for tbl_name in SECURITY_MUST_BE_CLEAN_MAIN_DB_TABLES:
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

        # 1b. WebChat / ChatUI private tables (policy-dependent).
        if policy == "strip_all" or (
            policy == "whitelist_only" and not context.has_retained_webchat()
        ):
            for tbl_name in PRIVATE_MAIN_DB_TABLES:
                if tbl_name not in tables:
                    continue
                rows = tables[tbl_name]
                if not isinstance(rows, list):
                    collector.add(f"main_db.json table '{tbl_name}' must be a list")
                elif len(rows) > 0:
                    collector.add(
                        f"main_db.json table '{tbl_name}' must be empty "
                        f"(found {len(rows)} row(s))",
                        count=len(rows),
                    )
        else:
            # Verify retained WebChat/ChatUI rows strictly belong to retained_webchat_cids
            # (in whitelist_only) and have workspace_path scrubbed in ALL modes.
            allowed_project_ids: Optional[Set[str]] = None
            if "session_project_relations" in tables:
                rel_rows = tables["session_project_relations"]
                if not isinstance(rel_rows, list):
                    collector.add("main_db.json table 'session_project_relations' must be a list")
                else:
                    allowed_project_ids = set()
                    for idx, row in enumerate(rel_rows):
                        if not isinstance(row, Mapping):
                            continue
                        sid = str(row.get("session_id") or "").strip()
                        pid = str(row.get("project_id") or "").strip()
                        if policy == "whitelist_only" and not context.is_retained_private_value(
                            sid, platform_id="webchat"
                        ):
                            collector.add(
                                f"session_project_relations[{idx}] contains non-whitelisted "
                                f"session_id: {mask_sensitive(sid)}"
                            )
                        elif pid:
                            allowed_project_ids.add(pid)

            if "webchat_threads" in tables:
                thr_rows = tables["webchat_threads"]
                if not isinstance(thr_rows, list):
                    collector.add("main_db.json table 'webchat_threads' must be a list")
                elif policy == "whitelist_only":
                    for idx, row in enumerate(thr_rows):
                        if not isinstance(row, Mapping):
                            continue
                        thr_id = str(row.get("thread_id") or "").strip()
                        parent_sid = str(row.get("parent_session_id") or "").strip()
                        if not (
                            context.is_retained_private_value(thr_id, platform_id="webchat")
                            or context.is_retained_private_value(
                                parent_sid, platform_id="webchat"
                            )
                        ):
                            collector.add(
                                f"webchat_threads[{idx}] contains non-whitelisted WebChat thread: "
                                f"{mask_sensitive(parent_sid or thr_id)}"
                            )

            if "chatui_projects" in tables:
                proj_rows = tables["chatui_projects"]
                if not isinstance(proj_rows, list):
                    collector.add("main_db.json table 'chatui_projects' must be a list")
                else:
                    for idx, row in enumerate(proj_rows):
                        if not isinstance(row, Mapping):
                            continue
                        wpath = str(row.get("workspace_path") or "").strip()
                        if wpath:
                            collector.add(
                                f"chatui_projects[{idx}].workspace_path must be scrubbed "
                                f"(found non-empty path: {mask_sensitive(wpath)})"
                            )
                        if (
                            policy == "whitelist_only"
                            and allowed_project_ids is not None
                        ):
                            proj_id = str(row.get("project_id") or "").strip()
                            if proj_id and proj_id not in allowed_project_ids:
                                collector.add(
                                    f"chatui_projects[{idx}] project_id not linked to a "
                                    f"whitelisted WebChat session: {mask_sensitive(proj_id)}"
                                )

        # 2. conversations_v3: validate structure + policy-aware privacy.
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
                    if policy != "keep_all":
                        self._check_main_db_row_privacy(
                            table_name="conversations_v3",
                            row_idx=idx,
                            row=row,
                            context=context,
                            compiled=compiled,
                            collector=collector,
                        )

        # 3. platform_message_history: policy-aware privacy check.
        if "platform_message_history" in tables:
            hist_rows = tables["platform_message_history"]
            if not isinstance(hist_rows, list):
                collector.add("main_db.json table 'platform_message_history' must be a list")
            else:
                for idx, row in enumerate(hist_rows):
                    if not isinstance(row, Mapping):
                        collector.add(f"platform_message_history[{idx}] is not a JSON object")
                        continue
                    if policy != "keep_all":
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
            if policy == "keep_all":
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

        if (
            policy != "keep_all"
            and "preferences" in tables
            and isinstance(tables["preferences"], list)
        ):
            for idx, row in enumerate(tables["preferences"]):
                if not isinstance(row, Mapping):
                    continue
                scope = str(row.get("scope") or "").strip().lower()
                scope_id = str(row.get("scope_id") or "")
                if scope in ("umo", "umop") and self._is_forbidden_private_identity_string(
                    scope_id, context
                ):
                    collector.add(
                        f"preferences[{idx}] contains forbidden private {scope} scope_id: "
                        f"{mask_sensitive(scope_id)}"
                    )

        # 5. conversation_events payload & parent/head chain invariants (ALWAYS 100% strict!).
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

    def _is_forbidden_private_identity_string(
        self,
        value: str,
        context: AuditContext,
        *,
        platform_id: str = "",
    ) -> bool:
        if not self._is_private_identity_string(value, context):
            return False
        if context.private_chat_policy == "strip_all":
            return True
        if context.private_chat_policy == "keep_all":
            return False
        return not context.is_retained_private_value(value, platform_id=platform_id)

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
        raw_plat = str(row.get("platform_id") or "").strip()
        effective_plat = raw_plat
        if not effective_plat:
            for u_field in ("umo", "unified_msg_origin", "target_umo"):
                u_raw = row.get(u_field)
                if isinstance(u_raw, str) and u_raw.strip():
                    parsed_row_u = parse_umo(u_raw)
                    if parsed_row_u is not None:
                        effective_plat = parsed_row_u.platform_id
                        break
        platform_id = raw_plat.lower()
        if platform_id == "webchat":
            if context.private_chat_policy == "strip_all" or not context.has_retained_webchat():
                collector.add(f"{table_name}[{row_idx}] contains webchat platform_id")
            elif context.private_chat_policy == "whitelist_only":
                wc_val = str(
                    row.get("session_id")
                    or row.get("user_id")
                    or row.get("umo")
                    or row.get("unified_msg_origin")
                    or ""
                ).strip()
                if not wc_val or not context.is_retained_private_value(
                    wc_val, platform_id="webchat"
                ):
                    collector.add(
                        f"{table_name}[{row_idx}] contains non-whitelisted webchat row"
                    )

        if (
            table_name == "platform_sessions"
            and int(row.get("is_group") or 0) == 0
            and context.private_chat_policy == "whitelist_only"
        ):
            sess_val = str(row.get("session_id") or "").strip()
            if not sess_val or not context.is_retained_private_value(
                sess_val, platform_id=raw_plat
            ):
                collector.add(
                    f"platform_sessions[{row_idx}] contains non-whitelisted private session: "
                    f"{mask_sensitive(sess_val)}"
                )

        row_allowed_sids = (
            context.retained_bare_ids_for_platform(effective_plat)
            if effective_plat and context.private_chat_policy == "whitelist_only"
            else set()
        )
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
                if self._is_forbidden_private_identity_string(
                    text, context, platform_id=effective_plat
                ):
                    collector.add(
                        f"{table_name}[{row_idx}].{key} contains private identity: "
                        f"{mask_sensitive(text)}"
                    )
                continue
            for oid, pat in compiled.owner_patterns:
                if oid in row_allowed_sids:
                    continue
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
    "MUST_BE_CLEAN_MAIN_DB_TABLES",
    "PRIVATE_MAIN_DB_TABLES",
    "SECURITY_MUST_BE_CLEAN_MAIN_DB_TABLES",
    "SQLITE_MAGIC",
    "ZeroLeakAuditor",
    "mask_sensitive",
    "reassemble_split_parts",
]
