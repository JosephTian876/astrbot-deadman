"""AstrBot deep-sanitization archive adapter (``ArchiveAdapter`` implementation).

Wires together read-only multi-platform discovery, 3-layer schema-aware config
scrubbing, dynamic main-DB & knowledge-base sanitization, 4-tier plugin data
sanitization, official AstrBot ``version="1.1"`` ZIP64 packaging, dual-level
``SHA256SUMS.txt``, bilingual ``RESTORE-GUIDE.md``, 7-gate black-box
``ZeroLeakAuditor``, and isolated restore verification.

Design note on encryption ordering:
``AstrBotAdapter.build()`` intentionally emits a plaintext sanitized ZIP (or
split ``.partNNN`` volumes) with ``encrypted=False``. When
``cfg.archive.encryption_enabled`` is True, ``DeadmanController.run_backup_sync()``
runs ``audit()`` and ``verify_restore()`` on the plaintext archive FIRST and
applies streaming AEAD encryption AFTER all 7 zero-leak gates pass.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import inspect
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    Any,
    Callable,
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

from astrbot_deadman.adapters.astrbot.auditor import (
    FORBIDDEN_FILE_SUFFIXES,
    MIN_MANIFEST_VERSION,
    RUNTIME_DB_SUFFIX_RE,
    AuditContext,
    ZeroLeakAuditor,
)
from astrbot_deadman.adapters.astrbot.config_scrubber import (
    DEFAULT_OFFICIAL_API_HOSTS,
    extract_astrbot_schema_secret_keys,
    scrub_astrbot_main_config,
    scrub_config_file,
    scrub_plugin_config,
    scrub_text_value,
)
from astrbot_deadman.adapters.astrbot.db_scrubber import (
    ScrubContext,
    sanitize_plugin_code_dir,
    scrub_kb_databases,
    scrub_main_db,
    scrub_plugin_data,
    snapshot_sqlite_readonly,
)
from astrbot_deadman.adapters.astrbot.discovery import (
    AstrBotDiscoveryContext,
    discover_astrbot,
    discover_astrbot_context,
)
from astrbot_deadman.adapters.astrbot.plugin_rules.loader import PluginRuleRegistry
from astrbot_deadman.adapters.astrbot.restore_guide import generate_restore_guide
from astrbot_deadman.adapters.astrbot.umo import (
    extract_sender_id_from_umo,
    extract_webchat_cid,
    is_private_umo,
    is_private_whitelisted,
    parse_umo,
)
from astrbot_deadman.adapters.base import (
    DiskSpaceError,
    SecurityPathError,
    check_free_disk_space,
    compute_file_sha256,
    ensure_within_root,
    is_junction,
    is_sqlite_file,
    is_symlink_or_junction,
    parse_checksums_file,
    reassemble_split_archive,
    register_adapter,
    split_archive_if_needed,
    write_checksums_file,
)
from astrbot_deadman.core.config import DeadmanConfig
from astrbot_deadman.core.interfaces import ArchiveAdapter
from astrbot_deadman.core.models import (
    PRIVATE_CHAT_POLICIES,
    AuditReport,
    BuildResult,
    DiscoveredPrivateChat,
    DiscoverySummary,
    PrivateChatPolicy,
    RedactionEntry,
    VerifyResult,
    format_utc_datetime,
    utc_now,
)
from astrbot_deadman.core.runtime import is_frozen

logger = logging.getLogger(__name__)

_ZIP_COPY_CHUNK = 1024 * 1024  # 1 MiB
_SPLIT_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB
_PART_SUFFIX_RE = re.compile(r"\.part(\d+)$", re.IGNORECASE)
_VERSION_MAJOR_MINOR_RE = re.compile(r"^v?(\d+\.\d+)")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_SQLITE_SIDECAR_SUFFIXES: Tuple[str, ...] = ("-wal", "-shm", "-journal")
_FTS_SHADOW_SUFFIXES: Tuple[str, ...] = (
    "_fts",
    "_data",
    "_idx",
    "_docsize",
    "_content",
    "_config",
)
_PROBE_JSON_MARKER = "__DEADMAN_PROBE_JSON__:"

_IGNORED_EXTRA_DIRS: FrozenSet[str] = frozenset(
    {
        "__pycache__",
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".cache",
    }
)

_SCRUBBABLE_TEXT_SUFFIXES: FrozenSet[str] = frozenset(
    {
        ".cfg",
        ".css",
        ".htm",
        ".html",
        ".ini",
        ".j2",
        ".jinja",
        ".jinja2",
        ".js",
        ".md",
        ".mjs",
        ".py",
        ".sh",
        ".svg",
        ".toml",
        ".ts",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
    }
)

# Common default/placeholder words that must never trigger false-positive harvested-secret hits.
_SAFE_HARVEST_IGNORE: FrozenSet[str] = frozenset(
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


@dataclass
class _InMemoryAuditHarvest:
    """Ephemeral in-memory harvest from a build run (NEVER serialized to disk)."""

    harvested_secrets: Set[str] = field(default_factory=set)
    relay_hosts: Set[str] = field(default_factory=set)
    os_usernames: Set[str] = field(default_factory=set)
    dropped_private_umos: Set[str] = field(default_factory=set)
    excluded_plugins: Set[str] = field(default_factory=set)
    retained_private_umos: Set[str] = field(default_factory=set)
    retained_private_session_ids: Set[str] = field(default_factory=set)
    retained_webchat_cids: Set[str] = field(default_factory=set)
    retained_private_pairs: Set[Tuple[str, str]] = field(default_factory=set)
    explicit_bare_retained_sids: Set[str] = field(default_factory=set)


def _expand_retained_webchat_thread_ids(
    main_db_path: Optional[Path],
    retained_webchat_cids: Set[str],
    retained_sids: Set[str],
) -> None:
    """Include child ``webchat_threads.thread_id`` values whose parent CID is retained."""
    if main_db_path is None or not main_db_path.is_file() or not retained_webchat_cids:
        return
    try:
        uri = f"{main_db_path.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as conn:
            conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
            conn.execute("PRAGMA query_only = ON")
            tbl = conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name='webchat_threads'"
            ).fetchone()
            if not tbl:
                return
            cols = {
                str(r[1])
                for r in conn.execute('PRAGMA table_info("webchat_threads")').fetchall()
                if len(r) > 1 and r[1]
            }
            if "thread_id" not in cols or "parent_session_id" not in cols:
                return
            for thr_raw, parent_raw in conn.execute(
                'SELECT "thread_id", "parent_session_id" FROM "webchat_threads"'
            ).fetchall():
                thr = str(thr_raw or "").strip()
                parent = str(parent_raw or "").strip()
                if (thr and thr in retained_webchat_cids) or (
                    parent and parent in retained_webchat_cids
                ):
                    if thr:
                        retained_webchat_cids.add(thr)
                        retained_sids.add(thr)
                    if parent:
                        retained_webchat_cids.add(parent)
                        retained_sids.add(parent)
    except sqlite3.Error:
        return


def _compute_retained_private_sets(
    ctx: AstrBotDiscoveryContext,
    cfg: DeadmanConfig,
) -> Tuple[
    PrivateChatPolicy,
    Set[str],
    Set[str],
    Set[str],
    Set[str],
    List[DiscoveredPrivateChat],
    Set[Tuple[str, str]],
    Set[str],
]:
    """Compute canonical private retention policy, whitelist, and platform-scoped retained sets."""
    raw_policy = str(
        getattr(cfg.archive.astrbot, "private_chat_policy", "strip_all") or "strip_all"
    )
    policy: PrivateChatPolicy = (
        raw_policy if raw_policy in PRIVATE_CHAT_POLICIES else "strip_all"  # type: ignore[assignment]
    )
    private_whitelist: Set[str] = {
        str(x).strip()
        for x in getattr(cfg.archive.astrbot, "private_whitelist", ())
        if str(x).strip()
    }
    retained_umos: Set[str] = set()
    retained_sids: Set[str] = set()
    retained_webchat_cids: Set[str] = set()
    retained_chats: List[DiscoveredPrivateChat] = []
    retained_pairs: Set[Tuple[str, str]] = set()
    explicit_bare_retained_sids: Set[str] = set()

    if policy == "strip_all":
        return (
            policy,
            private_whitelist,
            retained_umos,
            retained_sids,
            retained_webchat_cids,
            retained_chats,
            retained_pairs,
            explicit_bare_retained_sids,
        )

    def _record_umo(raw_u: str) -> None:
        cleaned = str(raw_u or "").strip()
        if not cleaned:
            return
        parsed = parse_umo(cleaned)
        if parsed is not None:
            retained_umos.add(parsed.canonical)
            retained_sids.add(parsed.session_id)
            retained_pairs.add((parsed.platform_id, parsed.session_id))
            if parsed.is_webchat:
                cid = extract_webchat_cid(parsed)
                if cid:
                    retained_webchat_cids.add(cid)
                    retained_sids.add(cid)
                    retained_pairs.add(("webchat", cid))
            else:
                sender = extract_sender_id_from_umo(parsed, platform_types=ctx.platform_types)
                if sender:
                    retained_sids.add(sender)
                    retained_pairs.add((parsed.platform_id, sender))
        elif cleaned.startswith("webchat!"):
            retained_sids.add(cleaned)
            retained_umos.add(f"webchat:FriendMessage:{cleaned}")
            retained_pairs.add(("webchat", cleaned))
            cid = extract_webchat_cid(cleaned)
            if cid:
                retained_webchat_cids.add(cid)
                retained_sids.add(cid)
                retained_pairs.add(("webchat", cid))

    ctx_private_chats = list(getattr(ctx, "private_chats", ()))
    ctx_webchat_cids = set(getattr(ctx, "webchat_cids", ()))

    if policy == "keep_all":
        retained_chats = list(ctx_private_chats)
        for chat in ctx_private_chats:
            if chat.umo:
                _record_umo(chat.umo)
            if chat.session_id:
                retained_sids.add(chat.session_id)
                if chat.platform_id:
                    retained_pairs.add((chat.platform_id, chat.session_id))
                if chat.is_webchat:
                    cid = extract_webchat_cid(chat.session_id) or chat.session_id
                    retained_webchat_cids.add(cid)
                    retained_sids.add(cid)
                    retained_pairs.add(("webchat", cid))
        for u in ctx.private_umos:
            _record_umo(u)
        retained_webchat_cids.update(ctx_webchat_cids)
        retained_sids.update(ctx.private_session_ids)
        retained_sids.update(getattr(ctx, "private_only_session_ids", ()))
        retained_sids.update(ctx_webchat_cids)
        retained_sids.update(ctx.owner_ids)
        return (
            policy,
            private_whitelist,
            retained_umos,
            retained_sids,
            retained_webchat_cids,
            retained_chats,
            retained_pairs,
            explicit_bare_retained_sids,
        )

    # policy == "whitelist_only"
    seen_chat_umos: Set[str] = set()
    for chat in ctx_private_chats:
        if is_private_whitelisted(
            chat.umo,
            private_whitelist,
            platform_id=chat.platform_id,
            platform_types=ctx.platform_types,
        ):
            if chat.umo not in seen_chat_umos:
                seen_chat_umos.add(chat.umo)
                retained_chats.append(chat)
            _record_umo(chat.umo)
            if chat.session_id:
                retained_sids.add(chat.session_id)
                if chat.platform_id:
                    retained_pairs.add((chat.platform_id, chat.session_id))
                if chat.is_webchat:
                    cid = extract_webchat_cid(chat.session_id) or chat.session_id
                    retained_webchat_cids.add(cid)
                    retained_sids.add(cid)
                    retained_pairs.add(("webchat", cid))

    for raw_u in ctx.private_umos:
        if is_private_whitelisted(raw_u, private_whitelist, platform_types=ctx.platform_types):
            _record_umo(raw_u)

    for cid in ctx_webchat_cids:
        if is_private_whitelisted(
            cid, private_whitelist, platform_id="webchat", platform_types=ctx.platform_types
        ):
            retained_webchat_cids.add(cid)
            retained_sids.add(cid)
            retained_pairs.add(("webchat", cid))

    # Also register explicit whitelist entries directly (covers plugin-only DM sessions).
    for wl in private_whitelist:
        parsed = parse_umo(wl)
        if parsed is not None:
            if is_private_umo(parsed, platform_types=ctx.platform_types):
                _record_umo(parsed.canonical)
            continue
        if wl.startswith("webchat!"):
            _record_umo(wl)
            continue
        if ":" in wl and not wl.startswith("@"):
            wl_pid, wl_rest = wl.split(":", 1)
            wl_pid = wl_pid.strip()
            wl_rest = wl_rest.strip()
            if wl_rest:
                retained_sids.add(wl_rest)
                if wl_pid:
                    retained_pairs.add((wl_pid, wl_rest))
                if wl_pid.lower() == "webchat" or wl_rest.startswith("webchat!"):
                    cid = extract_webchat_cid(wl_rest) or wl_rest
                    retained_webchat_cids.add(cid)
                    retained_sids.add(cid)
                    retained_pairs.add(("webchat", cid))
            continue
        retained_sids.add(wl)
        explicit_bare_retained_sids.add(wl)
        if wl in ctx_webchat_cids:
            retained_webchat_cids.add(wl)
            retained_pairs.add(("webchat", wl))

    _expand_retained_webchat_thread_ids(ctx.main_db_path, retained_webchat_cids, retained_sids)
    for wc_cid in retained_webchat_cids:
        retained_pairs.add(("webchat", wc_cid))

    return (
        policy,
        private_whitelist,
        retained_umos,
        retained_sids,
        retained_webchat_cids,
        retained_chats,
        retained_pairs,
        explicit_bare_retained_sids,
    )


def _emit_progress(
    progress_cb: Optional[Callable[..., None]],
    stage: str,
    detail: str,
) -> None:
    if progress_cb is None:
        return
    try:
        progress_cb(stage, detail)
    except TypeError:
        try:
            progress_cb(f"{stage}: {detail}")
        except Exception:
            pass


def _atomic_write_text(path: Path, content: str) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return target


def _filter_harvested_secrets(raw_secrets: Iterable[str]) -> Set[str]:
    """Keep non-numeric secrets of length >= 8 for cross-file scrubbing & Gate 4."""
    cleaned: Set[str] = set()
    for item in raw_secrets:
        val = str(item).strip()
        if len(val) < 8:
            continue
        if val.isdigit():
            continue
        lower = val.lower()
        if lower in _SAFE_HARVEST_IGNORE:
            continue
        if lower.startswith(("<redacted", "[redacted")):
            continue
        cleaned.add(val)
    return cleaned


_NON_REAL_OS_USERNAMES: FrozenSet[str] = frozenset(
    {
        "redacted",
        "redacted_path",
        "placeholder",
        "yourname",
        "your_name",
        "your-name",
        "your_user",
        "your-user",
        "username",
        "<user>",
        "<username>",
        "***",
        "****",
    }
)


def _filter_os_usernames(raw_usernames: Iterable[str]) -> Set[str]:
    cleaned: Set[str] = set()
    for item in raw_usernames:
        val = str(item).strip()
        if not val:
            continue
        if val.lower() in _NON_REAL_OS_USERNAMES:
            continue
        cleaned.add(val)
    return cleaned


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


def _compile_relay_host_patterns(
    relay_hosts: Iterable[str],
) -> List[Tuple[str, re.Pattern[str]]]:
    patterns: List[Tuple[str, re.Pattern[str]]] = []
    unique_hosts = {str(h).strip().lower() for h in relay_hosts if str(h).strip()}
    for host in sorted(unique_hosts, key=len, reverse=True):
        patterns.append(
            (
                host,
                re.compile(
                    r"(?<![A-Za-z0-9-])" + re.escape(host) + r"(?![A-Za-z0-9-])",
                    re.IGNORECASE,
                ),
            )
        )
    return patterns


def _scrub_str_harvested(
    text: str,
    *,
    ordered_secrets: Sequence[str],
    relay_patterns: Sequence[Tuple[str, re.Pattern[str]]],
) -> str:
    """Defense-in-depth scrub of harvested non-numeric secrets & custom relay hosts."""
    if not text or (not ordered_secrets and not relay_patterns):
        return text
    current = text
    for secret in ordered_secrets:
        if secret in current:
            current = current.replace(secret, "<REDACTED_SECRET>")
    if relay_patterns:
        lower = current.lower()
        for host, pat in relay_patterns:
            if host in lower:
                current = pat.sub("<REDACTED_RELAY>", current)
                lower = current.lower()
    return current


def _scrub_obj_harvested_json_safe(
    value: Any,
    *,
    ordered_secrets: Sequence[str],
    relay_patterns: Sequence[Tuple[str, re.Pattern[str]]],
) -> Any:
    """Recursively scrub harvested secrets/relay hosts and strip non-JSON-serializable bytes."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return None
    if isinstance(value, str):
        return _scrub_str_harvested(
            value,
            ordered_secrets=ordered_secrets,
            relay_patterns=relay_patterns,
        )
    if isinstance(value, list):
        return [
            _scrub_obj_harvested_json_safe(
                item,
                ordered_secrets=ordered_secrets,
                relay_patterns=relay_patterns,
            )
            for item in value
        ]
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(v, (bytes, bytearray, memoryview)):
                continue
            new_k = _scrub_str_harvested(
                str(k),
                ordered_secrets=ordered_secrets,
                relay_patterns=relay_patterns,
            )
            out[new_k] = _scrub_obj_harvested_json_safe(
                v,
                ordered_secrets=ordered_secrets,
                relay_patterns=relay_patterns,
            )
        return out
    return value


def _scrub_text_with_harvest(
    text: str,
    *,
    owner_ids: Iterable[str],
    custom_denylist: Sequence[str],
    harvested_secrets: Set[str],
    relay_hosts: Iterable[str],
    harvested_os_usernames: Set[str],
    private_chat_policy: PrivateChatPolicy = "strip_all",
    private_whitelist: Iterable[str] = (),
    retained_private_umos: Iterable[str] = (),
    platform_types: Optional[Mapping[str, str]] = None,
) -> Tuple[str, List[str]]:
    """Call ``scrub_text_value`` with duck-typed relay/secret/policy args plus defense-in-depth."""
    kwargs: Dict[str, Any] = {
        "owner_ids": owner_ids,
        "custom_denylist": custom_denylist,
        "harvested_secrets": harvested_secrets,
        "harvested_os_usernames": harvested_os_usernames,
    }
    try:
        params = inspect.signature(scrub_text_value).parameters
    except (TypeError, ValueError):
        params = {}
    relay_set = {str(h).strip().lower() for h in relay_hosts if str(h).strip()}
    if "relay_hosts" in params:
        kwargs["relay_hosts"] = relay_set
    elif "harvested_relay_hosts" in params:
        kwargs["harvested_relay_hosts"] = relay_set
    if "os_usernames" in params:
        kwargs["os_usernames"] = _filter_os_usernames(harvested_os_usernames)
    if "private_chat_policy" in params:
        kwargs["private_chat_policy"] = private_chat_policy
    if "private_whitelist" in params:
        kwargs["private_whitelist"] = tuple(private_whitelist)
    if "retained_private_umos" in params:
        kwargs["retained_private_umos"] = tuple(retained_private_umos)
    if "platform_types" in params and platform_types is not None:
        kwargs["platform_types"] = platform_types

    scrubbed, reasons = scrub_text_value(text, **kwargs)
    ordered_secrets = sorted(_filter_harvested_secrets(harvested_secrets), key=len, reverse=True)
    relay_patterns = _compile_relay_host_patterns(relay_set)
    after = _scrub_str_harvested(
        scrubbed,
        ordered_secrets=ordered_secrets,
        relay_patterns=relay_patterns,
    )
    if after != scrubbed:
        reasons = [*reasons, "harvested_secret_or_relay"]
    return after, reasons


def _post_scrub_staged_json_files(
    paths: Sequence[Path],
    *,
    ordered_secrets: Sequence[str],
    relay_patterns: Sequence[Tuple[str, re.Pattern[str]]],
) -> None:
    """Eliminate cross-config secret/relay-host leaks after all configs are harvested."""
    if not ordered_secrets and not relay_patterns:
        return
    for cfg_path in paths:
        if not cfg_path.is_file():
            continue
        try:
            raw_text = cfg_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        raw_lower = raw_text.lower()
        needs_scrub = any(s in raw_text for s in ordered_secrets) or any(
            h in raw_lower for h, _pat in relay_patterns
        )
        if not needs_scrub:
            continue
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            continue
        cleaned = _scrub_obj_harvested_json_safe(
            parsed,
            ordered_secrets=ordered_secrets,
            relay_patterns=relay_patterns,
        )
        _atomic_write_text(cfg_path, json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n")


_RFC_EXAMPLE_DOMAINS: Tuple[str, ...] = ("example.com", "example.org", "example.net")


def _filter_relay_hosts(
    raw_hosts: Iterable[str],
    extra_official_hosts: Iterable[str] = (),
) -> Set[str]:
    official = DEFAULT_OFFICIAL_API_HOSTS | frozenset(
        h.strip().lower() for h in extra_official_hosts if h and h.strip()
    )
    filtered: Set[str] = set()
    for host in raw_hosts:
        norm = str(host).strip().lower()
        if not norm or norm in official:
            continue
        if any(norm == dom or norm.endswith(f".{dom}") for dom in _RFC_EXAMPLE_DOMAINS):
            continue
        filtered.add(norm)
    return filtered


def _collect_excluded_plugin_names(
    ctx: AstrBotDiscoveryContext,
    cfg: DeadmanConfig,
) -> Set[str]:
    excluded: Set[str] = set()
    for plugin in ctx.summary.plugins:
        if plugin.effective_policy != "exclude":
            continue
        excluded.add(plugin.plugin_id)
        code_dir = ctx.plugin_code_dirs.get(plugin.plugin_id)
        if code_dir is not None:
            excluded.add(code_dir.name)
        data_dir = ctx.plugin_data_dirs.get(plugin.plugin_id)
        if data_dir is not None:
            excluded.add(data_dir.name)
        for cfg_file in ctx.plugin_config_files.get(plugin.plugin_id, []):
            stem = cfg_file.stem
            if stem.endswith("_config"):
                excluded.add(stem[: -len("_config")])
            excluded.add(stem)
        rule = ctx.matched_rules.get(plugin.plugin_id)
        if rule is not None:
            excluded.update(rule.aliases)

    for raw_name, policy in cfg.archive.astrbot.plugin_policies.items():
        if policy == "exclude" and raw_name.strip():
            excluded.add(raw_name.strip())

    return excluded


def _detect_main_db_schema_version(
    main_db_path: Optional[Path],
    astrbot_version: str,
) -> str:
    """Read Alembic revision from ``data_v4.db`` strictly read-only, with clean fallback."""
    if main_db_path is not None and main_db_path.is_file():
        try:
            uri = f"{main_db_path.resolve().as_uri()}?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as conn:
                conn.execute("PRAGMA query_only = ON")
                tbl = conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table' AND name='alembic_version'"
                ).fetchone()
                if tbl:
                    row = conn.execute("SELECT version_num FROM alembic_version LIMIT 1").fetchone()
                    if row and row[0] and str(row[0]).strip():
                        return str(row[0]).strip()
        except sqlite3.Error:
            pass

    match = _VERSION_MAJOR_MINOR_RE.match((astrbot_version or "").strip())
    if match:
        return match.group(1)
    return "1.1"


def _finalize_main_db_tables(
    raw_tables: Mapping[str, List[Dict[str, Any]]],
    scrub_ctx: ScrubContext,
    *,
    ordered_secrets: Sequence[str] = (),
    relay_patterns: Sequence[Tuple[str, re.Pattern[str]]] = (),
) -> Dict[str, List[Dict[str, Any]]]:
    """Enforce cross-schema ``main_db.json`` invariants expected by importer & Gate 7."""
    tables: Dict[str, List[Dict[str, Any]]] = {
        tbl: [dict(row) for row in rows] for tbl, rows in raw_tables.items()
    }

    # 1. Defensively scrub conversations_v3.user_id if present alongside umo.
    if "conversations_v3" in tables:
        for conv in tables["conversations_v3"]:
            if "user_id" in conv and isinstance(conv["user_id"], str) and conv["user_id"].strip():
                uid_val = conv["user_id"].strip()
                rewritten = (
                    scrub_ctx.sanitize_umo(uid_val)
                    if hasattr(scrub_ctx, "sanitize_umo")
                    else scrub_ctx.sanitize_group_umo(uid_val)
                )
                if rewritten is not None:
                    conv["user_id"] = rewritten
                else:
                    conv["user_id"] = scrub_ctx.scrub_str(uid_val)

    # 2. Guarantee zero NULL payloads on conversation_events (preserving native schema
    #    columns such as conversation_ref without injecting synthetic fields).
    if "conversation_events" in tables:
        for ev in tables["conversation_events"]:
            if ev.get("payload") is None:
                kind = str(ev.get("type") or "").strip()
                ev["payload"] = {"messages": []} if kind == "context.rebased" else {}

    # 3. Drop webchat rows from platform_stats unless WebChat sessions are retained by policy.
    keep_webchat_stats = (
        scrub_ctx.has_retained_webchat()
        if hasattr(scrub_ctx, "has_retained_webchat")
        else False
    )
    if "platform_stats" in tables and not keep_webchat_stats:
        tables["platform_stats"] = [
            row
            for row in tables["platform_stats"]
            if str(row.get("platform_id") or "").strip().lower() != "webchat"
            and str(row.get("platform_type") or "").strip().lower() != "webchat"
        ]

    # 4. Defense-in-depth scrub of harvested non-numeric secrets & custom relay hosts
    #    plus JSON-safety stripping of any stray binary values.
    if ordered_secrets or relay_patterns:
        for tbl_name, rows in list(tables.items()):
            tables[tbl_name] = [
                _scrub_obj_harvested_json_safe(
                    row,
                    ordered_secrets=ordered_secrets,
                    relay_patterns=relay_patterns,
                )
                for row in rows
            ]

    return tables


def _is_symlink_or_junction(path: Path) -> bool:
    """Return True if ``path`` is a symlink or Windows NTFS directory junction."""
    return is_symlink_or_junction(path)


def _compute_included_dir_bytes(target_dir: Path, root_dir: Path) -> int:
    """Safely sum byte sizes of files inside ``target_dir`` without escaping ``root_dir``."""
    if not target_dir.is_dir():
        return 0
    try:
        ensure_within_root(target_dir, root_dir)
    except SecurityPathError:
        return 0

    total = 0
    for dirpath, dirnames, filenames in os.walk(target_dir, followlinks=False):
        current = Path(dirpath)
        kept: List[str] = []
        for d in dirnames:
            if d.lower() in _IGNORED_EXTRA_DIRS:
                continue
            sub = current / d
            if _is_symlink_or_junction(sub):
                try:
                    resolved_sub = ensure_within_root(sub, root_dir)
                except SecurityPathError:
                    continue
                if is_junction(sub):
                    try:
                        current.resolve().relative_to(resolved_sub)
                        continue
                    except ValueError:
                        pass
            kept.append(d)
        dirnames[:] = kept

        for fname in filenames:
            if fname.lower().endswith(_SQLITE_SIDECAR_SUFFIXES):
                continue
            fpath = current / fname
            if _is_symlink_or_junction(fpath):
                try:
                    ensure_within_root(fpath, root_dir)
                except SecurityPathError:
                    continue
            try:
                total += fpath.stat().st_size
            except OSError:
                continue
    return total


def _estimate_included_bytes(ctx: AstrBotDiscoveryContext) -> int:
    """Estimate bytes strictly over paths that ``AstrBotAdapter.build()`` will include."""
    total = 0
    seen_files: Set[Path] = set()

    def _add_file(path: Optional[Path]) -> None:
        nonlocal total
        if path is None or not path.is_file():
            return
        try:
            resolved = ensure_within_root(path, ctx.data_dir)
        except SecurityPathError:
            return
        if resolved in seen_files:
            return
        seen_files.add(resolved)
        try:
            total += resolved.stat().st_size
        except OSError:
            pass

    _add_file(ctx.main_db_path)
    _add_file(ctx.cmd_config_path)
    _add_file(ctx.data_dir / "mcp_server.json")
    for ab_file in ctx.abconf_files:
        _add_file(ab_file)

    for sub_name in ("knowledge_base", "t2i_templates", "skills"):
        total += _compute_included_dir_bytes(ctx.data_dir / sub_name, ctx.data_dir)

    for plugin in ctx.summary.plugins:
        pid = plugin.plugin_id
        policy = plugin.effective_policy
        if policy == "exclude":
            continue
        code_dir = ctx.plugin_code_dirs.get(pid)
        if code_dir is not None:
            total += _compute_included_dir_bytes(code_dir, ctx.data_dir)
        for cfg_file in ctx.plugin_config_files.get(pid, []):
            _add_file(cfg_file)
        if policy in ("rule", "generic_scrub"):
            data_dir = ctx.plugin_data_dirs.get(pid)
            if data_dir is not None:
                total += _compute_included_dir_bytes(data_dir, ctx.data_dir)

    return total


def _is_forbidden_archive_file(path: Path, *, under_plugins: bool = False) -> bool:
    name_lower = path.name.lower()
    if name_lower == ".env" or name_lower.startswith(".env.") or name_lower.endswith(".env"):
        return True
    if any(name_lower.endswith(suf) for suf in FORBIDDEN_FILE_SUFFIXES):
        return True
    if under_plugins:
        if RUNTIME_DB_SUFFIX_RE.search(name_lower) or is_sqlite_file(path):
            return True
    return False


def _enforce_clean_plugin_code_dir(
    dst_code_dir: Path,
    *,
    os_usernames: Iterable[str] = (),
) -> None:
    """Defense-in-depth removal of forbidden runtime/credential files & real OS home paths."""
    if not dst_code_dir.is_dir():
        return
    uname_patterns: List[Tuple[str, re.Pattern[str]]] = [
        (
            uname.lower(),
            re.compile(
                r"(?i)(?:[A-Za-z]:(?:\\+|/)Users(?:\\+|/)|/(?:Users|home)/)"
                + re.escape(uname)
                + r"(?:(?:\\+|/)[^\s\"'`,;)]*)?"
            ),
        )
        for uname in sorted(_filter_os_usernames(os_usernames), key=len, reverse=True)
    ]

    for root, _dirs, files in os.walk(dst_code_dir, topdown=False):
        cur = Path(root)
        for fname in files:
            fpath = cur / fname
            if _is_forbidden_archive_file(fpath, under_plugins=True):
                try:
                    fpath.unlink(missing_ok=True)
                except OSError:
                    pass
                continue
            if uname_patterns and fpath.suffix.lower() in _SCRUBBABLE_TEXT_SUFFIXES:
                try:
                    text = fpath.read_text(encoding="utf-8-sig", errors="replace")
                except OSError:
                    continue
                lower = text.lower()
                changed = False
                for uname_lower, pat in uname_patterns:
                    if uname_lower in lower and pat.search(text):
                        text = pat.sub("<REDACTED_PATH>", text)
                        lower = text.lower()
                        changed = True
                if changed:
                    try:
                        _atomic_write_text(fpath, text)
                    except OSError:
                        pass
        try:
            if not any(cur.iterdir()):
                cur.rmdir()
        except OSError:
            pass


def _is_fts_or_shadow_table(
    table_name: str,
    table_sql: Optional[str],
    fts_bases: Set[str],
) -> bool:
    """Return True if a SQLite table is an FTS virtual table or an FTS5 shadow table."""
    lower_name = table_name.lower()
    if lower_name in fts_bases:
        return True
    if any(lower_name.endswith(suf) for suf in _FTS_SHADOW_SUFFIXES):
        return True
    for base in fts_bases:
        if lower_name.startswith(f"{base}_"):
            return True
    if table_sql:
        lower_sql = table_sql.lower()
        if "virtual table" in lower_sql or "using fts5" in lower_sql or "using fts4" in lower_sql:
            return True
    return False


def _dump_sqlite_tables_scrubbed(
    src_db: Path,
    *,
    scrub_ctx: ScrubContext,
    workdir: Path,
    ordered_secrets: Sequence[str] = (),
    relay_patterns: Sequence[Tuple[str, re.Pattern[str]]] = (),
) -> Dict[str, List[Dict[str, Any]]]:
    """Snapshot a KB SQLite file read-only and export official ``{"documents": [...]}`` JSON.

    Skips SQLite FTS5 virtual & shadow tables (``*_fts``, ``*_data``, ``*_idx``,
    ``*_docsize``, ``*_content``, ``*_config``) and safely strips any remaining
    ``bytes``/BLOB cells so ``json.dumps()`` never fails.
    """
    snap_dir = Path(tempfile.mkdtemp(prefix="astrbot_kb_doc_", dir=str(workdir)))
    try:
        snap_path = snap_dir / "doc.snapshot.db"
        snapshot_sqlite_readonly(src_db, snap_path)
        tables_out: Dict[str, List[Dict[str, Any]]] = {}
        with closing(sqlite3.connect(str(snap_path))) as conn:
            conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
            conn.row_factory = sqlite3.Row
            tbl_rows = conn.execute(
                "SELECT name, sql FROM sqlite_master "
                "WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()

            fts_bases: Set[str] = set()
            for tbl_name, tbl_sql in tbl_rows:
                name_str = str(tbl_name)
                sql_str = str(tbl_sql or "").lower()
                if (
                    "using fts5" in sql_str
                    or "using fts4" in sql_str
                    or "virtual table" in sql_str
                    or name_str.lower().endswith("_fts")
                ):
                    fts_bases.add(name_str.lower())

            for tbl_name, tbl_sql in tbl_rows:
                name_str = str(tbl_name)
                if name_str == "alembic_version":
                    continue
                if _is_fts_or_shadow_table(name_str, tbl_sql, fts_bases):
                    continue
                quoted = '"' + name_str.replace('"', '""') + '"'
                rows = conn.execute(f"SELECT * FROM {quoted}").fetchall()
                cleaned_rows: List[Dict[str, Any]] = []
                for row in rows:
                    rec: Dict[str, Any] = {}
                    for k in row.keys():
                        val = row[k]
                        if isinstance(val, (bytes, bytearray, memoryview)):
                            # Never pass binary BLOBs to json.dumps().
                            continue
                        if (
                            name_str == "documents"
                            and k == "metadata"
                            and isinstance(val, str)
                            and val.strip().startswith("{")
                        ):
                            try:
                                parsed_meta = json.loads(val)
                            except json.JSONDecodeError:
                                rec[k] = val
                            else:
                                scrubbed_meta = scrub_ctx.scrub_json_value(parsed_meta)
                                scrubbed_meta = _scrub_obj_harvested_json_safe(
                                    scrubbed_meta,
                                    ordered_secrets=ordered_secrets,
                                    relay_patterns=relay_patterns,
                                )
                                rec[k] = json.dumps(scrubbed_meta, ensure_ascii=False)
                                continue
                        rec[k] = val
                    scrubbed_rec = scrub_ctx.scrub_json_value(rec)
                    scrubbed_rec = _scrub_obj_harvested_json_safe(
                        scrubbed_rec,
                        ordered_secrets=ordered_secrets,
                        relay_patterns=relay_patterns,
                    )
                    cleaned_rows.append(scrubbed_rec)
                tables_out[name_str] = cleaned_rows

        if "documents" in tables_out:
            return {"documents": tables_out["documents"]}
        return tables_out if tables_out else {"documents": []}
    finally:
        shutil.rmtree(snap_dir, ignore_errors=True)


def _stage_knowledge_bases(
    *,
    ctx: AstrBotDiscoveryContext,
    staging_dir: Path,
    scrub_ctx: ScrubContext,
    workdir: Path,
    ordered_secrets: Sequence[str] = (),
    relay_patterns: Sequence[Tuple[str, re.Pattern[str]]] = (),
) -> List[str]:
    """Stage ``databases/kb_metadata.json`` and ``databases/kb_<id>`` artifacts.

    Returns the sorted list of exported canonical ``kb_id`` values.
    """
    kb_root = ctx.data_dir / "knowledge_base"
    if not kb_root.is_dir():
        return []
    try:
        ensure_within_root(kb_root, ctx.data_dir)
    except SecurityPathError:
        logger.warning("Skipping knowledge_base symlink escaping data_dir: %s", kb_root)
        return []

    exported_kb_ids: List[str] = []
    kb_db = kb_root / "kb.db"
    if kb_db.is_file():
        try:
            ensure_within_root(kb_db, ctx.data_dir)
            kb_meta = scrub_kb_databases(kb_root, ctx=scrub_ctx, workdir=workdir)
            kb_meta = _scrub_obj_harvested_json_safe(
                kb_meta,
                ordered_secrets=ordered_secrets,
                relay_patterns=relay_patterns,
            )
            meta_dst = staging_dir / "databases" / "kb_metadata.json"
            _atomic_write_text(meta_dst, json.dumps(kb_meta, indent=2, ensure_ascii=False) + "\n")
        except SecurityPathError:
            logger.warning("Skipping kb.db symlink escaping data_dir.")

    for entry in sorted(kb_root.iterdir(), key=lambda p: p.name):
        if entry.name.startswith(".") or not entry.is_dir():
            continue
        try:
            ensure_within_root(entry, ctx.data_dir)
        except SecurityPathError:
            continue

        kb_id = entry.name[3:] if entry.name.startswith("kb_") else entry.name
        kb_dir_name = entry.name if entry.name.startswith("kb_") else f"kb_{entry.name}"
        dst_kb_dir = staging_dir / "databases" / kb_dir_name
        exported_any = False

        docs_json = entry / "documents.json"
        if docs_json.is_file():
            try:
                ensure_within_root(docs_json, ctx.data_dir)
                raw_text = docs_json.read_text(encoding="utf-8-sig")
                parsed = json.loads(raw_text) if raw_text.strip() else {}
                scrubbed_docs = scrub_ctx.scrub_json_value(parsed)
                scrubbed_docs = _scrub_obj_harvested_json_safe(
                    scrubbed_docs,
                    ordered_secrets=ordered_secrets,
                    relay_patterns=relay_patterns,
                )
                _atomic_write_text(
                    dst_kb_dir / "documents.json",
                    json.dumps(scrubbed_docs, indent=2, ensure_ascii=False) + "\n",
                )
                exported_any = True
            except (SecurityPathError, OSError, json.JSONDecodeError, UnicodeDecodeError):
                pass
        else:
            # Live AstrBot KB folders store document chunks in doc.db (with FTS5 shadow tables).
            candidates = sorted(entry.iterdir(), key=lambda p: (p.name != "doc.db", p.name))
            for candidate in candidates:
                if not candidate.is_file() or candidate.name.startswith("."):
                    continue
                if any(candidate.name.lower().endswith(s) for s in _SQLITE_SIDECAR_SUFFIXES):
                    continue
                try:
                    ensure_within_root(candidate, ctx.data_dir)
                except SecurityPathError:
                    continue
                if is_sqlite_file(candidate):
                    dumped = _dump_sqlite_tables_scrubbed(
                        candidate,
                        scrub_ctx=scrub_ctx,
                        workdir=workdir,
                        ordered_secrets=ordered_secrets,
                        relay_patterns=relay_patterns,
                    )
                    _atomic_write_text(
                        dst_kb_dir / "documents.json",
                        json.dumps(dumped, indent=2, ensure_ascii=False) + "\n",
                    )
                    exported_any = True
                    break

        faiss_src = entry / "index.faiss"
        if faiss_src.is_file():
            try:
                ensure_within_root(faiss_src, ctx.data_dir)
                dst_kb_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(faiss_src, dst_kb_dir / "index.faiss")
                exported_any = True
            except (SecurityPathError, OSError):
                pass

        if exported_any:
            exported_kb_ids.append(kb_id)

    return exported_kb_ids


def _stage_extra_directory(
    *,
    src_dir: Path,
    root_dir: Path,
    dst_dir: Path,
    archive_prefix: str,
    scrub_ctx: ScrubContext,
    redactions: List[RedactionEntry],
    harvested_secrets: Set[str],
    harvested_relay_hosts: Set[str],
    harvested_os_usernames: Set[str],
) -> int:
    """Safely stage ``t2i_templates/`` or ``skills/`` with symlink containment & scrubbing."""
    if not src_dir.is_dir():
        return 0
    try:
        ensure_within_root(src_dir, root_dir)
    except SecurityPathError:
        logger.warning("Skipping %s symlink escaping data_dir.", archive_prefix)
        return 0

    copied = 0
    for dirpath, dirnames, filenames in os.walk(src_dir, followlinks=False):
        current = Path(dirpath)
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            if d.lower() in _IGNORED_EXTRA_DIRS:
                continue
            sub = current / d
            try:
                resolved_sub = ensure_within_root(sub, root_dir)
            except SecurityPathError:
                continue
            if is_junction(sub):
                try:
                    current.resolve().relative_to(resolved_sub)
                    continue
                except ValueError:
                    pass
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            src_file = current / fname
            name_lower = fname.lower()
            if "cookie" in name_lower or _is_forbidden_archive_file(src_file, under_plugins=True):
                continue
            try:
                ensure_within_root(src_file, root_dir)
            except SecurityPathError:
                continue

            rel_posix = src_file.relative_to(src_dir).as_posix()
            dst_file = dst_dir / rel_posix
            archive_rel = f"{archive_prefix}/{rel_posix}"

            forbidden_ids = (
                scrub_ctx.forbidden_identities()
                if hasattr(scrub_ctx, "forbidden_identities")
                else scrub_ctx.owner_ids
            )
            if src_file.suffix.lower() == ".json":
                try:
                    res = scrub_config_file(
                        src_file,
                        dst_file,
                        archive_rel_path=archive_rel,
                        is_main_config=False,
                        owner_ids=forbidden_ids,
                        whitelist_groups=scrub_ctx.whitelist_groups,
                        platform_types=scrub_ctx.platform_types,
                        extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                        custom_denylist=scrub_ctx.custom_denylist,
                        salt=scrub_ctx.salt,
                        private_chat_policy=scrub_ctx.private_chat_policy,
                        private_whitelist=scrub_ctx.private_whitelist,
                        retained_private_umos=scrub_ctx.retained_private_umos,
                    )
                    redactions.extend(res.redactions)
                    harvested_secrets.update(res.harvested_secrets)
                    harvested_relay_hosts.update(res.harvested_relay_hosts)
                    harvested_os_usernames.update(res.harvested_os_usernames)
                    copied += 1
                except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                    continue
            elif src_file.suffix.lower() in _SCRUBBABLE_TEXT_SUFFIXES:
                try:
                    text = src_file.read_text(encoding="utf-8-sig", errors="replace")
                    scrubbed, reasons = _scrub_text_with_harvest(
                        text,
                        owner_ids=forbidden_ids,
                        custom_denylist=scrub_ctx.custom_denylist,
                        harvested_secrets=harvested_secrets,
                        relay_hosts=harvested_relay_hosts,
                        harvested_os_usernames=harvested_os_usernames,
                        private_chat_policy=scrub_ctx.private_chat_policy,
                        private_whitelist=scrub_ctx.private_whitelist,
                        retained_private_umos=scrub_ctx.retained_private_umos,
                        platform_types=scrub_ctx.platform_types,
                    )
                    if reasons:
                        redactions.append(
                            RedactionEntry(
                                file_path=archive_rel,
                                key_path="<file>",
                                reason=",".join(dict.fromkeys(reasons)),
                                value_type="text",
                            )
                        )
                    _atomic_write_text(dst_file, scrubbed)
                    copied += 1
                except OSError:
                    continue
            else:
                try:
                    dst_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_file, dst_file)
                    copied += 1
                except OSError:
                    continue

    if copied == 0 and dst_dir.exists():
        shutil.rmtree(dst_dir, ignore_errors=True)
    return copied


def _write_zip64_from_staging(
    staging_dir: Path,
    ordered_members: Sequence[Tuple[str, Path]],
    manifest_path: Path,
    zip_dst: Path,
) -> None:
    """Write a clean ZIP64 archive atomically with strictly unique member paths."""
    zip_dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{zip_dst.name}.",
        suffix=".zip.tmp",
        dir=str(zip_dst.parent),
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    seen: Set[str] = set()
    try:
        with zipfile.ZipFile(
            tmp_path,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            allowZip64=True,
        ) as zf:
            all_entries = [*ordered_members, ("manifest.json", manifest_path)]
            for rel_posix, src_file in all_entries:
                norm = rel_posix.replace("\\", "/").lstrip("/")
                if norm in seen:
                    raise ValueError(f"Duplicate ZIP member prevented: {norm}")
                seen.add(norm)

                st = src_file.stat()
                zinfo = zipfile.ZipInfo.from_file(src_file, arcname=norm)
                zinfo.compress_type = zipfile.ZIP_DEFLATED
                zinfo.file_size = st.st_size
                with (
                    src_file.open("rb") as src_fh,
                    zf.open(zinfo, mode="w", force_zip64=True) as dst_fh,
                ):
                    shutil.copyfileobj(src_fh, dst_fh, length=_ZIP_COPY_CHUNK)

        os.replace(tmp_path, zip_dst)
        tmp_path = None  # type: ignore[assignment]
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _split_archive_forced_tiny(archive_path: Path, chunk_bytes: int) -> Tuple[List[Path], bool]:
    """Streaming fallback split used only when tests configure ``max_single_file_mib <= 0``."""
    total_size = archive_path.stat().st_size
    if total_size <= 1:
        return [archive_path], False
    eff_chunk = max(1, min(chunk_bytes, (total_size + 1) // 2))
    parts: List[Path] = []
    part_idx = 1
    try:
        with archive_path.open("rb") as src_fh:
            while True:
                first_read = min(_SPLIT_CHUNK_SIZE, eff_chunk)
                chunk = src_fh.read(first_read)
                if not chunk:
                    break
                part_path = archive_path.with_name(f"{archive_path.name}.part{part_idx:03d}")
                with part_path.open("wb") as part_fh:
                    part_fh.write(chunk)
                    written = len(chunk)
                    while written < eff_chunk:
                        buf = src_fh.read(min(_SPLIT_CHUNK_SIZE, eff_chunk - written))
                        if not buf:
                            break
                        part_fh.write(buf)
                        written += len(buf)
                    part_fh.flush()
                    os.fsync(part_fh.fileno())
                parts.append(part_path)
                part_idx += 1
    except BaseException:
        for created in parts:
            try:
                created.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    return parts, len(parts) > 1


def _extract_ordered_split_parts(result: BuildResult) -> List[Path]:
    parts: List[Tuple[int, Path]] = []
    for item in result.artifacts:
        match = _PART_SUFFIX_RE.search(item.name)
        if match:
            parts.append((int(match.group(1)), Path(item)))
    if not parts and result.primary_archive is not None:
        match = _PART_SUFFIX_RE.search(result.primary_archive.name)
        if match:
            base = result.primary_archive.name[: match.start()]
            for sibling in result.primary_archive.parent.glob(f"{base}.part*"):
                m2 = _PART_SUFFIX_RE.search(sibling.name)
                if m2:
                    parts.append((int(m2.group(1)), sibling))
    parts.sort(key=lambda pair: pair[0])
    return [p for _, p in parts]


def _full_archive_name_for_result(result: BuildResult, parts: Sequence[Path]) -> str:
    stat_name = result.stats.get("full_archive_name")
    if isinstance(stat_name, str) and stat_name.strip():
        return Path(stat_name.strip()).name
    if parts:
        first_name = parts[0].name
        match = _PART_SUFFIX_RE.search(first_name)
        if match:
            return first_name[: match.start()]
    return result.primary_archive.name


def _harvest_source_audit_signals(
    ctx: AstrBotDiscoveryContext,
    cfg: DeadmanConfig,
) -> _InMemoryAuditHarvest:
    """Independently harvest secrets, relay hosts, and OS usernames strictly read-only."""
    harvest = _InMemoryAuditHarvest()
    if not ctx.data_dir.is_dir():
        return harvest

    excluded_plugins = _collect_excluded_plugin_names(ctx, cfg)
    harvest.excluded_plugins.update(excluded_plugins)
    schema_keys = extract_astrbot_schema_secret_keys(ctx.app_dir)
    whitelist = set(cfg.archive.astrbot.whitelist_groups) | set(ctx.whitelisted_group_ids)
    extra_hosts = set(cfg.archive.astrbot.extra_official_api_hosts)
    denylist = list(cfg.archive.custom_denylist)

    def _read_dict(path: Path) -> Optional[Dict[str, Any]]:
        try:
            ensure_within_root(path, ctx.data_dir)
            raw = path.read_text(encoding="utf-8-sig")
            parsed = json.loads(raw) if raw.strip() else {}
            return parsed if isinstance(parsed, dict) else None
        except (SecurityPathError, OSError, json.JSONDecodeError, UnicodeDecodeError):
            return None

    # 1. cmd_config.json & abconf_*.json
    main_cfg_files: List[Path] = []
    if ctx.cmd_config_path is not None and ctx.cmd_config_path.is_file():
        main_cfg_files.append(ctx.cmd_config_path)
    main_cfg_files.extend(ctx.abconf_files)
    for cfg_path in main_cfg_files:
        parsed = _read_dict(cfg_path)
        if parsed is None:
            continue
        res = scrub_astrbot_main_config(
            parsed,
            file_path=cfg_path.name,
            owner_ids=ctx.owner_ids,
            whitelist_groups=whitelist,
            platform_types=ctx.platform_types,
            excluded_plugins=excluded_plugins,
            extra_official_api_hosts=extra_hosts,
            astrbot_schema_secret_keys=schema_keys,
            app_dir=ctx.app_dir,
            custom_denylist=denylist,
        )
        harvest.harvested_secrets.update(res.harvested_secrets)
        harvest.relay_hosts.update(res.harvested_relay_hosts)
        harvest.os_usernames.update(res.harvested_os_usernames)

    # 2. Optional mcp_server.json
    mcp_path = ctx.data_dir / "mcp_server.json"
    if mcp_path.is_file():
        parsed = _read_dict(mcp_path)
        if parsed is not None:
            res = scrub_plugin_config(
                parsed,
                file_path="config/mcp_server.json",
                owner_ids=ctx.owner_ids,
                whitelist_groups=whitelist,
                platform_types=ctx.platform_types,
                extra_official_api_hosts=extra_hosts,
                custom_denylist=denylist,
            )
            harvest.harvested_secrets.update(res.harvested_secrets)
            harvest.relay_hosts.update(res.harvested_relay_hosts)
            harvest.os_usernames.update(res.harvested_os_usernames)

    # 3. Non-excluded plugin configs
    for plugin in ctx.summary.plugins:
        if plugin.effective_policy == "exclude":
            continue
        for cfg_file in ctx.plugin_config_files.get(plugin.plugin_id, []):
            parsed = _read_dict(cfg_file)
            if parsed is None:
                continue
            res = scrub_plugin_config(
                parsed,
                file_path=f"directories/config/{cfg_file.name}",
                plugin_dir=ctx.plugin_code_dirs.get(plugin.plugin_id),
                plugin_rule=ctx.matched_rules.get(plugin.plugin_id),
                owner_ids=ctx.owner_ids,
                whitelist_groups=whitelist,
                platform_types=ctx.platform_types,
                extra_official_api_hosts=extra_hosts,
                custom_denylist=denylist,
            )
            harvest.harvested_secrets.update(res.harvested_secrets)
            harvest.relay_hosts.update(res.harvested_relay_hosts)
            harvest.os_usernames.update(res.harvested_os_usernames)

    return harvest


def _find_astrbot_importer_root(app_dir: Path) -> Optional[Path]:
    """Return the Python root containing ``astrbot/core/backup/importer.py`` if present."""
    candidates = (
        app_dir,
        app_dir / "backend" / "app",
    )
    for root in candidates:
        importer_py = root / "astrbot" / "core" / "backup" / "importer.py"
        if importer_py.is_file():
            return root.resolve()
    return None


def _discover_astrbot_python_candidates(
    app_dir: Optional[Path],
    importer_root: Path,
) -> List[Path]:
    """Find AstrBot's sibling embedded Python / venv interpreters before ``sys.executable``."""
    raw_candidates: List[Path] = [
        importer_root.parent / "python" / "python.exe",
        importer_root.parent / "python" / "bin" / "python3",
        importer_root.parent / "python" / "bin" / "python",
        importer_root / ".venv" / "Scripts" / "python.exe",
        importer_root / ".venv" / "bin" / "python",
        importer_root / "venv" / "Scripts" / "python.exe",
        importer_root / "venv" / "bin" / "python",
        importer_root.parent / ".venv" / "Scripts" / "python.exe",
        importer_root.parent / ".venv" / "bin" / "python",
    ]
    if app_dir is not None:
        raw_candidates.extend(
            [
                app_dir / "backend" / "python" / "python.exe",
                app_dir / "backend" / "python" / "bin" / "python3",
                app_dir / "python" / "python.exe",
                app_dir / "python" / "bin" / "python3",
                app_dir / "python" / "bin" / "python",
                app_dir.parent / "python" / "python.exe",
                app_dir.parent / "python" / "bin" / "python3",
                app_dir.parent / "python" / "bin" / "python",
                app_dir / ".venv" / "Scripts" / "python.exe",
                app_dir / ".venv" / "bin" / "python",
                app_dir.parent / ".venv" / "Scripts" / "python.exe",
                app_dir.parent / ".venv" / "bin" / "python",
            ]
        )
    if not is_frozen():
        raw_candidates.append(Path(sys.executable))
    else:
        for host_py in ("python3", "python"):
            found = shutil.which(host_py)
            if found:
                raw_candidates.append(Path(found))

    seen: Set[str] = set()
    ordered: List[Path] = []
    for candidate in raw_candidates:
        try:
            if not candidate.is_file():
                continue
            key = os.path.normcase(str(candidate.resolve()))
        except OSError:
            continue
        if key not in seen:
            seen.add(key)
            ordered.append(candidate)
    return ordered


def _run_sandbox_importer_subprocess(
    *,
    zip_path: Path,
    importer_root: Path,
    sandbox_dir: Path,
    app_dir: Optional[Path] = None,
) -> Tuple[str, Optional[str]]:
    """Run an isolated subprocess invoking ``AstrBotImporter.pre_check()`` if available.

    Auto-detects AstrBot's sibling embedded Python / virtualenv before falling back to
    ``sys.executable``. Returns ``(status_label, error_message_or_none)``.
    """
    sandbox_data = sandbox_dir / "data"
    sandbox_data.mkdir(parents=True, exist_ok=True)
    probe_script = (
        "import asyncio, inspect, json, sys\n"
        "from pathlib import Path\n"
        f"MARKER = {_PROBE_JSON_MARKER!r}\n"
        "def emit(obj):\n"
        "    print(MARKER + json.dumps(obj, ensure_ascii=True), flush=True)\n"
        "try:\n"
        "    from astrbot.core.backup import importer as imp_mod\n"
        "except ModuleNotFoundError as exc:\n"
        "    emit({'status': 'skipped_missing_runtime_deps', 'detail': str(exc)})\n"
        "    sys.exit(0)\n"
        "except Exception as exc:\n"
        "    emit({'status': 'skipped_importer_load_error', 'detail': str(exc)})\n"
        "    sys.exit(0)\n"
        "zip_path = Path(sys.argv[1])\n"
        "sandbox_data = Path(sys.argv[2])\n"
        "importer_cls = getattr(imp_mod, 'AstrBotImporter', None)\n"
        "if importer_cls is None:\n"
        "    emit({'status': 'skipped_no_importer_class'})\n"
        "    sys.exit(0)\n"
        "pre_check_fn = getattr(importer_cls, 'pre_check', None)\n"
        "if callable(pre_check_fn):\n"
        "    try:\n"
        "        inst = importer_cls.__new__(importer_cls)\n"
        "        inst.main_db = None\n"
        "        inst.kb_manager = None\n"
        "        inst.config_path = str(sandbox_data / 'cmd_config.json')\n"
        "        inst.kb_root_dir = str(sandbox_data / 'knowledge_base')\n"
        "        res = inst.pre_check(str(zip_path))\n"
        "        if inspect.isawaitable(res):\n"
        "            res = asyncio.run(res)\n"
        "        if isinstance(res, dict):\n"
        "            valid = bool(res.get('valid', False))\n"
        "            can_import = bool(res.get('can_import', False))\n"
        "            err = str(res.get('error') or '')\n"
        "            ver_status = str(res.get('version_status') or '')\n"
        "            b_ver = str(res.get('backup_version') or '')\n"
        "            c_ver = str(res.get('current_version') or '')\n"
        "        else:\n"
        "            valid = bool(getattr(res, 'valid', False))\n"
        "            can_import = bool(getattr(res, 'can_import', False))\n"
        "            err = str(getattr(res, 'error', '') or '')\n"
        "            ver_status = str(getattr(res, 'version_status', '') or '')\n"
        "            b_ver = str(getattr(res, 'backup_version', '') or '')\n"
        "            c_ver = str(getattr(res, 'current_version', '') or '')\n"
        "        if not valid or not can_import:\n"
        "            detail = err or (\n"
        "                f'pre_check rejected archive (valid={valid}, can_import={can_import}, '\n"
        "                f'version_status={ver_status}, backup={b_ver}, current={c_ver})'\n"
        "            )\n"
        "            emit({'status': 'failed', 'detail': detail})\n"
        "            sys.exit(2)\n"
        "        emit({'status': 'passed', 'detail': f'pre_check ok ({ver_status})'})\n"
        "        sys.exit(0)\n"
        "    except Exception as exc:\n"
        "        emit({'status': 'failed', 'detail': str(exc)})\n"
        "        sys.exit(2)\n"
        "check_fn = getattr(importer_cls, 'validate_backup_file', None) or getattr(\n"
        "    importer_cls, 'check_backup_file', None\n"
        ")\n"
        "if callable(check_fn):\n"
        "    try:\n"
        "        sig = inspect.signature(check_fn)\n"
        "        if len(sig.parameters) == 1:\n"
        "            res = check_fn(str(zip_path))\n"
        "        else:\n"
        "            inst = importer_cls.__new__(importer_cls)\n"
        "            res = check_fn(inst, str(zip_path))\n"
        "        if inspect.isawaitable(res):\n"
        "            asyncio.run(res)\n"
        "        emit({'status': 'passed'})\n"
        "    except Exception as exc:\n"
        "        emit({'status': 'failed', 'detail': str(exc)})\n"
        "        sys.exit(2)\n"
        "else:\n"
        "    emit({'status': 'passed_module_loaded'})\n"
    )
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{importer_root}{os.pathsep}{existing_pp}" if existing_pp else str(importer_root)
    )
    env["ASTRBOT_ROOT"] = str(sandbox_dir)
    env["PYTHONIOENCODING"] = "utf-8"

    py_candidates = _discover_astrbot_python_candidates(app_dir, importer_root)
    if not py_candidates:
        return "skipped_no_python_interpreter", None
    last_skipped: Tuple[str, Optional[str]] = ("skipped_subprocess_error", None)

    for py_exe in py_candidates:
        try:
            proc = subprocess.run(
                [
                    str(py_exe),
                    "-c",
                    probe_script,
                    str(zip_path.resolve()),
                    str(sandbox_data.resolve()),
                ],
                cwd=str(sandbox_dir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return "failed", "Sandbox AstrBot import check timed out after 60s."
        except OSError as exc:
            last_skipped = (
                "skipped_subprocess_error",
                f"Unable to launch sandbox subprocess: {exc}",
            )
            continue

        payload: Optional[Dict[str, Any]] = None
        for line in reversed(proc.stdout.splitlines()):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith(_PROBE_JSON_MARKER):
                raw_json = stripped[len(_PROBE_JSON_MARKER) :]
                try:
                    parsed = json.loads(raw_json)
                    if isinstance(parsed, dict):
                        payload = parsed
                        break
                except json.JSONDecodeError:
                    continue

        if payload is None:
            stdout_lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            if stdout_lines:
                try:
                    parsed = json.loads(stdout_lines[-1])
                    if isinstance(parsed, dict):
                        payload = parsed
                except json.JSONDecodeError:
                    pass

        if payload is not None:
            status = str(payload.get("status") or "unknown")
            detail = str(payload.get("detail") or "")
            if status == "failed":
                return "failed", f"Sandbox AstrBot import validation failed: {detail}"
            if status == "skipped_missing_runtime_deps":
                last_skipped = (status, None)
                continue
            return status, None

        if proc.returncode != 0:
            stderr_tail = (proc.stderr or "").strip()[-300:]
            return "failed", f"Sandbox import subprocess exited {proc.returncode}: {stderr_tail}"
        return "passed", None

    return last_skipped


class AstrBotAdapter(ArchiveAdapter):
    """Deep-sanitization ``ArchiveAdapter`` for multi-platform AstrBot installations."""

    def __init__(
        self,
        *,
        rule_registry: Optional[PluginRuleRegistry] = None,
        user_rule_dirs: Sequence[Path] = (),
    ) -> None:
        self._rule_registry = rule_registry
        self._user_rule_dirs = tuple(Path(p) for p in user_rule_dirs)
        self._last_harvest_by_archive: Dict[str, _InMemoryAuditHarvest] = {}

    @property
    def adapter_id(self) -> str:
        return "astrbot"

    def discover(
        self,
        cfg: DeadmanConfig,
        *,
        include_private_chats: bool = False,
    ) -> DiscoverySummary:
        """Inspect AstrBot ``data_dir`` strictly read-only without exposing raw owner IDs."""
        return discover_astrbot(
            cfg,
            registry=self._rule_registry,
            user_rule_dirs=self._user_rule_dirs,
            include_private_chats=include_private_chats,
        )

    def build(
        self,
        cfg: DeadmanConfig,
        workdir: Path,
        output_dir: Path,
        progress_cb: Optional[Callable[..., None]] = None,
    ) -> BuildResult:
        """Build a clean official AstrBot ``version="1.1"`` ZIP64 archive & handover bundle."""
        _emit_progress(progress_cb, "discover", "Inspecting AstrBot installation read-only")
        ctx = discover_astrbot_context(
            cfg,
            registry=self._rule_registry,
            user_rule_dirs=self._user_rule_dirs,
        )
        if not ctx.data_dir.is_dir():
            raise FileNotFoundError(f"AstrBot data_dir does not exist: {ctx.data_dir}")

        workdir_path = Path(workdir).resolve()
        output_path = Path(output_dir).resolve()
        workdir_path.mkdir(parents=True, exist_ok=True)
        output_path.mkdir(parents=True, exist_ok=True)

        _emit_progress(progress_cb, "preflight", "Checking free disk space")
        included_bytes = _estimate_included_bytes(ctx)
        if ctx.summary.estimated_size_bytes > 0:
            included_bytes = min(included_bytes, ctx.summary.estimated_size_bytes)
        for label, directory in (("workdir", workdir_path), ("output_dir", output_path)):
            ok_space, free_bytes, needed_bytes = check_free_disk_space(
                directory,
                included_bytes,
                multiplier=2.5,
            )
            if not ok_space:
                raise DiskSpaceError(
                    errno.ENOSPC,
                    f"Insufficient free disk space in {label} '{directory}': "
                    f"need {needed_bytes} bytes, only {free_bytes} bytes available.",
                )

        excluded_plugins = _collect_excluded_plugin_names(ctx, cfg)
        (
            private_policy,
            private_whitelist,
            retained_umos,
            retained_sids,
            retained_webchat_cids,
            retained_chats,
            retained_pairs,
            explicit_bare_retained_sids,
        ) = _compute_retained_private_sets(ctx, cfg)
        salt = hashlib.sha256(
            f"astrbot-deadman:{cfg.profile.bot_name}:{ctx.astrbot_version}".encode("utf-8")
        ).hexdigest()[:32]

        scrub_ctx = ScrubContext(
            owner_ids=set(ctx.owner_ids),
            whitelist_groups=set(cfg.archive.astrbot.whitelist_groups)
            | set(ctx.whitelisted_group_ids),
            private_chat_policy=private_policy,
            private_whitelist=set(private_whitelist),
            retained_private_umos=set(retained_umos),
            retained_private_session_ids=set(retained_sids),
            retained_webchat_cids=set(retained_webchat_cids),
            platform_types=dict(ctx.platform_types),
            excluded_plugins=set(excluded_plugins),
            custom_denylist=list(cfg.archive.custom_denylist),
            extra_official_api_hosts=set(cfg.archive.astrbot.extra_official_api_hosts),
            salt=salt,
            plugin_rules=dict(ctx.matched_rules),
            include_media_cache=bool(cfg.archive.astrbot.include_media_cache),
        )
        if hasattr(scrub_ctx, "private_only_session_ids"):
            scrub_ctx.private_only_session_ids.update(
                getattr(ctx, "private_only_session_ids", set())
            )
        if hasattr(scrub_ctx, "webchat_cids"):
            scrub_ctx.webchat_cids.update(getattr(ctx, "webchat_cids", set()))
        if hasattr(scrub_ctx, "invalidate_scrub_cache"):
            scrub_ctx.invalidate_scrub_cache()
        forbidden_identities: Set[str] = (
            set(scrub_ctx.forbidden_identities())
            if hasattr(scrub_ctx, "forbidden_identities")
            else set(scrub_ctx.owner_ids)
        )
        schema_keys = extract_astrbot_schema_secret_keys(ctx.app_dir)

        all_redactions: List[RedactionEntry] = []
        harvested_secrets: Set[str] = set()
        harvested_relay_hosts: Set[str] = set()
        harvested_os_usernames: Set[str] = set()
        dropped_private_umos: Set[str] = set()

        temp_dir = Path(tempfile.mkdtemp(prefix="astrbot_build_", dir=str(workdir_path)))
        try:
            staging_dir = temp_dir / "staging"
            staging_dir.mkdir(parents=True, exist_ok=True)

            # 1. Core, multi-profile abconf_*.json, and plugin configs FIRST so all
            #    harvested secrets, relay hosts, and OS usernames feed into DB/KB/plugin scrubbing.
            _emit_progress(progress_cb, "config", "Scrubbing core, profile, and plugin configs")
            staged_config_files: List[Path] = []

            if ctx.cmd_config_path is not None and ctx.cmd_config_path.is_file():
                ensure_within_root(ctx.cmd_config_path, ctx.data_dir)
                cmd_dst = staging_dir / "config" / "cmd_config.json"
                cmd_res = scrub_config_file(
                    ctx.cmd_config_path,
                    cmd_dst,
                    archive_rel_path="config/cmd_config.json",
                    is_main_config=True,
                    owner_ids=forbidden_identities,
                    whitelist_groups=scrub_ctx.whitelist_groups,
                    platform_types=scrub_ctx.platform_types,
                    excluded_plugins=scrub_ctx.excluded_plugins,
                    extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                    astrbot_schema_secret_keys=schema_keys,
                    app_dir=ctx.app_dir,
                    custom_denylist=scrub_ctx.custom_denylist,
                    salt=scrub_ctx.salt,
                    private_chat_policy=private_policy,
                    private_whitelist=private_whitelist,
                    retained_private_umos=scrub_ctx.retained_private_umos,
                )
                staged_config_files.append(cmd_dst)
                all_redactions.extend(cmd_res.redactions)
                harvested_secrets.update(cmd_res.harvested_secrets)
                harvested_relay_hosts.update(cmd_res.harvested_relay_hosts)
                harvested_os_usernames.update(cmd_res.harvested_os_usernames)

            mcp_src = ctx.data_dir / "mcp_server.json"
            if mcp_src.is_file():
                try:
                    ensure_within_root(mcp_src, ctx.data_dir)
                    mcp_dst = staging_dir / "config" / "mcp_server.json"
                    mcp_res = scrub_config_file(
                        mcp_src,
                        mcp_dst,
                        archive_rel_path="config/mcp_server.json",
                        is_main_config=False,
                        owner_ids=forbidden_identities,
                        whitelist_groups=scrub_ctx.whitelist_groups,
                        platform_types=scrub_ctx.platform_types,
                        extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                        custom_denylist=scrub_ctx.custom_denylist,
                        salt=scrub_ctx.salt,
                        private_chat_policy=private_policy,
                        private_whitelist=private_whitelist,
                        retained_private_umos=scrub_ctx.retained_private_umos,
                        strict_json=True,
                    )
                    staged_config_files.append(mcp_dst)
                    all_redactions.extend(mcp_res.redactions)
                    harvested_secrets.update(mcp_res.harvested_secrets)
                    harvested_relay_hosts.update(mcp_res.harvested_relay_hosts)
                    harvested_os_usernames.update(mcp_res.harvested_os_usernames)
                except SecurityPathError:
                    logger.warning("Skipping mcp_server.json symlink escaping data_dir.")
                except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                    logger.warning("Skipping corrupt/unreadable mcp_server.json: %s", exc)

            _emit_progress(progress_cb, "plugin_configs", "Scrubbing profile and plugin configs")
            for ab_file in ctx.abconf_files:
                try:
                    ensure_within_root(ab_file, ctx.data_dir)
                except SecurityPathError:
                    continue
                rel = f"directories/config/{ab_file.name}"
                ab_dst = staging_dir / rel
                try:
                    ab_res = scrub_config_file(
                        ab_file,
                        ab_dst,
                        archive_rel_path=rel,
                        is_main_config=True,
                        owner_ids=forbidden_identities,
                        whitelist_groups=scrub_ctx.whitelist_groups,
                        platform_types=scrub_ctx.platform_types,
                        excluded_plugins=scrub_ctx.excluded_plugins,
                        extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                        astrbot_schema_secret_keys=schema_keys,
                        app_dir=ctx.app_dir,
                        custom_denylist=scrub_ctx.custom_denylist,
                        salt=scrub_ctx.salt,
                        private_chat_policy=private_policy,
                        private_whitelist=private_whitelist,
                        retained_private_umos=scrub_ctx.retained_private_umos,
                        strict_json=True,
                    )
                except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                    logger.warning(
                        "Skipping corrupt/unreadable profile config %s: %s",
                        ab_file.name,
                        exc,
                    )
                    continue
                staged_config_files.append(ab_dst)
                all_redactions.extend(ab_res.redactions)
                harvested_secrets.update(ab_res.harvested_secrets)
                harvested_relay_hosts.update(ab_res.harvested_relay_hosts)
                harvested_os_usernames.update(ab_res.harvested_os_usernames)

            for plugin in ctx.summary.plugins:
                if plugin.effective_policy == "exclude":
                    continue
                for cfg_file in ctx.plugin_config_files.get(plugin.plugin_id, []):
                    try:
                        ensure_within_root(cfg_file, ctx.data_dir)
                    except SecurityPathError:
                        continue
                    rel = f"directories/config/{cfg_file.name}"
                    p_dst = staging_dir / rel
                    try:
                        p_res = scrub_config_file(
                            cfg_file,
                            p_dst,
                            archive_rel_path=rel,
                            is_main_config=False,
                            plugin_dir=ctx.plugin_code_dirs.get(plugin.plugin_id),
                            plugin_rule=ctx.matched_rules.get(plugin.plugin_id),
                            owner_ids=forbidden_identities,
                            whitelist_groups=scrub_ctx.whitelist_groups,
                            platform_types=scrub_ctx.platform_types,
                            extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                            custom_denylist=scrub_ctx.custom_denylist,
                            salt=scrub_ctx.salt,
                            private_chat_policy=private_policy,
                            private_whitelist=private_whitelist,
                            retained_private_umos=scrub_ctx.retained_private_umos,
                            strict_json=True,
                        )
                    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                        logger.warning(
                            "Skipping corrupt/unreadable plugin config %s: %s",
                            cfg_file.name,
                            exc,
                        )
                        continue
                    staged_config_files.append(p_dst)
                    all_redactions.extend(p_res.redactions)
                    harvested_secrets.update(p_res.harvested_secrets)
                    harvested_relay_hosts.update(p_res.harvested_relay_hosts)
                    harvested_os_usernames.update(p_res.harvested_os_usernames)

            # Populate ScrubContext with filtered non-numeric secrets, relay hosts, and OS users
            # BEFORE scrubbing main_db, KBs, plugins, and plugin_data!
            filtered_secrets = _filter_harvested_secrets(harvested_secrets)
            filtered_relay_hosts = _filter_relay_hosts(
                harvested_relay_hosts,
                cfg.archive.astrbot.extra_official_api_hosts,
            )
            filtered_os_usernames = _filter_os_usernames(harvested_os_usernames)

            scrub_ctx.harvested_secrets.update(filtered_secrets)
            scrub_ctx.harvested_os_usernames.update(filtered_os_usernames)
            if hasattr(scrub_ctx, "os_usernames"):
                scrub_ctx.os_usernames.update(filtered_os_usernames)
            if hasattr(scrub_ctx, "relay_hosts"):
                scrub_ctx.relay_hosts.update(filtered_relay_hosts)
            if hasattr(scrub_ctx, "harvested_relay_hosts"):
                scrub_ctx.harvested_relay_hosts.update(filtered_relay_hosts)
            if hasattr(scrub_ctx, "invalidate_scrub_cache"):
                scrub_ctx.invalidate_scrub_cache()

            ordered_secrets = sorted(filtered_secrets, key=len, reverse=True)
            relay_patterns = _compile_relay_host_patterns(filtered_relay_hosts)

            # Eliminate any cross-config occurrences of harvested secrets or relay hosts.
            _post_scrub_staged_json_files(
                staged_config_files,
                ordered_secrets=ordered_secrets,
                relay_patterns=relay_patterns,
            )

            # 2. Main database -> databases/main_db.json (now receives harvested secrets & relays!)
            _emit_progress(progress_cb, "main_db", "Sanitizing AstrBot main database")
            schema_version = _detect_main_db_schema_version(ctx.main_db_path, ctx.astrbot_version)
            main_db_tables: Dict[str, List[Dict[str, Any]]] = {}
            if ctx.main_db_path is not None and ctx.main_db_path.is_file():
                ensure_within_root(ctx.main_db_path, ctx.data_dir)
                main_res = scrub_main_db(ctx.main_db_path, ctx=scrub_ctx, workdir=temp_dir)
                main_db_tables = _finalize_main_db_tables(
                    main_res.tables,
                    scrub_ctx,
                    ordered_secrets=ordered_secrets,
                    relay_patterns=relay_patterns,
                )
                dropped_private_umos.update(main_res.dropped_private_umos)

            _atomic_write_text(
                staging_dir / "databases" / "main_db.json",
                json.dumps(main_db_tables, indent=2, ensure_ascii=False) + "\n",
            )

            # 3. Knowledge base -> databases/kb_metadata.json & databases/kb_<id>/...
            _emit_progress(progress_cb, "knowledge_base", "Sanitizing knowledge base databases")
            exported_kb_ids = _stage_knowledge_bases(
                ctx=ctx,
                staging_dir=staging_dir,
                scrub_ctx=scrub_ctx,
                workdir=temp_dir,
                ordered_secrets=ordered_secrets,
                relay_patterns=relay_patterns,
            )
            kb_exported_count = len(exported_kb_ids)

            # Initialize per-plugin dispositions in discovery order before staging data & code.
            plugin_dispositions: Dict[str, Dict[str, Any]] = {
                plugin.plugin_id: {"policy": plugin.effective_policy}
                for plugin in ctx.summary.plugins
            }

            # 4. Plugin data directories -> directories/plugin_data/<name>/... (strict 4-tier)
            _emit_progress(progress_cb, "plugin_data", "Applying 4-tier plugin data policies")
            for plugin in ctx.summary.plugins:
                pid = plugin.plugin_id
                policy = plugin.effective_policy
                src_data = ctx.plugin_data_dirs.get(pid)
                if src_data is not None and src_data.is_dir():
                    try:
                        ensure_within_root(src_data, ctx.data_dir)
                    except SecurityPathError:
                        src_data = None
                dir_name = src_data.name if src_data is not None else pid
                dst_data = staging_dir / "directories" / "plugin_data" / dir_name
                data_rep = scrub_plugin_data(
                    pid,
                    policy,
                    src_data,
                    dst_data,
                    ctx=scrub_ctx,
                    rule=ctx.matched_rules.get(pid),
                    allowed_root=ctx.data_dir,
                )
                if dst_data.is_dir() and not any(dst_data.rglob("*")):
                    shutil.rmtree(dst_data, ignore_errors=True)
                plugin_dispositions[pid]["data_action"] = data_rep.action
                plugin_dispositions[pid]["data_files"] = data_rep.files_copied
                plugin_dispositions[pid]["sqlite_scrubbed"] = data_rep.sqlite_scrubbed

            # Sync harvested indicators from main_db, KBs, and plugin_data before staging extras.
            harvested_secrets.update(scrub_ctx.harvested_secrets)
            if hasattr(scrub_ctx, "harvested_relay_hosts"):
                harvested_relay_hosts.update(scrub_ctx.harvested_relay_hosts)
            harvested_os_usernames.update(scrub_ctx.harvested_os_usernames)

            # 5. Optional directories/t2i_templates/ & directories/skills/
            _emit_progress(progress_cb, "extras", "Staging t2i_templates and skills")
            for extra_name in ("t2i_templates", "skills"):
                _stage_extra_directory(
                    src_dir=ctx.data_dir / extra_name,
                    root_dir=ctx.data_dir,
                    dst_dir=staging_dir / "directories" / extra_name,
                    archive_prefix=f"directories/{extra_name}",
                    scrub_ctx=scrub_ctx,
                    redactions=all_redactions,
                    harvested_secrets=harvested_secrets,
                    harvested_relay_hosts=harvested_relay_hosts,
                    harvested_os_usernames=harvested_os_usernames,
                )

            # Merge all redactions & harvested indicators discovered across DB, KB, plugin_data,
            # and extras, then refresh filtered sets BEFORE scrubbing plugin code so scrubber
            # and auditor operate on the exact same signal sets (zero build-stage harvest skew).
            all_redactions.extend(scrub_ctx.redactions)
            harvested_secrets.update(scrub_ctx.harvested_secrets)
            if hasattr(scrub_ctx, "harvested_relay_hosts"):
                harvested_relay_hosts.update(scrub_ctx.harvested_relay_hosts)
            harvested_os_usernames.update(scrub_ctx.harvested_os_usernames)

            filtered_secrets = _filter_harvested_secrets(harvested_secrets)
            filtered_relay_hosts = _filter_relay_hosts(
                harvested_relay_hosts,
                cfg.archive.astrbot.extra_official_api_hosts,
            )
            filtered_os_usernames = _filter_os_usernames(harvested_os_usernames)

            scrub_ctx.harvested_secrets.update(filtered_secrets)
            scrub_ctx.harvested_os_usernames.update(filtered_os_usernames)
            if hasattr(scrub_ctx, "os_usernames"):
                scrub_ctx.os_usernames.update(filtered_os_usernames)
            if hasattr(scrub_ctx, "relay_hosts"):
                scrub_ctx.relay_hosts.update(filtered_relay_hosts)
            if hasattr(scrub_ctx, "harvested_relay_hosts"):
                scrub_ctx.harvested_relay_hosts.update(filtered_relay_hosts)
            if hasattr(scrub_ctx, "invalidate_scrub_cache"):
                scrub_ctx.invalidate_scrub_cache()

            # 6. Plugin code directories -> directories/plugins/<name>/...
            _emit_progress(progress_cb, "plugins", "Sanitizing plugin code directories")
            try:
                code_fn_params = inspect.signature(sanitize_plugin_code_dir).parameters
            except (TypeError, ValueError):
                code_fn_params = {}
            for plugin in ctx.summary.plugins:
                pid = plugin.plugin_id
                policy = plugin.effective_policy
                if policy == "exclude":
                    continue
                src_code = ctx.plugin_code_dirs.get(pid)
                if src_code is not None and src_code.is_dir():
                    try:
                        ensure_within_root(src_code, ctx.data_dir)
                    except SecurityPathError:
                        continue
                    dst_code = staging_dir / "directories" / "plugins" / src_code.name
                    code_kwargs: Dict[str, Any] = {
                        "policy": policy,
                        "include_media_cache": bool(cfg.archive.astrbot.include_media_cache),
                    }
                    if "os_usernames" in code_fn_params:
                        code_kwargs["os_usernames"] = filtered_os_usernames
                    elif "harvested_os_usernames" in code_fn_params:
                        code_kwargs["harvested_os_usernames"] = filtered_os_usernames
                    if "harvested_secrets" in code_fn_params:
                        code_kwargs["harvested_secrets"] = filtered_secrets
                    if "relay_hosts" in code_fn_params:
                        code_kwargs["relay_hosts"] = filtered_relay_hosts
                    if "owner_ids" in code_fn_params:
                        code_kwargs["owner_ids"] = scrub_ctx.forbidden_identities()
                    if "allowed_root" in code_fn_params:
                        code_kwargs["allowed_root"] = ctx.data_dir
                    if "ctx" in code_fn_params:
                        code_kwargs["ctx"] = scrub_ctx
                    code_rep = sanitize_plugin_code_dir(
                        pid,
                        src_code,
                        dst_code,
                        **code_kwargs,
                    )
                    _enforce_clean_plugin_code_dir(
                        dst_code,
                        os_usernames=filtered_os_usernames,
                    )
                    plugin_dispositions[pid]["code_files"] = code_rep.files_copied
                    plugin_dispositions[pid]["code_skipped"] = code_rep.files_skipped

            # 7. Build official AstrBot v1.1 manifest.json (AstrBotImporter.pre_check compatible).
            _emit_progress(progress_cb, "manifest", "Generating manifest.json (v1.1)")
            exported_at_iso = format_utc_datetime(utc_now()) or ""
            ordered_members: List[Tuple[str, Path]] = []
            for path in sorted(staging_dir.rglob("*")):
                if not path.is_file():
                    continue
                rel_posix = path.relative_to(staging_dir).as_posix()
                if rel_posix == "manifest.json":
                    continue
                ordered_members.append((rel_posix, path))

            checksums_map: Dict[str, str] = {}
            total_uncompressed_bytes = 0
            for rel_posix, fpath in ordered_members:
                checksums_map[rel_posix] = f"sha256:{compute_file_sha256(fpath)}"
                total_uncompressed_bytes += fpath.stat().st_size

            dirs_root = staging_dir / "directories"
            present_directories = (
                sorted(
                    d.name
                    for d in dirs_root.iterdir()
                    if d.is_dir() and any(p.is_file() for p in d.rglob("*"))
                )
                if dirs_root.is_dir()
                else []
            )
            config_files = [rel for rel, _ in ordered_members if rel.startswith("config/")]

            main_db_row_counts: Dict[str, int] = {
                tbl: len(rows) for tbl, rows in sorted(main_db_tables.items())
            }
            kb_meta_table_names: List[str] = []
            kb_meta_row_counts: Dict[str, int] = {}
            kb_meta_has_rows = False
            kb_meta_staged = staging_dir / "databases" / "kb_metadata.json"
            if kb_meta_staged.is_file():
                try:
                    kb_meta_loaded = json.loads(kb_meta_staged.read_text(encoding="utf-8"))
                    if isinstance(kb_meta_loaded, Mapping):
                        kb_meta_table_names = sorted(str(k) for k in kb_meta_loaded.keys())
                        kb_meta_row_counts = {
                            str(k): len(v) if isinstance(v, list) else 0
                            for k, v in sorted(kb_meta_loaded.items())
                        }
                        kb_meta_has_rows = bool(kb_meta_row_counts.get("knowledge_bases"))
                except (OSError, json.JSONDecodeError):
                    pass

            kb_document_tables: Dict[str, str] = {
                kb_id: "documents" for kb_id in sorted(exported_kb_ids)
            }
            manifest_tables: Dict[str, Any] = {
                "main_db": sorted(main_db_tables.keys()),
                "kb_metadata": kb_meta_table_names,
                "kb_documents": kb_document_tables,
            }

            has_config = (
                "config/cmd_config.json" in checksums_map
                or "config/mcp_server.json" in checksums_map
            )
            has_knowledge_bases = bool(kb_document_tables) or kb_meta_has_rows

            whitelisted_group_count = sum(1 for g in ctx.summary.groups if g.whitelisted)
            anonymized_group_count = sum(1 for g in ctx.summary.groups if not g.whitelisted)
            retained_private_chat_count = (
                0
                if private_policy == "strip_all"
                else (
                    len(retained_chats)
                    if retained_chats
                    else len(scrub_ctx.retained_private_umos)
                )
            )
            manifest_obj: Dict[str, Any] = {
                "version": "1.1",
                "astrbot_version": ctx.astrbot_version,
                "exported_at": exported_at_iso,
                "origin": "exported",
                "has_knowledge_bases": has_knowledge_bases,
                "has_config": has_config,
                "schema_version": schema_version,
                "tables": manifest_tables,
                "files": config_files,
                "directories": present_directories,
                "checksums": checksums_map,
                "statistics": {
                    "main_db": main_db_row_counts,
                    "kb_metadata": kb_meta_row_counts,
                    "total_files": len(ordered_members),
                    "total_bytes": total_uncompressed_bytes,
                    "main_db_tables": len(main_db_tables),
                    "main_db_rows": sum(len(rows) for rows in main_db_tables.values()),
                    "kb_count": kb_exported_count,
                    "plugins_total": len(ctx.summary.plugins),
                    "plugins_included": sum(
                        1 for p in ctx.summary.plugins if p.effective_policy != "exclude"
                    ),
                    "plugins_excluded": sum(
                        1 for p in ctx.summary.plugins if p.effective_policy == "exclude"
                    ),
                    "plugins_held_back": sum(
                        1 for p in ctx.summary.plugins if p.effective_policy == "holdback"
                    ),
                    "redaction_count": len(all_redactions),
                    "whitelisted_group_count": whitelisted_group_count,
                    "anonymized_group_count": anonymized_group_count,
                    "private_chat_policy": private_policy,
                    "retained_private_chat_count": retained_private_chat_count,
                },
            }
            manifest_path = staging_dir / "manifest.json"
            _atomic_write_text(
                manifest_path,
                json.dumps(manifest_obj, indent=2, ensure_ascii=False) + "\n",
            )

            # 9. Write ZIP64 archive (strictly no duplicate members).
            archive_base_name = Path(cfg.archive.archive_name).name or "continuity-backup.zip"
            final_zip_path = output_path / archive_base_name
            _emit_progress(progress_cb, "zip", f"Writing ZIP64 archive '{archive_base_name}'")
            _write_zip64_from_staging(staging_dir, ordered_members, manifest_path, final_zip_path)
            full_archive_sha256 = compute_file_sha256(final_zip_path)

            # 10. Apply split-archive threshold (cleaning stale .partNNN siblings first).
            _emit_progress(progress_cb, "split", "Checking archive split threshold")
            for stale_part in output_path.glob(f"{archive_base_name}.part*"):
                if _PART_SUFFIX_RE.search(stale_part.name):
                    try:
                        stale_part.unlink(missing_ok=True)
                    except OSError:
                        pass

            max_single_mib = int(cfg.archive.max_single_file_mib)
            split_size_mib = int(cfg.archive.split_size_mib)
            if max_single_mib > 0 and split_size_mib > 0:
                archive_files, is_split = split_archive_if_needed(
                    final_zip_path,
                    max_single_mib=max_single_mib,
                    split_size_mib=split_size_mib,
                )
            else:
                # Allow test overrides with max_single_file_mib=0 to force multi-part output.
                forced_bytes = (
                    split_size_mib * 1024 * 1024
                    if split_size_mib > 0
                    else max(1, (final_zip_path.stat().st_size + 1) // 2)
                )
                archive_files, is_split = _split_archive_forced_tiny(final_zip_path, forced_bytes)

            if is_split:
                try:
                    final_zip_path.unlink(missing_ok=True)
                except OSError:
                    pass

            # 11. Write SHA256SUMS.txt (dual per-part + full-ZIP hash when split) & RESTORE-GUIDE.
            checksums_name = Path(cfg.archive.checksums_name).name or "SHA256SUMS.txt"
            audit_report_name = Path(cfg.archive.audit_report_name).name or "audit-report.json"
            restore_guide_name = Path(cfg.archive.restore_guide_name).name or "RESTORE-GUIDE.md"

            checksums_path = output_path / checksums_name
            audit_report_path = output_path / audit_report_name
            restore_guide_path = output_path / restore_guide_name

            write_checksums_file(
                checksums_path,
                archive_files,
                full_archive_name=archive_base_name if is_split else None,
                full_archive_sha256=full_archive_sha256 if is_split else None,
            )

            guide_md = generate_restore_guide(
                discovery=ctx.summary,
                redactions=all_redactions,
                language=cfg.profile.language,
                bot_name=cfg.profile.bot_name,
                brand_name=cfg.profile.brand_name,
                astrbot_version=ctx.astrbot_version,
                archive_name=archive_base_name,
                artifacts=archive_files,
                is_split=is_split,
                encrypted=False,
                checksums_filename=checksums_name,
                generated_at_utc=exported_at_iso,
                archive_sha256=full_archive_sha256,
                anonymized_group_count=anonymized_group_count,
                private_chat_policy=private_policy,
                retained_private_chats=retained_chats,
                retained_private_chat_count=retained_private_chat_count,
            )
            _atomic_write_text(restore_guide_path, guide_md)

            # Retain ephemeral harvest strictly in memory for audit() without touching disk.
            primary_key = str(archive_files[0].resolve(strict=False))
            self._last_harvest_by_archive[primary_key] = _InMemoryAuditHarvest(
                harvested_secrets=_filter_harvested_secrets(harvested_secrets),
                relay_hosts=_filter_relay_hosts(
                    harvested_relay_hosts,
                    cfg.archive.astrbot.extra_official_api_hosts,
                ),
                os_usernames=_filter_os_usernames(harvested_os_usernames),
                dropped_private_umos=set(dropped_private_umos),
                excluded_plugins=set(excluded_plugins),
                retained_private_umos=set(scrub_ctx.retained_private_umos),
                retained_private_session_ids=set(scrub_ctx.retained_private_session_ids),
                retained_webchat_cids=set(scrub_ctx.retained_webchat_cids),
                retained_private_pairs=set(retained_pairs),
                explicit_bare_retained_sids=set(explicit_bare_retained_sids),
            )

            stats: Dict[str, Any] = {
                "astrbot_version": ctx.astrbot_version,
                "version_source": ctx.version_source,
                "schema_version": schema_version,
                "full_archive_name": archive_base_name,
                "full_archive_sha256": full_archive_sha256,
                "archive_sha256": full_archive_sha256,
                "part_count": len(archive_files),
                "total_files": len(ordered_members),
                "total_bytes": total_uncompressed_bytes,
                "main_db_tables": len(main_db_tables),
                "main_db_rows": sum(len(rows) for rows in main_db_tables.values()),
                "kb_count": kb_exported_count,
                "redaction_count": len(all_redactions),
                "whitelisted_group_count": whitelisted_group_count,
                "anonymized_group_count": anonymized_group_count,
                "private_chat_policy": private_policy,
                "retained_private_chat_count": retained_private_chat_count,
                "plugin_dispositions": plugin_dispositions,
            }

            _emit_progress(progress_cb, "done", f"Built {archive_base_name}")
            return BuildResult(
                adapter_id=self.adapter_id,
                artifacts=list(archive_files),
                primary_archive=archive_files[0],
                is_split=is_split,
                encrypted=False,
                checksums_path=checksums_path,
                audit_report_path=audit_report_path,
                restore_guide_path=restore_guide_path,
                redaction_manifest=all_redactions,
                stats=stats,
            )
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def audit(self, result: BuildResult, cfg: DeadmanConfig, workdir: Path) -> AuditReport:
        """Run all 7 independent ``ZeroLeakAuditor`` gates and write ``audit-report.json``."""
        ctx = discover_astrbot_context(
            cfg,
            registry=self._rule_registry,
            user_rule_dirs=self._user_rule_dirs,
        )
        source_harvest = _harvest_source_audit_signals(ctx, cfg)

        (
            private_policy,
            _private_wl,
            retained_umos,
            _retained_sids_all,
            retained_webchat_cids,
            _retained_chats,
            retained_pairs,
            explicit_bare_retained_sids,
        ) = _compute_retained_private_sets(ctx, cfg)

        primary_key = str(Path(result.primary_archive).resolve(strict=False))
        # Pop cached ephemeral harvest so raw harvested secrets are never retained in RAM!
        cached = self._last_harvest_by_archive.pop(primary_key, None)

        harvested_secrets = set(source_harvest.harvested_secrets)
        relay_hosts = set(source_harvest.relay_hosts)
        os_usernames = set(source_harvest.os_usernames)
        private_umos = set(ctx.private_umos) | set(source_harvest.dropped_private_umos)
        excluded_plugins = set(source_harvest.excluded_plugins)

        if cached is not None:
            harvested_secrets.update(cached.harvested_secrets)
            relay_hosts.update(cached.relay_hosts)
            os_usernames.update(cached.os_usernames)
            private_umos.update(cached.dropped_private_umos)
            excluded_plugins.update(cached.excluded_plugins)
            if private_policy != "strip_all":
                retained_umos.update(cached.retained_private_umos)
                retained_webchat_cids.update(cached.retained_webchat_cids)
                retained_pairs.update(cached.retained_private_pairs)
                explicit_bare_retained_sids.update(cached.explicit_bare_retained_sids)

        webchat_cids = set(getattr(ctx, "webchat_cids", set()))
        raw_private_only = getattr(ctx, "private_only_session_ids", None)
        if raw_private_only is not None:
            private_only_sids = set(raw_private_only)
            effective_private_sids = webchat_cids | private_only_sids
        else:
            private_only_sids = set()
            effective_private_sids = set(ctx.private_session_ids)

        audit_ctx = AuditContext(
            owner_ids=set(ctx.owner_ids),
            private_umos=private_umos,
            private_session_ids=effective_private_sids,
            webchat_cids=webchat_cids,
            private_only_session_ids=private_only_sids,
            private_chat_policy=private_policy,
            platform_types=dict(ctx.platform_types),
            retained_private_umos=retained_umos,
            retained_private_session_ids=set(explicit_bare_retained_sids),
            retained_webchat_cids=retained_webchat_cids,
            retained_private_pairs=retained_pairs,
            harvested_secrets=_filter_harvested_secrets(harvested_secrets),
            relay_hosts=_filter_relay_hosts(
                relay_hosts,
                cfg.archive.astrbot.extra_official_api_hosts,
            ),
            os_usernames=_filter_os_usernames(os_usernames),
            excluded_plugins=excluded_plugins,
            custom_denylist=list(cfg.archive.custom_denylist),
            whitelisted_group_ids=set(ctx.whitelisted_group_ids)
            | set(cfg.archive.astrbot.whitelist_groups),
            require_manifest=True,
        )

        archive_target: Any
        if result.is_split:
            parts = _extract_ordered_split_parts(result)
            archive_target = parts if parts else result.primary_archive
        else:
            archive_target = result.primary_archive

        auditor = ZeroLeakAuditor()
        report = auditor.audit(
            archive_target,
            audit_ctx,
            workdir=Path(workdir),
            encrypted=result.encrypted,
        )

        if result.audit_report_path:
            _atomic_write_text(
                result.audit_report_path,
                json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
            )
        return report

    def verify_restore(
        self,
        result: BuildResult,
        cfg: DeadmanConfig,
        workdir: Path,
    ) -> VerifyResult:
        """Verify checksums, split reassembly, ZIP CRC, manifest, main_db, SQLite, and sandbox."""
        workdir_path = Path(workdir).resolve()
        workdir_path.mkdir(parents=True, exist_ok=True)
        temp_dir = Path(tempfile.mkdtemp(prefix="astrbot_verify_", dir=str(workdir_path)))
        errors: List[str] = []
        checks: Dict[str, Any] = {
            "checksums_present": False,
            "checksums_matched": False,
            "reassembled": False,
            "zip_crc_ok": False,
            "manifest_valid": False,
            "main_db_valid": False,
            "extracted_files": 0,
            "sqlite_checked": 0,
            "sandbox_import": "not_run",
        }

        try:
            # 1. Verify SHA256SUMS.txt & reassemble split parts if needed.
            expected_hashes: Dict[str, str] = {}
            if result.checksums_path.is_file():
                checks["checksums_present"] = True
                expected_hashes = parse_checksums_file(result.checksums_path)
            else:
                errors.append(f"Missing checksums file: {result.checksums_path}")

            zip_path: Optional[Path] = None
            checksums_ok = bool(expected_hashes)

            if result.is_split:
                parts = _extract_ordered_split_parts(result)
                if not parts:
                    errors.append("Split archive flag is True, but no .partNNN files were found.")
                    checksums_ok = False
                else:
                    for part in parts:
                        if not part.is_file():
                            errors.append(f"Missing split archive part: {part}")
                            checksums_ok = False
                            continue
                        actual = compute_file_sha256(part)
                        expected = expected_hashes.get(part.name)
                        if not expected:
                            errors.append(f"Split part '{part.name}' missing from SHA256SUMS.txt.")
                            checksums_ok = False
                        elif not hmac.compare_digest(actual, expected):
                            errors.append(f"SHA-256 mismatch for split part '{part.name}'.")
                            checksums_ok = False

                    if not errors:
                        full_name = _full_archive_name_for_result(result, parts)
                        reassembled = temp_dir / full_name
                        reassemble_split_archive(parts, reassembled)
                        checks["reassembled"] = True
                        actual_full = compute_file_sha256(reassembled)
                        expected_full = expected_hashes.get(full_name)
                        if not expected_full:
                            errors.append(
                                f"Reassembled archive '{full_name}' missing from SHA256SUMS.txt."
                            )
                            checksums_ok = False
                        elif not hmac.compare_digest(actual_full, expected_full):
                            errors.append(
                                f"SHA-256 mismatch for reassembled archive '{full_name}'."
                            )
                            checksums_ok = False
                        checks["archive_sha256"] = actual_full
                        zip_path = reassembled
            else:
                primary = Path(result.primary_archive)
                if not primary.is_file():
                    errors.append(f"Primary archive does not exist: {primary}")
                    checksums_ok = False
                else:
                    actual = compute_file_sha256(primary)
                    expected = expected_hashes.get(primary.name)
                    if not expected:
                        errors.append(f"Archive '{primary.name}' missing from SHA256SUMS.txt.")
                        checksums_ok = False
                    elif not hmac.compare_digest(actual, expected):
                        errors.append(f"SHA-256 mismatch for archive '{primary.name}'.")
                        checksums_ok = False
                    checks["archive_sha256"] = actual
                    zip_path = primary

            checks["checksums_matched"] = checksums_ok and len(errors) == 0

            # 2. Verify ZIP CRC, extract safely, verify manifest.json, main_db.json, and SQLite.
            extract_root = temp_dir / "extracted"
            if zip_path is not None and zip_path.is_file():
                extract_root.mkdir(parents=True, exist_ok=True)
                try:
                    with zipfile.ZipFile(zip_path, mode="r") as zf:
                        bad_member = zf.testzip()
                        if bad_member is not None:
                            errors.append(f"ZIP CRC integrity check failed on '{bad_member}'.")
                        else:
                            checks["zip_crc_ok"] = True

                        seen_members: Set[str] = set()
                        member_hashes: Dict[str, str] = {}
                        extracted_count = 0
                        sqlite_checked = 0

                        for info in zf.infolist():
                            if info.is_dir():
                                continue
                            raw_name = info.filename
                            norm = raw_name.replace("\\", "/")
                            while norm.startswith("./"):
                                norm = norm[2:]

                            if (
                                "\x00" in raw_name
                                or raw_name.startswith(("/", "\\"))
                                or _WINDOWS_DRIVE_RE.match(raw_name)
                                or ".." in Path(norm).parts
                            ):
                                errors.append(f"Unsafe ZIP member path: '{raw_name}'.")
                                continue

                            if norm in seen_members:
                                errors.append(f"Duplicate ZIP member: '{norm}'.")
                                continue
                            seen_members.add(norm)

                            target_file = ensure_within_root(extract_root / norm, extract_root)
                            target_file.parent.mkdir(parents=True, exist_ok=True)
                            hasher = hashlib.sha256()
                            with zf.open(info, "r") as src_fh, target_file.open("wb") as dst_fh:
                                while True:
                                    chunk = src_fh.read(_ZIP_COPY_CHUNK)
                                    if not chunk:
                                        break
                                    dst_fh.write(chunk)
                                    hasher.update(chunk)
                            member_hashes[norm] = hasher.hexdigest()
                            extracted_count += 1

                            if is_sqlite_file(target_file):
                                sqlite_checked += 1
                                conn: Optional[sqlite3.Connection] = None
                                try:
                                    uri = f"{target_file.resolve().as_uri()}?mode=ro"
                                    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
                                    conn.execute("PRAGMA query_only = ON")
                                    ic = [
                                        str(r[0]).lower()
                                        for r in conn.execute("PRAGMA integrity_check").fetchall()
                                    ]
                                    if ic != ["ok"]:
                                        errors.append(
                                            f"SQLite integrity_check failed for '{norm}': {ic}"
                                        )
                                    fk = conn.execute("PRAGMA foreign_key_check").fetchall()
                                    if fk:
                                        errors.append(
                                            f"SQLite foreign_key_check failed for '{norm}': "
                                            f"{len(fk)} violation(s)"
                                        )
                                finally:
                                    if conn is not None:
                                        conn.close()

                        checks["extracted_files"] = extracted_count
                        checks["sqlite_checked"] = sqlite_checked

                        # Validate manifest.json
                        manifest_file = extract_root / "manifest.json"
                        if not manifest_file.is_file():
                            errors.append("Missing manifest.json inside archive.")
                        else:
                            try:
                                manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
                                if not isinstance(manifest, dict):
                                    errors.append("manifest.json must be a JSON object.")
                                else:
                                    raw_ver = str(manifest.get("version") or "").strip()
                                    ver_parts = tuple(
                                        int(p)
                                        for p in raw_ver.lstrip("vV").split(".")
                                        if p.isdigit()
                                    )
                                    manifest_errs = 0
                                    if len(ver_parts) < 2 or ver_parts[:2] < MIN_MANIFEST_VERSION:
                                        errors.append(
                                            "manifest.json version must be >= 1.1 "
                                            f"(got {raw_ver!r})."
                                        )
                                        manifest_errs += 1
                                    tables_meta = manifest.get("tables")
                                    if isinstance(tables_meta, dict) and "main_db" in tables_meta:
                                        declared_main = tables_meta["main_db"]
                                        if not isinstance(declared_main, list) or not all(
                                            isinstance(t, str) for t in declared_main
                                        ):
                                            errors.append(
                                                "manifest.json tables.main_db must be a list "
                                                "of strings."
                                            )
                                            manifest_errs += 1
                                    checksums = manifest.get("checksums")
                                    if not isinstance(checksums, dict):
                                        errors.append(
                                            "manifest.json missing valid 'checksums' map."
                                        )
                                        manifest_errs += 1
                                    else:
                                        for mem_path, expected_raw in checksums.items():
                                            expected_hex = _parse_manifest_sha256(expected_raw)
                                            if expected_hex is None:
                                                errors.append(
                                                    f"manifest.json malformed SHA-256 digest "
                                                    f"for '{mem_path}'."
                                                )
                                                manifest_errs += 1
                                                continue
                                            actual_hex = member_hashes.get(str(mem_path))
                                            if actual_hex is None:
                                                errors.append(
                                                    f"manifest.json checksum references missing "
                                                    f"member '{mem_path}'."
                                                )
                                                manifest_errs += 1
                                            elif not hmac.compare_digest(
                                                actual_hex.lower(),
                                                expected_hex,
                                            ):
                                                errors.append(
                                                    f"manifest.json checksum mismatch for "
                                                    f"'{mem_path}'."
                                                )
                                                manifest_errs += 1
                                    checks["manifest_valid"] = manifest_errs == 0
                            except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                                errors.append(f"Invalid manifest.json: {exc}")

                        # Validate databases/main_db.json
                        main_db_file = extract_root / "databases" / "main_db.json"
                        if not main_db_file.is_file():
                            errors.append("Missing databases/main_db.json inside archive.")
                        else:
                            try:
                                main_db_obj = json.loads(
                                    main_db_file.read_text(encoding="utf-8")
                                )
                                if not isinstance(main_db_obj, dict):
                                    errors.append("databases/main_db.json must be a JSON object.")
                                else:
                                    tables = (
                                        main_db_obj["tables"]
                                        if isinstance(main_db_obj.get("tables"), Mapping)
                                        else main_db_obj
                                    )
                                    bad_tables = [
                                        tbl
                                        for tbl, rows in tables.items()
                                        if not isinstance(rows, list)
                                    ]
                                    if bad_tables:
                                        errors.append(
                                            "databases/main_db.json has non-list tables: "
                                            + ", ".join(bad_tables[:5])
                                        )
                                    else:
                                        checks["main_db_valid"] = True
                            except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                                errors.append(f"Invalid databases/main_db.json: {exc}")
                except (zipfile.BadZipFile, SecurityPathError, OSError, sqlite3.Error) as exc:
                    errors.append(f"Archive verification failed: {exc}")

            # 3. Optional isolated AstrBot sandbox import check.
            if not cfg.archive.astrbot.verify_sandbox_import:
                checks["sandbox_import"] = "disabled"
            elif zip_path is not None and not errors:
                raw_app_dir = (cfg.archive.astrbot.app_dir or "").strip()
                app_path = Path(raw_app_dir).expanduser() if raw_app_dir else None
                if app_path is None or not app_path.is_dir():
                    checks["sandbox_import"] = "skipped_no_app_dir"
                else:
                    importer_root = _find_astrbot_importer_root(app_path)
                    if importer_root is None:
                        checks["sandbox_import"] = "skipped_no_importer"
                    else:
                        sandbox_dir = temp_dir / "sandbox_astrbot"
                        status, err = _run_sandbox_importer_subprocess(
                            zip_path=zip_path,
                            importer_root=importer_root,
                            sandbox_dir=sandbox_dir,
                            app_dir=app_path,
                        )
                        checks["sandbox_import"] = status
                        if err:
                            errors.append(err)

            passed = len(errors) == 0
            detail = (
                f"Restore drill passed: verified {checks['extracted_files']} file(s), "
                f"{checks['sqlite_checked']} SQLite DB(s), sandbox={checks['sandbox_import']}."
                if passed
                else f"Restore drill failed with {len(errors)} error(s)."
            )
            return VerifyResult(
                passed=passed,
                detail=detail,
                errors=errors,
                checks=checks,
            )
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


# Self-register on import into adapters.base default registry without circular imports.
register_adapter("astrbot", AstrBotAdapter)

__all__ = [
    "AstrBotAdapter",
]
