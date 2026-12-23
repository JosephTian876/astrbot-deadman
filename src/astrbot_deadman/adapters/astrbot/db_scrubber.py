"""Dynamic Main-DB, Knowledge-Base, and 4-Tier Plugin Data Scrubber for AstrBot.

Key architectural properties:
- **Dynamic SQLite introspection** via ``sqlite_master`` (excluding
  ``dashboard_trusted_devices``, ``sqlite_*``, and ``alembic_version``) so the
  scrubber works seamlessly across AstrBot 4.28, 4.30, and 4.31+.
- **Complete privacy coverage for ``data_v4.db``**: closes every leak identified
  across WebChat, ``webchat_threads``, ``platform_sessions``,
  ``chatui_projects``, ``session_project_relations``, ``interactive_views``,
  ``interactive_view_actions``, ``attachments``, ``agent_configs``,
  ``preferences`` (including ``scope='umop'``), ``api_keys``, ``cron_jobs``,
  ``umo_aliases``, ``umo_senders``, ``conversations_v3``,
  ``conversation_events`` (preserving AstrBot importer chain invariants!), and
  ``platform_message_history``.
- **Forensic SQLite hygiene**: ALWAYS snapshots live DBs strictly read-only
  (``?mode=ro`` + ``Connection.backup``), enables ``PRAGMA secure_delete = ON``
  BEFORE any ``DELETE``/``UPDATE``, rebuilds FTS5 virtual tables, and executes
  ``VACUUM`` so zero deleted-page freelist bytes survive.
- **4-tier plugin policy engine**: ``rule`` (declarative ``plugin_rules/*.json``),
  ``holdback`` (safe default omitting ``plugin_data/`` while cleaning runtime
  DBs/secrets from ``plugins/``), ``generic_scrub`` (recursive JSON/text/SQLite
  scrubbing with ``secure_delete=ON`` + ``VACUUM``), and ``exclude``.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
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

from astrbot_deadman.adapters.astrbot.config_scrubber import (
    DEFAULT_OFFICIAL_API_HOSTS,
    scrub_known_indicators_in_text,
    scrub_os_home_paths,
    scrub_plugin_config,
    scrub_text_value,
)
from astrbot_deadman.adapters.astrbot.plugin_rules.loader import (
    JsonTransformRule,
    PluginRule,
    SqliteRule,
    match_rule_glob,
    normalize_plugin_key,
)
from astrbot_deadman.adapters.astrbot.umo import (
    PRIVATE_ONLY_PLATFORMS,
    compute_anon_group_id,
    extract_group_id,
    extract_sender_id_from_umo,
    extract_webchat_cid,
    is_group_whitelisted,
    is_private_umo,
    normalize_platform_type,
    parse_umo,
    rewrite_group_umo,
)
from astrbot_deadman.core.models import PluginPolicy, RedactionEntry

logger = logging.getLogger(__name__)

SQLITE_MAGIC_HEADER = b"SQLite format 3\x00"
SQLITE_SIDECAR_SUFFIXES: Tuple[str, ...] = ("-wal", "-shm", "-journal")

# Tables excluded by AstrBot backup specification or SQLite internals.
EXCLUDED_MAIN_DB_TABLES: FrozenSet[str] = frozenset(
    {
        "dashboard_trusted_devices",
        "alembic_version",
    }
)

# Tables unconditionally cleared in main_db because they contain private/device/local state.
ALWAYS_CLEARED_MAIN_DB_TABLES: FrozenSet[str] = frozenset(
    {
        "webchat_threads",
        "chatui_projects",
        "session_project_relations",
        "interactive_views",
        "interactive_view_actions",
        "attachments",
        "api_keys",
    }
)

# Known AstrBot JSON and boolean columns for faithful JSON serialization across 4.28/4.30/4.31+.
KNOWN_JSON_COLUMNS: FrozenSet[str] = frozenset(
    {
        "begin_dialogs",
        "config",
        "content",
        "extra_data",
        "payload",
        "scopes",
        "skills",
        "tools",
        "value",
        "wire_profile",
    }
)

KNOWN_BOOL_COLUMNS: FrozenSet[str] = frozenset(
    {
        "auto_generated",
        "auto_managed",
        "enabled",
        "is_active",
        "keep_original_alias",
        "persistent",
        "run_once",
    }
)

# Secret preference key patterns dropped unconditionally from main DB preferences.
_SENSITIVE_PREF_KEY_GLOBS: Tuple[str, ...] = (
    "*token*",
    "*secret*",
    "*cookie*",
    "*sessdata*",
    "*password*",
    "*auth*",
    "private_chat:*",
)

# Runtime state / secrets / tests stripped from plugin CODE dirs (data/plugins/<name>/).
_PLUGIN_CODE_SKIP_DIRS: FrozenSet[str] = frozenset(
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
        "tests",
        "test",
        "__tests__",
        "fixtures",
        "benchmarks",
    }
)

_PLUGIN_CODE_FORBIDDEN_SUFFIXES: Tuple[str, ...] = (
    ".db",
    ".sqlite",
    ".sqlite3",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".sqlite-wal",
    ".sqlite-shm",
    ".sqlite-journal",
    ".sqlite3-wal",
    ".sqlite3-shm",
    ".sqlite3-journal",
    ".pem",
    ".key",
    ".dpapi",
    ".sec",
    ".log",
    ".jsonl",
    ".pyc",
    ".pyo",
    ".pid",
    ".lock",
    ".bak",
)

_PLUGIN_CODE_MEDIA_SUFFIXES: FrozenSet[str] = frozenset(
    {
        ".wav",
        ".mp3",
        ".ogg",
        ".flac",
        ".m4a",
        ".mp4",
        ".mkv",
        ".avi",
        ".flv",
        ".mov",
    }
)

_GENERIC_SCRUB_SKIP_BINARY_SUFFIXES: FrozenSet[str] = frozenset(
    {
        ".wav",
        ".mp3",
        ".ogg",
        ".flac",
        ".m4a",
        ".mp4",
        ".mkv",
        ".avi",
        ".flv",
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".gif",
        ".bmp",
        ".ico",
        ".pdf",
        ".pt",
        ".pth",
        ".onnx",
        ".pkl",
        ".pickle",
        ".faiss",
        ".pem",
        ".key",
        ".dpapi",
        ".sec",
        ".log",
        ".jsonl",
        ".pyc",
        ".pyo",
        ".zip",
        ".tar",
        ".gz",
        ".7z",
    }
)

_GENERIC_TEXT_SUFFIXES: FrozenSet[str] = frozenset(
    {".txt", ".md", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".csv"}
)

_PLUGIN_CODE_TEXT_SUFFIXES: FrozenSet[str] = frozenset(
    {
        ".bat",
        ".cfg",
        ".css",
        ".csv",
        ".htm",
        ".html",
        ".ini",
        ".j2",
        ".jinja",
        ".jinja2",
        ".js",
        ".json",
        ".jsx",
        ".md",
        ".mjs",
        ".ps1",
        ".py",
        ".pyi",
        ".rst",
        ".sh",
        ".toml",
        ".ts",
        ".tsx",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
    }
)
_MAX_PLUGIN_CODE_TEXT_BYTES = 10 * 1024 * 1024  # 10 MiB

_RULE_SKIP_DIR_NAMES: FrozenSet[str] = frozenset(
    {
        "browser_profile",
        "extensions",
        "persona_backups",
        "huawei_health",
        "cache",
        ".cache",
        "tmp",
        "temp",
        "logs",
    }
)

_SQLITE_PRIVATE_SCOPE_VALUES: FrozenSet[str] = frozenset(
    {"private", "dm", "friend", "user", "owner", "direct", "p2p", "personal", "private_pair"}
)

_SQLITE_PRIVATE_VISIBILITY_VALUES: FrozenSet[str] = frozenset(
    {"private", "private_pair", "owner", "dm", "direct"}
)


def _configure_sqlite_conn(conn: sqlite3.Connection) -> None:
    """Apply safe UTF-8 decoding and row factory so binary bytes in TEXT columns never crash."""
    conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
    conn.row_factory = sqlite3.Row


class SymlinkEscapeError(ValueError):
    """Raised when a symlink resolves outside its allowed root directory."""


def ensure_within_root(candidate: Path, root: Path) -> Path:
    """Resolve ``candidate`` and raise ``SymlinkEscapeError`` if it escapes ``root``."""
    resolved = candidate.resolve(strict=False)
    root_resolved = root.resolve(strict=False)
    if not resolved.is_relative_to(root_resolved):
        raise SymlinkEscapeError(
            f"Refusing path outside allowed root: {candidate} -> {resolved}"
        )
    return resolved


def is_sqlite_file(path: Path) -> bool:
    """Return True if ``path`` starts with the 16-byte SQLite 3 magic header."""
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            return fh.read(len(SQLITE_MAGIC_HEADER)) == SQLITE_MAGIC_HEADER
    except OSError:
        return False


def snapshot_sqlite_readonly(src: Path, dst: Path, timeout: float = 5.0) -> None:
    """Create a consistent point-in-time snapshot of a live SQLite DB strictly read-only."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    source_uri = f"{src.resolve().as_uri()}?mode=ro"
    busy_ms = max(100, int(timeout * 1000))
    with (
        closing(sqlite3.connect(source_uri, uri=True, timeout=timeout)) as src_conn,
        closing(sqlite3.connect(str(dst))) as dst_conn,
    ):
        src_conn.execute(f"PRAGMA busy_timeout = {busy_ms}")
        src_conn.backup(dst_conn, pages=256)
    _remove_sqlite_sidecars(dst)


def _remove_sqlite_sidecars(db_path: Path) -> None:
    for suffix in SQLITE_SIDECAR_SUFFIXES:
        sidecar = Path(f"{db_path}{suffix}")
        try:
            sidecar.unlink(missing_ok=True)
        except OSError:
            pass


def _finalize_sqlite_hygiene(
    conn: sqlite3.Connection,
    db_path: Path,
    fts_tables: Iterable[str] = (),
) -> None:
    """Rebuild FTS5 indexes, commit, switch out of WAL, VACUUM, and verify integrity."""
    # Detect all FTS5 virtual tables in sqlite_master in addition to explicit list.
    detected_fts = _detect_fts5_tables(conn)
    all_fts = list(dict.fromkeys([*fts_tables, *detected_fts]))
    existing = _list_tables(conn)
    for fts_tbl in all_fts:
        if fts_tbl in existing:
            try:
                conn.execute(f'INSERT INTO "{fts_tbl}"("{fts_tbl}") VALUES(\'rebuild\')')
            except sqlite3.Error as exc:
                logger.debug("FTS5 rebuild skipped for %s: %s", fts_tbl, exc)

    conn.commit()
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        pass
    try:
        conn.execute("PRAGMA journal_mode = DELETE")
    except sqlite3.Error:
        pass
    # Execute VACUUM outside any open transaction to wipe freelist pages completely.
    conn.isolation_level = None
    conn.execute("PRAGMA secure_delete = ON")
    conn.execute("VACUUM")
    check_row = conn.execute("PRAGMA integrity_check").fetchone()
    if not check_row or str(check_row[0]).lower() != "ok":
        raise sqlite3.DatabaseError(f"SQLite integrity check failed for {db_path}: {check_row}")


def _list_tables(conn: sqlite3.Connection) -> List[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
    ).fetchall()
    return [str(r[0]) for r in rows if r and r[0]]


def _detect_fts5_tables(conn: sqlite3.Connection) -> List[str]:
    rows = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND sql IS NOT NULL"
    ).fetchall()
    fts: List[str] = []
    for name, sql in rows:
        if "fts5" in str(sql).lower():
            fts.append(str(name))
    return fts


def _fts5_shadow_tables(conn: sqlite3.Connection) -> Set[str]:
    fts_bases = _detect_fts5_tables(conn)
    shadows: Set[str] = set()
    for base in fts_bases:
        for suffix in ("_data", "_idx", "_content", "_docsize", "_config"):
            shadows.add(f"{base}{suffix}")
    return shadows


def _fts5_is_external_content(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    if not row or not row[0]:
        return False
    sql_lower = str(row[0]).lower()
    return (
        "content=" in sql_lower
        and "content=''" not in sql_lower
        and 'content=""' not in sql_lower
    )


def _fts5_is_contentless(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    if not row or not row[0]:
        return False
    sql_lower = str(row[0]).lower().replace(" ", "")
    return "content=''" in sql_lower or 'content=""' in sql_lower


def _reset_contentless_fts5_tables(conn: sqlite3.Connection) -> None:
    """Recreate contentless (``content=''``) FTS5 tables cleanly so deleted tokens never survive."""
    for fts_tbl in _detect_fts5_tables(conn):
        if not _fts5_is_contentless(conn, fts_tbl):
            continue
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
            (fts_tbl,),
        ).fetchone()
        if not row or not row[0]:
            continue
        create_sql = str(row[0])
        try:
            conn.execute(f"DROP TABLE IF EXISTS {_quote_ident(fts_tbl)}")
            conn.execute(create_sql)
        except sqlite3.Error as exc:
            logger.debug("Contentless FTS5 reset skipped for %s: %s", fts_tbl, exc)


def _save_and_drop_triggers(conn: sqlite3.Connection, table_name: str) -> List[Tuple[str, str]]:
    """Temporarily drop triggers on ``table_name`` (e.g. append-only guards) and return SQL."""
    rows = conn.execute(
        "SELECT name, sql FROM sqlite_master "
        "WHERE type = 'trigger' AND tbl_name = ? AND sql IS NOT NULL",
        (table_name,),
    ).fetchall()
    saved = [(str(r[0]), str(r[1])) for r in rows]
    for trg_name, _ in saved:
        try:
            conn.execute(f"DROP TRIGGER IF EXISTS {_quote_ident(trg_name)}")
        except sqlite3.Error:
            pass
    return saved


def _restore_triggers(conn: sqlite3.Connection, triggers: Sequence[Tuple[str, str]]) -> None:
    for _name, create_sql in triggers:
        try:
            conn.execute(create_sql)
        except sqlite3.Error:
            pass


def _prune_fk_orphans(conn: sqlite3.Connection, max_passes: int = 6) -> None:
    """Cascade-delete orphaned child rows reported by ``PRAGMA foreign_key_check``."""
    for _ in range(max_passes):
        try:
            violations = conn.execute("PRAGMA foreign_key_check").fetchall()
        except sqlite3.Error:
            break
        if not violations:
            break
        by_table: Dict[str, Set[int]] = {}
        for v in violations:
            child_tbl = str(v[0])
            rid = v[1]
            if rid is not None:
                by_table.setdefault(child_tbl, set()).add(int(rid))
        if not by_table:
            break
        deleted_any = False
        for child_tbl, rids in by_table.items():
            qtbl = _quote_ident(child_tbl)
            for rid in rids:
                try:
                    cur = conn.execute(f"DELETE FROM {qtbl} WHERE rowid = ?", (rid,))
                    if cur.rowcount and cur.rowcount > 0:
                        deleted_any = True
                except sqlite3.Error:
                    pass
        if not deleted_any:
            break


def _table_columns_info(conn: sqlite3.Connection, table_name: str) -> List[Tuple[str, str, int]]:
    """Return list of ``(col_name, declared_type_upper, pk_index)``."""
    rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
    return [(str(r[1]), str(r[2] or "").upper(), int(r[5] or 0)) for r in rows]


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _match_any_glob(
    rel_posix: str,
    patterns: Sequence[str],
    *,
    match_basename: bool = False,
) -> bool:
    return match_rule_glob(rel_posix, patterns, match_basename=match_basename)


# ---------------------------------------------------------------------------
# Shared ScrubContext and recursive JSON/text scrubbing helpers
# ---------------------------------------------------------------------------


@dataclass
class ScrubContext:
    """Shared privacy configuration passed to main-DB, KB, and plugin scrubbers."""

    owner_ids: Set[str] = field(default_factory=set)
    whitelist_groups: Set[str] = field(default_factory=set)
    platform_types: Dict[str, str] = field(default_factory=dict)
    excluded_plugins: Set[str] = field(default_factory=set)
    custom_denylist: List[str] = field(default_factory=list)
    extra_official_api_hosts: Set[str] = field(default_factory=set)
    salt: str = "astrbot-deadman"
    plugin_rules: Dict[str, PluginRule] = field(default_factory=dict)
    include_media_cache: bool = False
    group_id_map: Dict[str, str] = field(default_factory=dict)
    _produced_anon_ids: Set[str] = field(default_factory=set, repr=False)
    harvested_secrets: Set[str] = field(default_factory=set)
    relay_hosts: Set[str] = field(default_factory=set)
    harvested_relay_hosts: Set[str] = field(default_factory=set)
    os_usernames: Set[str] = field(default_factory=set)
    harvested_os_usernames: Set[str] = field(default_factory=set)
    private_only_session_ids: Set[str] = field(default_factory=set)
    webchat_cids: Set[str] = field(default_factory=set)
    redactions: List[RedactionEntry] = field(default_factory=list)

    def all_relay_hosts(self) -> Set[str]:
        return set(self.relay_hosts) | set(self.harvested_relay_hosts)

    def all_os_usernames(self) -> Set[str]:
        return set(self.os_usernames) | set(self.harvested_os_usernames)

    def all_private_identities(self) -> Set[str]:
        """Return owner IDs unioned with strict private-only session IDs and WebChat CIDs."""
        return (
            set(self.owner_ids)
            | set(self.private_only_session_ids)
            | set(self.webchat_cids)
        )

    def resolve_group_id(self, raw_group_id: str, platform_id: str = "") -> str:
        """Return ``raw_group_id`` if whitelisted, else deterministic anonymized group ID.

        Idempotent: an already-anonymized group ID produced by this context is
        returned unchanged.
        """
        if raw_group_id in self._produced_anon_ids or raw_group_id.startswith("anon_grp_"):
            return raw_group_id
        if is_group_whitelisted(raw_group_id, self.whitelist_groups, platform_id=platform_id):
            self.group_id_map[raw_group_id] = raw_group_id
            return raw_group_id
        mapped = self.group_id_map.get(raw_group_id)
        if mapped is None:
            mapped = compute_anon_group_id(raw_group_id, self.salt)
            self.group_id_map[raw_group_id] = mapped
            self._produced_anon_ids.add(mapped)
        return mapped

    def sanitize_group_umo(self, raw_umo: str) -> Optional[str]:
        """Sanitize a UMO: returns None if private/owner-only, else canonical/anonymized UMO."""
        parsed = parse_umo(raw_umo)
        if parsed is None:
            return None
        if is_private_umo(parsed, platform_types=self.platform_types):
            return None
        gid = extract_group_id(parsed, self.owner_ids, platform_types=self.platform_types)
        if gid is None:
            return None
        target_gid = self.resolve_group_id(gid, platform_id=parsed.platform_id)
        return rewrite_group_umo(parsed, target_gid)

    def scrub_str(self, value: str) -> str:
        scrubbed, _reasons = scrub_text_value(
            value,
            owner_ids=self.all_private_identities(),
            custom_denylist=self.custom_denylist,
            harvested_secrets=self.harvested_secrets,
            relay_hosts=self.all_relay_hosts(),
            os_usernames=self.os_usernames,
            harvested_os_usernames=self.harvested_os_usernames,
        )
        return scrubbed

    def scrub_json_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.scrub_str(value)
        if isinstance(value, list):
            return [self.scrub_json_value(item) for item in value]
        if isinstance(value, dict):
            private_ids = self.all_private_identities()
            out: Dict[str, Any] = {}
            for k, v in value.items():
                k_str = str(k)
                if k_str in private_ids:
                    continue
                if parse_umo(k_str) is not None and is_private_umo(
                    k_str, platform_types=self.platform_types
                ):
                    continue
                out[self.scrub_str(k_str)] = self.scrub_json_value(v)
            return out
        return value

    def all_preference_drop_globs(self) -> List[str]:
        patterns = list(_SENSITIVE_PREF_KEY_GLOBS)
        for rule in self.plugin_rules.values():
            patterns.extend(rule.main_db_preferences_drop_keys)
        return patterns


def _deserialize_row(
    row: sqlite3.Row,
    col_info: Sequence[Tuple[str, str, int]],
) -> Dict[str, Any]:
    """Convert a SQLite row into AstrBot's JSON-compatible Python dict format."""
    record: Dict[str, Any] = {}
    for col_name, col_type, _pk in col_info:
        val = row[col_name]
        if val is None:
            record[col_name] = None
            continue
        if "BOOL" in col_type or col_name in KNOWN_BOOL_COLUMNS:
            record[col_name] = bool(val)
            continue
        if ("JSON" in col_type or col_name in KNOWN_JSON_COLUMNS) and isinstance(val, str):
            stripped = val.strip()
            if stripped and stripped[0] in ("{", "[", '"'):
                try:
                    record[col_name] = json.loads(stripped)
                    continue
                except json.JSONDecodeError:
                    pass
        record[col_name] = val
    return record


def _serialize_cell_for_sqlite(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, bool):
        return int(value)
    return value


def _rewrite_sqlite_table_from_rows(
    conn: sqlite3.Connection,
    table_name: str,
    col_names: Sequence[str],
    rows: Sequence[Mapping[str, Any]],
) -> None:
    """Replace table contents cleanly after PRAGMA secure_delete = ON."""
    quoted_table = _quote_ident(table_name)
    conn.execute(f"DELETE FROM {quoted_table}")
    if not rows:
        return
    quoted_cols = ", ".join(_quote_ident(c) for c in col_names)
    placeholders = ", ".join("?" for _ in col_names)
    sql = f"INSERT INTO {quoted_table} ({quoted_cols}) VALUES ({placeholders})"
    batch = [
        tuple(_serialize_cell_for_sqlite(row.get(c)) for c in col_names)
        for row in rows
    ]
    conn.executemany(sql, batch)


# ---------------------------------------------------------------------------
# Main Database (data_v4.db) Dynamic Scrubber
# ---------------------------------------------------------------------------


@dataclass
class MainDbScrubResult:
    """Output of dynamic AstrBot main-DB sanitization."""

    tables: Dict[str, List[Dict[str, Any]]]
    stats: Dict[str, Dict[str, int]] = field(default_factory=dict)
    dropped_private_umos: Set[str] = field(default_factory=set)
    group_id_map: Dict[str, str] = field(default_factory=dict)


def _extract_umo_from_cron_payload(payload: Any) -> Optional[str]:
    if not isinstance(payload, Mapping):
        return None
    for key in ("umo", "target_umo", "unified_msg_origin", "session", "session_id"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _repair_conversation_event_chain(
    kept_conversations: List[Dict[str, Any]],
    kept_events: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Repair ``conversation_events`` & ``conversations_v3`` to satisfy AstrBot's importer.

    Enforces every invariant checked by ``AstrBotImporter``:
    - ``seq`` is strictly sequential ``1..N`` (> 0) per ``conversation_ref``.
    - No non-``context.rebased`` event has ``payload is None``.
    - The latest ``context.rebased`` event per conversation ALWAYS has a non-null ``payload``.
    - Legacy ``replay_from_event_id``, ``leaf_event_id``, and ``head_seq`` columns
      (when present in the schema) stay 100% consistent with the ordered event chain.
    """
    events_by_conv: Dict[Any, List[Dict[str, Any]]] = {}
    for ev in kept_events:
        conv_ref = ev.get("conversation_ref")
        if conv_ref is None:
            conv_ref = ev.get("conversation_id")
        events_by_conv.setdefault(conv_ref, []).append(ev)

    repaired_events: List[Dict[str, Any]] = []
    latest_baseline: Dict[Any, Optional[str]] = {}
    latest_context: Dict[Any, Optional[str]] = {}
    latest_seq: Dict[Any, int] = {}

    for conv_ref, ev_list in events_by_conv.items():
        ev_list.sort(key=lambda r: (int(r.get("seq") or 0), str(r.get("event_id") or "")))
        baseline_id: Optional[str] = None
        last_rebase_idx: Optional[int] = None

        for new_seq, ev in enumerate(ev_list, start=1):
            ev["seq"] = new_seq
            kind = str(ev.get("type") or "")
            if ev.get("payload") is None and kind != "context.rebased":
                ev["payload"] = {}
            if kind == "context.rebased":
                baseline_id = str(ev.get("event_id") or "")
                last_rebase_idx = new_seq - 1
            if "replay_from_event_id" in ev:
                ev["replay_from_event_id"] = (
                    baseline_id if kind in ("message.appended", "context.rebased") else None
                )
            if kind in ("message.appended", "context.rebased"):
                latest_context[conv_ref] = str(ev.get("event_id") or "")
            latest_seq[conv_ref] = new_seq

        if last_rebase_idx is not None and ev_list[last_rebase_idx].get("payload") is None:
            ev_list[last_rebase_idx]["payload"] = {"messages": []}
        latest_baseline[conv_ref] = baseline_id
        repaired_events.extend(ev_list)

    for conv in kept_conversations:
        cid_key = conv.get("id") if "id" in conv else conv.get("conversation_id")
        if "leaf_event_id" in conv:
            conv["leaf_event_id"] = latest_context.get(cid_key)
        if "head_seq" in conv:
            conv["head_seq"] = latest_seq.get(cid_key, 0)
        if "replay_from_event_id" in conv:
            conv["replay_from_event_id"] = latest_baseline.get(cid_key)

    return kept_conversations, repaired_events


def scrub_main_db(
    src_db: Path,
    *,
    ctx: ScrubContext,
    workdir: Optional[Path] = None,
    output_sqlite_path: Optional[Path] = None,
) -> MainDbScrubResult:
    """Dynamically introspect and sanitize AstrBot's ``data_v4.db``.

    Always snapshots ``src_db`` read-only first so live AstrBot databases are
    never locked or altered. Returns a JSON-ready dict mapping every surviving
    table to its scrubbed rows (for ``databases/main_db.json``), and optionally
    writes a forensically vacuumed SQLite database to ``output_sqlite_path``.
    """
    tmp_ctx = tempfile.TemporaryDirectory(prefix="astrbot_maindb_", dir=workdir)
    try:
        snapshot_path = Path(tmp_ctx.name) / "data_v4.snapshot.db"
        snapshot_sqlite_readonly(src_db, snapshot_path)

        with closing(sqlite3.connect(str(snapshot_path))) as conn:
            _configure_sqlite_conn(conn)
            conn.execute("PRAGMA secure_delete = ON")

            all_tables = _list_tables(conn)
            fts_shadows = _fts5_shadow_tables(conn)
            target_tables = [
                t
                for t in all_tables
                if not t.startswith("sqlite_")
                and t not in EXCLUDED_MAIN_DB_TABLES
                and t not in fts_shadows
            ]

            raw_tables: Dict[str, List[Dict[str, Any]]] = {}
            table_cols_map: Dict[str, List[str]] = {}
            for tbl in target_tables:
                col_info = _table_columns_info(conn, tbl)
                table_cols_map[tbl] = [c[0] for c in col_info]
                rows = conn.execute(f"SELECT * FROM {_quote_ident(tbl)}").fetchall()
                raw_tables[tbl] = [_deserialize_row(r, col_info) for r in rows]

            # Pass 1: Harvest private WebChat CIDs, private session IDs, and known group IDs.
            private_webchat_cids: Set[str] = set()
            private_session_ids: Set[str] = set()
            known_group_pairs: Set[Tuple[str, str]] = set()
            dropped_private_umos: Set[str] = set()

            for row in raw_tables.get("platform_sessions", []):
                pid = str(row.get("platform_id") or "").strip()
                sid = str(row.get("session_id") or "").strip()
                is_grp = int(row.get("is_group") or 0)
                if sid:
                    if pid.lower() == "webchat":
                        private_webchat_cids.add(sid)
                        private_session_ids.add(sid)
                    elif is_grp == 0:
                        private_session_ids.add(sid)

            for row in raw_tables.get("webchat_threads", []):
                for col in ("thread_id", "parent_session_id"):
                    val = str(row.get(col) or "").strip()
                    if val:
                        private_webchat_cids.add(val)
                        private_session_ids.add(val)

            def _classify_umo_metadata(raw_umo: str) -> None:
                parsed = parse_umo(raw_umo)
                if parsed is None:
                    if raw_umo.strip().startswith("webchat!"):
                        dropped_private_umos.add(raw_umo.strip())
                        cid = extract_webchat_cid(raw_umo)
                        if cid:
                            private_webchat_cids.add(cid)
                            private_session_ids.add(cid)
                    return
                if is_private_umo(parsed, platform_types=ctx.platform_types):
                    dropped_private_umos.add(parsed.canonical)
                    private_session_ids.add(parsed.session_id)
                    if parsed.is_webchat:
                        cid = extract_webchat_cid(parsed)
                        if cid:
                            private_webchat_cids.add(cid)
                            private_session_ids.add(cid)
                    return
                gid = extract_group_id(parsed, ctx.owner_ids, platform_types=ctx.platform_types)
                if gid is None:
                    dropped_private_umos.add(parsed.canonical)
                    private_session_ids.add(parsed.session_id)
                else:
                    known_group_pairs.add((parsed.platform_id, gid))

            for tbl_name in ("conversations_v3", "umo_aliases", "umo_senders"):
                for row in raw_tables.get(tbl_name, []):
                    raw_umo = row.get("umo")
                    if isinstance(raw_umo, str) and raw_umo.strip():
                        _classify_umo_metadata(raw_umo)

            for row in raw_tables.get("preferences", []):
                if str(row.get("scope") or "").lower() in ("umo", "umop"):
                    sid = str(row.get("scope_id") or "").strip()
                    if sid:
                        _classify_umo_metadata(sid)

            # Separate regular group members in whitelisted groups from private-only DM users.
            whitelisted_group_members: Set[str] = set()
            for row in raw_tables.get("umo_senders", []):
                raw_umo = str(row.get("umo") or "").strip()
                sid = str(row.get("sender_id") or "").strip()
                if not sid or sid in ctx.owner_ids:
                    continue
                parsed = parse_umo(raw_umo)
                if parsed is None or is_private_umo(parsed, platform_types=ctx.platform_types):
                    continue
                gid = extract_group_id(parsed, ctx.owner_ids, platform_types=ctx.platform_types)
                if gid and is_group_whitelisted(
                    gid, ctx.whitelist_groups, platform_id=parsed.platform_id
                ):
                    whitelisted_group_members.add(sid)

            for row in raw_tables.get("conversations_v3", []):
                raw_umo = str(row.get("umo") or "").strip()
                parsed = parse_umo(raw_umo)
                if parsed is None or is_private_umo(parsed, platform_types=ctx.platform_types):
                    continue
                gid = extract_group_id(parsed, ctx.owner_ids, platform_types=ctx.platform_types)
                if gid and is_group_whitelisted(
                    gid, ctx.whitelist_groups, platform_id=parsed.platform_id
                ):
                    emb = extract_sender_id_from_umo(
                        parsed, ctx.owner_ids, platform_types=ctx.platform_types
                    )
                    if emb and emb not in ctx.owner_ids:
                        whitelisted_group_members.add(emb)

            for row in raw_tables.get("platform_message_history", []):
                pid = str(row.get("platform_id") or "").strip()
                uid = str(row.get("user_id") or "").strip()
                sid = str(row.get("sender_id") or "").strip()
                if not pid or not uid or not sid or sid in ctx.owner_ids:
                    continue
                gid = extract_group_id(
                    f"{pid}:GroupMessage:{uid}",
                    ctx.owner_ids,
                    platform_types=ctx.platform_types,
                )
                if (
                    gid
                    and (pid, gid) in known_group_pairs
                    and is_group_whitelisted(gid, ctx.whitelist_groups, platform_id=pid)
                ):
                    whitelisted_group_members.add(sid)

            known_group_ids_only = {gid for (_p, gid) in known_group_pairs}
            private_only_session_ids: Set[str] = (
                {
                    s
                    for s in private_session_ids
                    if s
                    and s not in ctx.owner_ids
                    and s not in private_webchat_cids
                    and s not in known_group_ids_only
                    and s not in whitelisted_group_members
                }
                | (set(ctx.private_only_session_ids) - whitelisted_group_members)
            )
            # Ensure ctx.scrub_str / scrub_json_value also scrub discovered webchat CIDs
            # and private-only DM session IDs across conversation_events & main_db tables.
            ctx.webchat_cids.update(private_webchat_cids)
            ctx.private_only_session_ids.update(private_only_session_ids)

            # Pass 2: Scrub each table cleanly.
            scrubbed_tables: Dict[str, List[Dict[str, Any]]] = {}
            stats: Dict[str, Dict[str, int]] = {}
            excluded_plugin_norms = {normalize_plugin_key(p) for p in ctx.excluded_plugins}
            pref_drop_globs = ctx.all_preference_drop_globs()

            # 2a. conversations_v3 & conversation_events (handled together for cascade + invariants)
            kept_conv_refs: Set[Any] = set()
            kept_conv_uuids: Set[str] = set()
            if "conversations_v3" in raw_tables:
                kept_convs: List[Dict[str, Any]] = []
                for row in raw_tables["conversations_v3"]:
                    raw_umo = str(row.get("umo") or "").strip()
                    new_umo = ctx.sanitize_group_umo(raw_umo)
                    if new_umo is None:
                        if raw_umo:
                            dropped_private_umos.add(raw_umo)
                        continue
                    new_row = copy.deepcopy(row)
                    new_row["umo"] = new_umo
                    if isinstance(new_row.get("title"), str):
                        parsed_new = parse_umo(new_umo)
                        gid = extract_group_id(
                            raw_umo, ctx.owner_ids, platform_types=ctx.platform_types
                        )
                        if gid and is_group_whitelisted(
                            gid,
                            ctx.whitelist_groups,
                            platform_id=parsed_new.platform_id if parsed_new else "",
                        ):
                            new_row["title"] = ctx.scrub_str(new_row["title"])
                        else:
                            new_row["title"] = f"Group {ctx.resolve_group_id(gid or 'unknown')}"
                    kept_convs.append(new_row)
                    if new_row.get("id") is not None:
                        kept_conv_refs.add(new_row["id"])
                    if new_row.get("conversation_id"):
                        kept_conv_uuids.add(str(new_row["conversation_id"]))
                scrubbed_tables["conversations_v3"] = kept_convs

            if "conversation_events" in raw_tables:
                kept_events: List[Dict[str, Any]] = []
                for row in raw_tables["conversation_events"]:
                    conv_ref = row.get("conversation_ref")
                    conv_id = row.get("conversation_id")
                    keep = (
                        (conv_ref is not None and conv_ref in kept_conv_refs)
                        or (conv_id is not None and str(conv_id) in kept_conv_uuids)
                    )
                    if not keep:
                        continue
                    new_ev = copy.deepcopy(row)
                    if new_ev.get("payload") is not None:
                        new_ev["payload"] = ctx.scrub_json_value(new_ev["payload"])
                    kept_events.append(new_ev)

                if "conversations_v3" in scrubbed_tables:
                    scrubbed_tables["conversations_v3"], kept_events = (
                        _repair_conversation_event_chain(
                            scrubbed_tables["conversations_v3"],
                            kept_events,
                        )
                    )
                scrubbed_tables["conversation_events"] = kept_events

            # 2b. Iterate through all remaining discovered tables dynamically.
            for tbl in target_tables:
                if tbl in ("conversations_v3", "conversation_events"):
                    continue
                rows = raw_tables[tbl]

                if tbl in ALWAYS_CLEARED_MAIN_DB_TABLES:
                    scrubbed_tables[tbl] = []
                    continue

                if tbl == "conversations":
                    # Legacy AstrBot 4.28 V2 conversations table.
                    out_rows: List[Dict[str, Any]] = []
                    for row in rows:
                        pid = str(row.get("platform_id") or "").strip()
                        uid = str(row.get("user_id") or "").strip()
                        ptype = normalize_platform_type(ctx.platform_types.get(pid) or pid)
                        if (
                            ptype in PRIVATE_ONLY_PLATFORMS
                            or uid.startswith("webchat!")
                            or uid in private_webchat_cids
                            or uid in ctx.owner_ids
                        ):
                            continue
                        new_row = copy.deepcopy(row)
                        if ":" in uid:
                            new_umo = ctx.sanitize_group_umo(uid)
                            if new_umo is None:
                                continue
                            new_row["user_id"] = new_umo
                        else:
                            if uid in private_session_ids and (pid, uid) not in known_group_pairs:
                                continue
                            new_row["user_id"] = ctx.resolve_group_id(uid, platform_id=pid)
                        if new_row.get("content") is not None:
                            new_row["content"] = ctx.scrub_json_value(new_row["content"])
                        if isinstance(new_row.get("title"), str):
                            new_row["title"] = ctx.scrub_str(new_row["title"])
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl == "platform_message_history":
                    out_rows = []
                    for row in rows:
                        pid = str(row.get("platform_id") or "").strip()
                        uid = str(row.get("user_id") or "").strip()
                        sid = str(row.get("sender_id") or "").strip()
                        ptype = normalize_platform_type(ctx.platform_types.get(pid) or pid)

                        # Strip ALL WebChat, private-only platforms, owner DMs, and private chats.
                        if (
                            ptype in PRIVATE_ONLY_PLATFORMS
                            or uid.startswith("webchat!")
                            or uid in private_webchat_cids
                            or uid in ctx.owner_ids
                        ):
                            continue

                        # Handle UMO-like user_id or compound group user_id.
                        is_wl_group = False
                        if ":" in uid and parse_umo(uid) is not None:
                            new_umo = ctx.sanitize_group_umo(uid)
                            if new_umo is None:
                                continue
                            parsed_u = parse_umo(uid)
                            gid_u = extract_group_id(
                                uid, ctx.owner_ids, platform_types=ctx.platform_types
                            )
                            is_wl_group = bool(
                                gid_u
                                and is_group_whitelisted(
                                    gid_u,
                                    ctx.whitelist_groups,
                                    platform_id=parsed_u.platform_id if parsed_u else pid,
                                )
                            )
                            new_uid = new_umo
                        else:
                            canonical_gid = extract_group_id(
                                f"{pid}:GroupMessage:{uid}",
                                ctx.owner_ids,
                                platform_types=ctx.platform_types,
                            )
                            if canonical_gid is None:
                                continue
                            is_known_group = (pid, canonical_gid) in known_group_pairs
                            if not is_known_group and (
                                uid in private_session_ids
                                or (sid and sid == uid)
                            ):
                                continue
                            is_wl_group = is_group_whitelisted(
                                canonical_gid, ctx.whitelist_groups, platform_id=pid
                            )
                            mapped_gid = ctx.resolve_group_id(canonical_gid, platform_id=pid)
                            if uid.startswith("room%"):
                                new_uid = f"room%{mapped_gid}"
                            elif "#" in uid:
                                _, thread_id = uid.split("#", 1)
                                new_uid = f"{mapped_gid}#{thread_id}"
                            else:
                                new_uid = mapped_gid

                        new_row = copy.deepcopy(row)
                        new_row["user_id"] = new_uid
                        if sid and sid in ctx.owner_ids:
                            new_row["sender_id"] = "<OWNER>"
                        elif sid and not is_wl_group and sid in private_only_session_ids:
                            new_row["sender_id"] = "<REDACTED_USER>"
                        elif sid:
                            new_row["sender_id"] = ctx.scrub_str(sid)
                        if isinstance(new_row.get("sender_name"), str):
                            if sid and sid in ctx.owner_ids:
                                new_row["sender_name"] = "Owner"
                            elif sid and not is_wl_group and sid in private_only_session_ids:
                                new_row["sender_name"] = "Member"
                            else:
                                new_row["sender_name"] = ctx.scrub_str(new_row["sender_name"])
                        if new_row.get("content") is not None:
                            new_row["content"] = ctx.scrub_json_value(new_row["content"])
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl == "platform_sessions":
                    out_rows = []
                    for row in rows:
                        pid = str(row.get("platform_id") or "").strip()
                        is_grp = int(row.get("is_group") or 0)
                        if pid.lower() == "webchat" or is_grp == 0:
                            continue
                        new_row = copy.deepcopy(row)
                        sid = str(new_row.get("session_id") or "").strip()
                        mapped = ctx.resolve_group_id(sid, platform_id=pid)
                        new_row["session_id"] = mapped
                        new_row["creator"] = ""
                        if isinstance(new_row.get("display_name"), str):
                            if is_group_whitelisted(sid, ctx.whitelist_groups, platform_id=pid):
                                new_row["display_name"] = ctx.scrub_str(new_row["display_name"])
                            else:
                                new_row["display_name"] = f"Group {mapped}"
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl == "agent_configs":
                    out_rows = []
                    for row in rows:
                        new_row = copy.deepcopy(row)
                        if isinstance(new_row.get("description"), str):
                            new_row["description"] = ctx.scrub_str(new_row["description"])
                        if isinstance(new_row.get("config"), dict):
                            res = scrub_plugin_config(
                                new_row["config"],
                                file_path="databases/main_db.json:agent_configs",
                                owner_ids=ctx.owner_ids,
                                whitelist_groups=ctx.whitelist_groups,
                                platform_types=ctx.platform_types,
                                extra_official_api_hosts=ctx.extra_official_api_hosts,
                                custom_denylist=ctx.custom_denylist,
                                known_secrets=ctx.harvested_secrets,
                                known_relay_hosts=ctx.all_relay_hosts(),
                                salt=ctx.salt,
                            )
                            new_row["config"] = res.data
                            ctx.redactions.extend(res.redactions)
                            ctx.harvested_secrets.update(res.harvested_secrets)
                            ctx.harvested_relay_hosts.update(res.harvested_relay_hosts)
                            ctx.harvested_os_usernames.update(res.harvested_os_usernames)
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl == "preferences":
                    out_rows = []
                    for row in rows:
                        scope = str(row.get("scope") or "").strip().lower()
                        scope_id = str(row.get("scope_id") or "").strip()
                        pref_key = str(row.get("key") or "").strip()

                        # Drop sensitive keys or keys dropped by plugin rules.
                        if _match_any_glob(pref_key.lower(), [g.lower() for g in pref_drop_globs]):
                            continue

                        # Drop excluded plugin preferences.
                        if (
                            scope == "plugin"
                            and normalize_plugin_key(scope_id) in excluded_plugin_norms
                        ):
                            continue

                        new_scope_id = scope_id
                        if scope in ("umo", "umop"):
                            # Drop private UMOs, WebChat UMOs, or DingTalk owner-only UMOs.
                            if scope_id.startswith("webchat!") or scope_id in ctx.owner_ids:
                                continue
                            parsed = parse_umo(scope_id)
                            if parsed is not None:
                                new_umo = ctx.sanitize_group_umo(scope_id)
                                if new_umo is None:
                                    continue
                                new_scope_id = new_umo
                            elif (
                                ":FriendMessage:" in scope_id
                                or ":OtherMessage:" in scope_id
                                or scope_id in private_session_ids
                            ):
                                continue

                        new_row = copy.deepcopy(row)
                        new_row["scope_id"] = new_scope_id
                        if new_row.get("value") is not None:
                            new_row["value"] = ctx.scrub_json_value(new_row["value"])
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl == "cron_jobs":
                    out_rows = []
                    for row in rows:
                        payload = row.get("payload")
                        target_umo = _extract_umo_from_cron_payload(payload)
                        if target_umo:
                            if target_umo in ctx.owner_ids or target_umo.startswith("webchat!"):
                                continue
                            parsed = parse_umo(target_umo)
                            if parsed is not None:
                                new_umo = ctx.sanitize_group_umo(target_umo)
                                if new_umo is None:
                                    continue
                                new_row = copy.deepcopy(row)
                                if isinstance(new_row.get("payload"), dict):
                                    for k in (
                                        "umo",
                                        "target_umo",
                                        "unified_msg_origin",
                                        "session",
                                        "session_id",
                                    ):
                                        if new_row["payload"].get(k) == target_umo:
                                            new_row["payload"][k] = new_umo
                            else:
                                new_row = copy.deepcopy(row)
                        else:
                            new_row = copy.deepcopy(row)

                        for text_col in ("name", "description", "last_error"):
                            if isinstance(new_row.get(text_col), str):
                                new_row[text_col] = ctx.scrub_str(new_row[text_col])
                        if new_row.get("payload") is not None:
                            new_row["payload"] = ctx.scrub_json_value(new_row["payload"])
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl == "umo_aliases":
                    out_rows = []
                    for row in rows:
                        raw_umo = str(row.get("umo") or "").strip()
                        new_umo = ctx.sanitize_group_umo(raw_umo)
                        if new_umo is None:
                            continue
                        new_row = copy.deepcopy(row)
                        new_row["umo"] = new_umo
                        new_row["creator_sender_id"] = ""
                        parsed_raw = parse_umo(raw_umo)
                        gid = extract_group_id(
                            raw_umo, ctx.owner_ids, platform_types=ctx.platform_types
                        )
                        wl = bool(
                            gid
                            and is_group_whitelisted(
                                gid,
                                ctx.whitelist_groups,
                                platform_id=parsed_raw.platform_id if parsed_raw else "",
                            )
                        )
                        if wl:
                            for col in ("auto_name", "user_alias"):
                                if isinstance(new_row.get(col), str):
                                    new_row[col] = ctx.scrub_str(new_row[col])
                        else:
                            anon = ctx.resolve_group_id(gid or "unknown")
                            new_row["auto_name"] = f"Group {anon}"
                            new_row["user_alias"] = None
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl == "umo_senders":
                    out_rows = []
                    for row in rows:
                        raw_umo = str(row.get("umo") or "").strip()
                        sid = str(row.get("sender_id") or "").strip()
                        if sid in ctx.owner_ids:
                            continue
                        new_umo = ctx.sanitize_group_umo(raw_umo)
                        if new_umo is None:
                            continue
                        parsed_raw = parse_umo(raw_umo)
                        gid = extract_group_id(
                            raw_umo, ctx.owner_ids, platform_types=ctx.platform_types
                        )
                        is_wl = bool(
                            gid
                            and is_group_whitelisted(
                                gid,
                                ctx.whitelist_groups,
                                platform_id=parsed_raw.platform_id if parsed_raw else "",
                            )
                        )
                        if not is_wl and sid in private_only_session_ids:
                            continue
                        new_row = copy.deepcopy(row)
                        new_row["umo"] = new_umo
                        if isinstance(new_row.get("sender_name"), str):
                            new_row["sender_name"] = ctx.scrub_str(new_row["sender_name"])
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl in ("provider_stats", "chat_request_stats"):
                    out_rows = []
                    for row in rows:
                        plugin_id_val = str(row.get("plugin_id") or "").strip()
                        if (
                            plugin_id_val
                            and normalize_plugin_key(plugin_id_val) in excluded_plugin_norms
                        ):
                            continue
                        raw_umo = row.get("umo")
                        new_row = copy.deepcopy(row)
                        if isinstance(raw_umo, str) and raw_umo.strip():
                            new_umo = ctx.sanitize_group_umo(raw_umo)
                            if new_umo is None:
                                continue
                            new_row["umo"] = new_umo
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl in ("command_configs", "command_conflicts"):
                    out_rows = []
                    for row in rows:
                        pname = str(row.get("plugin_name") or "").strip()
                        if pname and normalize_plugin_key(pname) in excluded_plugin_norms:
                            continue
                        new_row = copy.deepcopy(row)
                        if isinstance(new_row.get("note"), str):
                            new_row["note"] = ctx.scrub_str(new_row["note"])
                        if new_row.get("extra_data") is not None:
                            new_row["extra_data"] = ctx.scrub_json_value(new_row["extra_data"])
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl in ("personas", "persona_folders"):
                    out_rows = []
                    for row in rows:
                        new_row = copy.deepcopy(row)
                        for col, val in list(new_row.items()):
                            if isinstance(val, str):
                                new_row[col] = ctx.scrub_str(val)
                            elif isinstance(val, (list, dict)):
                                new_row[col] = ctx.scrub_json_value(val)
                        out_rows.append(new_row)
                    scrubbed_tables[tbl] = out_rows
                    continue

                if tbl == "platform_stats":
                    scrubbed_tables[tbl] = copy.deepcopy(rows)
                    continue

                # Forward-compatible generic scrubber for any new AstrBot 4.31+ tables.
                out_rows = []
                for row in rows:
                    drop = False
                    new_row = copy.deepcopy(row)
                    for col, val in list(new_row.items()):
                        col_lower = col.lower()
                        if isinstance(val, str) and val.strip():
                            if col_lower == "umo":
                                new_umo = ctx.sanitize_group_umo(val)
                                if new_umo is None:
                                    drop = True
                                    break
                                new_row[col] = new_umo
                            elif col_lower in ("owner", "creator", "user_id", "sender_id"):
                                stripped_v = val.strip()
                                if stripped_v in ctx.owner_ids or stripped_v.startswith("webchat!"):
                                    drop = True
                                    break
                                new_row[col] = ctx.scrub_str(val)
                            else:
                                new_row[col] = ctx.scrub_str(val)
                        elif isinstance(val, (dict, list)):
                            new_row[col] = ctx.scrub_json_value(val)
                    if not drop:
                        out_rows.append(new_row)
                scrubbed_tables[tbl] = out_rows

            for tbl in target_tables:
                before = len(raw_tables.get(tbl, []))
                after = len(scrubbed_tables.get(tbl, []))
                stats[tbl] = {"before": before, "after": after, "removed": before - after}

            # Optional sanitized SQLite output with secure_delete=ON + VACUUM.
            if output_sqlite_path is not None:
                for tbl in target_tables:
                    _rewrite_sqlite_table_from_rows(
                        conn,
                        tbl,
                        table_cols_map[tbl],
                        scrubbed_tables.get(tbl, []),
                    )
                _finalize_sqlite_hygiene(conn, snapshot_path)

        if output_sqlite_path is not None:
            output_sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(snapshot_path, output_sqlite_path)
            _remove_sqlite_sidecars(output_sqlite_path)

        return MainDbScrubResult(
            tables=scrubbed_tables,
            stats=stats,
            dropped_private_umos=dropped_private_umos,
            group_id_map=dict(ctx.group_id_map),
        )
    finally:
        tmp_ctx.cleanup()


# ---------------------------------------------------------------------------
# Knowledge Base Database Scrubber (100% generic, zero personal KB names)
# ---------------------------------------------------------------------------


def scrub_kb_databases(
    kb_root: Path,
    *,
    ctx: ScrubContext,
    workdir: Optional[Path] = None,
) -> Dict[str, List[Dict[str, Any]]]:
    """Read and sanitize ``knowledge_base/kb.db`` metadata tables generically."""
    kb_db = kb_root / "kb.db"
    if not kb_db.is_file():
        return {"knowledge_bases": [], "kb_documents": [], "kb_media": []}

    tmp_ctx = tempfile.TemporaryDirectory(prefix="astrbot_kbdb_", dir=workdir)
    try:
        snapshot_path = Path(tmp_ctx.name) / "kb.snapshot.db"
        snapshot_sqlite_readonly(kb_db, snapshot_path)

        result: Dict[str, List[Dict[str, Any]]] = {
            "knowledge_bases": [],
            "kb_documents": [],
            "kb_media": [],
        }
        with closing(sqlite3.connect(str(snapshot_path))) as conn:
            _configure_sqlite_conn(conn)
            tables = _list_tables(conn)
            fts_skip = _fts5_shadow_tables(conn) | set(_detect_fts5_tables(conn))
            for tbl in tables:
                if tbl.startswith("sqlite_") or tbl == "alembic_version" or tbl in fts_skip:
                    continue
                col_info = _table_columns_info(conn, tbl)
                rows = conn.execute(f"SELECT * FROM {_quote_ident(tbl)}").fetchall()
                cleaned_rows: List[Dict[str, Any]] = []
                for row in rows:
                    rec = _deserialize_row(row, col_info)
                    for col, val in list(rec.items()):
                        if isinstance(val, (bytes, bytearray)):
                            rec[col] = None
                        elif isinstance(val, str):
                            rec[col] = ctx.scrub_str(val)
                        elif isinstance(val, (dict, list)):
                            rec[col] = ctx.scrub_json_value(val)
                    cleaned_rows.append(rec)
                result[tbl] = cleaned_rows
        return result
    finally:
        tmp_ctx.cleanup()


# ---------------------------------------------------------------------------
# Plugin Code Directory Sanitizer (strips runtime DBs, secrets, cookies, logs)
# ---------------------------------------------------------------------------


@dataclass
class PluginScrubReport:
    """Disposition and metrics produced when sanitizing one plugin's code or data."""

    plugin_id: str
    policy: PluginPolicy
    action: str
    files_copied: int = 0
    files_skipped: int = 0
    sqlite_scrubbed: int = 0
    json_scrubbed: int = 0
    skipped_samples: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


def _is_forbidden_plugin_code_file(path: Path, *, include_media_cache: bool) -> Tuple[bool, str]:
    name_lower = path.name.lower()
    if name_lower == ".env" or name_lower.startswith(".env."):
        return True, "env_file"
    if any(tok in name_lower for tok in ("cookie", "cookies", "credential", "session_token")):
        return True, "session_or_cookie"
    if name_lower.endswith(_PLUGIN_CODE_FORBIDDEN_SUFFIXES):
        return True, "runtime_state_or_secret"
    if not include_media_cache and path.suffix.lower() in _PLUGIN_CODE_MEDIA_SUFFIXES:
        return True, "media_cache"
    # Catch disguised SQLite files regardless of extension via 16-byte magic header!
    if is_sqlite_file(path):
        return True, "sqlite_magic_in_code_dir"
    return False, ""


def sanitize_plugin_code_dir(
    plugin_id: str,
    src_plugin_dir: Path,
    dst_plugin_dir: Path,
    *,
    policy: PluginPolicy = "holdback",
    include_media_cache: bool = False,
    os_usernames: Collection[str] = (),
    harvested_secrets: Collection[str] = (),
    relay_hosts: Collection[str] = (),
    owner_ids: Collection[str] = (),
) -> PluginScrubReport:
    """Copy plugin source code cleanly while stripping runtime DBs, secrets, cookies, and tests.

    Also scrubs OS home paths referencing real/detected ``os_usernames`` (and
    non-placeholder usernames) plus any real configured ``harvested_secrets``,
    ``relay_hosts``, and ``owner_ids`` from staged text/JSON/code files while
    leaving benign documentation placeholder usernames untouched.
    """
    report = PluginScrubReport(
        plugin_id=plugin_id,
        policy=policy,
        action="code_sanitized",
    )
    if not src_plugin_dir.is_dir():
        return report

    root = src_plugin_dir.resolve()
    dst_plugin_dir.mkdir(parents=True, exist_ok=True)
    has_indicators = bool(harvested_secrets or relay_hosts or owner_ids)

    for dirpath, dirnames, filenames in os.walk(src_plugin_dir, followlinks=False):
        current = Path(dirpath)
        kept_dirs: List[str] = []
        for d in dirnames:
            lowered = d.lower()
            if lowered in _PLUGIN_CODE_SKIP_DIRS:
                continue
            sub = current / d
            if lowered == "cache" and not (sub / "__init__.py").is_file():
                continue
            if sub.is_symlink():
                try:
                    ensure_within_root(sub, root)
                except SymlinkEscapeError:
                    report.files_skipped += 1
                    report.notes.append(f"Blocked external symlink dir: {d}")
                    continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in filenames:
            src_file = current / fname
            if src_file.is_symlink():
                try:
                    ensure_within_root(src_file, root)
                except SymlinkEscapeError:
                    report.files_skipped += 1
                    report.notes.append(f"Blocked external symlink file: {fname}")
                    continue

            forbidden, reason = _is_forbidden_plugin_code_file(
                src_file, include_media_cache=include_media_cache
            )
            rel = src_file.relative_to(src_plugin_dir).as_posix()
            if forbidden:
                report.files_skipped += 1
                if len(report.skipped_samples) < 10:
                    report.skipped_samples.append(f"{rel} ({reason})")
                continue

            target_file = dst_plugin_dir / rel
            target_file.parent.mkdir(parents=True, exist_ok=True)
            copied_scrubbed = False
            if src_file.suffix.lower() in _PLUGIN_CODE_TEXT_SUFFIXES:
                try:
                    if src_file.stat().st_size <= _MAX_PLUGIN_CODE_TEXT_BYTES:
                        raw_text = src_file.read_text(encoding="utf-8")
                        scrubbed_text, path_reasons = scrub_os_home_paths(
                            raw_text,
                            os_usernames=os_usernames,
                            preserve_placeholder_users=True,
                        )
                        ind_reasons: List[str] = []
                        if has_indicators:
                            scrubbed_text, ind_reasons = scrub_known_indicators_in_text(
                                scrubbed_text,
                                owner_ids=owner_ids,
                                harvested_secrets=harvested_secrets,
                                relay_hosts=relay_hosts,
                            )
                        if (path_reasons or ind_reasons) and scrubbed_text != raw_text:
                            target_file.write_text(scrubbed_text, encoding="utf-8")
                            copied_scrubbed = True
                except (OSError, UnicodeDecodeError):
                    copied_scrubbed = False
            if not copied_scrubbed:
                shutil.copy2(src_file, target_file)
            report.files_copied += 1

    return report


# ---------------------------------------------------------------------------
# Declarative JSON & SQLite Rule Runners + Generic Plugin Data Scrubber
# ---------------------------------------------------------------------------


def _apply_json_transform(
    data: Any,
    tx: JsonTransformRule,
    ctx: ScrubContext,
) -> Any:
    result = copy.deepcopy(data)

    def _clear_key_recursive(obj: Any, target_keys: Set[str]) -> Any:
        if isinstance(obj, dict):
            out: Dict[str, Any] = {}
            for k, v in obj.items():
                if str(k) in target_keys:
                    if isinstance(v, str):
                        out[k] = ""
                    elif isinstance(v, list):
                        out[k] = []
                    elif isinstance(v, dict):
                        out[k] = {}
                    else:
                        out[k] = None
                else:
                    out[k] = _clear_key_recursive(v, target_keys)
            return out
        if isinstance(obj, list):
            return [_clear_key_recursive(item, target_keys) for item in obj]
        return obj

    if tx.clear_keys:
        result = _clear_key_recursive(result, set(tx.clear_keys))

    if isinstance(result, dict):
        for reset_k, reset_v in tx.reset_values.items():
            if reset_k in result:
                result[reset_k] = copy.deepcopy(reset_v)

        for map_key in tx.drop_private_keys_in:
            sub = result.get(map_key)
            if isinstance(sub, dict):
                cleaned: Dict[str, Any] = {}
                for k, v in sub.items():
                    k_str = str(k).strip()
                    if (
                        k_str in ctx.owner_ids
                        or k_str.startswith("webchat!")
                        or (
                            parse_umo(k_str) is not None
                            and is_private_umo(k_str, platform_types=ctx.platform_types)
                        )
                    ):
                        continue
                    cleaned[k] = v
                result[map_key] = cleaned

        for map_key in tx.drop_owner_keys_in:
            sub = result.get(map_key)
            if isinstance(sub, dict):
                result[map_key] = {
                    k: v for k, v in sub.items() if str(k).strip() not in ctx.owner_ids
                }

        for map_key in tx.anonymize_group_keys_in:
            sub = result.get(map_key)
            if isinstance(sub, dict):
                new_map: Dict[str, Any] = {}
                for k, v in sub.items():
                    k_str = str(k).strip()
                    if k_str in ctx.owner_ids or k_str.startswith("webchat!"):
                        continue
                    parsed = parse_umo(k_str)
                    if parsed is not None:
                        new_umo = ctx.sanitize_group_umo(k_str)
                        if new_umo is None:
                            continue
                        new_map[new_umo] = v
                    else:
                        new_map[ctx.resolve_group_id(k_str)] = v
                result[map_key] = new_map

        for flt in tx.filter_private_items_in:
            arr_key = str(flt.get("path") or "").strip()
            arr = result.get(arr_key)
            if isinstance(arr, list):
                umo_f = flt.get("umo_field")
                user_f = flt.get("user_field")
                grp_f = flt.get("group_field")
                kept_items: List[Any] = []
                for item in arr:
                    if not isinstance(item, dict):
                        kept_items.append(item)
                        continue
                    if umo_f and isinstance(item.get(umo_f), str):
                        new_umo = ctx.sanitize_group_umo(item[umo_f])
                        if new_umo is None:
                            continue
                        item = copy.deepcopy(item)
                        item[umo_f] = new_umo
                    if user_f and str(item.get(user_f) or "").strip() in ctx.owner_ids:
                        continue
                    if grp_f and item.get(grp_f) is not None:
                        item = copy.deepcopy(item)
                        item[grp_f] = ctx.resolve_group_id(str(item[grp_f]))
                    kept_items.append(item)
                result[arr_key] = kept_items

    return ctx.scrub_json_value(result)


def _scrub_sqlite_table_generic(
    conn: sqlite3.Connection,
    tbl: str,
    ctx: ScrubContext,
    *,
    deleted_rowids_by_table: Dict[str, Set[int]],
    deleted_private_texts: Set[str],
    drop_private_rows: bool = True,
) -> None:
    """Generically scrub one SQLite table (supports ROWID & WITHOUT ROWID, triggers & FKs)."""
    col_info = _table_columns_info(conn, tbl)
    col_names = [c[0] for c in col_info]
    if not col_names:
        return
    qtable = _quote_ident(tbl)
    qcols = ", ".join(_quote_ident(c) for c in col_names)
    pk_cols = [c[0] for c in sorted((c for c in col_info if c[2] > 0), key=lambda c: c[2])]
    single_int_pk = (
        pk_cols[0]
        if len(pk_cols) == 1
        and any(c[0] == pk_cols[0] and "INT" in c[1] for c in col_info)
        else None
    )

    has_rowid = True
    try:
        rows = conn.execute(f"SELECT rowid AS _dm_rowid, {qcols} FROM {qtable}").fetchall()
    except sqlite3.Error:
        has_rowid = False
        if not pk_cols:
            return
        try:
            rows = conn.execute(f"SELECT {qcols} FROM {qtable}").fetchall()
        except sqlite3.Error:
            return

    if not rows:
        return

    where_clause = (
        "rowid = ?"
        if has_rowid
        else " AND ".join(f"{_quote_ident(c)} = ?" for c in pk_cols)
    )
    private_ids = ctx.all_private_identities()
    to_delete: List[Tuple[Any, ...]] = []
    to_update: List[Tuple[Dict[str, Any], Tuple[Any, ...]]] = []

    for row in rows:
        key_tuple: Tuple[Any, ...] = (
            (int(row["_dm_rowid"]),)
            if has_rowid
            else tuple(row[c] for c in pk_cols)
        )
        drop = False
        updates: Dict[str, Any] = {}

        for col in col_names:
            val = row[col]
            col_l = col.lower()

            if isinstance(val, int) and not isinstance(val, bool):
                sval_int = str(val)
                if col_l in (
                    "user_id",
                    "owner_id",
                    "sender_id",
                    "creator",
                    "qq",
                    "uid",
                    "member_id",
                ):
                    if drop_private_rows and sval_int in private_ids:
                        drop = True
                        break
                    if sval_int in private_ids:
                        updates[col] = 0
                    continue
                if col_l in ("group_id", "chat_id", "room_id", "channel_id", "gid"):
                    if drop_private_rows and sval_int in private_ids:
                        drop = True
                        break
                    mapped = ctx.resolve_group_id(sval_int)
                    if mapped != sval_int and mapped.isdigit():
                        updates[col] = int(mapped)
                    continue
                if (
                    col != single_int_pk
                    and len(sval_int) >= 5
                    and sval_int in private_ids
                ):
                    updates[col] = 0
                continue

            if not isinstance(val, str) or not val:
                continue
            sval = val.strip()
            if not sval:
                continue

            # Unconditionally drop rows belonging to inherently private-only platforms
            # (e.g. webchat, wecom, weixin_oc) in both unmatched and rule-handled tables.
            if (
                col_l in ("platform", "platform_id")
                and normalize_platform_type(sval) in PRIVATE_ONLY_PLATFORMS
            ):
                drop = True
                break

            if drop_private_rows:
                if col_l in ("scope", "scope_type", "scope_kind", "chat_type", "session_type"):
                    if sval.lower() in _SQLITE_PRIVATE_SCOPE_VALUES:
                        drop = True
                        break
                if col_l == "visibility" and sval.lower() in _SQLITE_PRIVATE_VISIBILITY_VALUES:
                    drop = True
                    break
                if col_l in (
                    "session_id",
                    "scope_id",
                    "source_key",
                    "namespace_scope",
                ):
                    compact_lower = sval.replace(" ", "").lower()
                    if (
                        ":friendmessage:" in compact_lower
                        or ":othermessage:" in compact_lower
                        or "webchat!" in compact_lower
                        or '"kind":"private"' in compact_lower
                    ):
                        drop = True
                        break

            if col_l in ("umo", "unified_msg_origin", "session_umo") or (
                ":" in sval and parse_umo(sval) is not None
            ):
                new_umo = ctx.sanitize_group_umo(sval)
                if new_umo is None:
                    if drop_private_rows:
                        drop = True
                        break
                    updates[col] = "<REDACTED_PRIVATE_UMO>"
                    continue
                if new_umo != val:
                    updates[col] = new_umo
                continue

            if col_l in (
                "user_id",
                "owner_id",
                "sender_id",
                "creator",
                "native_account_id",
                "actor",
            ):
                if sval in private_ids or sval.startswith("webchat!"):
                    if drop_private_rows:
                        drop = True
                        break
                    updates[col] = "<REDACTED_OWNER>"
                    continue

            if col_l in ("group_id", "chat_id", "room_id", "channel_id", "gid"):
                if sval in private_ids or sval.startswith("webchat!"):
                    if drop_private_rows:
                        drop = True
                        break
                    updates[col] = "<REDACTED_OWNER>"
                    continue
                mapped = ctx.resolve_group_id(sval)
                if mapped != val:
                    updates[col] = mapped
                continue

            cleaned = ctx.scrub_str(val)
            if cleaned != val:
                updates[col] = cleaned

        if drop:
            to_delete.append(key_tuple)
            if has_rowid:
                deleted_rowids_by_table.setdefault(tbl, set()).add(int(key_tuple[0]))
            for col in col_names:
                cell = row[col]
                if isinstance(cell, str) and len(cell.strip()) >= 8:
                    deleted_private_texts.add(cell.strip())
        elif updates:
            to_update.append((updates, key_tuple))

    if not to_delete and not to_update:
        return

    saved_triggers = _save_and_drop_triggers(conn, tbl)
    try:
        for key_tuple in to_delete:
            try:
                conn.execute(f"DELETE FROM {qtable} WHERE {where_clause}", key_tuple)
            except sqlite3.Error:
                pass

        for updates, key_tuple in to_update:
            set_clause = ", ".join(f"{_quote_ident(c)} = ?" for c in updates)
            try:
                conn.execute(
                    f"UPDATE {qtable} SET {set_clause} WHERE {where_clause}",
                    (*updates.values(), *key_tuple),
                )
            except sqlite3.IntegrityError:
                # UNIQUE constraint collision after anonymizing/scrubbing -> delete duplicate row.
                try:
                    conn.execute(f"DELETE FROM {qtable} WHERE {where_clause}", key_tuple)
                except sqlite3.Error:
                    pass
            except sqlite3.Error:
                pass
    finally:
        _restore_triggers(conn, saved_triggers)


def _scrub_sqlite_with_rule(
    db_path: Path,
    rules: Sequence[SqliteRule],
    ctx: ScrubContext,
) -> None:
    """Apply declarative ``SqliteRule`` definitions PLUS mandatory defense-in-depth scrubbing.

    Every non-truncated, non-FTS-shadow user table not explicitly handled by the
    rule is automatically scrubbed by ``_scrub_sqlite_table_generic()`` (and
    unlisted columns of rule-handled tables receive a safety-net text scrub),
    followed by FK orphan pruning, FTS5 cleanup/rebuild, ``secure_delete=ON``,
    and ``VACUUM``.
    """
    with closing(sqlite3.connect(str(db_path))) as conn:
        _configure_sqlite_conn(conn)
        conn.execute("PRAGMA secure_delete = ON")
        existing_tables = set(_list_tables(conn))
        fts_tables = set(_detect_fts5_tables(conn))
        fts_shadows = _fts5_shadow_tables(conn)
        fts_to_rebuild: List[str] = []
        deleted_rowids_by_table: Dict[str, Set[int]] = {}
        deleted_private_texts: Set[str] = set()
        truncated_tables: Set[str] = set()
        rule_handled_tables: Set[str] = set()

        for rule in rules:
            # 1. Truncate private/audit/cache tables.
            for tbl in rule.truncate_tables:
                if tbl in existing_tables:
                    truncated_tables.add(tbl)
                    rule_handled_tables.add(tbl)
                    try:
                        for r in conn.execute(f"SELECT * FROM {_quote_ident(tbl)}").fetchall():
                            for cell in tuple(r):
                                if isinstance(cell, str) and len(cell.strip()) >= 8:
                                    deleted_private_texts.add(cell.strip())
                    except sqlite3.Error:
                        pass
                    saved_trgs = _save_and_drop_triggers(conn, tbl)
                    try:
                        conn.execute(f"DELETE FROM {_quote_ident(tbl)}")
                    finally:
                        _restore_triggers(conn, saved_trgs)

            # 2. Delete private rows dynamically checking column existence.
            for pf in rule.delete_where_private:
                if pf.table not in existing_tables or pf.table in truncated_tables:
                    continue
                rule_handled_tables.add(pf.table)
                cols = {c[0] for c in _table_columns_info(conn, pf.table)}
                qtable = _quote_ident(pf.table)

                # Inspect rows via aliased rowid to avoid id INTEGER PRIMARY KEY alias collisions.
                all_col_list = [c[0] for c in _table_columns_info(conn, pf.table)]
                extra_qcols = ", ".join(_quote_ident(c) for c in all_col_list)
                select_expr = (
                    f"rowid AS _dm_rowid, {extra_qcols}" if extra_qcols else "rowid AS _dm_rowid"
                )
                priv_scopes = {s.lower() for s in pf.private_scope_values}

                rowids_to_delete: List[int] = []
                try:
                    fetched_rows = conn.execute(f"SELECT {select_expr} FROM {qtable}").fetchall()
                except sqlite3.OperationalError:
                    continue
                for row in fetched_rows:
                    should_del = False
                    if pf.scope_column and pf.scope_column in cols:
                        sval = str(row[pf.scope_column] or "").strip().lower()
                        if sval in priv_scopes:
                            should_del = True
                    if not should_del and pf.umo_column and pf.umo_column in cols:
                        uval = str(row[pf.umo_column] or "").strip()
                        if uval:
                            uval_compact = uval.replace(" ", "").lower()
                            if (
                                uval.startswith("webchat!")
                                or uval in ctx.owner_ids
                                or ":friendmessage:" in uval_compact
                                or ":othermessage:" in uval_compact
                                or '"kind":"private"' in uval_compact
                            ):
                                should_del = True
                            elif parse_umo(uval) is not None:
                                if ctx.sanitize_group_umo(uval) is None:
                                    should_del = True
                    if not should_del and pf.user_column and pf.user_column in cols:
                        u_id = str(row[pf.user_column] or "").strip()
                        g_id = (
                            str(row[pf.group_column] or "").strip()
                            if pf.group_column and pf.group_column in cols
                            else ""
                        )
                        if u_id in ctx.owner_ids or (
                            u_id and not g_id and u_id.startswith("webchat!")
                        ):
                            should_del = True
                    if should_del:
                        rid = int(row["_dm_rowid"])
                        rowids_to_delete.append(rid)
                        deleted_rowids_by_table.setdefault(pf.table, set()).add(rid)
                        for col_n in all_col_list:
                            cell = row[col_n]
                            if isinstance(cell, str) and len(cell.strip()) >= 8:
                                deleted_private_texts.add(cell.strip())

                if rowids_to_delete:
                    saved_trgs = _save_and_drop_triggers(conn, pf.table)
                    try:
                        for rid in rowids_to_delete:
                            conn.execute(f"DELETE FROM {qtable} WHERE rowid = ?", (rid,))
                    finally:
                        _restore_triggers(conn, saved_trgs)

            # 3. Anonymize group columns.
            for gcol in rule.anonymize_group_columns:
                if gcol.table not in existing_tables or gcol.table in truncated_tables:
                    continue
                rule_handled_tables.add(gcol.table)
                cols = {c[0] for c in _table_columns_info(conn, gcol.table)}
                if gcol.column not in cols:
                    continue
                qtable = _quote_ident(gcol.table)
                qcol = _quote_ident(gcol.column)
                has_plat = bool(gcol.platform_column and gcol.platform_column in cols)
                sql = (
                    f"SELECT rowid AS _dm_rowid, {qcol}, {_quote_ident(gcol.platform_column)} "
                    f"FROM {qtable}"
                    if has_plat and gcol.platform_column
                    else f"SELECT rowid AS _dm_rowid, {qcol} FROM {qtable}"
                )
                try:
                    anon_rows = conn.execute(sql).fetchall()
                except sqlite3.OperationalError:
                    continue
                saved_trgs = _save_and_drop_triggers(conn, gcol.table)
                try:
                    for row in anon_rows:
                        raw_val = row[1]
                        if raw_val is None:
                            continue
                        sval = str(raw_val).strip()
                        if not sval:
                            continue
                        plat = str(row[2] or "").strip() if has_plat else ""
                        if gcol.is_umo or parse_umo(sval) is not None:
                            new_val = ctx.sanitize_group_umo(sval)
                            if new_val is None:
                                conn.execute(f"DELETE FROM {qtable} WHERE rowid = ?", (row[0],))
                                continue
                        else:
                            if sval in ctx.owner_ids or sval.startswith("webchat!"):
                                conn.execute(f"DELETE FROM {qtable} WHERE rowid = ?", (row[0],))
                                continue
                            new_val = ctx.resolve_group_id(sval, platform_id=plat)
                        if new_val != sval:
                            try:
                                conn.execute(
                                    f"UPDATE {qtable} SET {qcol} = ? WHERE rowid = ?",
                                    (new_val, row[0]),
                                )
                            except sqlite3.IntegrityError:
                                conn.execute(f"DELETE FROM {qtable} WHERE rowid = ?", (row[0],))
                finally:
                    _restore_triggers(conn, saved_trgs)

            # 4. Scrub text/JSON columns.
            for tcol in rule.scrub_text_columns:
                if tcol.table not in existing_tables or tcol.table in truncated_tables:
                    continue
                rule_handled_tables.add(tcol.table)
                cols = {c[0] for c in _table_columns_info(conn, tcol.table)}
                valid_cols = [c for c in tcol.columns if c in cols]
                if not valid_cols:
                    continue
                qtable = _quote_ident(tcol.table)
                qcols = ", ".join(_quote_ident(c) for c in valid_cols)
                try:
                    t_rows = conn.execute(
                        f"SELECT rowid AS _dm_rowid, {qcols} FROM {qtable}"
                    ).fetchall()
                except sqlite3.OperationalError:
                    continue
                saved_trgs = _save_and_drop_triggers(conn, tcol.table)
                try:
                    for row in t_rows:
                        updates: Dict[str, Any] = {}
                        for c in valid_cols:
                            val = row[c]
                            if isinstance(val, str) and val:
                                cleaned = ctx.scrub_str(val)
                                if cleaned != val:
                                    updates[c] = cleaned
                        if updates:
                            set_clause = ", ".join(f"{_quote_ident(c)} = ?" for c in updates)
                            try:
                                conn.execute(
                                    f"UPDATE {qtable} SET {set_clause} WHERE rowid = ?",
                                    (*updates.values(), row["_dm_rowid"]),
                                )
                            except sqlite3.IntegrityError:
                                conn.execute(
                                    f"DELETE FROM {qtable} WHERE rowid = ?",
                                    (row["_dm_rowid"],),
                                )
                finally:
                    _restore_triggers(conn, saved_trgs)

            fts_to_rebuild.extend(rule.fts_rebuild_tables)

        # 5. Mandatory defense-in-depth: run generic scrubber on EVERY non-truncated,
        #    non-FTS-shadow user table not explicitly handled by the rule (and safety-net
        #    column scrub on rule-handled tables so zero unlisted columns leak!).
        user_tables = [
            t
            for t in sorted(existing_tables)
            if not t.startswith("sqlite_")
            and t not in fts_tables
            and t not in fts_shadows
            and t not in truncated_tables
        ]
        for tbl in user_tables:
            _scrub_sqlite_table_generic(
                conn,
                tbl,
                ctx,
                deleted_rowids_by_table=deleted_rowids_by_table,
                deleted_private_texts=deleted_private_texts,
                drop_private_rows=(tbl not in rule_handled_tables),
            )

        # 6. Cascade-prune orphaned FK children & clean standalone/contentless FTS5 tables.
        _prune_fk_orphans(conn)
        _scrub_standalone_fts5_tables(
            conn,
            ctx,
            deleted_rowids_by_table=deleted_rowids_by_table,
            deleted_private_texts=deleted_private_texts,
        )
        _reset_contentless_fts5_tables(conn)
        _finalize_sqlite_hygiene(conn, db_path, fts_tables=fts_to_rebuild)


def _scrub_standalone_fts5_tables(
    conn: sqlite3.Connection,
    ctx: ScrubContext,
    *,
    deleted_rowids_by_table: Optional[Mapping[str, Set[int]]] = None,
    deleted_private_texts: Optional[Set[str]] = None,
) -> None:
    """Scrub/delete private rows in standalone FTS5 tables (external-content ones use rebuild)."""
    del_rowids = deleted_rowids_by_table or {}
    del_texts = deleted_private_texts or set()

    for fts_tbl in _detect_fts5_tables(conn):
        if _fts5_is_external_content(conn, fts_tbl) or _fts5_is_contentless(conn, fts_tbl):
            continue
        col_info = _table_columns_info(conn, fts_tbl)
        col_names = [c[0] for c in col_info]
        if not col_names:
            continue

        # Match conventional paired base table names (e.g. notes_fts -> notes, fts_notes -> notes).
        paired_deleted_rowids: Set[int] = set()
        fts_lower = fts_tbl.lower()
        for base_tbl, rids in del_rowids.items():
            base_l = base_tbl.lower()
            if fts_lower in (f"{base_l}_fts", f"fts_{base_l}", f"{base_l}_fts5", f"{base_l}_index"):
                paired_deleted_rowids.update(rids)

        qtable = _quote_ident(fts_tbl)
        qcols = ", ".join(_quote_ident(c) for c in col_names)
        try:
            rows = conn.execute(f"SELECT rowid AS _dm_rowid, {qcols} FROM {qtable}").fetchall()
        except sqlite3.Error:
            continue
        for row in rows:
            rid = int(row["_dm_rowid"])
            drop = rid in paired_deleted_rowids
            updated_vals: List[Any] = []
            changed = False
            if not drop:
                for col in col_names:
                    val = row[col]
                    if isinstance(val, str) and val:
                        stripped = val.strip()
                        if stripped in del_texts:
                            drop = True
                            break
                        if parse_umo(val) is not None and is_private_umo(
                            val, platform_types=ctx.platform_types
                        ):
                            drop = True
                            break
                        cleaned = ctx.scrub_str(val)
                        if cleaned != val:
                            changed = True
                        updated_vals.append(cleaned)
                    else:
                        updated_vals.append(val)
            if drop:
                conn.execute(f"DELETE FROM {qtable} WHERE rowid = ?", (rid,))
            elif changed:
                conn.execute(f"DELETE FROM {qtable} WHERE rowid = ?", (rid,))
                placeholders = ", ".join("?" for _ in col_names)
                conn.execute(
                    f"INSERT INTO {qtable} (rowid, {qcols}) VALUES (?, {placeholders})",
                    (rid, *updated_vals),
                )


def scrub_sqlite_generic(db_path: Path, ctx: ScrubContext) -> None:
    """Generically scrub ANY unknown plugin SQLite DB with ``secure_delete=ON`` + ``VACUUM``."""
    with closing(sqlite3.connect(str(db_path))) as conn:
        _configure_sqlite_conn(conn)
        conn.execute("PRAGMA secure_delete = ON")

        fts_tables = set(_detect_fts5_tables(conn))
        fts_shadows = _fts5_shadow_tables(conn)
        tables = [
            t
            for t in _list_tables(conn)
            if not t.startswith("sqlite_") and t not in fts_shadows and t not in fts_tables
        ]
        deleted_rowids_by_table: Dict[str, Set[int]] = {}
        deleted_private_texts: Set[str] = set()

        for tbl in tables:
            _scrub_sqlite_table_generic(
                conn,
                tbl,
                ctx,
                deleted_rowids_by_table=deleted_rowids_by_table,
                deleted_private_texts=deleted_private_texts,
                drop_private_rows=True,
            )

        _prune_fk_orphans(conn)
        _scrub_standalone_fts5_tables(
            conn,
            ctx,
            deleted_rowids_by_table=deleted_rowids_by_table,
            deleted_private_texts=deleted_private_texts,
        )
        _reset_contentless_fts5_tables(conn)
        _finalize_sqlite_hygiene(conn, db_path, fts_tables=fts_tables)


def scrub_plugin_data(
    plugin_id: str,
    policy: PluginPolicy,
    src_data_dir: Optional[Path],
    dst_data_dir: Path,
    *,
    ctx: ScrubContext,
    rule: Optional[PluginRule] = None,
) -> PluginScrubReport:
    """Execute the 4-tier plugin data sanitization engine for one plugin.

    - ``exclude``: omits plugin data completely.
    - ``holdback``: safe default for unknown plugins — omits ``plugin_data/<plugin>/``
      completely and documents why in the returned ``PluginScrubReport``.
    - ``rule``: executes declarative ``PluginRule.data_rules`` (default-deny globs,
      SQLite rules + ``secure_delete=ON`` + FTS5 rebuild + ``VACUUM``, JSON
      transforms, and ``reset_json``).
    - ``generic_scrub``: recursive JSON/text/SQLite scrubbing with
      ``secure_delete=ON`` + FTS5 rebuild + ``VACUUM``, skipping binary media and
      cookie/key files by default.
    """
    if policy == "exclude":
        return PluginScrubReport(
            plugin_id=plugin_id,
            policy="exclude",
            action="excluded",
            notes=["Plugin excluded by policy; code, config, and data omitted."],
        )

    if policy == "holdback":
        skipped = 0
        if src_data_dir is not None and src_data_dir.is_dir():
            skipped = sum(1 for _ in src_data_dir.rglob("*") if _.is_file())
        return PluginScrubReport(
            plugin_id=plugin_id,
            policy="holdback",
            action="held_back",
            files_skipped=skipped,
            notes=[
                "plugin_data/ safely omitted under default 'holdback' policy for unknown plugin."
            ],
        )

    if src_data_dir is None or not src_data_dir.is_dir():
        return PluginScrubReport(
            plugin_id=plugin_id,
            policy=policy,
            action="no_data_dir",
        )

    root = src_data_dir.resolve()

    if policy == "rule":
        if rule is None:
            # Fail safe to holdback if policy='rule' was requested without a matching rule.
            return PluginScrubReport(
                plugin_id=plugin_id,
                policy="rule",
                action="held_back_missing_rule",
                notes=[
                    f"No declarative rule found for '{plugin_id}'; withheld plugin_data/ safely."
                ],
            )

        data_rule = rule.data_rules
        report = PluginScrubReport(plugin_id=plugin_id, policy="rule", action="rule_scrubbed")
        dst_data_dir.mkdir(parents=True, exist_ok=True)

        # Write explicit reset_json files first.
        written_resets: Set[str] = set()
        for rel_reset, payload in data_rule.reset_json.items():
            rel_norm = Path(rel_reset).as_posix().lstrip("/")
            out_file = dst_data_dir / rel_norm
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(
                json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            written_resets.add(rel_norm)
            report.files_copied += 1
            report.json_scrubbed += 1

        for dirpath, dirnames, filenames in os.walk(src_data_dir, followlinks=False):
            current = Path(dirpath)
            dirnames[:] = [
                d
                for d in dirnames
                if d.lower() not in _PLUGIN_CODE_SKIP_DIRS and d.lower() not in _RULE_SKIP_DIR_NAMES
            ]
            for fname in filenames:
                if fname.lower().endswith(SQLITE_SIDECAR_SUFFIXES):
                    continue
                src_file = current / fname
                try:
                    ensure_within_root(src_file, root)
                except SymlinkEscapeError:
                    report.files_skipped += 1
                    continue

                rel_posix = src_file.relative_to(src_data_dir).as_posix()
                if rel_posix in written_resets:
                    continue

                # Evaluate exclude_globs (any depth) then default_action/include_globs (strict).
                if _match_any_glob(rel_posix, data_rule.exclude_globs, match_basename=True):
                    report.files_skipped += 1
                    continue
                if data_rule.default_action == "deny" and not _match_any_glob(
                    rel_posix, data_rule.include_globs, match_basename=False
                ):
                    report.files_skipped += 1
                    continue

                dst_file = dst_data_dir / rel_posix
                dst_file.parent.mkdir(parents=True, exist_ok=True)

                if is_sqlite_file(src_file):
                    snapshot_sqlite_readonly(src_file, dst_file)
                    matched_sq = [
                        sr
                        for sr in data_rule.sqlite
                        if _match_any_glob(rel_posix, (sr.path_glob,), match_basename=False)
                    ]
                    if matched_sq:
                        _scrub_sqlite_with_rule(dst_file, matched_sq, ctx)
                    else:
                        scrub_sqlite_generic(dst_file, ctx)
                    report.sqlite_scrubbed += 1
                    report.files_copied += 1
                elif src_file.suffix.lower() == ".json":
                    try:
                        raw_json = json.loads(src_file.read_text(encoding="utf-8-sig") or "{}")
                    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                        report.files_skipped += 1
                        continue
                    transformed = raw_json
                    matched_tx = [
                        tx
                        for tx in data_rule.json_transforms
                        if _match_any_glob(rel_posix, (tx.path_glob,), match_basename=False)
                    ]
                    for tx in matched_tx:
                        transformed = _apply_json_transform(transformed, tx, ctx)
                    if not matched_tx:
                        transformed = ctx.scrub_json_value(transformed)
                    dst_file.write_text(
                        json.dumps(transformed, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8",
                    )
                    report.json_scrubbed += 1
                    report.files_copied += 1
                elif src_file.suffix.lower() in _GENERIC_TEXT_SUFFIXES:
                    try:
                        text = src_file.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        report.files_skipped += 1
                        continue
                    dst_file.write_text(ctx.scrub_str(text), encoding="utf-8")
                    report.files_copied += 1
                else:
                    report.files_skipped += 1

        return report

    # policy == "generic_scrub"
    report = PluginScrubReport(
        plugin_id=plugin_id, policy="generic_scrub", action="generic_scrubbed"
    )
    dst_data_dir.mkdir(parents=True, exist_ok=True)

    for dirpath, dirnames, filenames in os.walk(src_data_dir, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in dirnames if d.lower() not in _PLUGIN_CODE_SKIP_DIRS and d.lower() != "cache"
        ]
        for fname in filenames:
            name_lower = fname.lower()
            if name_lower.endswith(SQLITE_SIDECAR_SUFFIXES):
                continue
            if name_lower == ".env" or name_lower.startswith(".env.") or "cookie" in name_lower:
                report.files_skipped += 1
                continue

            src_file = current / fname
            try:
                ensure_within_root(src_file, root)
            except SymlinkEscapeError:
                report.files_skipped += 1
                continue

            rel_posix = src_file.relative_to(src_data_dir).as_posix()
            dst_file = dst_data_dir / rel_posix

            if is_sqlite_file(src_file):
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                snapshot_sqlite_readonly(src_file, dst_file)
                scrub_sqlite_generic(dst_file, ctx)
                report.sqlite_scrubbed += 1
                report.files_copied += 1
                continue

            if src_file.suffix.lower() in _GENERIC_SCRUB_SKIP_BINARY_SUFFIXES:
                report.files_skipped += 1
                continue

            if src_file.suffix.lower() == ".json":
                try:
                    raw_obj = json.loads(src_file.read_text(encoding="utf-8-sig") or "{}")
                except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                    report.files_skipped += 1
                    continue
                if isinstance(raw_obj, dict):
                    res = scrub_plugin_config(
                        raw_obj,
                        file_path=f"directories/plugin_data/{plugin_id}/{rel_posix}",
                        owner_ids=ctx.owner_ids,
                        whitelist_groups=ctx.whitelist_groups,
                        platform_types=ctx.platform_types,
                        extra_official_api_hosts=ctx.extra_official_api_hosts,
                        custom_denylist=ctx.custom_denylist,
                        known_secrets=ctx.harvested_secrets,
                        known_relay_hosts=ctx.all_relay_hosts(),
                        salt=ctx.salt,
                    )
                    cleaned_obj: Any = res.data
                    ctx.redactions.extend(res.redactions)
                    ctx.harvested_secrets.update(res.harvested_secrets)
                    ctx.harvested_relay_hosts.update(res.harvested_relay_hosts)
                    ctx.harvested_os_usernames.update(res.harvested_os_usernames)
                else:
                    cleaned_obj = ctx.scrub_json_value(raw_obj)
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                dst_file.write_text(
                    json.dumps(cleaned_obj, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                report.json_scrubbed += 1
                report.files_copied += 1
                continue

            if src_file.suffix.lower() in _GENERIC_TEXT_SUFFIXES:
                try:
                    text = src_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    report.files_skipped += 1
                    continue
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                dst_file.write_text(ctx.scrub_str(text), encoding="utf-8")
                report.files_copied += 1
                continue

            # Unknown binary file skipped safely under generic_scrub.
            report.files_skipped += 1

    return report


__all__ = [
    "ALWAYS_CLEARED_MAIN_DB_TABLES",
    "DEFAULT_OFFICIAL_API_HOSTS",
    "EXCLUDED_MAIN_DB_TABLES",
    "MainDbScrubResult",
    "PluginScrubReport",
    "SQLITE_MAGIC_HEADER",
    "ScrubContext",
    "SymlinkEscapeError",
    "ensure_within_root",
    "is_sqlite_file",
    "sanitize_plugin_code_dir",
    "scrub_kb_databases",
    "scrub_main_db",
    "scrub_plugin_data",
    "scrub_sqlite_generic",
    "snapshot_sqlite_readonly",
]
