"""Read-only AstrBot environment and privacy discovery.

Inspects an AstrBot ``data/`` directory (and optional ``app/`` directory) strictly
read-only to detect the exact AstrBot version, discover multi-platform groups,
installed plugins, plugin data footprints, multi-profile ``abconf_*.json`` files,
and recommended 4-tier plugin sanitization policies.

Security guarantee: ``DiscoverySummary`` NEVER exposes raw owner IDs, secrets,
or private message text; only ``owner_count`` and safe aggregate metadata are
returned to callers / UI layers.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from astrbot_deadman.adapters.astrbot.plugin_rules.loader import (
    PluginRule,
    PluginRuleRegistry,
    match_rule_glob,
    normalize_plugin_key,
)
from astrbot_deadman.adapters.astrbot.umo import (
    PRIVATE_ONLY_PLATFORMS,
    discover_owner_ids,
    extract_group_id,
    extract_platform_types_from_config,
    extract_sender_id_from_umo,
    extract_webchat_cid,
    is_group_whitelisted,
    is_private_umo,
    normalize_platform_type,
    parse_umo,
)
from astrbot_deadman.core.config import AstrBotAdapterConfig, DeadmanConfig
from astrbot_deadman.core.models import (
    PLUGIN_POLICIES,
    DiscoveredGroup,
    DiscoveredPlugin,
    DiscoverySummary,
    PluginPolicy,
)

logger = logging.getLogger(__name__)

_VERSION_RE = re.compile(r"""__version__\s*=\s*["']([^"']+)["']""")
_IGNORED_SCAN_DIRS = frozenset(
    {
        "__pycache__",
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "node_modules",
    }
)
_SQLITE_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")


def _is_within_root(candidate: Path, root: Path) -> bool:
    """Return True if ``candidate`` resolves inside ``root`` (blocks symlink escape)."""
    try:
        resolved = candidate.resolve(strict=False)
        root_resolved = root.resolve(strict=False)
        return resolved.is_relative_to(root_resolved)
    except (OSError, ValueError):
        return False


def _read_json_file(path: Path) -> Optional[Dict[str, Any]]:
    """Read a JSON object file safely without modifying it."""
    if not path.is_file():
        return None
    try:
        raw = path.read_text(encoding="utf-8-sig")
        if not raw.strip():
            return {}
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def _open_sqlite_readonly(db_path: Path, timeout_seconds: float = 3.0) -> sqlite3.Connection:
    """Open SQLite strictly read-only with busy timeout (WAL-safe, never immutable=1)."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=timeout_seconds)
    conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
    conn.row_factory = sqlite3.Row
    busy_ms = max(100, int(timeout_seconds * 1000))
    conn.execute(f"PRAGMA busy_timeout = {busy_ms}")
    conn.execute("PRAGMA query_only = ON")
    return conn


def _existing_tables(conn: sqlite3.Connection) -> Set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return {str(row[0]) for row in rows if row and row[0]}


def _table_columns(conn: sqlite3.Connection, table_name: str) -> Set[str]:
    rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
    return {str(row[1]) for row in rows if len(row) > 1 and row[1]}


def detect_astrbot_version(
    data_dir: Path,
    app_dir: Optional[Path] = None,
    version_override: str = "",
) -> Tuple[str, str]:
    """Detect the installed AstrBot version without silently stamping a hardcoded version.

    Detection priority:
    1. ``app_dir`` source code (``astrbot/__init__.py`` or ``backend/app/astrbot/__init__.py``)
    2. Explicit ``version_override`` (``cfg.archive.astrbot.astrbot_version_override``)
    3. Optional metadata inside ``data_dir`` (``version.txt``, ``.astrbot_version``,
       ``cmd_config.json["astrbot_version"]``, or ``data_v4.db`` preferences)
    4. ``"unknown"`` (never fabricates a version string!)

    Returns ``(version_string, source_label)``.
    """
    # 1. Inspect app_dir/astrbot/__init__.py purely as text (never executes user code).
    if app_dir is not None:
        app_path = Path(app_dir)
        candidates = (
            app_path / "astrbot" / "__init__.py",
            app_path / "backend" / "app" / "astrbot" / "__init__.py",
            app_path / "__init__.py",
        )
        for init_file in candidates:
            if init_file.is_file():
                try:
                    content = init_file.read_text(encoding="utf-8-sig")
                except OSError:
                    continue
                match = _VERSION_RE.search(content)
                if match:
                    ver = match.group(1).strip()
                    if ver:
                        return ver, f"app_dir:{init_file.name}"

    # 2. Explicit user override (recommended for Docker mounts exposing only data/).
    override_clean = (version_override or "").strip()
    if override_clean:
        return override_clean, "config_override"

    # 3. Optional metadata files inside data_dir.
    for meta_name in ("version.txt", ".astrbot_version", "astrbot_version.txt"):
        meta_file = data_dir / meta_name
        if meta_file.is_file() and _is_within_root(meta_file, data_dir):
            try:
                first_line = meta_file.read_text(encoding="utf-8-sig").strip().splitlines()
                if first_line and first_line[0].strip():
                    return first_line[0].strip(), f"data_dir:{meta_name}"
            except OSError:
                continue

    cmd_cfg = _read_json_file(data_dir / "cmd_config.json")
    if isinstance(cmd_cfg, Mapping):
        for key in ("astrbot_version", "version"):
            raw_ver = cmd_cfg.get(key)
            if isinstance(raw_ver, str) and raw_ver.strip():
                return raw_ver.strip(), f"cmd_config:{key}"

    db_path = data_dir / "data_v4.db"
    if db_path.is_file() and _is_within_root(db_path, data_dir):
        try:
            with closing(_open_sqlite_readonly(db_path, timeout_seconds=2.0)) as conn:
                tables = _existing_tables(conn)
                if "preferences" in tables:
                    cols = _table_columns(conn, "preferences")
                    if {"key", "value"}.issubset(cols):
                        row = conn.execute(
                            "SELECT value FROM preferences "
                            "WHERE key IN ('astrbot_version', 'app_version') LIMIT 1"
                        ).fetchone()
                        if row and row[0]:
                            raw_val = row[0]
                            if isinstance(raw_val, str):
                                try:
                                    parsed = json.loads(raw_val)
                                    if isinstance(parsed, str) and parsed.strip():
                                        return parsed.strip(), "data_v4.db:preferences"
                                    if isinstance(parsed, Mapping):
                                        v = str(parsed.get("version") or "").strip()
                                        if v:
                                            return v, "data_v4.db:preferences"
                                except json.JSONDecodeError:
                                    cleaned = raw_val.strip().strip('"')
                                    if cleaned:
                                        return cleaned, "data_v4.db:preferences"
        except sqlite3.Error:
            pass

    return "unknown", "unknown"


def _compute_dir_size_safe(
    target_dir: Path,
    root_dir: Path,
    warnings: Optional[List[str]] = None,
) -> int:
    """Compute directory byte size while guarding against symlink escapes."""
    if not target_dir.is_dir():
        return 0
    if not _is_within_root(target_dir, root_dir):
        if warnings is not None:
            warnings.append(
                f"Skipped directory symlink pointing outside data_dir: {target_dir.name}"
            )
        return 0

    total = 0
    for dirpath, dirnames, filenames in os.walk(target_dir, followlinks=False):
        current = Path(dirpath)
        kept_dirs: List[str] = []
        for d in dirnames:
            if d in _IGNORED_SCAN_DIRS:
                continue
            sub = current / d
            if sub.is_symlink() and not _is_within_root(sub, root_dir):
                if warnings is not None:
                    warnings.append(f"Skipped external symlink directory: {sub.name}")
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in filenames:
            if fname.lower().endswith(_SQLITE_SIDECAR_SUFFIXES):
                continue
            fpath = current / fname
            if fpath.is_symlink() and not _is_within_root(fpath, root_dir):
                if warnings is not None:
                    warnings.append(f"Skipped external symlink file: {fpath.name}")
                continue
            try:
                total += fpath.stat().st_size
            except OSError:
                continue
    return total


def _compute_file_size_safe(target_file: Path, root_dir: Path) -> int:
    if not target_file.is_file() or not _is_within_root(target_file, root_dir):
        return 0
    try:
        return target_file.stat().st_size
    except OSError:
        return 0


_RULE_SIZE_SKIP_DIRS = frozenset(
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


def _compute_rule_plugin_data_size_safe(
    target_dir: Path,
    root_dir: Path,
    rule: PluginRule,
) -> int:
    """Compute byte size of ONLY the files in ``plugin_data/<plugin>/`` selected by ``rule``."""
    if not target_dir.is_dir() or not _is_within_root(target_dir, root_dir):
        return 0
    data_rule = rule.data_rules
    total = 0
    for dirpath, dirnames, filenames in os.walk(target_dir, followlinks=False):
        current = Path(dirpath)
        kept_dirs: List[str] = []
        for d in dirnames:
            dl = d.lower()
            if d in _IGNORED_SCAN_DIRS or dl in _RULE_SIZE_SKIP_DIRS:
                continue
            sub = current / d
            if sub.is_symlink() and not _is_within_root(sub, root_dir):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in filenames:
            if fname.lower().endswith(_SQLITE_SIDECAR_SUFFIXES):
                continue
            fpath = current / fname
            if fpath.is_symlink() and not _is_within_root(fpath, root_dir):
                continue
            rel_posix = fpath.relative_to(target_dir).as_posix()
            if match_rule_glob(rel_posix, data_rule.exclude_globs, match_basename=True):
                continue
            if data_rule.default_action == "deny" and not match_rule_glob(
                rel_posix, data_rule.include_globs, match_basename=False
            ):
                continue
            try:
                total += fpath.stat().st_size
            except OSError:
                continue
    return total


@dataclass
class AstrBotDiscoveryContext:
    """Internal full discovery result pairing public ``DiscoverySummary`` with private sets.

    Callers exposing data to Web UI / CLI should return ``ctx.summary`` ONLY.
    ``owner_ids``, ``private_umos``, ``private_session_ids``, ``private_only_session_ids``,
    and ``webchat_cids`` exist strictly in memory for downstream scrubbers and auditors.
    """

    summary: DiscoverySummary
    data_dir: Path
    app_dir: Optional[Path] = None
    astrbot_version: str = "unknown"
    version_source: str = "unknown"
    owner_ids: Set[str] = field(default_factory=set)
    platform_types: Dict[str, str] = field(default_factory=dict)
    private_umos: Set[str] = field(default_factory=set)
    private_session_ids: Set[str] = field(default_factory=set)
    private_only_session_ids: Set[str] = field(default_factory=set)
    webchat_cids: Set[str] = field(default_factory=set)
    whitelisted_group_ids: Set[str] = field(default_factory=set)
    whitelisted_group_member_ids: Set[str] = field(default_factory=set)
    cmd_config_path: Optional[Path] = None
    abconf_files: List[Path] = field(default_factory=list)
    main_db_path: Optional[Path] = None
    plugin_code_dirs: Dict[str, Path] = field(default_factory=dict)
    plugin_data_dirs: Dict[str, Path] = field(default_factory=dict)
    plugin_config_files: Dict[str, List[Path]] = field(default_factory=dict)
    matched_rules: Dict[str, PluginRule] = field(default_factory=dict)


def _extract_adapter_settings(
    cfg: Union[DeadmanConfig, AstrBotAdapterConfig],
) -> Tuple[AstrBotAdapterConfig, List[str], int]:
    """Normalize either ``DeadmanConfig`` or ``AstrBotAdapterConfig``."""
    if isinstance(cfg, DeadmanConfig):
        extra_owners = list(cfg.archive.astrbot.extra_owner_ids) + list(
            cfg.activity.astrbot_owner_ids
        )
        return cfg.archive.astrbot, extra_owners, cfg.archive.max_single_file_mib
    return cfg, list(cfg.extra_owner_ids), 1800


def _resolve_policy_override(
    plugin_id: str,
    candidate_names: Collection[str],
    plugin_policies: Mapping[str, PluginPolicy],
) -> Optional[PluginPolicy]:
    if not plugin_policies:
        return None
    norm_overrides: Dict[str, PluginPolicy] = {
        normalize_plugin_key(k): v
        for k, v in plugin_policies.items()
        if v in PLUGIN_POLICIES
    }
    for name in (plugin_id, *candidate_names):
        norm = normalize_plugin_key(name)
        if norm in norm_overrides:
            return norm_overrides[norm]
    return None


def discover_astrbot_context(
    cfg: Union[DeadmanConfig, AstrBotAdapterConfig],
    *,
    registry: Optional[PluginRuleRegistry] = None,
    user_rule_dirs: Sequence[Path] = (),
) -> AstrBotDiscoveryContext:
    """Perform comprehensive read-only discovery of an AstrBot installation."""
    ab_cfg, extra_owner_ids, max_single_mib = _extract_adapter_settings(cfg)
    data_dir = Path(ab_cfg.data_dir).expanduser() if ab_cfg.data_dir else Path(".")
    app_dir = Path(ab_cfg.app_dir).expanduser() if ab_cfg.app_dir else None
    rule_registry = registry or PluginRuleRegistry.load_default(user_rule_dirs=user_rule_dirs)

    warnings: List[str] = []
    owner_ids: Set[str] = set()
    platform_types: Dict[str, str] = {}
    private_umos: Set[str] = set()
    raw_private_dm_session_ids: Set[str] = set()
    webchat_cids: Set[str] = set()
    group_senders_by_group: Dict[Tuple[str, str], Set[str]] = {}
    group_pmh_user_ids: Dict[Tuple[str, str], Set[str]] = {}

    if not data_dir.is_dir():
        warnings.append(f"AstrBot data_dir does not exist: {data_dir}")
        summary = DiscoverySummary(
            adapter_id="astrbot",
            source_dir=str(data_dir),
            detected_version="unknown",
            owner_count=0,
            plugins=[],
            groups=[],
            estimated_size_bytes=0,
            warnings=warnings,
            raw_metadata={"version_source": "unknown", "exists": False},
        )
        return AstrBotDiscoveryContext(
            summary=summary,
            data_dir=data_dir,
            app_dir=app_dir,
            astrbot_version="unknown",
            version_source="unknown",
        )

    # 1. Detect version (app_dir -> override -> data_dir metadata -> "unknown").
    detected_version, version_source = detect_astrbot_version(
        data_dir,
        app_dir=app_dir,
        version_override=ab_cfg.astrbot_version_override,
    )
    if detected_version == "unknown":
        warnings.append(
            "AstrBot version could not be detected automatically (set "
            "archive.astrbot.astrbot_version_override or app_dir so RESTORE-GUIDE.md "
            "can pin the exact X.Y Docker tag)."
        )

    # 2. Discover cmd_config.json and multi-profile config/abconf_*.json.
    cmd_config_path = data_dir / "cmd_config.json"
    cmd_config_data = (
        _read_json_file(cmd_config_path)
        if cmd_config_path.is_file() and _is_within_root(cmd_config_path, data_dir)
        else None
    )
    owner_ids.update(discover_owner_ids(cmd_config_data, extra_owner_ids))
    platform_types.update(extract_platform_types_from_config(cmd_config_data))

    config_dir = data_dir / "config"
    abconf_files: List[Path] = []
    plugin_config_candidates: List[Path] = []
    if config_dir.is_dir() and _is_within_root(config_dir, data_dir):
        for cfg_file in sorted(config_dir.glob("*.json")):
            if not cfg_file.is_file() or not _is_within_root(cfg_file, data_dir):
                continue
            if cfg_file.name.startswith("abconf_"):
                abconf_files.append(cfg_file)
                ab_data = _read_json_file(cfg_file)
                owner_ids.update(discover_owner_ids(ab_data))
                platform_types.update(extract_platform_types_from_config(ab_data))
            else:
                plugin_config_candidates.append(cfg_file)

    if not owner_ids:
        warnings.append(
            "No owner IDs discovered in admins_id (only placeholder 'astrbot' found). "
            "Configure archive.astrbot.extra_owner_ids if you want owner-specific scrubbing."
        )

    # 3. Inspect data_v4.db read-only for groups, private UMOs, WebChat CIDs, and message counts.
    main_db_path = data_dir / "data_v4.db"
    group_records: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def _register_group(
        platform_id: str,
        group_id: str,
        *,
        display_name: str = "",
        msg_delta: int = 0,
    ) -> None:
        key = (platform_id, group_id)
        entry = group_records.setdefault(
            key,
            {"display_name": "", "message_count": 0},
        )
        if display_name and not entry["display_name"]:
            entry["display_name"] = display_name
        if msg_delta > 0:
            entry["message_count"] += msg_delta

    def _record_umo(raw_umo: str, *, alias_name: str = "") -> None:
        parsed = parse_umo(raw_umo)
        if parsed is None:
            if raw_umo.strip().startswith("webchat!"):
                private_umos.add(raw_umo.strip())
                cid = extract_webchat_cid(raw_umo)
                if cid:
                    webchat_cids.add(cid)
            return

        if is_private_umo(parsed, platform_types=platform_types):
            private_umos.add(parsed.canonical)
            if parsed.is_webchat:
                cid = extract_webchat_cid(parsed)
                if cid:
                    webchat_cids.add(cid)
            else:
                raw_private_dm_session_ids.add(parsed.session_id)
            return

        group_id = extract_group_id(parsed, owner_ids, platform_types=platform_types)
        if group_id is None:
            # DingTalk unique_session owner-only or private fallback.
            private_umos.add(parsed.canonical)
            raw_private_dm_session_ids.add(parsed.session_id)
            return
        _register_group(parsed.platform_id, group_id, display_name=alias_name)
        emb_sender = extract_sender_id_from_umo(
            parsed, owner_ids, platform_types=platform_types
        )
        if emb_sender and emb_sender not in owner_ids:
            group_senders_by_group.setdefault((parsed.platform_id, group_id), set()).add(
                emb_sender
            )

    has_main_db = main_db_path.is_file() and _is_within_root(main_db_path, data_dir)
    if has_main_db:
        try:
            with closing(_open_sqlite_readonly(main_db_path)) as conn:
                tables = _existing_tables(conn)

                # 3a. platform_sessions (discover WebChat and private sessions first)
                if "platform_sessions" in tables:
                    ps_cols = _table_columns(conn, "platform_sessions")
                    if {"platform_id", "session_id"}.issubset(ps_cols):
                        has_is_group = "is_group" in ps_cols
                        sql = (
                            "SELECT platform_id, session_id, is_group FROM platform_sessions"
                            if has_is_group
                            else "SELECT platform_id, session_id, 0 AS is_group "
                            "FROM platform_sessions"
                        )
                        for row in conn.execute(sql).fetchall():
                            pid = str(row["platform_id"] or "").strip()
                            sid = str(row["session_id"] or "").strip()
                            is_grp = int(row["is_group"] or 0)
                            if not sid:
                                continue
                            if pid.lower() == "webchat":
                                webchat_cids.add(sid)
                            elif is_grp == 0:
                                raw_private_dm_session_ids.add(sid)

                # 3b. webchat_threads
                if "webchat_threads" in tables:
                    wt_cols = _table_columns(conn, "webchat_threads")
                    for col in ("thread_id", "parent_session_id"):
                        if col in wt_cols:
                            for row in conn.execute(
                                f'SELECT "{col}" FROM webchat_threads WHERE "{col}" IS NOT NULL'
                            ).fetchall():
                                val = str(row[0]).strip()
                                if val:
                                    webchat_cids.add(val)

                # 3c. umo_aliases (prefer user_alias > auto_name)
                if "umo_aliases" in tables:
                    ua_cols = _table_columns(conn, "umo_aliases")
                    if "umo" in ua_cols:
                        sel_auto = "auto_name" if "auto_name" in ua_cols else "NULL AS auto_name"
                        sel_user = "user_alias" if "user_alias" in ua_cols else "NULL AS user_alias"
                        for row in conn.execute(
                            f"SELECT umo, {sel_auto}, {sel_user} FROM umo_aliases "
                            "WHERE umo IS NOT NULL"
                        ).fetchall():
                            name = str(row["user_alias"] or row["auto_name"] or "").strip()
                            _record_umo(str(row["umo"]), alias_name=name)

                # 3c-2. umo_senders (discover group members vs private DM users)
                if "umo_senders" in tables:
                    us_cols = _table_columns(conn, "umo_senders")
                    if {"umo", "sender_id"}.issubset(us_cols):
                        for row in conn.execute(
                            "SELECT umo, sender_id FROM umo_senders "
                            "WHERE umo IS NOT NULL AND sender_id IS NOT NULL"
                        ).fetchall():
                            raw_u = str(row["umo"]).strip()
                            sid = str(row["sender_id"]).strip()
                            if not raw_u or not sid:
                                continue
                            parsed_u = parse_umo(raw_u)
                            if parsed_u is None:
                                continue
                            if is_private_umo(parsed_u, platform_types=platform_types):
                                _record_umo(raw_u)
                                continue
                            gid_u = extract_group_id(
                                parsed_u, owner_ids, platform_types=platform_types
                            )
                            if gid_u and sid not in owner_ids:
                                _register_group(parsed_u.platform_id, gid_u)
                                group_senders_by_group.setdefault(
                                    (parsed_u.platform_id, gid_u), set()
                                ).add(sid)

                # 3d. conversations_v3
                if "conversations_v3" in tables:
                    c3_cols = _table_columns(conn, "conversations_v3")
                    if "umo" in c3_cols:
                        sel_title = "title" if "title" in c3_cols else "NULL AS title"
                        for row in conn.execute(
                            f"SELECT umo, {sel_title} FROM conversations_v3 WHERE umo IS NOT NULL"
                        ).fetchall():
                            _record_umo(str(row["umo"]))

                # 3e. Legacy conversations (AstrBot 4.28 V2)
                if "conversations" in tables:
                    c2_cols = _table_columns(conn, "conversations")
                    if {"platform_id", "user_id"}.issubset(c2_cols):
                        for row in conn.execute(
                            "SELECT platform_id, user_id FROM conversations "
                            "WHERE user_id IS NOT NULL"
                        ).fetchall():
                            raw_uid = str(row["user_id"]).strip()
                            if ":" in raw_uid:
                                _record_umo(raw_uid)

                # 3f. preferences (scope='umo' or 'umop')
                if "preferences" in tables:
                    p_cols = _table_columns(conn, "preferences")
                    if {"scope", "scope_id"}.issubset(p_cols):
                        for row in conn.execute(
                            "SELECT scope_id FROM preferences WHERE scope IN ('umo', 'umop')"
                        ).fetchall():
                            if row[0]:
                                _record_umo(str(row[0]))

                # 3g. platform_message_history message counts
                if "platform_message_history" in tables:
                    pmh_cols = _table_columns(conn, "platform_message_history")
                    if {"platform_id", "user_id"}.issubset(pmh_cols):
                        has_sender = "sender_id" in pmh_cols
                        sql = (
                            "SELECT platform_id, user_id, COUNT(*) AS cnt, "
                            "SUM(CASE WHEN sender_id IS NOT NULL AND sender_id != user_id "
                            "    THEN 1 ELSE 0 END) AS non_self_cnt "
                            "FROM platform_message_history "
                            "GROUP BY platform_id, user_id"
                            if has_sender
                            else "SELECT platform_id, user_id, COUNT(*) AS cnt, 0 AS non_self_cnt "
                            "FROM platform_message_history GROUP BY platform_id, user_id"
                        )
                        for row in conn.execute(sql).fetchall():
                            pid = str(row["platform_id"] or "").strip()
                            uid = str(row["user_id"] or "").strip()
                            cnt = int(row["cnt"] or 0)
                            non_self = int(row["non_self_cnt"] or 0)
                            if not pid or not uid:
                                continue

                            ptype = normalize_platform_type(platform_types.get(pid) or pid)
                            if ptype in PRIVATE_ONLY_PLATFORMS or uid.startswith("webchat!"):
                                if ptype == "webchat" or uid.startswith("webchat!"):
                                    webchat_cids.add(uid)
                                else:
                                    raw_private_dm_session_ids.add(uid)
                                continue
                            if uid in webchat_cids or uid in owner_ids:
                                continue

                            # Normalize compound group IDs (Telegram #topic, Misskey room%, etc.)
                            synthetic_umo = f"{pid}:GroupMessage:{uid}"
                            canonical_gid = extract_group_id(
                                synthetic_umo, owner_ids, platform_types=platform_types
                            )
                            if canonical_gid is None:
                                raw_private_dm_session_ids.add(uid)
                                continue

                            if (pid, canonical_gid) in group_records:
                                _register_group(pid, canonical_gid, msg_delta=cnt)
                                group_pmh_user_ids.setdefault((pid, canonical_gid), set()).add(uid)
                            elif uid not in raw_private_dm_session_ids and (
                                non_self > 0 or "#" in uid or uid.startswith("room%")
                            ):
                                _register_group(pid, canonical_gid, msg_delta=cnt)
                                group_pmh_user_ids.setdefault((pid, canonical_gid), set()).add(uid)

                        # Collect regular group members for whitelisted groups so they are NOT
                        # misclassified as private-only session IDs in Gates 3/7.
                        if has_sender and group_pmh_user_ids:
                            wl_pmh_uids: Set[str] = set()
                            uid_to_group_keys: Dict[Tuple[str, str], Tuple[str, str]] = {}
                            for (g_pid, g_id), raw_uids in group_pmh_user_ids.items():
                                disp_name = str(
                                    group_records.get((g_pid, g_id), {}).get("display_name") or ""
                                )
                                if is_group_whitelisted(
                                    g_id,
                                    ab_cfg.whitelist_groups,
                                    platform_id=g_pid,
                                    display_name=disp_name,
                                ):
                                    for r_uid in raw_uids:
                                        wl_pmh_uids.add(r_uid)
                                        uid_to_group_keys[(g_pid, r_uid)] = (g_pid, g_id)
                            if wl_pmh_uids:
                                placeholders = ",".join("?" for _ in wl_pmh_uids)
                                query = (
                                    "SELECT DISTINCT platform_id, user_id, sender_id "
                                    f"FROM platform_message_history "
                                    f"WHERE user_id IN ({placeholders}) "
                                    "AND sender_id IS NOT NULL AND sender_id != ''"
                                )
                                for srow in conn.execute(
                                    query,
                                    tuple(sorted(wl_pmh_uids)),
                                ).fetchall():
                                    s_pid = str(srow["platform_id"] or "").strip()
                                    s_uid = str(srow["user_id"] or "").strip()
                                    s_sid = str(srow["sender_id"] or "").strip()
                                    gkey = uid_to_group_keys.get((s_pid, s_uid))
                                    if gkey and s_sid and s_sid not in owner_ids:
                                        group_senders_by_group.setdefault(gkey, set()).add(s_sid)
        except sqlite3.Error as exc:
            warnings.append(f"Failed to inspect data_v4.db read-only: {exc}")

    # Build final DiscoveredGroup list with whitelist flags and clean private-session separation.
    discovered_groups: List[DiscoveredGroup] = []
    whitelisted_group_ids: Set[str] = set()
    whitelisted_group_member_ids: Set[str] = set()
    all_group_ids: Set[str] = set()
    for (pid, gid), info in group_records.items():
        all_group_ids.add(gid)
        disp = info["display_name"]
        wl = is_group_whitelisted(
            gid,
            ab_cfg.whitelist_groups,
            platform_id=pid,
            display_name=disp,
        )
        if wl:
            whitelisted_group_ids.add(gid)
            whitelisted_group_member_ids.update(group_senders_by_group.get((pid, gid), ()))
        discovered_groups.append(
            DiscoveredGroup(
                platform_id=pid,
                group_id=gid,
                display_name=disp,
                message_count=int(info["message_count"]),
                whitelisted=wl,
            )
        )
    discovered_groups.sort(key=lambda g: (-g.message_count, g.platform_id, g.group_id))

    whitelisted_group_member_ids -= owner_ids
    whitelisted_group_member_ids -= webchat_cids
    private_only_session_ids: Set[str] = {
        sid
        for sid in raw_private_dm_session_ids
        if sid
        and sid.lower() != "astrbot"
        and sid not in owner_ids
        and sid not in webchat_cids
        and sid not in all_group_ids
        and sid not in whitelisted_group_member_ids
    }
    private_session_ids: Set[str] = set(webchat_cids) | private_only_session_ids

    # 4. Discover installed plugins/, plugin_data/, and config/*_config.json.
    plugins_dir = data_dir / "plugins"
    plugin_data_dir = data_dir / "plugin_data"

    # Bucket entries by canonical plugin_id so plugins/ + plugin_data/ + config/ unify cleanly.
    plugin_buckets: Dict[str, Dict[str, Any]] = {}
    plugin_code_dirs: Dict[str, Path] = {}
    plugin_data_dirs: Dict[str, Path] = {}
    plugin_config_files: Dict[str, List[Path]] = {}
    matched_rules: Dict[str, PluginRule] = {}

    def _canonicalize_plugin(raw_name: str) -> Tuple[str, Optional[PluginRule]]:
        rule = rule_registry.match(raw_name)
        if rule is not None:
            return rule.plugin_id, rule
        norm = normalize_plugin_key(raw_name)
        # Match against already-discovered plugin buckets by stripped suffix if unambiguous.
        for existing_id, bucket in plugin_buckets.items():
            if norm in bucket["aliases"]:
                return existing_id, bucket["rule"]
            existing_norm = normalize_plugin_key(existing_id)
            if (
                existing_norm.endswith(f"_{norm}")
                or norm.endswith(f"_{existing_norm}")
            ):
                bucket["aliases"].add(norm)
                return existing_id, bucket["rule"]
        return raw_name, None

    def _ensure_bucket(raw_name: str) -> Tuple[str, Dict[str, Any]]:
        canon_id, rule = _canonicalize_plugin(raw_name)
        bucket = plugin_buckets.get(canon_id)
        if bucket is None:
            aliases = {normalize_plugin_key(canon_id), normalize_plugin_key(raw_name)}
            if rule is not None:
                aliases.update(rule.all_keys())
                matched_rules[canon_id] = rule
            bucket = {
                "plugin_id": canon_id,
                "display_name": rule.display_name if rule is not None else canon_id,
                "has_code": False,
                "has_config": False,
                "has_data": False,
                "data_size_bytes": 0,
                "rule": rule,
                "aliases": aliases,
            }
            plugin_buckets[canon_id] = bucket
        else:
            bucket["aliases"].add(normalize_plugin_key(raw_name))
        return canon_id, bucket

    # 4a. Scan data/plugins/
    if plugins_dir.is_dir() and _is_within_root(plugins_dir, data_dir):
        for entry in sorted(plugins_dir.iterdir(), key=lambda p: p.name):
            if entry.name.startswith(".") or entry.name in _IGNORED_SCAN_DIRS:
                continue
            if not entry.is_dir():
                continue
            if not _is_within_root(entry, data_dir):
                warnings.append(f"Skipped plugin symlink outside data_dir: {entry.name}")
                continue
            canon_id, bucket = _ensure_bucket(entry.name)
            bucket["has_code"] = True
            plugin_code_dirs[canon_id] = entry

    # 4b. Scan data/plugin_data/
    if plugin_data_dir.is_dir() and _is_within_root(plugin_data_dir, data_dir):
        for entry in sorted(plugin_data_dir.iterdir(), key=lambda p: p.name):
            if entry.name.startswith(".") or entry.name in _IGNORED_SCAN_DIRS:
                continue
            if not entry.is_dir():
                continue
            if not _is_within_root(entry, data_dir):
                warnings.append(f"Skipped plugin_data symlink outside data_dir: {entry.name}")
                continue
            canon_id, bucket = _ensure_bucket(entry.name)
            bucket["has_data"] = True
            bucket["data_size_bytes"] += _compute_dir_size_safe(entry, data_dir, warnings)
            plugin_data_dirs[canon_id] = entry

    # 4c. Scan data/config/*_config.json (excluding abconf_*.json)
    for cfg_file in plugin_config_candidates:
        stem = cfg_file.stem
        plugin_guess = stem[: -len("_config")] if stem.endswith("_config") else stem
        canon_id, bucket = _ensure_bucket(plugin_guess)
        bucket["has_config"] = True
        plugin_config_files.setdefault(canon_id, []).append(cfg_file)

    discovered_plugins: List[DiscoveredPlugin] = []
    unknown_with_data: List[str] = []
    for canon_id in sorted(plugin_buckets):
        bucket = plugin_buckets[canon_id]
        rule: Optional[PluginRule] = bucket["rule"]
        if rule is not None:
            recommended: PluginPolicy = "rule"
            matched_rule_id: Optional[str] = rule.plugin_id
        elif bucket["has_data"]:
            recommended = "holdback"
            matched_rule_id = None
            unknown_with_data.append(canon_id)
        else:
            default_unknown = ab_cfg.default_unknown_plugin_policy
            recommended = default_unknown if default_unknown in PLUGIN_POLICIES else "holdback"
            matched_rule_id = None

        override = _resolve_policy_override(canon_id, bucket["aliases"], ab_cfg.plugin_policies)
        effective: PluginPolicy = override if override is not None else recommended

        discovered_plugins.append(
            DiscoveredPlugin(
                plugin_id=canon_id,
                display_name=str(bucket["display_name"]),
                has_code=bool(bucket["has_code"]),
                has_config=bool(bucket["has_config"]),
                has_data=bool(bucket["has_data"]),
                data_size_bytes=int(bucket["data_size_bytes"]),
                matched_rule=matched_rule_id,
                recommended_policy=recommended,
                effective_policy=effective,
            )
        )

    if unknown_with_data:
        listed = ", ".join(unknown_with_data[:8])
        more = f" (+{len(unknown_with_data) - 8} more)" if len(unknown_with_data) > 8 else ""
        warnings.append(
            f"Unknown plugin(s) with plugin_data/ defaulted to safe 'holdback' policy: "
            f"{listed}{more}. Review plugin policies before building if you need their data."
        )

    # 5. Estimate packed footprint strictly over paths that WILL actually be archived
    #    (excludes temp/, backups/, logs/, cas/, workspaces/, holdback/exclude plugin_data/).
    estimated_size = 0
    estimated_size += _compute_file_size_safe(cmd_config_path, data_dir)
    estimated_size += _compute_file_size_safe(data_dir / "mcp_server.json", data_dir)
    estimated_size += _compute_file_size_safe(main_db_path, data_dir)
    estimated_size += _compute_dir_size_safe(data_dir / "knowledge_base", data_dir)
    estimated_size += _compute_dir_size_safe(data_dir / "t2i_templates", data_dir)
    estimated_size += _compute_dir_size_safe(data_dir / "skills", data_dir)

    for ab_file in abconf_files:
        estimated_size += _compute_file_size_safe(ab_file, data_dir)

    for plugin in discovered_plugins:
        pid = plugin.plugin_id
        policy = plugin.effective_policy
        if policy == "exclude":
            continue
        code_dir = plugin_code_dirs.get(pid)
        if code_dir is not None:
            estimated_size += _compute_dir_size_safe(code_dir, data_dir)
        for cfg_file in plugin_config_files.get(pid, []):
            estimated_size += _compute_file_size_safe(cfg_file, data_dir)
        if policy in ("rule", "generic_scrub"):
            pdata_dir = plugin_data_dirs.get(pid)
            if pdata_dir is not None:
                matched_r = matched_rules.get(pid)
                if policy == "rule" and matched_r is not None:
                    estimated_size += _compute_rule_plugin_data_size_safe(
                        pdata_dir, data_dir, matched_r
                    )
                else:
                    estimated_size += _compute_dir_size_safe(pdata_dir, data_dir)

    max_single_bytes = max_single_mib * 1024 * 1024
    if estimated_size > max_single_bytes:
        warnings.append(
            f"Estimated source size ({estimated_size / (1024 * 1024):.1f} MiB) exceeds "
            f"{max_single_mib} MiB; archive output may require split volumes."
        )

    kb_root = data_dir / "knowledge_base"
    kb_count = 0
    if kb_root.is_dir() and _is_within_root(kb_root, data_dir):
        kb_count = sum(
            1
            for child in kb_root.iterdir()
            if child.is_dir() and not child.name.startswith(".")
        )

    summary = DiscoverySummary(
        adapter_id="astrbot",
        source_dir=str(data_dir),
        detected_version=detected_version,
        owner_count=len(owner_ids),
        plugins=discovered_plugins,
        groups=discovered_groups,
        estimated_size_bytes=estimated_size,
        warnings=warnings,
        raw_metadata={
            "version_source": version_source,
            "has_cmd_config": cmd_config_data is not None,
            "has_main_db": has_main_db,
            "abconf_count": len(abconf_files),
            "platform_count": len(platform_types),
            "kb_count": kb_count,
        },
    )

    return AstrBotDiscoveryContext(
        summary=summary,
        data_dir=data_dir,
        app_dir=app_dir,
        astrbot_version=detected_version,
        version_source=version_source,
        owner_ids=owner_ids,
        platform_types=platform_types,
        private_umos=private_umos,
        private_session_ids=private_session_ids,
        private_only_session_ids=private_only_session_ids,
        webchat_cids=webchat_cids,
        whitelisted_group_ids=whitelisted_group_ids,
        whitelisted_group_member_ids=whitelisted_group_member_ids,
        cmd_config_path=cmd_config_path if cmd_config_data is not None else None,
        abconf_files=abconf_files,
        main_db_path=main_db_path if has_main_db else None,
        plugin_code_dirs=plugin_code_dirs,
        plugin_data_dirs=plugin_data_dirs,
        plugin_config_files=plugin_config_files,
        matched_rules=matched_rules,
    )


def discover_astrbot(
    cfg: Union[DeadmanConfig, AstrBotAdapterConfig],
    *,
    registry: Optional[PluginRuleRegistry] = None,
    user_rule_dirs: Sequence[Path] = (),
) -> DiscoverySummary:
    """Return the safe public ``DiscoverySummary`` for an AstrBot installation."""
    return discover_astrbot_context(
        cfg,
        registry=registry,
        user_rule_dirs=user_rule_dirs,
    ).summary


__all__ = [
    "AstrBotDiscoveryContext",
    "detect_astrbot_version",
    "discover_astrbot",
    "discover_astrbot_context",
]
