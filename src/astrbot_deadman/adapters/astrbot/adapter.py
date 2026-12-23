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
from astrbot_deadman.adapters.base import (
    DiskSpaceError,
    SecurityPathError,
    check_free_disk_space,
    compute_file_sha256,
    ensure_within_root,
    is_sqlite_file,
    parse_checksums_file,
    reassemble_split_archive,
    register_adapter,
    split_archive_if_needed,
    write_checksums_file,
)
from astrbot_deadman.core.config import DeadmanConfig
from astrbot_deadman.core.interfaces import ArchiveAdapter
from astrbot_deadman.core.models import (
    AuditReport,
    BuildResult,
    DiscoverySummary,
    RedactionEntry,
    VerifyResult,
    format_utc_datetime,
    utc_now,
)

logger = logging.getLogger(__name__)

_ZIP_COPY_CHUNK = 1024 * 1024  # 1 MiB
_SPLIT_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB
_PART_SUFFIX_RE = re.compile(r"\.part(\d+)$", re.IGNORECASE)
_VERSION_MAJOR_MINOR_RE = re.compile(r"^v?(\d+\.\d+)")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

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
    cleaned: Set[str] = set()
    for item in raw_secrets:
        val = str(item).strip()
        if len(val) < 6:
            continue
        lower = val.lower()
        if lower in _SAFE_HARVEST_IGNORE:
            continue
        if lower.startswith(("<redacted", "[redacted")):
            continue
        cleaned.add(val)
    return cleaned


def _filter_relay_hosts(
    raw_hosts: Iterable[str],
    extra_official_hosts: Iterable[str] = (),
) -> Set[str]:
    official = DEFAULT_OFFICIAL_API_HOSTS | frozenset(
        h.strip().lower() for h in extra_official_hosts if h and h.strip()
    )
    return {
        norm
        for host in raw_hosts
        if (norm := str(host).strip().lower()) and norm not in official
    }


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
) -> Dict[str, List[Dict[str, Any]]]:
    """Enforce cross-schema ``main_db.json`` invariants expected by importer & Gate 7."""
    tables: Dict[str, List[Dict[str, Any]]] = {
        tbl: [dict(row) for row in rows] for tbl, rows in raw_tables.items()
    }

    # 1. Defensively scrub conversations_v3.user_id if present alongside umo.
    id_to_cid: Dict[Any, str] = {}
    if "conversations_v3" in tables:
        for conv in tables["conversations_v3"]:
            if "user_id" in conv and isinstance(conv["user_id"], str) and conv["user_id"].strip():
                uid_val = conv["user_id"].strip()
                rewritten = scrub_ctx.sanitize_group_umo(uid_val)
                if rewritten is not None:
                    conv["user_id"] = rewritten
                else:
                    conv["user_id"] = scrub_ctx.scrub_str(uid_val)
            resolved_cid = conv.get("cid") or conv.get("conversation_id") or conv.get("id")
            if conv.get("id") is not None and resolved_cid is not None:
                id_to_cid[conv["id"]] = str(resolved_cid)

    # 2. Ensure conversation_events carries conversation_id when only conversation_ref exists
    #    and guarantee zero NULL payloads (including non-terminal context.rebased rows).
    if "conversation_events" in tables:
        for ev in tables["conversation_events"]:
            if "cid" not in ev and "conversation_id" not in ev and "conversation_ref" in ev:
                mapped_cid = id_to_cid.get(ev["conversation_ref"])
                if mapped_cid is not None:
                    ev["conversation_id"] = mapped_cid
            if ev.get("payload") is None:
                kind = str(ev.get("type") or "").strip()
                ev["payload"] = {"messages": []} if kind == "context.rebased" else {}

    # 3. Drop any webchat rows from platform_stats so no "platform_id": "webchat" survives.
    if "platform_stats" in tables:
        tables["platform_stats"] = [
            row
            for row in tables["platform_stats"]
            if str(row.get("platform_id") or "").strip().lower() != "webchat"
            and str(row.get("platform_type") or "").strip().lower() != "webchat"
        ]

    return tables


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


def _enforce_clean_plugin_code_dir(dst_code_dir: Path) -> None:
    """Defense-in-depth removal of any forbidden runtime/credential files in staged code."""
    if not dst_code_dir.is_dir():
        return
    for root, _dirs, files in os.walk(dst_code_dir, topdown=False):
        cur = Path(root)
        for fname in files:
            fpath = cur / fname
            if _is_forbidden_archive_file(fpath, under_plugins=True):
                try:
                    fpath.unlink(missing_ok=True)
                except OSError:
                    pass
        try:
            if not any(cur.iterdir()):
                cur.rmdir()
        except OSError:
            pass


def _dump_sqlite_tables_scrubbed(
    src_db: Path,
    *,
    scrub_ctx: ScrubContext,
    workdir: Path,
) -> Dict[str, List[Dict[str, Any]]]:
    """Snapshot a KB SQLite file strictly read-only and export scrubbed tables as JSON."""
    snap_dir = Path(tempfile.mkdtemp(prefix="astrbot_kb_doc_", dir=str(workdir)))
    try:
        snap_path = snap_dir / "doc.snapshot.db"
        snapshot_sqlite_readonly(src_db, snap_path)
        tables_out: Dict[str, List[Dict[str, Any]]] = {}
        with closing(sqlite3.connect(str(snap_path))) as conn:
            conn.row_factory = sqlite3.Row
            tbl_rows = conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            for (tbl_name,) in tbl_rows:
                if tbl_name == "alembic_version":
                    continue
                quoted = '"' + str(tbl_name).replace('"', '""') + '"'
                rows = conn.execute(f"SELECT * FROM {quoted}").fetchall()
                cleaned_rows: List[Dict[str, Any]] = []
                for row in rows:
                    rec = {k: row[k] for k in row.keys()}
                    cleaned_rows.append(scrub_ctx.scrub_json_value(rec))
                tables_out[str(tbl_name)] = cleaned_rows
        return tables_out
    finally:
        shutil.rmtree(snap_dir, ignore_errors=True)


def _stage_knowledge_bases(
    *,
    ctx: AstrBotDiscoveryContext,
    staging_dir: Path,
    scrub_ctx: ScrubContext,
    workdir: Path,
) -> int:
    """Stage ``databases/kb_metadata.json`` and ``databases/kb_<id>`` artifacts."""
    kb_root = ctx.data_dir / "knowledge_base"
    if not kb_root.is_dir():
        return 0
    try:
        ensure_within_root(kb_root, ctx.data_dir)
    except SecurityPathError:
        logger.warning("Skipping knowledge_base symlink escaping data_dir: %s", kb_root)
        return 0

    kb_exported = 0
    kb_db = kb_root / "kb.db"
    if kb_db.is_file():
        try:
            ensure_within_root(kb_db, ctx.data_dir)
            kb_meta = scrub_kb_databases(kb_root, ctx=scrub_ctx, workdir=workdir)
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
                _atomic_write_text(
                    dst_kb_dir / "documents.json",
                    json.dumps(scrubbed_docs, indent=2, ensure_ascii=False) + "\n",
                )
                exported_any = True
            except (SecurityPathError, OSError, json.JSONDecodeError, UnicodeDecodeError):
                pass
        else:
            # Fallback for live AstrBot KB folders storing documents in a SQLite DB.
            for candidate in sorted(entry.iterdir(), key=lambda p: p.name):
                if not candidate.is_file() or candidate.name.startswith("."):
                    continue
                if any(candidate.name.lower().endswith(s) for s in ("-wal", "-shm", "-journal")):
                    continue
                try:
                    ensure_within_root(candidate, ctx.data_dir)
                except SecurityPathError:
                    continue
                if is_sqlite_file(candidate):
                    dumped = _dump_sqlite_tables_scrubbed(
                        candidate, scrub_ctx=scrub_ctx, workdir=workdir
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
            kb_exported += 1

    return kb_exported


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
                ensure_within_root(sub, root_dir)
            except SecurityPathError:
                continue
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

            if src_file.suffix.lower() == ".json":
                try:
                    res = scrub_config_file(
                        src_file,
                        dst_file,
                        archive_rel_path=archive_rel,
                        is_main_config=False,
                        owner_ids=scrub_ctx.owner_ids,
                        whitelist_groups=scrub_ctx.whitelist_groups,
                        platform_types=scrub_ctx.platform_types,
                        extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                        custom_denylist=scrub_ctx.custom_denylist,
                        salt=scrub_ctx.salt,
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
                    scrubbed, reasons = scrub_text_value(
                        text,
                        owner_ids=scrub_ctx.owner_ids,
                        custom_denylist=scrub_ctx.custom_denylist,
                        harvested_secrets=harvested_secrets,
                        harvested_os_usernames=harvested_os_usernames,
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


def _run_sandbox_importer_subprocess(
    *,
    zip_path: Path,
    importer_root: Path,
    sandbox_dir: Path,
) -> Tuple[str, Optional[str]]:
    """Run an isolated subprocess probe invoking AstrBot's backup importer if available.

    Returns ``(status_label, error_message_or_none)``.
    """
    sandbox_data = sandbox_dir / "data"
    sandbox_data.mkdir(parents=True, exist_ok=True)
    probe_script = (
        "import inspect, json, sys, traceback\n"
        "from pathlib import Path\n"
        "try:\n"
        "    from astrbot.core.backup import importer as imp_mod\n"
        "except ModuleNotFoundError as exc:\n"
        "    print(json.dumps({'status': 'skipped_missing_runtime_deps', 'detail': str(exc)}))\n"
        "    sys.exit(0)\n"
        "except Exception as exc:\n"
        "    print(json.dumps({'status': 'skipped_importer_load_error', 'detail': str(exc)}))\n"
        "    sys.exit(0)\n"
        "zip_path = Path(sys.argv[1])\n"
        "importer_cls = getattr(imp_mod, 'AstrBotImporter', None)\n"
        "if importer_cls is None:\n"
        "    print(json.dumps({'status': 'skipped_no_importer_class'}))\n"
        "    sys.exit(0)\n"
        "check_fn = getattr(importer_cls, 'validate_backup_file', None) or getattr(\n"
        "    importer_cls, 'check_backup_file', None\n"
        ")\n"
        "if callable(check_fn):\n"
        "    try:\n"
        "        sig = inspect.signature(check_fn)\n"
        "        if len(sig.parameters) == 1:\n"
        "            check_fn(str(zip_path))\n"
        "        else:\n"
        "            inst = importer_cls.__new__(importer_cls)\n"
        "            check_fn(inst, str(zip_path))\n"
        "        print(json.dumps({'status': 'passed'}))\n"
        "    except Exception as exc:\n"
        "        print(json.dumps({'status': 'failed', 'detail': str(exc)}))\n"
        "        sys.exit(2)\n"
        "else:\n"
        "    print(json.dumps({'status': 'passed_module_loaded'}))\n"
    )
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{importer_root}{os.pathsep}{existing_pp}" if existing_pp else str(importer_root)
    )
    env["ASTRBOT_ROOT"] = str(sandbox_dir)

    try:
        proc = subprocess.run(
            [sys.executable, "-c", probe_script, str(zip_path.resolve())],
            cwd=str(sandbox_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return "failed", "Sandbox AstrBot import check timed out after 60s."
    except OSError as exc:
        return "skipped_subprocess_error", f"Unable to launch sandbox subprocess: {exc}"

    stdout_lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if stdout_lines:
        try:
            payload = json.loads(stdout_lines[-1])
            status = str(payload.get("status") or "unknown")
            detail = str(payload.get("detail") or "")
            if status == "failed":
                return "failed", f"Sandbox AstrBot import validation failed: {detail}"
            return status, None
        except json.JSONDecodeError:
            pass

    if proc.returncode != 0:
        stderr_tail = (proc.stderr or "").strip()[-300:]
        return "failed", f"Sandbox import subprocess exited {proc.returncode}: {stderr_tail}"
    return "passed", None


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

    def discover(self, cfg: DeadmanConfig) -> DiscoverySummary:
        """Inspect AstrBot ``data_dir`` strictly read-only without exposing raw owner IDs."""
        return discover_astrbot(
            cfg,
            registry=self._rule_registry,
            user_rule_dirs=self._user_rule_dirs,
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
        for label, directory in (("workdir", workdir_path), ("output_dir", output_path)):
            ok_space, free_bytes, needed_bytes = check_free_disk_space(
                directory,
                ctx.summary.estimated_size_bytes,
                multiplier=2.5,
            )
            if not ok_space:
                raise DiskSpaceError(
                    errno.ENOSPC,
                    f"Insufficient free disk space in {label} '{directory}': "
                    f"need {needed_bytes} bytes, only {free_bytes} bytes available.",
                )

        excluded_plugins = _collect_excluded_plugin_names(ctx, cfg)
        salt = hashlib.sha256(
            f"astrbot-deadman:{cfg.profile.bot_name}:{ctx.astrbot_version}".encode("utf-8")
        ).hexdigest()[:32]

        scrub_ctx = ScrubContext(
            owner_ids=set(ctx.owner_ids),
            whitelist_groups=set(cfg.archive.astrbot.whitelist_groups)
            | set(ctx.whitelisted_group_ids),
            platform_types=dict(ctx.platform_types),
            excluded_plugins=set(excluded_plugins),
            custom_denylist=list(cfg.archive.custom_denylist),
            extra_official_api_hosts=set(cfg.archive.astrbot.extra_official_api_hosts),
            salt=salt,
            plugin_rules=dict(ctx.matched_rules),
            include_media_cache=bool(cfg.archive.astrbot.include_media_cache),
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

            # 1. Main database -> databases/main_db.json
            _emit_progress(progress_cb, "main_db", "Sanitizing AstrBot main database")
            schema_version = _detect_main_db_schema_version(ctx.main_db_path, ctx.astrbot_version)
            main_db_tables: Dict[str, List[Dict[str, Any]]] = {}
            if ctx.main_db_path is not None and ctx.main_db_path.is_file():
                ensure_within_root(ctx.main_db_path, ctx.data_dir)
                main_res = scrub_main_db(ctx.main_db_path, ctx=scrub_ctx, workdir=temp_dir)
                main_db_tables = _finalize_main_db_tables(main_res.tables, scrub_ctx)
                dropped_private_umos.update(main_res.dropped_private_umos)

            _atomic_write_text(
                staging_dir / "databases" / "main_db.json",
                json.dumps(main_db_tables, indent=2, ensure_ascii=False) + "\n",
            )

            # 2. Knowledge base -> databases/kb_metadata.json & databases/kb_<id>/...
            _emit_progress(progress_cb, "knowledge_base", "Sanitizing knowledge base databases")
            kb_exported_count = _stage_knowledge_bases(
                ctx=ctx,
                staging_dir=staging_dir,
                scrub_ctx=scrub_ctx,
                workdir=temp_dir,
            )

            # 3. Core configs -> config/cmd_config.json & optional config/mcp_server.json
            _emit_progress(progress_cb, "config", "Scrubbing core and MCP configuration files")
            if ctx.cmd_config_path is not None and ctx.cmd_config_path.is_file():
                ensure_within_root(ctx.cmd_config_path, ctx.data_dir)
                cmd_res = scrub_config_file(
                    ctx.cmd_config_path,
                    staging_dir / "config" / "cmd_config.json",
                    archive_rel_path="config/cmd_config.json",
                    is_main_config=True,
                    owner_ids=scrub_ctx.owner_ids,
                    whitelist_groups=scrub_ctx.whitelist_groups,
                    platform_types=scrub_ctx.platform_types,
                    excluded_plugins=scrub_ctx.excluded_plugins,
                    extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                    astrbot_schema_secret_keys=schema_keys,
                    app_dir=ctx.app_dir,
                    custom_denylist=scrub_ctx.custom_denylist,
                    salt=scrub_ctx.salt,
                )
                all_redactions.extend(cmd_res.redactions)
                harvested_secrets.update(cmd_res.harvested_secrets)
                harvested_relay_hosts.update(cmd_res.harvested_relay_hosts)
                harvested_os_usernames.update(cmd_res.harvested_os_usernames)

            mcp_src = ctx.data_dir / "mcp_server.json"
            if mcp_src.is_file():
                try:
                    ensure_within_root(mcp_src, ctx.data_dir)
                    mcp_res = scrub_config_file(
                        mcp_src,
                        staging_dir / "config" / "mcp_server.json",
                        archive_rel_path="config/mcp_server.json",
                        is_main_config=False,
                        owner_ids=scrub_ctx.owner_ids,
                        whitelist_groups=scrub_ctx.whitelist_groups,
                        platform_types=scrub_ctx.platform_types,
                        extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                        custom_denylist=scrub_ctx.custom_denylist,
                        salt=scrub_ctx.salt,
                    )
                    all_redactions.extend(mcp_res.redactions)
                    harvested_secrets.update(mcp_res.harvested_secrets)
                    harvested_relay_hosts.update(mcp_res.harvested_relay_hosts)
                    harvested_os_usernames.update(mcp_res.harvested_os_usernames)
                except SecurityPathError:
                    logger.warning("Skipping mcp_server.json symlink escaping data_dir.")

            # 4. Plugin code directories -> directories/plugins/<name>/...
            _emit_progress(progress_cb, "plugins", "Sanitizing plugin code directories")
            plugin_dispositions: Dict[str, Dict[str, Any]] = {}
            for plugin in ctx.summary.plugins:
                pid = plugin.plugin_id
                policy = plugin.effective_policy
                plugin_dispositions[pid] = {"policy": policy}
                if policy == "exclude":
                    continue
                src_code = ctx.plugin_code_dirs.get(pid)
                if src_code is not None and src_code.is_dir():
                    try:
                        ensure_within_root(src_code, ctx.data_dir)
                    except SecurityPathError:
                        continue
                    dst_code = staging_dir / "directories" / "plugins" / src_code.name
                    code_rep = sanitize_plugin_code_dir(
                        pid,
                        src_code,
                        dst_code,
                        policy=policy,
                        include_media_cache=bool(cfg.archive.astrbot.include_media_cache),
                    )
                    _enforce_clean_plugin_code_dir(dst_code)
                    plugin_dispositions[pid]["code_files"] = code_rep.files_copied
                    plugin_dispositions[pid]["code_skipped"] = code_rep.files_skipped

            # 5. Plugin data directories -> directories/plugin_data/<name>/... (strict 4-tier)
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
                )
                if dst_data.is_dir() and not any(dst_data.rglob("*")):
                    shutil.rmtree(dst_data, ignore_errors=True)
                plugin_dispositions[pid]["data_action"] = data_rep.action
                plugin_dispositions[pid]["data_files"] = data_rep.files_copied
                plugin_dispositions[pid]["sqlite_scrubbed"] = data_rep.sqlite_scrubbed

            # 6. Multi-profile abconf_*.json & plugin *_config.json -> directories/config/...
            _emit_progress(progress_cb, "plugin_configs", "Scrubbing profile and plugin configs")
            for ab_file in ctx.abconf_files:
                try:
                    ensure_within_root(ab_file, ctx.data_dir)
                except SecurityPathError:
                    continue
                rel = f"directories/config/{ab_file.name}"
                ab_res = scrub_config_file(
                    ab_file,
                    staging_dir / rel,
                    archive_rel_path=rel,
                    is_main_config=True,
                    owner_ids=scrub_ctx.owner_ids,
                    whitelist_groups=scrub_ctx.whitelist_groups,
                    platform_types=scrub_ctx.platform_types,
                    excluded_plugins=scrub_ctx.excluded_plugins,
                    extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                    astrbot_schema_secret_keys=schema_keys,
                    app_dir=ctx.app_dir,
                    custom_denylist=scrub_ctx.custom_denylist,
                    salt=scrub_ctx.salt,
                )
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
                    p_res = scrub_config_file(
                        cfg_file,
                        staging_dir / rel,
                        archive_rel_path=rel,
                        is_main_config=False,
                        plugin_dir=ctx.plugin_code_dirs.get(plugin.plugin_id),
                        plugin_rule=ctx.matched_rules.get(plugin.plugin_id),
                        owner_ids=scrub_ctx.owner_ids,
                        whitelist_groups=scrub_ctx.whitelist_groups,
                        platform_types=scrub_ctx.platform_types,
                        extra_official_api_hosts=scrub_ctx.extra_official_api_hosts,
                        custom_denylist=scrub_ctx.custom_denylist,
                        salt=scrub_ctx.salt,
                    )
                    all_redactions.extend(p_res.redactions)
                    harvested_secrets.update(p_res.harvested_secrets)
                    harvested_relay_hosts.update(p_res.harvested_relay_hosts)
                    harvested_os_usernames.update(p_res.harvested_os_usernames)

            # 7. Optional directories/t2i_templates/ & directories/skills/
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

            # Merge redactions & harvested indicators recorded inside ScrubContext.
            all_redactions.extend(scrub_ctx.redactions)
            harvested_secrets.update(scrub_ctx.harvested_secrets)
            harvested_os_usernames.update(scrub_ctx.harvested_os_usernames)

            # 8. Build manifest.json (version="1.1") with exact SHA-256 checksums for all members.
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
                checksums_map[rel_posix] = compute_file_sha256(fpath)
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
            manifest_tables: Dict[str, Dict[str, int]] = {
                "main_db": {tbl: len(rows) for tbl, rows in sorted(main_db_tables.items())}
            }
            kb_meta_staged = staging_dir / "databases" / "kb_metadata.json"
            if kb_meta_staged.is_file():
                try:
                    kb_meta_loaded = json.loads(kb_meta_staged.read_text(encoding="utf-8"))
                    if isinstance(kb_meta_loaded, Mapping):
                        manifest_tables["kb_metadata"] = {
                            str(k): len(v) if isinstance(v, list) else 0
                            for k, v in sorted(kb_meta_loaded.items())
                        }
                except (OSError, json.JSONDecodeError):
                    pass

            whitelisted_group_count = sum(1 for g in ctx.summary.groups if g.whitelisted)
            anonymized_group_count = sum(1 for g in ctx.summary.groups if not g.whitelisted)
            manifest_obj: Dict[str, Any] = {
                "version": "1.1",
                "astrbot_version": ctx.astrbot_version,
                "exported_at": exported_at_iso,
                "origin": "exported",
                "schema_version": schema_version,
                "tables": manifest_tables,
                "files": config_files,
                "directories": present_directories,
                "checksums": checksums_map,
                "statistics": {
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
                os_usernames=set(harvested_os_usernames),
                dropped_private_umos=set(dropped_private_umos),
                excluded_plugins=set(excluded_plugins),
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

        primary_key = str(Path(result.primary_archive).resolve(strict=False))
        cached = self._last_harvest_by_archive.get(primary_key)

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

        audit_ctx = AuditContext(
            owner_ids=set(ctx.owner_ids),
            private_umos=private_umos,
            private_session_ids=set(ctx.private_session_ids),
            harvested_secrets=_filter_harvested_secrets(harvested_secrets),
            relay_hosts=_filter_relay_hosts(
                relay_hosts,
                cfg.archive.astrbot.extra_official_api_hosts,
            ),
            os_usernames=os_usernames,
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
                                    checksums = manifest.get("checksums")
                                    if not isinstance(checksums, dict):
                                        errors.append(
                                            "manifest.json missing valid 'checksums' map."
                                        )
                                        manifest_errs += 1
                                    else:
                                        for mem_path, expected_hex in checksums.items():
                                            actual_hex = member_hashes.get(str(mem_path))
                                            if actual_hex is None:
                                                errors.append(
                                                    f"manifest.json checksum references missing "
                                                    f"member '{mem_path}'."
                                                )
                                                manifest_errs += 1
                                            elif not hmac.compare_digest(
                                                actual_hex.lower(),
                                                str(expected_hex).strip().lower(),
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
