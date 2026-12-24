"""Read-only AstrBot environment and privacy discovery.

Inspects an AstrBot ``data/`` directory (and optional ``app/`` directory) strictly
read-only to detect the exact AstrBot version, discover multi-platform groups
(deduplicated across legacy bare IDs and AstrBot 4.30+ UMO rows), discover
18-platform private chats, extract static plugin metadata (``metadata.yaml``,
``.astrbot-plugin/i18n``, AST ``@register``, ``README.md``), compute sanitized
plugin data footprints, and emit localized-ready structured warnings.

Security guarantee: ``DiscoverySummary`` NEVER exposes raw owner IDs, secrets,
or private message text by default (``include_private_chats=False``); only
``owner_count``, ``private_chat_count``, and sanitized aggregate metadata are
returned unless a local authenticated caller explicitly requests private chats.
"""

from __future__ import annotations

import ast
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
    MESSAGE_TYPE_FRIEND,
    MESSAGE_TYPE_GROUP,
    PRIVATE_ONLY_PLATFORMS,
    ParsedUmo,
    discover_owner_ids,
    extract_group_id,
    extract_platform_enabled_map,
    extract_platform_types_from_config,
    extract_sender_id_from_umo,
    extract_webchat_cid,
    is_group_whitelisted,
    is_private_umo,
    is_private_whitelisted,
    mask_private_id,
    normalize_platform_type,
    parse_or_synthesize_group_ref,
    parse_umo,
    rewrite_group_umo,
)
from astrbot_deadman.adapters.base import (
    SecurityPathError,
    ensure_within_root,
    is_symlink_or_junction,
    scrub_secret_patterns,
)
from astrbot_deadman.core.config import AstrBotAdapterConfig, DeadmanConfig
from astrbot_deadman.core.models import (
    PLUGIN_POLICIES,
    DiscoveredGroup,
    DiscoveredPlugin,
    DiscoveredPrivateChat,
    DiscoverySummary,
    PluginPolicy,
)

logger = logging.getLogger(__name__)

_VERSION_RE = re.compile(r"""__version__\s*=\s*["']([^"']+)["']""")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_YAML_TOP_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$")
_YAML_BLOCK_SCALAR_RE = re.compile(r"^([|>])([+-]?\d*|\d*[+-]?)(?:\s+#.*)?$")
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_WEBCHAT_PATH_SEG_RE = re.compile(r"webchat![^/]+", re.IGNORECASE)
_PRIVATE_UMO_PATH_SEG_RE = re.compile(
    r"(?:FriendMessage|OtherMessage)[:_][^/]+",
    re.IGNORECASE,
)
_FILENAME_SECRET_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?<![A-Za-z0-9])"
        + "sk"
        + r"-(?:proj-|ant-(?:api\d+-)?|svcacct-|live-|test-)?[A-Za-z0-9_-]{16,}"
    ),
    re.compile(r"(?<![A-Za-z0-9])" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])" + "github_" + r"pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])" + "AI" + r"za[0-9A-Za-z_-]{35}"),
    re.compile(r"(?<![A-Za-z0-9])" + "xo" + r"x[baprs]-[0-9A-Za-z-]{10,}"),
    re.compile(r"(?<![A-Za-z0-9])" + "AK" + r"IA[0-9A-Z]{16}"),
    re.compile(r"(?<![A-Za-z0-9])" + "hf" + r"_[A-Za-z0-9]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])" + "abk" + r"_[A-Za-z0-9_-]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])" + "cli" + r"_[a-fA-F0-9]{12,32}"),
    re.compile(
        r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    ),
)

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

_MAX_META_YAML_BYTES = 1024 * 1024
_MAX_I18N_JSON_BYTES = 1024 * 1024
_MAX_AST_PY_BYTES = 256 * 1024
_MAX_README_BYTES = 128 * 1024
_DATA_SUMMARY_TOP_FILES = 12

_GENERIC_CONV_TITLES = frozenset(
    {
        "new conversation",
        "new chat",
        "untitled",
        "新对话",
        "默认对话",
    }
)

_DB_EXTENSIONS = frozenset({".db", ".sqlite", ".sqlite3", ".duckdb", ".mdb", ".lmdb", ".faiss"})
_JSON_EXTENSIONS = frozenset({".json", ".jsonl", ".yaml", ".yml", ".toml"})
_MEDIA_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".gif",
        ".bmp",
        ".ico",
        ".svg",
        ".mp3",
        ".wav",
        ".ogg",
        ".flac",
        ".m4a",
        ".mp4",
        ".mkv",
        ".avi",
        ".flv",
        ".mov",
        ".webm",
    }
)
_ARCHIVE_EXTENSIONS = frozenset(
    {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".zst"}
)


def _is_link_or_junction(entry_or_path: Union[os.DirEntry[str], Path]) -> bool:
    """Return True if ``entry_or_path`` is a symlink or a Windows NTFS junction."""
    return is_symlink_or_junction(entry_or_path)


def _is_within_root(candidate: Path, root: Path) -> bool:
    """Return True if ``candidate`` resolves inside ``root`` (blocks symlink/junction escape)."""
    try:
        ensure_within_root(candidate, root)
        return True
    except (SecurityPathError, OSError, ValueError):
        return False


def _read_text_bounded(path: Path, max_bytes: int) -> Optional[str]:
    """Read a UTF-8 text file safely up to ``max_bytes`` without modifying it."""
    if not path.is_file():
        return None
    try:
        size = path.stat().st_size
        if size > max_bytes:
            return None
        return path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None


def _read_json_file(path: Path, max_bytes: int = 8 * 1024 * 1024) -> Optional[Dict[str, Any]]:
    """Read a JSON object file safely without modifying it."""
    raw = _read_text_bounded(path, max_bytes)
    if raw is None:
        return None
    try:
        if not raw.strip():
            return {}
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _open_sqlite_readonly(db_path: Path, timeout_seconds: float = 3.0) -> sqlite3.Connection:
    """Open SQLite strictly read-only with busy timeout (WAL-safe, never immutable=1)."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=timeout_seconds)
    try:
        conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        conn.row_factory = sqlite3.Row
        busy_ms = max(100, int(timeout_seconds * 1000))
        conn.execute(f"PRAGMA busy_timeout = {busy_ms}")
        conn.execute("PRAGMA query_only = ON")
        return conn
    except Exception:
        try:
            conn.close()
        except sqlite3.Error:
            pass
        raise


def _existing_tables(conn: sqlite3.Connection) -> Set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return {str(row[0]) for row in rows if row and row[0]}


def _table_columns(conn: sqlite3.Connection, table_name: str) -> Set[str]:
    rows = conn.execute(f'PRAGMA table_info("{table_name}")').fetchall()
    return {str(row[1]) for row in rows if len(row) > 1 and row[1]}


# ---------------------------------------------------------------------------
# Universal zero-dependency static plugin metadata extractor
# ---------------------------------------------------------------------------


def _unquote_yaml_scalar(raw: str) -> str:
    """Decode a single-line YAML scalar (quoted or unquoted) cleanly."""
    val = raw.strip()
    if not val:
        return ""
    if val[0] == '"':
        out: List[str] = []
        escaped = False
        idx = 1
        while idx < len(val):
            ch = val[idx]
            if escaped:
                esc_map = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
                out.append(esc_map.get(ch, ch))
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                return "".join(out).strip()
            else:
                out.append(ch)
            idx += 1
        return "".join(out).strip()
    if val[0] == "'":
        out = []
        idx = 1
        while idx < len(val):
            ch = val[idx]
            if ch == "'":
                if idx + 1 < len(val) and val[idx + 1] == "'":
                    out.append("'")
                    idx += 2
                    continue
                return "".join(out).strip()
            out.append(ch)
            idx += 1
        return "".join(out).strip()

    # Unquoted scalar: strip trailing inline comment preceded by whitespace.
    for i, ch in enumerate(val):
        if ch == "#" and i > 0 and val[i - 1].isspace():
            val = val[:i].rstrip()
            break
    if val.lower() in ("null", "~", "none"):
        return ""
    return val.strip()


def _parse_simple_yaml_metadata(text: str) -> Dict[str, str]:
    """Pure-stdlib YAML parser for top-level AstrBot ``metadata.yaml`` scalar fields.

    Supports single-line quoted/unquoted values, inline ``#`` comments, and
    multiline block scalars (``|``, ``>``, ``|-``, ``>-``, ``|+``, ``>+``).
    Safely ignores nested lists/mappings without requiring PyYAML.
    """
    result: Dict[str, str] = {}
    lines = text.splitlines()
    i = 0
    total = len(lines)

    while i < total:
        line = lines[i]
        if not line or line[0].isspace() or line.lstrip().startswith("#"):
            i += 1
            continue

        match = _YAML_TOP_KEY_RE.match(line)
        if not match:
            i += 1
            continue

        key = match.group(1).strip().lower()
        rest = match.group(2).strip()
        i += 1

        block_match = _YAML_BLOCK_SCALAR_RE.match(rest)
        if block_match:
            style = block_match.group(1)  # "|" or ">"
            block_lines: List[str] = []
            block_indent: Optional[int] = None
            while i < total:
                bline = lines[i]
                if not bline.strip():
                    block_lines.append("")
                    i += 1
                    continue
                indent = len(bline) - len(bline.lstrip(" "))
                if indent == 0:
                    break
                if block_indent is None:
                    block_indent = indent
                strip_n = min(indent, block_indent)
                block_lines.append(bline[strip_n:])
                i += 1
            while block_lines and not block_lines[-1].strip():
                block_lines.pop()
            if style == ">":
                paragraphs: List[str] = []
                cur: List[str] = []
                for bl in block_lines:
                    if not bl.strip():
                        if cur:
                            paragraphs.append(" ".join(cur))
                            cur = []
                    else:
                        cur.append(bl.strip())
                if cur:
                    paragraphs.append(" ".join(cur))
                value = "\n".join(paragraphs).strip()
            else:
                value = "\n".join(block_lines).strip()
            if value:
                result[key] = value
            continue

        if not rest:
            # Nested mapping/list or empty value: skip indented child lines.
            continue

        value = _unquote_yaml_scalar(rest)
        if value:
            result[key] = value

    return result


def parse_plugin_metadata_yaml(text: str) -> Dict[str, str]:
    """Parse AstrBot ``metadata.yaml``/``metadata.yml`` safely (PyYAML with stdlib fallback)."""
    parsed_map: Optional[Mapping[str, Any]] = None
    try:
        import yaml  # type: ignore[import-untyped]

        loaded = yaml.safe_load(text)
        if isinstance(loaded, Mapping):
            parsed_map = loaded
    except Exception:
        parsed_map = None

    if parsed_map is not None:
        out: Dict[str, str] = {}
        for k in ("name", "display_name", "short_desc", "desc", "description", "author", "version"):
            raw_v = parsed_map.get(k)
            if raw_v is None or isinstance(raw_v, (dict, list, bool)):
                continue
            cleaned = str(raw_v).strip()
            if cleaned:
                out[k] = cleaned
        return out

    return _parse_simple_yaml_metadata(text)


def _clean_description(raw: str, max_len: int = 120) -> str:
    """Extract a clean, single-line summary description capped at ``max_len`` characters."""
    if not raw or not raw.strip():
        return ""
    # Take the first non-empty paragraph to keep UI rows concise.
    lines = [ln.strip() for ln in raw.replace("\r\n", "\n").splitlines()]
    para_lines: List[str] = []
    for ln in lines:
        if not ln:
            if para_lines:
                break
            continue
        para_lines.append(ln)
    collapsed = re.sub(r"\s+", " ", " ".join(para_lines)).strip()
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 1].rstrip() + "…"


def _normalize_i18n_locale(stem: str) -> Tuple[str, int]:
    """Normalize an i18n JSON filename stem to ``(lang_code, priority)``."""
    norm = stem.strip().lower().replace("_", "-")
    if norm in ("zh-cn", "zh-hans", "zh"):
        return "zh", 2
    if norm.startswith("zh-"):
        return "zh", 1
    if norm in ("en-us", "en"):
        return "en", 2
    if norm.startswith("en-"):
        return "en", 1
    primary = norm.split("-", 1)[0]
    return primary, 1


def _extract_plugin_i18n(code_dir: Path, data_dir: Path) -> Dict[str, Dict[str, str]]:
    """Read official AstrBot ``.astrbot-plugin/i18n/*.json`` metadata entries safely."""
    i18n_dir = code_dir / ".astrbot-plugin" / "i18n"
    if not i18n_dir.is_dir() or not _is_within_root(i18n_dir, data_dir):
        return {}

    buckets: Dict[str, Tuple[int, Dict[str, str]]] = {}
    for json_file in sorted(i18n_dir.glob("*.json"), key=lambda p: p.name):
        if not json_file.is_file() or not _is_within_root(json_file, data_dir):
            continue
        payload = _read_json_file(json_file, max_bytes=_MAX_I18N_JSON_BYTES)
        if not isinstance(payload, Mapping):
            continue
        meta_obj = payload.get("metadata") if isinstance(payload.get("metadata"), Mapping) else {}
        entry: Dict[str, str] = {}

        def _pick(
            field_name: str,
            _meta: Mapping[str, Any] = meta_obj,
            _payload: Mapping[str, Any] = payload,
        ) -> str:
            for src in (_meta, _payload):
                val = src.get(field_name)
                if isinstance(val, str) and val.strip():
                    return val.strip()
            return ""

        disp = _pick("display_name")
        if disp:
            entry["display_name"] = disp
        desc_raw = _pick("short_desc") or _pick("desc") or _pick("description")
        if desc_raw:
            entry["description"] = _clean_description(desc_raw)

        if not entry:
            continue
        lang, prio = _normalize_i18n_locale(json_file.stem)
        if not lang:
            continue
        existing = buckets.get(lang)
        if existing is None or prio > existing[0]:
            buckets[lang] = (prio, entry)

    return {lang: data for lang, (_prio, data) in buckets.items()}


def _ast_const_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        val = node.value.strip()
        return val or None
    return None


def _extract_legacy_ast_metadata(code_dir: Path, data_dir: Path) -> Dict[str, str]:
    """Statically parse legacy ``@register(...)`` decorators via ``ast.parse`` (never executes)."""
    candidates = [code_dir / "main.py", code_dir / f"{code_dir.name}.py"]
    seen_paths: Set[Path] = set()
    extracted: Dict[str, str] = {}

    for py_path in candidates:
        if py_path in seen_paths or not py_path.is_file() or not _is_within_root(py_path, data_dir):
            continue
        seen_paths.add(py_path)
        src = _read_text_bounded(py_path, _MAX_AST_PY_BYTES)
        if not src:
            continue
        try:
            tree = ast.parse(src, filename=py_path.name)
        except (SyntaxError, ValueError, TypeError):
            continue

        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call):
                    continue
                func = dec.func
                dec_name = ""
                if isinstance(func, ast.Name):
                    dec_name = func.id
                elif isinstance(func, ast.Attribute):
                    dec_name = func.attr
                if dec_name not in ("register", "register_star"):
                    continue

                pos_keys = ("name", "author", "desc", "version")
                for idx, arg in enumerate(dec.args[: len(pos_keys)]):
                    val = _ast_const_str(arg)
                    if val and pos_keys[idx] not in extracted:
                        extracted[pos_keys[idx]] = val

                for kw in dec.keywords:
                    if not kw.arg:
                        continue
                    key_l = kw.arg.strip().lower()
                    if key_l in (
                        "name",
                        "display_name",
                        "author",
                        "desc",
                        "description",
                        "version",
                    ):
                        val = _ast_const_str(kw.value)
                        if val and key_l not in extracted:
                            extracted[key_l] = val

            if "desc" not in extracted and "description" not in extracted:
                base_names = {
                    (
                        b.id
                        if isinstance(b, ast.Name)
                        else (b.attr if isinstance(b, ast.Attribute) else "")
                    )
                    for b in node.bases
                }
                if "Star" in base_names:
                    doc = ast.get_docstring(node)
                    if doc:
                        first_line = _clean_description(doc)
                        if first_line:
                            extracted["desc"] = first_line

        if extracted:
            break

    return extracted


def _extract_readme_h1(code_dir: Path, data_dir: Path) -> str:
    """Extract a clean Markdown H1 title from ``README.md`` as a last-resort display_name."""
    for name in ("README.md", "readme.md", "Readme.md"):
        readme_path = code_dir / name
        if not readme_path.is_file() or not _is_within_root(readme_path, data_dir):
            continue
        text = _read_text_bounded(readme_path, _MAX_README_BYTES)
        if not text:
            continue
        for line in text.splitlines()[:25]:
            stripped = line.strip()
            if not stripped.startswith("# ") and not stripped.startswith("#\t"):
                continue
            title = stripped[1:].strip().rstrip("#").strip()
            title = _MD_IMAGE_RE.sub("", title)
            title = _HTML_TAG_RE.sub("", title)
            title = _MD_LINK_RE.sub(r"\1", title)
            title = title.replace("`", "").replace("**", "").strip(" -|:•·")
            if not title or len(title) > 60:
                continue
            if title.lower().startswith(("http://", "https://")):
                continue
            if any(ch.isalnum() or _CJK_RE.match(ch) for ch in title):
                return title
    return ""


def extract_plugin_metadata(
    canon_id: str,
    code_dir: Optional[Path],
    data_dir: Path,
    rule: Optional[PluginRule] = None,
) -> Dict[str, Any]:
    """Resolve static plugin metadata without ever executing plugin code.

    Priority chain:
    1. ``metadata.yaml`` / ``metadata.yml``
    2. ``.astrbot-plugin/i18n/*.json``
    3. Legacy ``ast.parse`` on ``@register(...)`` (only when YAML is missing/incomplete)
    4. Clean ``README.md`` H1 fallback (only when ``display_name`` is still absent)
    5. Built-in rule ``display_name_zh`` / ``display_name`` fallback
    """
    yaml_meta: Dict[str, str] = {}
    i18n_meta: Dict[str, Dict[str, str]] = {}

    if code_dir is not None and code_dir.is_dir() and _is_within_root(code_dir, data_dir):
        for fname in ("metadata.yaml", "metadata.yml"):
            mf = code_dir / fname
            if mf.is_file() and _is_within_root(mf, data_dir):
                raw_yaml = _read_text_bounded(mf, _MAX_META_YAML_BYTES)
                if raw_yaml:
                    yaml_meta = parse_plugin_metadata_yaml(raw_yaml)
                break

        i18n_meta = _extract_plugin_i18n(code_dir, data_dir)

        need_ast = not yaml_meta or not (
            (yaml_meta.get("display_name") or yaml_meta.get("name"))
            and (
                yaml_meta.get("short_desc")
                or yaml_meta.get("desc")
                or yaml_meta.get("description")
            )
            and yaml_meta.get("author")
            and yaml_meta.get("version")
        )
        if need_ast:
            ast_meta = _extract_legacy_ast_metadata(code_dir, data_dir)
            for k, v in ast_meta.items():
                yaml_meta.setdefault(k, v)

    zh_i18n_name = i18n_meta.get("zh", {}).get("display_name", "")
    en_i18n_name = i18n_meta.get("en", {}).get("display_name", "")

    meta_display = yaml_meta.get("display_name", "").strip()
    meta_name = yaml_meta.get("name", "").strip()
    rule_zh = rule.display_name_zh.strip() if rule is not None and rule.display_name_zh else ""
    rule_en = rule.display_name.strip() if rule is not None and rule.display_name else ""

    readme_h1 = ""
    if (
        code_dir is not None
        and not meta_display
        and not zh_i18n_name
        and not (_CJK_RE.search(meta_name) if meta_name else False)
    ):
        readme_h1 = _extract_readme_h1(code_dir, data_dir)

    # Primary display name: metadata.yaml ALWAYS wins over rule fallback when installed!
    display_name = (
        meta_display
        or zh_i18n_name
        or (meta_name if meta_name and _CJK_RE.search(meta_name) else "")
        or readme_h1
        or rule_zh
        or meta_name
        or rule_en
        or canon_id
    )

    # English / secondary display name for EN UI mode
    display_name_en = (
        en_i18n_name
        or rule_en
        or (meta_display if meta_display and not _CJK_RE.search(meta_display) else "")
        or (meta_name if meta_name and not _CJK_RE.search(meta_name) else "")
        or canon_id
    )

    raw_desc = (
        yaml_meta.get("short_desc")
        or yaml_meta.get("desc")
        or yaml_meta.get("description")
        or i18n_meta.get("zh", {}).get("description")
        or i18n_meta.get("en", {}).get("description")
        or ""
    )
    description = _clean_description(raw_desc)
    author = yaml_meta.get("author", "").strip()
    version = yaml_meta.get("version", "").strip()

    # Build clean merged i18n map so WebUI ZH/EN toggles render localized names seamlessly.
    merged_i18n: Dict[str, Dict[str, str]] = {
        lang: dict(vals) for lang, vals in i18n_meta.items() if vals
    }
    zh_entry = dict(merged_i18n.get("zh") or {})
    if "display_name" not in zh_entry:
        zh_cand = meta_display or (meta_name if _CJK_RE.search(meta_name) else "") or rule_zh
        if zh_cand:
            zh_entry["display_name"] = zh_cand
    if "description" not in zh_entry and description and _CJK_RE.search(description):
        zh_entry["description"] = description
    if zh_entry:
        merged_i18n["zh"] = zh_entry

    en_entry = dict(merged_i18n.get("en") or {})
    if "display_name" not in en_entry and display_name_en and display_name_en != canon_id:
        en_entry["display_name"] = display_name_en
    if "description" not in en_entry and description and not _CJK_RE.search(description):
        en_entry["description"] = description
    if en_entry:
        merged_i18n["en"] = en_entry

    return {
        "display_name": display_name,
        "display_name_en": display_name_en,
        "description": description,
        "author": author,
        "version": version,
        "i18n": merged_i18n,
    }


# ---------------------------------------------------------------------------
# Sanitized plugin data footprint summary builder
# ---------------------------------------------------------------------------


def _classify_data_file_kind(filename: str) -> str:
    ext = os.path.splitext(filename)[1].lower()
    if ext in _DB_EXTENSIONS:
        return "db"
    if ext in _JSON_EXTENSIONS:
        return "json"
    if ext in _MEDIA_EXTENSIONS:
        return "media"
    if ext in _ARCHIVE_EXTENSIONS:
        return "archive"
    return "other"


def _sanitize_summary_rel_path(
    rel_posix: str,
    sorted_sensitive_ids: Sequence[str],
    custom_denylist: Sequence[str] = (),
) -> str:
    """Mask owner/private IDs, secret token patterns, and custom denylist terms in a path."""
    cleaned = _WEBCHAT_PATH_SEG_RE.sub("<private_id>", rel_posix)
    cleaned = _PRIVATE_UMO_PATH_SEG_RE.sub("<private_id>", cleaned)

    segments = cleaned.split("/")
    out_segments: List[str] = []
    for seg in segments:
        s = seg
        if sorted_sensitive_ids:
            stem = os.path.splitext(s)[0]
            for sid in sorted_sensitive_ids:
                if not sid:
                    continue
                if len(sid) >= 4:
                    if sid in s:
                        s = s.replace(sid, "<private_id>")
                elif s == sid or stem == sid:
                    s = s.replace(sid, "<private_id>")
        # Redact embedded secret tokens (even when preceded by '_' or '-' in filenames)
        # and custom_denylist terms so sensitive filenames never leak via data_summary.
        s, _reasons = scrub_secret_patterns(
            s,
            custom_denylist=custom_denylist,
            scrub_os_paths=False,
        )
        for sec_re in _FILENAME_SECRET_PATTERNS:
            s = sec_re.sub("<redacted_secret>", s)
        out_segments.append(s)
    return "/".join(out_segments)


def _scan_plugin_data_dir_safe(
    target_dir: Path,
    root_dir: Path,
    *,
    sensitive_ids: Collection[str],
    custom_denylist: Sequence[str] = (),
    on_symlink_skip: Any = None,
    top_limit: int = _DATA_SUMMARY_TOP_FILES,
    rule: Optional[PluginRule] = None,
    private_chat_policy: str = "strip_all",
) -> Tuple[int, Dict[str, Any], int]:
    """Walk ``plugin_data/<plugin>/`` ONCE to compute total bytes, summary, and rule bytes."""
    empty_summary: Dict[str, Any] = {
        "file_count": 0,
        "db_count": 0,
        "json_count": 0,
        "media_count": 0,
        "archive_count": 0,
        "other_count": 0,
        "total_bytes": 0,
        "top_files": [],
        "truncated_count": 0,
    }
    if not target_dir.is_dir():
        return 0, empty_summary, 0
    if not _is_within_root(target_dir, root_dir):
        if on_symlink_skip is not None:
            on_symlink_skip(target_dir.name, "dir")
        return 0, empty_summary, 0

    sorted_sensitive = sorted(
        {str(x).strip() for x in sensitive_ids if str(x).strip()},
        key=len,
        reverse=True,
    )
    data_rule = rule.data_rules if rule is not None else None
    effective_excludes = (
        data_rule.effective_exclude_globs(private_chat_policy)
        if data_rule is not None
        else ()
    )

    counts = {"db": 0, "json": 0, "media": 0, "archive": 0, "other": 0}
    file_count = 0
    total_bytes = 0
    rule_selected_bytes = 0
    candidates: List[Tuple[int, str, str]] = []

    stack: List[Tuple[Path, str, bool]] = [(target_dir, "", False)]
    while stack:
        current, rel_prefix, in_rule_skip_dir = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            name = entry.name
            try:
                is_link = _is_link_or_junction(entry)
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if name in _IGNORED_SCAN_DIRS:
                    continue
                sub = current / name
                if is_link:
                    if not _is_within_root(sub, root_dir):
                        if on_symlink_skip is not None:
                            on_symlink_skip(name, "dir")
                    # Never descend into symlink/junction directories (blocks escapes & cycles).
                    continue
                next_prefix = f"{rel_prefix}/{name}" if rel_prefix else name
                child_rule_skip = in_rule_skip_dir or (name.lower() in _RULE_SIZE_SKIP_DIRS)
                stack.append((sub, next_prefix, child_rule_skip))
                continue

            if name.lower().endswith(_SQLITE_SIDECAR_SUFFIXES):
                continue
            if is_link:
                fpath = current / name
                if not _is_within_root(fpath, root_dir):
                    if on_symlink_skip is not None:
                        on_symlink_skip(name, "dir" if fpath.is_dir() else "file")
                    continue
                if fpath.is_dir():
                    continue
            try:
                fsize = entry.stat(follow_symlinks=is_link).st_size
            except OSError:
                continue
            kind = _classify_data_file_kind(name)
            counts[kind] += 1
            file_count += 1
            total_bytes += fsize
            rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name
            candidates.append((fsize, rel_posix, kind))
            if data_rule is not None and not in_rule_skip_dir:
                if not match_rule_glob(rel_posix, effective_excludes, match_basename=True):
                    if data_rule.default_action != "deny" or match_rule_glob(
                        rel_posix, data_rule.include_globs, match_basename=False
                    ):
                        rule_selected_bytes += fsize

    candidates.sort(key=lambda item: (-item[0], item[1]))
    top_files = [
        {
            "name": _sanitize_summary_rel_path(
                rel_posix, sorted_sensitive, custom_denylist=custom_denylist
            ),
            "size_bytes": fsize,
            "kind": kind,
        }
        for fsize, rel_posix, kind in candidates[:top_limit]
    ]

    summary: Dict[str, Any] = {
        "file_count": file_count,
        "db_count": counts["db"],
        "json_count": counts["json"],
        "media_count": counts["media"],
        "archive_count": counts["archive"],
        "other_count": counts["other"],
        "total_bytes": total_bytes,
        "top_files": top_files,
        "truncated_count": max(0, file_count - len(top_files)),
    }
    return total_bytes, summary, rule_selected_bytes


# ---------------------------------------------------------------------------
# Version & footprint helpers
# ---------------------------------------------------------------------------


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
    stack: List[Path] = [target_dir]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            name = entry.name
            try:
                is_link = _is_link_or_junction(entry)
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if name in _IGNORED_SCAN_DIRS:
                    continue
                sub = current / name
                if is_link:
                    if not _is_within_root(sub, root_dir):
                        if warnings is not None:
                            warnings.append(f"Skipped external symlink directory: {name}")
                    continue
                stack.append(sub)
                continue
            if name.lower().endswith(_SQLITE_SIDECAR_SUFFIXES):
                continue
            if is_link:
                fpath = current / name
                if not _is_within_root(fpath, root_dir):
                    if warnings is not None:
                        kind_lbl = "directory" if fpath.is_dir() else "file"
                        warnings.append(f"Skipped external symlink {kind_lbl}: {name}")
                    continue
                if fpath.is_dir():
                    continue
            try:
                total += entry.stat(follow_symlinks=is_link).st_size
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
    private_chat_policy: str = "strip_all",
) -> int:
    """Compute byte size of ONLY the files in ``plugin_data/<plugin>/`` selected by ``rule``."""
    if not target_dir.is_dir() or not _is_within_root(target_dir, root_dir):
        return 0
    data_rule = rule.data_rules
    effective_excludes = data_rule.effective_exclude_globs(private_chat_policy)
    total = 0
    stack: List[Tuple[Path, str]] = [(target_dir, "")]
    while stack:
        current, rel_prefix = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            name = entry.name
            try:
                is_link = _is_link_or_junction(entry)
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if name in _IGNORED_SCAN_DIRS or name.lower() in _RULE_SIZE_SKIP_DIRS:
                    continue
                sub = current / name
                if is_link:
                    continue
                next_prefix = f"{rel_prefix}/{name}" if rel_prefix else name
                stack.append((sub, next_prefix))
                continue
            if name.lower().endswith(_SQLITE_SIDECAR_SUFFIXES):
                continue
            if is_link:
                fpath = current / name
                if not _is_within_root(fpath, root_dir):
                    continue
                if fpath.is_dir():
                    continue
            rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name
            if match_rule_glob(rel_posix, effective_excludes, match_basename=True):
                continue
            if data_rule.default_action == "deny" and not match_rule_glob(
                rel_posix, data_rule.include_globs, match_basename=False
            ):
                continue
            try:
                total += entry.stat(follow_symlinks=is_link).st_size
            except OSError:
                continue
    return total


# ---------------------------------------------------------------------------
# Discovery context & entrypoint
# ---------------------------------------------------------------------------


@dataclass
class AstrBotDiscoveryContext:
    """Internal full discovery result pairing public ``DiscoverySummary`` with private sets.

    Callers exposing data to Web UI / CLI should return ``ctx.summary`` ONLY.
    ``owner_ids``, ``private_umos``, ``private_session_ids``, ``private_only_session_ids``,
    ``webchat_cids``, and ``private_chats`` exist strictly in memory for downstream
    scrubbers, auditors, and opt-in authenticated private-chat pickers.
    """

    summary: DiscoverySummary
    data_dir: Path
    app_dir: Optional[Path] = None
    astrbot_version: str = "unknown"
    version_source: str = "unknown"
    owner_ids: Set[str] = field(default_factory=set)
    platform_types: Dict[str, str] = field(default_factory=dict)
    platform_enabled: Dict[str, bool] = field(default_factory=dict)
    private_umos: Set[str] = field(default_factory=set)
    private_session_ids: Set[str] = field(default_factory=set)
    private_only_session_ids: Set[str] = field(default_factory=set)
    webchat_cids: Set[str] = field(default_factory=set)
    private_chats: List[DiscoveredPrivateChat] = field(default_factory=list)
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
) -> Tuple[AstrBotAdapterConfig, List[str], int, List[str]]:
    """Normalize either ``DeadmanConfig`` or ``AstrBotAdapterConfig``."""
    if isinstance(cfg, DeadmanConfig):
        extra_owners = list(cfg.archive.astrbot.extra_owner_ids) + list(
            cfg.activity.astrbot_owner_ids
        )
        return (
            cfg.archive.astrbot,
            extra_owners,
            cfg.archive.max_single_file_mib,
            list(cfg.archive.custom_denylist),
        )
    return cfg, list(cfg.extra_owner_ids), 1800, []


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


def _merge_platform_enabled(
    target: Dict[str, bool],
    incoming: Mapping[str, bool],
) -> None:
    """Merge platform enabled states across configs (True wins if enabled in any profile)."""
    for pid, enabled in incoming.items():
        if pid not in target:
            target[pid] = enabled
        elif enabled:
            target[pid] = True


def discover_astrbot_context(
    cfg: Union[DeadmanConfig, AstrBotAdapterConfig],
    *,
    registry: Optional[PluginRuleRegistry] = None,
    user_rule_dirs: Sequence[Path] = (),
    include_private_chats: bool = False,
) -> AstrBotDiscoveryContext:
    """Perform comprehensive read-only discovery of an AstrBot installation."""
    ab_cfg, extra_owner_ids, max_single_mib, custom_denylist = _extract_adapter_settings(cfg)
    data_dir = Path(ab_cfg.data_dir).expanduser() if ab_cfg.data_dir else Path(".")
    app_dir = Path(ab_cfg.app_dir).expanduser() if ab_cfg.app_dir else None
    rule_registry = registry or PluginRuleRegistry.load_default(user_rule_dirs=user_rule_dirs)

    warnings: List[str] = []
    structured_warnings: List[Dict[str, Any]] = []

    def _add_warning(
        message: str,
        code: str,
        params: Optional[Dict[str, Any]] = None,
    ) -> None:
        warnings.append(message)
        structured_warnings.append({"code": code, "params": dict(params or {})})

    owner_ids: Set[str] = set()
    platform_types: Dict[str, str] = {}
    platform_enabled_map: Dict[str, bool] = {}
    private_umos: Set[str] = set()
    raw_private_dm_session_ids: Set[str] = set()
    webchat_cids: Set[str] = set()
    group_senders_by_group: Dict[Tuple[str, str], Set[str]] = {}
    group_pmh_user_ids: Dict[Tuple[str, str], Set[Tuple[str, str]]] = {}

    if not data_dir.is_dir():
        _add_warning(
            f"AstrBot data_dir does not exist: {data_dir}",
            "data_dir_missing",
            {"path": str(data_dir)},
        )
        summary = DiscoverySummary(
            adapter_id="astrbot",
            source_dir=str(data_dir),
            detected_version="unknown",
            owner_count=0,
            plugins=[],
            groups=[],
            estimated_size_bytes=0,
            warnings=warnings,
            raw_metadata={
                "version_source": "unknown",
                "exists": False,
                "structured_warnings": structured_warnings,
            },
            private_chat_count=0,
            private_chats=[],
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
        _add_warning(
            "AstrBot version could not be detected automatically (set "
            "archive.astrbot.astrbot_version_override or app_dir so RESTORE-GUIDE.md "
            "can pin the exact X.Y Docker tag).",
            "version_unknown",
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
    _merge_platform_enabled(platform_enabled_map, extract_platform_enabled_map(cmd_config_data))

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
                _merge_platform_enabled(
                    platform_enabled_map, extract_platform_enabled_map(ab_data)
                )
            else:
                plugin_config_candidates.append(cfg_file)

    if not owner_ids:
        _add_warning(
            "No owner IDs discovered in admins_id (only placeholder 'astrbot' found). "
            "Configure archive.astrbot.extra_owner_ids if you want owner-specific scrubbing.",
            "no_owner_ids",
        )

    # 3. Inspect data_v4.db read-only for groups, private chats, WebChat CIDs, and counts.
    main_db_path = data_dir / "data_v4.db"
    group_records: Dict[Tuple[str, str], Dict[str, Any]] = {}
    private_records: Dict[str, Dict[str, Any]] = {}
    webchat_cid_to_umo: Dict[str, str] = {}
    platform_session_group_names: Dict[Tuple[str, str], str] = {}

    def _register_group(
        platform_id: str,
        group_id: str,
        *,
        display_name: str = "",
        display_name_prio: int = 0,
        pmh_delta: int = 0,
        conv_event_delta: int = 0,
        observed_umo: str = "",
    ) -> None:
        key = (platform_id, group_id)
        entry = group_records.setdefault(
            key,
            {
                "display_name": "",
                "display_name_prio": 0,
                "pmh_count": 0,
                "conv_event_count": 0,
                "umo_counts": {},
            },
        )
        clean_name = display_name.strip()
        if clean_name and (
            not entry["display_name"] or display_name_prio > entry["display_name_prio"]
        ):
            entry["display_name"] = clean_name
            entry["display_name_prio"] = display_name_prio
        if pmh_delta > 0:
            entry["pmh_count"] += pmh_delta
        if conv_event_delta > 0:
            entry["conv_event_count"] += conv_event_delta
        clean_umo = observed_umo.strip()
        if clean_umo:
            umo_counts: Dict[str, int] = entry["umo_counts"]
            delta = (pmh_delta if pmh_delta > 0 else 0) + (
                conv_event_delta if conv_event_delta > 0 else 0
            )
            umo_counts[clean_umo] = umo_counts.get(clean_umo, 0) + delta

    def _register_private_chat(
        parsed: ParsedUmo,
        *,
        display_name: str = "",
        display_name_prio: int = 0,
        pmh_delta: int = 0,
        conv_event_delta: int = 0,
        conv_delta: int = 0,
    ) -> None:
        canon = parsed.canonical
        private_umos.add(canon)
        cid: Optional[str] = None
        if parsed.is_webchat:
            cid = extract_webchat_cid(parsed)
            if cid:
                webchat_cids.add(cid)
                webchat_cid_to_umo.setdefault(cid, canon)
            else:
                webchat_cids.add(parsed.session_id)
                webchat_cid_to_umo.setdefault(parsed.session_id, canon)
        else:
            raw_private_dm_session_ids.add(parsed.session_id)

        entry = private_records.setdefault(
            canon,
            {
                "parsed": parsed,
                "display_name": "",
                "display_name_prio": 0,
                "pmh_count": 0,
                "conv_event_count": 0,
                "conversation_count": 0,
            },
        )
        clean_name = display_name.strip()
        # Ignore raw session IDs / CIDs / generic placeholder titles when choosing readable names.
        if (
            clean_name
            and clean_name != parsed.session_id
            and clean_name != canon
            and (cid is None or clean_name != cid)
            and (display_name_prio > 2 or clean_name.lower() not in _GENERIC_CONV_TITLES)
        ):
            if not entry["display_name"] or display_name_prio > entry["display_name_prio"]:
                entry["display_name"] = clean_name
                entry["display_name_prio"] = display_name_prio
        if pmh_delta > 0:
            entry["pmh_count"] += pmh_delta
        if conv_event_delta > 0:
            entry["conv_event_count"] += conv_event_delta
        if conv_delta > 0:
            entry["conversation_count"] += conv_delta

    def _record_umo(
        raw_umo: str,
        *,
        display_name: str = "",
        display_name_prio: int = 0,
        conv_delta: int = 0,
        conv_event_delta: int = 0,
    ) -> None:
        raw_clean = str(raw_umo or "").strip()
        if not raw_clean:
            return
        parsed = parse_umo(raw_clean)
        if parsed is None:
            if raw_clean.startswith("webchat!"):
                synth = ParsedUmo("webchat", MESSAGE_TYPE_FRIEND, raw_clean)
                private_umos.add(raw_clean)
                _register_private_chat(
                    synth,
                    display_name=display_name,
                    display_name_prio=display_name_prio,
                    conv_delta=conv_delta,
                    conv_event_delta=conv_event_delta,
                )
            return

        if is_private_umo(parsed, platform_types=platform_types):
            _register_private_chat(
                parsed,
                display_name=display_name,
                display_name_prio=display_name_prio,
                conv_delta=conv_delta,
                conv_event_delta=conv_event_delta,
            )
            return

        group_id = extract_group_id(parsed, owner_ids, platform_types=platform_types)
        if group_id is None:
            # DingTalk unique_session owner-only or private fallback.
            private_umos.add(parsed.canonical)
            raw_private_dm_session_ids.add(parsed.session_id)
            return
        sanitized_umo = (
            rewrite_group_umo(parsed, group_id, preserve_topic_suffix=True)
            or f"{parsed.platform_id}:{MESSAGE_TYPE_GROUP}:{group_id}"
        )
        _register_group(
            parsed.platform_id,
            group_id,
            display_name=display_name,
            display_name_prio=display_name_prio,
            conv_event_delta=conv_event_delta,
            observed_umo=sanitized_umo,
        )
        emb_sender = extract_sender_id_from_umo(
            parsed, owner_ids, platform_types=platform_types
        )
        if emb_sender and emb_sender not in owner_ids:
            group_senders_by_group.setdefault((parsed.platform_id, group_id), set()).add(
                emb_sender
            )

    def _resolve_webchat_umo(sid: str, creator: str = "") -> ParsedUmo:
        """Resolve a bare WebChat CID or ``webchat!...`` string into its canonical ParsedUmo."""
        if sid in webchat_cid_to_umo:
            existing = parse_umo(webchat_cid_to_umo[sid])
            if existing is not None:
                return existing
        if sid.startswith("webchat!"):
            cid_inner = extract_webchat_cid(sid)
            if cid_inner and cid_inner in webchat_cid_to_umo:
                existing = parse_umo(webchat_cid_to_umo[cid_inner])
                if existing is not None:
                    return existing
            return ParsedUmo("webchat", MESSAGE_TYPE_FRIEND, sid)
        if creator:
            return ParsedUmo("webchat", MESSAGE_TYPE_FRIEND, f"webchat!{creator}!{sid}")
        return ParsedUmo("webchat", MESSAGE_TYPE_FRIEND, sid)

    has_main_db = main_db_path.is_file() and _is_within_root(main_db_path, data_dir)
    if has_main_db:
        try:
            with closing(_open_sqlite_readonly(main_db_path)) as conn:
                tables = _existing_tables(conn)

                # 3a. umo_aliases first so full canonical UMOs (including webchat!user!cid)
                #     populate before bare-CID tables. Priority: user_alias (5/3) > auto_name (3/2).
                if "umo_aliases" in tables:
                    ua_cols = _table_columns(conn, "umo_aliases")
                    if "umo" in ua_cols:
                        sel_auto = "auto_name" if "auto_name" in ua_cols else "NULL AS auto_name"
                        sel_user = "user_alias" if "user_alias" in ua_cols else "NULL AS user_alias"
                        for row in conn.execute(
                            f"SELECT umo, {sel_auto}, {sel_user} FROM umo_aliases "
                            "WHERE umo IS NOT NULL"
                        ).fetchall():
                            raw_u = str(row["umo"]).strip()
                            u_alias = str(row["user_alias"] or "").strip()
                            a_name = str(row["auto_name"] or "").strip()
                            if u_alias:
                                _record_umo(raw_u, display_name=u_alias, display_name_prio=5)
                            elif a_name:
                                _record_umo(raw_u, display_name=a_name, display_name_prio=3)
                            else:
                                _record_umo(raw_u)

                # 3b. umo_senders (group members + readable private sender_name prio 4)
                if "umo_senders" in tables:
                    us_cols = _table_columns(conn, "umo_senders")
                    if {"umo", "sender_id"}.issubset(us_cols):
                        sel_sname = (
                            "sender_name" if "sender_name" in us_cols else "NULL AS sender_name"
                        )
                        for row in conn.execute(
                            f"SELECT umo, sender_id, {sel_sname} FROM umo_senders "
                            "WHERE umo IS NOT NULL AND sender_id IS NOT NULL"
                        ).fetchall():
                            raw_u = str(row["umo"]).strip()
                            sid = str(row["sender_id"]).strip()
                            sname = str(row["sender_name"] or "").strip()
                            if not raw_u or not sid:
                                continue
                            parsed_u = parse_umo(raw_u)
                            if parsed_u is None:
                                continue
                            if is_private_umo(parsed_u, platform_types=platform_types):
                                _record_umo(raw_u, display_name=sname, display_name_prio=4)
                                continue
                            gid_u = extract_group_id(
                                parsed_u, owner_ids, platform_types=platform_types
                            )
                            if gid_u and sid not in owner_ids:
                                sanitized_u = (
                                    rewrite_group_umo(
                                        parsed_u, gid_u, preserve_topic_suffix=True
                                    )
                                    or f"{parsed_u.platform_id}:{MESSAGE_TYPE_GROUP}:{gid_u}"
                                )
                                _register_group(
                                    parsed_u.platform_id,
                                    gid_u,
                                    observed_umo=sanitized_u,
                                )
                                group_senders_by_group.setdefault(
                                    (parsed_u.platform_id, gid_u), set()
                                ).add(sid)

                # 3c. conversations_v3 + conversation_events (accurate non-PMH counts + titles)
                if "conversations_v3" in tables:
                    c3_cols = _table_columns(conn, "conversations_v3")
                    if "umo" in c3_cols:
                        has_title = "title" in c3_cols
                        ce_cols = (
                            _table_columns(conn, "conversation_events")
                            if "conversation_events" in tables
                            else set()
                        )
                        join_col = (
                            "conversation_ref"
                            if "conversation_ref" in ce_cols and "id" in c3_cols
                            else (
                                "conversation_id"
                                if "conversation_id" in ce_cols and "conversation_id" in c3_cols
                                else None
                            )
                        )
                        c_key_col = "id" if join_col == "conversation_ref" else "conversation_id"

                        if join_col and c_key_col in c3_cols:
                            ev_expr = (
                                "COALESCE(SUM(CASE WHEN e.type = 'message.appended' "
                                "THEN 1 ELSE 0 END), 0)"
                                if "type" in ce_cols
                                else f"COUNT(e.{join_col})"
                            )
                            title_expr = (
                                "MAX(CASE WHEN c.title IS NOT NULL AND TRIM(c.title) != '' "
                                "THEN c.title END) AS sample_title"
                                if has_title
                                else "NULL AS sample_title"
                            )
                            sql_c3 = (
                                f"SELECT c.umo, COUNT(DISTINCT c.{c_key_col}) AS conv_cnt, "
                                f"{ev_expr} AS msg_ev_cnt, {title_expr} "
                                "FROM conversations_v3 c "
                                f"LEFT JOIN conversation_events e "
                                f"  ON e.{join_col} = c.{c_key_col} "
                                "WHERE c.umo IS NOT NULL "
                                "GROUP BY c.umo"
                            )
                            for row in conn.execute(sql_c3).fetchall():
                                raw_u = str(row["umo"]).strip()
                                conv_cnt = int(row["conv_cnt"] or 0)
                                msg_ev_cnt = int(row["msg_ev_cnt"] or 0)
                                title = str(row["sample_title"] or "").strip()
                                parsed_c3 = parse_umo(raw_u)
                                if parsed_c3 is not None and is_private_umo(
                                    parsed_c3, platform_types=platform_types
                                ):
                                    _record_umo(
                                        raw_u,
                                        display_name=title,
                                        display_name_prio=2,
                                        conv_delta=conv_cnt,
                                        conv_event_delta=msg_ev_cnt,
                                    )
                                else:
                                    _record_umo(
                                        raw_u,
                                        conv_event_delta=msg_ev_cnt,
                                    )
                        else:
                            sel_title = "title" if has_title else "NULL AS title"
                            for row in conn.execute(
                                f"SELECT umo, {sel_title} FROM conversations_v3 "
                                "WHERE umo IS NOT NULL"
                            ).fetchall():
                                raw_u = str(row["umo"]).strip()
                                title = str(row["title"] or "").strip()
                                parsed_c3 = parse_umo(raw_u)
                                if parsed_c3 is not None and is_private_umo(
                                    parsed_c3, platform_types=platform_types
                                ):
                                    _record_umo(
                                        raw_u,
                                        display_name=title,
                                        display_name_prio=2,
                                        conv_delta=1,
                                    )
                                else:
                                    _record_umo(raw_u)

                # 3d. Legacy conversations (AstrBot 4.28 V2)
                if "conversations" in tables:
                    c2_cols = _table_columns(conn, "conversations")
                    if {"platform_id", "user_id"}.issubset(c2_cols):
                        sel_title = "title" if "title" in c2_cols else "NULL AS title"
                        for row in conn.execute(
                            f"SELECT platform_id, user_id, {sel_title} FROM conversations "
                            "WHERE user_id IS NOT NULL"
                        ).fetchall():
                            pid = str(row["platform_id"] or "").strip()
                            raw_uid = str(row["user_id"]).strip()
                            title = str(row["title"] or "").strip()
                            if not raw_uid:
                                continue
                            parsed_c2 = parse_umo(raw_uid)
                            if parsed_c2 is not None:
                                if is_private_umo(parsed_c2, platform_types=platform_types):
                                    _record_umo(
                                        raw_uid,
                                        display_name=title,
                                        display_name_prio=2,
                                        conv_delta=1,
                                    )
                                else:
                                    _record_umo(raw_uid)
                                continue
                            ptype = normalize_platform_type(platform_types.get(pid) or pid)
                            if ptype == "webchat" or raw_uid.startswith("webchat!"):
                                wc_umo = _resolve_webchat_umo(raw_uid)
                                _register_private_chat(
                                    wc_umo,
                                    display_name=title,
                                    display_name_prio=2,
                                    conv_delta=1,
                                )
                            elif ptype in PRIVATE_ONLY_PLATFORMS or raw_uid in owner_ids:
                                synth = ParsedUmo(pid or ptype, MESSAGE_TYPE_FRIEND, raw_uid)
                                _register_private_chat(
                                    synth,
                                    display_name=title,
                                    display_name_prio=2,
                                    conv_delta=1,
                                )

                # 3e. preferences (scope='umo' or 'umop')
                if "preferences" in tables:
                    p_cols = _table_columns(conn, "preferences")
                    if {"scope", "scope_id"}.issubset(p_cols):
                        for row in conn.execute(
                            "SELECT scope_id FROM preferences WHERE scope IN ('umo', 'umop')"
                        ).fetchall():
                            if row[0]:
                                _record_umo(str(row[0]))

                # 3f. platform_sessions (merge WebChat/DM display names + group display names)
                if "platform_sessions" in tables:
                    ps_cols = _table_columns(conn, "platform_sessions")
                    if {"platform_id", "session_id"}.issubset(ps_cols):
                        sel_is_group = (
                            "is_group" if "is_group" in ps_cols else "0 AS is_group"
                        )
                        sel_disp = (
                            "display_name" if "display_name" in ps_cols else "NULL AS display_name"
                        )
                        sel_creator = (
                            "creator" if "creator" in ps_cols else "NULL AS creator"
                        )
                        for row in conn.execute(
                            f"SELECT platform_id, session_id, {sel_is_group}, "
                            f"{sel_disp}, {sel_creator} FROM platform_sessions"
                        ).fetchall():
                            pid = str(row["platform_id"] or "").strip()
                            sid = str(row["session_id"] or "").strip()
                            is_grp = int(row["is_group"] or 0)
                            disp = str(row["display_name"] or "").strip()
                            creator = str(row["creator"] or "").strip()
                            if not sid:
                                continue
                            ptype = normalize_platform_type(platform_types.get(pid) or pid)
                            if ptype == "webchat" or sid.startswith("webchat!"):
                                webchat_cids.add(sid)
                                wc_umo = _resolve_webchat_umo(sid, creator=creator)
                                _register_private_chat(
                                    wc_umo,
                                    display_name=disp,
                                    display_name_prio=1,
                                )
                            elif is_grp == 0 or ptype in PRIVATE_ONLY_PLATFORMS:
                                raw_private_dm_session_ids.add(sid)
                                parsed_ps = parse_umo(sid)
                                if parsed_ps is not None and is_private_umo(
                                    parsed_ps, platform_types=platform_types
                                ):
                                    _register_private_chat(
                                        parsed_ps,
                                        display_name=disp,
                                        display_name_prio=1,
                                    )
                                elif pid:
                                    synth = ParsedUmo(pid, MESSAGE_TYPE_FRIEND, sid)
                                    _register_private_chat(
                                        synth,
                                        display_name=disp,
                                        display_name_prio=1,
                                    )
                            elif is_grp == 1 and pid and disp:
                                ref = parse_or_synthesize_group_ref(
                                    pid, sid, platform_types, owner_ids=owner_ids
                                )
                                if ref is not None:
                                    platform_session_group_names.setdefault(ref, disp)

                # 3g. webchat_threads
                if "webchat_threads" in tables:
                    wt_cols = _table_columns(conn, "webchat_threads")
                    sel_tid = "thread_id" if "thread_id" in wt_cols else "NULL AS thread_id"
                    sel_parent = (
                        "parent_session_id"
                        if "parent_session_id" in wt_cols
                        else "NULL AS parent_session_id"
                    )
                    sel_creator = "creator" if "creator" in wt_cols else "NULL AS creator"
                    for row in conn.execute(
                        f"SELECT {sel_tid}, {sel_parent}, {sel_creator} FROM webchat_threads"
                    ).fetchall():
                        tid = str(row["thread_id"] or "").strip()
                        parent_sid = str(row["parent_session_id"] or "").strip()
                        creator = str(row["creator"] or "").strip()
                        if tid:
                            webchat_cids.add(tid)
                        if parent_sid:
                            webchat_cids.add(parent_sid)
                            wc_umo = _resolve_webchat_umo(parent_sid, creator=creator)
                            _register_private_chat(wc_umo)

                # 3h. platform_message_history (deduplicates legacy bare + AstrBot 4.30+ UMO rows!)
                if "platform_message_history" in tables:
                    pmh_cols = _table_columns(conn, "platform_message_history")
                    if {"platform_id", "user_id"}.issubset(pmh_cols):
                        has_sender = "sender_id" in pmh_cols
                        has_sname = "sender_name" in pmh_cols
                        sname_expr = (
                            "MAX(CASE WHEN sender_name IS NOT NULL AND TRIM(sender_name) != '' "
                            "THEN sender_name END) AS sample_sname"
                            if has_sname
                            else "NULL AS sample_sname"
                        )
                        sql = (
                            "SELECT platform_id, user_id, COUNT(*) AS cnt, "
                            "SUM(CASE WHEN sender_id IS NOT NULL AND sender_id != user_id "
                            "    THEN 1 ELSE 0 END) AS non_self_cnt, "
                            f"{sname_expr} "
                            "FROM platform_message_history "
                            "GROUP BY platform_id, user_id"
                            if has_sender
                            else "SELECT platform_id, user_id, COUNT(*) AS cnt, "
                            f"0 AS non_self_cnt, {sname_expr} "
                            "FROM platform_message_history GROUP BY platform_id, user_id"
                        )
                        for row in conn.execute(sql).fetchall():
                            pid = str(row["platform_id"] or "").strip()
                            uid = str(row["user_id"] or "").strip()
                            cnt = int(row["cnt"] or 0)
                            non_self = int(row["non_self_cnt"] or 0)
                            sample_sname = str(row["sample_sname"] or "").strip()
                            if not pid or not uid:
                                continue

                            # Parse full UMO rows first (AstrBot 4.30+ writes full UMO in user_id).
                            parsed_uid = parse_umo(uid)
                            if parsed_uid is not None:
                                if is_private_umo(parsed_uid, platform_types=platform_types):
                                    _register_private_chat(
                                        parsed_uid,
                                        display_name=sample_sname,
                                        display_name_prio=3,
                                        pmh_delta=cnt,
                                    )
                                    continue
                                ref = parse_or_synthesize_group_ref(
                                    pid, uid, platform_types, owner_ids=owner_ids
                                )
                                if ref is None:
                                    private_umos.add(parsed_uid.canonical)
                                    raw_private_dm_session_ids.add(parsed_uid.session_id)
                                    continue
                                canon_pid, canonical_gid = ref
                                sanitized_pmh_umo = (
                                    rewrite_group_umo(
                                        parsed_uid, canonical_gid, preserve_topic_suffix=True
                                    )
                                    or f"{canon_pid}:{MESSAGE_TYPE_GROUP}:{canonical_gid}"
                                )
                                _register_group(
                                    canon_pid,
                                    canonical_gid,
                                    pmh_delta=cnt,
                                    observed_umo=sanitized_pmh_umo,
                                )
                                group_pmh_user_ids.setdefault(
                                    (canon_pid, canonical_gid), set()
                                ).add((pid, uid))
                                continue

                            ptype = normalize_platform_type(platform_types.get(pid) or pid)
                            if (
                                ptype == "webchat"
                                or uid.startswith("webchat!")
                                or uid in webchat_cids
                            ):
                                webchat_cids.add(uid)
                                wc_umo = _resolve_webchat_umo(uid)
                                _register_private_chat(wc_umo, pmh_delta=cnt)
                                continue
                            if ptype in PRIVATE_ONLY_PLATFORMS:
                                synth = ParsedUmo(pid, MESSAGE_TYPE_FRIEND, uid)
                                _register_private_chat(
                                    synth,
                                    display_name=sample_sname,
                                    display_name_prio=3,
                                    pmh_delta=cnt,
                                )
                                continue
                            if uid in owner_ids:
                                synth = ParsedUmo(pid, MESSAGE_TYPE_FRIEND, uid)
                                _register_private_chat(
                                    synth,
                                    display_name=sample_sname,
                                    display_name_prio=3,
                                    pmh_delta=cnt,
                                )
                                continue

                            ref = parse_or_synthesize_group_ref(
                                pid, uid, platform_types, owner_ids=owner_ids
                            )
                            if ref is None:
                                raw_private_dm_session_ids.add(uid)
                                continue
                            canon_pid, canonical_gid = ref

                            bare_sanitized_umo = (
                                rewrite_group_umo(
                                    ParsedUmo(canon_pid, MESSAGE_TYPE_GROUP, uid),
                                    canonical_gid,
                                    preserve_topic_suffix=True,
                                )
                                or f"{canon_pid}:{MESSAGE_TYPE_GROUP}:{canonical_gid}"
                            )
                            if (canon_pid, canonical_gid) in group_records:
                                _register_group(
                                    canon_pid,
                                    canonical_gid,
                                    pmh_delta=cnt,
                                    observed_umo=bare_sanitized_umo,
                                )
                                group_pmh_user_ids.setdefault(
                                    (canon_pid, canonical_gid), set()
                                ).add((pid, uid))
                            elif uid not in raw_private_dm_session_ids and (
                                non_self > 0 or "#" in uid or uid.startswith("room%")
                            ):
                                _register_group(
                                    canon_pid,
                                    canonical_gid,
                                    pmh_delta=cnt,
                                    observed_umo=bare_sanitized_umo,
                                )
                                group_pmh_user_ids.setdefault(
                                    (canon_pid, canonical_gid), set()
                                ).add((pid, uid))
                            elif uid in raw_private_dm_session_ids or (
                                has_sender and non_self == 0
                            ):
                                synth = ParsedUmo(pid, MESSAGE_TYPE_FRIEND, uid)
                                _register_private_chat(
                                    synth,
                                    display_name=sample_sname,
                                    display_name_prio=3,
                                    pmh_delta=cnt,
                                )

                        # Collect regular group members for whitelisted groups across both
                        # legacy bare rows and AstrBot 4.30+ full-UMO rows.
                        if has_sender and group_pmh_user_ids:
                            wl_pmh_uids: Set[str] = set()
                            uid_to_group_keys: Dict[Tuple[str, str], Tuple[str, str]] = {}
                            for (g_pid, g_id), raw_pairs in group_pmh_user_ids.items():
                                disp_name = str(
                                    group_records.get((g_pid, g_id), {}).get("display_name")
                                    or platform_session_group_names.get((g_pid, g_id))
                                    or ""
                                )
                                if is_group_whitelisted(
                                    g_id,
                                    ab_cfg.whitelist_groups,
                                    platform_id=g_pid,
                                    display_name=disp_name,
                                ):
                                    for row_pid, r_uid in raw_pairs:
                                        wl_pmh_uids.add(r_uid)
                                        uid_to_group_keys[(row_pid, r_uid)] = (g_pid, g_id)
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
            _add_warning(
                f"Failed to inspect data_v4.db read-only: {exc}",
                "main_db_read_failed",
                {"error": str(exc)},
            )

    # Apply platform_sessions.display_name fallback (priority 1) to discovered groups.
    for gkey, ps_name in platform_session_group_names.items():
        if gkey in group_records:
            _register_group(gkey[0], gkey[1], display_name=ps_name, display_name_prio=1)

    # Build final DiscoveredGroup list with whitelist, platform_enabled, and is_inactive flags.
    discovered_groups: List[DiscoveredGroup] = []
    whitelisted_group_ids: Set[str] = set()
    whitelisted_group_member_ids: Set[str] = set()
    all_group_ids: Set[str] = set()
    for (pid, gid), info in group_records.items():
        all_group_ids.add(gid)
        disp = str(info["display_name"] or "")
        msg_count = max(int(info["pmh_count"]), int(info["conv_event_count"]))
        p_enabled = platform_enabled_map.get(pid, True)
        wl = is_group_whitelisted(
            gid,
            ab_cfg.whitelist_groups,
            platform_id=pid,
            display_name=disp,
        )
        is_inactive = (not p_enabled) or (msg_count == 0 and not disp and not wl)
        if wl:
            whitelisted_group_ids.add(gid)
            whitelisted_group_member_ids.update(group_senders_by_group.get((pid, gid), ()))
        default_umo = f"{pid}:{MESSAGE_TYPE_GROUP}:{gid}"
        umo_counts: Dict[str, int] = info["umo_counts"]
        if umo_counts:
            # Prefer highest observed activity; break ties by plain non-topic UMO, then lex order.
            resolved_umo = min(
                umo_counts.items(),
                key=lambda kv: (-kv[1], "#" in kv[0], kv[0]),
            )[0]
        else:
            resolved_umo = default_umo
        discovered_groups.append(
            DiscoveredGroup(
                platform_id=pid,
                group_id=gid,
                display_name=disp,
                message_count=msg_count,
                whitelisted=wl,
                platform_enabled=p_enabled,
                is_inactive=is_inactive,
                umo=resolved_umo,
                platform_type=platform_types.get(pid, ""),
            )
        )
    discovered_groups.sort(
        key=lambda g: (g.is_inactive, -g.message_count, g.platform_id, g.group_id)
    )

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

    # Build final DiscoveredPrivateChat list (stored in context; surfaced in summary only when
    # include_private_chats=True so default DiscoverySummary leaks zero raw owner/DM IDs!).
    discovered_private_chats: List[DiscoveredPrivateChat] = []
    for canon_umo, info in private_records.items():
        parsed_p: ParsedUmo = info["parsed"]
        pid = parsed_p.platform_id
        sid = parsed_p.session_id
        ptype = normalize_platform_type(platform_types.get(pid) or pid)
        sender = extract_sender_id_from_umo(parsed_p, owner_ids, platform_types=platform_types)
        is_owner = bool(sid in owner_ids or (sender and sender in owner_ids))
        msg_count = max(int(info["pmh_count"]), int(info["conv_event_count"]))
        wl_priv = is_private_whitelisted(
            parsed_p,
            ab_cfg.private_whitelist,
            platform_id=pid,
            platform_types=platform_types,
        )
        discovered_private_chats.append(
            DiscoveredPrivateChat(
                umo=canon_umo,
                platform_id=pid,
                platform_type=ptype,
                session_id=sid,
                masked_id=mask_private_id(sid),
                display_name=str(info["display_name"] or ""),
                message_count=msg_count,
                conversation_count=int(info["conversation_count"]),
                is_owner=is_owner,
                is_webchat=parsed_p.is_webchat,
                whitelisted=wl_priv,
            )
        )
    discovered_private_chats.sort(
        key=lambda c: (
            not c.is_owner,
            c.is_webchat,
            -c.message_count,
            -c.conversation_count,
            c.platform_id,
            c.umo,
        )
    )

    # 4. Discover installed plugins/, plugin_data/, and config/*_config.json.
    plugins_dir = data_dir / "plugins"
    plugin_data_dir = data_dir / "plugin_data"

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
        for existing_id, bucket in plugin_buckets.items():
            if norm in bucket["aliases"]:
                return existing_id, bucket["rule"]
            existing_norm = normalize_plugin_key(existing_id)
            if existing_norm.endswith(f"_{norm}") or norm.endswith(f"_{existing_norm}"):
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
                "has_code": False,
                "has_config": False,
                "has_data": False,
                "data_size_bytes": 0,
                "rule_selected_bytes": 0,
                "data_summary": None,
                "rule": rule,
                "aliases": aliases,
            }
            plugin_buckets[canon_id] = bucket
        else:
            bucket["aliases"].add(normalize_plugin_key(raw_name))
        return canon_id, bucket

    def _on_data_symlink_skip(name: str, kind: str) -> None:
        _add_warning(
            f"Skipped external symlink {kind}: {name}",
            "symlink_skipped",
            {"name": name, "kind": kind},
        )

    sensitive_path_ids: Set[str] = {
        sid
        for sid in (
            set(owner_ids)
            | set(raw_private_dm_session_ids)
            | {c.session_id for c in discovered_private_chats if c.session_id}
            | set(webchat_cids)
        )
        - all_group_ids
        if sid and sid.lower() != "astrbot"
    }

    # 4a. Scan data/plugins/
    if plugins_dir.is_dir() and _is_within_root(plugins_dir, data_dir):
        for entry in sorted(plugins_dir.iterdir(), key=lambda p: p.name):
            if entry.name.startswith(".") or entry.name in _IGNORED_SCAN_DIRS:
                continue
            if not entry.is_dir():
                continue
            if not _is_within_root(entry, data_dir):
                _add_warning(
                    f"Skipped plugin symlink outside data_dir: {entry.name}",
                    "symlink_skipped",
                    {"name": entry.name, "kind": "plugin"},
                )
                continue
            canon_id, bucket = _ensure_bucket(entry.name)
            bucket["has_code"] = True
            plugin_code_dirs[canon_id] = entry

    # 4b. Scan data/plugin_data/ (single walk builds data_size_bytes + sanitized data_summary)
    if plugin_data_dir.is_dir() and _is_within_root(plugin_data_dir, data_dir):
        for entry in sorted(plugin_data_dir.iterdir(), key=lambda p: p.name):
            if entry.name.startswith(".") or entry.name in _IGNORED_SCAN_DIRS:
                continue
            if not entry.is_dir():
                continue
            if not _is_within_root(entry, data_dir):
                _add_warning(
                    f"Skipped plugin_data symlink outside data_dir: {entry.name}",
                    "symlink_skipped",
                    {"name": entry.name, "kind": "plugin_data"},
                )
                continue
            canon_id, bucket = _ensure_bucket(entry.name)
            bucket["has_data"] = True
            dir_bytes, dir_summary, dir_rule_bytes = _scan_plugin_data_dir_safe(
                entry,
                data_dir,
                sensitive_ids=sensitive_path_ids,
                custom_denylist=custom_denylist,
                on_symlink_skip=_on_data_symlink_skip,
                rule=bucket["rule"],
                private_chat_policy=ab_cfg.private_chat_policy,
            )
            bucket["data_size_bytes"] += dir_bytes
            bucket["rule_selected_bytes"] += dir_rule_bytes
            prev_summary = bucket["data_summary"]
            if prev_summary is None:
                bucket["data_summary"] = dir_summary
            else:
                merged_top = sorted(
                    list(prev_summary["top_files"]) + list(dir_summary["top_files"]),
                    key=lambda item: (-int(item["size_bytes"]), str(item["name"])),
                )[:_DATA_SUMMARY_TOP_FILES]
                total_files = int(prev_summary["file_count"]) + int(dir_summary["file_count"])
                bucket["data_summary"] = {
                    "file_count": total_files,
                    "db_count": int(prev_summary["db_count"]) + int(dir_summary["db_count"]),
                    "json_count": int(prev_summary["json_count"]) + int(dir_summary["json_count"]),
                    "media_count": (
                        int(prev_summary["media_count"]) + int(dir_summary["media_count"])
                    ),
                    "archive_count": (
                        int(prev_summary["archive_count"]) + int(dir_summary["archive_count"])
                    ),
                    "other_count": (
                        int(prev_summary["other_count"]) + int(dir_summary["other_count"])
                    ),
                    "total_bytes": (
                        int(prev_summary["total_bytes"]) + int(dir_summary["total_bytes"])
                    ),
                    "top_files": merged_top,
                    "truncated_count": max(0, total_files - len(merged_top)),
                }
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

        has_code = bool(bucket["has_code"])
        has_config = bool(bucket["has_config"])
        has_data = bool(bucket["has_data"])
        is_orphan = bool(has_data and not has_code and not has_config)

        meta = extract_plugin_metadata(
            canon_id,
            plugin_code_dirs.get(canon_id),
            data_dir,
            rule=rule,
        )

        discovered_plugins.append(
            DiscoveredPlugin(
                plugin_id=canon_id,
                display_name=str(meta["display_name"]),
                has_code=has_code,
                has_config=has_config,
                has_data=has_data,
                data_size_bytes=int(bucket["data_size_bytes"]),
                matched_rule=matched_rule_id,
                recommended_policy=recommended,
                effective_policy=effective,
                display_name_en=str(meta["display_name_en"]),
                description=str(meta["description"]),
                author=str(meta["author"]),
                version=str(meta["version"]),
                i18n=dict(meta["i18n"]),
                is_orphan_data=is_orphan,
                data_summary=bucket["data_summary"] if has_data else None,
            )
        )

    orphan_count = sum(1 for p in discovered_plugins if p.is_orphan_data)
    if unknown_with_data:
        listed = ", ".join(unknown_with_data[:8])
        more_count = max(0, len(unknown_with_data) - 8)
        more = f" (+{more_count} more)" if more_count > 0 else ""
        _add_warning(
            f"Unknown plugin(s) with plugin_data/ defaulted to safe 'holdback' policy: "
            f"{listed}{more}. Review plugin policies before building if you need their data.",
            "unknown_plugins_holdback",
            {
                "count": len(unknown_with_data),
                "plugins": unknown_with_data[:8],
                "more_count": more_count,
                "orphan_count": orphan_count,
            },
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
            bucket = plugin_buckets.get(pid)
            if bucket is not None and bucket["has_data"]:
                if policy == "rule" and matched_rules.get(pid) is not None:
                    estimated_size += int(bucket["rule_selected_bytes"])
                else:
                    estimated_size += int(bucket["data_size_bytes"])

    max_single_bytes = max_single_mib * 1024 * 1024
    if estimated_size > max_single_bytes:
        est_mib = round(estimated_size / (1024 * 1024), 1)
        _add_warning(
            f"Estimated source size ({est_mib:.1f} MiB) exceeds "
            f"{max_single_mib} MiB; archive output may require split volumes.",
            "size_exceeds_single_volume",
            {"estimated_mib": est_mib, "max_single_mib": max_single_mib},
        )

    kb_root = data_dir / "knowledge_base"
    kb_count = 0
    if kb_root.is_dir() and _is_within_root(kb_root, data_dir):
        kb_count = sum(
            1
            for child in kb_root.iterdir()
            if child.is_dir() and not child.name.startswith(".")
        )

    inactive_group_count = sum(1 for g in discovered_groups if g.is_inactive)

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
            "private_chat_count": len(discovered_private_chats),
            "inactive_group_count": inactive_group_count,
            "orphan_plugin_count": orphan_count,
            "structured_warnings": structured_warnings,
        },
        private_chat_count=len(discovered_private_chats),
        private_chats=list(discovered_private_chats) if include_private_chats else [],
    )

    return AstrBotDiscoveryContext(
        summary=summary,
        data_dir=data_dir,
        app_dir=app_dir,
        astrbot_version=detected_version,
        version_source=version_source,
        owner_ids=owner_ids,
        platform_types=platform_types,
        platform_enabled=platform_enabled_map,
        private_umos=private_umos,
        private_session_ids=private_session_ids,
        private_only_session_ids=private_only_session_ids,
        webchat_cids=webchat_cids,
        private_chats=discovered_private_chats,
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
    include_private_chats: bool = False,
) -> DiscoverySummary:
    """Return the safe public ``DiscoverySummary`` for an AstrBot installation.

    By default ``include_private_chats=False`` leaves ``summary.private_chats``
    empty so zero raw owner/DM identifiers appear in serialized discovery payloads.
    """
    return discover_astrbot_context(
        cfg,
        registry=registry,
        user_rule_dirs=user_rule_dirs,
        include_private_chats=include_private_chats,
    ).summary


_BOT_SELF_SENDER_IDS = frozenset({"bot", "astrbot", "system", "self"})
_BOT_SELF_CONFIG_KEYS = ("self_id", "bot_id", "uin", "qq_id")


def _extract_platform_self_ids(
    cmd_config: Optional[Mapping[str, Any]],
    platform_id: str,
) -> Set[str]:
    """Extract configured bot self IDs (if any) for ``platform_id`` from AstrBot config."""
    found: Set[str] = set()
    if not isinstance(cmd_config, Mapping):
        return found
    platforms = cmd_config.get("platform")
    if not isinstance(platforms, list):
        return found
    for entry in platforms:
        if not isinstance(entry, Mapping):
            continue
        pid = str(entry.get("id") or "").strip()
        if pid != platform_id:
            continue
        for key in _BOT_SELF_CONFIG_KEYS:
            val = entry.get(key)
            if val is None or isinstance(val, bool):
                continue
            cleaned = str(val).strip()
            if cleaned:
                found.add(cleaned)
    return found


def discover_group_recent_members(
    data_dir: Union[str, Path],
    platform_id: str,
    group_id: str,
    *,
    limit: int = 50,
    exclude_sender_ids: Collection[str] = (),
) -> List[Dict[str, str]]:
    """Query ``platform_message_history`` strictly read-only for recent non-bot group members.

    Intended ONLY for explicit on-demand invocation by local authenticated UI pickers.
    NEVER called by default ``discover_astrbot()`` so default ``DiscoverySummary`` stays
    free of third-party group member identifiers.

    Returns up to ``limit`` most-recently-seen unique members ordered newest-first, each
    as ``{"sender_id": str, "sender_name": str, "masked_id": str}``.
    """
    cap = min(int(limit), 500)
    if cap <= 0:
        return []

    raw_pid = str(platform_id or "").strip()
    raw_gid = str(group_id or "").strip()
    if not raw_gid:
        return []

    root = Path(data_dir).expanduser()
    if not root.is_dir():
        return []
    main_db_path = root / "data_v4.db"
    if not main_db_path.is_file() or not _is_within_root(main_db_path, root):
        return []

    # Best-effort read-only config inspection for platform types, owners & configured bot self IDs.
    platform_types: Dict[str, str] = {}
    owner_ids: Set[str] = set()
    self_ids: Set[str] = {
        str(item).strip() for item in exclude_sender_ids if item is not None and str(item).strip()
    }
    cmd_cfg_path = root / "cmd_config.json"
    cmd_cfg_data = (
        _read_json_file(cmd_cfg_path)
        if cmd_cfg_path.is_file() and _is_within_root(cmd_cfg_path, root)
        else None
    )
    if cmd_cfg_data is not None:
        platform_types.update(extract_platform_types_from_config(cmd_cfg_data))
        owner_ids.update(discover_owner_ids(cmd_cfg_data))

    config_dir = root / "config"
    abconf_datas: List[Dict[str, Any]] = []
    if config_dir.is_dir() and _is_within_root(config_dir, root):
        for cfg_file in sorted(config_dir.glob("abconf_*.json")):
            if not cfg_file.is_file() or not _is_within_root(cfg_file, root):
                continue
            ab_data = _read_json_file(cfg_file)
            if ab_data is not None:
                abconf_datas.append(ab_data)
                platform_types.update(extract_platform_types_from_config(ab_data))
                owner_ids.update(discover_owner_ids(ab_data))

    # Normalize target (platform_id, canonical group_id, optional Telegram #thread_id).
    parsed_target = parse_umo(raw_gid)
    target_topic = ""
    if parsed_target is not None:
        if (
            is_private_umo(parsed_target, platform_types=platform_types)
            or not parsed_target.is_group
        ):
            return []
        target_pid = parsed_target.platform_id
        if "#" in parsed_target.session_id:
            target_topic = parsed_target.session_id.split("#", 1)[1].strip()
        target_base_gid = (
            extract_group_id(parsed_target, owner_ids, platform_types=platform_types) or ""
        )
    else:
        if not raw_pid or raw_gid.startswith("webchat!"):
            return []
        if "#" in raw_gid:
            target_topic = raw_gid.split("#", 1)[1].strip()
        ref = parse_or_synthesize_group_ref(
            raw_pid, raw_gid, platform_types, owner_ids=owner_ids
        )
        if ref is None:
            return []
        target_pid, target_base_gid = ref

    if not target_pid or not target_base_gid:
        return []

    if cmd_cfg_data is not None:
        self_ids.update(_extract_platform_self_ids(cmd_cfg_data, target_pid))
    for ab_data in abconf_datas:
        self_ids.update(_extract_platform_self_ids(ab_data, target_pid))

    members: List[Dict[str, str]] = []
    member_index: Dict[str, int] = {}
    missing_name_count = 0

    try:
        with closing(_open_sqlite_readonly(main_db_path)) as conn:
            if "platform_message_history" not in _existing_tables(conn):
                return []
            pmh_cols = _table_columns(conn, "platform_message_history")
            if not {"platform_id", "user_id", "sender_id"}.issubset(pmh_cols):
                return []

            has_sname = "sender_name" in pmh_cols
            has_created_at = "created_at" in pmh_cols
            has_id = "id" in pmh_cols
            has_role = "role" in pmh_cols

            sel_sname = "sender_name" if has_sname else "NULL AS sender_name"
            sel_role = "role" if has_role else "NULL AS role"
            if has_created_at and has_id:
                order_clause = "created_at DESC, id DESC"
            elif has_created_at:
                order_clause = "created_at DESC, rowid DESC"
            elif has_id:
                order_clause = "id DESC"
            else:
                order_clause = "rowid DESC"

            sql = (
                f"SELECT user_id, sender_id, {sel_sname}, {sel_role} "
                "FROM platform_message_history "
                "WHERE platform_id = ? "
                "  AND user_id IS NOT NULL "
                "  AND INSTR(user_id, ?) > 0 "
                "  AND sender_id IS NOT NULL "
                "  AND TRIM(sender_id) != '' "
                f"ORDER BY {order_clause}"
            )
            cursor = conn.execute(sql, (target_pid, target_base_gid))
            scanned_rows = 0
            post_cap_backfill_rows = 0
            max_total_scan = 50000
            max_post_cap_backfill = 500

            for row in cursor:
                scanned_rows += 1
                if scanned_rows > max_total_scan:
                    break

                row_uid = str(row["user_id"] or "").strip()
                row_ref = parse_or_synthesize_group_ref(
                    target_pid, row_uid, platform_types, owner_ids=owner_ids
                )
                if row_ref != (target_pid, target_base_gid):
                    continue

                if target_topic:
                    parsed_row = parse_umo(row_uid)
                    row_sess = parsed_row.session_id if parsed_row is not None else row_uid
                    if "#" not in row_sess or row_sess.split("#", 1)[1].strip() != target_topic:
                        continue

                role_val = str(row["role"] or "").strip().lower()
                if role_val in ("assistant", "system", "bot"):
                    continue

                sid = str(row["sender_id"] or "").strip()
                sname = str(row["sender_name"] or "").strip()
                if not sid:
                    continue
                if sid.lower() in _BOT_SELF_SENDER_IDS or sid in self_ids:
                    continue
                if sname.lower() == "bot":
                    continue

                existing_idx = member_index.get(sid)
                if existing_idx is None:
                    if len(members) < cap:
                        member_index[sid] = len(members)
                        members.append(
                            {
                                "sender_id": sid,
                                "sender_name": sname,
                                "masked_id": mask_private_id(sid),
                            }
                        )
                        if not sname:
                            missing_name_count += 1
                        if len(members) >= cap and missing_name_count == 0:
                            break
                    else:
                        post_cap_backfill_rows += 1
                        if (
                            missing_name_count == 0
                            or post_cap_backfill_rows >= max_post_cap_backfill
                        ):
                            break
                else:
                    if sname and not members[existing_idx]["sender_name"]:
                        members[existing_idx]["sender_name"] = sname
                        missing_name_count = max(0, missing_name_count - 1)
                        if len(members) >= cap and missing_name_count == 0:
                            break
                    elif len(members) >= cap:
                        post_cap_backfill_rows += 1
                        if post_cap_backfill_rows >= max_post_cap_backfill:
                            break
    except sqlite3.Error as exc:
        logger.debug("discover_group_recent_members read-only query failed: %s", exc)
        return []

    return members


__all__ = [
    "AstrBotDiscoveryContext",
    "detect_astrbot_version",
    "discover_astrbot",
    "discover_astrbot_context",
    "discover_group_recent_members",
    "extract_plugin_metadata",
    "parse_plugin_metadata_yaml",
]
