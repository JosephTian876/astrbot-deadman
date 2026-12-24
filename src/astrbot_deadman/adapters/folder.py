"""Generic folder archive adapter for ``astrbot-deadman``.

Packages any user-specified directory into a ZIP64 archive with:
- Mandatory safety exclusions (``.git/``, ``node_modules/``, ``.env*``, keys, secrets, WAL sidecars)
- ``.gitignore``-style ``.deadmanignore`` and ``exclude_globs`` support
- Strict anti-symlink-escape enforcement (never follows or exfiltrates outside ``source_dir``)
- Transparent read-only snapshots of live SQLite (WAL) databases
- Dual PII/Secret policy: ``scan_only`` (fail-closed audit) or ``scrub_and_audit`` (redact + verify)
- Optional AEAD streaming encryption (``encryption_enabled=True``) + ``decrypt_archive.py``
- Automatic split volumes above threshold with dual-level ``SHA256SUMS.txt``
- Bilingual (``zh`` / ``en``) ``RESTORE-GUIDE.md`` and ``verify_restore()`` integrity drill
"""

from __future__ import annotations

import errno
import fnmatch
import hmac
import json
import os
import re
import shutil
import sqlite3
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple, Union

from astrbot_deadman.adapters.base import (
    DiskSpaceError,
    SecurityPathError,
    check_free_disk_space,
    compute_file_sha256,
    detect_text_encoding,
    ensure_within_root,
    is_sqlite_file,
    is_symlink_or_junction,
    parse_checksums_file,
    reassemble_split_archive,
    register_adapter,
    safe_snapshot_sqlite,
    scan_os_home_paths,
    scan_secret_patterns,
    scrub_secret_patterns,
    split_archive_if_needed,
    write_checksums_file,
)
from astrbot_deadman.core.config import DeadmanConfig
from astrbot_deadman.core.interfaces import ArchiveAdapter, ArchiveCipher, SecretStore
from astrbot_deadman.core.models import (
    AuditGateResult,
    AuditReport,
    BuildResult,
    DiscoverySummary,
    RedactionEntry,
    VerifyResult,
    format_utc_datetime,
    utc_now,
)
from astrbot_deadman.core.runtime import bundle_asset_path
from astrbot_deadman.core.secret_store import create_default_secret_store
from astrbot_deadman.crypto.aead import StreamingAeadCipher, inspect_envelope, is_encrypted_envelope

DEFAULT_EXCLUDED_DIR_NAMES: FrozenSet[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
    }
)

DEFAULT_EXCLUDED_FILE_GLOBS: Tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*id_rsa*",
    "*id_ed25519*",
    "*.dpapi",
    "*.sec",
    ".master_key",
    "local_state.json",
    "*-wal",
    "*-shm",
    "*-journal",
    ".DS_Store",
    "Thumbs.db",
)

_DEFAULT_EXCLUDED_DIR_LOWER: FrozenSet[str] = frozenset(
    d.lower() for d in DEFAULT_EXCLUDED_DIR_NAMES
)
_DEFAULT_EXCLUDED_FILE_GLOBS_LOWER: Tuple[str, ...] = tuple(
    g.lower() for g in DEFAULT_EXCLUDED_FILE_GLOBS
)

_BINARY_SKIP_EXTENSIONS: FrozenSet[str] = frozenset(
    {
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
        ".xz",
        ".zip",
    }
)

_PART_SUFFIX_RE = re.compile(r"\.part(\d+)$", re.IGNORECASE)
_MAX_GATE_SAMPLES = 20
_ZIP_COPY_CHUNK = 1024 * 1024  # 1 MiB
_RAW_BINARY_SCAN_LIMIT_BYTES = 32 * 1024 * 1024  # 32 MiB cap per raw binary side-scan


# ---------------------------------------------------------------------------
# .gitignore-style ignore rule matcher & default safety exclude checker
# ---------------------------------------------------------------------------


def is_default_safety_excluded(rel_posix: str, is_dir: bool = False) -> bool:
    """Return True if ``rel_posix`` matches any mandatory safety exclusion."""
    clean = rel_posix.strip("/")
    if not clean:
        return False
    parts = [p for p in clean.split("/") if p]
    if not parts:
        return False

    # Any path component matching a safety-excluded directory excludes the dir & its contents.
    dir_parts = parts if is_dir else parts[:-1]
    for seg in dir_parts:
        if seg.lower() in _DEFAULT_EXCLUDED_DIR_LOWER:
            return True

    if is_dir:
        return False

    filename_lower = parts[-1].lower()
    if filename_lower in _DEFAULT_EXCLUDED_DIR_LOWER:
        return True
    for glob_pat in _DEFAULT_EXCLUDED_FILE_GLOBS_LOWER:
        if fnmatch.fnmatchcase(filename_lower, glob_pat):
            return True
    return False


def _glob_to_regex(pattern: str) -> str:
    """Convert a POSIX glob pattern supporting ``**``, ``*``, ``?``, and ``[...]`` to regex."""
    i = 0
    n = len(pattern)
    out: List[str] = []
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                # Collapse consecutive stars
                j = i + 2
                while j < n and pattern[j] == "*":
                    j += 1
                if j < n and pattern[j] == "/":
                    out.append("(?:.+/)?")
                    i = j + 1
                else:
                    out.append(".*")
                    i = j
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(r"\[")
                i += 1
            else:
                stuff = pattern[i + 1 : j].replace("\\", r"\\")
                if stuff.startswith("!"):
                    stuff = "^" + stuff[1:]
                out.append(f"[{stuff}]")
                i = j + 1
        else:
            out.append(re.escape(ch))
            i += 1
    return "".join(out)


@dataclass(frozen=True)
class _IgnoreRule:
    pattern: str
    negated: bool
    dir_only: bool
    anchored: bool
    has_slash: bool
    regex: re.Pattern[str]

    @classmethod
    def parse(cls, raw_line: str) -> Optional[_IgnoreRule]:
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            return None
        if line.startswith("#"):
            return None

        # Strip unescaped trailing spaces
        line = line.strip()
        if not line:
            return None

        negated = False
        if line.startswith(r"\#") or line.startswith(r"\!"):
            line = line[1:]
        elif line.startswith("!"):
            negated = True
            line = line[1:]

        if not line:
            return None

        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        if not line:
            return None

        anchored = line.startswith("/")
        if anchored:
            line = line.lstrip("/")
        if not line:
            return None

        has_slash = "/" in line
        body_re = _glob_to_regex(line)
        if anchored or has_slash:
            compiled = re.compile(f"^{body_re}$")
        else:
            compiled = re.compile(f"^(?:.+/)?{body_re}$")

        return cls(
            pattern=raw_line.strip(),
            negated=negated,
            dir_only=dir_only,
            anchored=anchored,
            has_slash=has_slash,
            regex=compiled,
        )

    def matches(self, rel_posix: str, is_dir: bool) -> bool:
        clean = rel_posix.strip("/")
        if not clean:
            return False
        if self.dir_only:
            # Matches directory itself or any file nested beneath a matching directory.
            if is_dir and self.regex.match(clean):
                return True
            parts = clean.split("/")
            limit = len(parts) if is_dir else len(parts) - 1
            for idx in range(1, limit + 1):
                prefix = "/".join(parts[:idx])
                if self.regex.match(prefix):
                    return True
            return False
        return bool(self.regex.match(clean))


def _relative_posix_if_nested(candidate: Path, source_root: Path) -> Optional[str]:
    """Return relative POSIX path if ``candidate`` is strictly nested inside ``source_root``."""
    try:
        resolved_cand = candidate.expanduser().resolve()
        resolved_root = source_root.resolve()
    except OSError:
        return None
    root_parts = resolved_root.parts
    cand_parts = resolved_cand.parts
    if len(cand_parts) <= len(root_parts):
        return None
    if os.name == "nt":
        if tuple(p.lower() for p in cand_parts[: len(root_parts)]) != tuple(
            p.lower() for p in root_parts
        ):
            return None
    elif cand_parts[: len(root_parts)] != root_parts:
        return None
    rel_posix = "/".join(cand_parts[len(root_parts) :]).strip("/")
    return rel_posix or None


def _matches_excluded_rel_path(rel_posix: str, excluded_rels: Sequence[str]) -> bool:
    """Return True if ``rel_posix`` equals or sits beneath any runtime-excluded relative path."""
    clean = rel_posix.strip("/")
    if not clean or not excluded_rels:
        return False
    if os.name == "nt":
        clean_cmp = clean.lower()
        for exc in excluded_rels:
            exc_cmp = exc.strip("/").lower()
            if exc_cmp and (clean_cmp == exc_cmp or clean_cmp.startswith(f"{exc_cmp}/")):
                return True
        return False
    for exc in excluded_rels:
        exc_clean = exc.strip("/")
        if exc_clean and (clean == exc_clean or clean.startswith(f"{exc_clean}/")):
            return True
    return False


class _IgnoreMatcher:
    """Evaluates mandatory safety exclusions, runtime self-exclusions, and user ignores."""

    def __init__(
        self,
        rules: Sequence[_IgnoreRule],
        *,
        runtime_excluded_rels: Sequence[str] = (),
    ) -> None:
        self._rules: Tuple[_IgnoreRule, ...] = tuple(rules)
        self._runtime_excluded_rels: Tuple[str, ...] = tuple(
            r.strip("/") for r in runtime_excluded_rels if r and r.strip("/")
        )

    @classmethod
    def from_source(
        cls,
        source_root: Path,
        *,
        exclude_globs: Sequence[str] = (),
        respect_deadmanignore: bool = True,
        runtime_excluded_rels: Sequence[str] = (),
    ) -> Tuple[_IgnoreMatcher, bool]:
        rules: List[_IgnoreRule] = []
        ignore_file = source_root / ".deadmanignore"
        found_ignore_file = False

        if respect_deadmanignore and ignore_file.is_file():
            try:
                ensure_within_root(ignore_file, source_root)
                found_ignore_file = True
                for line in ignore_file.read_text(
                    encoding="utf-8-sig", errors="replace"
                ).splitlines():
                    parsed = _IgnoreRule.parse(line)
                    if parsed is not None:
                        rules.append(parsed)
            except (SecurityPathError, OSError):
                pass

        for raw_glob in exclude_globs:
            parsed = _IgnoreRule.parse(str(raw_glob))
            if parsed is not None:
                rules.append(parsed)

        return cls(rules, runtime_excluded_rels=runtime_excluded_rels), found_ignore_file

    def is_excluded(self, rel_posix: str, is_dir: bool = False) -> Tuple[bool, str]:
        """Return ``(excluded, reason)``. Safety and runtime exclusions ALWAYS win."""
        if is_default_safety_excluded(rel_posix, is_dir=is_dir):
            return True, "safety_default"
        if _matches_excluded_rel_path(rel_posix, self._runtime_excluded_rels):
            return True, "deadman_runtime"

        excluded = False
        for rule in self._rules:
            if rule.matches(rel_posix, is_dir=is_dir):
                excluded = not rule.negated
        if excluded:
            return True, "user_ignore"
        return False, ""


# ---------------------------------------------------------------------------
# Helpers for file inspection, SQLite/JSON/text scrubbing, and atomic writes
# ---------------------------------------------------------------------------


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


_ENCODING_BOMS: Dict[str, bytes] = {
    "utf-16-le": b"\xff\xfe",
    "utf-16-be": b"\xfe\xff",
    "utf-32-le": b"\xff\xfe\x00\x00",
    "utf-32-be": b"\x00\x00\xfe\xff",
}


def _detect_file_text_encoding(path: Path) -> Optional[str]:
    if path.suffix.lower() in _BINARY_SKIP_EXTENSIONS:
        return None
    if is_sqlite_file(path):
        return None
    try:
        with path.open("rb") as fh:
            sample = fh.read(8192)
    except OSError:
        return None
    return detect_text_encoding(sample)


def _is_likely_text_file(path: Path) -> bool:
    return _detect_file_text_encoding(path) is not None


def _read_decoded_text(path: Path, encoding: str) -> Tuple[str, bool]:
    """Read ``path`` using ``encoding``, stripping BOM and returning ``(text, had_bom)``."""
    if encoding == "utf-8":
        raw_bytes = path.read_bytes()
        had_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
        return raw_bytes.decode("utf-8-sig", errors="replace"), had_bom
    raw_bytes = path.read_bytes()
    bom = _ENCODING_BOMS.get(encoding, b"")
    had_bom = bool(bom and raw_bytes.startswith(bom))
    payload = raw_bytes[len(bom) :] if had_bom else raw_bytes
    text = payload.decode(encoding, errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text, had_bom


def _atomic_write_bytes(path: Path, data: bytes) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(data)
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


def _quote_sql_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _extract_archive_parts(result: BuildResult) -> List[Path]:
    """Locate ordered split archive parts from ``BuildResult``."""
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


def _scrub_json_node(
    node: Any,
    rel_posix: str,
    key_path: str,
    custom_denylist: Sequence[str],
    redactions: List[RedactionEntry],
) -> Tuple[Any, bool]:
    if isinstance(node, str):
        scrubbed, reasons = scrub_secret_patterns(
            node,
            custom_denylist=custom_denylist,
            scrub_os_paths=True,
        )
        if scrubbed != node:
            for reason in reasons:
                redactions.append(
                    RedactionEntry(
                        file_path=rel_posix,
                        key_path=key_path or "$",
                        reason=reason,
                        value_type="string",
                    )
                )
            return scrubbed, True
        return node, False

    if isinstance(node, list):
        changed = False
        out_list: List[Any] = []
        for idx, item in enumerate(node):
            child_path = f"{key_path}[{idx}]" if key_path else f"[{idx}]"
            new_item, item_changed = _scrub_json_node(
                item, rel_posix, child_path, custom_denylist, redactions
            )
            out_list.append(new_item)
            if item_changed:
                changed = True
        return (out_list, True) if changed else (node, False)

    if isinstance(node, dict):
        changed = False
        out_dict: Dict[str, Any] = {}
        for k, v in node.items():
            raw_k = str(k)
            scrubbed_k, k_reasons = scrub_secret_patterns(
                raw_k,
                custom_denylist=custom_denylist,
                scrub_os_paths=True,
            )
            child_path = f"{key_path}.{scrubbed_k}" if key_path else scrubbed_k
            if scrubbed_k != raw_k:
                changed = True
                for reason in k_reasons:
                    redactions.append(
                        RedactionEntry(
                            file_path=rel_posix,
                            key_path=child_path,
                            reason=reason,
                            value_type="json_key",
                        )
                    )
            new_v, v_changed = _scrub_json_node(
                v, rel_posix, child_path, custom_denylist, redactions
            )
            out_dict[scrubbed_k] = new_v
            if v_changed:
                changed = True
        return (out_dict, True) if changed else (node, False)

    return node, False


def _scrub_text_file(
    path: Path,
    rel_posix: str,
    custom_denylist: Sequence[str],
    redactions: List[RedactionEntry],
) -> bool:
    encoding = _detect_file_text_encoding(path) or "utf-8"
    raw, had_bom = _read_decoded_text(path, encoding)

    def _write_back(content: str) -> None:
        if encoding == "utf-8":
            _atomic_write_text(path, content)
            return
        bom = _ENCODING_BOMS.get(encoding, b"") if had_bom else b""
        _atomic_write_bytes(path, bom + content.encode(encoding, errors="replace"))

    if path.suffix.lower() == ".json":
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if parsed is not None:
            scrubbed_obj, changed = _scrub_json_node(
                parsed, rel_posix, "", custom_denylist, redactions
            )
            if changed:
                _write_back(json.dumps(scrubbed_obj, indent=2, ensure_ascii=False) + "\n")
            return changed

    scrubbed, reasons = scrub_secret_patterns(
        raw,
        custom_denylist=custom_denylist,
        scrub_os_paths=True,
    )
    if scrubbed == raw:
        return False

    # Record per-line locations directly from original lines (keeps line numbers accurate
    # even when multi-line PEM private key blocks collapse to a single placeholder line).
    recorded_any = False
    for line_no, orig_line in enumerate(raw.splitlines(), start=1):
        line_scrubbed, line_reasons = scrub_secret_patterns(
            orig_line,
            custom_denylist=custom_denylist,
            scrub_os_paths=True,
        )
        if line_scrubbed != orig_line:
            for reason in line_reasons:
                redactions.append(
                    RedactionEntry(
                        file_path=rel_posix,
                        key_path=f"line:{line_no}",
                        reason=reason,
                        value_type="text",
                    )
                )
                recorded_any = True

    if not recorded_any:
        for reason in reasons:
            redactions.append(
                RedactionEntry(
                    file_path=rel_posix,
                    key_path="file",
                    reason=reason,
                    value_type="text",
                )
            )

    _write_back(scrubbed)
    return True


def _scrub_sqlite_file(
    path: Path,
    rel_posix: str,
    custom_denylist: Sequence[str],
    redactions: List[RedactionEntry],
) -> bool:
    """Scrub secret tokens, custom denylist, and OS home paths in a staged SQLite DB.

    Enforces ``PRAGMA secure_delete = ON`` and finishes with ``VACUUM`` so no residual
    unscrubbed bytes remain on freed or unallocated pages.
    """
    changed_any = False
    recorded_entries: Set[Tuple[str, str, str]] = set()
    conn = sqlite3.connect(str(path))
    try:
        conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("PRAGMA foreign_keys = OFF")

        cur = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
        tables_info: List[Tuple[str, str]] = [(str(r[0]), str(r[1] or "")) for r in cur.fetchall()]

        fts_tables: List[str] = []
        external_content_fts: Set[str] = set()
        fts_shadow_tables: Set[str] = set()
        for tname, tsql in tables_info:
            upper_sql = tsql.upper()
            if "USING FTS5" in upper_sql or "USING FTS4" in upper_sql:
                fts_tables.append(tname)
                if "CONTENT=" in upper_sql.replace(" ", ""):
                    external_content_fts.add(tname)
                for suf in (
                    "_data",
                    "_idx",
                    "_docsize",
                    "_config",
                    "_content",
                    "_segdir",
                    "_segments",
                    "_stat",
                ):
                    fts_shadow_tables.add(f"{tname}{suf}")

        for tname, tsql in tables_info:
            if tname in fts_shadow_tables or tname in external_content_fts:
                continue

            qtable = _quote_sql_ident(tname)
            col_rows = conn.execute(f"PRAGMA table_info({qtable})").fetchall()
            col_names = [str(row[1]) for row in col_rows]
            if not col_names:
                continue

            pk_cols = [
                str(row[1])
                for row in sorted(col_rows, key=lambda r: int(r[5]))
                if int(row[5]) > 0
            ]
            without_rowid = "WITHOUT ROWID" in tsql.upper()

            try:
                if not without_rowid:
                    select_cols = ["rowid", *[_quote_sql_ident(c) for c in col_names]]
                    rows = conn.execute(f"SELECT {', '.join(select_cols)} FROM {qtable}").fetchall()
                    key_mode = "rowid"
                elif pk_cols:
                    select_cols = [_quote_sql_ident(c) for c in col_names]
                    rows = conn.execute(f"SELECT {', '.join(select_cols)} FROM {qtable}").fetchall()
                    key_mode = "pk"
                else:
                    continue
            except sqlite3.Error:
                continue

            for row in rows:
                if key_mode == "rowid":
                    rowid_val = row[0]
                    values = list(row[1:])
                else:
                    rowid_val = None
                    values = list(row)

                updates: Dict[str, Any] = {}
                for col_name, val in zip(col_names, values, strict=True):
                    if isinstance(val, str):
                        scrubbed, reasons = scrub_secret_patterns(
                            val,
                            custom_denylist=custom_denylist,
                            scrub_os_paths=True,
                        )
                        if scrubbed != val:
                            updates[col_name] = scrubbed
                            for reason in reasons:
                                sig = (rel_posix, f"{tname}.{col_name}", reason)
                                if sig not in recorded_entries:
                                    recorded_entries.add(sig)
                                    redactions.append(
                                        RedactionEntry(
                                            file_path=rel_posix,
                                            key_path=f"{tname}.{col_name}",
                                            reason=reason,
                                            value_type="sqlite_text",
                                        )
                                    )
                    elif isinstance(val, (bytes, bytearray)):
                        try:
                            decoded = bytes(val).decode("utf-8")
                        except UnicodeDecodeError:
                            continue
                        scrubbed, reasons = scrub_secret_patterns(
                            decoded,
                            custom_denylist=custom_denylist,
                            scrub_os_paths=True,
                        )
                        if scrubbed != decoded:
                            updates[col_name] = scrubbed.encode("utf-8")
                            for reason in reasons:
                                sig = (rel_posix, f"{tname}.{col_name}", reason)
                                if sig not in recorded_entries:
                                    recorded_entries.add(sig)
                                    redactions.append(
                                        RedactionEntry(
                                            file_path=rel_posix,
                                            key_path=f"{tname}.{col_name}",
                                            reason=reason,
                                            value_type="sqlite_blob",
                                        )
                                    )

                if updates:
                    set_clause = ", ".join(f"{_quote_sql_ident(c)} = ?" for c in updates)
                    params = list(updates.values())
                    if key_mode == "rowid":
                        conn.execute(
                            f"UPDATE {qtable} SET {set_clause} WHERE rowid = ?",
                            [*params, rowid_val],
                        )
                    else:
                        where_clause = " AND ".join(
                            f"{_quote_sql_ident(pk)} = ?" for pk in pk_cols
                        )
                        pk_vals = [values[col_names.index(pk)] for pk in pk_cols]
                        conn.execute(
                            f"UPDATE {qtable} SET {set_clause} WHERE {where_clause}",
                            [*params, *pk_vals],
                        )
                    changed_any = True

        # Rebuild any FTS5 virtual tables if present so FTS shadow indexes drop old tokens.
        for fts_name in fts_tables:
            qfts = _quote_sql_ident(fts_name)
            try:
                conn.execute(f"INSERT INTO {qfts}({qfts}) VALUES('rebuild')")
            except sqlite3.Error:
                pass

        conn.commit()
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        try:
            conn.execute("PRAGMA journal_mode = DELETE")
        except sqlite3.Error:
            pass
        # Always enforce secure_delete + VACUUM outside transactions so freed pages are zeroed.
        conn.isolation_level = None
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("VACUUM")
    finally:
        conn.close()

    return changed_any


def _scan_sqlite_db(
    db_path: Path,
    member_name: str,
    custom_denylist: Sequence[str],
    *,
    check_os_paths: bool,
) -> Tuple[bool, List[str], List[str], List[str]]:
    """Inspect a SQLite file read-only for integrity, secrets/denylist, and OS home paths.

    Returns:
        ``(integrity_ok, integrity_errors, secret_samples, os_path_samples)``
    """
    integrity_ok = True
    integrity_errors: List[str] = []
    secret_hits: List[str] = []
    os_path_hits: List[str] = []

    conn: Optional[sqlite3.Connection] = None
    try:
        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        conn.execute("PRAGMA query_only = ON")

        ic_rows = conn.execute("PRAGMA integrity_check").fetchall()
        ic_results = [str(r[0]) for r in ic_rows]
        if ic_results != ["ok"]:
            integrity_ok = False
            integrity_errors.append(
                f"{member_name}: PRAGMA integrity_check failed ({'; '.join(ic_results[:5])})"
            )

        tables = [
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        ]
        for tname in tables:
            qtable = _quote_sql_ident(tname)
            try:
                cur = conn.execute(f"SELECT * FROM {qtable}")
                col_names = [desc[0] for desc in (cur.description or ())]
                for row in cur:
                    for col_idx, cell in enumerate(row):
                        text: Optional[str] = None
                        if isinstance(cell, str):
                            text = cell
                        elif isinstance(cell, (bytes, bytearray)):
                            text = bytes(cell).decode("utf-8", errors="ignore")
                        if not text:
                            continue
                        col_label = (
                            col_names[col_idx] if col_idx < len(col_names) else f"col{col_idx}"
                        )
                        for rule_id, preview in scan_secret_patterns(
                            text, custom_denylist=custom_denylist
                        ):
                            secret_hits.append(
                                f"{member_name}::{tname}.{col_label}: [{rule_id}] {preview}"
                            )
                        if check_os_paths:
                            for rule_id, preview in scan_os_home_paths(text):
                                os_path_hits.append(
                                    f"{member_name}::{tname}.{col_label}: [{rule_id}] {preview}"
                                )
            except sqlite3.Error as exc:
                integrity_ok = False
                integrity_errors.append(f"{member_name}::{tname}: query failed ({exc})")
    except sqlite3.Error as exc:
        integrity_ok = False
        integrity_errors.append(f"{member_name}: unable to open SQLite DB ({exc})")
    finally:
        if conn is not None:
            conn.close()

    # Raw binary page scan (UTF-8/latin-1 + UTF-16LE/BE) to catch un-vacuumed freelist remnants!
    try:
        file_size = db_path.stat().st_size
        if file_size <= _RAW_BINARY_SCAN_LIMIT_BYTES:
            raw_bytes = db_path.read_bytes()
            raw_views: List[str] = [raw_bytes.decode("latin-1")]
            if b"\x00" in raw_bytes:
                for offset in (0, 1):
                    sliced = raw_bytes[offset:]
                    even_len = len(sliced) & ~1
                    if even_len >= 4:
                        raw_views.append(sliced[:even_len].decode("utf-16-le", errors="ignore"))
                        raw_views.append(sliced[:even_len].decode("utf-16-be", errors="ignore"))
            for raw_text in raw_views:
                for rule_id, preview in scan_secret_patterns(
                    raw_text, custom_denylist=custom_denylist
                ):
                    entry = f"{member_name}::<raw_sqlite_bytes>: [{rule_id}] {preview}"
                    if entry not in secret_hits:
                        secret_hits.append(entry)
                if check_os_paths:
                    for rule_id, preview in scan_os_home_paths(raw_text):
                        entry = f"{member_name}::<raw_sqlite_bytes>: [{rule_id}] {preview}"
                        if entry not in os_path_hits:
                            os_path_hits.append(entry)
    except OSError:
        pass

    return integrity_ok, integrity_errors, secret_hits, os_path_hits


# ---------------------------------------------------------------------------
# Bilingual RESTORE-GUIDE.md generator (zh / en)
# ---------------------------------------------------------------------------


def generate_folder_restore_guide(
    *,
    lang: str,
    brand_name: str,
    archive_name: str,
    archive_files: Sequence[Path],
    is_split: bool,
    encrypted: bool,
    checksums_name: str,
    pii_mode: str,
    file_count: int,
    sqlite_count: int,
    redaction_manifest: Sequence[RedactionEntry],
    warnings: Sequence[str],
    created_at_utc: str,
) -> str:
    """Render a bilingual (``zh`` / ``en``) ``RESTORE-GUIDE.md`` with zero leaked secrets."""
    is_zh = str(lang).strip().lower() == "zh"
    part_names = [p.name for p in archive_files]

    # Pre-build reassembly commands if split
    win_copy_parts = " + ".join(f'"{name}"' for name in part_names)
    posix_cat_parts = " ".join(f'"{name}"' for name in part_names)
    decrypted_zip_name = (
        archive_name[:-4] if encrypted and archive_name.lower().endswith(".enc") else archive_name
    )

    lines: List[str] = []
    if is_zh:
        split_label = f"是 ({len(part_names)} 个分卷)" if is_split else "否（单文件）"
        enc_label = "已开启（需口令解密）" if encrypted else "未开启（标准 ZIP64）"
        lines.append(f"# {brand_name} — 通用目录归档恢复指南 (RESTORE GUIDE)")
        lines.append("")
        lines.append("## 1. 归档概览")
        lines.append("")
        lines.append("- **适配器**: `folder`（通用目录备份）")
        lines.append(f"- **构建时间 (UTC)**: `{created_at_utc}`")
        lines.append(f"- **主归档文件名**: `{archive_name}`")
        lines.append(
            f"- **包含文件数**: `{file_count}`（其中 SQLite 快照 `{sqlite_count}` 个）"
        )
        lines.append(f"- **隐私与密钥策略 (`pii_mode`)**: `{pii_mode}`")
        lines.append(f"- **分卷模式**: `{split_label}`")
        lines.append(f"- **AEAD 加密模式**: `{enc_label}`")
        lines.append("")
        lines.append("## 2. 完整性校验（SHA-256）")
        lines.append("")
        lines.append(f"解压前请先对照 `{checksums_name}` 校验所有下载文件的 SHA-256 哈希：")
        lines.append("")
        lines.append("### Windows (PowerShell)")
        lines.append("```powershell")
        for fname in part_names:
            lines.append(f'Get-FileHash -Algorithm SHA256 "{fname}"')
        lines.append(f'Get-Content "{checksums_name}"')
        lines.append("```")
        lines.append("")
        lines.append("### Linux / macOS")
        lines.append("```bash")
        if is_split:
            lines.append(f'sha256sum -c --ignore-missing "{checksums_name}"')
        else:
            lines.append(f'sha256sum -c "{checksums_name}"')
        lines.append(f'# macOS 若无 sha256sum，可使用: shasum -a 256 -c "{checksums_name}"')
        lines.append("```")
        lines.append("")

        if is_split:
            lines.append("## 3. 分卷合并步骤")
            lines.append("")
            lines.append("本归档已按体积上限切分为多个分卷，请将全部分卷放在同一目录后按顺序合并：")
            lines.append("")
            lines.append("### Windows (CMD)")
            lines.append("```cmd")
            lines.append(f'copy /b {win_copy_parts} "{archive_name}"')
            lines.append("```")
            lines.append("")
            lines.append("### Linux / macOS")
            lines.append("```bash")
            lines.append(f'cat {posix_cat_parts} > "{archive_name}"')
            lines.append("```")
            lines.append("")
            lines.append(
                "合并完成后，请核对完整归档 SHA-256 与清单中 "
                "`# Reassembled full archive` 条目一致："
            )
            lines.append("```bash")
            lines.append(f'sha256sum "{archive_name}"')
            lines.append("```")
            lines.append("")

        step_num = 4 if is_split else 3
        if encrypted:
            lines.append(f"## {step_num}. 解密归档（AEAD 加密模式）")
            lines.append("")
            lines.append(
                "此归档采用 `AES-256-GCM + scrypt` (`ADME1`) 认证加密。"
                "请通过所有者预留的可信渠道获取口令，再使用随附的离线脚本 "
                "`decrypt_archive.py`（无需安装 `astrbot-deadman`）解密："
            )
            lines.append("")
            lines.append("```bash")
            lines.append("pip install cryptography")
            lines.append(f'python decrypt_archive.py "{archive_name}"')
            lines.append(f'# 或若已安装 CLI: astrbot-deadman decrypt "{archive_name}"')
            lines.append("```")
            lines.append("")
            lines.append(
                "> 安全提示：口令仅通过交互式终端或标准输入读取，切勿写入命令行参数。"
                f"解密成功后将生成 `{decrypted_zip_name}`。"
            )
            lines.append("")
            step_num += 1

        lines.append(f"## {step_num}. 解压与恢复")
        lines.append("")
        lines.append("### Windows (PowerShell)")
        lines.append("```powershell")
        lines.append(
            f'Expand-Archive -Path "{decrypted_zip_name}" -DestinationPath "./restored-folder"'
        )
        lines.append("```")
        lines.append("")
        lines.append("### Linux / macOS")
        lines.append("```bash")
        lines.append(f'unzip "{decrypted_zip_name}" -d ./restored-folder')
        lines.append("```")
        lines.append("")
        step_num += 1

        if redaction_manifest:
            lines.append(f"## {step_num}. 已脱敏字段清单（不含任何原始密钥）")
            lines.append("")
            lines.append("以下位置在打包前已自动脱敏为占位符；恢复运行时请按需填入自己的凭据：")
            lines.append("")
            lines.append("| 文件路径 | 位置 / 键路径 | 脱敏原因 | 类型 |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for entry in redaction_manifest:
                lines.append(
                    f"| `{entry.file_path}` | `{entry.key_path}` "
                    f"| `{entry.reason}` | `{entry.value_type}` |"
                )
            lines.append("")
            step_num += 1

        lines.append(f"## {step_num}. 安全排除说明与注意事项")
        lines.append("")
        lines.append(
            "- 为防止敏感凭据或无效缓存泄漏，适配器已强制排除："
            "`.git/`、`node_modules/`、`__pycache__/`、`.venv/`、`venv/`、"
            "`.env*`、`*.pem`、`*.key`、`*id_rsa*`、`*id_ed25519*`、"
            "`*.dpapi`、`*.sec`、`*-wal`、`*-shm`、`*-journal`、`.DS_Store`、`Thumbs.db`。"
        )
        lines.append(
            "- 所有 SQLite 数据库均通过只读 `backup()` 生成独立一致快照，恢复后可直接打开。"
        )
        if warnings:
            lines.append("- 构建过程安全提示：")
            for warn in warnings:
                lines.append(f"  - {warn}")
        lines.append("")
    else:
        split_label = f"Yes ({len(part_names)} parts)" if is_split else "No (single file)"
        enc_label = "Enabled (passphrase required)" if encrypted else "Disabled (standard ZIP64)"
        lines.append(f"# {brand_name} — Generic Folder Archive Restore Guide")
        lines.append("")
        lines.append("## 1. Archive Overview")
        lines.append("")
        lines.append("- **Adapter**: `folder` (Generic Directory Archive)")
        lines.append(f"- **Built At (UTC)**: `{created_at_utc}`")
        lines.append(f"- **Primary Archive Name**: `{archive_name}`")
        lines.append(
            f"- **Included Files**: `{file_count}` "
            f"(including `{sqlite_count}` SQLite snapshot(s))"
        )
        lines.append(f"- **Privacy / Secret Policy (`pii_mode`)**: `{pii_mode}`")
        lines.append(f"- **Split Volumes**: `{split_label}`")
        lines.append(f"- **AEAD Encryption**: `{enc_label}`")
        lines.append("")
        lines.append("## 2. Integrity Verification (SHA-256)")
        lines.append("")
        lines.append(f"Before extracting, verify all downloaded files against `{checksums_name}`:")
        lines.append("")
        lines.append("### Windows (PowerShell)")
        lines.append("```powershell")
        for fname in part_names:
            lines.append(f'Get-FileHash -Algorithm SHA256 "{fname}"')
        lines.append(f'Get-Content "{checksums_name}"')
        lines.append("```")
        lines.append("")
        lines.append("### Linux / macOS")
        lines.append("```bash")
        if is_split:
            lines.append(f'sha256sum -c --ignore-missing "{checksums_name}"')
        else:
            lines.append(f'sha256sum -c "{checksums_name}"')
        lines.append(f'# On macOS without sha256sum: shasum -a 256 -c "{checksums_name}"')
        lines.append("```")
        lines.append("")

        if is_split:
            lines.append("## 3. Reassemble Split Archive Parts")
            lines.append("")
            lines.append(
                "Place all `.partNNN` files in the same directory and concatenate them in order:"
            )
            lines.append("")
            lines.append("### Windows (CMD)")
            lines.append("```cmd")
            lines.append(f'copy /b {win_copy_parts} "{archive_name}"')
            lines.append("```")
            lines.append("")
            lines.append("### Linux / macOS")
            lines.append("```bash")
            lines.append(f'cat {posix_cat_parts} > "{archive_name}"')
            lines.append("```")
            lines.append("")
            lines.append(
                "After reassembly, verify the full archive SHA-256 matches the "
                f"`# Reassembled full archive` entry in `{checksums_name}`:"
            )
            lines.append("```bash")
            lines.append(f'sha256sum "{archive_name}"')
            lines.append("```")
            lines.append("")

        step_num = 4 if is_split else 3
        if encrypted:
            lines.append(f"## {step_num}. Decrypt Archive (AEAD Encrypted Mode)")
            lines.append("")
            lines.append(
                "This archive is protected with `AES-256-GCM + scrypt` (`ADME1`). "
                "Obtain the passphrase via the owner's trusted handover channel, then "
                "decrypt offline with the bundled standalone `decrypt_archive.py` script "
                "(zero dependency on `astrbot-deadman`):"
            )
            lines.append("")
            lines.append("```bash")
            lines.append("pip install cryptography")
            lines.append(f'python decrypt_archive.py "{archive_name}"')
            lines.append(f'# Or with CLI installed: astrbot-deadman decrypt "{archive_name}"')
            lines.append("```")
            lines.append("")
            lines.append(
                "> Security note: The passphrase is read interactively (or via stdin), "
                f"never via CLI flags. Decryption writes `{decrypted_zip_name}`."
            )
            lines.append("")
            step_num += 1

        lines.append(f"## {step_num}. Extract Archive")
        lines.append("")
        lines.append("### Windows (PowerShell)")
        lines.append("```powershell")
        lines.append(
            f'Expand-Archive -Path "{decrypted_zip_name}" -DestinationPath "./restored-folder"'
        )
        lines.append("```")
        lines.append("")
        lines.append("### Linux / macOS")
        lines.append("```bash")
        lines.append(f'unzip "{decrypted_zip_name}" -d ./restored-folder')
        lines.append("```")
        lines.append("")
        step_num += 1

        if redaction_manifest:
            lines.append(f"## {step_num}. Redacted Items Summary (Zero Raw Secrets Included)")
            lines.append("")
            lines.append(
                "The locations below were automatically replaced with safe placeholders "
                "prior to archiving. Supply your own values when restoring:"
            )
            lines.append("")
            lines.append("| File | Key / Location | Reason | Value Type |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for entry in redaction_manifest:
                lines.append(
                    f"| `{entry.file_path}` | `{entry.key_path}` "
                    f"| `{entry.reason}` | `{entry.value_type}` |"
                )
            lines.append("")
            step_num += 1

        lines.append(f"## {step_num}. Safety Exclusions & Notes")
        lines.append("")
        lines.append(
            "- Mandatory safety excludes are always skipped: `.git/`, `node_modules/`, "
            "`__pycache__/`, `.venv/`, `venv/`, `.env*`, `*.pem`, `*.key`, `*id_rsa*`, "
            "`*id_ed25519*`, `*.dpapi`, `*.sec`, `*-wal`, `*-shm`, `*-journal`, "
            "`.DS_Store`, `Thumbs.db`."
        )
        lines.append(
            "- Live SQLite databases are snapshotted consistently via read-only "
            "`backup()` without locking live processes."
        )
        if warnings:
            lines.append("- Build safety notes:")
            for warn in warnings:
                lines.append(f"  - {warn}")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# FolderAdapter
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _PlannedFile:
    rel_posix: str
    src_path: Path
    resolved_src: Path
    size_bytes: int
    is_sqlite: bool


class FolderAdapter(ArchiveAdapter):
    """Generic directory archive adapter implementing the ``ArchiveAdapter`` contract."""

    def __init__(
        self,
        *,
        secret_store: Optional[SecretStore] = None,
        cipher: Optional[ArchiveCipher] = None,
        config_path: Optional[Union[str, Path]] = None,
        extra_excluded_paths: Sequence[Union[str, Path]] = (),
    ) -> None:
        self._secret_store = secret_store
        self._cipher = cipher
        self._config_path: Optional[Path] = (
            Path(config_path).expanduser().resolve() if config_path is not None else None
        )
        self._extra_excluded_paths: Tuple[Path, ...] = tuple(
            Path(p).expanduser().resolve()
            for p in extra_excluded_paths
            if p is not None and str(p).strip()
        )

    @property
    def adapter_id(self) -> str:
        return "folder"

    def _collect_runtime_excluded_rels(
        self,
        cfg: DeadmanConfig,
        source_root: Path,
        *,
        extra_paths: Sequence[Union[str, Path]] = (),
    ) -> List[str]:
        """Resolve deadman runtime paths nested strictly inside ``source_root``."""
        candidates: List[Path] = []
        if self._config_path is not None:
            candidates.append(self._config_path)
        cfg_path_attr = getattr(cfg, "config_path", None)
        if cfg_path_attr is not None and str(cfg_path_attr).strip():
            candidates.append(Path(cfg_path_attr))

        for raw_cfg_path in (
            cfg.state_dir,
            cfg.state_file,
            cfg.log_file,
            cfg.secrets_dir,
            cfg.archive.output_dir,
        ):
            text = str(raw_cfg_path or "").strip()
            if text:
                candidates.append(cfg.resolve_path(text))

        candidates.extend(self._extra_excluded_paths)
        for extra in extra_paths:
            if extra is not None and str(extra).strip():
                candidates.append(Path(extra))

        rels: List[str] = []
        seen: Set[str] = set()
        for cand in candidates:
            rel = _relative_posix_if_nested(cand, source_root)
            if not rel:
                continue
            key = rel.lower() if os.name == "nt" else rel
            if key not in seen:
                seen.add(key)
                rels.append(rel)
        return rels

    def _resolve_runtime_excluded_rels_safe(
        self,
        cfg: DeadmanConfig,
        *,
        extra_paths: Sequence[Union[str, Path]] = (),
    ) -> List[str]:
        """Best-effort runtime exclusion lookup for audit (tolerates unset/missing source_dir)."""
        raw = str(cfg.archive.folder.source_dir or "").strip()
        if not raw:
            return []
        try:
            source_root = cfg.resolve_path(raw)
        except OSError:
            return []
        return self._collect_runtime_excluded_rels(cfg, source_root, extra_paths=extra_paths)

    @staticmethod
    def _resolve_source_dir(cfg: DeadmanConfig) -> Path:
        raw = str(cfg.archive.folder.source_dir or "").strip()
        if not raw:
            raise ValueError("archive.folder.source_dir must be configured for FolderAdapter.")
        source = cfg.resolve_path(raw)
        if not source.exists():
            raise FileNotFoundError(f"Folder adapter source_dir does not exist: {source}")
        if not source.is_dir():
            raise NotADirectoryError(f"Folder adapter source_dir is not a directory: {source}")
        return source.resolve()

    def _get_passphrase(self, cfg: DeadmanConfig) -> Optional[str]:
        store = self._secret_store
        if store is None:
            secrets_dir = cfg.resolve_path(cfg.secrets_dir)
            store = create_default_secret_store(secrets_dir)
        return store.get(cfg.archive.encryption_passphrase_key)

    def _get_cipher(self) -> ArchiveCipher:
        return self._cipher if self._cipher is not None else StreamingAeadCipher()

    def _plan_files(
        self,
        cfg: DeadmanConfig,
        *,
        extra_paths: Sequence[Union[str, Path]] = (),
    ) -> Tuple[Path, List[_PlannedFile], List[str], Dict[str, Any]]:
        source_root = self._resolve_source_dir(cfg)
        folder_cfg = cfg.archive.folder
        runtime_excluded_rels = self._collect_runtime_excluded_rels(
            cfg, source_root, extra_paths=extra_paths
        )
        matcher, ignore_found = _IgnoreMatcher.from_source(
            source_root,
            exclude_globs=folder_cfg.exclude_globs,
            respect_deadmanignore=folder_cfg.respect_deadmanignore,
            runtime_excluded_rels=runtime_excluded_rels,
        )

        planned: List[_PlannedFile] = []
        warnings: List[str] = []
        blocked_symlinks: List[str] = []
        excluded_count = 0
        sqlite_count = 0
        estimated_size_bytes = 0

        for dirpath_str, dirnames, filenames in os.walk(
            source_root, topdown=True, followlinks=False
        ):
            dirpath = Path(dirpath_str)
            rel_dir = dirpath.relative_to(source_root)
            rel_dir_posix = "" if rel_dir == Path(".") else rel_dir.as_posix()

            # Prune excluded and symlinked directories deterministically.
            kept_dirs: List[str] = []
            for dname in sorted(dirnames):
                d_rel = f"{rel_dir_posix}/{dname}" if rel_dir_posix else dname
                d_path = dirpath / dname

                excluded, _reason = matcher.is_excluded(d_rel, is_dir=True)
                if excluded:
                    excluded_count += 1
                    continue

                try:
                    ensure_within_root(d_path, source_root)
                except SecurityPathError:
                    blocked_symlinks.append(d_rel)
                    warnings.append(
                        f"Blocked symlink directory escaping source root: {d_rel}"
                    )
                    continue

                if is_symlink_or_junction(d_path):
                    warnings.append(
                        f"Skipped internal symlink directory to avoid traversal cycles: {d_rel}"
                    )
                    continue

                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                f_rel = f"{rel_dir_posix}/{fname}" if rel_dir_posix else fname
                f_path = dirpath / fname

                excluded, _reason = matcher.is_excluded(f_rel, is_dir=False)
                if excluded:
                    excluded_count += 1
                    continue

                try:
                    resolved = ensure_within_root(f_path, source_root)
                except SecurityPathError:
                    blocked_symlinks.append(f_rel)
                    warnings.append(f"Blocked symlink escaping source root: {f_rel}")
                    continue

                # If an internal symlink targets a safety-excluded or ignored file, reject it too.
                if f_path.is_symlink():
                    if not resolved.is_file():
                        warnings.append(f"Skipped dangling or non-file symlink: {f_rel}")
                        continue
                    target_rel = resolved.relative_to(source_root).as_posix()
                    target_excluded, _ = matcher.is_excluded(target_rel, is_dir=False)
                    if target_excluded:
                        excluded_count += 1
                        warnings.append(
                            f"Skipped symlink targeting excluded file: {f_rel}"
                        )
                        continue

                if not resolved.is_file():
                    continue

                try:
                    size_bytes = resolved.stat().st_size
                except OSError as exc:
                    warnings.append(f"Skipped unreadable file '{f_rel}': {exc}")
                    continue

                is_sql = is_sqlite_file(resolved)
                if is_sql:
                    sqlite_count += 1
                    # Include WAL file size in headroom estimate when present alongside DB.
                    wal_sidecar = Path(f"{resolved}-wal")
                    if wal_sidecar.is_file():
                        try:
                            size_bytes += wal_sidecar.stat().st_size
                        except OSError:
                            pass

                estimated_size_bytes += size_bytes
                planned.append(
                    _PlannedFile(
                        rel_posix=f_rel,
                        src_path=f_path,
                        resolved_src=resolved,
                        size_bytes=size_bytes,
                        is_sqlite=is_sql,
                    )
                )

        meta: Dict[str, Any] = {
            "file_count": len(planned),
            "excluded_count": excluded_count,
            "sqlite_count": sqlite_count,
            "blocked_symlinks": blocked_symlinks,
            "runtime_excluded_paths": runtime_excluded_rels,
            "pii_mode": folder_cfg.pii_mode,
            "respect_deadmanignore": folder_cfg.respect_deadmanignore,
            "deadmanignore_found": ignore_found,
            "encryption_enabled": cfg.archive.encryption_enabled,
        }
        return source_root, planned, warnings, meta

    def discover(self, cfg: DeadmanConfig) -> DiscoverySummary:
        """Inspect ``cfg.archive.folder.source_dir`` read-only and summarize files and size."""
        source_root, planned, warnings, meta = self._plan_files(cfg)
        estimated_bytes = sum(item.size_bytes for item in planned)
        return DiscoverySummary(
            adapter_id=self.adapter_id,
            source_dir=str(source_root),
            detected_version=None,
            owner_count=0,
            plugins=[],
            groups=[],
            estimated_size_bytes=estimated_bytes,
            warnings=warnings,
            raw_metadata=meta,
        )

    def _write_zip64(
        self,
        staging_dir: Path,
        planned: Sequence[_PlannedFile],
        zip_dst: Path,
    ) -> None:
        zip_dst.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Optional[Path] = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{zip_dst.name}.",
                suffix=".zip.tmp",
                dir=str(zip_dst.parent),
            )
            os.close(fd)
            tmp_path = Path(tmp_name)

            with zipfile.ZipFile(
                tmp_path,
                mode="w",
                compression=zipfile.ZIP_DEFLATED,
                allowZip64=True,
            ) as zf:
                for item in planned:
                    staged = staging_dir / item.rel_posix
                    st = staged.stat()
                    mt = time.localtime(st.st_mtime)
                    date_time = (
                        max(1980, mt.tm_year),
                        mt.tm_mon,
                        mt.tm_mday,
                        mt.tm_hour,
                        mt.tm_min,
                        mt.tm_sec,
                    )
                    zinfo = zipfile.ZipInfo(filename=item.rel_posix, date_time=date_time)
                    zinfo.compress_type = zipfile.ZIP_DEFLATED
                    zinfo.external_attr = (st.st_mode & 0xFFFF) << 16
                    with zf.open(zinfo, mode="w", force_zip64=True) as dst_fh:
                        with staged.open("rb") as src_fh:
                            shutil.copyfileobj(src_fh, dst_fh, length=_ZIP_COPY_CHUNK)

            os.replace(tmp_path, zip_dst)
            tmp_path = None
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def _audit_plaintext_zip(
        self,
        zip_path: Path,
        cfg: DeadmanConfig,
        workdir: Path,
        *,
        encrypted: bool,
        archive_sha256: str,
        integrity_errors: Optional[List[str]] = None,
        runtime_excluded_rels: Optional[Sequence[str]] = None,
    ) -> AuditReport:
        """Run independent zero-leak audit gates against a plaintext ZIP archive."""
        pii_mode = str(cfg.archive.folder.pii_mode or "scan_only")
        custom_denylist = list(cfg.archive.custom_denylist or [])
        enforce_os_paths = pii_mode == "scrub_and_audit"
        effective_runtime_excludes = (
            list(runtime_excluded_rels)
            if runtime_excluded_rels is not None
            else self._resolve_runtime_excluded_rels_safe(cfg)
        )

        gate_integrity_errors: List[str] = list(integrity_errors or [])
        excluded_hits: List[str] = []
        secret_hits: List[str] = []
        sqlite_errors: List[str] = []
        os_path_hits: List[str] = []

        scanned_files = 0
        scanned_sqlite_files = 0

        workdir_path = Path(workdir)
        workdir_path.mkdir(parents=True, exist_ok=True)
        temp_dir = Path(tempfile.mkdtemp(prefix="folder_audit_", dir=str(workdir_path)))
        try:
            try:
                with zipfile.ZipFile(zip_path, mode="r") as zf:
                    bad_member = zf.testzip()
                    if bad_member is not None:
                        gate_integrity_errors.append(
                            f"ZIP CRC integrity check failed on member '{bad_member}'."
                        )

                    seen_members: Set[str] = set()
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        member = info.filename
                        normalized = member.replace("\\", "/")
                        if normalized in seen_members:
                            gate_integrity_errors.append(f"Duplicate ZIP member: {normalized}")
                            continue
                        seen_members.add(normalized)

                        if normalized.startswith("/") or ".." in Path(normalized).parts:
                            gate_integrity_errors.append(
                                f"Unsafe ZIP member path detected: {normalized}"
                            )
                            continue

                        if is_default_safety_excluded(
                            normalized, is_dir=False
                        ) or _matches_excluded_rel_path(normalized, effective_runtime_excludes):
                            excluded_hits.append(normalized)

                        # Extract single member safely into isolated temp path for inspection.
                        member_dst = temp_dir / f"member_{scanned_files:06d}.bin"
                        with zf.open(info, "r") as src_fh, member_dst.open("wb") as dst_fh:
                            shutil.copyfileobj(src_fh, dst_fh, length=_ZIP_COPY_CHUNK)
                        scanned_files += 1

                        try:
                            if is_sqlite_file(member_dst):
                                scanned_sqlite_files += 1
                                db_ok, db_errs, db_secrets, db_paths = _scan_sqlite_db(
                                    member_dst,
                                    normalized,
                                    custom_denylist,
                                    check_os_paths=enforce_os_paths,
                                )
                                if not db_ok:
                                    sqlite_errors.extend(db_errs)
                                secret_hits.extend(db_secrets)
                                if enforce_os_paths:
                                    os_path_hits.extend(db_paths)
                            else:
                                text_enc = _detect_file_text_encoding(member_dst)
                                if text_enc is not None:
                                    text, _had_bom = _read_decoded_text(member_dst, text_enc)
                                    for rule_id, preview in scan_secret_patterns(
                                        text, custom_denylist=custom_denylist
                                    ):
                                        secret_hits.append(
                                            f"{normalized}: [{rule_id}] {preview}"
                                        )
                                    if enforce_os_paths:
                                        for rule_id, preview in scan_os_home_paths(text):
                                            os_path_hits.append(
                                                f"{normalized}: [{rule_id}] {preview}"
                                            )
                                elif member_dst.suffix.lower() not in _BINARY_SKIP_EXTENSIONS:
                                    try:
                                        blob_sz = member_dst.stat().st_size
                                        if blob_sz <= _RAW_BINARY_SCAN_LIMIT_BYTES:
                                            raw_blob = member_dst.read_bytes()
                                            views: List[Tuple[str, str]] = [
                                                ("utf-8", raw_blob.decode("utf-8", errors="ignore"))
                                            ]
                                            if b"\x00" in raw_blob:
                                                for offset in (0, 1):
                                                    sliced = raw_blob[offset:]
                                                    even_len = len(sliced) & ~1
                                                    if even_len >= 4:
                                                        views.append(
                                                            (
                                                                "utf-16-le",
                                                                sliced[:even_len].decode(
                                                                    "utf-16-le", errors="ignore"
                                                                ),
                                                            )
                                                        )
                                                        views.append(
                                                            (
                                                                "utf-16-be",
                                                                sliced[:even_len].decode(
                                                                    "utf-16-be", errors="ignore"
                                                                ),
                                                            )
                                                        )
                                            for view_lbl, view_text in views:
                                                for rule_id, preview in scan_secret_patterns(
                                                    view_text, custom_denylist=custom_denylist
                                                ):
                                                    entry = (
                                                        f"{normalized}::<raw_{view_lbl}>: "
                                                        f"[{rule_id}] {preview}"
                                                    )
                                                    if entry not in secret_hits:
                                                        secret_hits.append(entry)
                                                if enforce_os_paths:
                                                    for rule_id, preview in scan_os_home_paths(
                                                        view_text
                                                    ):
                                                        entry = (
                                                            f"{normalized}::<raw_{view_lbl}>: "
                                                            f"[{rule_id}] {preview}"
                                                        )
                                                        if entry not in os_path_hits:
                                                            os_path_hits.append(entry)
                                    except OSError:
                                        pass
                        finally:
                            try:
                                member_dst.unlink(missing_ok=True)
                            except OSError:
                                pass
            except (zipfile.BadZipFile, OSError) as exc:
                gate_integrity_errors.append(f"Unable to read ZIP archive: {exc}")
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

        gates: List[AuditGateResult] = [
            AuditGateResult(
                gate_id="archive_integrity",
                passed=len(gate_integrity_errors) == 0,
                hits=len(gate_integrity_errors),
                detail=(
                    "ZIP structure, CRC, and checksums verified."
                    if not gate_integrity_errors
                    else f"{len(gate_integrity_errors)} archive integrity issue(s) found."
                ),
                samples=gate_integrity_errors[:_MAX_GATE_SAMPLES],
            ),
            AuditGateResult(
                gate_id="safety_excludes",
                passed=len(excluded_hits) == 0,
                hits=len(excluded_hits),
                detail=(
                    "Zero safety-excluded paths present in archive."
                    if not excluded_hits
                    else f"{len(excluded_hits)} safety-excluded path(s) present in archive."
                ),
                samples=excluded_hits[:_MAX_GATE_SAMPLES],
            ),
            AuditGateResult(
                gate_id="secrets_and_denylist",
                passed=len(secret_hits) == 0,
                hits=len(secret_hits),
                detail=(
                    "Zero secret tokens or custom denylist matches found."
                    if not secret_hits
                    else f"{len(secret_hits)} secret/denylist hit(s) detected."
                ),
                samples=secret_hits[:_MAX_GATE_SAMPLES],
            ),
            AuditGateResult(
                gate_id="sqlite_integrity",
                passed=len(sqlite_errors) == 0,
                hits=len(sqlite_errors),
                detail=(
                    f"All {scanned_sqlite_files} SQLite snapshot(s) passed integrity_check."
                    if not sqlite_errors
                    else f"{len(sqlite_errors)} SQLite integrity issue(s) detected."
                ),
                samples=sqlite_errors[:_MAX_GATE_SAMPLES],
            ),
            AuditGateResult(
                gate_id="os_home_paths",
                passed=(not enforce_os_paths) or len(os_path_hits) == 0,
                hits=len(os_path_hits) if enforce_os_paths else 0,
                detail=(
                    "Skipped fail-gate for OS home paths in scan_only mode."
                    if not enforce_os_paths
                    else (
                        "Zero residual OS user home paths detected."
                        if not os_path_hits
                        else f"{len(os_path_hits)} residual OS user home path(s) detected."
                    )
                ),
                samples=os_path_hits[:_MAX_GATE_SAMPLES] if enforce_os_paths else [],
            ),
        ]

        total_hits = sum(g.hits for g in gates)
        passed = all(g.passed for g in gates) and total_hits == 0
        return AuditReport(
            passed=passed,
            total_hits=total_hits,
            gates=gates,
            scanned_files=scanned_files,
            scanned_sqlite_files=scanned_sqlite_files,
            archive_sha256=archive_sha256,
            created_at_utc=format_utc_datetime(utc_now()),
            encrypted=encrypted,
        )

    def build(
        self,
        cfg: DeadmanConfig,
        workdir: Path,
        output_dir: Path,
        progress_cb: Optional[Callable[..., None]] = None,
    ) -> BuildResult:
        """Build a ZIP64 archive, optional AEAD envelope, split parts, checksums, and guide."""
        _emit_progress(progress_cb, "discover", "Scanning source folder")
        workdir_path = Path(workdir).resolve()
        output_path = Path(output_dir).resolve()
        source_root, planned, warnings, meta = self._plan_files(
            cfg,
            extra_paths=(workdir_path, output_path),
        )
        estimated_bytes = sum(item.size_bytes for item in planned)

        workdir_path.mkdir(parents=True, exist_ok=True)
        output_path.mkdir(parents=True, exist_ok=True)

        # Pre-flight disk headroom checks on both workdir and output_dir.
        for label, directory in (("workdir", workdir_path), ("output_dir", output_path)):
            ok_space, free_bytes, needed_bytes = check_free_disk_space(
                directory, estimated_bytes, multiplier=2.5
            )
            if not ok_space:
                raise DiskSpaceError(
                    errno.ENOSPC,
                    f"Insufficient free disk space in {label} '{directory}': "
                    f"need {needed_bytes} bytes, only {free_bytes} bytes available.",
                )

        encrypted = bool(cfg.archive.encryption_enabled)
        passphrase: Optional[str] = None
        if encrypted:
            passphrase = self._get_passphrase(cfg)
            if not passphrase:
                raise ValueError(
                    "Archive encryption is enabled, but passphrase secret "
                    f"'{cfg.archive.encryption_passphrase_key}' is not configured."
                )

        pii_mode = str(cfg.archive.folder.pii_mode or "scan_only")
        custom_denylist = list(cfg.archive.custom_denylist or [])
        redaction_manifest: List[RedactionEntry] = []

        temp_dir = Path(tempfile.mkdtemp(prefix="folder_build_", dir=str(workdir_path)))
        try:
            staging_dir = temp_dir / "staging"
            staging_dir.mkdir(parents=True, exist_ok=True)

            _emit_progress(progress_cb, "stage", f"Staging {len(planned)} file(s)")
            for item in planned:
                # Re-verify containment right before reading (TOCTOU defense).
                resolved_now = ensure_within_root(item.src_path, source_root)
                staged_dst = ensure_within_root(staging_dir / item.rel_posix, staging_dir)
                staged_dst.parent.mkdir(parents=True, exist_ok=True)

                if item.is_sqlite or is_sqlite_file(resolved_now):
                    safe_snapshot_sqlite(resolved_now, staged_dst)
                else:
                    shutil.copy2(resolved_now, staged_dst)

            if pii_mode == "scrub_and_audit":
                _emit_progress(progress_cb, "scrub", "Scrubbing secrets, denylist, and OS paths")
                for item in planned:
                    staged_file = staging_dir / item.rel_posix
                    if is_sqlite_file(staged_file):
                        _scrub_sqlite_file(
                            staged_file, item.rel_posix, custom_denylist, redaction_manifest
                        )
                    elif _is_likely_text_file(staged_file):
                        _scrub_text_file(
                            staged_file, item.rel_posix, custom_denylist, redaction_manifest
                        )

            archive_base_name = Path(cfg.archive.archive_name).name or "continuity-backup.zip"
            plain_zip_path = temp_dir / archive_base_name
            _emit_progress(progress_cb, "zip", f"Creating ZIP64 archive '{archive_base_name}'")
            self._write_zip64(staging_dir, planned, plain_zip_path)
            plain_zip_sha256 = compute_file_sha256(plain_zip_path)

            # Audit plaintext ZIP now while we have it directly in temp_dir.
            _emit_progress(progress_cb, "audit", "Running zero-leak audit on built archive")
            initial_audit = self._audit_plaintext_zip(
                plain_zip_path,
                cfg,
                temp_dir,
                encrypted=encrypted,
                archive_sha256=plain_zip_sha256,
                runtime_excluded_rels=meta.get("runtime_excluded_paths", ()),
            )

            decrypt_script_path: Optional[Path] = None
            if encrypted:
                assert passphrase is not None
                _emit_progress(progress_cb, "encrypt", "Encrypting archive with AEAD cipher")
                enc_name = (
                    archive_base_name
                    if archive_base_name.lower().endswith(".enc")
                    else f"{archive_base_name}.enc"
                )
                final_archive_path = output_path / enc_name
                cipher = self._get_cipher()
                cipher.encrypt_file(plain_zip_path, final_archive_path, passphrase)

                standalone_src = bundle_asset_path("crypto", "standalone_decrypt.py")
                if standalone_src.is_file():
                    decrypt_script_path = output_path / "decrypt_archive.py"
                    shutil.copyfile(standalone_src, decrypt_script_path)
            else:
                final_archive_path = output_path / archive_base_name
                shutil.move(str(plain_zip_path), str(final_archive_path))

            full_archive_name = final_archive_path.name
            full_archive_sha256 = compute_file_sha256(final_archive_path)

            _emit_progress(progress_cb, "split", "Checking archive split threshold")
            # Remove any stale split parts from earlier builds of the same archive name.
            for stale_part in output_path.glob(f"{full_archive_name}.part*"):
                if _PART_SUFFIX_RE.search(stale_part.name):
                    try:
                        stale_part.unlink(missing_ok=True)
                    except OSError:
                        pass

            archive_files, is_split = split_archive_if_needed(
                final_archive_path,
                max_single_mib=cfg.archive.max_single_file_mib,
                split_size_mib=cfg.archive.split_size_mib,
            )
            if is_split:
                try:
                    final_archive_path.unlink(missing_ok=True)
                except OSError:
                    pass

            checksums_name = Path(cfg.archive.checksums_name).name or "SHA256SUMS.txt"
            audit_report_name = Path(cfg.archive.audit_report_name).name or "audit-report.json"
            restore_guide_name = Path(cfg.archive.restore_guide_name).name or "RESTORE-GUIDE.md"

            checksums_path = output_path / checksums_name
            audit_report_path = output_path / audit_report_name
            restore_guide_path = output_path / restore_guide_name

            checksum_targets: List[Path] = list(archive_files)
            if decrypt_script_path is not None and decrypt_script_path.is_file():
                checksum_targets.append(decrypt_script_path)

            write_checksums_file(
                checksums_path,
                checksum_targets,
                full_archive_name=full_archive_name if is_split else None,
                full_archive_sha256=full_archive_sha256 if is_split else None,
            )

            created_utc = format_utc_datetime(utc_now()) or ""
            guide_md = generate_folder_restore_guide(
                lang=cfg.profile.language,
                brand_name=cfg.profile.brand_name,
                archive_name=full_archive_name,
                archive_files=archive_files,
                is_split=is_split,
                encrypted=encrypted,
                checksums_name=checksums_name,
                pii_mode=pii_mode,
                file_count=len(planned),
                sqlite_count=int(meta["sqlite_count"]),
                redaction_manifest=redaction_manifest,
                warnings=warnings,
                created_at_utc=created_utc,
            )
            _atomic_write_text(restore_guide_path, guide_md)

            initial_audit.archive_sha256 = full_archive_sha256
            _atomic_write_text(
                audit_report_path,
                json.dumps(initial_audit.to_dict(), indent=2, ensure_ascii=False) + "\n",
            )

            encrypted_files: List[Path] = list(archive_files) if encrypted else []
            artifacts: List[Path] = list(archive_files)

            stats: Dict[str, Any] = {
                "file_count": len(planned),
                "excluded_count": meta["excluded_count"],
                "sqlite_count": meta["sqlite_count"],
                "blocked_symlinks": list(meta["blocked_symlinks"]),
                "warnings": list(warnings),
                "pii_mode": pii_mode,
                "full_archive_name": full_archive_name,
                "full_archive_sha256": full_archive_sha256,
                "plaintext_zip_sha256": plain_zip_sha256,
                "part_count": len(archive_files),
                "redaction_count": len(redaction_manifest),
                "audit_passed": initial_audit.passed,
            }

            _emit_progress(progress_cb, "done", f"Built {full_archive_name}")
            return BuildResult(
                adapter_id=self.adapter_id,
                artifacts=artifacts,
                primary_archive=archive_files[0],
                is_split=is_split,
                encrypted=bool(encrypted_files),
                checksums_path=checksums_path,
                audit_report_path=audit_report_path,
                restore_guide_path=restore_guide_path,
                redaction_manifest=redaction_manifest,
                stats=stats,
            )
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def _materialize_zip_for_inspection(
        self,
        result: BuildResult,
        cfg: DeadmanConfig,
        temp_dir: Path,
    ) -> Tuple[Optional[Path], str, List[str], Dict[str, Any]]:
        """Verify checksums, reassemble split parts, and decrypt if encrypted.

        Returns ``(zip_path_or_none, archive_sha256, errors, checks)``.
        """
        errors: List[str] = []
        checks: Dict[str, Any] = {
            "checksums_present": False,
            "checksums_matched": False,
            "reassembled": False,
            "decrypted": False,
        }
        expected_hashes: Dict[str, str] = {}

        if result.checksums_path.is_file():
            checks["checksums_present"] = True
            expected_hashes = parse_checksums_file(result.checksums_path)
        else:
            errors.append(f"Missing checksums file: {result.checksums_path}")

        checksum_all_ok = bool(expected_hashes)
        archive_sha256 = ""
        materialized_archive: Optional[Path] = None

        if result.is_split:
            parts = _extract_archive_parts(result)
            if not parts:
                errors.append("Split archive flag is True, but no .partNNN files were found.")
                return None, "", errors, checks

            for part in parts:
                if not part.is_file():
                    errors.append(f"Missing split archive part: {part}")
                    checksum_all_ok = False
                    continue
                actual = compute_file_sha256(part)
                expected = expected_hashes.get(part.name)
                if not expected:
                    errors.append(f"Part '{part.name}' is missing from SHA256SUMS.txt.")
                    checksum_all_ok = False
                elif not hmac.compare_digest(actual, expected):
                    errors.append(f"SHA-256 mismatch for part '{part.name}'.")
                    checksum_all_ok = False

            if not errors:
                full_name = _full_archive_name_for_result(result, parts)
                reassembled_path = temp_dir / full_name
                reassemble_split_archive(parts, reassembled_path)
                checks["reassembled"] = True
                archive_sha256 = compute_file_sha256(reassembled_path)
                expected_full = expected_hashes.get(full_name)
                if not expected_full:
                    errors.append(
                        f"Reassembled archive '{full_name}' is missing from SHA256SUMS.txt."
                    )
                    checksum_all_ok = False
                elif not hmac.compare_digest(archive_sha256, expected_full):
                    errors.append(f"SHA-256 mismatch for reassembled archive '{full_name}'.")
                    checksum_all_ok = False
                materialized_archive = reassembled_path
        else:
            primary = Path(result.primary_archive)
            if not primary.is_file():
                errors.append(f"Primary archive file does not exist: {primary}")
                return None, "", errors, checks
            archive_sha256 = compute_file_sha256(primary)
            expected = expected_hashes.get(primary.name)
            if not expected:
                errors.append(f"Archive '{primary.name}' is missing from SHA256SUMS.txt.")
                checksum_all_ok = False
            elif not hmac.compare_digest(archive_sha256, expected):
                errors.append(f"SHA-256 mismatch for archive '{primary.name}'.")
                checksum_all_ok = False
            materialized_archive = primary

        # Verify any extra checksummed helper files (e.g. decrypt_archive.py) alongside checksums.
        checked_names: Set[str] = set()
        if result.is_split:
            parts_for_names = _extract_archive_parts(result)
            checked_names.update(p.name for p in parts_for_names)
            if parts_for_names:
                checked_names.add(_full_archive_name_for_result(result, parts_for_names))
        elif result.primary_archive is not None:
            checked_names.add(Path(result.primary_archive).name)

        base_dir = result.checksums_path.parent
        for fname, expected_digest in expected_hashes.items():
            if fname in checked_names:
                continue
            if "/" in fname or "\\" in fname or Path(fname).name != fname:
                errors.append(f"Unsafe checksummed helper filename: '{fname}'")
                checksum_all_ok = False
                continue
            helper_path = base_dir / fname
            if not helper_path.is_file():
                errors.append(f"Missing checksummed artifact: {fname}")
                checksum_all_ok = False
            elif not hmac.compare_digest(compute_file_sha256(helper_path), expected_digest):
                errors.append(f"SHA-256 mismatch for artifact '{fname}'.")
                checksum_all_ok = False

        checks["checksums_matched"] = checksum_all_ok and len(errors) == 0

        if materialized_archive is None:
            return None, archive_sha256, errors, checks

        if result.encrypted or is_encrypted_envelope(materialized_archive):
            if not is_encrypted_envelope(materialized_archive):
                errors.append("Archive is marked encrypted, but lacks valid ADME1 envelope magic.")
                return None, archive_sha256, errors, checks
            try:
                inspect_envelope(materialized_archive)
            except Exception as exc:
                errors.append(f"Invalid encrypted envelope header: {exc}")
                return None, archive_sha256, errors, checks

            passphrase = self._get_passphrase(cfg)
            if not passphrase:
                errors.append(
                    "Encrypted archive requires passphrase secret "
                    f"'{cfg.archive.encryption_passphrase_key}' for audit/verification."
                )
                return None, archive_sha256, errors, checks

            decrypted_zip = temp_dir / "decrypted.zip"
            try:
                cipher = self._get_cipher()
                cipher.decrypt_file(materialized_archive, decrypted_zip, passphrase)
                checks["decrypted"] = True
            except Exception as exc:
                errors.append(f"Archive decryption failed: {exc}")
                return None, archive_sha256, errors, checks
            return decrypted_zip, archive_sha256, errors, checks

        return materialized_archive, archive_sha256, errors, checks

    def audit(self, result: BuildResult, cfg: DeadmanConfig, workdir: Path) -> AuditReport:
        """Independently audit the built archive on disk and write ``audit-report.json``."""
        workdir_path = Path(workdir).resolve()
        workdir_path.mkdir(parents=True, exist_ok=True)
        temp_dir = Path(tempfile.mkdtemp(prefix="folder_audit_run_", dir=str(workdir_path)))
        try:
            zip_path, archive_sha256, prep_errors, _checks = self._materialize_zip_for_inspection(
                result, cfg, temp_dir
            )
            if zip_path is None:
                gate = AuditGateResult(
                    gate_id="archive_integrity",
                    passed=False,
                    hits=max(1, len(prep_errors)),
                    detail="Unable to materialize archive for audit.",
                    samples=prep_errors[:_MAX_GATE_SAMPLES],
                )
                report = AuditReport(
                    passed=False,
                    total_hits=gate.hits,
                    gates=[gate],
                    scanned_files=0,
                    scanned_sqlite_files=0,
                    archive_sha256=archive_sha256,
                    created_at_utc=format_utc_datetime(utc_now()),
                    encrypted=result.encrypted,
                )
            else:
                report = self._audit_plaintext_zip(
                    zip_path,
                    cfg,
                    temp_dir,
                    encrypted=result.encrypted,
                    archive_sha256=archive_sha256,
                    integrity_errors=prep_errors,
                )

            if result.audit_report_path:
                _atomic_write_text(
                    result.audit_report_path,
                    json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
                )
            return report
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def verify_restore(
        self,
        result: BuildResult,
        cfg: DeadmanConfig,
        workdir: Path,
    ) -> VerifyResult:
        """Execute a sandboxed restore drill verifying checksums, reassembly, CRC, and SQLite."""
        workdir_path = Path(workdir).resolve()
        workdir_path.mkdir(parents=True, exist_ok=True)
        temp_dir = Path(tempfile.mkdtemp(prefix="folder_verify_", dir=str(workdir_path)))
        try:
            zip_path, archive_sha256, errors, checks = self._materialize_zip_for_inspection(
                result, cfg, temp_dir
            )
            checks["archive_sha256"] = archive_sha256
            checks["zip_crc_ok"] = False
            checks["extracted_files"] = 0
            checks["sqlite_checked"] = 0

            if zip_path is not None:
                extract_root = temp_dir / "extracted"
                extract_root.mkdir(parents=True, exist_ok=True)
                try:
                    with zipfile.ZipFile(zip_path, mode="r") as zf:
                        bad_member = zf.testzip()
                        if bad_member is not None:
                            errors.append(
                                f"ZIP CRC check failed on member '{bad_member}'."
                            )
                        else:
                            checks["zip_crc_ok"] = True

                        extracted_count = 0
                        sqlite_checked = 0
                        for info in zf.infolist():
                            if info.is_dir():
                                continue
                            normalized = info.filename.replace("\\", "/")
                            if normalized.startswith("/") or ".." in Path(normalized).parts:
                                errors.append(f"Refused unsafe Zip-Slip member '{normalized}'.")
                                continue
                            target_file = ensure_within_root(
                                extract_root / normalized, extract_root
                            )
                            target_file.parent.mkdir(parents=True, exist_ok=True)
                            with zf.open(info, "r") as src_fh, target_file.open("wb") as dst_fh:
                                shutil.copyfileobj(src_fh, dst_fh, length=_ZIP_COPY_CHUNK)
                            extracted_count += 1

                            if is_sqlite_file(target_file):
                                sqlite_checked += 1
                                conn = sqlite3.connect(
                                    f"{target_file.resolve().as_uri()}?mode=ro",
                                    uri=True,
                                    timeout=5.0,
                                )
                                try:
                                    ic = [
                                        str(r[0])
                                        for r in conn.execute("PRAGMA integrity_check").fetchall()
                                    ]
                                    if ic != ["ok"]:
                                        errors.append(
                                            f"SQLite integrity check failed for "
                                            f"'{normalized}': {ic}"
                                        )
                                finally:
                                    conn.close()

                        checks["extracted_files"] = extracted_count
                        checks["sqlite_checked"] = sqlite_checked
                except (zipfile.BadZipFile, SecurityPathError, OSError, sqlite3.Error) as exc:
                    errors.append(f"Restore verification failed during extraction: {exc}")

            passed = len(errors) == 0
            detail = (
                f"Restore drill passed: verified {checks['extracted_files']} file(s) "
                f"and {checks['sqlite_checked']} SQLite database(s)."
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


# Self-register on import without introducing circular imports.
register_adapter("folder", FolderAdapter)

__all__ = [
    "DEFAULT_EXCLUDED_DIR_NAMES",
    "DEFAULT_EXCLUDED_FILE_GLOBS",
    "FolderAdapter",
    "generate_folder_restore_guide",
    "is_default_safety_excluded",
]
