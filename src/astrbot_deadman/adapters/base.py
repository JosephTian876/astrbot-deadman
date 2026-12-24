"""Shared archive adapter utilities, security guards, SQLite snapshotting, and registry.

Clean-room toolkit shared by both ``FolderAdapter`` and ``AstrBotAdapter`` (as well as
third-party community adapters) without introducing circular imports.
"""

from __future__ import annotations

import hashlib
import importlib
import math
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Type, Union

from astrbot_deadman.core.interfaces import ArchiveAdapter

SQLITE_MAGIC: bytes = b"SQLite format 3\x00"
HASH_CHUNK_SIZE: int = 1024 * 1024  # 1 MiB
SPLIT_CHUNK_SIZE: int = 4 * 1024 * 1024  # 4 MiB

AdapterFactory = Union[
    Type[ArchiveAdapter],
    Callable[..., ArchiveAdapter],
    ArchiveAdapter,
]


class SecurityPathError(ValueError):
    """Raised when a path or symlink resolves outside its allowed root directory."""


class DiskSpaceError(OSError):
    """Raised when target storage lacks required free space for safe archive building."""


def _strip_win_device_prefix(raw: str) -> str:
    """Strip Windows extended-length (``\\\\?\\``) and NT (``\\??\\``) path prefixes."""
    for prefix in ("\\\\?\\", "\\??\\"):
        if raw.startswith(prefix):
            rest = raw[len(prefix) :]
            if rest[:4].upper() == "UNC\\":
                return "\\\\" + rest[4:]
            return rest
    return raw


def _resolve_normalized(path: Union[str, Path]) -> Path:
    """Resolve ``path`` and strip any Windows extended-length prefix for safe comparison."""
    cleaned = Path(_strip_win_device_prefix(str(path)))
    resolved = cleaned.resolve(strict=False)
    resolved_str = str(resolved)
    stripped = _strip_win_device_prefix(resolved_str)
    return Path(stripped) if stripped != resolved_str else resolved


def _is_within_root(target: Path, root_resolved: Path) -> bool:
    try:
        target.relative_to(root_resolved)
        return True
    except ValueError:
        return False


def is_junction(path: Union[str, os.PathLike[str], os.DirEntry[str]]) -> bool:
    """Return True if ``path`` is a Windows NTFS directory junction (Python 3.10+).

    Uses ``os.path.isjunction`` when available (Python 3.12+), respects monkeypatched
    ``Path.is_junction`` / ``DirEntry.is_junction`` helpers, and falls back on Windows
    Python 3.10/3.11 to ``os.lstat(path).st_reparse_tag == IO_REPARSE_TAG_MOUNT_POINT``.
    """
    try:
        if isinstance(path, os.DirEntry):
            fs_path: Union[str, Path] = Path(path.path)
            entry_junc = getattr(path, "is_junction", None)
            if callable(entry_junc):
                try:
                    if entry_junc():
                        return True
                except TypeError:
                    pass
        else:
            p_obj = path if isinstance(path, Path) else Path(path)
            fs_path = p_obj
            path_junc = getattr(p_obj, "is_junction", None)
            if callable(path_junc):
                try:
                    if path_junc():
                        return True
                except TypeError:
                    pass

        os_isjunction = getattr(os.path, "isjunction", None)
        if callable(os_isjunction):
            return bool(os_isjunction(fs_path))

        if sys.platform == "win32":
            st = os.lstat(fs_path)
            mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
            if getattr(st, "st_reparse_tag", 0) == mount_tag:
                return True
            file_attrs = getattr(st, "st_file_attributes", 0)
            reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            if (file_attrs & reparse_attr) and not stat.S_ISLNK(st.st_mode):
                return bool(stat.S_ISDIR(st.st_mode))
        return False
    except (OSError, ValueError):
        return False


def is_symlink_or_junction(path: Union[str, os.PathLike[str], os.DirEntry[str]]) -> bool:
    """Return True if ``path`` is a symlink or a Windows NTFS directory junction (Python 3.10+)."""
    try:
        if isinstance(path, os.DirEntry):
            if path.is_symlink():
                return True
        else:
            p_obj = path if isinstance(path, Path) else Path(path)
            if p_obj.is_symlink():
                return True
    except (OSError, ValueError):
        return False
    return is_junction(path)


def ensure_within_root(candidate: Path, root: Path) -> Path:
    """Strictly validate that ``candidate`` resolves inside ``root`` (anti-symlink-escape).

    Resolves all path segments and symlinks with ``resolve(strict=False)`` and verifies
    containment inside the canonicalized ``root``. Also inspects dangling symlink targets
    directly via ``os.readlink`` so broken symlinks pointing outside ``root`` cannot slip
    past platform-specific ``resolve()`` behavior. Normalizes Windows ``\\\\?\\`` and
    ``\\\\?\\UNC\\`` extended path prefixes returned by elevated ``os.readlink()``.

    Raises:
        SecurityPathError: If ``candidate`` or any symlink along it points outside ``root``.
    """
    root_resolved = _resolve_normalized(root)
    cand_path = Path(candidate)
    candidate_resolved = _resolve_normalized(cand_path)

    if not _is_within_root(candidate_resolved, root_resolved):
        raise SecurityPathError(
            f"Path '{cand_path}' resolves outside root directory '{root_resolved}'."
        )

    # Guard against dangling symlinks anywhere on the candidate path (or its ancestors
    # beneath root) whose raw link target points outside root.
    check_nodes: List[Path] = [cand_path]
    for parent in cand_path.parents:
        check_nodes.append(parent)
        if _resolve_normalized(parent) == root_resolved:
            break

    for node in check_nodes:
        if not is_symlink_or_junction(node):
            continue
        try:
            raw_target = Path(_strip_win_device_prefix(os.readlink(node)))
        except OSError as exc:
            raise SecurityPathError(
                f"Unable to read symlink target for '{node}': {exc}"
            ) from exc
        if raw_target.is_absolute():
            link_resolved = _resolve_normalized(raw_target)
        else:
            parent_resolved = _resolve_normalized(node.parent)
            link_resolved = _resolve_normalized(parent_resolved / raw_target)
        if not _is_within_root(link_resolved, root_resolved):
            raise SecurityPathError(
                f"Symlink '{node}' escapes root directory '{root_resolved}'."
            )

    return candidate_resolved


def _is_plausible_utf16_sample(data: bytes, encoding: str) -> bool:
    """Return True if an even-length byte sample decodes cleanly as printable text."""
    even_len = len(data) & ~1
    if even_len < 4:
        return False
    try:
        decoded = data[:even_len].decode(encoding, errors="strict")
    except UnicodeDecodeError:
        return False
    if not decoded:
        return False
    printable = sum(
        1
        for ch in decoded
        if ch in ("\t", "\n", "\r") or (ord(ch) >= 32 and ch.isprintable())
    )
    return (printable / len(decoded)) >= 0.85


def detect_text_encoding(sample: bytes) -> Optional[str]:
    """Detect UTF-8, UTF-16LE/BE, or UTF-32LE/BE text encoding from a header sample.

    Recognizes UTF-16/UTF-32 BOMs as well as BOM-less alternating-NUL UTF-16LE/BE
    text so UTF-16 files can never silently bypass secret or PII scanning. Returns
    ``None`` for SQLite headers and arbitrary binary blobs containing NUL bytes.
    """
    if not sample:
        return "utf-8"
    if sample.startswith(SQLITE_MAGIC):
        return None
    if sample.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32-le"
    if sample.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32-be"
    if sample.startswith(b"\xff\xfe"):
        return "utf-16-le"
    if sample.startswith(b"\xfe\xff"):
        return "utf-16-be"
    if b"\x00" not in sample:
        return "utf-8"

    probe = sample[:4096]
    even_len = len(probe) & ~1
    if even_len < 4:
        return None
    pairs = even_len // 2
    even_bytes = probe[0:even_len:2]
    odd_bytes = probe[1:even_len:2]

    le_ascii = 0
    be_ascii = 0
    zero_zero = 0
    for eb, ob in zip(even_bytes, odd_bytes, strict=True):
        if eb == 0 and ob == 0:
            zero_zero += 1
        elif ob == 0 and (eb in (9, 10, 13) or 32 <= eb <= 126):
            le_ascii += 1
        elif eb == 0 and (ob in (9, 10, 13) or 32 <= ob <= 126):
            be_ascii += 1

    if (zero_zero / pairs) >= 0.05:
        return None

    min_hits = 2 if pairs <= 4 else 3
    if le_ascii >= min_hits and le_ascii > be_ascii * 2:
        if (le_ascii / pairs) >= 0.25 or _is_plausible_utf16_sample(probe, "utf-16-le"):
            return "utf-16-le"
    if be_ascii >= min_hits and be_ascii > le_ascii * 2:
        if (be_ascii / pairs) >= 0.25 or _is_plausible_utf16_sample(probe, "utf-16-be"):
            return "utf-16-be"
    return None


def is_sqlite_file(path: Path) -> bool:
    """Return True if ``path`` is a regular file beginning with the SQLite 3 magic header."""
    target = Path(path)
    try:
        if not target.is_file():
            return False
        with target.open("rb") as fh:
            header = fh.read(len(SQLITE_MAGIC))
        return header == SQLITE_MAGIC
    except OSError:
        return False


def safe_snapshot_sqlite(src: Path, dst: Path, timeout: float = 5.0) -> None:
    """Create a consistent standalone snapshot of a live (possibly WAL-mode) SQLite DB.

    Connects strictly read-only via SQLite URI (``mode=ro``) with ``PRAGMA busy_timeout``
    and uses ``src_conn.backup(dst_conn)`` into an atomic temporary file before replacing
    ``dst``, avoiding corruption or prolonged write locks on live applications.
    """
    src_path = Path(src).resolve()
    dst_path = Path(dst)

    if not src_path.is_file():
        raise FileNotFoundError(f"SQLite source file not found: {src_path}")

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    timeout_sec = max(0.0, float(timeout))
    timeout_ms = int(timeout_sec * 1000)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dst_path.name}.",
        suffix=".sqlite.tmp",
        dir=str(dst_path.parent),
    )
    os.close(fd)
    tmp_path = Path(tmp_name)

    src_conn: Optional[sqlite3.Connection] = None
    dst_conn: Optional[sqlite3.Connection] = None
    try:
        src_uri = f"{src_path.as_uri()}?mode=ro"
        src_conn = sqlite3.connect(src_uri, uri=True, timeout=timeout_sec)
        src_conn.execute(f"PRAGMA busy_timeout = {timeout_ms}")
        src_conn.execute("PRAGMA query_only = ON")

        dst_conn = sqlite3.connect(str(tmp_path), timeout=timeout_sec)
        dst_conn.execute(f"PRAGMA busy_timeout = {timeout_ms}")

        src_conn.backup(dst_conn, pages=256, sleep=0.02)
        dst_conn.commit()
    except BaseException:
        if dst_conn is not None:
            try:
                dst_conn.close()
            except sqlite3.Error:
                pass
            dst_conn = None
        if src_conn is not None:
            try:
                src_conn.close()
            except sqlite3.Error:
                pass
            src_conn = None
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                Path(f"{tmp_path}{suffix}").unlink(missing_ok=True)
            except OSError:
                pass
        raise
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()

    # Clean up any journal sidecars if SQLite left them around, then replace atomically.
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            Path(f"{tmp_path}{suffix}").unlink(missing_ok=True)
        except OSError:
            pass

    last_exc: Optional[OSError] = None
    for attempt in range(4):
        try:
            os.replace(tmp_path, dst_path)
            last_exc = None
            break
        except PermissionError as exc:
            last_exc = exc
            time.sleep(0.02 * (attempt + 1))
    if last_exc is not None:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise last_exc


def compute_file_sha256(path: Path) -> str:
    """Compute the lowercase hex SHA-256 digest of ``path`` using 1 MiB streaming reads."""
    target = Path(path)
    hasher = hashlib.sha256()
    with target.open("rb") as fh:
        while True:
            chunk = fh.read(HASH_CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def check_free_disk_space(
    target_dir: Path,
    required_bytes: int,
    multiplier: float = 2.5,
) -> Tuple[bool, int, int]:
    """Verify sufficient free disk space on the volume containing ``target_dir``.

    Returns:
        ``(has_enough_space, free_bytes, needed_bytes)`` where
        ``needed_bytes = ceil(max(0, required_bytes) * multiplier)``.
    """
    if multiplier < 0:
        raise ValueError(f"multiplier must be non-negative, got {multiplier!r}")

    probe = Path(target_dir).expanduser().resolve(strict=False)
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            break
        probe = parent

    free_bytes = int(shutil.disk_usage(probe).free)
    needed_bytes = int(math.ceil(max(0, int(required_bytes)) * float(multiplier)))
    return (free_bytes >= needed_bytes, free_bytes, needed_bytes)


def split_archive_if_needed(
    archive_path: Path,
    max_single_mib: int = 1800,
    split_size_mib: int = 1800,
) -> Tuple[List[Path], bool]:
    """Split ``archive_path`` into ``.part001``, ``.part002``, ... when over threshold.

    Uses streaming 4 MiB chunk I/O for constant memory footprint. If the file size does not
    exceed ``max_single_mib * 1024 * 1024`` bytes, returns ``([archive_path], False)``.
    """
    archive = Path(archive_path)
    if not archive.is_file():
        raise FileNotFoundError(f"Archive file not found: {archive}")
    if max_single_mib <= 0 or split_size_mib <= 0:
        raise ValueError("max_single_mib and split_size_mib must be positive.")

    max_bytes = int(max_single_mib * 1024 * 1024)
    split_bytes = int(split_size_mib * 1024 * 1024)
    total_size = archive.stat().st_size

    if total_size <= max_bytes:
        return ([archive], False)

    parts: List[Path] = []
    part_index = 1
    try:
        with archive.open("rb") as src_fh:
            while True:
                first_read = min(SPLIT_CHUNK_SIZE, split_bytes)
                chunk = src_fh.read(first_read)
                if not chunk:
                    break

                part_path = archive.with_name(f"{archive.name}.part{part_index:03d}")
                with part_path.open("wb") as part_fh:
                    part_fh.write(chunk)
                    written = len(chunk)
                    while written < split_bytes:
                        to_read = min(SPLIT_CHUNK_SIZE, split_bytes - written)
                        buf = src_fh.read(to_read)
                        if not buf:
                            break
                        part_fh.write(buf)
                        written += len(buf)
                    part_fh.flush()
                    os.fsync(part_fh.fileno())

                parts.append(part_path)
                part_index += 1
    except BaseException:
        for created in parts:
            try:
                created.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    return (parts, True)


def reassemble_split_archive(parts: Sequence[Path], dst: Path) -> Path:
    """Reassemble ordered ``.partNNN`` files into ``dst`` via atomic 4 MiB streaming."""
    if not parts:
        raise ValueError("At least one split part is required to reassemble an archive.")

    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dst_path.name}.",
        suffix=".reassemble.tmp",
        dir=str(dst_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out_fh:
            for part in parts:
                part_path = Path(part)
                if not part_path.is_file():
                    raise FileNotFoundError(f"Split archive part not found: {part_path}")
                with part_path.open("rb") as in_fh:
                    while True:
                        buf = in_fh.read(SPLIT_CHUNK_SIZE)
                        if not buf:
                            break
                        out_fh.write(buf)
            out_fh.flush()
            os.fsync(out_fh.fileno())
        os.replace(tmp_path, dst_path)
        tmp_path = None  # type: ignore[assignment]
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    return dst_path


def write_checksums_file(
    checksums_path: Path,
    artifacts: List[Path],
    full_archive_name: Optional[str] = None,
    full_archive_sha256: Optional[str] = None,
) -> Path:
    """Write a GNU ``sha256sum``-compatible ``SHA256SUMS.txt`` atomically.

    When an archive has been split into parts, pass ``full_archive_name`` and
    ``full_archive_sha256`` so the file records both per-part digests and the
    reassembled full archive digest.
    """
    target = Path(checksums_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target_resolved = target.resolve(strict=False)

    lines: List[str] = []
    seen_names: set[str] = set()

    for item in artifacts:
        artifact = Path(item)
        if artifact.resolve(strict=False) == target_resolved:
            continue
        if artifact.name in seen_names:
            continue
        digest = compute_file_sha256(artifact)
        lines.append(f"{digest}  {artifact.name}")
        seen_names.add(artifact.name)

    if full_archive_name and full_archive_sha256:
        clean_name = Path(full_archive_name).name
        clean_hash = full_archive_sha256.strip().lower()
        if clean_name and clean_name not in seen_names:
            lines.append("# Reassembled full archive")
            lines.append(f"{clean_hash}  {clean_name}")
            seen_names.add(clean_name)

    content = ("\n".join(lines) + "\n") if lines else ""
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


_CHECKSUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")


def parse_checksums_file(checksums_path: Path) -> Dict[str, str]:
    """Parse a ``SHA256SUMS.txt`` file into ``{filename: sha256_lower}``."""
    target = Path(checksums_path)
    mapping: Dict[str, str] = {}
    for raw_line in target.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _CHECKSUM_LINE_RE.match(line)
        if match:
            digest = match.group(1).lower()
            filename = match.group(2).strip()
            mapping[filename] = digest
    return mapping


# ---------------------------------------------------------------------------
# High-precision secret & PII pattern scanner / scrubber
# ---------------------------------------------------------------------------
# Token prefixes are split via string concatenation so this source file never
# self-triggers repository credential leak scanners.

SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "openai_anthropic_key",
        re.compile(
            r"(?<![A-Za-z0-9_-])"
            + "sk"
            + r"-(?:proj-|ant-(?:api\d+-)?|svcacct-|live-|test-)?"
            + r"[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "google_api_key",
        re.compile(r"(?<![A-Za-z0-9_-])" + "AI" + r"za[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
    ),
    (
        "github_classic_token",
        re.compile(r"(?<![A-Za-z0-9_])" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    ),
    (
        "github_fine_grained_pat",
        re.compile(r"(?<![A-Za-z0-9_])" + "github_" + r"pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])"),
    ),
    (
        "slack_token",
        re.compile(r"(?<![A-Za-z0-9_-])" + "xo" + r"x[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9_-])"),
    ),
    (
        "telegram_bot_token",
        re.compile(r"(?<![A-Za-z0-9_:-])\d{8,12}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
    ),
    (
        "aws_access_key_id",
        re.compile(r"(?<![A-Za-z0-9])" + "AK" + r"IA[0-9A-Z]{16}(?![A-Za-z0-9])"),
    ),
    (
        "lark_app_id",
        re.compile(r"(?<![A-Za-z0-9_])" + "cli" + r"_[a-fA-F0-9]{12,32}(?![A-Za-z0-9_])"),
    ),
    (
        "huggingface_token",
        re.compile(r"(?<![A-Za-z0-9_])" + "hf" + r"_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    ),
    (
        "jwt_token",
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?" + "PRIVATE" + r" KEY-----"
        ),
    ),
    (
        "url_credentials",
        re.compile(r"https?://[^/\s:@\"'<>]{1,64}:[^/\s@\"'<>]{1,128}@[^\s\"'<>]+"),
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
        re.compile(r"open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9-]{20,}"),
    ),
    (
        "dingtalk_webhook",
        re.compile(r"oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9]{20,}"),
    ),
    (
        "wecom_webhook",
        re.compile(r"qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9-]{20,}"),
    ),
)

PEM_BLOCK_PATTERN: re.Pattern[str] = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?"
    + "PRIVATE"
    + r" KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?"
    + "PRIVATE"
    + r" KEY-----"
)

OS_HOME_PATH_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "windows_user_path",
        re.compile(r"(?i)[A-Za-z]:(?:\\+|/)Users(?:\\+|/)([A-Za-z0-9._-]+)"),
    ),
    (
        "macos_user_path",
        re.compile(r"(?<![A-Za-z0-9_])/Users/([A-Za-z0-9._-]+)"),
    ),
    (
        "linux_user_path",
        re.compile(r"(?<![A-Za-z0-9_])/home/([A-Za-z0-9._-]+)"),
    ),
)


def mask_secret_preview(value: str, rule_id: str = "") -> str:
    """Return a strictly masked preview that NEVER reveals the raw secret value."""
    if not value:
        return "****"
    if rule_id == "pem_private_key":
        return "-----BEGIN *** PRIVATE KEY-----"
    if rule_id == "url_credentials":
        scheme = "https" if value.lower().startswith("https://") else "http"
        return f"{scheme}://***:***@<redacted>"
    if rule_id == "custom_denylist":
        return f"***(denylist,len={len(value)})"
    if rule_id.endswith("_webhook"):
        return f"{rule_id}://***(len={len(value)})"
    if len(value) >= 14:
        return f"{value[:3]}****...{value[-2:]}"
    return f"***(len={len(value)})"


def scan_secret_patterns(
    text: str,
    custom_denylist: Sequence[str] = (),
) -> List[Tuple[str, str]]:
    """Scan ``text`` for high-precision secret tokens and custom denylist words.

    Returns a list of ``(rule_id, masked_preview)`` tuples. Raw matched secrets are
    NEVER returned in ``masked_preview``.
    """
    if not text:
        return []

    hits: List[Tuple[str, str]] = []

    for rule_id, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            hits.append((rule_id, mask_secret_preview(match.group(0), rule_id=rule_id)))

    # Deduplicate and sort longest-first so shorter substrings don't double-report awkwardly.
    cleaned_terms: List[str] = []
    seen_terms: set[str] = set()
    for raw_term in custom_denylist:
        term = str(raw_term).strip()
        if not term:
            continue
        lower = term.lower()
        if lower not in seen_terms:
            seen_terms.add(lower)
            cleaned_terms.append(term)
    cleaned_terms.sort(key=len, reverse=True)

    if cleaned_terms:
        text_lower = text.lower()
        for term in cleaned_terms:
            needle = term.lower()
            start = 0
            while True:
                idx = text_lower.find(needle, start)
                if idx == -1:
                    break
                matched_slice = text[idx : idx + len(needle)]
                hits.append(
                    (
                        "custom_denylist",
                        mask_secret_preview(matched_slice, rule_id="custom_denylist"),
                    )
                )
                start = idx + len(needle)

    return hits


def scan_os_home_paths(text: str) -> List[Tuple[str, str]]:
    """Scan ``text`` for OS user home paths, returning masked ``(rule_id, preview)`` hits."""
    if not text:
        return []
    hits: List[Tuple[str, str]] = []
    for rule_id, pattern in OS_HOME_PATH_PATTERNS:
        for _match in pattern.finditer(text):
            hits.append((rule_id, f"<OS_HOME_PATH:{rule_id}>"))
    return hits


def scrub_secret_patterns(
    text: str,
    custom_denylist: Sequence[str] = (),
    *,
    scrub_os_paths: bool = False,
) -> Tuple[str, List[str]]:
    """Redact detected secret patterns, custom denylist terms, and optionally OS home paths.

    Returns:
        ``(scrubbed_text, reasons)`` where ``reasons`` is the ordered list of unique rule IDs
        that triggered a replacement.
    """
    if not text:
        return text, []

    result = text
    reasons: List[str] = []

    def _record(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    # 1. Scrub full multi-line PEM private key blocks first so key body is also removed.
    result, pem_count = PEM_BLOCK_PATTERN.subn("[REDACTED:pem_private_key]", result)
    if pem_count > 0:
        _record("pem_private_key")

    # 2. Scrub structured secret token patterns.
    for rule_id, pattern in SECRET_PATTERNS:
        replacement = f"[REDACTED:{rule_id}]"
        result, count = pattern.subn(replacement, result)
        if count > 0:
            _record(rule_id)

    # 3. Scrub custom denylist terms (case-insensitive, longest first).
    cleaned_terms = sorted(
        {str(term).strip() for term in custom_denylist if str(term).strip()},
        key=len,
        reverse=True,
    )
    for term in cleaned_terms:
        pattern = re.compile(re.escape(term), re.IGNORECASE)
        result, count = pattern.subn("[REDACTED:custom_denylist]", result)
        if count > 0:
            _record("custom_denylist")

    # 4. Optionally scrub OS user home paths.
    if scrub_os_paths:
        for rule_id, pattern in OS_HOME_PATH_PATTERNS:
            result, count = pattern.subn("<USER_HOME>", result)
            if count > 0:
                _record(rule_id)

    return result, reasons


# ---------------------------------------------------------------------------
# Pluggable AdapterRegistry (zero circular imports)
# ---------------------------------------------------------------------------


class AdapterRegistry:
    """Thread-safe pluggable registry mapping ``adapter_id`` -> ``ArchiveAdapter`` factory."""

    def __init__(self, lazy_builtins: Optional[Mapping[str, str]] = None) -> None:
        self._lock = threading.RLock()
        self._factories: Dict[str, AdapterFactory] = {}
        self._lazy_builtins: Dict[str, str] = {
            k.strip().lower(): v for k, v in (lazy_builtins or {}).items()
        }

    @staticmethod
    def _normalize_id(adapter_id: str) -> str:
        if not isinstance(adapter_id, str) or not adapter_id.strip():
            raise ValueError("adapter_id must be a non-empty string.")
        return adapter_id.strip().lower()

    def register_adapter(
        self,
        adapter_id: str,
        factory: AdapterFactory,
        *,
        overwrite: bool = True,
    ) -> None:
        """Register an ``ArchiveAdapter`` subclass, factory callable, or instance."""
        key = self._normalize_id(adapter_id)
        if not (isinstance(factory, ArchiveAdapter) or callable(factory)):
            raise TypeError(
                f"Adapter factory for {key!r} must be an ArchiveAdapter instance or callable."
            )
        with self._lock:
            if not overwrite and key in self._factories:
                raise ValueError(f"Adapter {key!r} is already registered.")
            self._factories[key] = factory

    def unregister_adapter(self, adapter_id: str) -> bool:
        """Remove ``adapter_id`` from the registry. Returns True if it was present."""
        key = self._normalize_id(adapter_id)
        with self._lock:
            return self._factories.pop(key, None) is not None

    def _try_load_lazy(self, key: str) -> None:
        module_name = self._lazy_builtins.get(key)
        if not module_name:
            return
        try:
            importlib.import_module(module_name)
        except ImportError:
            return

    def has_adapter(self, adapter_id: str) -> bool:
        """Return True if ``adapter_id`` is registered (or available as a built-in)."""
        key = self._normalize_id(adapter_id)
        with self._lock:
            if key in self._factories:
                return True
        self._try_load_lazy(key)
        with self._lock:
            return key in self._factories

    def get_adapter(self, adapter_id: str, *args: object, **kwargs: object) -> ArchiveAdapter:
        """Resolve and instantiate the ``ArchiveAdapter`` registered for ``adapter_id``."""
        key = self._normalize_id(adapter_id)
        with self._lock:
            factory = self._factories.get(key)
        if factory is None:
            self._try_load_lazy(key)
            with self._lock:
                factory = self._factories.get(key)
        if factory is None:
            available = self.list_adapters()
            raise KeyError(
                f"Unknown archive adapter {adapter_id!r}. Available adapters: {available}"
            )

        if isinstance(factory, ArchiveAdapter):
            if args or kwargs:
                raise TypeError(
                    f"Adapter {key!r} was registered as a pre-built instance and does not "
                    "accept constructor arguments."
                )
            return factory

        instance = factory(*args, **kwargs)
        if not isinstance(instance, ArchiveAdapter):
            raise TypeError(
                f"Factory for adapter {key!r} returned {type(instance).__name__}, "
                "expected ArchiveAdapter."
            )
        return instance

    def list_adapters(self) -> List[str]:
        """Return a sorted list of all registered (and loadable built-in) adapter IDs."""
        for key in list(self._lazy_builtins.keys()):
            with self._lock:
                already = key in self._factories
            if not already:
                self._try_load_lazy(key)
        with self._lock:
            return sorted(self._factories.keys())

    @classmethod
    def default(cls) -> AdapterRegistry:
        """Return the process-wide default ``AdapterRegistry`` instance."""
        return DEFAULT_ADAPTER_REGISTRY


DEFAULT_ADAPTER_REGISTRY = AdapterRegistry(
    lazy_builtins={
        "folder": "astrbot_deadman.adapters.folder",
        "astrbot": "astrbot_deadman.adapters.astrbot",
    }
)


def register_adapter(
    adapter_id: str,
    factory: AdapterFactory,
    *,
    overwrite: bool = True,
) -> None:
    """Register an adapter on the default ``AdapterRegistry``."""
    DEFAULT_ADAPTER_REGISTRY.register_adapter(adapter_id, factory, overwrite=overwrite)


def unregister_adapter(adapter_id: str) -> bool:
    """Unregister an adapter from the default ``AdapterRegistry``."""
    return DEFAULT_ADAPTER_REGISTRY.unregister_adapter(adapter_id)


def get_adapter(adapter_id: str, *args: object, **kwargs: object) -> ArchiveAdapter:
    """Retrieve an adapter instance from the default ``AdapterRegistry``."""
    return DEFAULT_ADAPTER_REGISTRY.get_adapter(adapter_id, *args, **kwargs)


def list_adapters() -> List[str]:
    """List all registered adapter IDs from the default ``AdapterRegistry``."""
    return DEFAULT_ADAPTER_REGISTRY.list_adapters()


__all__ = [
    "AdapterFactory",
    "AdapterRegistry",
    "DEFAULT_ADAPTER_REGISTRY",
    "DiskSpaceError",
    "HASH_CHUNK_SIZE",
    "OS_HOME_PATH_PATTERNS",
    "PEM_BLOCK_PATTERN",
    "SECRET_PATTERNS",
    "SPLIT_CHUNK_SIZE",
    "SQLITE_MAGIC",
    "SecurityPathError",
    "check_free_disk_space",
    "compute_file_sha256",
    "detect_text_encoding",
    "ensure_within_root",
    "get_adapter",
    "is_junction",
    "is_sqlite_file",
    "is_symlink_or_junction",
    "list_adapters",
    "mask_secret_preview",
    "parse_checksums_file",
    "reassemble_split_archive",
    "register_adapter",
    "safe_snapshot_sqlite",
    "scan_os_home_paths",
    "scan_secret_patterns",
    "scrub_secret_patterns",
    "split_archive_if_needed",
    "unregister_adapter",
    "write_checksums_file",
]
