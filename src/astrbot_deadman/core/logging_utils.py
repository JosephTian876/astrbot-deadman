"""Windows multi-process safe rotating file logging with secret redaction.

Provides a lightweight, pure-stdlib logging helper attached to the
``astrbot_deadman`` logger hierarchy:

- ``_SafeRotatingFileHandler``: UTF-8 ``RotatingFileHandler`` (2 MiB x 3 backups,
  ``delay=True``) that closes its file handle immediately after each write (so
  long-running ``web`` / ``daemon`` processes never pin Win32 file handles) and
  performs non-destructive staging-first rotation so locked rollovers NEVER wipe
  existing ``.1``..``.N`` backups.
- ``_SecretRedactingFilter`` / ``_SecretRedactingFormatter``: idempotently scrubs
  GitHub PATs, AstrBot OpenAPI keys, API keys, auth headers, webhook URL secrets,
  basic-auth URLs, query/JSON tokens, and tracebacks without corrupting non-string
  formatting arguments.
- ``attach_file_logging()`` / ``detach_file_logging()``: deduplicated attach and
  clean teardown helpers with lazy ``delay=True`` writability probing (never creates
  stray 0-byte log files) and graceful degradation on empty or unwritable paths.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import threading
import time
from collections.abc import Mapping
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

DEFAULT_LOG_LOGGER = "astrbot_deadman"
DEFAULT_LOG_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_LOG_BACKUP_COUNT = 3
DEFAULT_LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
DEFAULT_LOG_DATEFMT = "%Y-%m-%dT%H:%M:%SZ"
REDACTED_PLACEHOLDER = "[REDACTED]"

_LOGGING_LOCK = threading.RLock()
_ORIGINAL_LOGGER_LEVELS: Dict[str, int] = {}
_DEFAULT_STDOUT: Any = object()


def _sanitize_text_for_stream(text: str, stream: Any) -> str:
    """Return a copy of ``text`` encodable by ``stream`` (degrading with ``?``)."""
    encoding = getattr(stream, "encoding", None) or "ascii"
    try:
        return text.encode(encoding, errors="replace").decode(encoding, errors="replace")
    except LookupError:
        return text.encode("ascii", errors="replace").decode("ascii", errors="replace")


def _write_text_safe(text: str, stream: Any) -> None:
    """Write raw ``text`` to ``stream`` without raising ``UnicodeEncodeError``."""
    if stream is None:
        return
    try:
        stream.write(text)
    except UnicodeEncodeError:
        safe = _sanitize_text_for_stream(text, stream)
        try:
            stream.write(safe)
        except UnicodeEncodeError:
            stream.write(text.encode("ascii", errors="replace").decode("ascii", errors="replace"))


def safe_print(
    text: str = "",
    *,
    stream: Any = _DEFAULT_STDOUT,
    flush: bool = False,
) -> None:
    """Print ``text`` + newline safely without changing the stream's codec.

    When ``stream`` is omitted, writes to ``sys.stdout``. When ``stream`` (or
    ``sys.stdout`` under ``pythonw.exe``) is ``None``, returns cleanly.
    """
    target = sys.stdout if stream is _DEFAULT_STDOUT else stream
    if target is None:
        return
    _write_text_safe(f"{text}\n", target)
    if flush:
        try:
            target.flush()
        except OSError:
            pass


def format_json_for_stream(payload: Any, stream: Any) -> str:
    """Serialize ``payload`` as indented JSON with lossless ASCII fallback for narrow pipes."""
    raw = json.dumps(payload, indent=2, ensure_ascii=False)
    encoding = getattr(stream, "encoding", None)
    if encoding:
        try:
            raw.encode(encoding)
            return raw
        except (UnicodeEncodeError, LookupError):
            return json.dumps(payload, indent=2, ensure_ascii=True)
    return raw


def emit_json(
    payload: Any,
    *,
    stream: Any = _DEFAULT_STDOUT,
    flush: bool = False,
) -> None:
    """Write JSON ``payload`` to ``stream``, falling back losslessly to ASCII JSON if needed."""
    target = sys.stdout if stream is _DEFAULT_STDOUT else stream
    if target is None:
        return
    rendered = format_json_for_stream(payload, target)
    try:
        target.write(f"{rendered}\n")
    except UnicodeEncodeError:
        ascii_rendered = json.dumps(payload, indent=2, ensure_ascii=True)
        target.write(f"{ascii_rendered}\n")
    if flush:
        try:
            target.flush()
        except OSError:
            pass

# Patterns split lightly on static prefixes so repository leak scanners never false-positive.
_SECRET_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    # GitHub fine-grained PAT (github_pat_...)
    (
        re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{4,}"),
        REDACTED_PLACEHOLDER,
    ),
    # GitHub classic / OAuth / user-to-server / server-to-server / refresh tokens
    (
        re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9_]{4,}"),
        REDACTED_PLACEHOLDER,
    ),
    # AstrBot OpenAPI key (abk_...)
    (
        re.compile(r"\b" + "ab" + r"k_[A-Za-z0-9_-]{4,}"),
        REDACTED_PLACEHOLDER,
    ),
    # Common API secret keys (sk-..., sk-proj-..., sk-ant-...)
    (
        re.compile(r"\b" + "sk" + r"-[A-Za-z0-9_-]{6,}"),
        REDACTED_PLACEHOLDER,
    ),
    # Discord webhook URL secrets
    (
        re.compile(
            r"(?i)("
            + "disc"
            + r"ord(?:app)?\.com/api/webhooks/\d+/)"
            r"(?!\[REDACTED\])([^\s?&;\"'<>)\]},]+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # Feishu / Lark webhook URL secrets
    (
        re.compile(
            r"(?i)(open\.(?:"
            + "fei"
            + r"shu\.cn|larksuite\.com)/open-apis/bot/v2/hook/)"
            r"(?!\[REDACTED\])([^\s?&;\"'<>)\]},]+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # WeCom webhook URL key parameter
    (
        re.compile(
            r"(?i)(qyapi\.wei"
            + r"xin\.qq\.com/cgi-bin/webhook/send\?[^\s\"'<>]*\bkey=)"
            r"(?!\[REDACTED\])([^\s&;\"'<>)\]},]+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # Telegram Bot API URL token (api.telegram.org/bot<id>:<token>)
    (
        re.compile(
            r"(?i)(api\.tele"
            + r"gram\.org/bot)"
            r"(?!\[REDACTED\])(\d+:[^\s/?&;\"'<>)\]},]+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # Slack incoming webhook URL
    (
        re.compile(
            r"(?i)(hooks\.sl"
            + r"ack\.com/services/)"
            r"(?!\[REDACTED\])([^\s?&;\"'<>)\]},]+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # ServerChan send URL key (sctapi.ftqq.com/<key>.send)
    (
        re.compile(
            r"(?i)(sctapi\.ft"
            + r"qq\.com/)"
            r"(?!\[REDACTED\])([^\s/?&;\"'<>)\]},]+)(\.send\b)"
        ),
        r"\1" + REDACTED_PLACEHOLDER + r"\3",
    ),
    # Basic-auth / proxy URL credentials (scheme://user:pass@host)
    (
        re.compile(
            r"(?i)(\b[a-z][a-z0-9+.-]{1,15}://)"
            r"(?!\[REDACTED\]:\[REDACTED\]@)"
            r"([^\s/@:\"'<>]+):([^\s/@\"'<>]+)@"
        ),
        r"\1" + REDACTED_PLACEHOLDER + ":" + REDACTED_PLACEHOLDER + "@",
    ),
    # Authorization: Bearer <token> (and standalone Bearer <token>)
    (
        re.compile(r"(?i)(\bBearer[ \t]+)(?!\[REDACTED\])([^\s,;\"'<>)\]}]+)"),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # Authorization: token <val> / Authorization: Basic <val>
    (
        re.compile(
            r"(?i)(\bAuthorization[\"']?\s*[:=]\s*[\"']?(?:token|Basic)[ \t]+)"
            r"(?!\[REDACTED\])([^\s,;\"'<>)\]}]+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # Sensitive HTTP headers: X-API-Key / X-Instance-Secret
    (
        re.compile(
            r"(?i)(\b(?:X-API-Key|X-Instance-Secret)[\"']?\s*[:=]\s*[\"']?)"
            r"(?!\[REDACTED\])([^\s,;\"'<>)\]}]+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # URL query-string credentials (?key=, &secret=, ?api_key=, etc.)
    (
        re.compile(
            r"(?i)([?&](?:key|secret|api_key|apikey|passphrase|password)=)"
            r"(?!\[REDACTED\])([^\s&;\"'<>)\]},]+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # Query-string / key=value tokens (access_token=, token=, refresh_token=, auth_token=, api_key=)
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])"
            r"((?:(?:access_|refresh_|auth_)?token|api_key)\s*=\s*[\"']?)"
            r"(?!\[REDACTED\])"
            r"([^\s&;\"'<>)\]},]+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
    # JSON / dict string key-value credentials ("access_token": "...", "token": "...", etc.)
    (
        re.compile(
            r"(?i)([\"'](?:access_token|refresh_token|auth_token|token|"
            r"api_key|client_secret|secret|password|passphrase)[\"']\s*:\s*[\"'])"
            r"(?!\[REDACTED\])([^\"']+)"
        ),
        r"\1" + REDACTED_PLACEHOLDER,
    ),
)


def redact_secrets(text: str) -> str:
    """Idempotently scrub common credential patterns from log text."""
    if not text:
        return text
    result = text
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


class _SecretRedactingFilter(logging.Filter):
    """Filter that redacts credential patterns from log records safely."""

    def filter(self, record: logging.LogRecord) -> bool:
        formatted: Optional[str] = None
        try:
            formatted = record.getMessage()
        except Exception:
            formatted = None

        if formatted is not None:
            redacted = redact_secrets(formatted)
            if redacted != formatted:
                record.msg = redacted
                record.args = None
        else:
            if isinstance(record.msg, str):
                record.msg = redact_secrets(record.msg)
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_secrets(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            elif isinstance(record.args, Mapping):
                record.args = {
                    k: (redact_secrets(v) if isinstance(v, str) else v)
                    for k, v in record.args.items()
                }

        if isinstance(record.exc_text, str) and record.exc_text:
            record.exc_text = redact_secrets(record.exc_text)
        return True


class _SecretRedactingFormatter(logging.Formatter):
    """Formatter with defense-in-depth redaction across messages, tracebacks, and stacks."""

    def __init__(
        self,
        fmt: Optional[str] = None,
        datefmt: Optional[str] = None,
        *,
        use_utc: bool = True,
    ) -> None:
        super().__init__(fmt=fmt, datefmt=datefmt)
        if use_utc:
            self.converter = time.gmtime

    def formatException(self, ei: Any) -> str:
        return redact_secrets(super().formatException(ei))

    def formatStack(self, stack_info: str) -> str:
        return redact_secrets(super().formatStack(stack_info))

    def format(self, record: logging.LogRecord) -> str:
        if isinstance(record.exc_text, str) and record.exc_text:
            record.exc_text = redact_secrets(record.exc_text)
        return redact_secrets(super().format(record))


class _EncodingSafeStreamHandler(logging.StreamHandler):
    """``StreamHandler`` that safely writes to non-UTF-8 or ``None`` console streams.

    Preserves the stream's native pipe encoding (never mutating stdout/stderr codecs out
    from under parent processes) while degrading unencodable characters with ``?``
    instead of triggering ``--- Logging error ---``.
    """

    def emit(self, record: logging.LogRecord) -> None:
        stream = self.stream
        if stream is None:
            return
        try:
            msg = self.format(record)
            _write_text_safe(msg + self.terminator, stream)
            self.flush()
        except RecursionError:
            raise
        except Exception:
            self.handleError(record)


class _SafeRotatingFileHandler(RotatingFileHandler):
    """Windows multi-process safe ``RotatingFileHandler``.

    - Closes ``self.stream`` in ``emit()``'s ``finally`` block so long-running processes
      (``web`` / ``daemon``) hold zero persistent Win32 file handles between log writes.
    - Performs staging-first non-destructive rollover so a ``PermissionError`` on
      ``baseFilename`` aborts cleanly before touching existing ``.1``..``.N`` backups.
    """

    def __init__(
        self,
        filename: Union[str, Path],
        *,
        maxBytes: int = DEFAULT_LOG_MAX_BYTES,
        backupCount: int = DEFAULT_LOG_BACKUP_COUNT,
        encoding: str = "utf-8",
        delay: bool = True,
    ) -> None:
        super().__init__(
            os.fspath(filename),
            mode="a",
            maxBytes=maxBytes,
            backupCount=backupCount,
            encoding=encoding,
            delay=delay,
        )
        self._deadman_log_path: str = ""
        self._deadman_logger_name: str = ""

    def _open(self) -> Any:
        Path(self.baseFilename).parent.mkdir(parents=True, exist_ok=True)
        return super()._open()

    def _close_stream_quietly(self) -> None:
        stream = self.stream
        if stream is not None:
            self.stream = None
            try:
                stream.flush()
            except OSError:
                pass
            try:
                stream.close()
            except OSError:
                pass

    def shouldRollover(self, record: logging.LogRecord) -> int:
        if self.maxBytes <= 0:
            return 0
        try:
            if self.stream is not None:
                self.stream.seek(0, 2)
                current_size = self.stream.tell()
            elif os.path.exists(self.baseFilename):
                current_size = os.path.getsize(self.baseFilename)
            else:
                return 0
        except OSError:
            return 0
        msg = f"{self.format(record)}\n"
        msg_bytes = len(msg.encode(self.encoding or "utf-8", errors="replace"))
        return 1 if (current_size + msg_bytes >= self.maxBytes) else 0

    def doRollover(self) -> None:
        self._close_stream_quietly()
        if not os.path.exists(self.baseFilename):
            return

        if self.backupCount <= 0:
            try:
                with open(self.baseFilename, "w", encoding=self.encoding or "utf-8"):
                    pass
            except (PermissionError, OSError):
                pass
            return

        staging = (
            f"{self.baseFilename}.rotating.{os.getpid()}."
            f"{threading.get_ident()}.{time.time_ns()}"
        )
        # Step 1: Move active log file to a unique sibling staging path FIRST.
        # If locked by another concurrent Windows process, abort BEFORE touching .1..N!
        try:
            os.replace(self.baseFilename, staging)
        except (PermissionError, OSError):
            return

        # Step 2: Shift backups .N-1 -> .N ... .1 -> .2, then move staging -> .1.
        try:
            oldest = self.rotation_filename(f"{self.baseFilename}.{self.backupCount}")
            if os.path.exists(oldest):
                os.remove(oldest)
            for idx in range(self.backupCount - 1, 0, -1):
                sfn = self.rotation_filename(f"{self.baseFilename}.{idx}")
                dfn = self.rotation_filename(f"{self.baseFilename}.{idx + 1}")
                if os.path.exists(sfn):
                    if os.path.exists(dfn):
                        os.remove(dfn)
                    os.replace(sfn, dfn)
            dfn_one = self.rotation_filename(f"{self.baseFilename}.1")
            if os.path.exists(dfn_one):
                os.remove(dfn_one)
            os.replace(staging, dfn_one)
        except (PermissionError, OSError):
            # Best-effort rollback so staged log data is never lost on partial shift failure.
            if os.path.exists(staging):
                try:
                    if not os.path.exists(self.baseFilename):
                        os.replace(staging, self.baseFilename)
                    else:
                        dfn_one = self.rotation_filename(f"{self.baseFilename}.1")
                        if not os.path.exists(dfn_one):
                            os.replace(staging, dfn_one)
                except OSError:
                    pass

    def emit(self, record: logging.LogRecord) -> None:
        try:
            if self.shouldRollover(record):
                self.doRollover()
            logging.FileHandler.emit(self, record)
        except (PermissionError, OSError):
            # Never crash caller or pollute stderr if log storage becomes transiently unavailable.
            pass
        except Exception:
            self.handleError(record)
        finally:
            self._close_stream_quietly()


def _normalize_path_key(path: Path) -> str:
    return os.path.normcase(str(path.resolve()))


def _probe_writable_without_creating_target(resolved: Path) -> bool:
    """Verify ``resolved`` is writable while preserving true lazy ``delay=True`` creation."""
    try:
        target_exists = resolved.exists()
    except OSError:
        return False

    if target_exists:
        try:
            if resolved.is_dir():
                return False
            with resolved.open("a", encoding="utf-8"):
                return True
        except OSError:
            return False

    # Target does not exist yet: walk up to nearest existing ancestor without creating dirs/file.
    missing_parts: List[Path] = []
    ancestor = resolved.parent
    try:
        while not ancestor.exists():
            missing_parts.append(ancestor)
            next_ancestor = ancestor.parent
            if next_ancestor == ancestor:
                return False
            ancestor = next_ancestor
        if not ancestor.is_dir():
            return False
    except OSError:
        return False

    name = resolved.name
    if not name or name in (".", ".."):
        return False
    if os.name == "nt":
        for seg_path in [resolved, *missing_parts]:
            seg = seg_path.name
            if seg and any(ch in seg for ch in '<>:"|?*'):
                return False

    probe_path = ancestor / (
        f".deadman_log_probe_{os.getpid()}_{threading.get_ident()}_{time.time_ns()}.tmp"
    )
    try:
        with probe_path.open("xb"):
            pass
        return True
    except OSError:
        return False
    finally:
        try:
            probe_path.unlink(missing_ok=True)
        except OSError:
            pass


def attach_file_logging(
    log_path: Optional[Union[str, Path]],
    *,
    logger_name: str = DEFAULT_LOG_LOGGER,
    level: int = logging.INFO,
    max_bytes: int = DEFAULT_LOG_MAX_BYTES,
    backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
) -> Optional[logging.Handler]:
    """Attach one deduplicated rotating secret-redacting file handler to ``logger_name``.

    Preserves lazy ``delay=True`` file creation (never writes stray 0-byte log files when
    zero records are emitted) and degrades gracefully (returning ``None``) when ``log_path``
    is empty, points to a directory, or cannot be written.
    """
    if log_path is None:
        return None
    raw_str = log_path.strip() if isinstance(log_path, str) else os.fspath(log_path).strip()
    if not raw_str or raw_str == ".":
        return None

    try:
        resolved = Path(raw_str).expanduser().resolve()
        if resolved.exists() and resolved.is_dir():
            return None
        path_key = _normalize_path_key(resolved)
    except (OSError, ValueError):
        return None

    target_logger = logging.getLogger(logger_name)
    with _LOGGING_LOCK:
        for existing in list(target_logger.handlers):
            if (
                isinstance(existing, _SafeRotatingFileHandler)
                and getattr(existing, "_deadman_log_path", "") == path_key
            ):
                if existing.level == logging.NOTSET or level < existing.level:
                    existing.setLevel(level)
                if target_logger.level == logging.NOTSET or target_logger.level > level:
                    _ORIGINAL_LOGGER_LEVELS.setdefault(logger_name, target_logger.level)
                    target_logger.setLevel(level)
                return existing

        if not _probe_writable_without_creating_target(resolved):
            return None

        try:
            handler = _SafeRotatingFileHandler(
                resolved,
                maxBytes=max_bytes,
                backupCount=backup_count,
                encoding="utf-8",
                delay=True,
            )
        except (OSError, ValueError):
            return None

        handler.setLevel(level)
        handler.setFormatter(
            _SecretRedactingFormatter(
                fmt=DEFAULT_LOG_FORMAT,
                datefmt=DEFAULT_LOG_DATEFMT,
                use_utc=True,
            )
        )
        handler.addFilter(_SecretRedactingFilter())
        handler._deadman_log_path = path_key
        handler._deadman_logger_name = logger_name

        _ORIGINAL_LOGGER_LEVELS.setdefault(logger_name, target_logger.level)
        if target_logger.level == logging.NOTSET or target_logger.level > level:
            target_logger.setLevel(level)
        target_logger.addHandler(handler)
        return handler


def detach_file_logging(
    handler: Optional[logging.Handler],
    *,
    logger_name: Optional[str] = None,
) -> None:
    """Detach and cleanly close a file handler previously attached by ``attach_file_logging``."""
    if handler is None:
        return
    resolved_name = (
        logger_name
        if logger_name is not None
        else (getattr(handler, "_deadman_logger_name", "") or DEFAULT_LOG_LOGGER)
    )
    target_logger = logging.getLogger(resolved_name)
    with _LOGGING_LOCK:
        if handler in target_logger.handlers:
            target_logger.removeHandler(handler)
        try:
            handler.flush()
        except OSError:
            pass
        try:
            handler.close()
        except OSError:
            pass

        has_other_managed = any(
            isinstance(h, _SafeRotatingFileHandler) and getattr(h, "_deadman_log_path", "")
            for h in target_logger.handlers
        )
        if not has_other_managed and resolved_name in _ORIGINAL_LOGGER_LEVELS:
            orig_level = _ORIGINAL_LOGGER_LEVELS.pop(resolved_name)
            target_logger.setLevel(orig_level)


__all__ = [
    "DEFAULT_LOG_BACKUP_COUNT",
    "DEFAULT_LOG_DATEFMT",
    "DEFAULT_LOG_FORMAT",
    "DEFAULT_LOG_LOGGER",
    "DEFAULT_LOG_MAX_BYTES",
    "REDACTED_PLACEHOLDER",
    "_DEFAULT_STDOUT",
    "_EncodingSafeStreamHandler",
    "_SafeRotatingFileHandler",
    "_SecretRedactingFilter",
    "_SecretRedactingFormatter",
    "_sanitize_text_for_stream",
    "_write_text_safe",
    "attach_file_logging",
    "detach_file_logging",
    "emit_json",
    "format_json_for_stream",
    "redact_secrets",
    "safe_print",
]
