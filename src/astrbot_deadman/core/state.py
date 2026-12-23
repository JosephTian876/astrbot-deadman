"""Thread-safe atomic JSON state manager for LocalRuntimeState."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Union

from astrbot_deadman.core.models import LocalRuntimeState

logger = logging.getLogger(__name__)


class StateStore:
    """Thread-safe atomic JSON persistence manager for `LocalRuntimeState`.

    Writes UTF-8 without BOM using a same-directory temp file, `fsync`, and `os.replace`.
    Recovers gracefully from missing, empty, or corrupted state files.
    """

    def __init__(
        self,
        path: Union[str, Path],
        *,
        recover_corrupt: bool = True,
    ) -> None:
        self._path = Path(path).expanduser()
        self._recover_corrupt = recover_corrupt
        self._lock = threading.RLock()

    @property
    def path(self) -> Path:
        return self._path

    def exists(self) -> bool:
        with self._lock:
            return self._path.is_file()

    def _backup_corrupt_file(self) -> None:
        if not self._path.is_file():
            return
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_path = self._path.with_name(f"{self._path.name}.corrupt.{stamp}.bak")
        try:
            os.replace(self._path, backup_path)
            logger.warning("Backed up corrupted state file to '%s'.", backup_path)
        except OSError as exc:
            logger.warning("Could not back up corrupted state file '%s': %s", self._path, exc)

    def load(self) -> LocalRuntimeState:
        """Load LocalRuntimeState from disk, returning fresh defaults if missing or empty."""
        with self._lock:
            if not self._path.is_file():
                return LocalRuntimeState()

            raw_text: Optional[str] = None
            last_os_err: Optional[OSError] = None
            for attempt in range(4):
                try:
                    raw_text = self._path.read_text(encoding="utf-8-sig")
                    last_os_err = None
                    break
                except PermissionError as exc:
                    last_os_err = exc
                    time.sleep(0.015 * (attempt + 1))
                except OSError as exc:
                    last_os_err = exc
                    break

            if last_os_err is not None or raw_text is None:
                if not self._recover_corrupt:
                    assert last_os_err is not None
                    raise last_os_err
                logger.warning(
                    "Failed reading state file '%s': %s; returning defaults.",
                    self._path,
                    last_os_err,
                )
                return LocalRuntimeState()

            if not raw_text.strip():
                logger.warning("State file '%s' is empty; returning defaults.", self._path)
                return LocalRuntimeState()

            try:
                data = json.loads(raw_text)
                if not isinstance(data, Mapping):
                    raise ValueError("State JSON root must be an object.")
                return LocalRuntimeState.from_dict(data)
            except Exception as exc:
                if not self._recover_corrupt:
                    raise
                logger.warning(
                    "State file '%s' is corrupted (%s); recovering with fresh state.",
                    self._path,
                    exc,
                )
                self._backup_corrupt_file()
                return LocalRuntimeState()

    def save(self, state: LocalRuntimeState) -> Path:
        """Atomically persist LocalRuntimeState as UTF-8 JSON (without BOM)."""
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(state.to_dict(), indent=2, ensure_ascii=False) + "\n"

            tmp_path: Optional[Path] = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    newline="\n",
                    dir=self._path.parent,
                    prefix=f".{self._path.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as fh:
                    tmp_path = Path(fh.name)
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())

                last_exc: Optional[OSError] = None
                for attempt in range(5):
                    try:
                        os.replace(tmp_path, self._path)
                        last_exc = None
                        break
                    except PermissionError as exc:
                        last_exc = exc
                        time.sleep(0.015 * (attempt + 1))
                if last_exc is not None:
                    raise last_exc
                return self._path
            except Exception:
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                raise

    def update(self, mutator: Callable[[LocalRuntimeState], Any]) -> LocalRuntimeState:
        """Atomically load, mutate, and save LocalRuntimeState under the store lock."""
        with self._lock:
            state = self.load()
            result = mutator(state)
            next_state = result if isinstance(result, LocalRuntimeState) else state
            self.save(next_state)
            return next_state

    def reset(self) -> LocalRuntimeState:
        """Reset state on disk to a fresh default LocalRuntimeState."""
        with self._lock:
            fresh = LocalRuntimeState()
            self.save(fresh)
            return fresh


__all__ = ["StateStore"]
