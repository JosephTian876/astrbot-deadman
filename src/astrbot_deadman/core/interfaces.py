"""Abstract base classes locking pluggable provider contracts for astrbot-deadman."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from astrbot_deadman.core.models import (
    ActivitySignal,
    AuditReport,
    BuildResult,
    ChannelResult,
    DiscoverySummary,
    NotifyEvent,
    PopupOutcome,
    VerifyResult,
)


class ActivityProvider(ABC):
    """Detects owner liveness from OS input, messaging platforms, or external pings."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Short unique identifier for this activity source."""

    @abstractmethod
    def probe(self) -> ActivitySignal:
        """Query the activity source and return the latest liveness signal."""


class SecretStore(ABC):
    """Stores and retrieves sensitive credentials (PATs, webhook secrets, passphrases)."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Short unique identifier for this secret store backend."""

    @abstractmethod
    def available(self) -> bool:
        """Return True if this secret store can operate in the current environment."""

    @abstractmethod
    def get(self, key: str) -> Optional[str]:
        """Retrieve a secret value by key, or None if not present."""

    @abstractmethod
    def set(self, key: str, value: str) -> None:
        """Persist a secret value under key."""

    @abstractmethod
    def delete(self, key: str) -> None:
        """Remove a stored secret value if it exists."""

    @abstractmethod
    def exists(self, key: str) -> bool:
        """Return True if a non-empty secret is stored under key."""


class SchedulerProvider(ABC):
    """Installs, inspects, and removes periodic local tick/backup schedules."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Short unique identifier for this OS/runtime scheduler backend."""

    @abstractmethod
    def inspect(self) -> List[Dict[str, Any]]:
        """Inspect currently registered tasks/units/cron jobs."""

    @abstractmethod
    def install(self, cfg: Any) -> Tuple[bool, str]:
        """Register periodic deadman jobs according to cfg."""

    @abstractmethod
    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        """Unregister periodic deadman jobs."""

    def inspect_web_autostart(self) -> Dict[str, Any]:
        """Inspect optional Web Console login-autostart service status."""
        return {
            "supported": False,
            "installed": False,
            "enabled": False,
            "status": "unsupported",
            "name": "",
            "provider": self.name,
            "detail": "Not supported on this scheduler",
        }

    def install_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        """Install optional Web Console login-autostart service."""
        del cfg
        return False, "Web console autostart is not supported by this scheduler"

    def uninstall_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        """Unregister optional Web Console login-autostart service."""
        del cfg
        return False, "Web console autostart is not supported by this scheduler"


class PopupProvider(ABC):
    """Presents an interactive pre-trigger veto confirmation prompt to the owner."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Short unique identifier for this popup / veto backend."""

    @abstractmethod
    def show_confirm(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> Tuple[PopupOutcome, str]:
        """Display a countdown confirmation prompt and return (outcome, detail)."""


class NotifyChannel(ABC):
    """Delivers warnings, PAT alerts, and post-release notices over one channel."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Short unique identifier for this notification channel."""

    @property
    @abstractmethod
    def enabled(self) -> bool:
        """Return True when this channel is configured and enabled."""

    @abstractmethod
    def send(self, event: NotifyEvent) -> ChannelResult:
        """Deliver a single NotifyEvent and return a structured ChannelResult."""


class ArchiveCipher(ABC):
    """Optional AEAD authenticated file cipher for encrypted archive mode (default OFF)."""

    @property
    @abstractmethod
    def scheme(self) -> str:
        """Identifier of the cryptographic scheme (e.g. 'aes256gcm-scrypt-v1')."""

    @abstractmethod
    def encrypt_file(self, src: Path, dst: Path, passphrase: str) -> Dict[str, Any]:
        """Encrypt src to dst using passphrase and return non-secret envelope metadata."""

    @abstractmethod
    def decrypt_file(self, src: Path, dst: Path, passphrase: str) -> Dict[str, Any]:
        """Decrypt and authenticate src to dst using passphrase and return metadata."""


class ArchiveAdapter(ABC):
    """Builds, audits, and optionally verifies sanitized continuity archives."""

    @property
    @abstractmethod
    def adapter_id(self) -> str:
        """Short unique identifier for this adapter (e.g. 'astrbot', 'folder')."""

    @abstractmethod
    def discover(self, cfg: Any) -> DiscoverySummary:
        """Inspect the source directory read-only and summarize plugins, groups, and size."""

    @abstractmethod
    def build(
        self,
        cfg: Any,
        workdir: Path,
        output_dir: Path,
        progress_cb: Optional[Callable[..., None]] = None,
    ) -> BuildResult:
        """Build sanitized archive artifacts, checksums, and restore guide."""

    @abstractmethod
    def audit(self, result: BuildResult, cfg: Any, workdir: Path) -> AuditReport:
        """Run independent zero-leak audit gates across the produced archive."""

    @abstractmethod
    def verify_restore(
        self,
        result: BuildResult,
        cfg: Any,
        workdir: Path,
    ) -> Optional[VerifyResult]:
        """Optionally execute a sandboxed restore/import verification drill."""


__all__ = [
    "ActivityProvider",
    "ArchiveAdapter",
    "ArchiveCipher",
    "NotifyChannel",
    "PopupProvider",
    "SchedulerProvider",
    "SecretStore",
]
