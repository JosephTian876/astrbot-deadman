"""Central 4-stage deadman state machine controller and headless daemon runner.

This module orchestrates owner liveness probing, cloud heartbeat synchronization,
pause split-brain arbitration, PAT expiration alerting, pre-trigger veto confirmation,
post-trigger read-only locking, and fail-closed sanitized backup synchronization.

Architecture invariants:
- 100% archive-adapter-agnostic: accepts any ``ArchiveAdapter`` via injection or
  the pluggable adapter registry (never hardcodes specific adapters or plugins).
- Heartbeat staleness compares ``effective_last_alive > cloud_last_alive`` once
  the throttle window has elapsed so activity during a throttle window is never lost.
- Pause arbitration uses last-write-wins on ``paused_updated_at_utc`` between local
  configuration/state and remote ``state/heartbeat.json``.
- Post-trigger read-only lock (``trigger_locked``) blocks silent resets or re-arming
  until explicit confirmation via ``unlock_post_trigger(recovery_confirm)``.
- Backup sync is strictly fail-closed: failed or non-zero-hit audits delete all
  built archive artifacts immediately and never upload.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
import json
import logging
import re
import shutil
import socket
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Literal,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from astrbot_deadman.core.activity import (
    AstrBotChatActivityProvider,
    CompositeActivityProvider,
    ManualKeepaliveProvider,
    create_os_idle_provider,
)
from astrbot_deadman.core.config import DeadmanConfig, save_config
from astrbot_deadman.core.github_sync import GitHubSyncClient
from astrbot_deadman.core.interfaces import (
    ActivityProvider,
    ArchiveAdapter,
    ArchiveCipher,
    PopupProvider,
    SecretStore,
)
from astrbot_deadman.core.models import (
    ActivitySignal,
    AuditReport,
    ChannelResult,
    CloudState,
    HeartbeatState,
    LocalRuntimeState,
    NotifyEvent,
    PatExpiryInfo,
    PatExpiryStage,
    PopupOutcome,
    ReleaseSyncResult,
    SyncResult,
    VerifyResult,
    format_utc_datetime,
    parse_utc_datetime,
    utc_now,
)
from astrbot_deadman.core.notifier import NotificationHub
from astrbot_deadman.core.popup import create_popup_provider
from astrbot_deadman.core.runtime import bundle_asset_path
from astrbot_deadman.core.secret_store import create_default_secret_store
from astrbot_deadman.core.state import StateStore

logger = logging.getLogger(__name__)

UNLOCK_CONFIRM_PHRASE: str = "UNLOCK-POST-TRIGGER"
_CLOUD_POST_RELEASE_TRIGGER_FIELD: str = "post_release_sent_for_trigger_utc"
STANDALONE_DECRYPT_FILENAME: str = "standalone_decrypt.py"
_ENCRYPTED_ARTIFACT_RE = re.compile(r"\.enc(?:\.part\d+)?$", re.IGNORECASE)
_EXCLUDED_DECRYPTOR_NAMES: frozenset[str] = frozenset(
    {STANDALONE_DECRYPT_FILENAME.lower(), "decrypt_archive.py"}
)

PAT_ALERT_STAGES: frozenset[str] = frozenset({"30d", "7d", "1d", "expired"})
PAT_STAGE_SEVERITY: Dict[str, int] = {
    "unknown": -1,
    "ok": 0,
    "30d": 1,
    "7d": 2,
    "1d": 3,
    "expired": 4,
}
OUTCOME_TO_EXIT_CODE: Dict[str, int] = {
    "cancel": 0,
    "snooze": 2,
    "timeout": 10,
    "dry_run": 20,
    "error": 1,
}

TickStage = Literal["trigger_locked", "paused", "snoozed", "active", "warning", "confirm"]
AdapterFactory = Callable[..., ArchiveAdapter]

_ADAPTER_REGISTRY_LOCK = threading.RLock()
_ADAPTER_REGISTRY: Dict[str, AdapterFactory] = {}


class ControllerError(RuntimeError):
    """Base exception for controller errors."""


class AdapterNotFoundError(ControllerError, LookupError):
    """Raised when no ArchiveAdapter is registered for the requested adapter_id."""


class TriggerLockedError(ControllerError):
    """Raised when an operation is forbidden because post-trigger read-only lock is active."""


def register_adapter(adapter_id: str, factory: AdapterFactory) -> None:
    """Register an ArchiveAdapter factory under a normalized adapter_id."""
    key = str(adapter_id or "").strip().lower()
    if not key:
        raise ValueError("adapter_id must be a non-empty string.")
    if not callable(factory):
        raise TypeError("Adapter factory must be callable.")
    with _ADAPTER_REGISTRY_LOCK:
        _ADAPTER_REGISTRY[key] = factory


def unregister_adapter(adapter_id: str) -> None:
    """Remove an adapter_id from the local registry if present."""
    key = str(adapter_id or "").strip().lower()
    with _ADAPTER_REGISTRY_LOCK:
        _ADAPTER_REGISTRY.pop(key, None)


def list_registered_adapters() -> List[str]:
    """Return sorted adapter IDs registered in the local adapter registry."""
    with _ADAPTER_REGISTRY_LOCK:
        return sorted(_ADAPTER_REGISTRY.keys())


def _invoke_adapter_factory(factory: Any, cfg: Optional[DeadmanConfig]) -> ArchiveAdapter:
    if isinstance(factory, ArchiveAdapter):
        return factory
    try:
        instance = factory(cfg)
    except TypeError:
        instance = factory()
    if not isinstance(instance, ArchiveAdapter):
        raise TypeError(
            f"Adapter factory returned {type(instance).__name__}, expected ArchiveAdapter."
        )
    return instance


def resolve_adapter(adapter_id: str, cfg: Optional[DeadmanConfig] = None) -> ArchiveAdapter:
    """Resolve an ArchiveAdapter by ID from local registry, adapters package, or entry points."""
    key = str(adapter_id or "").strip().lower()
    if not key:
        raise AdapterNotFoundError("adapter_id must be non-empty.")

    with _ADAPTER_REGISTRY_LOCK:
        local_factory = _ADAPTER_REGISTRY.get(key)
    if local_factory is not None:
        return _invoke_adapter_factory(local_factory, cfg)

    # Dynamic lookup against astrbot_deadman.adapters / adapters.base without hardcoding
    # any concrete adapter implementation in core/controller.py.
    for module_name in ("astrbot_deadman.adapters", "astrbot_deadman.adapters.base"):
        try:
            adapters_pkg = importlib.import_module(module_name)
        except Exception:
            continue

        for resolver_name in ("resolve_adapter", "get_adapter", "create_adapter"):
            resolver_fn = getattr(adapters_pkg, resolver_name, None)
            if callable(resolver_fn):
                resolved = None
                try:
                    resolved = resolver_fn(key)
                except TypeError:
                    if cfg is not None:
                        try:
                            resolved = resolver_fn(key, cfg)
                        except (LookupError, KeyError):
                            resolved = None
                except (LookupError, KeyError):
                    resolved = None
                if isinstance(resolved, ArchiveAdapter):
                    return resolved

        pkg_registry = getattr(adapters_pkg, "ADAPTER_REGISTRY", None)
        if isinstance(pkg_registry, Mapping) and key in pkg_registry:
            return _invoke_adapter_factory(pkg_registry[key], cfg)

    # Python entry point discovery for third-party community adapters.
    try:
        eps = importlib.metadata.entry_points(group="astrbot_deadman.adapters")
        for ep in eps:
            if ep.name.strip().lower() == key:
                loaded = ep.load()
                return _invoke_adapter_factory(loaded, cfg)
    except Exception as exc:
        logger.debug("Adapter entry-point discovery skipped: %s", exc)

    available = ", ".join(list_registered_adapters()) or "none"
    raise AdapterNotFoundError(
        f"No ArchiveAdapter registered for adapter_id={key!r} (registered: {available})."
    )


def _truncate_seconds(dt: Optional[datetime]) -> Optional[datetime]:
    """Normalize a datetime to timezone-aware UTC with whole-second precision."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc, microsecond=0)
    return dt.astimezone(timezone.utc).replace(microsecond=0)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(256 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(text)
            fh.flush()
        tmp_path.replace(path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _path_key(path: Optional[Path]) -> Optional[str]:
    if path is None:
        return None
    path_obj = Path(path)
    try:
        return str(path_obj.resolve())
    except OSError:
        return str(path_obj)


def _unique_paths(paths: Iterable[Optional[Path]]) -> List[Path]:
    result: List[Path] = []
    seen: set[str] = set()
    for p in paths:
        if p is None:
            continue
        path_obj = Path(p)
        key = _path_key(path_obj)
        assert key is not None
        if key not in seen:
            seen.add(key)
            result.append(path_obj)
    return result


def _is_encrypted_artifact(path: Path) -> bool:
    """Return True if path has an encrypted suffix (.enc / .enc.partNNN) or ADME1 header."""
    if _ENCRYPTED_ARTIFACT_RE.search(path.name):
        return True
    from astrbot_deadman.crypto.aead import is_encrypted_envelope

    return is_encrypted_envelope(path)


def _delete_files_fail_closed(paths: Iterable[Path]) -> List[Path]:
    deleted: List[Path] = []
    for path in _unique_paths(paths):
        try:
            if path.is_file() or path.is_symlink():
                path.unlink()
                deleted.append(path)
        except OSError as exc:
            logger.error("Failed deleting archive artifact '%s': %s", path, exc)
    return deleted


def _standalone_decrypt_source_path() -> Path:
    return bundle_asset_path("crypto", STANDALONE_DECRYPT_FILENAME)


def _create_default_cipher() -> ArchiveCipher:
    from astrbot_deadman.crypto.aead import StreamingAeadCipher

    return StreamingAeadCipher()


@dataclass
class TickResult:
    """Structured outcome of one DeadmanController.tick() evaluation."""

    ok: bool
    stage: TickStage
    action: str
    detail: str = ""
    now_utc: Optional[str] = None
    last_alive_utc: Optional[str] = None
    last_alive_source: str = ""
    idle_hours: Optional[float] = None
    remaining_hours: Optional[float] = None
    armed: bool = False
    paused: bool = False
    snoozed: bool = False
    snooze_until_utc: Optional[str] = None
    trigger_locked: bool = False
    triggered_public_utc: Optional[str] = None
    dry_run: bool = False
    pushed_to_cloud: bool = False
    released: bool = False
    popup_outcome: Optional[PopupOutcome] = None
    popup_detail: str = ""
    pat_stage: PatExpiryStage = "ok"
    pat_alert_sent: bool = False
    notifications: List[ChannelResult] = field(default_factory=list)
    post_release_notifications: List[ChannelResult] = field(default_factory=list)
    activity_signals: List[ActivitySignal] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "stage": self.stage,
            "action": self.action,
            "detail": self.detail,
            "now_utc": self.now_utc,
            "last_alive_utc": self.last_alive_utc,
            "last_alive_source": self.last_alive_source,
            "idle_hours": self.idle_hours,
            "remaining_hours": self.remaining_hours,
            "armed": self.armed,
            "paused": self.paused,
            "snoozed": self.snoozed,
            "snooze_until_utc": self.snooze_until_utc,
            "trigger_locked": self.trigger_locked,
            "triggered_public_utc": self.triggered_public_utc,
            "dry_run": self.dry_run,
            "pushed_to_cloud": self.pushed_to_cloud,
            "released": self.released,
            "popup_outcome": self.popup_outcome,
            "popup_detail": self.popup_detail,
            "pat_stage": self.pat_stage,
            "pat_alert_sent": self.pat_alert_sent,
            "notifications": [n.to_dict() for n in self.notifications],
            "post_release_notifications": [n.to_dict() for n in self.post_release_notifications],
            "activity_signals": [s.to_dict() for s in self.activity_signals],
        }


@dataclass
class BackupSyncResult:
    """Structured outcome of DeadmanController.run_backup_sync()."""

    ok: bool
    skipped: bool = False
    stage: str = ""
    reason: str = ""
    detail: str = ""
    adapter_id: str = ""
    encrypted: bool = False
    uploaded: bool = False
    archive_sha256: Optional[str] = None
    artifacts: List[Path] = field(default_factory=list)
    artifacts_deleted: List[Path] = field(default_factory=list)
    audit_report: Optional[AuditReport] = None
    verify_result: Optional[VerifyResult] = None
    release_sync: Optional[ReleaseSyncResult] = None
    heartbeat_sync: Optional[SyncResult] = None
    notifications: List[ChannelResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "skipped": self.skipped,
            "stage": self.stage,
            "reason": self.reason,
            "detail": self.detail,
            "adapter_id": self.adapter_id,
            "encrypted": self.encrypted,
            "uploaded": self.uploaded,
            "archive_sha256": self.archive_sha256,
            "artifacts": [str(p) for p in self.artifacts],
            "artifacts_deleted": [str(p) for p in self.artifacts_deleted],
            "audit_report": self.audit_report.to_dict() if self.audit_report else None,
            "verify_result": self.verify_result.to_dict() if self.verify_result else None,
            "release_sync": self.release_sync.to_dict() if self.release_sync else None,
            "heartbeat_sync": self.heartbeat_sync.to_dict() if self.heartbeat_sync else None,
            "notifications": [n.to_dict() for n in self.notifications],
        }


@dataclass
class ControlResult:
    """Structured outcome of manual control actions (keepalive, pause, arm, unlock)."""

    ok: bool
    action: str
    detail: str = ""
    armed: bool = False
    paused: bool = False
    paused_updated_at_utc: Optional[str] = None
    trigger_locked: bool = False
    last_alive_utc: Optional[str] = None
    last_alive_source: str = ""
    pushed_to_cloud: bool = False
    sync_result: Optional[SyncResult] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "action": self.action,
            "detail": self.detail,
            "armed": self.armed,
            "paused": self.paused,
            "paused_updated_at_utc": self.paused_updated_at_utc,
            "trigger_locked": self.trigger_locked,
            "last_alive_utc": self.last_alive_utc,
            "last_alive_source": self.last_alive_source,
            "pushed_to_cloud": self.pushed_to_cloud,
            "sync_result": self.sync_result.to_dict() if self.sync_result else None,
        }


@dataclass
class DaemonSummary:
    """Summary returned when DeadmanController.run_daemon() stops cleanly."""

    ticks_executed: int = 0
    backup_checks_executed: int = 0
    errors: List[str] = field(default_factory=list)
    started_at_utc: Optional[str] = None
    stopped_at_utc: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ticks_executed": self.ticks_executed,
            "backup_checks_executed": self.backup_checks_executed,
            "errors": list(self.errors),
            "started_at_utc": self.started_at_utc,
            "stopped_at_utc": self.stopped_at_utc,
        }


class DeadmanController:
    """Central 4-stage deadman state machine and backup orchestration engine."""

    def __init__(
        self,
        cfg: DeadmanConfig,
        *,
        config_path: Optional[Union[str, Path]] = None,
        state_store: Optional[StateStore] = None,
        secret_store: Optional[SecretStore] = None,
        activity_provider: Optional[ActivityProvider] = None,
        github_sync: Optional[GitHubSyncClient] = None,
        notifier: Optional[NotificationHub] = None,
        popup_provider: Optional[PopupProvider] = None,
        adapter: Optional[ArchiveAdapter] = None,
        cipher: Optional[ArchiveCipher] = None,
        clock: Optional[Callable[[], datetime]] = None,
        hostname: Optional[str] = None,
    ) -> None:
        self.cfg = cfg
        self.config_path: Optional[Path] = (
            Path(config_path).expanduser().resolve() if config_path is not None else None
        )
        self._clock: Callable[[], datetime] = clock or utc_now
        self._hostname: str = (hostname or socket.gethostname() or "local").strip() or "local"

        self._state_lock = threading.RLock()
        self._tick_lock = threading.Lock()
        self._backup_lock = threading.Lock()
        self._active_confirm_cycle: Optional[str] = None
        self._latest_audit_report: Optional[AuditReport] = None

        self.state_store: StateStore = state_store or StateStore(
            self.cfg.resolve_path(self.cfg.state_file)
        )
        self.secret_store: SecretStore = secret_store or create_default_secret_store(
            self.cfg.resolve_path(self.cfg.secrets_dir)
        )

        self._manual_keepalive: Optional[ManualKeepaliveProvider] = None
        if activity_provider is not None:
            self.activity_provider: ActivityProvider = activity_provider
        else:
            self.activity_provider = self._build_default_activity_provider()

        if github_sync is not None:
            self.github_sync: Optional[GitHubSyncClient] = github_sync
        elif self.cfg.github.repo.strip():
            self.github_sync = GitHubSyncClient(
                self.cfg,
                secret_store=self.secret_store,
                clock_fn=self._clock,
            )
        else:
            self.github_sync = None

        self.notifier: NotificationHub = notifier or NotificationHub.from_config(
            self.cfg, secret_store=self.secret_store
        )
        self.popup_provider: PopupProvider = popup_provider or create_popup_provider(
            notify_cb=None,
            check_cancelled=self._is_active_confirm_cancelled,
            repo=self.cfg.github.repo,
            repo_url=self._repo_url(),
        )
        self._adapter: Optional[ArchiveAdapter] = adapter
        self._cipher: Optional[ArchiveCipher] = cipher

    @classmethod
    def from_config_path(
        cls,
        config_path: Union[str, Path],
        **kwargs: Any,
    ) -> DeadmanController:
        """Load DeadmanConfig from disk and construct a bound DeadmanController."""
        from astrbot_deadman.core.config import load_config

        resolved = Path(config_path).expanduser().resolve()
        cfg = load_config(resolved, missing_ok=True)
        return cls(cfg, config_path=resolved, **kwargs)

    # -----------------------------------------------------------------------
    # Internal Helpers
    # -----------------------------------------------------------------------

    def _now(self) -> datetime:
        now = _truncate_seconds(self._clock())
        assert now is not None
        return now

    def _now_iso(self) -> str:
        formatted = format_utc_datetime(self._now())
        assert formatted is not None
        return formatted

    def _lang(self) -> str:
        return "en" if str(self.cfg.profile.language).strip().lower().startswith("en") else "zh"

    def _repo_url(self) -> str:
        repo = self.cfg.github.repo.strip()
        return f"https://github.com/{repo}" if repo else ""

    def _release_url(self) -> str:
        repo_url = self._repo_url()
        if not repo_url:
            return ""
        tag = (self.cfg.github.release_tag or "latest-backup").strip() or "latest-backup"
        return f"{repo_url}/releases/tag/{tag}"

    def _restore_guide_url(self) -> str:
        repo_url = self._repo_url()
        if not repo_url:
            return ""
        tag = (self.cfg.github.release_tag or "latest-backup").strip() or "latest-backup"
        guide_name = (self.cfg.archive.restore_guide_name or "RESTORE-GUIDE.md").strip()
        guide_name = guide_name or "RESTORE-GUIDE.md"
        return f"{repo_url}/releases/download/{tag}/{guide_name}"

    def _read_local_sealed_note(self, max_chars: int = 800) -> str:
        msg_path = self.cfg.resolve_path(self.cfg.state_dir) / "MESSAGE.md"
        if not msg_path.is_file():
            return ""
        try:
            text = msg_path.read_text(encoding="utf-8-sig", errors="replace").strip()
        except OSError:
            return ""
        if max_chars > 0 and len(text) > max_chars:
            return text[:max_chars].rstrip() + "..."
        return text

    def _local_actor(self, suffix: str = "controller") -> str:
        return f"local:{self._hostname}:{suffix}"

    def _has_github_remote(self) -> bool:
        return self.github_sync is not None and bool(self.cfg.github.repo.strip())

    def _persist_config(self) -> None:
        if self.config_path is None:
            return
        try:
            save_config(self.cfg, self.config_path, validate=False)
        except Exception as exc:
            logger.warning("Failed persisting config to '%s': %s", self.config_path, exc)

    def _build_default_activity_provider(self) -> CompositeActivityProvider:
        providers: List[ActivityProvider] = []
        if self.cfg.activity.os_idle_enabled:
            providers.append(create_os_idle_provider(clock=self._clock))

        if self.cfg.activity.astrbot_chat_enabled:
            raw_data_dir = self.cfg.archive.astrbot.data_dir.strip()
            resolved_data_dir = (
                self.cfg.resolve_path(raw_data_dir) if raw_data_dir else None
            )
            owner_ids = list(
                dict.fromkeys(
                    [
                        *self.cfg.activity.astrbot_owner_ids,
                        *self.cfg.archive.astrbot.extra_owner_ids,
                    ]
                )
            )
            providers.append(
                AstrBotChatActivityProvider(
                    data_dir=resolved_data_dir,
                    owner_ids=owner_ids or None,
                    clock=self._clock,
                )
            )

        manual = ManualKeepaliveProvider(
            getter=self._get_persisted_last_alive,
            clock=self._clock,
        )
        self._manual_keepalive = manual
        providers.append(manual)
        return CompositeActivityProvider(providers, clock=self._clock)

    def _get_persisted_last_alive(self) -> Optional[str]:
        try:
            return self.state_store.load().last_alive_utc
        except Exception:
            return None

    def _is_active_confirm_cancelled(self) -> bool:
        """Cancellation predicate for GraceWaitPopupProvider polling."""
        with self._state_lock:
            if self.cfg.paused or not self.cfg.armed:
                return True
            state = self.state_store.load()
            if state.trigger_locked or state.triggered_public_utc:
                return True
            if state.snooze_until_utc:
                snooze_dt = _truncate_seconds(parse_utc_datetime(state.snooze_until_utc))
                if snooze_dt is None or self._now() < snooze_dt:
                    return True
            cycle = self._active_confirm_cycle
            if cycle and state.last_alive_utc:
                cycle_dt = _truncate_seconds(parse_utc_datetime(cycle))
                cur_dt = _truncate_seconds(parse_utc_datetime(state.last_alive_utc))
                if cycle_dt is not None and cur_dt is not None and cur_dt > cycle_dt:
                    return True
        return False

    def _local_paused_timestamp(self, state: LocalRuntimeState) -> Optional[datetime]:
        cfg_ts = _truncate_seconds(parse_utc_datetime(self.cfg.paused_updated_at_utc))
        state_ts = _truncate_seconds(parse_utc_datetime(state.paused_updated_at_utc))
        if cfg_ts is not None and state_ts is not None:
            return max(cfg_ts, state_ts)
        return cfg_ts or state_ts

    def _arbitrate_paused(
        self,
        state: LocalRuntimeState,
        cloud_hb: Optional[HeartbeatState],
    ) -> Tuple[bool, bool]:
        """Last-write-wins arbitration for `paused` between local config/state and cloud.

        Returns ``(adopted_from_cloud, local_needs_push)``.
        """
        if cloud_hb is None:
            return (False, False)

        local_ts = self._local_paused_timestamp(state)
        cloud_ts = _truncate_seconds(parse_utc_datetime(cloud_hb.paused_updated_at_utc))

        if cloud_hb.paused == self.cfg.paused:
            if cloud_ts is not None and (local_ts is None or cloud_ts > local_ts):
                ts_iso = format_utc_datetime(cloud_ts)
                self.cfg.paused_updated_at_utc = ts_iso
                state.paused_updated_at_utc = ts_iso
                self._persist_config()
            elif local_ts is not None and cloud_ts is None:
                return (False, True)
            return (False, False)

        # Split-brain conflict: cloud_hb.paused != self.cfg.paused.
        if cloud_ts is not None and (local_ts is None or cloud_ts > local_ts):
            ts_iso = format_utc_datetime(cloud_ts)
            self.cfg.paused = bool(cloud_hb.paused)
            self.cfg.paused_updated_at_utc = ts_iso
            state.paused_updated_at_utc = ts_iso
            self._persist_config()
            logger.info(
                "Adopted cloud paused=%s (paused_updated_at_utc=%s) via last-write-wins.",
                self.cfg.paused,
                ts_iso,
            )
            return (True, False)

        if local_ts is not None and (cloud_ts is None or local_ts >= cloud_ts):
            ts_iso = format_utc_datetime(local_ts)
            self.cfg.paused_updated_at_utc = ts_iso
            state.paused_updated_at_utc = ts_iso
            return (False, True)

        # Both timestamps missing (legacy v1 payload): fail-safe toward paused=True.
        if cloud_hb.paused and not self.cfg.paused:
            self.cfg.paused = True
            self._persist_config()
            return (True, False)
        return (False, True)

    def _build_heartbeat_state(
        self,
        state: LocalRuntimeState,
        *,
        now_iso: str,
        updated_by: str,
        armed_override: Optional[bool] = None,
    ) -> HeartbeatState:
        local_paused_ts = self._local_paused_timestamp(state)
        paused_ts_iso = (
            format_utc_datetime(local_paused_ts)
            if local_paused_ts is not None
            else (self.cfg.paused_updated_at_utc or state.paused_updated_at_utc)
        )
        return HeartbeatState(
            schema_version=2,
            armed=self.cfg.armed if armed_override is None else bool(armed_override),
            paused=self.cfg.paused,
            paused_updated_at_utc=paused_ts_iso,
            warning_hours=float(self.cfg.timing.warning_hours),
            trigger_hours=float(self.cfg.timing.trigger_hours),
            popup_seconds=int(self.cfg.timing.popup_seconds),
            cloud_grace_minutes=int(self.cfg.timing.cloud_grace_minutes),
            backup_interval_days=int(self.cfg.timing.backup_interval_days),
            last_alive_utc=state.last_alive_utc,
            last_alive_source=state.last_alive_source,
            snooze_until_utc=state.snooze_until_utc,
            last_backup_utc=state.last_backup_sync_utc,
            last_backup_sha256=state.last_backup_sha256,
            last_backup_audit_passed=bool(state.last_backup_audit_passed),
            triggered_public_utc=state.triggered_public_utc,
            trigger_locked=bool(state.trigger_locked or state.triggered_public_utc),
            updated_by=updated_by,
            updated_at_utc=now_iso,
        )

    def _process_pat_expiry(
        self,
        pat_info: Optional[PatExpiryInfo],
    ) -> Tuple[bool, List[ChannelResult]]:
        """Evaluate PAT expiration stage transitions and dispatch alerts outside `_state_lock`."""
        if pat_info is None or pat_info.stage == "unknown":
            return (False, [])

        observed_stage: PatExpiryStage = pat_info.stage
        observed_exp_iso = format_utc_datetime(pat_info.expires_at_utc)
        event: Optional[NotifyEvent] = None
        prev_exp_iso: Optional[str] = None

        with self._state_lock:
            state = self.state_store.load()
            prev_stage = state.pat_alert_stage or "ok"
            prev_exp_iso = state.pat_expires_at_utc

            # PAT rotated to a healthy token -> reset stage automatically.
            if observed_stage == "ok":
                if prev_stage != "ok" or (observed_exp_iso and observed_exp_iso != prev_exp_iso):
                    state.pat_alert_stage = "ok"
                    state.pat_expires_at_utc = observed_exp_iso
                    self.state_store.save(state)
                return (False, [])

            if observed_stage not in PAT_ALERT_STAGES:
                return (False, [])

            # Detect token rotation to a different (newer) short-lived PAT so alerts re-arm.
            rotated_to_different_expiring = False
            if observed_exp_iso and prev_exp_iso and observed_exp_iso != prev_exp_iso:
                obs_dt = _truncate_seconds(parse_utc_datetime(observed_exp_iso))
                prev_dt = _truncate_seconds(parse_utc_datetime(prev_exp_iso))
                if obs_dt is not None and prev_dt is not None and obs_dt > prev_dt:
                    rotated_to_different_expiring = True

            prev_sev = PAT_STAGE_SEVERITY.get(prev_stage, 0)
            obs_sev = PAT_STAGE_SEVERITY.get(observed_stage, 0)
            is_worse = obs_sev > prev_sev

            changed = False
            if observed_exp_iso and state.pat_expires_at_utc != observed_exp_iso:
                state.pat_expires_at_utc = observed_exp_iso
                changed = True

            if not is_worse and not rotated_to_different_expiring:
                if changed:
                    self.state_store.save(state)
                return (False, [])

            if changed:
                self.state_store.save(state)
            event = self._build_pat_expiry_event(pat_info, observed_exp_iso)

        # Dispatch PAT expiry notification strictly OUTSIDE `_state_lock`.
        assert event is not None
        results = self.notifier.dispatch(event)
        if (not results) or any(r.ok for r in results):
            with self._state_lock:
                state = self.state_store.load()
                state.pat_alert_stage = observed_stage
                state.pat_expires_at_utc = observed_exp_iso or prev_exp_iso
                self.state_store.save(state)
            return (True, results)
        return (False, results)

    def _build_pat_expiry_event(
        self,
        pat_info: PatExpiryInfo,
        expires_iso: Optional[str],
    ) -> NotifyEvent:
        brand = self.cfg.profile.brand_name
        stage = pat_info.stage
        days_str = (
            f"{pat_info.days_remaining:.1f}"
            if pat_info.days_remaining is not None
            else stage
        )
        severity: Literal["warning", "critical"] = (
            "critical" if stage in ("1d", "expired") else "warning"
        )
        if self._lang() == "en":
            title = f"[{brand}] GitHub PAT expiration alert ({stage})"
            body = (
                f"Your GitHub personal access token is in stage '{stage}' "
                f"(remaining days: {days_str}, expires_at_utc: {expires_iso or 'unknown'}). "
                "Please rotate the token soon to keep heartbeat sync and cloud watchdog active."
            )
        else:
            title = f"[{brand}] GitHub PAT 即将过期提醒 ({stage})"
            body = (
                f"当前 GitHub 访问令牌已进入 '{stage}' 阶段"
                f"（剩余约 {days_str} 天，到期时间 UTC：{expires_iso or '未知'}）。"
                "请尽快轮换令牌以保持心跳同步与云端看门狗正常工作。"
            )
        return NotifyEvent(
            kind="pat_expiry",
            title=title,
            body=body,
            severity=severity,
            repo=self.cfg.github.repo,
            repo_url=self._repo_url(),
            remaining_hours=(
                pat_info.days_remaining * 24.0
                if pat_info.days_remaining is not None
                else None
            ),
            extra={
                "stage": stage,
                "expires_at_utc": expires_iso,
                "days_remaining": pat_info.days_remaining,
            },
        )

    def _build_warning_event(
        self,
        *,
        idle_hours: float,
        remaining_hours: float,
        cycle_key: str,
    ) -> NotifyEvent:
        brand = self.cfg.profile.brand_name
        if self._lang() == "en":
            title = f"[{brand}] Inactivity warning ({idle_hours:.1f}h idle)"
            body = (
                f"No owner activity detected for {idle_hours:.1f} hours. "
                f"Public release trigger threshold will be reached in {remaining_hours:.1f} hours. "
                "Interact with this device or send a keepalive to reset the timer."
            )
        else:
            title = f"[{brand}] 失联预警（已静止 {idle_hours:.1f} 小时）"
            body = (
                f"已连续 {idle_hours:.1f} 小时未检测到主人活动，"
                f"距离触发释放阈值还剩 {remaining_hours:.1f} 小时。"
                "请操作设备或发送保活信号以重置计时。"
            )
        return NotifyEvent(
            kind="warning",
            title=title,
            body=body,
            severity="warning",
            repo=self.cfg.github.repo,
            repo_url=self._repo_url(),
            remaining_hours=remaining_hours,
            extra={
                "cycle": cycle_key,
                "idle_hours": round(idle_hours, 2),
                "warning_hours": self.cfg.timing.warning_hours,
                "trigger_hours": self.cfg.timing.trigger_hours,
            },
        )

    def _build_trigger_pending_event(
        self,
        *,
        idle_hours: float,
        cycle_key: str,
        dry_run: bool,
    ) -> NotifyEvent:
        brand = self.cfg.profile.brand_name
        secs = int(self.cfg.timing.popup_seconds)
        if self._lang() == "en":
            prefix = "[DRY RUN] " if dry_run else ""
            title = f"{prefix}[{brand}] Final confirmation before public release"
            body = (
                f"Owner inactivity reached {idle_hours:.1f} hours. "
                f"Confirmation countdown ({secs}s) is active. "
                "Cancel or snooze now if you are present."
            )
        else:
            prefix = "[演练模式] " if dry_run else ""
            title = f"{prefix}[{brand}] 公开释放前最终确认"
            body = (
                f"已连续 {idle_hours:.1f} 小时未检测到活动，"
                f"正在进行 {secs} 秒最终确认倒计时。"
                "如果您仍在，请立即取消或延后。"
            )
        return NotifyEvent(
            kind="trigger_pending",
            title=title,
            body=body,
            severity="critical",
            repo=self.cfg.github.repo,
            repo_url=self._repo_url(),
            remaining_hours=secs / 3600.0,
            extra={
                "cycle": cycle_key,
                "idle_hours": round(idle_hours, 2),
                "popup_seconds": secs,
                "dry_run": dry_run,
            },
        )

    def _build_post_release_event(self, released_iso: str) -> NotifyEvent:
        brand = self.cfg.profile.brand_name
        bot_name = (
            self.cfg.profile.bot_name.strip()
            or self.cfg.profile.brand_name.strip()
            or "AstrBot"
        )
        repo = self.cfg.github.repo
        repo_url = self._repo_url()
        release_url = self._release_url()
        restore_guide_url = self._restore_guide_url()
        sealed_note_raw = self._read_local_sealed_note(max_chars=0)
        body_note = (
            sealed_note_raw[:800].rstrip() + "…"
            if len(sealed_note_raw) > 800
            else sealed_note_raw
        )
        if self._lang() == "en":
            title = f"[{brand}] Continuity archive released"
            body = (
                f"The continuity repository ({repo}) was switched to public at {released_iso}. "
                f"Access URL: {repo_url or repo}"
            )
            if body_note:
                body += f"\n\n--- MESSAGE.md ---\n{body_note}"
        else:
            title = f"[{brand}] 延续归档仓库已公开释放"
            body = (
                f"延续仓库（{repo}）已于 {released_iso} 转为公开。"
                f"访问地址：{repo_url or repo}"
            )
            if body_note:
                body += f"\n\n--- MESSAGE.md 节选 ---\n{body_note}"
        return NotifyEvent(
            kind="triggered_public",
            title=title,
            body=body,
            severity="critical",
            repo=repo,
            repo_url=repo_url,
            extra={
                "triggered_public_utc": released_iso,
                "released_at": released_iso,
                "repo_url": repo_url,
                "release_url": release_url,
                "restore_guide_url": restore_guide_url,
                "sealed_note": sealed_note_raw,
                "bot_name": bot_name,
            },
        )

    def _build_backup_failed_event(self, stage: str, reason: str) -> NotifyEvent:
        brand = self.cfg.profile.brand_name
        clean_reason = str(reason or "").strip().rstrip(".。!！?？ \t\r\n")
        if self._lang() == "en":
            title = f"[{brand}] Backup sync failed closed ({stage})"
            reason_display = clean_reason or "unknown error"
            body = (
                f"Continuity backup failed during stage '{stage}': {reason_display}. "
                "All unverified archive artifacts were removed and nothing was uploaded."
            )
        else:
            title = f"[{brand}] 归档备份失败已安全中止（{stage}）"
            reason_display = clean_reason or "未知错误"
            body = (
                f"延续备份在 '{stage}' 阶段失败：{reason_display}。"
                "所有未通过校验的归档产物已立即删除，未执行上传。"
            )
        return NotifyEvent(
            kind="backup_failed",
            title=title,
            body=body,
            severity="critical",
            repo=self.cfg.github.repo,
            repo_url=self._repo_url(),
            extra={"stage": stage, "reason": reason},
        )

    def _build_popup_copy(self, *, idle_hours: float, dry_run: bool) -> Tuple[str, str]:
        brand = self.cfg.profile.brand_name
        if self._lang() == "en":
            title = f"{brand} — Confirm Continuity Release"
            subtitle = (
                f"Idle for {idle_hours:.1f}h (threshold {self.cfg.timing.trigger_hours:.1f}h). "
                + (
                    "Dry-run rehearsal: repository will NOT be made public."
                    if dry_run
                    else "If not cancelled before countdown expires, repository will become public."
                )
            )
        else:
            title = f"{brand} — 延续归档释放确认"
            subtitle = (
                f"已静止 {idle_hours:.1f} 小时（阈值 {self.cfg.timing.trigger_hours:.1f} 小时）。"
                + (
                    "当前为演练模式，倒计时结束不会公开仓库。"
                    if dry_run
                    else "若倒计时结束未取消，将把延续仓库转为公开。"
                )
            )
        return title, subtitle

    def _resolve_audit_report_path(self) -> Path:
        output_dir = self.cfg.resolve_path(self.cfg.archive.output_dir)
        return output_dir / self.cfg.archive.audit_report_name

    def _verify_latest_audit_gate(self, state: LocalRuntimeState) -> Tuple[bool, str]:
        """Fail-closed verification that the latest backup audit passed with zero hits."""
        if not state.last_backup_audit_passed:
            return (False, "last_backup_audit_not_passed")

        report_path = self._resolve_audit_report_path()
        if report_path.is_file():
            try:
                raw = json.loads(report_path.read_text(encoding="utf-8-sig"))
                if not isinstance(raw, Mapping):
                    return (False, "audit_report_invalid_json_root")
                report = AuditReport.from_dict(raw)
            except Exception as exc:
                return (False, f"audit_report_unreadable:{type(exc).__name__}")
            if not report.passed or report.total_hits != 0:
                return (
                    False,
                    f"audit_report_failed:passed={report.passed},total_hits={report.total_hits}",
                )
            return (True, "verified_audit_report_file")

        if self._latest_audit_report is not None:
            rep = self._latest_audit_report
            if rep.passed and rep.total_hits == 0:
                return (True, "verified_audit_report_memory")
            return (
                False,
                f"audit_report_failed:passed={rep.passed},total_hits={rep.total_hits}",
            )

        return (False, "audit_report_missing")

    def _probe_activity(self) -> Tuple[ActivitySignal, List[ActivitySignal]]:
        probe_with_breakdown = getattr(self.activity_provider, "probe_with_breakdown", None)
        if callable(probe_with_breakdown):
            winner, signals = probe_with_breakdown()
            return winner, list(signals)
        winner = self.activity_provider.probe()
        return winner, [winner]

    def _fetch_cloud_heartbeat_safe(
        self,
    ) -> Tuple[Optional[HeartbeatState], Optional[PatExpiryInfo], Optional[str]]:
        if not self._has_github_remote():
            return (None, None, None)
        assert self.github_sync is not None
        try:
            hb, _sha = self.github_sync.fetch_heartbeat()
            return (hb, getattr(self.github_sync, "last_pat_expiry", None), None)
        except Exception as exc:
            logger.warning("Failed fetching remote heartbeat: %s", exc)
            return (None, getattr(self.github_sync, "last_pat_expiry", None), str(exc))

    def _push_heartbeat_safe(
        self,
        hb: HeartbeatState,
        *,
        commit_message: Optional[str] = None,
    ) -> Optional[SyncResult]:
        if not self._has_github_remote():
            return None
        assert self.github_sync is not None
        try:
            return self.github_sync.push_heartbeat(hb, commit_message=commit_message)
        except Exception as exc:
            logger.warning("Failed pushing remote heartbeat: %s", exc)
            return SyncResult(ok=False, action="push_heartbeat", detail=str(exc))

    def _fetch_cloud_state_safe(
        self,
    ) -> Tuple[Optional[CloudState], Optional[PatExpiryInfo], Optional[str]]:
        if not self._has_github_remote():
            return (None, None, None)
        assert self.github_sync is not None
        fetch_fn = getattr(self.github_sync, "fetch_cloud_state", None)
        if not callable(fetch_fn):
            return (None, getattr(self.github_sync, "last_pat_expiry", None), None)
        try:
            cs, _sha = fetch_fn()
            return (cs, getattr(self.github_sync, "last_pat_expiry", None), None)
        except Exception as exc:
            logger.warning("Failed fetching remote cloud state: %s", exc)
            return (None, getattr(self.github_sync, "last_pat_expiry", None), str(exc))

    def _push_cloud_state_safe(
        self,
        cs: CloudState,
        *,
        commit_message: Optional[str] = None,
        max_conflict_retries: int = 3,
    ) -> Optional[SyncResult]:
        if not self._has_github_remote():
            return None
        assert self.github_sync is not None
        push_fn = getattr(self.github_sync, "push_cloud_state", None)
        if not callable(push_fn):
            return None
        try:
            try:
                return push_fn(
                    cs,
                    commit_message=commit_message,
                    max_conflict_retries=max_conflict_retries,
                )
            except TypeError:
                return push_fn(cs, commit_message=commit_message)
        except Exception as exc:
            logger.warning("Failed pushing remote cloud state: %s", exc)
            return SyncResult(ok=False, action="push_cloud_state", detail=str(exc))

    @staticmethod
    def _is_channel_enabled(channel: Any) -> bool:
        try:
            return bool(getattr(channel, "enabled", True))
        except Exception:
            return False

    @staticmethod
    def _is_channel_cloud_syncable(channel: Any) -> bool:
        try:
            return bool(getattr(channel, "is_cloud_syncable", True))
        except Exception:
            return True

    def _dispatch_post_release_with_cloud_dedup(
        self,
        released_iso: str,
    ) -> Tuple[NotifyEvent, List[ChannelResult], bool, List[ChannelResult]]:
        """Dispatch post-release notices with Local <-> Cloud zero-double-send deduplication."""
        release_event = self._build_post_release_event(released_iso)
        pat_alert_sent = False
        pat_notifications: List[ChannelResult] = []

        remote_cs, cs_pat, _cs_err = self._fetch_cloud_state_safe()
        if cs_pat is not None:
            p_sent, p_res = self._process_pat_expiry(cs_pat)
            pat_alert_sent = pat_alert_sent or p_sent
            pat_notifications.extend(p_res)

        cloud_already_sent = bool(
            remote_cs is not None
            and remote_cs.post_release_sent_utc
            and getattr(remote_cs, _CLOUD_POST_RELEASE_TRIGGER_FIELD, None)
            in (None, released_iso)
        )

        has_channel_list = hasattr(self.notifier, "post_release_channels")
        raw_channels = (
            list(getattr(self.notifier, "post_release_channels", ()) or ())
            if has_channel_list
            else []
        )
        enabled_channels = [ch for ch in raw_channels if self._is_channel_enabled(ch)]
        local_only_channels = [
            ch for ch in enabled_channels if not self._is_channel_cloud_syncable(ch)
        ]
        cloud_syncable_channels = [
            ch for ch in enabled_channels if self._is_channel_cloud_syncable(ch)
        ]

        if cloud_already_sent:
            if local_only_channels:
                post_release_results = self.notifier.send_post_release_notices(
                    event=release_event,
                    channels=local_only_channels,
                )
            else:
                post_release_results = []
            return (release_event, post_release_results, pat_alert_sent, pat_notifications)

        post_release_results = self.notifier.send_post_release_notices(event=release_event)

        if has_channel_list:
            if not cloud_syncable_channels:
                should_mark_cloud_sent = True
            elif len(post_release_results) == len(enabled_channels):
                should_mark_cloud_sent = any(
                    res.ok
                    for ch, res in zip(enabled_channels, post_release_results, strict=True)
                    if self._is_channel_cloud_syncable(ch)
                )
            else:
                cloud_names = {str(getattr(ch, "name", "")) for ch in cloud_syncable_channels}
                should_mark_cloud_sent = any(
                    res.ok for res in post_release_results if res.channel in cloud_names
                )
        else:
            should_mark_cloud_sent = (not post_release_results) or any(
                res.ok for res in post_release_results
            )

        if should_mark_cloud_sent and self._has_github_remote():
            cs_to_push = (
                CloudState.from_dict(remote_cs.to_dict())
                if remote_cs is not None
                else CloudState()
            )
            cs_to_push.post_release_sent_utc = released_iso
            setattr(cs_to_push, _CLOUD_POST_RELEASE_TRIGGER_FIELD, released_iso)
            cs_to_push.last_check_utc = released_iso
            cs_push_res = self._push_cloud_state_safe(
                cs_to_push,
                commit_message="chore(deadman): update cloud watchdog state [skip ci]",
                max_conflict_retries=3,
            )
            if cs_push_res is not None:
                p_sent, p_res = self._process_pat_expiry(
                    cs_push_res.pat_expiry
                    or getattr(self.github_sync, "last_pat_expiry", None),
                )
                pat_alert_sent = pat_alert_sent or p_sent
                pat_notifications.extend(p_res)
                if not cs_push_res.ok:
                    logger.warning(
                        "Failed persisting post_release_sent_utc to remote cloud_state.json: %s",
                        cs_push_res.detail,
                    )

        return (release_event, post_release_results, pat_alert_sent, pat_notifications)

    # -----------------------------------------------------------------------
    # Public 4-Stage State Machine
    # -----------------------------------------------------------------------

    def tick(
        self,
        dry_run: Optional[bool] = None,
        *,
        force_push: bool = False,
    ) -> TickResult:
        """Execute one serialized 4-stage deadman evaluation tick."""
        with self._tick_lock:
            res = self._tick_serialized(dry_run=dry_run, force_push=force_push)
        idle_str = f"{res.idle_hours:.2f}h" if res.idle_hours is not None else "n/a"
        log_fn = logger.warning if (not res.ok or res.released) else logger.info
        log_fn(
            "tick stage=%s action=%s source=%s idle_h=%s armed=%s paused=%s pushed=%s%s",
            res.stage,
            res.action,
            res.last_alive_source or "-",
            idle_str,
            res.armed,
            res.paused,
            res.pushed_to_cloud,
            f" detail={res.detail}" if (not res.ok or res.released) else "",
        )
        return res

    def _tick_serialized(
        self,
        dry_run: Optional[bool] = None,
        *,
        force_push: bool = False,
    ) -> TickResult:
        """Inner tick implementation guarded by `self._tick_lock`."""
        now = self._now()
        now_iso = format_utc_datetime(now)
        assert now_iso is not None

        notifications: List[ChannelResult] = []
        pat_alert_sent = False
        pushed_to_cloud = False

        with self._state_lock:
            state = self.state_store.load()

            # Stage 0a: Post-trigger read-only lock (local).
            if state.trigger_locked or state.triggered_public_utc:
                state.trigger_locked = True
                state.last_tick_utc = now_iso
                self.state_store.save(state)
                return TickResult(
                    ok=True,
                    stage="trigger_locked",
                    action="locked",
                    detail="Post-trigger read-only lock is active.",
                    now_utc=now_iso,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    trigger_locked=True,
                    triggered_public_utc=state.triggered_public_utc,
                    pat_stage=state.pat_alert_stage,
                )

        # Fetch cloud heartbeat and dispatch PAT expiry alerts outside `_state_lock`.
        cloud_hb, fetched_pat, fetch_err = self._fetch_cloud_heartbeat_safe()
        pat_sent, pat_results = self._process_pat_expiry(fetched_pat)
        pat_alert_sent = pat_alert_sent or pat_sent
        notifications.extend(pat_results)

        paused_hb_to_push: Optional[HeartbeatState] = None
        paused_short_circuit = False

        with self._state_lock:
            state = self.state_store.load()
            if cloud_hb is not None:
                state.last_cloud_sync_utc = now_iso
            elif fetch_err:
                state.last_error = f"cloud_fetch_failed: {fetch_err}"

            # Stage 0b: Sync post-trigger read-only lock from cloud.
            if cloud_hb is not None and (cloud_hb.trigger_locked or cloud_hb.triggered_public_utc):
                state.triggered_public_utc = cloud_hb.triggered_public_utc or now_iso
                state.trigger_locked = True
                state.last_tick_utc = now_iso
                self.state_store.save(state)
                return TickResult(
                    ok=True,
                    stage="trigger_locked",
                    action="locked_from_cloud",
                    detail="Adopted post-trigger read-only lock from cloud heartbeat.",
                    now_utc=now_iso,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    trigger_locked=True,
                    triggered_public_utc=state.triggered_public_utc,
                    pat_stage=state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                )

            # Pause split-brain arbitration (last-write-wins on paused_updated_at_utc).
            _adopted_pause, pause_needs_push = self._arbitrate_paused(state, cloud_hb)

            # Adopt fresher cloud last_alive_utc & snooze semantics before Stage 0 snooze check.
            cloud_alive_dt = (
                _truncate_seconds(parse_utc_datetime(cloud_hb.last_alive_utc))
                if cloud_hb is not None
                else None
            )
            local_alive_dt = _truncate_seconds(parse_utc_datetime(state.last_alive_utc))

            if cloud_hb is not None:
                if cloud_alive_dt is not None and (
                    local_alive_dt is None or cloud_alive_dt > local_alive_dt
                ):
                    state.last_alive_utc = format_utc_datetime(cloud_alive_dt)
                    state.last_alive_source = cloud_hb.last_alive_source or "cloud_heartbeat"
                    state.snooze_until_utc = cloud_hb.snooze_until_utc
                    local_alive_dt = cloud_alive_dt
                elif cloud_hb.snooze_until_utc:
                    cloud_snooze = _truncate_seconds(parse_utc_datetime(cloud_hb.snooze_until_utc))
                    local_snooze = _truncate_seconds(parse_utc_datetime(state.snooze_until_utc))
                    if cloud_snooze is not None and (
                        local_snooze is None or cloud_snooze > local_snooze
                    ):
                        state.snooze_until_utc = format_utc_datetime(cloud_snooze)

                if state.last_backup_sync_utc is None and cloud_hb.last_backup_utc:
                    state.last_backup_sync_utc = cloud_hb.last_backup_utc
                    state.last_backup_sha256 = cloud_hb.last_backup_sha256
                    state.last_backup_audit_passed = bool(cloud_hb.last_backup_audit_passed)

            # Stage 0c: Paused short-circuit (prepare optional cloud push, execute outside lock).
            if self.cfg.paused:
                paused_short_circuit = True
                if pause_needs_push and self._has_github_remote():
                    paused_hb_to_push = self._build_heartbeat_state(
                        state, now_iso=now_iso, updated_by=self._local_actor("pause_sync")
                    )
                state.last_tick_utc = now_iso
                self.state_store.save(state)
            else:
                # Stage 0d: Snoozed short-circuit.
                if state.snooze_until_utc:
                    snooze_dt = _truncate_seconds(parse_utc_datetime(state.snooze_until_utc))
                    if snooze_dt is None:
                        state.last_tick_utc = now_iso
                        self.state_store.save(state)
                        return TickResult(
                            ok=True,
                            stage="snoozed",
                            action="snoozed_invalid_timestamp",
                            detail="Snooze timestamp could not be parsed (fail-closed).",
                            now_utc=now_iso,
                            last_alive_utc=state.last_alive_utc,
                            last_alive_source=state.last_alive_source,
                            armed=self.cfg.armed,
                            paused=False,
                            snoozed=True,
                            snooze_until_utc=state.snooze_until_utc,
                            pat_stage=state.pat_alert_stage,
                            pat_alert_sent=pat_alert_sent,
                            notifications=notifications,
                        )
                    if now < snooze_dt:
                        state.last_tick_utc = now_iso
                        self.state_store.save(state)
                        return TickResult(
                            ok=True,
                            stage="snoozed",
                            action="snoozed",
                            detail=f"Monitoring snoozed until {state.snooze_until_utc}.",
                            now_utc=now_iso,
                            last_alive_utc=state.last_alive_utc,
                            last_alive_source=state.last_alive_source,
                            armed=self.cfg.armed,
                            paused=False,
                            snoozed=True,
                            snooze_until_utc=state.snooze_until_utc,
                            pat_stage=state.pat_alert_stage,
                            pat_alert_sent=pat_alert_sent,
                            notifications=notifications,
                        )
                    state.snooze_until_utc = None

                self.state_store.save(state)

        if paused_short_circuit:
            if paused_hb_to_push is not None:
                push_res = self._push_heartbeat_safe(
                    paused_hb_to_push,
                    commit_message="chore(deadman): sync paused state [skip ci]",
                )
                if push_res is not None:
                    pat_obs = push_res.pat_expiry or getattr(
                        self.github_sync, "last_pat_expiry", None
                    )
                    p_sent, p_res = self._process_pat_expiry(pat_obs)
                    pat_alert_sent = pat_alert_sent or p_sent
                    notifications.extend(p_res)
                    if push_res.ok:
                        with self._state_lock:
                            state = self.state_store.load()
                            state.last_cloud_push_utc = now_iso
                            state.last_cloud_sync_utc = now_iso
                            self.state_store.save(state)
                        pushed_to_cloud = True
            with self._state_lock:
                state = self.state_store.load()
            return TickResult(
                ok=True,
                stage="paused",
                action="paused",
                detail="Monitoring is paused.",
                now_utc=now_iso,
                last_alive_utc=state.last_alive_utc,
                last_alive_source=state.last_alive_source,
                armed=self.cfg.armed,
                paused=True,
                pushed_to_cloud=pushed_to_cloud,
                pat_stage=state.pat_alert_stage,
                pat_alert_sent=pat_alert_sent,
                notifications=notifications,
            )

        # Stage 1: Probe activity providers outside state lock.
        probed_signal, all_signals = self._probe_activity()
        probed_alive_dt = (
            _truncate_seconds(probed_signal.last_alive_utc)
            if (probed_signal.healthy and probed_signal.last_alive_utc is not None)
            else None
        )

        with self._state_lock:
            state = self.state_store.load()
            prev_alive_dt = _truncate_seconds(parse_utc_datetime(state.last_alive_utc))
            effective_alive_dt = prev_alive_dt
            effective_source = state.last_alive_source

            if probed_alive_dt is not None and (
                effective_alive_dt is None or probed_alive_dt > effective_alive_dt
            ):
                effective_alive_dt = probed_alive_dt
                effective_source = probed_signal.source or "activity_probe"

            if cloud_alive_dt is not None and (
                effective_alive_dt is None or cloud_alive_dt > effective_alive_dt
            ):
                effective_alive_dt = cloud_alive_dt
                effective_source = (
                    (cloud_hb.last_alive_source if cloud_hb else "") or "cloud_heartbeat"
                )

            if effective_alive_dt is not None:
                eff_iso = format_utc_datetime(effective_alive_dt)
                if prev_alive_dt is None or effective_alive_dt > prev_alive_dt:
                    state.last_alive_utc = eff_iso
                    state.last_alive_source = effective_source
                    if state.warning_sent_for_cycle != eff_iso:
                        state.warning_sent_for_cycle = None
                    if state.trigger_alert_sent_for_cycle != eff_iso:
                        state.trigger_alert_sent_for_cycle = None

            # Heartbeat push staleness fix:
            # Compare effective_last_alive > cloud_last_alive once throttle interval elapsed,
            # NOT single-tick local advancement!
            last_push_dt = _truncate_seconds(parse_utc_datetime(state.last_cloud_push_utc))
            min_interval = timedelta(minutes=int(self.cfg.timing.heartbeat_min_interval_minutes))
            throttle_elapsed = (last_push_dt is None) or ((now - last_push_dt) >= min_interval)
            cloud_alive_stale = (effective_alive_dt is not None) and (
                cloud_alive_dt is None or effective_alive_dt > cloud_alive_dt
            )
            cloud_metadata_stale = pause_needs_push or (
                cloud_hb is not None
                and (
                    cloud_hb.armed != self.cfg.armed
                    or cloud_hb.paused != self.cfg.paused
                    or cloud_hb.snooze_until_utc != state.snooze_until_utc
                    or cloud_hb.last_backup_utc != state.last_backup_sync_utc
                    or cloud_hb.last_backup_audit_passed != state.last_backup_audit_passed
                )
            )
            should_push = (
                force_push
                or pause_needs_push
                or (throttle_elapsed and (cloud_alive_stale or cloud_metadata_stale))
            )

            hb_to_push: Optional[HeartbeatState] = None
            if should_push and self._has_github_remote():
                hb_to_push = self._build_heartbeat_state(
                    state, now_iso=now_iso, updated_by=self._local_actor("tick")
                )
            self.state_store.save(state)

        if hb_to_push is not None:
            push_res = self._push_heartbeat_safe(hb_to_push)
            if push_res is not None:
                p_sent, p_res = self._process_pat_expiry(
                    push_res.pat_expiry or getattr(self.github_sync, "last_pat_expiry", None),
                )
                pat_alert_sent = pat_alert_sent or p_sent
                notifications.extend(p_res)
                with self._state_lock:
                    state = self.state_store.load()
                    if push_res.ok:
                        state.last_cloud_push_utc = now_iso
                        state.last_cloud_sync_utc = now_iso
                        state.last_error = None
                        pushed_to_cloud = True
                    else:
                        state.last_error = f"heartbeat_push_failed: {push_res.detail}"
                    self.state_store.save(state)

        # Evaluate idle elapsed hours (never hold `_state_lock` during notification I/O).
        warn_event: Optional[NotifyEvent] = None
        already_warned = False
        pending_event: Optional[NotifyEvent] = None
        stage_branch = ""

        with self._state_lock:
            state = self.state_store.load()
            effective_alive_dt = _truncate_seconds(parse_utc_datetime(state.last_alive_utc))
            if effective_alive_dt is None:
                state.last_tick_utc = now_iso
                self.state_store.save(state)
                return TickResult(
                    ok=True,
                    stage="active",
                    action="no_activity_signal",
                    detail="No owner activity timestamp observed yet (fail-closed).",
                    now_utc=now_iso,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    pushed_to_cloud=pushed_to_cloud,
                    pat_stage=state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )

            idle_hours = max(0.0, (now - effective_alive_dt).total_seconds() / 3600.0)
            warning_hours = float(self.cfg.timing.warning_hours)
            trigger_hours = float(self.cfg.timing.trigger_hours)
            remaining_hours = max(0.0, trigger_hours - idle_hours)
            cycle_key = format_utc_datetime(effective_alive_dt)
            assert cycle_key is not None

            # Stage 1: Active (< warning_hours).
            if idle_hours < warning_hours:
                state.last_tick_utc = now_iso
                self.state_store.save(state)
                return TickResult(
                    ok=True,
                    stage="active",
                    action="active",
                    detail=f"Owner active ({idle_hours:.2f}h idle < {warning_hours:.2f}h warning).",
                    now_utc=now_iso,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                    idle_hours=idle_hours,
                    remaining_hours=remaining_hours,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    pushed_to_cloud=pushed_to_cloud,
                    pat_stage=state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )

            # Stage 2: Warning (warning_hours <= idle_hours < trigger_hours).
            if idle_hours < trigger_hours:
                stage_branch = "warning"
                already_warned = state.warning_sent_for_cycle == cycle_key
                if not already_warned:
                    warn_event = self._build_warning_event(
                        idle_hours=idle_hours,
                        remaining_hours=remaining_hours,
                        cycle_key=cycle_key,
                    )
            else:
                # Stage 3: Confirm / Grace (idle_hours >= trigger_hours).
                stage_branch = "confirm"
                popup_dry_run = (
                    bool(dry_run) or (not self.cfg.armed) or bool(self.cfg.profile.demo_mode)
                )
                if state.trigger_alert_sent_for_cycle != cycle_key:
                    pending_event = self._build_trigger_pending_event(
                        idle_hours=idle_hours,
                        cycle_key=cycle_key,
                        dry_run=popup_dry_run,
                    )
                self.state_store.save(state)
                self._active_confirm_cycle = cycle_key

        if stage_branch == "warning":
            if warn_event is not None:
                warn_results = self.notifier.dispatch(warn_event)
                notifications.extend(warn_results)
                mark_warned = (not warn_results) or any(r.ok for r in warn_results)
            else:
                mark_warned = False
            with self._state_lock:
                state = self.state_store.load()
                if mark_warned:
                    state.warning_sent_for_cycle = cycle_key
                state.last_tick_utc = now_iso
                self.state_store.save(state)
            return TickResult(
                ok=True,
                stage="warning",
                action="warning_deduplicated" if already_warned else "warning_sent",
                detail=(
                    f"Warning already dispatched for cycle {cycle_key}."
                    if already_warned
                    else f"Warning dispatched ({idle_hours:.2f}h idle)."
                ),
                now_utc=now_iso,
                last_alive_utc=state.last_alive_utc,
                last_alive_source=state.last_alive_source,
                idle_hours=idle_hours,
                remaining_hours=remaining_hours,
                armed=self.cfg.armed,
                paused=self.cfg.paused,
                pushed_to_cloud=pushed_to_cloud,
                pat_stage=state.pat_alert_stage,
                pat_alert_sent=pat_alert_sent,
                notifications=notifications,
                activity_signals=all_signals,
            )

        # Stage 3: Dispatch trigger_pending notification OUTSIDE `_state_lock`.
        if pending_event is not None:
            pending_results = self.notifier.dispatch(pending_event)
            notifications.extend(pending_results)
            if (not pending_results) or any(r.ok for r in pending_results):
                with self._state_lock:
                    state = self.state_store.load()
                    state.trigger_alert_sent_for_cycle = cycle_key
                    self.state_store.save(state)

        # Invoke interactive popup or headless grace window WITHOUT holding _state_lock.
        popup_title, popup_subtitle = self._build_popup_copy(
            idle_hours=idle_hours, dry_run=popup_dry_run
        )
        try:
            outcome, popup_detail = self.popup_provider.show_confirm(
                seconds=int(self.cfg.timing.popup_seconds),
                title=popup_title,
                subtitle=popup_subtitle,
                dry_run=popup_dry_run,
                lang=self._lang(),
            )
        except Exception as exc:
            outcome = "error"
            popup_detail = f"popup_exception:{type(exc).__name__}:{exc}"
        finally:
            self._active_confirm_cycle = None

        post_popup_now = self._now()
        post_popup_iso = format_utc_datetime(post_popup_now)
        assert post_popup_iso is not None

        with self._state_lock:
            state = self.state_store.load()
            state.last_popup_utc = post_popup_iso
            state.last_popup_exit_code = OUTCOME_TO_EXIT_CODE.get(outcome, 1)
            self.state_store.save(state)

        # Outcome 1: Owner cancelled -> record keepalive immediately & push to cloud!
        if outcome == "cancel":
            ka_res = self.record_keepalive(source="popup_cancel", push_cloud=True)
            with self._state_lock:
                state = self.state_store.load()
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
            return TickResult(
                ok=True,
                stage="confirm",
                action="popup_cancelled",
                detail=popup_detail or "Owner cancelled release via confirmation prompt.",
                now_utc=post_popup_iso,
                last_alive_utc=ka_res.last_alive_utc,
                last_alive_source=ka_res.last_alive_source,
                idle_hours=0.0,
                remaining_hours=trigger_hours,
                armed=self.cfg.armed,
                paused=self.cfg.paused,
                dry_run=popup_dry_run,
                pushed_to_cloud=pushed_to_cloud or ka_res.pushed_to_cloud,
                popup_outcome="cancel",
                popup_detail=popup_detail,
                pat_stage=state.pat_alert_stage,
                pat_alert_sent=pat_alert_sent,
                notifications=notifications,
                activity_signals=all_signals,
            )

        # Outcome 2: Owner snoozed -> set snooze_until_utc = now + snooze_hours & push!
        if outcome == "snooze":
            snooze_until = post_popup_now + timedelta(hours=float(self.cfg.timing.snooze_hours))
            snooze_iso = format_utc_datetime(snooze_until)
            with self._state_lock:
                state = self.state_store.load()
                state.snooze_until_utc = snooze_iso
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
                hb_snooze = self._build_heartbeat_state(
                    state, now_iso=post_popup_iso, updated_by=self._local_actor("popup_snooze")
                )
            snooze_push = self._push_heartbeat_safe(
                hb_snooze, commit_message="chore(deadman): snooze timer [skip ci]"
            )
            if snooze_push is not None:
                p_sent, p_res = self._process_pat_expiry(
                    snooze_push.pat_expiry
                    or getattr(self.github_sync, "last_pat_expiry", None),
                )
                pat_alert_sent = pat_alert_sent or p_sent
                notifications.extend(p_res)
                if snooze_push.ok:
                    with self._state_lock:
                        state = self.state_store.load()
                        state.last_cloud_push_utc = post_popup_iso
                        state.last_cloud_sync_utc = post_popup_iso
                        self.state_store.save(state)
                    pushed_to_cloud = True
            with self._state_lock:
                state = self.state_store.load()
            return TickResult(
                ok=True,
                stage="confirm",
                action="popup_snoozed",
                detail=f"Snoozed until {snooze_iso}.",
                now_utc=post_popup_iso,
                last_alive_utc=state.last_alive_utc,
                last_alive_source=state.last_alive_source,
                idle_hours=idle_hours,
                remaining_hours=0.0,
                armed=self.cfg.armed,
                paused=self.cfg.paused,
                snoozed=True,
                snooze_until_utc=snooze_iso,
                dry_run=popup_dry_run,
                pushed_to_cloud=pushed_to_cloud,
                popup_outcome="snooze",
                popup_detail=popup_detail,
                pat_stage=state.pat_alert_stage,
                pat_alert_sent=pat_alert_sent,
                notifications=notifications,
                activity_signals=all_signals,
            )

        # Outcome 3: Dry-run rehearsal -> NEVER flip repo public!
        if outcome == "dry_run":
            with self._state_lock:
                state = self.state_store.load()
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
            logger.info("Dry-run rehearsal complete (%s); repository untouched.", popup_detail)
            return TickResult(
                ok=True,
                stage="confirm",
                action="dry_run_complete",
                detail=popup_detail or "Rehearsal complete; repository visibility unchanged.",
                now_utc=post_popup_iso,
                last_alive_utc=state.last_alive_utc,
                last_alive_source=state.last_alive_source,
                idle_hours=idle_hours,
                remaining_hours=0.0,
                armed=self.cfg.armed,
                paused=self.cfg.paused,
                dry_run=True,
                pushed_to_cloud=pushed_to_cloud,
                popup_outcome="dry_run",
                popup_detail=popup_detail,
                pat_stage=state.pat_alert_stage,
                pat_alert_sent=pat_alert_sent,
                notifications=notifications,
                activity_signals=all_signals,
            )

        # Outcome 4: Popup error -> fail closed!
        if outcome != "timeout":
            with self._state_lock:
                state = self.state_store.load()
                state.last_error = f"popup_error: {popup_detail}"
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
            return TickResult(
                ok=False,
                stage="confirm",
                action="popup_error",
                detail=f"Popup confirmation failed closed: {popup_detail}",
                now_utc=post_popup_iso,
                last_alive_utc=state.last_alive_utc,
                last_alive_source=state.last_alive_source,
                idle_hours=idle_hours,
                remaining_hours=0.0,
                armed=self.cfg.armed,
                paused=self.cfg.paused,
                dry_run=popup_dry_run,
                pushed_to_cloud=pushed_to_cloud,
                popup_outcome="error",
                popup_detail=popup_detail,
                pat_stage=state.pat_alert_stage,
                pat_alert_sent=pat_alert_sent,
                notifications=notifications,
                activity_signals=all_signals,
            )

        # Outcome 5: Timeout -> STRICT fail-closed multi-gate check before public release!
        if popup_dry_run or (not self.cfg.armed) or bool(self.cfg.profile.demo_mode):
            with self._state_lock:
                state = self.state_store.load()
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
            return TickResult(
                ok=True,
                stage="confirm",
                action="blocked_dry_run_or_disarmed",
                detail="Timeout ignored because switch is disarmed, demo_mode, or dry_run.",
                now_utc=post_popup_iso,
                last_alive_utc=state.last_alive_utc,
                last_alive_source=state.last_alive_source,
                idle_hours=idle_hours,
                remaining_hours=0.0,
                armed=self.cfg.armed,
                paused=self.cfg.paused,
                dry_run=True,
                pushed_to_cloud=pushed_to_cloud,
                popup_outcome="timeout",
                popup_detail=popup_detail,
                pat_stage=state.pat_alert_stage,
                pat_alert_sent=pat_alert_sent,
                notifications=notifications,
                activity_signals=all_signals,
            )

        # Check local mutations that might have occurred while popup was open.
        with self._state_lock:
            fresh_state = self.state_store.load()
            if fresh_state.trigger_locked or fresh_state.triggered_public_utc:
                fresh_state.trigger_locked = True
                fresh_state.last_tick_utc = post_popup_iso
                self.state_store.save(fresh_state)
                return TickResult(
                    ok=True,
                    stage="trigger_locked",
                    action="locked",
                    detail="Already trigger-locked during popup wait.",
                    now_utc=post_popup_iso,
                    last_alive_utc=fresh_state.last_alive_utc,
                    last_alive_source=fresh_state.last_alive_source,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    trigger_locked=True,
                    triggered_public_utc=fresh_state.triggered_public_utc,
                    popup_outcome="timeout",
                    popup_detail=popup_detail,
                    pat_stage=fresh_state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )
            if self.cfg.paused:
                fresh_state.last_tick_utc = post_popup_iso
                self.state_store.save(fresh_state)
                return TickResult(
                    ok=True,
                    stage="confirm",
                    action="vetoed_local_paused",
                    detail="Release vetoed: monitoring was paused during confirmation.",
                    now_utc=post_popup_iso,
                    last_alive_utc=fresh_state.last_alive_utc,
                    last_alive_source=fresh_state.last_alive_source,
                    armed=self.cfg.armed,
                    paused=True,
                    popup_outcome="timeout",
                    popup_detail=popup_detail,
                    pat_stage=fresh_state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )
            fresh_alive_dt = _truncate_seconds(parse_utc_datetime(fresh_state.last_alive_utc))
            if fresh_alive_dt is not None and fresh_alive_dt > effective_alive_dt:
                fresh_state.last_tick_utc = post_popup_iso
                self.state_store.save(fresh_state)
                return TickResult(
                    ok=True,
                    stage="confirm",
                    action="vetoed_local_keepalive",
                    detail="Release vetoed: local keepalive arrived during confirmation.",
                    now_utc=post_popup_iso,
                    last_alive_utc=fresh_state.last_alive_utc,
                    last_alive_source=fresh_state.last_alive_source,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    popup_outcome="timeout",
                    popup_detail=popup_detail,
                    pat_stage=fresh_state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )
            if fresh_state.snooze_until_utc:
                fresh_snooze = _truncate_seconds(parse_utc_datetime(fresh_state.snooze_until_utc))
                if fresh_snooze is None or post_popup_now < fresh_snooze:
                    fresh_state.last_tick_utc = post_popup_iso
                    self.state_store.save(fresh_state)
                    return TickResult(
                        ok=True,
                        stage="confirm",
                        action="vetoed_local_snooze",
                        detail="Release vetoed: snooze set during confirmation.",
                        now_utc=post_popup_iso,
                        last_alive_utc=fresh_state.last_alive_utc,
                        last_alive_source=fresh_state.last_alive_source,
                        armed=self.cfg.armed,
                        paused=self.cfg.paused,
                        snoozed=True,
                        snooze_until_utc=fresh_state.snooze_until_utc,
                        popup_outcome="timeout",
                        popup_detail=popup_detail,
                        pat_stage=fresh_state.pat_alert_stage,
                        pat_alert_sent=pat_alert_sent,
                        notifications=notifications,
                        activity_signals=all_signals,
                    )

            # Audit verification gate: latest audit report MUST be passed=True AND total_hits==0.
            audit_ok, audit_reason = self._verify_latest_audit_gate(fresh_state)
            if not audit_ok:
                fresh_state.last_error = f"release_blocked_audit:{audit_reason}"
                fresh_state.last_tick_utc = post_popup_iso
                self.state_store.save(fresh_state)
                return TickResult(
                    ok=False,
                    stage="confirm",
                    action="vetoed_audit_not_verified",
                    detail=f"Release blocked by fail-closed audit gate: {audit_reason}",
                    now_utc=post_popup_iso,
                    last_alive_utc=fresh_state.last_alive_utc,
                    last_alive_source=fresh_state.last_alive_source,
                    idle_hours=idle_hours,
                    remaining_hours=0.0,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    popup_outcome="timeout",
                    popup_detail=popup_detail,
                    pat_stage=fresh_state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )

        if not self._has_github_remote():
            with self._state_lock:
                state = self.state_store.load()
                state.last_error = "release_blocked_no_github_remote"
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
            return TickResult(
                ok=False,
                stage="confirm",
                action="vetoed_no_github_remote",
                detail="Release blocked: no GitHub repository client configured.",
                now_utc=post_popup_iso,
                last_alive_utc=state.last_alive_utc,
                last_alive_source=state.last_alive_source,
                idle_hours=idle_hours,
                armed=self.cfg.armed,
                paused=self.cfg.paused,
                popup_outcome="timeout",
                popup_detail=popup_detail,
                pat_stage=state.pat_alert_stage,
                pat_alert_sent=pat_alert_sent,
                notifications=notifications,
                activity_signals=all_signals,
            )

        # Pre-fire cloud heartbeat re-fetch (prevents race if mobile keepalive/pause arrived
        # during the confirmation countdown!).
        prefire_hb, prefire_pat, prefire_err = self._fetch_cloud_heartbeat_safe()
        p_sent, p_res = self._process_pat_expiry(prefire_pat)
        pat_alert_sent = pat_alert_sent or p_sent
        notifications.extend(p_res)
        with self._state_lock:
            state = self.state_store.load()

            if prefire_hb is None:
                state.last_error = f"prefire_cloud_fetch_failed: {prefire_err or 'missing'}"
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
                return TickResult(
                    ok=False,
                    stage="confirm",
                    action="vetoed_cloud_unreachable",
                    detail="Release vetoed (fail-closed): unable to re-verify cloud heartbeat.",
                    now_utc=post_popup_iso,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                    idle_hours=idle_hours,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    popup_outcome="timeout",
                    popup_detail=popup_detail,
                    pat_stage=state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )

            if prefire_hb.trigger_locked or prefire_hb.triggered_public_utc:
                state.triggered_public_utc = prefire_hb.triggered_public_utc or post_popup_iso
                state.trigger_locked = True
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
                return TickResult(
                    ok=True,
                    stage="trigger_locked",
                    action="already_triggered_in_cloud",
                    detail="Cloud heartbeat already recorded public release during confirmation.",
                    now_utc=post_popup_iso,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    trigger_locked=True,
                    triggered_public_utc=state.triggered_public_utc,
                    popup_outcome="timeout",
                    popup_detail=popup_detail,
                    pat_stage=state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )

            if not prefire_hb.armed:
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
                return TickResult(
                    ok=True,
                    stage="confirm",
                    action="vetoed_cloud_disarmed",
                    detail="Release vetoed: remote heartbeat indicates switch is disarmed.",
                    now_utc=post_popup_iso,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    popup_outcome="timeout",
                    popup_detail=popup_detail,
                    pat_stage=state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )

            self._arbitrate_paused(state, prefire_hb)
            if self.cfg.paused or prefire_hb.paused:
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
                return TickResult(
                    ok=True,
                    stage="confirm",
                    action="vetoed_cloud_paused",
                    detail="Release vetoed: remote heartbeat indicates monitoring is paused.",
                    now_utc=post_popup_iso,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    popup_outcome="timeout",
                    popup_detail=popup_detail,
                    pat_stage=state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )

            if prefire_hb.snooze_until_utc:
                prefire_snooze = _truncate_seconds(parse_utc_datetime(prefire_hb.snooze_until_utc))
                if prefire_snooze is None or post_popup_now < prefire_snooze:
                    state.snooze_until_utc = prefire_hb.snooze_until_utc
                    state.last_tick_utc = post_popup_iso
                    self.state_store.save(state)
                    return TickResult(
                        ok=True,
                        stage="confirm",
                        action="vetoed_cloud_snoozed",
                        detail="Release vetoed: remote heartbeat is snoozed.",
                        now_utc=post_popup_iso,
                        last_alive_utc=state.last_alive_utc,
                        last_alive_source=state.last_alive_source,
                        armed=self.cfg.armed,
                        paused=self.cfg.paused,
                        snoozed=True,
                        snooze_until_utc=state.snooze_until_utc,
                        popup_outcome="timeout",
                        popup_detail=popup_detail,
                        pat_stage=state.pat_alert_stage,
                        pat_alert_sent=pat_alert_sent,
                        notifications=notifications,
                        activity_signals=all_signals,
                    )

            prefire_alive = _truncate_seconds(parse_utc_datetime(prefire_hb.last_alive_utc))
            if prefire_alive is not None:
                prefire_idle_hours = max(
                    0.0, (post_popup_now - prefire_alive).total_seconds() / 3600.0
                )
                if prefire_alive > effective_alive_dt or prefire_idle_hours < trigger_hours:
                    state.last_alive_utc = format_utc_datetime(prefire_alive)
                    state.last_alive_source = prefire_hb.last_alive_source or "cloud_keepalive"
                    state.snooze_until_utc = prefire_hb.snooze_until_utc
                    state.warning_sent_for_cycle = None
                    state.trigger_alert_sent_for_cycle = None
                    state.last_tick_utc = post_popup_iso
                    self.state_store.save(state)
                    return TickResult(
                        ok=True,
                        stage="confirm",
                        action="vetoed_cloud_keepalive",
                        detail=(
                            "Release vetoed: fresh cloud keepalive "
                            f"({state.last_alive_utc} via {state.last_alive_source}) "
                            "arrived before release."
                        ),
                        now_utc=post_popup_iso,
                        last_alive_utc=state.last_alive_utc,
                        last_alive_source=state.last_alive_source,
                        idle_hours=prefire_idle_hours,
                        remaining_hours=max(0.0, trigger_hours - prefire_idle_hours),
                        armed=self.cfg.armed,
                        paused=self.cfg.paused,
                        popup_outcome="timeout",
                        popup_detail=popup_detail,
                        pat_stage=state.pat_alert_stage,
                        pat_alert_sent=pat_alert_sent,
                        notifications=notifications,
                        activity_signals=all_signals,
                    )

            self.state_store.save(state)

        # All safety gates passed -> flip repository public!
        assert self.github_sync is not None
        pub_res = self.github_sync.make_repo_public(
            confirm_armed=True,
            expected_repo=self.cfg.github.repo,
            dry_run=False,
        )
        p_sent, p_res = self._process_pat_expiry(
            pub_res.pat_expiry or getattr(self.github_sync, "last_pat_expiry", None),
        )
        pat_alert_sent = pat_alert_sent or p_sent
        notifications.extend(p_res)
        with self._state_lock:
            state = self.state_store.load()

            if not pub_res.ok:
                state.last_error = f"make_repo_public_failed: {pub_res.detail}"
                state.last_tick_utc = post_popup_iso
                self.state_store.save(state)
                return TickResult(
                    ok=False,
                    stage="confirm",
                    action="release_failed",
                    detail=f"Failed to flip repository public: {pub_res.detail}",
                    now_utc=post_popup_iso,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                    idle_hours=idle_hours,
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    popup_outcome="timeout",
                    popup_detail=popup_detail,
                    pat_stage=state.pat_alert_stage,
                    pat_alert_sent=pat_alert_sent,
                    notifications=notifications,
                    activity_signals=all_signals,
                )

            released_iso = pub_res.updated_at_utc or format_utc_datetime(self._now())
            assert released_iso is not None
            state.triggered_public_utc = released_iso
            state.trigger_locked = True
            state.last_tick_utc = released_iso
            state.last_error = None
            self.state_store.save(state)
            hb_released = self._build_heartbeat_state(
                state, now_iso=released_iso, updated_by=self._local_actor("deadman_trigger")
            )

        # Push locked post-trigger heartbeat to cloud.
        push_released = self._push_heartbeat_safe(
            hb_released,
            commit_message="chore(deadman): triggered public release [skip ci]",
        )
        if push_released is not None:
            p_sent, p_res = self._process_pat_expiry(
                push_released.pat_expiry
                or getattr(self.github_sync, "last_pat_expiry", None),
            )
            pat_alert_sent = pat_alert_sent or p_sent
            notifications.extend(p_res)
            if push_released.ok:
                with self._state_lock:
                    state = self.state_store.load()
                    state.last_cloud_push_utc = released_iso
                    state.last_cloud_sync_utc = released_iso
                    self.state_store.save(state)
                pushed_to_cloud = True
        with self._state_lock:
            state = self.state_store.load()

        # Dispatch post-release notices to trusted contacts (with cloud dedup) and owner channels.
        (
            release_event,
            post_release_results,
            cs_pat_sent,
            cs_pat_results,
        ) = self._dispatch_post_release_with_cloud_dedup(released_iso)
        pat_alert_sent = pat_alert_sent or cs_pat_sent
        notifications.extend(cs_pat_results)
        owner_release_results = self.notifier.dispatch(release_event)
        notifications.extend(owner_release_results)

        return TickResult(
            ok=True,
            stage="confirm",
            action="triggered_public",
            detail=f"Repository switched to public at {released_iso}; post-trigger lock enabled.",
            now_utc=released_iso,
            last_alive_utc=state.last_alive_utc,
            last_alive_source=state.last_alive_source,
            idle_hours=idle_hours,
            remaining_hours=0.0,
            armed=self.cfg.armed,
            paused=self.cfg.paused,
            trigger_locked=True,
            triggered_public_utc=released_iso,
            dry_run=False,
            pushed_to_cloud=pushed_to_cloud,
            released=True,
            popup_outcome="timeout",
            popup_detail=popup_detail,
            pat_stage=state.pat_alert_stage,
            pat_alert_sent=pat_alert_sent,
            notifications=notifications,
            post_release_notifications=post_release_results,
            activity_signals=all_signals,
        )

    # -----------------------------------------------------------------------
    # Backup Sync Orchestration (Fail-Closed Audit + Optional AEAD + Atomic Upload)
    # -----------------------------------------------------------------------

    def _resolve_active_adapter(self) -> ArchiveAdapter:
        if self._adapter is not None:
            return self._adapter
        return resolve_adapter(self.cfg.archive.adapter, self.cfg)

    def _write_encrypted_checksums(
        self,
        checksums_path: Path,
        files_with_hashes: Sequence[Tuple[Path, str]],
    ) -> None:
        lines = [f"{sha256_hex}  {path.name}\n" for path, sha256_hex in files_with_hashes]
        _write_text_atomic(checksums_path, "".join(lines))

    def _append_encryption_restore_note(
        self,
        restore_guide_path: Path,
        encrypted_artifacts: Sequence[Path],
    ) -> None:
        if not restore_guide_path.is_file():
            return
        try:
            existing = restore_guide_path.read_text(encoding="utf-8")
        except OSError:
            return
        if STANDALONE_DECRYPT_FILENAME in existing:
            return
        sample_name = encrypted_artifacts[0].name if encrypted_artifacts else "archive.zip.enc"
        if self._lang() == "en":
            note = (
                "\n\n## Encrypted Archive Decryption\n\n"
                "This continuity archive is encrypted using authenticated AES-256-GCM (ADME1).\n"
                "Install `cryptography` and run the bundled standalone decryptor:\n\n"
                "```bash\n"
                "pip install cryptography\n"
                f"python {STANDALONE_DECRYPT_FILENAME} {sample_name}\n"
                "```\n"
            )
        else:
            note = (
                "\n\n## 加密归档解密说明\n\n"
                "本延续归档采用 AES-256-GCM 认证加密（ADME1 封装格式）。\n"
                "安装 `cryptography` 后使用随附独立脚本解密：\n\n"
                "```bash\n"
                "pip install cryptography\n"
                f"python {STANDALONE_DECRYPT_FILENAME} {sample_name}\n"
                "```\n"
            )
        _write_text_atomic(restore_guide_path, existing.rstrip() + note)

    def _fail_backup(
        self,
        *,
        stage: str,
        reason: str,
        adapter_id: str,
        artifacts_to_delete: Iterable[Path] = (),
        audit_report: Optional[AuditReport] = None,
        verify_result: Optional[VerifyResult] = None,
        release_sync: Optional[ReleaseSyncResult] = None,
    ) -> BackupSyncResult:
        deleted = _delete_files_fail_closed(artifacts_to_delete)
        event = self._build_backup_failed_event(stage, reason)
        notifs = self.notifier.dispatch(event)
        with self._state_lock:
            state = self.state_store.load()
            state.last_error = f"backup_failed:{stage}:{reason}"
            if stage == "audit":
                state.last_backup_audit_passed = False
            self.state_store.save(state)
        return BackupSyncResult(
            ok=False,
            skipped=False,
            stage=stage,
            reason=reason,
            detail=f"Backup failed during {stage}: {reason}",
            adapter_id=adapter_id,
            encrypted=bool(self.cfg.archive.encryption_enabled),
            uploaded=False,
            artifacts_deleted=deleted,
            audit_report=audit_report,
            verify_result=verify_result,
            release_sync=release_sync,
            notifications=notifs,
        )

    def run_backup_sync(
        self,
        force: bool = False,
        progress_cb: Optional[Callable[..., None]] = None,
    ) -> BackupSyncResult:
        """Build, audit, optionally verify/encrypt, and atomically upload continuity archive."""
        res = self._run_backup_sync_locked(force=force, progress_cb=progress_cb)
        audit_summary = (
            f"passed={res.audit_report.passed}/hits={res.audit_report.total_hits}"
            if res.audit_report is not None
            else "none"
        )
        if res.ok:
            logger.info(
                "backup-sync stage=%s reason=%s adapter=%s skipped=%s audit=%s "
                "uploaded=%s artifacts=%d",
                res.stage,
                res.reason,
                res.adapter_id or self.cfg.archive.adapter,
                res.skipped,
                audit_summary,
                res.uploaded,
                len(res.artifacts),
            )
        else:
            log_fn = logger.warning if res.skipped else logger.error
            log_fn(
                "backup-sync failed stage=%s reason=%s adapter=%s audit=%s deleted=%d detail=%s",
                res.stage,
                res.reason,
                res.adapter_id or self.cfg.archive.adapter,
                audit_summary,
                len(res.artifacts_deleted),
                res.detail,
            )
        return res

    def _run_backup_sync_locked(
        self,
        force: bool = False,
        progress_cb: Optional[Callable[..., None]] = None,
    ) -> BackupSyncResult:
        """Serialized backup-sync implementation guarded by ``self._backup_lock``."""
        with self._backup_lock:
            now = self._now()
            now_iso = format_utc_datetime(now)
            assert now_iso is not None

            with self._state_lock:
                state = self.state_store.load()
                if state.trigger_locked or state.triggered_public_utc:
                    return BackupSyncResult(
                        ok=False,
                        skipped=True,
                        stage="preflight",
                        reason="trigger_locked",
                        detail="Backup sync blocked: post-trigger read-only lock is active.",
                        adapter_id=self.cfg.archive.adapter,
                    )

                if not force and state.last_backup_sync_utc and state.last_backup_audit_passed:
                    last_dt = _truncate_seconds(parse_utc_datetime(state.last_backup_sync_utc))
                    interval = timedelta(days=int(self.cfg.timing.backup_interval_days))
                    if last_dt is not None and (now - last_dt) < interval:
                        remaining = interval - (now - last_dt)
                        return BackupSyncResult(
                            ok=True,
                            skipped=True,
                            stage="schedule",
                            reason="not_due",
                            detail=(
                                f"Last verified backup was at {state.last_backup_sync_utc}; "
                                f"next backup due in {remaining.total_seconds() / 3600.0:.1f}h."
                            ),
                            adapter_id=self.cfg.archive.adapter,
                            archive_sha256=state.last_backup_sha256,
                        )

            encryption_enabled = bool(self.cfg.archive.encryption_enabled)
            passphrase: Optional[str] = None
            if encryption_enabled:
                key_name = self.cfg.archive.encryption_passphrase_key
                passphrase = self.secret_store.get(key_name) if self.secret_store else None
                if not passphrase or not passphrase.strip():
                    return self._fail_backup(
                        stage="encrypt",
                        reason=(
                            f"Encryption is enabled but passphrase secret '{key_name}' is missing."
                        ),
                        adapter_id=self.cfg.archive.adapter,
                    )

            try:
                adapter = self._resolve_active_adapter()
            except Exception as exc:
                return self._fail_backup(
                    stage="adapter",
                    reason=f"Unable to resolve archive adapter: {exc}",
                    adapter_id=self.cfg.archive.adapter,
                )

            adapter_id = adapter.adapter_id
            output_dir = self.cfg.resolve_path(self.cfg.archive.output_dir)
            output_dir.mkdir(parents=True, exist_ok=True)

            built_artifacts: List[Path] = []
            encrypted_artifacts: List[Path] = []
            decrypt_script_dst: Optional[Path] = None

            with tempfile.TemporaryDirectory(prefix="astrbot-deadman-backup-") as tmp_work:
                workdir = Path(tmp_work)

                # Step 1: Build sanitized archive via adapter.
                try:
                    build_result = adapter.build(
                        self.cfg, workdir, output_dir, progress_cb=progress_cb
                    )
                except Exception as exc:
                    return self._fail_backup(
                        stage="build",
                        reason=f"{type(exc).__name__}: {exc}",
                        adapter_id=adapter_id,
                    )

                # Defense-in-depth: exclude plaintext metadata & decryptor helpers from
                # built_artifacts so they are NEVER encrypted or deleted on audit failure.
                excluded_meta_keys = {
                    key
                    for key in (
                        _path_key(build_result.checksums_path),
                        _path_key(build_result.audit_report_path),
                        _path_key(build_result.restore_guide_path),
                        _path_key(self._resolve_audit_report_path()),
                    )
                    if key is not None
                }
                built_artifacts = [
                    p
                    for p in _unique_paths([*build_result.artifacts, build_result.primary_archive])
                    if _path_key(p) not in excluded_meta_keys
                    and p.name.lower() not in _EXCLUDED_DECRYPTOR_NAMES
                ]
                if not built_artifacts:
                    return self._fail_backup(
                        stage="build",
                        reason="Adapter build produced no archive artifacts.",
                        adapter_id=adapter_id,
                    )

                # Step 2: Independent zero-leak audit gate (STRICT FAIL-CLOSED).
                try:
                    audit_report = adapter.audit(build_result, self.cfg, workdir)
                except Exception as exc:
                    return self._fail_backup(
                        stage="audit",
                        reason=f"Audit exception: {type(exc).__name__}: {exc}",
                        adapter_id=adapter_id,
                        artifacts_to_delete=built_artifacts,
                    )

                self._latest_audit_report = audit_report
                audit_report_path = build_result.audit_report_path
                canonical_audit_path = self._resolve_audit_report_path()

                if audit_report is None or (not audit_report.passed) or audit_report.total_hits > 0:
                    if audit_report is not None:
                        audit_json = json.dumps(
                            audit_report.to_dict(), indent=2, ensure_ascii=False
                        ) + "\n"
                        _write_text_atomic(audit_report_path, audit_json)
                        if canonical_audit_path.resolve() != audit_report_path.resolve():
                            _write_text_atomic(canonical_audit_path, audit_json)
                    hits = audit_report.total_hits if audit_report is not None else -1
                    passed_flag = getattr(audit_report, "passed", False)
                    return self._fail_backup(
                        stage="audit",
                        reason=f"Zero-leak audit failed (passed={passed_flag}, total_hits={hits}).",
                        adapter_id=adapter_id,
                        artifacts_to_delete=built_artifacts,
                        audit_report=audit_report,
                    )

                # Step 3: Optional sandbox restore verification.
                try:
                    verify_result = adapter.verify_restore(build_result, self.cfg, workdir)
                except Exception as exc:
                    return self._fail_backup(
                        stage="verify_restore",
                        reason=f"Restore verification exception: {type(exc).__name__}: {exc}",
                        adapter_id=adapter_id,
                        artifacts_to_delete=built_artifacts,
                        audit_report=audit_report,
                    )

                if verify_result is not None and not verify_result.passed:
                    detail = verify_result.detail or "; ".join(verify_result.errors) or "failed"
                    return self._fail_backup(
                        stage="verify_restore",
                        reason=f"Restore verification failed: {detail}",
                        adapter_id=adapter_id,
                        artifacts_to_delete=built_artifacts,
                        audit_report=audit_report,
                        verify_result=verify_result,
                    )

                # Step 4: Optional AEAD authenticated encryption (default OFF).
                upload_artifacts: List[Path] = list(built_artifacts)
                checksums_path = build_result.checksums_path
                restore_guide_path = build_result.restore_guide_path

                if encryption_enabled:
                    assert passphrase is not None
                    try:
                        already_encrypted = bool(build_result.encrypted) or all(
                            _is_encrypted_artifact(p) for p in built_artifacts
                        )
                        files_with_hashes: List[Tuple[Path, str]] = []
                        if already_encrypted:
                            encrypted_artifacts = list(built_artifacts)
                            for enc_path in encrypted_artifacts:
                                files_with_hashes.append((enc_path, _sha256_file(enc_path)))
                        else:
                            cipher = self._cipher or _create_default_cipher()
                            for src_path in built_artifacts:
                                dst_path = src_path.with_name(f"{src_path.name}.enc")
                                meta = cipher.encrypt_file(src_path, dst_path, passphrase)
                                if not dst_path.is_file():
                                    raise RuntimeError(
                                        f"Cipher did not produce encrypted file '{dst_path}'."
                                    )
                                enc_sha = str(meta.get("encrypted_sha256") or "") or _sha256_file(
                                    dst_path
                                )
                                encrypted_artifacts.append(dst_path)
                                files_with_hashes.append((dst_path, enc_sha))

                            # Remove ALL plaintext archive files BEFORE upload.
                            _delete_files_fail_closed(built_artifacts)
                            for src_path in built_artifacts:
                                if src_path.exists():
                                    raise OSError(
                                        f"Plaintext artifact could not be deleted: {src_path}"
                                    )

                        # Copy standalone_decrypt.py alongside RESTORE-GUIDE.md & SHA256SUMS.txt.
                        src_decrypt = _standalone_decrypt_source_path()
                        if not src_decrypt.is_file():
                            raise FileNotFoundError(
                                f"Bundled decryptor missing: {src_decrypt}"
                            )
                        decrypt_script_dst = output_dir / STANDALONE_DECRYPT_FILENAME
                        shutil.copyfile(src_decrypt, decrypt_script_dst)
                        decrypt_sha = _sha256_file(decrypt_script_dst)
                        files_with_hashes.append((decrypt_script_dst, decrypt_sha))

                        self._write_encrypted_checksums(checksums_path, files_with_hashes)
                        self._append_encryption_restore_note(
                            restore_guide_path, encrypted_artifacts
                        )

                        audit_report.encrypted = True
                        audit_report.archive_sha256 = files_with_hashes[0][1]
                        upload_artifacts = [*encrypted_artifacts, decrypt_script_dst]
                    except Exception as exc:
                        return self._fail_backup(
                            stage="encrypt",
                            reason=f"{type(exc).__name__}: {exc}",
                            adapter_id=adapter_id,
                            artifacts_to_delete=[
                                *built_artifacts,
                                *encrypted_artifacts,
                                *([decrypt_script_dst] if decrypt_script_dst else []),
                            ],
                            audit_report=audit_report,
                            verify_result=verify_result,
                        )

                primary_sha256 = (
                    audit_report.archive_sha256
                    if (encryption_enabled and audit_report.archive_sha256)
                    else _sha256_file(upload_artifacts[0])
                )
                if not audit_report.archive_sha256:
                    audit_report.archive_sha256 = primary_sha256
                if not audit_report.created_at_utc:
                    audit_report.created_at_utc = now_iso

                # Persist final verified AuditReport to disk before upload.
                audit_json = json.dumps(audit_report.to_dict(), indent=2, ensure_ascii=False) + "\n"
                _write_text_atomic(audit_report_path, audit_json)
                if canonical_audit_path.resolve() != audit_report_path.resolve():
                    _write_text_atomic(canonical_audit_path, audit_json)
                self._latest_audit_report = audit_report

                # Step 5: Atomic GitHub Release upload (if configured).
                # Re-check BOTH local and remote trigger_locked right before upload so a
                # concurrent public release never gets overwritten by a stale backup build!
                with self._state_lock:
                    cur_state = self.state_store.load()
                    if cur_state.trigger_locked or cur_state.triggered_public_utc:
                        cur_state.trigger_locked = True
                        self.state_store.save(cur_state)
                        return BackupSyncResult(
                            ok=False,
                            skipped=True,
                            stage="upload",
                            reason="trigger_locked",
                            detail=(
                                "Backup upload aborted: local post-trigger read-only lock "
                                "is active."
                            ),
                            adapter_id=adapter_id,
                            encrypted=encryption_enabled,
                            uploaded=False,
                            audit_report=audit_report,
                            verify_result=verify_result,
                        )

                release_sync: Optional[ReleaseSyncResult] = None
                heartbeat_sync: Optional[SyncResult] = None
                uploaded = False

                if self._has_github_remote():
                    assert self.github_sync is not None
                    pre_upload_hb, pre_upload_pat, _pre_err = self._fetch_cloud_heartbeat_safe()
                    self._process_pat_expiry(pre_upload_pat)
                    if pre_upload_hb is not None and (
                        pre_upload_hb.trigger_locked or pre_upload_hb.triggered_public_utc
                    ):
                        with self._state_lock:
                            cur_state = self.state_store.load()
                            cur_state.triggered_public_utc = (
                                pre_upload_hb.triggered_public_utc or now_iso
                            )
                            cur_state.trigger_locked = True
                            self.state_store.save(cur_state)
                        return BackupSyncResult(
                            ok=False,
                            skipped=True,
                            stage="upload",
                            reason="trigger_locked",
                            detail=(
                                "Backup upload aborted: cloud post-trigger read-only lock "
                                "is active."
                            ),
                            adapter_id=adapter_id,
                            encrypted=encryption_enabled,
                            uploaded=False,
                            audit_report=audit_report,
                            verify_result=verify_result,
                        )

                    release_body = (
                        f"Sanitized continuity archive built at `{now_iso}` "
                        f"via adapter `{adapter_id}` "
                        f"(encrypted=`{encryption_enabled}`, audit_hits=`0`)."
                    )
                    release_sync = self.github_sync.sync_release_artifacts(
                        artifacts=upload_artifacts,
                        checksums_path=checksums_path,
                        restore_guide_path=(
                            restore_guide_path if restore_guide_path.is_file() else None
                        ),
                        audit_report_path=(
                            audit_report_path if audit_report_path.is_file() else None
                        ),
                        release_body=release_body,
                        progress_cb=progress_cb,
                    )
                    self._process_pat_expiry(
                        release_sync.pat_expiry
                        or getattr(self.github_sync, "last_pat_expiry", None),
                    )

                    if not release_sync.ok:
                        return self._fail_backup(
                            stage="upload",
                            reason=release_sync.detail or "Release asset upload failed.",
                            adapter_id=adapter_id,
                            audit_report=audit_report,
                            verify_result=verify_result,
                            release_sync=release_sync,
                        )
                    uploaded = True
                    if release_sync.archive_sha256:
                        primary_sha256 = release_sync.archive_sha256

                # Step 6: Re-check local & cloud trigger_locked, then update state & push heartbeat.
                cloud_hb, fetched_pat, _err = self._fetch_cloud_heartbeat_safe()
                self._process_pat_expiry(fetched_pat)
                with self._state_lock:
                    state = self.state_store.load()
                    local_locked = bool(state.trigger_locked or state.triggered_public_utc)
                    cloud_locked = bool(
                        cloud_hb is not None
                        and (cloud_hb.trigger_locked or cloud_hb.triggered_public_utc)
                    )
                    if local_locked or cloud_locked:
                        state.trigger_locked = True
                        if cloud_locked and cloud_hb is not None and not state.triggered_public_utc:
                            state.triggered_public_utc = (
                                cloud_hb.triggered_public_utc or now_iso
                            )
                        self.state_store.save(state)
                        return BackupSyncResult(
                            ok=False,
                            skipped=True,
                            stage="heartbeat_sync",
                            reason="trigger_locked",
                            detail=(
                                "Backup heartbeat push aborted: post-trigger read-only lock "
                                "is active."
                            ),
                            adapter_id=adapter_id,
                            encrypted=encryption_enabled,
                            uploaded=uploaded,
                            archive_sha256=primary_sha256,
                            artifacts=upload_artifacts,
                            audit_report=audit_report,
                            verify_result=verify_result,
                            release_sync=release_sync,
                        )

                    if cloud_hb is not None:
                        self._arbitrate_paused(state, cloud_hb)
                        cloud_alive = _truncate_seconds(parse_utc_datetime(cloud_hb.last_alive_utc))
                        local_alive = _truncate_seconds(parse_utc_datetime(state.last_alive_utc))
                        if cloud_alive is not None and (
                            local_alive is None or cloud_alive > local_alive
                        ):
                            state.last_alive_utc = format_utc_datetime(cloud_alive)
                            state.last_alive_source = (
                                cloud_hb.last_alive_source or "cloud_heartbeat"
                            )

                    state.last_backup_sync_utc = now_iso
                    state.last_backup_sha256 = primary_sha256
                    state.last_backup_audit_passed = True
                    state.last_error = None
                    self.state_store.save(state)
                    hb_after_backup = self._build_heartbeat_state(
                        state, now_iso=now_iso, updated_by=self._local_actor("backup_sync")
                    )

                if self._has_github_remote():
                    heartbeat_sync = self._push_heartbeat_safe(
                        hb_after_backup,
                        commit_message="chore(deadman): update backup metadata [skip ci]",
                    )
                    if heartbeat_sync is not None:
                        self._process_pat_expiry(
                            heartbeat_sync.pat_expiry
                            or getattr(self.github_sync, "last_pat_expiry", None),
                        )
                        if heartbeat_sync.ok:
                            with self._state_lock:
                                state = self.state_store.load()
                                state.last_cloud_push_utc = now_iso
                                state.last_cloud_sync_utc = now_iso
                                self.state_store.save(state)

                return BackupSyncResult(
                    ok=True,
                    skipped=False,
                    stage="complete",
                    reason="synced" if uploaded else "local_only",
                    detail=(
                        "Verified archive built and uploaded "
                        f"({len(upload_artifacts)} artifact(s))."
                        if uploaded
                        else "Verified archive built locally (no GitHub repository configured)."
                    ),
                    adapter_id=adapter_id,
                    encrypted=encryption_enabled,
                    uploaded=uploaded,
                    archive_sha256=primary_sha256,
                    artifacts=upload_artifacts,
                    audit_report=audit_report,
                    verify_result=verify_result,
                    release_sync=release_sync,
                    heartbeat_sync=heartbeat_sync,
                )

    # -----------------------------------------------------------------------
    # Control Methods
    # -----------------------------------------------------------------------

    def record_keepalive(
        self,
        source: str = "manual",
        *,
        push_cloud: bool = True,
        note: str = "",
    ) -> ControlResult:
        """Record an explicit owner keepalive signal and optionally push to cloud."""
        now = self._now()
        now_iso = format_utc_datetime(now)
        assert now_iso is not None

        with self._state_lock:
            state = self.state_store.load()
            if state.trigger_locked or state.triggered_public_utc:
                state.trigger_locked = True
                self.state_store.save(state)
                logger.warning("keepalive refused: trigger_locked=True source=%s", source)
                return ControlResult(
                    ok=False,
                    action="keepalive",
                    detail=(
                        "Refused: post-trigger read-only lock is active. "
                        f"Call unlock_post_trigger('{UNLOCK_CONFIRM_PHRASE}') to reset."
                    ),
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    paused_updated_at_utc=self.cfg.paused_updated_at_utc,
                    trigger_locked=True,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                )

            cleaned_source = str(source or "manual").strip() or "manual"
            state.last_alive_utc = now_iso
            state.last_alive_source = cleaned_source
            state.snooze_until_utc = None
            state.warning_sent_for_cycle = None
            state.trigger_alert_sent_for_cycle = None
            state.last_error = None
            self.state_store.save(state)

            if self._manual_keepalive is not None:
                self._manual_keepalive.record_keepalive(now, detail=note or cleaned_source)

            hb_payload = self._build_heartbeat_state(
                state, now_iso=now_iso, updated_by=self._local_actor(cleaned_source)
            )

        sync_res: Optional[SyncResult] = None
        pushed = False
        if push_cloud and self._has_github_remote():
            sync_res = self._push_heartbeat_safe(
                hb_payload, commit_message="chore(deadman): keepalive [skip ci]"
            )
            if sync_res is not None:
                self._process_pat_expiry(
                    sync_res.pat_expiry or getattr(self.github_sync, "last_pat_expiry", None),
                )
                with self._state_lock:
                    state = self.state_store.load()
                    if sync_res.ok:
                        state.last_cloud_push_utc = now_iso
                        state.last_cloud_sync_utc = now_iso
                        pushed = True
                    else:
                        state.last_error = f"keepalive_push_failed: {sync_res.detail}"
                    self.state_store.save(state)

        logger.info(
            "keepalive source=%s last_alive=%s pushed=%s",
            cleaned_source,
            now_iso,
            pushed,
        )
        return ControlResult(
            ok=True,
            action="keepalive",
            detail=f"Keepalive recorded from '{cleaned_source}' at {now_iso}.",
            armed=self.cfg.armed,
            paused=self.cfg.paused,
            paused_updated_at_utc=self.cfg.paused_updated_at_utc,
            trigger_locked=False,
            last_alive_utc=now_iso,
            last_alive_source=cleaned_source,
            pushed_to_cloud=pushed,
            sync_result=sync_res,
        )

    def heartbeat(
        self,
        source: str = "manual",
        *,
        push_cloud: bool = True,
        note: str = "",
    ) -> ControlResult:
        """Alias for record_keepalive() honoring post-trigger read-only lock."""
        return self.record_keepalive(source=source, push_cloud=push_cloud, note=note)

    def set_paused(
        self,
        paused: bool,
        *,
        push_cloud: bool = True,
    ) -> ControlResult:
        """Pause or resume monitoring with UTC timestamp for split-brain arbitration."""
        now = self._now()
        now_iso = format_utc_datetime(now)
        assert now_iso is not None
        desired = bool(paused)

        with self._state_lock:
            state = self.state_store.load()
            self.cfg.paused = desired
            self.cfg.paused_updated_at_utc = now_iso
            state.paused_updated_at_utc = now_iso

            # Resuming after a pause refreshes last_alive_utc (when not trigger-locked)
            # so returning from a long break never triggers immediately.
            if not desired and not (state.trigger_locked or state.triggered_public_utc):
                state.last_alive_utc = now_iso
                state.last_alive_source = "local_resume"
                state.snooze_until_utc = None
                state.warning_sent_for_cycle = None
                state.trigger_alert_sent_for_cycle = None
                if self._manual_keepalive is not None:
                    self._manual_keepalive.record_keepalive(now, detail="local_resume")

            self._persist_config()
            self.state_store.save(state)
            locked = bool(state.trigger_locked or state.triggered_public_utc)
            hb_payload = self._build_heartbeat_state(
                state,
                now_iso=now_iso,
                updated_by=self._local_actor("pause" if desired else "resume"),
            )

        sync_res: Optional[SyncResult] = None
        pushed = False
        if push_cloud and self._has_github_remote() and not locked:
            msg = (
                "chore(deadman): pause watch [skip ci]"
                if desired
                else "chore(deadman): resume watch [skip ci]"
            )
            sync_res = self._push_heartbeat_safe(hb_payload, commit_message=msg)
            if sync_res is not None:
                self._process_pat_expiry(
                    sync_res.pat_expiry or getattr(self.github_sync, "last_pat_expiry", None),
                )
                if sync_res.ok:
                    with self._state_lock:
                        state = self.state_store.load()
                        state.last_cloud_push_utc = now_iso
                        state.last_cloud_sync_utc = now_iso
                        self.state_store.save(state)
                    pushed = True

        logger.info(
            "%s at=%s pushed=%s trigger_locked=%s",
            "pause" if desired else "resume",
            now_iso,
            pushed,
            locked,
        )
        return ControlResult(
            ok=True,
            action="set_paused",
            detail=f"Monitoring {'paused' if desired else 'resumed'} at {now_iso}.",
            armed=self.cfg.armed,
            paused=self.cfg.paused,
            paused_updated_at_utc=now_iso,
            trigger_locked=locked,
            last_alive_utc=state.last_alive_utc,
            last_alive_source=state.last_alive_source,
            pushed_to_cloud=pushed,
            sync_result=sync_res,
        )

    def set_armed(
        self,
        armed: bool,
        force_local_only: bool = False,
    ) -> ControlResult:
        """Arm or disarm the dead-man's switch (refuses arming when trigger-locked)."""
        now_iso = self._now_iso()
        desired = bool(armed)

        with self._state_lock:
            state = self.state_store.load()
            locked = bool(state.trigger_locked or state.triggered_public_utc)
            if desired and locked:
                state.trigger_locked = True
                self.state_store.save(state)
                logger.warning("arm refused: post-trigger read-only lock is active")
                return ControlResult(
                    ok=False,
                    action="set_armed",
                    detail=(
                        "Refused: post-trigger read-only lock is active. "
                        f"Call unlock_post_trigger('{UNLOCK_CONFIRM_PHRASE}') before re-arming."
                    ),
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    paused_updated_at_utc=self.cfg.paused_updated_at_utc,
                    trigger_locked=True,
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                )

            if desired and not force_local_only:
                if not self._has_github_remote():
                    return ControlResult(
                        ok=False,
                        action="set_armed",
                        detail=(
                            "Refused: GitHub repository is not configured. "
                            "Configure github.repo or pass force_local_only=True."
                        ),
                        armed=self.cfg.armed,
                        paused=self.cfg.paused,
                        paused_updated_at_utc=self.cfg.paused_updated_at_utc,
                        trigger_locked=False,
                        last_alive_utc=state.last_alive_utc,
                        last_alive_source=state.last_alive_source,
                    )
                candidate_hb = self._build_heartbeat_state(
                    state,
                    now_iso=now_iso,
                    updated_by=self._local_actor("arm"),
                    armed_override=True,
                )
            else:
                candidate_hb = None

        if desired and not force_local_only:
            assert candidate_hb is not None
            sync_res = self._push_heartbeat_safe(
                candidate_hb, commit_message="chore(deadman): arm switch [skip ci]"
            )
            if sync_res is not None:
                self._process_pat_expiry(
                    sync_res.pat_expiry or getattr(self.github_sync, "last_pat_expiry", None),
                )
            with self._state_lock:
                state = self.state_store.load()
                if sync_res is None or not sync_res.ok:
                    self.state_store.save(state)
                    logger.warning(
                        "arm failed: cloud sync error=%s",
                        sync_res.detail if sync_res else "unknown_error",
                    )
                    return ControlResult(
                        ok=False,
                        action="set_armed",
                        detail=(
                            "Failed to synchronize armed=True to cloud: "
                            f"{sync_res.detail if sync_res else 'unknown_error'}"
                        ),
                        armed=self.cfg.armed,
                        paused=self.cfg.paused,
                        paused_updated_at_utc=self.cfg.paused_updated_at_utc,
                        trigger_locked=False,
                        last_alive_utc=state.last_alive_utc,
                        last_alive_source=state.last_alive_source,
                        pushed_to_cloud=False,
                        sync_result=sync_res,
                    )
                self.cfg.armed = True
                self._persist_config()
                state.last_cloud_push_utc = now_iso
                state.last_cloud_sync_utc = now_iso
                self.state_store.save(state)
            logger.info("arm local_only=False pushed=True")
            return ControlResult(
                ok=True,
                action="set_armed",
                detail="Switch armed and synced to cloud.",
                armed=True,
                paused=self.cfg.paused,
                paused_updated_at_utc=self.cfg.paused_updated_at_utc,
                trigger_locked=False,
                last_alive_utc=state.last_alive_utc,
                last_alive_source=state.last_alive_source,
                pushed_to_cloud=True,
                sync_result=sync_res,
            )

        # Either armed=True with force_local_only=True, or armed=False (disarm).
        with self._state_lock:
            state = self.state_store.load()
            self.cfg.armed = desired
            self._persist_config()
            should_push_disarm = (
                not desired
                and not force_local_only
                and self._has_github_remote()
                and not locked
            )
            hb_disarm = (
                self._build_heartbeat_state(
                    state,
                    now_iso=now_iso,
                    updated_by=self._local_actor("disarm"),
                    armed_override=False,
                )
                if should_push_disarm
                else None
            )

        sync_res = None
        pushed = False
        if hb_disarm is not None:
            sync_res = self._push_heartbeat_safe(
                hb_disarm, commit_message="chore(deadman): disarm switch [skip ci]"
            )
            if sync_res is not None:
                self._process_pat_expiry(
                    sync_res.pat_expiry or getattr(self.github_sync, "last_pat_expiry", None),
                )
                if sync_res.ok:
                    with self._state_lock:
                        state = self.state_store.load()
                        state.last_cloud_push_utc = now_iso
                        state.last_cloud_sync_utc = now_iso
                        self.state_store.save(state)
                    pushed = True

        logger.info(
            "%s local_only=%s pushed=%s",
            "arm" if desired else "disarm",
            force_local_only,
            pushed,
        )
        return ControlResult(
            ok=True,
            action="set_armed",
            detail=(
                "Switch armed locally (force_local_only=True)."
                if desired
                else "Switch disarmed."
            ),
            armed=self.cfg.armed,
            paused=self.cfg.paused,
            paused_updated_at_utc=self.cfg.paused_updated_at_utc,
            trigger_locked=locked,
            last_alive_utc=state.last_alive_utc,
            last_alive_source=state.last_alive_source,
            pushed_to_cloud=pushed,
            sync_result=sync_res,
        )

    def unlock_post_trigger(
        self,
        recovery_confirm: str = "",
        *,
        push_cloud: bool = True,
    ) -> ControlResult:
        """Explicitly clear the post-trigger read-only lock after manual recovery."""
        confirm = str(recovery_confirm or "").strip()
        accepted = {UNLOCK_CONFIRM_PHRASE, "UNLOCK"}
        repo = self.cfg.github.repo.strip()
        if repo:
            accepted.add(repo)

        with self._state_lock:
            state = self.state_store.load()
            if not confirm or confirm not in accepted:
                logger.warning("unlock-trigger refused: invalid recovery confirmation")
                return ControlResult(
                    ok=False,
                    action="unlock_post_trigger",
                    detail=(
                        "Refused: explicit recovery confirmation required "
                        f"(expected '{UNLOCK_CONFIRM_PHRASE}' or 'UNLOCK')."
                    ),
                    armed=self.cfg.armed,
                    paused=self.cfg.paused,
                    paused_updated_at_utc=self.cfg.paused_updated_at_utc,
                    trigger_locked=bool(state.trigger_locked or state.triggered_public_utc),
                    last_alive_utc=state.last_alive_utc,
                    last_alive_source=state.last_alive_source,
                )

            now = self._now()
            now_iso = format_utc_datetime(now)
            assert now_iso is not None

            state.trigger_locked = False
            state.triggered_public_utc = None
            state.warning_sent_for_cycle = None
            state.trigger_alert_sent_for_cycle = None
            state.snooze_until_utc = None
            state.last_alive_utc = now_iso
            state.last_alive_source = "post_trigger_unlock"
            state.last_error = None

            # Always disarm on unlock so recovery never re-triggers immediately.
            self.cfg.armed = False
            self._persist_config()
            self.state_store.save(state)

            if self._manual_keepalive is not None:
                self._manual_keepalive.record_keepalive(now, detail="post_trigger_unlock")

            hb_unlocked = self._build_heartbeat_state(
                state,
                now_iso=now_iso,
                updated_by=self._local_actor("unlock_post_trigger"),
                armed_override=False,
            )

        sync_res: Optional[SyncResult] = None
        pushed = False
        if push_cloud and self._has_github_remote():
            sync_res = self._push_heartbeat_safe(
                hb_unlocked, commit_message="chore(deadman): unlock post-trigger state [skip ci]"
            )
            if sync_res is not None:
                self._process_pat_expiry(
                    sync_res.pat_expiry or getattr(self.github_sync, "last_pat_expiry", None),
                )
                if sync_res.ok:
                    with self._state_lock:
                        state = self.state_store.load()
                        state.last_cloud_push_utc = now_iso
                        state.last_cloud_sync_utc = now_iso
                        self.state_store.save(state)
                    pushed = True

            # Reset remote cloud_state post-release sent markers so future re-armed
            # cycles are never permanently silenced.
            remote_cs, cs_pat, _cs_err = self._fetch_cloud_state_safe()
            if cs_pat is not None:
                self._process_pat_expiry(cs_pat)
            cs_reset = (
                CloudState.from_dict(remote_cs.to_dict())
                if remote_cs is not None
                else CloudState()
            )
            cs_reset.post_release_sent_utc = None
            setattr(cs_reset, _CLOUD_POST_RELEASE_TRIGGER_FIELD, None)
            cs_reset.last_check_utc = now_iso
            cs_push_res = self._push_cloud_state_safe(
                cs_reset,
                commit_message="chore(deadman): update cloud watchdog state [skip ci]",
                max_conflict_retries=3,
            )
            if cs_push_res is not None:
                self._process_pat_expiry(
                    cs_push_res.pat_expiry
                    or getattr(self.github_sync, "last_pat_expiry", None),
                )
                if not cs_push_res.ok:
                    logger.warning(
                        "Failed clearing post_release_sent_utc in remote cloud_state.json: %s",
                        cs_push_res.detail,
                    )

        logger.info("unlock-trigger cleared at=%s pushed=%s", now_iso, pushed)
        return ControlResult(
            ok=True,
            action="unlock_post_trigger",
            detail="Post-trigger read-only lock cleared; switch disarmed and timer reset.",
            armed=False,
            paused=self.cfg.paused,
            paused_updated_at_utc=self.cfg.paused_updated_at_utc,
            trigger_locked=False,
            last_alive_utc=now_iso,
            last_alive_source="post_trigger_unlock",
            pushed_to_cloud=pushed,
            sync_result=sync_res,
        )

    def get_status(
        self,
        *,
        include_remote: bool = False,
        include_live_activity: bool = False,
    ) -> Dict[str, Any]:
        """Return a JSON-serializable operational status snapshot without mutating state."""
        now = self._now()
        now_iso = format_utc_datetime(now)

        live_winner: Optional[ActivitySignal] = None
        live_signals: Optional[List[Dict[str, Any]]] = None
        if include_live_activity:
            try:
                live_winner, raw_signals = self._probe_activity()
                live_signals = [
                    {
                        "source": s.source,
                        "healthy": s.healthy,
                        "idle_seconds": s.idle_seconds,
                        "detail": s.detail,
                    }
                    for s in raw_signals
                ]
            except Exception as exc:
                logger.debug("Live activity probe skipped during get_status(): %s", exc)
                live_winner = None
                live_signals = []

        with self._state_lock:
            state = self.state_store.load()
            locked = bool(state.trigger_locked or state.triggered_public_utc)

            snoozed = False
            if state.snooze_until_utc:
                snooze_dt = _truncate_seconds(parse_utc_datetime(state.snooze_until_utc))
                snoozed = snooze_dt is None or now < snooze_dt

            alive_dt = _truncate_seconds(parse_utc_datetime(state.last_alive_utc))
            effective_alive_dt = alive_dt
            effective_alive_utc = state.last_alive_utc
            effective_source = state.last_alive_source

            if (
                not locked
                and not self.cfg.paused
                and live_winner is not None
                and live_winner.healthy
            ):
                winner_dt: Optional[datetime] = None
                if live_winner.last_alive_utc is not None:
                    winner_dt = _truncate_seconds(parse_utc_datetime(live_winner.last_alive_utc))
                elif live_winner.idle_seconds is not None:
                    winner_dt = _truncate_seconds(
                        now - timedelta(seconds=max(0.0, float(live_winner.idle_seconds)))
                    )
                if winner_dt is not None and winner_dt > now:
                    winner_dt = now
                if winner_dt is not None and (alive_dt is None or winner_dt > alive_dt):
                    effective_alive_dt = winner_dt
                    effective_alive_utc = format_utc_datetime(winner_dt)
                    effective_source = live_winner.source

            idle_hours: Optional[float] = (
                max(0.0, (now - effective_alive_dt).total_seconds() / 3600.0)
                if effective_alive_dt is not None
                else None
            )
            warn_h = float(self.cfg.timing.warning_hours)
            trig_h = float(self.cfg.timing.trigger_hours)

            if locked:
                stage = "trigger_locked"
            elif self.cfg.paused:
                stage = "paused"
            elif snoozed:
                stage = "snoozed"
            elif idle_hours is None:
                stage = "uninitialized"
            elif idle_hours >= trig_h:
                stage = "confirm"
            elif idle_hours >= warn_h:
                stage = "warning"
            else:
                stage = "active"

            snapshot: Dict[str, Any] = {
                "now_utc": now_iso,
                "stage": stage,
                "armed": self.cfg.armed,
                "paused": self.cfg.paused,
                "paused_updated_at_utc": (
                    self.cfg.paused_updated_at_utc or state.paused_updated_at_utc
                ),
                "demo_mode": self.cfg.profile.demo_mode,
                "trigger_locked": locked,
                "triggered_public_utc": state.triggered_public_utc,
                "snoozed": snoozed,
                "snooze_until_utc": state.snooze_until_utc,
                "last_alive_utc": effective_alive_utc,
                "last_alive_source": effective_source,
                "idle_hours": round(idle_hours, 4) if idle_hours is not None else None,
                "remaining_to_warning_hours": (
                    round(max(0.0, warn_h - idle_hours), 4) if idle_hours is not None else None
                ),
                "remaining_to_trigger_hours": (
                    round(max(0.0, trig_h - idle_hours), 4) if idle_hours is not None else None
                ),
                "timing": self.cfg.timing.to_dict(),
                "backup": {
                    "adapter": self.cfg.archive.adapter,
                    "encryption_enabled": self.cfg.archive.encryption_enabled,
                    "last_backup_sync_utc": state.last_backup_sync_utc,
                    "last_backup_sha256": state.last_backup_sha256,
                    "last_backup_audit_passed": state.last_backup_audit_passed,
                },
                "pat": {
                    "stage": state.pat_alert_stage,
                    "expires_at_utc": state.pat_expires_at_utc,
                },
                "cloud": {
                    "repo": self.cfg.github.repo,
                    "repo_url": self._repo_url(),
                    "last_cloud_sync_utc": state.last_cloud_sync_utc,
                    "last_cloud_push_utc": state.last_cloud_push_utc,
                },
                "last_tick_utc": state.last_tick_utc,
                "last_popup_utc": state.last_popup_utc,
                "last_popup_exit_code": state.last_popup_exit_code,
                "last_error": state.last_error,
                "remote": None,
            }
            if live_signals is not None:
                snapshot["activity_signals"] = live_signals

        if include_remote and self._has_github_remote():
            assert self.github_sync is not None
            try:
                snapshot["remote"] = self.github_sync.inspect_remote().to_dict()
            except Exception as exc:
                snapshot["remote"] = {"reachable": False, "detail": str(exc)}

        return snapshot

    # -----------------------------------------------------------------------
    # Single-Process Headless Daemon Runner (Linux / Docker)
    # -----------------------------------------------------------------------

    def run_daemon(
        self,
        stop_event: threading.Event,
        tick_interval_seconds: float = 900.0,
        backup_check_interval_seconds: float = 3600.0,
        *,
        run_immediately: bool = True,
        check_backup_on_start: bool = False,
        dry_run: Optional[bool] = None,
        monotonic_fn: Optional[Callable[[], float]] = None,
    ) -> DaemonSummary:
        """Run an interruptible headless tick + scheduled backup loop until stop_event is set."""
        if tick_interval_seconds <= 0:
            raise ValueError("tick_interval_seconds must be > 0.")
        if backup_check_interval_seconds <= 0:
            raise ValueError("backup_check_interval_seconds must be > 0.")

        mono = monotonic_fn or time.monotonic
        summary = DaemonSummary(started_at_utc=self._now_iso())
        logger.info(
            "daemon started tick_interval=%.1fs backup_interval=%.1fs dry_run=%s",
            float(tick_interval_seconds),
            float(backup_check_interval_seconds),
            dry_run,
        )

        start = mono()
        next_tick = start if run_immediately else (start + float(tick_interval_seconds))
        next_backup = (
            start if check_backup_on_start else (start + float(backup_check_interval_seconds))
        )

        while not stop_event.is_set():
            now_mono = mono()
            did_work = False

            if now_mono >= next_tick:
                if stop_event.is_set():
                    break
                try:
                    self.tick(dry_run=dry_run)
                except Exception as exc:
                    msg = f"tick_error:{type(exc).__name__}:{exc}"
                    logger.exception("Unhandled error in daemon tick: %s", exc)
                    summary.errors.append(msg)
                summary.ticks_executed += 1
                next_tick = mono() + float(tick_interval_seconds)
                did_work = True

            if not stop_event.is_set() and mono() >= next_backup:
                try:
                    self.run_backup_sync(force=False)
                except Exception as exc:
                    msg = f"backup_error:{type(exc).__name__}:{exc}"
                    logger.exception("Unhandled error in daemon backup check: %s", exc)
                    summary.errors.append(msg)
                summary.backup_checks_executed += 1
                next_backup = mono() + float(backup_check_interval_seconds)
                did_work = True

            if stop_event.is_set():
                break

            next_wake = min(next_tick, next_backup)
            wait_seconds = max(0.0, next_wake - mono())
            if wait_seconds > 0 or not did_work:
                stop_event.wait(timeout=max(0.001, wait_seconds))

        summary.stopped_at_utc = self._now_iso()
        logger.info(
            "daemon stopped ticks=%d backup_checks=%d errors=%d",
            summary.ticks_executed,
            summary.backup_checks_executed,
            len(summary.errors),
        )
        return summary


__all__ = [
    "AdapterFactory",
    "AdapterNotFoundError",
    "BackupSyncResult",
    "ControlResult",
    "ControllerError",
    "DaemonSummary",
    "DeadmanController",
    "OUTCOME_TO_EXIT_CODE",
    "PAT_ALERT_STAGES",
    "PAT_STAGE_SEVERITY",
    "STANDALONE_DECRYPT_FILENAME",
    "TickResult",
    "TickStage",
    "TriggerLockedError",
    "UNLOCK_CONFIRM_PHRASE",
    "list_registered_adapters",
    "register_adapter",
    "resolve_adapter",
    "unregister_adapter",
]
