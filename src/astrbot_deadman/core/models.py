"""Typed data models and serialization helpers for astrbot-deadman.

These dataclasses define the shared contract across the core engine,
archive adapters, cloud watchdog workflows, and Web UI / CLI layers.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Mapping, Optional, Tuple, Union

PatExpiryStage = Literal["ok", "30d", "7d", "1d", "expired", "unknown"]
NotifyKind = Literal[
    "warning",
    "trigger_pending",
    "triggered_public",
    "pat_expiry",
    "test",
    "backup_failed",
]
NotifySeverity = Literal["info", "warning", "critical"]
PopupOutcome = Literal["cancel", "snooze", "timeout", "dry_run", "error"]
PluginPolicy = Literal["rule", "holdback", "generic_scrub", "exclude"]
PrivateChatPolicy = Literal["strip_all", "whitelist_only", "keep_all"]

PAT_EXPIRY_STAGES: Tuple[str, ...] = ("ok", "30d", "7d", "1d", "expired", "unknown")
NOTIFY_KINDS: Tuple[str, ...] = (
    "warning",
    "trigger_pending",
    "triggered_public",
    "pat_expiry",
    "test",
    "backup_failed",
)
POPUP_OUTCOMES: Tuple[str, ...] = ("cancel", "snooze", "timeout", "dry_run", "error")
PLUGIN_POLICIES: Tuple[str, ...] = ("rule", "holdback", "generic_scrub", "exclude")
PRIVATE_CHAT_POLICIES: Tuple[str, ...] = ("strip_all", "whitelist_only", "keep_all")


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


_ISO_FRACTION_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.(\d+)([+-]\d{2}:\d{2}(?::\d{2})?)?$"
)


def parse_utc_datetime(value: Optional[Union[str, datetime]]) -> Optional[datetime]:
    """Parse an ISO-8601 string or datetime into a timezone-aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        normalized = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        # Normalize non-3/6-digit fractional seconds for Python 3.10 fromisoformat compatibility.
        frac_match = _ISO_FRACTION_RE.match(normalized)
        if frac_match:
            base, frac, tz_part = frac_match.groups()
            frac_6 = (frac + "000000")[:6]
            normalized = f"{base}.{frac_6}{tz_part or ''}"
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    raise TypeError(f"Unsupported datetime value type: {type(value).__name__}")


def format_utc_datetime(value: Optional[Union[str, datetime]]) -> Optional[str]:
    """Format a datetime (or ISO-8601 string) as canonical ISO-8601 UTC with 'Z'."""
    dt = parse_utc_datetime(value)
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _coerce_utc_str(value: Any) -> Optional[str]:
    """Normalize optional string/datetime timestamp fields for JSON-backed states."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return format_utc_datetime(value)
    text = str(value).strip()
    return text or None


def _coerce_opt_float(value: Any) -> Optional[float]:
    if value is None or value == "":
        return None
    return float(value)


def _coerce_opt_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    return int(value)


@dataclass
class ActivitySignal:
    """Result from a single liveness / activity provider probe."""

    source: str
    last_alive_utc: Optional[datetime] = None
    idle_seconds: Optional[float] = None
    healthy: bool = True
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "last_alive_utc": format_utc_datetime(self.last_alive_utc),
            "idle_seconds": self.idle_seconds,
            "healthy": self.healthy,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ActivitySignal:
        return cls(
            source=str(data.get("source", "")),
            last_alive_utc=parse_utc_datetime(data.get("last_alive_utc")),
            idle_seconds=_coerce_opt_float(data.get("idle_seconds")),
            healthy=bool(data.get("healthy", True)),
            detail=str(data.get("detail", "")),
        )


@dataclass
class PatExpiryInfo:
    """Expiration metadata parsed from GitHub authentication token response headers."""

    expires_at_utc: Optional[datetime] = None
    days_remaining: Optional[float] = None
    stage: PatExpiryStage = "ok"
    raw_header: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "expires_at_utc": format_utc_datetime(self.expires_at_utc),
            "days_remaining": self.days_remaining,
            "stage": self.stage,
            "raw_header": self.raw_header,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PatExpiryInfo:
        stage_val = str(data.get("stage", "ok"))
        if stage_val not in PAT_EXPIRY_STAGES:
            stage_val = "unknown"
        return cls(
            expires_at_utc=parse_utc_datetime(data.get("expires_at_utc")),
            days_remaining=_coerce_opt_float(data.get("days_remaining")),
            stage=stage_val,  # type: ignore[arg-type]
            raw_header=str(data.get("raw_header", "")),
        )


@dataclass
class HeartbeatState:
    """Shared cloud/local heartbeat state stored in state/heartbeat.json (schema v2).

    Backward-compatible with v1 payloads where v2 fields may be absent.
    """

    schema_version: int = 2
    armed: bool = False
    paused: bool = False
    paused_updated_at_utc: Optional[str] = None
    warning_hours: float = 48.0
    trigger_hours: float = 72.0
    popup_seconds: int = 300
    cloud_grace_minutes: int = 15
    backup_interval_days: int = 7
    last_alive_utc: Optional[str] = None
    last_alive_source: str = ""
    snooze_until_utc: Optional[str] = None
    last_backup_utc: Optional[str] = None
    last_backup_sha256: Optional[str] = None
    last_backup_audit_passed: bool = False
    triggered_public_utc: Optional[str] = None
    trigger_locked: bool = False
    updated_by: str = ""
    updated_at_utc: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "armed": self.armed,
            "paused": self.paused,
            "paused_updated_at_utc": self.paused_updated_at_utc,
            "warning_hours": self.warning_hours,
            "trigger_hours": self.trigger_hours,
            "popup_seconds": self.popup_seconds,
            "cloud_grace_minutes": self.cloud_grace_minutes,
            "backup_interval_days": self.backup_interval_days,
            "last_alive_utc": self.last_alive_utc,
            "last_alive_source": self.last_alive_source,
            "snooze_until_utc": self.snooze_until_utc,
            "last_backup_utc": self.last_backup_utc,
            "last_backup_sha256": self.last_backup_sha256,
            "last_backup_audit_passed": self.last_backup_audit_passed,
            "triggered_public_utc": self.triggered_public_utc,
            "trigger_locked": self.trigger_locked,
            "updated_by": self.updated_by,
            "updated_at_utc": self.updated_at_utc,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HeartbeatState:
        triggered_utc = _coerce_utc_str(data.get("triggered_public_utc"))
        if "trigger_locked" in data:
            trigger_locked = bool(data.get("trigger_locked", False))
        else:
            trigger_locked = bool(triggered_utc)
        return cls(
            schema_version=int(data.get("schema_version", 1)),
            armed=bool(data.get("armed", False)),
            paused=bool(data.get("paused", False)),
            paused_updated_at_utc=_coerce_utc_str(data.get("paused_updated_at_utc")),
            warning_hours=float(data.get("warning_hours", 48.0)),
            trigger_hours=float(data.get("trigger_hours", 72.0)),
            popup_seconds=int(data.get("popup_seconds", 300)),
            cloud_grace_minutes=int(data.get("cloud_grace_minutes", 15)),
            backup_interval_days=int(data.get("backup_interval_days", 7)),
            last_alive_utc=_coerce_utc_str(data.get("last_alive_utc")),
            last_alive_source=str(data.get("last_alive_source", "")),
            snooze_until_utc=_coerce_utc_str(data.get("snooze_until_utc")),
            last_backup_utc=_coerce_utc_str(data.get("last_backup_utc")),
            last_backup_sha256=(
                str(data["last_backup_sha256"]) if data.get("last_backup_sha256") else None
            ),
            last_backup_audit_passed=bool(data.get("last_backup_audit_passed", False)),
            triggered_public_utc=triggered_utc,
            trigger_locked=trigger_locked,
            updated_by=str(data.get("updated_by", "")),
            updated_at_utc=_coerce_utc_str(data.get("updated_at_utc")),
        )


@dataclass
class CloudState:
    """Dedicated cloud-watchdog operational state stored in state/cloud_state.json.

    Kept isolated from state/heartbeat.json so cloud keepalives and idempotent
    notifications never conflict with local heartbeat pushes.
    """

    schema_version: int = 1
    cloud_warning_sent_for_cycle: Optional[str] = None
    pat_alert_stage: PatExpiryStage = "ok"
    pat_expires_at_utc: Optional[str] = None
    post_release_sent_utc: Optional[str] = None
    watchdog_keepalive_utc: Optional[str] = None
    last_check_utc: Optional[str] = None
    post_release_sent_for_trigger_utc: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "cloud_warning_sent_for_cycle": self.cloud_warning_sent_for_cycle,
            "pat_alert_stage": self.pat_alert_stage,
            "pat_expires_at_utc": self.pat_expires_at_utc,
            "post_release_sent_utc": self.post_release_sent_utc,
            "post_release_sent_for_trigger_utc": self.post_release_sent_for_trigger_utc,
            "watchdog_keepalive_utc": self.watchdog_keepalive_utc,
            "last_check_utc": self.last_check_utc,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CloudState:
        stage_val = str(data.get("pat_alert_stage", "ok"))
        if stage_val not in PAT_EXPIRY_STAGES:
            stage_val = "unknown"
        return cls(
            schema_version=int(data.get("schema_version", 1)),
            cloud_warning_sent_for_cycle=_coerce_utc_str(data.get("cloud_warning_sent_for_cycle")),
            pat_alert_stage=stage_val,  # type: ignore[arg-type]
            pat_expires_at_utc=_coerce_utc_str(data.get("pat_expires_at_utc")),
            post_release_sent_utc=_coerce_utc_str(data.get("post_release_sent_utc")),
            watchdog_keepalive_utc=_coerce_utc_str(data.get("watchdog_keepalive_utc")),
            last_check_utc=_coerce_utc_str(data.get("last_check_utc")),
            post_release_sent_for_trigger_utc=_coerce_utc_str(
                data.get("post_release_sent_for_trigger_utc")
            ),
        )


@dataclass
class LocalRuntimeState:
    """Local controller runtime state stored in state/local_state.json."""

    schema_version: int = 2
    last_alive_utc: Optional[str] = None
    last_alive_source: str = ""
    last_tick_utc: Optional[str] = None
    last_cloud_sync_utc: Optional[str] = None
    last_cloud_push_utc: Optional[str] = None
    last_backup_sync_utc: Optional[str] = None
    last_backup_sha256: Optional[str] = None
    last_backup_audit_passed: bool = False
    warning_sent_for_cycle: Optional[str] = None
    trigger_alert_sent_for_cycle: Optional[str] = None
    pat_alert_stage: PatExpiryStage = "ok"
    pat_expires_at_utc: Optional[str] = None
    snooze_until_utc: Optional[str] = None
    triggered_public_utc: Optional[str] = None
    trigger_locked: bool = False
    paused_updated_at_utc: Optional[str] = None
    last_popup_exit_code: Optional[int] = None
    last_popup_utc: Optional[str] = None
    last_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "last_alive_utc": self.last_alive_utc,
            "last_alive_source": self.last_alive_source,
            "last_tick_utc": self.last_tick_utc,
            "last_cloud_sync_utc": self.last_cloud_sync_utc,
            "last_cloud_push_utc": self.last_cloud_push_utc,
            "last_backup_sync_utc": self.last_backup_sync_utc,
            "last_backup_sha256": self.last_backup_sha256,
            "last_backup_audit_passed": self.last_backup_audit_passed,
            "warning_sent_for_cycle": self.warning_sent_for_cycle,
            "trigger_alert_sent_for_cycle": self.trigger_alert_sent_for_cycle,
            "pat_alert_stage": self.pat_alert_stage,
            "pat_expires_at_utc": self.pat_expires_at_utc,
            "snooze_until_utc": self.snooze_until_utc,
            "triggered_public_utc": self.triggered_public_utc,
            "trigger_locked": self.trigger_locked,
            "paused_updated_at_utc": self.paused_updated_at_utc,
            "last_popup_exit_code": self.last_popup_exit_code,
            "last_popup_utc": self.last_popup_utc,
            "last_error": self.last_error,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LocalRuntimeState:
        stage_val = str(data.get("pat_alert_stage", "ok"))
        if stage_val not in PAT_EXPIRY_STAGES:
            stage_val = "unknown"
        return cls(
            schema_version=int(data.get("schema_version", 2)),
            last_alive_utc=_coerce_utc_str(data.get("last_alive_utc")),
            last_alive_source=str(data.get("last_alive_source", "")),
            last_tick_utc=_coerce_utc_str(data.get("last_tick_utc")),
            last_cloud_sync_utc=_coerce_utc_str(data.get("last_cloud_sync_utc")),
            last_cloud_push_utc=_coerce_utc_str(data.get("last_cloud_push_utc")),
            last_backup_sync_utc=_coerce_utc_str(data.get("last_backup_sync_utc")),
            last_backup_sha256=(
                str(data["last_backup_sha256"]) if data.get("last_backup_sha256") else None
            ),
            last_backup_audit_passed=bool(data.get("last_backup_audit_passed", False)),
            warning_sent_for_cycle=_coerce_utc_str(data.get("warning_sent_for_cycle")),
            trigger_alert_sent_for_cycle=_coerce_utc_str(data.get("trigger_alert_sent_for_cycle")),
            pat_alert_stage=stage_val,  # type: ignore[arg-type]
            pat_expires_at_utc=_coerce_utc_str(data.get("pat_expires_at_utc")),
            snooze_until_utc=_coerce_utc_str(data.get("snooze_until_utc")),
            triggered_public_utc=_coerce_utc_str(data.get("triggered_public_utc")),
            trigger_locked=bool(data.get("trigger_locked", False)),
            paused_updated_at_utc=_coerce_utc_str(data.get("paused_updated_at_utc")),
            last_popup_exit_code=_coerce_opt_int(data.get("last_popup_exit_code")),
            last_popup_utc=_coerce_utc_str(data.get("last_popup_utc")),
            last_error=(str(data["last_error"]) if data.get("last_error") is not None else None),
        )


@dataclass
class NotifyEvent:
    """Notification payload dispatched across one or more NotifyChannel backends."""

    kind: NotifyKind
    title: str
    body: str
    severity: NotifySeverity = "info"
    repo: str = ""
    repo_url: str = ""
    remaining_hours: Optional[float] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "title": self.title,
            "body": self.body,
            "severity": self.severity,
            "repo": self.repo,
            "repo_url": self.repo_url,
            "remaining_hours": self.remaining_hours,
            "extra": dict(self.extra),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NotifyEvent:
        return cls(
            kind=str(data.get("kind", "test")),  # type: ignore[arg-type]
            title=str(data.get("title", "")),
            body=str(data.get("body", "")),
            severity=str(data.get("severity", "info")),  # type: ignore[arg-type]
            repo=str(data.get("repo", "")),
            repo_url=str(data.get("repo_url", "")),
            remaining_hours=_coerce_opt_float(data.get("remaining_hours")),
            extra=dict(data.get("extra") or {}),
        )


@dataclass
class ChannelResult:
    """Outcome returned by a single NotifyChannel.send() attempt."""

    channel: str
    ok: bool
    detail: str = ""
    http_status: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "channel": self.channel,
            "ok": self.ok,
            "detail": self.detail,
            "http_status": self.http_status,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ChannelResult:
        return cls(
            channel=str(data.get("channel", "")),
            ok=bool(data.get("ok", False)),
            detail=str(data.get("detail", "")),
            http_status=_coerce_opt_int(data.get("http_status")),
        )


@dataclass
class RemoteRepoSnapshot:
    """Point-in-time inspection snapshot of the remote GitHub continuity repository."""

    reachable: bool = False
    is_private: Optional[bool] = None
    has_cloud_release_secret: bool = False
    has_cloud_notify_secret: bool = False
    has_post_release_secret: bool = False
    github_auth_source: str = "none"
    cloud_heartbeat: Optional[HeartbeatState] = None
    cloud_state: Optional[CloudState] = None
    pat_expiry: Optional[PatExpiryInfo] = None
    workflow_state: str = "unknown"
    last_workflow_run_utc: Optional[str] = None
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "reachable": self.reachable,
            "is_private": self.is_private,
            "has_cloud_release_secret": self.has_cloud_release_secret,
            "has_cloud_notify_secret": self.has_cloud_notify_secret,
            "has_post_release_secret": self.has_post_release_secret,
            "github_auth_source": self.github_auth_source,
            "cloud_heartbeat": self.cloud_heartbeat.to_dict() if self.cloud_heartbeat else None,
            "cloud_state": self.cloud_state.to_dict() if self.cloud_state else None,
            "pat_expiry": self.pat_expiry.to_dict() if self.pat_expiry else None,
            "workflow_state": self.workflow_state,
            "last_workflow_run_utc": self.last_workflow_run_utc,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RemoteRepoSnapshot:
        hb_raw = data.get("cloud_heartbeat")
        cs_raw = data.get("cloud_state")
        pat_raw = data.get("pat_expiry")
        return cls(
            reachable=bool(data.get("reachable", False)),
            is_private=(bool(data["is_private"]) if data.get("is_private") is not None else None),
            has_cloud_release_secret=bool(data.get("has_cloud_release_secret", False)),
            has_cloud_notify_secret=bool(data.get("has_cloud_notify_secret", False)),
            has_post_release_secret=bool(data.get("has_post_release_secret", False)),
            github_auth_source=str(data.get("github_auth_source", "none")),
            cloud_heartbeat=(
                HeartbeatState.from_dict(hb_raw) if isinstance(hb_raw, Mapping) else None
            ),
            cloud_state=CloudState.from_dict(cs_raw) if isinstance(cs_raw, Mapping) else None,
            pat_expiry=PatExpiryInfo.from_dict(pat_raw) if isinstance(pat_raw, Mapping) else None,
            workflow_state=str(data.get("workflow_state", "unknown")),
            last_workflow_run_utc=_coerce_utc_str(data.get("last_workflow_run_utc")),
            detail=str(data.get("detail", "")),
        )


@dataclass
class SyncResult:
    """Result of a GitHub repository/state synchronization operation."""

    ok: bool
    action: str = ""
    detail: str = ""
    commit_sha: Optional[str] = None
    http_status: Optional[int] = None
    pat_expiry: Optional[PatExpiryInfo] = None
    updated_at_utc: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "action": self.action,
            "detail": self.detail,
            "commit_sha": self.commit_sha,
            "http_status": self.http_status,
            "pat_expiry": self.pat_expiry.to_dict() if self.pat_expiry else None,
            "updated_at_utc": self.updated_at_utc,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SyncResult:
        pat_raw = data.get("pat_expiry")
        return cls(
            ok=bool(data.get("ok", False)),
            action=str(data.get("action", "")),
            detail=str(data.get("detail", "")),
            commit_sha=(str(data["commit_sha"]) if data.get("commit_sha") else None),
            http_status=_coerce_opt_int(data.get("http_status")),
            pat_expiry=PatExpiryInfo.from_dict(pat_raw) if isinstance(pat_raw, Mapping) else None,
            updated_at_utc=_coerce_utc_str(data.get("updated_at_utc")),
        )


@dataclass
class ReleaseSyncResult:
    """Result of an atomic GitHub Release upload/replacement operation."""

    ok: bool
    tag: str = ""
    release_id: Optional[int] = None
    release_url: str = ""
    uploaded_assets: List[str] = field(default_factory=list)
    deleted_old_assets: List[str] = field(default_factory=list)
    archive_sha256: Optional[str] = None
    total_bytes: int = 0
    detail: str = ""
    http_status: Optional[int] = None
    pat_expiry: Optional[PatExpiryInfo] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "tag": self.tag,
            "release_id": self.release_id,
            "release_url": self.release_url,
            "uploaded_assets": list(self.uploaded_assets),
            "deleted_old_assets": list(self.deleted_old_assets),
            "archive_sha256": self.archive_sha256,
            "total_bytes": self.total_bytes,
            "detail": self.detail,
            "http_status": self.http_status,
            "pat_expiry": self.pat_expiry.to_dict() if self.pat_expiry else None,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReleaseSyncResult:
        pat_raw = data.get("pat_expiry")
        return cls(
            ok=bool(data.get("ok", False)),
            tag=str(data.get("tag", "")),
            release_id=_coerce_opt_int(data.get("release_id")),
            release_url=str(data.get("release_url", "")),
            uploaded_assets=[str(x) for x in (data.get("uploaded_assets") or [])],
            deleted_old_assets=[str(x) for x in (data.get("deleted_old_assets") or [])],
            archive_sha256=(str(data["archive_sha256"]) if data.get("archive_sha256") else None),
            total_bytes=int(data.get("total_bytes", 0)),
            detail=str(data.get("detail", "")),
            http_status=_coerce_opt_int(data.get("http_status")),
            pat_expiry=PatExpiryInfo.from_dict(pat_raw) if isinstance(pat_raw, Mapping) else None,
        )


@dataclass
class DiscoveredPlugin:
    """Plugin inventory entry discovered by an ArchiveAdapter (e.g., AstrBot)."""

    plugin_id: str
    display_name: str = ""
    has_code: bool = False
    has_config: bool = False
    has_data: bool = False
    data_size_bytes: int = 0
    matched_rule: Optional[str] = None
    recommended_policy: PluginPolicy = "holdback"
    effective_policy: PluginPolicy = "holdback"
    display_name_en: str = ""
    description: str = ""
    author: str = ""
    version: str = ""
    i18n: Dict[str, Dict[str, str]] = field(default_factory=dict)
    is_orphan_data: bool = False
    data_summary: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        i18n_copy = {
            str(lang): {str(k): str(v) for k, v in fields_map.items()}
            for lang, fields_map in self.i18n.items()
            if isinstance(fields_map, Mapping)
        }
        summary_copy: Optional[Dict[str, Any]] = None
        if isinstance(self.data_summary, Mapping):
            summary_copy = dict(self.data_summary)
            if isinstance(summary_copy.get("top_files"), list):
                summary_copy["top_files"] = [
                    dict(item) if isinstance(item, Mapping) else item
                    for item in summary_copy["top_files"]
                ]
        return {
            "plugin_id": self.plugin_id,
            "display_name": self.display_name,
            "has_code": self.has_code,
            "has_config": self.has_config,
            "has_data": self.has_data,
            "data_size_bytes": self.data_size_bytes,
            "matched_rule": self.matched_rule,
            "recommended_policy": self.recommended_policy,
            "effective_policy": self.effective_policy,
            "display_name_en": self.display_name_en,
            "description": self.description,
            "author": self.author,
            "version": self.version,
            "i18n": i18n_copy,
            "is_orphan_data": self.is_orphan_data,
            "data_summary": summary_copy,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DiscoveredPlugin:
        rec = str(data.get("recommended_policy", "holdback"))
        eff = str(data.get("effective_policy", rec))
        if rec not in PLUGIN_POLICIES:
            rec = "holdback"
        if eff not in PLUGIN_POLICIES:
            eff = rec
        raw_i18n = data.get("i18n")
        i18n_clean: Dict[str, Dict[str, str]] = {}
        if isinstance(raw_i18n, Mapping):
            for lang, entry in raw_i18n.items():
                if isinstance(entry, Mapping):
                    i18n_clean[str(lang)] = {
                        str(k): str(v) for k, v in entry.items() if v is not None
                    }
        raw_summary = data.get("data_summary")
        summary_clean: Optional[Dict[str, Any]] = None
        if isinstance(raw_summary, Mapping):
            summary_clean = dict(raw_summary)
            if isinstance(summary_clean.get("top_files"), list):
                summary_clean["top_files"] = [
                    dict(item) if isinstance(item, Mapping) else item
                    for item in summary_clean["top_files"]
                ]
        return cls(
            plugin_id=str(data.get("plugin_id", "")),
            display_name=str(data.get("display_name", "")),
            has_code=bool(data.get("has_code", False)),
            has_config=bool(data.get("has_config", False)),
            has_data=bool(data.get("has_data", False)),
            data_size_bytes=int(data.get("data_size_bytes", 0)),
            matched_rule=(str(data["matched_rule"]) if data.get("matched_rule") else None),
            recommended_policy=rec,  # type: ignore[arg-type]
            effective_policy=eff,  # type: ignore[arg-type]
            display_name_en=str(data.get("display_name_en", "")),
            description=str(data.get("description", "")),
            author=str(data.get("author", "")),
            version=str(data.get("version", "")),
            i18n=i18n_clean,
            is_orphan_data=bool(data.get("is_orphan_data", False)),
            data_summary=summary_clean,
        )


@dataclass
class DiscoveredGroup:
    """Group conversation inventory entry discovered by an ArchiveAdapter."""

    platform_id: str
    group_id: str
    display_name: str = ""
    message_count: int = 0
    whitelisted: bool = False
    platform_enabled: bool = True
    is_inactive: bool = False
    umo: str = ""
    platform_type: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "platform_id": self.platform_id,
            "group_id": self.group_id,
            "display_name": self.display_name,
            "message_count": self.message_count,
            "whitelisted": self.whitelisted,
            "platform_enabled": self.platform_enabled,
            "is_inactive": self.is_inactive,
            "umo": self.umo,
            "platform_type": self.platform_type,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DiscoveredGroup:
        return cls(
            platform_id=str(data.get("platform_id", "")),
            group_id=str(data.get("group_id", "")),
            display_name=str(data.get("display_name", "")),
            message_count=int(data.get("message_count", 0)),
            whitelisted=bool(data.get("whitelisted", False)),
            platform_enabled=bool(data.get("platform_enabled", True)),
            is_inactive=bool(data.get("is_inactive", False)),
            umo=str(data.get("umo", "")),
            platform_type=str(data.get("platform_type", "")),
        )


@dataclass
class DiscoveredPrivateChat:
    """Private / DM / WebChat session inventory entry discovered by an ArchiveAdapter."""

    umo: str
    platform_id: str
    platform_type: str = ""
    session_id: str = ""
    masked_id: str = ""
    display_name: str = ""
    message_count: int = 0
    conversation_count: int = 0
    is_owner: bool = False
    is_webchat: bool = False
    whitelisted: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "umo": self.umo,
            "platform_id": self.platform_id,
            "platform_type": self.platform_type,
            "session_id": self.session_id,
            "masked_id": self.masked_id,
            "display_name": self.display_name,
            "message_count": self.message_count,
            "conversation_count": self.conversation_count,
            "is_owner": self.is_owner,
            "is_webchat": self.is_webchat,
            "whitelisted": self.whitelisted,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DiscoveredPrivateChat:
        return cls(
            umo=str(data.get("umo", "")),
            platform_id=str(data.get("platform_id", "")),
            platform_type=str(data.get("platform_type", "")),
            session_id=str(data.get("session_id", "")),
            masked_id=str(data.get("masked_id", "")),
            display_name=str(data.get("display_name", "")),
            message_count=int(data.get("message_count", 0)),
            conversation_count=int(data.get("conversation_count", 0)),
            is_owner=bool(data.get("is_owner", False)),
            is_webchat=bool(data.get("is_webchat", False)),
            whitelisted=bool(data.get("whitelisted", False)),
        )


@dataclass
class DiscoverySummary:
    """Summary returned by ArchiveAdapter.discover() for UI/CLI inspection."""

    adapter_id: str
    source_dir: str
    detected_version: Optional[str] = None
    owner_count: int = 0
    plugins: List[DiscoveredPlugin] = field(default_factory=list)
    groups: List[DiscoveredGroup] = field(default_factory=list)
    estimated_size_bytes: int = 0
    warnings: List[str] = field(default_factory=list)
    raw_metadata: Dict[str, Any] = field(default_factory=dict)
    private_chat_count: int = 0
    private_chats: List[DiscoveredPrivateChat] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "adapter_id": self.adapter_id,
            "source_dir": self.source_dir,
            "detected_version": self.detected_version,
            "owner_count": self.owner_count,
            "plugins": [p.to_dict() for p in self.plugins],
            "groups": [g.to_dict() for g in self.groups],
            "estimated_size_bytes": self.estimated_size_bytes,
            "warnings": list(self.warnings),
            "raw_metadata": dict(self.raw_metadata),
            "private_chat_count": self.private_chat_count,
            "private_chats": [c.to_dict() for c in self.private_chats],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DiscoverySummary:
        priv_chats = [
            DiscoveredPrivateChat.from_dict(c)
            for c in (data.get("private_chats") or [])
            if isinstance(c, Mapping)
        ]
        priv_count = int(data.get("private_chat_count", len(priv_chats)))
        return cls(
            adapter_id=str(data.get("adapter_id", "")),
            source_dir=str(data.get("source_dir", "")),
            detected_version=(
                str(data["detected_version"]) if data.get("detected_version") else None
            ),
            owner_count=int(data.get("owner_count", 0)),
            plugins=[
                DiscoveredPlugin.from_dict(p)
                for p in (data.get("plugins") or [])
                if isinstance(p, Mapping)
            ],
            groups=[
                DiscoveredGroup.from_dict(g)
                for g in (data.get("groups") or [])
                if isinstance(g, Mapping)
            ],
            estimated_size_bytes=int(data.get("estimated_size_bytes", 0)),
            warnings=[str(w) for w in (data.get("warnings") or [])],
            raw_metadata=dict(data.get("raw_metadata") or {}),
            private_chat_count=priv_count,
            private_chats=priv_chats,
        )


@dataclass
class RedactionEntry:
    """Single key/path redaction recorded during sanitization (never stores raw secret values)."""

    file_path: str
    key_path: str
    reason: str
    value_type: str = "string"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "key_path": self.key_path,
            "reason": self.reason,
            "value_type": self.value_type,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RedactionEntry:
        return cls(
            file_path=str(data.get("file_path", "")),
            key_path=str(data.get("key_path", "")),
            reason=str(data.get("reason", "")),
            value_type=str(data.get("value_type", "string")),
        )


@dataclass
class AuditGateResult:
    """Result of one independent zero-leak audit gate."""

    gate_id: str
    passed: bool
    hits: int = 0
    detail: str = ""
    samples: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "gate_id": self.gate_id,
            "passed": self.passed,
            "hits": self.hits,
            "detail": self.detail,
            "samples": list(self.samples),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditGateResult:
        return cls(
            gate_id=str(data.get("gate_id", "")),
            passed=bool(data.get("passed", False)),
            hits=int(data.get("hits", 0)),
            detail=str(data.get("detail", "")),
            samples=[str(s) for s in (data.get("samples") or [])],
        )


@dataclass
class AuditReport:
    """Aggregated zero-leak audit report for a built archive."""

    passed: bool
    total_hits: int = 0
    gates: List[AuditGateResult] = field(default_factory=list)
    scanned_files: int = 0
    scanned_sqlite_files: int = 0
    archive_sha256: str = ""
    created_at_utc: Optional[str] = None
    encrypted: bool = False
    private_chat_policy: str = "strip_all"
    retained_private_chat_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "total_hits": self.total_hits,
            "gates": [g.to_dict() for g in self.gates],
            "scanned_files": self.scanned_files,
            "scanned_sqlite_files": self.scanned_sqlite_files,
            "archive_sha256": self.archive_sha256,
            "created_at_utc": self.created_at_utc,
            "encrypted": self.encrypted,
            "private_chat_policy": self.private_chat_policy,
            "retained_private_chat_count": self.retained_private_chat_count,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditReport:
        policy = str(data.get("private_chat_policy", "strip_all")).strip() or "strip_all"
        if policy not in PRIVATE_CHAT_POLICIES:
            policy = "strip_all"
        return cls(
            passed=bool(data.get("passed", False)),
            total_hits=int(data.get("total_hits", 0)),
            gates=[
                AuditGateResult.from_dict(g)
                for g in (data.get("gates") or [])
                if isinstance(g, Mapping)
            ],
            scanned_files=int(data.get("scanned_files", 0)),
            scanned_sqlite_files=int(data.get("scanned_sqlite_files", 0)),
            archive_sha256=str(data.get("archive_sha256", "")),
            created_at_utc=_coerce_utc_str(data.get("created_at_utc")),
            encrypted=bool(data.get("encrypted", False)),
            private_chat_policy=policy,
            retained_private_chat_count=int(data.get("retained_private_chat_count", 0)),
        )


@dataclass
class BuildResult:
    """Output artifacts and metadata produced by ArchiveAdapter.build()."""

    adapter_id: str
    artifacts: List[Path]
    primary_archive: Path
    is_split: bool
    encrypted: bool
    checksums_path: Path
    audit_report_path: Path
    restore_guide_path: Path
    redaction_manifest: List[RedactionEntry] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "adapter_id": self.adapter_id,
            "artifacts": [str(p) for p in self.artifacts],
            "primary_archive": str(self.primary_archive),
            "is_split": self.is_split,
            "encrypted": self.encrypted,
            "checksums_path": str(self.checksums_path),
            "audit_report_path": str(self.audit_report_path),
            "restore_guide_path": str(self.restore_guide_path),
            "redaction_manifest": [r.to_dict() for r in self.redaction_manifest],
            "stats": dict(self.stats),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BuildResult:
        return cls(
            adapter_id=str(data.get("adapter_id", "")),
            artifacts=[Path(str(p)) for p in (data.get("artifacts") or [])],
            primary_archive=Path(str(data["primary_archive"])),
            is_split=bool(data.get("is_split", False)),
            encrypted=bool(data.get("encrypted", False)),
            checksums_path=Path(str(data["checksums_path"])),
            audit_report_path=Path(str(data["audit_report_path"])),
            restore_guide_path=Path(str(data["restore_guide_path"])),
            redaction_manifest=[
                RedactionEntry.from_dict(r)
                for r in (data.get("redaction_manifest") or [])
                if isinstance(r, Mapping)
            ],
            stats=dict(data.get("stats") or {}),
        )


@dataclass
class VerifyResult:
    """Result of an optional ArchiveAdapter.verify_restore() drill."""

    passed: bool
    detail: str = ""
    errors: List[str] = field(default_factory=list)
    checks: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "detail": self.detail,
            "errors": list(self.errors),
            "checks": dict(self.checks),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VerifyResult:
        return cls(
            passed=bool(data.get("passed", False)),
            detail=str(data.get("detail", "")),
            errors=[str(e) for e in (data.get("errors") or [])],
            checks=dict(data.get("checks") or {}),
        )


__all__ = [
    "ActivitySignal",
    "AuditGateResult",
    "AuditReport",
    "BuildResult",
    "ChannelResult",
    "CloudState",
    "DiscoveredGroup",
    "DiscoveredPlugin",
    "DiscoveredPrivateChat",
    "DiscoverySummary",
    "HeartbeatState",
    "LocalRuntimeState",
    "NOTIFY_KINDS",
    "NotifyEvent",
    "NotifyKind",
    "NotifySeverity",
    "PAT_EXPIRY_STAGES",
    "PLUGIN_POLICIES",
    "POPUP_OUTCOMES",
    "PRIVATE_CHAT_POLICIES",
    "PatExpiryInfo",
    "PatExpiryStage",
    "PluginPolicy",
    "PopupOutcome",
    "PrivateChatPolicy",
    "RedactionEntry",
    "ReleaseSyncResult",
    "RemoteRepoSnapshot",
    "SyncResult",
    "VerifyResult",
    "format_utc_datetime",
    "parse_utc_datetime",
    "utc_now",
]
