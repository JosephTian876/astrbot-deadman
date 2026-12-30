"""Comprehensive unit tests for DeadmanController, adapter registry, and headless daemon."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

from astrbot_deadman.core.config import (
    ArchiveConfig,
    DeadmanConfig,
    GitHubConfig,
    ProfileConfig,
    TimingConfig,
    load_config,
    save_config,
)
from astrbot_deadman.core.controller import (
    STANDALONE_DECRYPT_FILENAME,
    UNLOCK_CONFIRM_PHRASE,
    AdapterNotFoundError,
    DeadmanController,
    list_registered_adapters,
    register_adapter,
    resolve_adapter,
    unregister_adapter,
)
from astrbot_deadman.core.interfaces import (
    ActivityProvider,
    ArchiveAdapter,
    NotifyChannel,
    PopupProvider,
    SecretStore,
)
from astrbot_deadman.core.models import (
    ActivitySignal,
    AuditGateResult,
    AuditReport,
    BuildResult,
    ChannelResult,
    DiscoverySummary,
    HeartbeatState,
    LocalRuntimeState,
    NotifyEvent,
    PatExpiryInfo,
    PopupOutcome,
    ReleaseSyncResult,
    RemoteRepoSnapshot,
    SyncResult,
    VerifyResult,
    format_utc_datetime,
)
from astrbot_deadman.core.notifier import NotificationHub
from astrbot_deadman.core.state import StateStore
from astrbot_deadman.crypto.aead import StreamingAeadCipher, is_encrypted_envelope

# ---------------------------------------------------------------------------
# Deterministic Test Doubles
# ---------------------------------------------------------------------------


class FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, **kwargs: Any) -> datetime:
        self.current = self.current + timedelta(**kwargs)
        return self.current


class FakeActivityProvider(ActivityProvider):
    def __init__(
        self,
        last_alive: Optional[datetime],
        *,
        source: str = "fake_os_idle",
        healthy: bool = True,
    ) -> None:
        self._name = source
        self.last_alive = last_alive
        self.healthy = healthy
        self.probe_calls = 0

    @property
    def name(self) -> str:
        return self._name

    def probe(self) -> ActivitySignal:
        self.probe_calls += 1
        return ActivitySignal(
            source=self._name,
            last_alive_utc=self.last_alive,
            healthy=self.healthy,
            detail="fake_probe",
        )


class MemorySecretStore(SecretStore):
    def __init__(self, initial: Optional[Dict[str, str]] = None) -> None:
        self._data: Dict[str, str] = dict(initial or {})

    @property
    def name(self) -> str:
        return "memory"

    def available(self) -> bool:
        return True

    def get(self, key: str) -> Optional[str]:
        return self._data.get(key)

    def set(self, key: str, value: str) -> None:
        self._data[key] = value

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def exists(self, key: str) -> bool:
        return bool(self._data.get(key))


class RecordingChannel(NotifyChannel):
    def __init__(self, name: str = "recording", *, ok: bool = True, enabled: bool = True) -> None:
        self._name = name
        self._ok = ok
        self._enabled = enabled
        self.received: List[NotifyEvent] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def enabled(self) -> bool:
        return self._enabled

    def accepts_event(self, event: NotifyEvent) -> bool:
        return True

    def send(self, event: NotifyEvent) -> ChannelResult:
        self.received.append(event)
        return ChannelResult(channel=self._name, ok=self._ok, detail="recorded")


class FakePopupProvider(PopupProvider):
    def __init__(
        self,
        outcome: PopupOutcome = "cancel",
        detail: str = "fake_popup",
        *,
        on_show: Optional[Callable[[bool], None]] = None,
    ) -> None:
        self.outcome = outcome
        self.detail = detail
        self.on_show = on_show
        self.calls: List[Dict[str, Any]] = []

    @property
    def name(self) -> str:
        return "fake_popup"

    def show_confirm(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> Tuple[PopupOutcome, str]:
        self.calls.append(
            {
                "seconds": seconds,
                "title": title,
                "subtitle": subtitle,
                "dry_run": dry_run,
                "lang": lang,
            }
        )
        if self.on_show is not None:
            self.on_show(dry_run)
        return (self.outcome, self.detail)


class FakeGitHubSync:
    """In-memory mock of GitHubSyncClient capturing all cloud state & release calls."""

    def __init__(
        self,
        *,
        cloud_hb: Optional[HeartbeatState] = None,
        pat_expiry: Optional[PatExpiryInfo] = None,
        push_ok: bool = True,
        make_public_ok: bool = True,
        release_ok: bool = True,
        clock: Optional[FakeClock] = None,
    ) -> None:
        self.cloud_hb = cloud_hb
        self.last_pat_expiry = pat_expiry
        self.push_ok = push_ok
        self.make_public_ok = make_public_ok
        self.release_ok = release_ok
        self.clock = clock
        self.fetch_calls = 0
        self.pushed_heartbeats: List[HeartbeatState] = []
        self.make_public_calls: List[Dict[str, Any]] = []
        self.release_calls: List[Dict[str, Any]] = []
        self.uploaded_artifact_snapshots: Dict[str, bytes] = {}
        self.on_fetch: Optional[Callable[[int], Optional[HeartbeatState]]] = None

    def fetch_heartbeat(
        self,
        token: Optional[str] = None,
    ) -> Tuple[Optional[HeartbeatState], Optional[str]]:
        self.fetch_calls += 1
        if self.on_fetch is not None:
            override = self.on_fetch(self.fetch_calls)
            if override is not None:
                self.cloud_hb = override
        if self.cloud_hb is None:
            return (None, None)
        return (HeartbeatState.from_dict(self.cloud_hb.to_dict()), "sha-fake-1")

    def push_heartbeat(
        self,
        hb: HeartbeatState,
        commit_message: Optional[str] = None,
        *,
        max_conflict_retries: int = 2,
    ) -> SyncResult:
        copied = HeartbeatState.from_dict(hb.to_dict())
        self.pushed_heartbeats.append(copied)
        if not self.push_ok:
            return SyncResult(
                ok=False,
                action="push_heartbeat",
                detail="simulated_push_failure",
                pat_expiry=self.last_pat_expiry,
            )
        self.cloud_hb = copied
        now_iso = format_utc_datetime(self.clock()) if self.clock else copied.updated_at_utc
        return SyncResult(
            ok=True,
            action="push_heartbeat",
            detail="Heartbeat synced",
            commit_sha="commit-fake-1",
            http_status=200,
            pat_expiry=self.last_pat_expiry,
            updated_at_utc=now_iso,
        )

    def make_repo_public(
        self,
        *,
        confirm_armed: bool = True,
        expected_repo: Optional[str] = None,
        dry_run: bool = False,
    ) -> SyncResult:
        self.make_public_calls.append(
            {
                "confirm_armed": confirm_armed,
                "expected_repo": expected_repo,
                "dry_run": dry_run,
            }
        )
        if not self.make_public_ok:
            return SyncResult(
                ok=False,
                action="make_repo_public",
                detail="simulated_public_flip_failure",
                http_status=500,
                pat_expiry=self.last_pat_expiry,
            )
        now_iso = format_utc_datetime(self.clock()) if self.clock else "2026-05-05T00:00:00Z"
        return SyncResult(
            ok=True,
            action="make_repo_public",
            detail="Repository visibility changed to public",
            http_status=200,
            pat_expiry=self.last_pat_expiry,
            updated_at_utc=now_iso,
        )

    def sync_release_artifacts(
        self,
        artifacts: List[Path],
        checksums_path: Path,
        restore_guide_path: Optional[Path] = None,
        audit_report_path: Optional[Path] = None,
        release_body: str = "",
        *,
        tag: Optional[str] = None,
        release_name: Optional[str] = None,
        progress_cb: Optional[Callable[[str, int, int], None]] = None,
    ) -> ReleaseSyncResult:
        # Record snapshot of files as they exist AT upload time (to verify plaintext deleted!).
        artifact_names: List[str] = []
        disk_siblings: List[str] = []
        if artifacts:
            disk_siblings = sorted(p.name for p in artifacts[0].parent.iterdir() if p.is_file())
        for p in artifacts:
            artifact_names.append(p.name)
            self.uploaded_artifact_snapshots[p.name] = p.read_bytes()

        self.release_calls.append(
            {
                "artifacts": [Path(p) for p in artifacts],
                "artifact_names": artifact_names,
                "disk_siblings_at_upload": disk_siblings,
                "checksums_text": checksums_path.read_text(encoding="utf-8"),
                "restore_guide_path": restore_guide_path,
                "audit_report_path": audit_report_path,
                "release_body": release_body,
            }
        )
        if not self.release_ok:
            return ReleaseSyncResult(
                ok=False,
                tag=tag or "latest-backup",
                detail="simulated_release_upload_error",
                pat_expiry=self.last_pat_expiry,
            )
        primary_sha = hashlib.sha256(artifacts[0].read_bytes()).hexdigest()
        return ReleaseSyncResult(
            ok=True,
            tag=tag or "latest-backup",
            release_id=99,
            release_url="https://github.com/example/continuity-vault/releases/tag/latest-backup",
            uploaded_assets=artifact_names,
            archive_sha256=primary_sha,
            total_bytes=sum(p.stat().st_size for p in artifacts),
            detail="Uploaded atomically",
            http_status=201,
            pat_expiry=self.last_pat_expiry,
        )

    def inspect_remote(self) -> RemoteRepoSnapshot:
        return RemoteRepoSnapshot(
            reachable=True,
            is_private=True,
            cloud_heartbeat=self.cloud_hb,
            pat_expiry=self.last_pat_expiry,
            workflow_state="active",
            detail="ok",
        )


class FakeArchiveAdapter(ArchiveAdapter):
    """Generic clean-room mock archive adapter for testing backup orchestration."""

    def __init__(
        self,
        *,
        adapter_id: str = "custom_mock",
        audit_passed: bool = True,
        audit_hits: int = 0,
        verify_result: Optional[VerifyResult] = None,
        payload_bytes: bytes = b"PK\x03\x04sanitized-continuity-archive-payload",
        split_parts: int = 1,
    ) -> None:
        self._adapter_id = adapter_id
        self.audit_passed = audit_passed
        self.audit_hits = audit_hits
        self.verify_result = verify_result
        self.payload_bytes = payload_bytes
        self.split_parts = split_parts
        self.build_calls = 0
        self.audit_calls = 0
        self.verify_calls = 0

    @property
    def adapter_id(self) -> str:
        return self._adapter_id

    def discover(self, cfg: Any) -> DiscoverySummary:
        return DiscoverySummary(adapter_id=self._adapter_id, source_dir="mock://source")

    def build(
        self,
        cfg: Any,
        workdir: Path,
        output_dir: Path,
        progress_cb: Optional[Callable[..., None]] = None,
    ) -> BuildResult:
        self.build_calls += 1
        output_dir.mkdir(parents=True, exist_ok=True)
        artifacts: List[Path] = []
        if self.split_parts == 1:
            art = output_dir / cfg.archive.archive_name
            art.write_bytes(self.payload_bytes)
            artifacts.append(art)
        else:
            for idx in range(1, self.split_parts + 1):
                part = output_dir / f"{cfg.archive.archive_name}.part{idx:03d}"
                part.write_bytes(self.payload_bytes + f"-part-{idx}".encode("utf-8"))
                artifacts.append(part)

        checksums = output_dir / cfg.archive.checksums_name
        lines = [
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in artifacts
        ]
        checksums.write_text("".join(lines), encoding="utf-8")

        restore_guide = output_dir / cfg.archive.restore_guide_name
        restore_guide.write_text(
            "# Restore Guide\nExtract and verify checksums.\n",
            encoding="utf-8",
        )

        audit_path = output_dir / cfg.archive.audit_report_name
        audit_path.write_text("{}", encoding="utf-8")

        return BuildResult(
            adapter_id=self._adapter_id,
            artifacts=artifacts,
            primary_archive=artifacts[0],
            is_split=self.split_parts > 1,
            encrypted=False,
            checksums_path=checksums,
            audit_report_path=audit_path,
            restore_guide_path=restore_guide,
        )

    def audit(self, result: BuildResult, cfg: Any, workdir: Path) -> AuditReport:
        self.audit_calls += 1
        return AuditReport(
            passed=self.audit_passed,
            total_hits=self.audit_hits,
            gates=[
                AuditGateResult(
                    gate_id="zero_leak_scan",
                    passed=self.audit_passed and self.audit_hits == 0,
                    hits=self.audit_hits,
                    detail="mock scan complete",
                )
            ],
            scanned_files=5,
            archive_sha256=hashlib.sha256(result.primary_archive.read_bytes()).hexdigest(),
        )

    def verify_restore(
        self,
        result: BuildResult,
        cfg: Any,
        workdir: Path,
    ) -> Optional[VerifyResult]:
        self.verify_calls += 1
        return self.verify_result


def _make_config(
    tmp_path: Path,
    *,
    armed: bool = False,
    paused: bool = False,
    paused_updated_at_utc: Optional[str] = None,
    demo_mode: bool = False,
    warning_hours: float = 48.0,
    trigger_hours: float = 72.0,
    popup_seconds: int = 300,
    snooze_hours: float = 24.0,
    heartbeat_min_interval_minutes: int = 120,
    backup_interval_days: int = 7,
    repo: str = "example/continuity-vault",
    encryption_enabled: bool = False,
    adapter: str = "folder",
    language: str = "en",
) -> Tuple[DeadmanConfig, Path]:
    cfg = DeadmanConfig(
        profile=ProfileConfig(
            brand_name="Test Deadman",
            bot_name="Companion",
            language=language,
            demo_mode=demo_mode,
        ),
        armed=armed,
        paused=paused,
        paused_updated_at_utc=paused_updated_at_utc,
        timing=TimingConfig(
            warning_hours=warning_hours,
            trigger_hours=trigger_hours,
            popup_seconds=popup_seconds,
            snooze_hours=snooze_hours,
            heartbeat_min_interval_minutes=heartbeat_min_interval_minutes,
            backup_interval_days=backup_interval_days,
        ),
        github=GitHubConfig(repo=repo),
        archive=ArchiveConfig(
            adapter=adapter,
            output_dir=str(tmp_path / "output"),
            encryption_enabled=encryption_enabled,
        ),
        state_dir=str(tmp_path / "state"),
        state_file=str(tmp_path / "state" / "local_state.json"),
        secrets_dir=str(tmp_path / "state" / "secrets"),
        base_dir=tmp_path,
    )
    cfg_path = tmp_path / "config.json"
    save_config(cfg, cfg_path, validate=False)
    return cfg, cfg_path


def _write_verified_audit_report(cfg: DeadmanConfig, *, passed: bool = True, hits: int = 0) -> Path:
    out_dir = cfg.resolve_path(cfg.archive.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = AuditReport(
        passed=passed,
        total_hits=hits,
        scanned_files=12,
        archive_sha256="a" * 64,
        created_at_utc="2026-05-01T00:00:00Z",
    )
    path = out_dir / cfg.archive.audit_report_name
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# 1. Heartbeat Push Staleness Fix Tests
# ---------------------------------------------------------------------------


def test_heartbeat_staleness_fix_pushes_throttled_activity_after_idle(tmp_path: Path) -> None:
    """Activity during a throttle window MUST be pushed once throttle expires, even when idle."""
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0)
    cfg, cfg_path = _make_config(tmp_path, heartbeat_min_interval_minutes=120)
    state_store = StateStore(cfg.resolve_path(cfg.state_file))
    state_store.save(
        LocalRuntimeState(
            last_alive_utc=format_utc_datetime(t0),
            last_alive_source="fake_os_idle",
            last_cloud_push_utc=format_utc_datetime(t0),
        )
    )
    cloud_hb = HeartbeatState(
        armed=False,
        paused=False,
        last_alive_utc=format_utc_datetime(t0),
        last_alive_source="fake_os_idle",
    )
    gh = FakeGitHubSync(cloud_hb=cloud_hb, clock=clock)
    activity = FakeActivityProvider(last_alive=t0)
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        state_store=state_store,
        secret_store=MemorySecretStore(),
        activity_provider=activity,
        github_sync=gh,
        notifier=NotificationHub(),
        popup_provider=FakePopupProvider(),
        clock=clock,
    )

    # T = 10:30: User was active at 10:30, but throttle window (120m from 10:00) has NOT elapsed.
    t_active = clock.advance(minutes=30)
    activity.last_alive = t_active
    r1 = controller.tick()
    assert r1.stage == "active"
    assert r1.pushed_to_cloud is False
    assert len(gh.pushed_heartbeats) == 0
    assert state_store.load().last_alive_utc == format_utc_datetime(t_active)

    # T = 11:00: User is now idle (last_alive STILL 10:30), still within throttle window.
    clock.advance(minutes=30)
    r2 = controller.tick()
    assert r2.pushed_to_cloud is False
    assert len(gh.pushed_heartbeats) == 0

    # T = 12:05: Throttle window (120m) HAS elapsed! User is STILL idle (local did NOT advance
    # on this tick!), yet effective_last_alive (10:30) > cloud_last_alive (10:00) -> MUST push!
    clock.advance(minutes=65)
    r3 = controller.tick()
    assert r3.stage == "active"
    assert r3.pushed_to_cloud is True
    assert len(gh.pushed_heartbeats) == 1
    assert gh.pushed_heartbeats[0].last_alive_utc == format_utc_datetime(t_active)

    # T = 14:10: Throttle elapsed again, user still idle, cloud == 10:30 -> NO redundant push.
    clock.advance(minutes=125)
    r4 = controller.tick()
    assert r4.pushed_to_cloud is False
    assert len(gh.pushed_heartbeats) == 1


# ---------------------------------------------------------------------------
# 2. Pause Split-Brain Arbitration (Last-Write-Wins) Tests
# ---------------------------------------------------------------------------


def test_pause_arbitration_mobile_resume_overrides_older_local_pause(tmp_path: Path) -> None:
    """Newer mobile resume (paused=False) overrides older local paused=True and persists locally."""
    t_local_pause = datetime(2026, 5, 1, 10, 0, 0, tzinfo=timezone.utc)
    t_mobile_resume = datetime(2026, 5, 1, 11, 0, 0, tzinfo=timezone.utc)
    t_now = datetime(2026, 5, 1, 11, 10, 0, tzinfo=timezone.utc)
    clock = FakeClock(t_now)

    cfg, cfg_path = _make_config(
        tmp_path,
        paused=True,
        paused_updated_at_utc=format_utc_datetime(t_local_pause),
    )
    cloud_hb = HeartbeatState(
        paused=False,
        paused_updated_at_utc=format_utc_datetime(t_mobile_resume),
        last_alive_utc=format_utc_datetime(t_mobile_resume),
        last_alive_source="github_mobile_resume",
    )
    gh = FakeGitHubSync(cloud_hb=cloud_hb, clock=clock)
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=t_local_pause),
        github_sync=gh,
        notifier=NotificationHub(),
        popup_provider=FakePopupProvider(),
        clock=clock,
    )

    res = controller.tick()
    assert res.stage == "active"
    assert res.paused is False
    assert cfg.paused is False
    assert cfg.paused_updated_at_utc == format_utc_datetime(t_mobile_resume)
    assert res.last_alive_utc == format_utc_datetime(t_mobile_resume)
    assert res.last_alive_source == "github_mobile_resume"

    # Verify persisted to config.json cleanly without overwriting mobile's resume!
    reloaded_cfg = load_config(cfg_path, validate=False)
    assert reloaded_cfg.paused is False
    assert reloaded_cfg.paused_updated_at_utc == format_utc_datetime(t_mobile_resume)
    assert gh.cloud_hb is not None and gh.cloud_hb.paused is False


def test_pause_arbitration_mobile_pause_overrides_older_local_active(tmp_path: Path) -> None:
    """Newer mobile pause (paused=True) overrides older local paused=False and short-circuits."""
    t_local = datetime(2026, 5, 1, 10, 0, 0, tzinfo=timezone.utc)
    t_mobile_pause = datetime(2026, 5, 1, 11, 30, 0, tzinfo=timezone.utc)
    t_now = datetime(2026, 5, 1, 11, 45, 0, tzinfo=timezone.utc)
    clock = FakeClock(t_now)

    cfg, cfg_path = _make_config(
        tmp_path,
        paused=False,
        paused_updated_at_utc=format_utc_datetime(t_local),
    )
    cloud_hb = HeartbeatState(
        paused=True,
        paused_updated_at_utc=format_utc_datetime(t_mobile_pause),
        last_alive_utc=format_utc_datetime(t_local),
    )
    gh = FakeGitHubSync(cloud_hb=cloud_hb, clock=clock)
    activity = FakeActivityProvider(last_alive=t_now)
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=activity,
        github_sync=gh,
        notifier=NotificationHub(),
        popup_provider=FakePopupProvider(),
        clock=clock,
    )

    res = controller.tick()
    assert res.stage == "paused"
    assert res.paused is True
    assert cfg.paused is True
    assert activity.probe_calls == 0  # Short-circuited in Stage 0!
    assert load_config(cfg_path, validate=False).paused is True


def test_pause_arbitration_newer_local_pause_pushes_to_older_cloud(tmp_path: Path) -> None:
    """Newer local paused=True wins over older cloud paused=False and syncs pause to cloud."""
    t_cloud = datetime(2026, 5, 1, 9, 0, 0, tzinfo=timezone.utc)
    t_local_pause = datetime(2026, 5, 1, 12, 0, 0, tzinfo=timezone.utc)
    t_now = datetime(2026, 5, 1, 12, 5, 0, tzinfo=timezone.utc)
    clock = FakeClock(t_now)

    cfg, cfg_path = _make_config(
        tmp_path,
        paused=True,
        paused_updated_at_utc=format_utc_datetime(t_local_pause),
    )
    cloud_hb = HeartbeatState(
        paused=False,
        paused_updated_at_utc=format_utc_datetime(t_cloud),
        last_alive_utc=format_utc_datetime(t_cloud),
    )
    gh = FakeGitHubSync(cloud_hb=cloud_hb, clock=clock)
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=t_cloud),
        github_sync=gh,
        notifier=NotificationHub(),
        popup_provider=FakePopupProvider(),
        clock=clock,
    )

    res = controller.tick()
    assert res.stage == "paused"
    assert res.paused is True
    assert res.pushed_to_cloud is True
    assert gh.cloud_hb is not None and gh.cloud_hb.paused is True
    assert gh.cloud_hb.paused_updated_at_utc == format_utc_datetime(t_local_pause)


def test_pause_arbitration_newer_local_resume_overrides_older_cloud_pause(tmp_path: Path) -> None:
    """Newer local resume (paused=False) wins over older cloud paused=True and updates cloud."""
    t_cloud_pause = datetime(2026, 5, 1, 9, 0, 0, tzinfo=timezone.utc)
    t_local_resume = datetime(2026, 5, 1, 12, 0, 0, tzinfo=timezone.utc)
    t_now = datetime(2026, 5, 1, 12, 10, 0, tzinfo=timezone.utc)
    clock = FakeClock(t_now)

    cfg, cfg_path = _make_config(
        tmp_path,
        paused=False,
        paused_updated_at_utc=format_utc_datetime(t_local_resume),
    )
    cloud_hb = HeartbeatState(
        paused=True,
        paused_updated_at_utc=format_utc_datetime(t_cloud_pause),
        last_alive_utc=format_utc_datetime(t_cloud_pause),
    )
    gh = FakeGitHubSync(cloud_hb=cloud_hb, clock=clock)
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=t_local_resume),
        github_sync=gh,
        notifier=NotificationHub(),
        popup_provider=FakePopupProvider(),
        clock=clock,
    )

    res = controller.tick()
    assert res.stage == "active"
    assert res.paused is False
    assert res.pushed_to_cloud is True
    assert gh.cloud_hb is not None and gh.cloud_hb.paused is False


# ---------------------------------------------------------------------------
# 3. Full 4-Stage State Machine Flow Tests
# ---------------------------------------------------------------------------


def test_4_stage_warning_dedup_and_popup_cancel_snooze_dryrun(tmp_path: Path) -> None:
    """Verify active -> 48h warning dedup -> 72h popup cancel, snooze, and dry-run paths."""
    t0 = datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0)
    cfg, cfg_path = _make_config(tmp_path, armed=True, warning_hours=48.0, trigger_hours=72.0)
    channel = RecordingChannel("owner_webhook")
    hub = NotificationHub(channels=[channel])
    popup = FakePopupProvider(outcome="cancel")
    gh = FakeGitHubSync(
        cloud_hb=HeartbeatState(armed=True, last_alive_utc=format_utc_datetime(t0)),
        clock=clock,
    )
    activity = FakeActivityProvider(last_alive=t0)
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=activity,
        github_sync=gh,
        notifier=hub,
        popup_provider=popup,
        clock=clock,
    )

    # Stage 1: 47h idle -> still active, no warning.
    clock.advance(hours=47)
    r_active = controller.tick()
    assert r_active.stage == "active"
    assert len(channel.received) == 0

    # Stage 2: 49h idle -> warning fired ONCE.
    clock.advance(hours=2)
    r_warn1 = controller.tick()
    assert r_warn1.stage == "warning"
    assert r_warn1.action == "warning_sent"
    assert [e.kind for e in channel.received] == ["warning"]

    # Still Stage 2 at 60h idle (same cycle) -> deduplicated!
    clock.advance(hours=11)
    r_warn2 = controller.tick()
    assert r_warn2.stage == "warning"
    assert r_warn2.action == "warning_deduplicated"
    assert len(channel.received) == 1

    # Stage 3: 73h idle -> trigger_pending emitted + popup "cancel" calls keepalive & pushes!
    clock.advance(hours=13)
    r_cancel = controller.tick()
    assert r_cancel.stage == "confirm"
    assert r_cancel.action == "popup_cancelled"
    assert r_cancel.popup_outcome == "cancel"
    assert r_cancel.last_alive_source == "popup_cancel"
    assert r_cancel.pushed_to_cloud is True
    assert [e.kind for e in channel.received] == ["warning", "trigger_pending"]
    assert len(gh.make_public_calls) == 0

    # Next idle cycle: advance 73h -> popup returns "snooze" -> snoozed for 24h & pushed!
    popup.outcome = "snooze"
    clock.advance(hours=73)
    r_snooze = controller.tick()
    assert r_snooze.stage == "confirm"
    assert r_snooze.action == "popup_snoozed"
    assert r_snooze.snoozed is True
    assert r_snooze.snooze_until_utc is not None
    assert gh.cloud_hb is not None and gh.cloud_hb.snooze_until_utc == r_snooze.snooze_until_utc

    # 12h later (inside 24h snooze) -> Stage 0 snoozed short-circuit!
    clock.advance(hours=12)
    r_stage0 = controller.tick()
    assert r_stage0.stage == "snoozed"
    assert r_stage0.snoozed is True
    assert len(gh.make_public_calls) == 0

    # 13h later (snooze expired) -> dry_run=True rehearsal NEVER flips repo public!
    popup.outcome = "dry_run"
    clock.advance(hours=13)
    r_dry = controller.tick(dry_run=True)
    assert r_dry.stage == "confirm"
    assert r_dry.action == "dry_run_complete"
    assert r_dry.dry_run is True
    assert popup.calls[-1]["dry_run"] is True
    assert len(gh.make_public_calls) == 0


def test_stage3_timeout_blocked_in_demo_mode_or_unverified_audit(tmp_path: Path) -> None:
    """Timeout MUST fail closed when demo_mode=True or audit report is missing/failed."""
    t0 = datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0 + timedelta(hours=75))
    cfg, cfg_path = _make_config(tmp_path, armed=True, demo_mode=True)
    gh = FakeGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True, last_alive_utc=format_utc_datetime(t0), last_backup_audit_passed=True
        ),
        clock=clock,
    )
    popup = FakePopupProvider(outcome="timeout")
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=t0),
        github_sync=gh,
        notifier=NotificationHub(),
        popup_provider=popup,
        clock=clock,
    )

    # 1. demo_mode=True forces dry_run=True and refuses timeout release.
    r_demo = controller.tick()
    assert r_demo.action == "blocked_dry_run_or_disarmed"
    assert r_demo.released is False
    assert popup.calls[-1]["dry_run"] is True
    assert len(gh.make_public_calls) == 0

    # 2. demo_mode=False, armed=True, but audit report has total_hits > 0 -> vetoed!
    cfg.profile.demo_mode = False
    state_store = controller.state_store
    st = state_store.load()
    st.last_backup_audit_passed = True
    state_store.save(st)
    _write_verified_audit_report(cfg, passed=True, hits=2)

    r_hits = controller.tick()
    assert r_hits.ok is False
    assert r_hits.action == "vetoed_audit_not_verified"
    assert r_hits.released is False
    assert len(gh.make_public_calls) == 0


def test_stage3_timeout_race_veto_when_mobile_keepalive_arrives_during_popup(
    tmp_path: Path,
) -> None:
    """If mobile keepalive arrives DURING the 5-min popup, pre-fire re-fetch MUST veto release."""
    t0 = datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc)
    t_trigger = t0 + timedelta(hours=72, minutes=10)
    clock = FakeClock(t_trigger)
    cfg, cfg_path = _make_config(tmp_path, armed=True, demo_mode=False)
    _write_verified_audit_report(cfg, passed=True, hits=0)

    state_store = StateStore(cfg.resolve_path(cfg.state_file))
    state_store.save(
        LocalRuntimeState(
            last_alive_utc=format_utc_datetime(t0),
            last_alive_source="fake_os_idle",
            last_backup_audit_passed=True,
        )
    )
    gh = FakeGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True,
            paused=False,
            last_alive_utc=format_utc_datetime(t0),
            last_backup_audit_passed=True,
        ),
        clock=clock,
    )

    def _simulate_mobile_keepalive_mid_popup(_dry_run: bool) -> None:
        # Advance 3 minutes while popup is open; mobile user presses Keepalive!
        t_mobile = clock.advance(minutes=3)
        assert gh.cloud_hb is not None
        gh.cloud_hb.last_alive_utc = format_utc_datetime(t_mobile)
        gh.cloud_hb.last_alive_source = "github_mobile"
        clock.advance(minutes=2)

    popup = FakePopupProvider(outcome="timeout", on_show=_simulate_mobile_keepalive_mid_popup)
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        state_store=state_store,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=t0),
        github_sync=gh,
        notifier=NotificationHub(),
        popup_provider=popup,
        clock=clock,
    )

    res = controller.tick()
    assert res.ok is True
    assert res.action == "vetoed_cloud_keepalive"
    assert res.released is False
    assert len(gh.make_public_calls) == 0
    assert gh.fetch_calls >= 2  # Initial fetch + pre-fire re-fetch!
    assert state_store.load().last_alive_source == "github_mobile"
    assert state_store.load().trigger_locked is False


def test_stage3_timeout_public_release_locks_state_and_notifies_contacts(tmp_path: Path) -> None:
    """Full happy-path release: flips public, locks trigger_locked=True, notifies contacts."""
    t0 = datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc)
    t_trigger = t0 + timedelta(hours=73)
    clock = FakeClock(t_trigger)
    cfg, cfg_path = _make_config(tmp_path, armed=True, demo_mode=False)
    _write_verified_audit_report(cfg, passed=True, hits=0)

    state_store = StateStore(cfg.resolve_path(cfg.state_file))
    state_store.save(
        LocalRuntimeState(
            last_alive_utc=format_utc_datetime(t0),
            last_alive_source="fake_os_idle",
            last_backup_audit_passed=True,
            last_backup_sha256="b" * 64,
        )
    )
    gh = FakeGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True,
            paused=False,
            last_alive_utc=format_utc_datetime(t0),
            last_backup_audit_passed=True,
        ),
        clock=clock,
    )
    owner_ch = RecordingChannel("owner")
    trusted_ch = RecordingChannel("trusted_contact")
    hub = NotificationHub(channels=[owner_ch], post_release_channels=[trusted_ch])
    popup = FakePopupProvider(outcome="timeout")

    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        state_store=state_store,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=t0),
        github_sync=gh,
        notifier=hub,
        popup_provider=popup,
        clock=clock,
    )

    res = controller.tick()
    assert res.ok is True
    assert res.action == "triggered_public"
    assert res.released is True
    assert res.trigger_locked is True
    assert res.triggered_public_utc is not None
    assert len(gh.make_public_calls) == 1
    assert gh.cloud_hb is not None and gh.cloud_hb.trigger_locked is True
    assert gh.cloud_hb.triggered_public_utc == res.triggered_public_utc
    assert [e.kind for e in trusted_ch.received] == ["triggered_public"]
    assert "trigger_pending" in [e.kind for e in owner_ch.received]
    assert "triggered_public" in [e.kind for e in owner_ch.received]

    # Verify post-trigger read-only lock blocks tick / keepalive / heartbeat / set_armed(True)!
    persisted = state_store.load()
    assert persisted.trigger_locked is True
    assert persisted.triggered_public_utc == res.triggered_public_utc

    push_count_before = len(gh.pushed_heartbeats)
    r_locked_tick = controller.tick()
    assert r_locked_tick.stage == "trigger_locked"
    assert r_locked_tick.trigger_locked is True
    assert len(gh.pushed_heartbeats) == push_count_before

    r_ka = controller.record_keepalive(source="manual")
    assert r_ka.ok is False
    assert r_ka.trigger_locked is True
    assert controller.heartbeat().ok is False

    r_arm = controller.set_armed(True)
    assert r_arm.ok is False
    assert r_arm.trigger_locked is True
    assert controller.set_armed(True, force_local_only=True).ok is False

    # Wrong unlock phrase MUST fail closed.
    assert controller.unlock_post_trigger("").ok is False
    assert controller.unlock_post_trigger("bad-phrase").ok is False
    assert state_store.load().trigger_locked is True

    # Explicit recovery confirmation unlocks, disarms, resets timer, and syncs to cloud!
    clock.advance(hours=1)
    r_unlock = controller.unlock_post_trigger(UNLOCK_CONFIRM_PHRASE)
    assert r_unlock.ok is True
    assert r_unlock.trigger_locked is False
    assert r_unlock.armed is False
    assert cfg.armed is False
    assert state_store.load().trigger_locked is False
    assert state_store.load().triggered_public_utc is None
    assert gh.cloud_hb.trigger_locked is False

    # Now re-arming and keepalive work normally again.
    r_rearm = controller.set_armed(True)
    assert r_rearm.ok is True
    assert cfg.armed is True
    assert controller.record_keepalive(source="manual").ok is True


def test_post_trigger_lock_adopted_from_cloud(tmp_path: Path) -> None:
    """If cloud watchdog triggered release while PC was off, local controller adopts lock."""
    t0 = datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0 + timedelta(hours=80))
    cfg, cfg_path = _make_config(tmp_path, armed=True)
    gh = FakeGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True,
            last_alive_utc=format_utc_datetime(t0),
            triggered_public_utc="2026-05-04T02:00:00Z",
            trigger_locked=True,
        ),
        clock=clock,
    )
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=clock.current),
        github_sync=gh,
        notifier=NotificationHub(),
        popup_provider=FakePopupProvider(),
        clock=clock,
    )

    res = controller.tick()
    assert res.stage == "trigger_locked"
    assert res.action == "locked_from_cloud"
    assert res.trigger_locked is True
    assert controller.state_store.load().trigger_locked is True
    assert controller.set_armed(True).ok is False


# ---------------------------------------------------------------------------
# 4. PAT Expiration Alerting & Rotation Reset Tests
# ---------------------------------------------------------------------------


def test_pat_expiry_alert_dedup_escalation_and_rotation_reset(tmp_path: Path) -> None:
    """PAT expiry alerts fire once per worse stage and reset cleanly when token is rotated."""
    t0 = datetime(2026, 5, 1, 12, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0)
    cfg, cfg_path = _make_config(tmp_path)
    ch = RecordingChannel("alerts")
    hub = NotificationHub(channels=[ch])

    exp_old = datetime(2026, 5, 25, 0, 0, 0, tzinfo=timezone.utc)
    gh = FakeGitHubSync(
        cloud_hb=HeartbeatState(last_alive_utc=format_utc_datetime(t0)),
        pat_expiry=PatExpiryInfo(expires_at_utc=exp_old, days_remaining=24.0, stage="30d"),
        clock=clock,
    )
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=t0),
        github_sync=gh,
        notifier=hub,
        popup_provider=FakePopupProvider(),
        clock=clock,
    )

    # First observation of "30d" -> fires alert.
    r1 = controller.tick()
    assert r1.pat_stage == "30d"
    assert r1.pat_alert_sent is True
    assert len(ch.received) == 1
    assert ch.received[0].kind == "pat_expiry"
    assert ch.received[0].severity == "warning"
    assert controller.state_store.load().pat_alert_stage == "30d"
    assert controller.state_store.load().pat_expires_at_utc == format_utc_datetime(exp_old)

    # Repeated "30d" -> deduplicated!
    r2 = controller.tick()
    assert r2.pat_alert_sent is False
    assert len(ch.received) == 1

    # Escalate to "7d" -> fires second alert.
    gh.last_pat_expiry = PatExpiryInfo(expires_at_utc=exp_old, days_remaining=5.0, stage="7d")
    r3 = controller.tick()
    assert r3.pat_stage == "7d"
    assert r3.pat_alert_sent is True
    assert len(ch.received) == 2

    # Escalate to "expired" -> fires critical alert.
    gh.last_pat_expiry = PatExpiryInfo(expires_at_utc=exp_old, days_remaining=0.0, stage="expired")
    r4 = controller.tick()
    assert r4.pat_stage == "expired"
    assert r4.pat_alert_sent is True
    assert len(ch.received) == 3
    assert ch.received[-1].severity == "critical"

    # Rotate PAT to fresh 90-day token -> resets stage to "ok" automatically with NO alert!
    exp_new = datetime(2026, 8, 25, 0, 0, 0, tzinfo=timezone.utc)
    gh.last_pat_expiry = PatExpiryInfo(expires_at_utc=exp_new, days_remaining=90.0, stage="ok")
    r5 = controller.tick()
    assert r5.pat_stage == "ok"
    assert r5.pat_alert_sent is False
    assert len(ch.received) == 3
    assert controller.state_store.load().pat_alert_stage == "ok"
    assert controller.state_store.load().pat_expires_at_utc == format_utc_datetime(exp_new)

    # Later, the rotated token enters "30d" -> alerts again!
    gh.last_pat_expiry = PatExpiryInfo(expires_at_utc=exp_new, days_remaining=20.0, stage="30d")
    r6 = controller.tick()
    assert r6.pat_stage == "30d"
    assert r6.pat_alert_sent is True
    assert len(ch.received) == 4


# ---------------------------------------------------------------------------
# 5. Backup Sync Orchestration (Fail-Closed + AEAD Encryption + Registry) Tests
# ---------------------------------------------------------------------------


def test_backup_sync_fail_closed_deletes_artifacts_on_audit_failure(tmp_path: Path) -> None:
    """When audit fails or total_hits > 0, delete built artifacts, alert, and NEVER upload."""
    clock = FakeClock(datetime(2026, 5, 1, 4, 0, 0, tzinfo=timezone.utc))
    cfg, cfg_path = _make_config(tmp_path, encryption_enabled=False)
    gh = FakeGitHubSync(clock=clock)
    ch = RecordingChannel("alerts")
    adapter = FakeArchiveAdapter(audit_passed=False, audit_hits=3, split_parts=2)

    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=clock.current),
        github_sync=gh,
        notifier=NotificationHub(channels=[ch]),
        popup_provider=FakePopupProvider(),
        adapter=adapter,
        clock=clock,
    )

    res = controller.run_backup_sync(force=True)
    assert res.ok is False
    assert res.stage == "audit"
    assert res.uploaded is False
    assert len(res.artifacts_deleted) == 2
    assert len(gh.release_calls) == 0
    assert [e.kind for e in ch.received] == ["backup_failed"]

    # Confirm zero built archive artifacts remain on disk!
    out_dir = cfg.resolve_path(cfg.archive.output_dir)
    assert not list(out_dir.glob("*.part*"))
    assert not list(out_dir.glob("*.zip"))
    assert controller.state_store.load().last_backup_audit_passed is False
    assert controller.state_store.load().last_backup_sync_utc is None


def test_backup_sync_fail_closed_on_verify_restore_failure(tmp_path: Path) -> None:
    """If optional adapter.verify_restore() fails, delete artifacts and never upload."""
    clock = FakeClock(datetime(2026, 5, 1, 4, 0, 0, tzinfo=timezone.utc))
    cfg, cfg_path = _make_config(tmp_path, encryption_enabled=False)
    gh = FakeGitHubSync(clock=clock)
    ch = RecordingChannel("alerts")
    adapter = FakeArchiveAdapter(
        audit_passed=True,
        audit_hits=0,
        verify_result=VerifyResult(passed=False, detail="sandbox import failed"),
    )
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=clock.current),
        github_sync=gh,
        notifier=NotificationHub(channels=[ch]),
        popup_provider=FakePopupProvider(),
        adapter=adapter,
        clock=clock,
    )

    res = controller.run_backup_sync(force=True)
    assert res.ok is False
    assert res.stage == "verify_restore"
    assert len(res.artifacts_deleted) == 1
    assert len(gh.release_calls) == 0
    assert [e.kind for e in ch.received] == ["backup_failed"]


def test_backup_sync_optional_aead_encryption_and_missing_passphrase_fail_closed(
    tmp_path: Path,
) -> None:
    """Encryption fails closed without passphrase; with passphrase deletes plaintext & uploads."""
    clock = FakeClock(datetime(2026, 5, 1, 4, 0, 0, tzinfo=timezone.utc))
    cfg, cfg_path = _make_config(tmp_path, encryption_enabled=True)
    gh = FakeGitHubSync(clock=clock)
    ch = RecordingChannel("alerts")
    raw_payload = b"PK\x03\x04clean-continuity-payload-for-aead-encryption-test"
    adapter = FakeArchiveAdapter(
        audit_passed=True,
        audit_hits=0,
        verify_result=VerifyResult(passed=True, detail="ok"),
        payload_bytes=raw_payload,
    )
    secrets = MemorySecretStore()  # Missing passphrase initially!
    fast_cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=1024, scrypt_r=8, scrypt_p=1)

    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=secrets,
        activity_provider=FakeActivityProvider(last_alive=clock.current),
        github_sync=gh,
        notifier=NotificationHub(channels=[ch]),
        popup_provider=FakePopupProvider(),
        adapter=adapter,
        cipher=fast_cipher,
        clock=clock,
    )

    # 1. Missing passphrase -> fails closed, never builds or uploads!
    r_missing = controller.run_backup_sync(force=True)
    assert r_missing.ok is False
    assert r_missing.stage == "encrypt"
    assert len(gh.release_calls) == 0
    assert [e.kind for e in ch.received] == ["backup_failed"]

    # 2. Store passphrase -> encrypts to .enc, deletes plaintext BEFORE upload, copies decryptor!
    passphrase = "Correct-Horse-Battery-Staple-2026!"
    secrets.set(cfg.archive.encryption_passphrase_key, passphrase)

    r_ok = controller.run_backup_sync(force=True)
    assert r_ok.ok is True
    assert r_ok.encrypted is True
    assert r_ok.uploaded is True
    assert len(gh.release_calls) == 1

    upload = gh.release_calls[0]
    expected_enc_name = f"{cfg.archive.archive_name}.enc"
    assert expected_enc_name in upload["artifact_names"]
    assert STANDALONE_DECRYPT_FILENAME in upload["artifact_names"]
    assert cfg.archive.archive_name not in upload["artifact_names"]
    # Plaintext archive MUST already be deleted from disk BEFORE upload started!
    assert cfg.archive.archive_name not in upload["disk_siblings_at_upload"]

    out_dir = cfg.resolve_path(cfg.archive.output_dir)
    enc_file = out_dir / expected_enc_name
    decrypt_copy = out_dir / STANDALONE_DECRYPT_FILENAME
    checksums_file = out_dir / cfg.archive.checksums_name
    restore_guide = out_dir / cfg.archive.restore_guide_name

    assert enc_file.is_file()
    assert decrypt_copy.is_file()
    assert not (out_dir / cfg.archive.archive_name).exists()
    assert is_encrypted_envelope(enc_file)
    assert expected_enc_name in upload["checksums_text"]
    assert STANDALONE_DECRYPT_FILENAME in upload["checksums_text"]
    assert f"  {cfg.archive.archive_name}\n" not in upload["checksums_text"]
    assert STANDALONE_DECRYPT_FILENAME in restore_guide.read_text(encoding="utf-8")
    assert checksums_file.is_file()

    # Verify encrypted artifact actually decrypts back to exact original plaintext bytes!
    decrypted_out = tmp_path / "decrypted.zip"
    fast_cipher.decrypt_file(enc_file, decrypted_out, passphrase)
    assert decrypted_out.read_bytes() == raw_payload

    # Verify state & heartbeat.json updated with verified backup metadata.
    st = controller.state_store.load()
    assert st.last_backup_audit_passed is True
    assert st.last_backup_sync_utc == format_utc_datetime(clock.current)
    assert st.last_backup_sha256 is not None
    assert gh.cloud_hb is not None
    assert gh.cloud_hb.last_backup_audit_passed is True
    assert gh.cloud_hb.last_backup_sha256 == st.last_backup_sha256

    # 3. Schedule check: calling force=False 1 day later skips cleanly (interval=7 days).
    clock.advance(days=1)
    r_skip = controller.run_backup_sync(force=False)
    assert r_skip.ok is True
    assert r_skip.skipped is True
    assert r_skip.reason == "not_due"
    assert len(gh.release_calls) == 1

    # 4. Calling force=False 7 days later runs again!
    clock.advance(days=7)
    r_due = controller.run_backup_sync(force=False)
    assert r_due.ok is True
    assert r_due.skipped is False
    assert len(gh.release_calls) == 2


def test_adapter_registry_resolves_custom_adapter_dynamically(tmp_path: Path) -> None:
    """DeadmanController resolves any registered ArchiveAdapter without hardcoding adapters."""
    custom_id = "test_plugin_registry_adapter"
    fake = FakeArchiveAdapter(adapter_id=custom_id)
    register_adapter(custom_id, lambda _cfg: fake)
    try:
        assert custom_id in list_registered_adapters()
        resolved = resolve_adapter(custom_id)
        assert resolved is fake

        clock = FakeClock(datetime(2026, 5, 1, 4, 0, 0, tzinfo=timezone.utc))
        cfg, cfg_path = _make_config(tmp_path, repo="", adapter=custom_id)
        controller = DeadmanController(
            cfg,
            config_path=cfg_path,
            secret_store=MemorySecretStore(),
            activity_provider=FakeActivityProvider(last_alive=clock.current),
            notifier=NotificationHub(),
            popup_provider=FakePopupProvider(),
            clock=clock,
        )
        res = controller.run_backup_sync(force=True)
        assert res.ok is True
        assert res.adapter_id == custom_id
        assert res.uploaded is False
        assert fake.build_calls == 1
        assert fake.audit_calls == 1
    finally:
        unregister_adapter(custom_id)

    with pytest.raises(AdapterNotFoundError):
        resolve_adapter(custom_id)


# ---------------------------------------------------------------------------
# 6. Control Methods, Status Snapshot & Headless Daemon Tests
# ---------------------------------------------------------------------------


def test_control_methods_and_get_status(tmp_path: Path) -> None:
    """Verify set_armed (with/without force_local_only), set_paused, and get_status."""
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0)
    cfg, cfg_path = _make_config(tmp_path, repo="")  # Offline / no repo configured
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=t0),
        notifier=NotificationHub(),
        popup_provider=FakePopupProvider(),
        clock=clock,
    )

    # Without GitHub repo, set_armed(True) requires force_local_only=True.
    assert controller.set_armed(True).ok is False
    assert cfg.armed is False
    assert controller.set_armed(True, force_local_only=True).ok is True
    assert cfg.armed is True

    # Pause -> status reports paused; resume -> refreshes last_alive_utc & stage=active.
    r_pause = controller.set_paused(True)
    assert r_pause.ok is True
    st_paused = controller.get_status()
    assert st_paused["stage"] == "paused"
    assert st_paused["paused"] is True

    clock.advance(hours=100)
    r_resume = controller.set_paused(False)
    assert r_resume.ok is True
    st_active = controller.get_status()
    assert st_active["stage"] == "active"
    assert st_active["idle_hours"] == 0.0

    # Disarm always succeeds.
    assert controller.set_armed(False).ok is True
    assert cfg.armed is False


def test_run_daemon_executes_and_stops_gracefully(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Headless run_daemon() executes periodic ticks & backups and exits cleanly on stop_event."""
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock(t0)
    cfg, cfg_path = _make_config(tmp_path, repo="")
    adapter = FakeArchiveAdapter()
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=MemorySecretStore(),
        activity_provider=FakeActivityProvider(last_alive=t0),
        notifier=NotificationHub(),
        popup_provider=FakePopupProvider(),
        adapter=adapter,
        clock=clock,
    )

    stop_event = threading.Event()
    ready_event = threading.Event()
    counts_lock = threading.Lock()
    counts = {"ticks": 0, "backups": 0}

    orig_tick = controller.tick
    orig_backup = controller.run_backup_sync

    def _tracked_tick(*args: Any, **kwargs: Any) -> Any:
        try:
            return orig_tick(*args, **kwargs)
        finally:
            with counts_lock:
                counts["ticks"] += 1
                if counts["ticks"] >= 2 and counts["backups"] >= 2:
                    ready_event.set()

    def _tracked_backup(*args: Any, **kwargs: Any) -> Any:
        try:
            return orig_backup(*args, **kwargs)
        finally:
            with counts_lock:
                counts["backups"] += 1
                if counts["ticks"] >= 2 and counts["backups"] >= 2:
                    ready_event.set()

    monkeypatch.setattr(controller, "tick", _tracked_tick)
    monkeypatch.setattr(controller, "run_backup_sync", _tracked_backup)

    summary_box: Dict[str, Any] = {}

    def _runner() -> None:
        summary_box["summary"] = controller.run_daemon(
            stop_event,
            tick_interval_seconds=0.01,
            backup_check_interval_seconds=0.015,
            run_immediately=True,
            check_backup_on_start=True,
        )

    thread = threading.Thread(target=_runner, daemon=True)
    thread.start()
    try:
        assert ready_event.wait(timeout=2.0), f"Daemon did not complete ticks/backups: {counts}"
    finally:
        stop_event.set()
        thread.join(timeout=2.0)

    assert not thread.is_alive()
    summary = summary_box["summary"]
    assert summary.ticks_executed >= 2
    assert summary.backup_checks_executed >= 2
    assert summary.errors == []
    assert summary.started_at_utc is not None
    assert summary.stopped_at_utc is not None
    assert adapter.build_calls == 1  # Second backup check skipped because backup_interval_days=7!


def test_core_package_lazy_exports() -> None:
    """astrbot_deadman.core lazily exports DeadmanController and submodules cleanly."""
    import astrbot_deadman.core as core_pkg

    assert core_pkg.DeadmanController is DeadmanController
    assert core_pkg.UNLOCK_CONFIRM_PHRASE == UNLOCK_CONFIRM_PHRASE
    assert "DeadmanController" in dir(core_pkg)


@pytest.mark.parametrize(
    ("raw_reason", "expected_en_fragment", "expected_zh_fragment"),
    [
        (
            "Zero-leak audit failed (passed=False, total_hits=4).",
            "stage 'audit': Zero-leak audit failed (passed=False, total_hits=4). All unverified",
            "阶段失败：Zero-leak audit failed (passed=False, total_hits=4)。所有未通过",
        ),
        (
            "零泄漏审计未通过。",
            "stage 'audit': 零泄漏审计未通过. All unverified",
            "阶段失败：零泄漏审计未通过。所有未通过",
        ),
        (
            "Upload timed out...",
            "stage 'audit': Upload timed out. All unverified",
            "阶段失败：Upload timed out。所有未通过",
        ),
        (
            "Sandbox verification failed! 。 ",
            "stage 'audit': Sandbox verification failed. All unverified",
            "阶段失败：Sandbox verification failed。所有未通过",
        ),
        (
            "sandbox import failed",
            "stage 'audit': sandbox import failed. All unverified",
            "阶段失败：sandbox import failed。所有未通过",
        ),
        (
            "...",
            "stage 'audit': unknown error. All unverified",
            "阶段失败：未知错误。所有未通过",
        ),
        (
            "   ",
            "stage 'audit': unknown error. All unverified",
            "阶段失败：未知错误。所有未通过",
        ),
    ],
)
def test_build_backup_failed_event_no_double_punctuation(
    tmp_path: Path,
    raw_reason: str,
    expected_en_fragment: str,
    expected_zh_fragment: str,
) -> None:
    """_build_backup_failed_event normalizes trailing punctuation in both zh and en."""
    forbidden_pairs = ("..", ".。", "。。", "。.", "!.", "!。", "！。", "?.", "?。", "？。")

    for lang, expected_fragment in (("en", expected_en_fragment), ("zh", expected_zh_fragment)):
        cfg, cfg_path = _make_config(tmp_path / lang, encryption_enabled=False)
        cfg.profile.language = lang
        controller = DeadmanController(
            cfg,
            config_path=cfg_path,
            secret_store=MemorySecretStore(),
            activity_provider=FakeActivityProvider(
                last_alive=datetime(2026, 5, 1, 4, 0, 0, tzinfo=timezone.utc)
            ),
            notifier=NotificationHub(),
            popup_provider=FakePopupProvider(),
        )
        event = controller._build_backup_failed_event("audit", raw_reason)
        assert event.kind == "backup_failed"
        assert expected_fragment in event.body
        for bad in forbidden_pairs:
            assert bad not in event.body, f"Unexpected double punctuation {bad!r} in {event.body!r}"


