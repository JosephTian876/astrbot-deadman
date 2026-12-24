"""Contract verification tests for Phase 0 models, ABC interfaces, and leak scanner."""

from __future__ import annotations

import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

import astrbot_deadman
from astrbot_deadman.core.interfaces import (
    ActivityProvider,
    ArchiveAdapter,
    ArchiveCipher,
    NotifyChannel,
    PopupProvider,
    SchedulerProvider,
    SecretStore,
)
from astrbot_deadman.core.models import (
    ActivitySignal,
    AuditGateResult,
    AuditReport,
    BuildResult,
    ChannelResult,
    CloudState,
    DiscoveredGroup,
    DiscoveredPlugin,
    DiscoverySummary,
    HeartbeatState,
    LocalRuntimeState,
    NotifyEvent,
    PatExpiryInfo,
    PopupOutcome,
    RedactionEntry,
    ReleaseSyncResult,
    RemoteRepoSnapshot,
    SyncResult,
    VerifyResult,
)


def test_package_metadata() -> None:
    assert astrbot_deadman.__version__ == "1.2.0"
    assert astrbot_deadman.APP_NAME == "astrbot-deadman"


def test_heartbeat_v1_backward_compatibility() -> None:
    v1_payload = {
        "schema_version": 1,
        "armed": True,
        "paused": False,
        "warning_hours": 48,
        "trigger_hours": 72,
        "last_alive_utc": "2026-01-10T12:00:00Z",
        "triggered_public_utc": "2026-01-14T00:00:00Z",
    }
    hb = HeartbeatState.from_dict(v1_payload)
    assert hb.schema_version == 1
    assert hb.armed is True
    assert hb.paused_updated_at_utc is None
    assert hb.popup_seconds == 300
    assert hb.cloud_grace_minutes == 15
    assert hb.last_backup_audit_passed is False
    assert hb.trigger_locked is True

    roundtrip = HeartbeatState.from_dict(hb.to_dict())
    assert roundtrip == hb


def test_heartbeat_defaults_match_timing_config() -> None:
    from astrbot_deadman.core.config import TimingConfig

    hb = HeartbeatState()
    timing = TimingConfig()
    assert hb.warning_hours == timing.warning_hours == 48.0
    assert hb.trigger_hours == timing.trigger_hours == 72.0
    assert hb.popup_seconds == timing.popup_seconds == 300
    assert hb.cloud_grace_minutes == timing.cloud_grace_minutes == 15
    assert hb.backup_interval_days == timing.backup_interval_days == 7


def test_all_models_roundtrip() -> None:
    now = datetime(2026, 5, 1, 10, 30, 0, tzinfo=timezone.utc)

    signal = ActivitySignal(
        source="astrbot_chat",
        last_alive_utc=now,
        idle_seconds=12.5,
        healthy=True,
        detail="recent turn.started",
    )
    assert ActivitySignal.from_dict(signal.to_dict()) == signal

    pat = PatExpiryInfo(
        expires_at_utc=now,
        days_remaining=6.5,
        stage="7d",
        raw_header="2026-05-01 10:30:00 UTC",
    )
    assert PatExpiryInfo.from_dict(pat.to_dict()) == pat

    cloud = CloudState(
        cloud_warning_sent_for_cycle="2026-04-28T00:00:00Z",
        pat_alert_stage="30d",
        pat_expires_at_utc="2026-05-25T00:00:00Z",
        watchdog_keepalive_utc="2026-04-20T00:00:00Z",
        last_check_utc="2026-05-01T10:00:00Z",
    )
    assert CloudState.from_dict(cloud.to_dict()) == cloud

    local = LocalRuntimeState(
        last_alive_utc="2026-05-01T10:30:00Z",
        last_alive_source="win32_input",
        last_popup_exit_code=0,
        last_backup_audit_passed=True,
    )
    assert LocalRuntimeState.from_dict(local.to_dict()) == local

    event = NotifyEvent(
        kind="warning",
        title="Warning",
        body="48h idle threshold reached",
        severity="warning",
        repo="owner/vault",
        repo_url="https://github.com/owner/vault",
        remaining_hours=24.0,
        extra={"cycle": "2026-05-01T10:30:00Z"},
    )
    assert NotifyEvent.from_dict(event.to_dict()) == event

    ch_res = ChannelResult(channel="webhook:ntfy", ok=True, detail="sent", http_status=200)
    assert ChannelResult.from_dict(ch_res.to_dict()) == ch_res

    snap = RemoteRepoSnapshot(
        reachable=True,
        is_private=True,
        has_cloud_release_secret=True,
        has_cloud_notify_secret=True,
        has_post_release_secret=False,
        github_auth_source="env",
        cloud_heartbeat=HeartbeatState(armed=True),
        cloud_state=cloud,
        pat_expiry=pat,
        workflow_state="active",
        last_workflow_run_utc="2026-05-01T09:00:00Z",
        detail="ok",
    )
    assert RemoteRepoSnapshot.from_dict(snap.to_dict()) == snap

    sync_res = SyncResult(ok=True, action="push_heartbeat", commit_sha="abc123", http_status=200)
    assert SyncResult.from_dict(sync_res.to_dict()) == sync_res

    rel_res = ReleaseSyncResult(
        ok=True,
        tag="latest-archive",
        release_id=42,
        uploaded_assets=["archive-v2.zip", "SHA256SUMS.txt"],
        deleted_old_assets=["archive-v1.zip"],
        archive_sha256="deadbeef",
        total_bytes=1024,
        http_status=201,
    )
    assert ReleaseSyncResult.from_dict(rel_res.to_dict()) == rel_res

    summary = DiscoverySummary(
        adapter_id="astrbot",
        source_dir="/opt/astrbot/data",
        detected_version="4.31.0",
        owner_count=1,
        plugins=[
            DiscoveredPlugin(
                plugin_id="astrbot_plugin_demo",
                display_name="Demo Plugin",
                has_code=True,
                has_config=True,
                has_data=True,
                data_size_bytes=4096,
                matched_rule=None,
                recommended_policy="holdback",
                effective_policy="holdback",
            )
        ],
        groups=[
            DiscoveredGroup(
                platform_id="telegram",
                group_id="1001",
                display_name="Friends",
                message_count=55,
                whitelisted=True,
            )
        ],
        estimated_size_bytes=8192,
        warnings=["1 unknown plugin held back"],
        raw_metadata={"platforms": 1},
    )
    assert DiscoverySummary.from_dict(summary.to_dict()) == summary

    build_res = BuildResult(
        adapter_id="astrbot",
        artifacts=[Path("output/archive.zip"), Path("output/SHA256SUMS.txt")],
        primary_archive=Path("output/archive.zip"),
        is_split=False,
        encrypted=False,
        checksums_path=Path("output/SHA256SUMS.txt"),
        audit_report_path=Path("output/audit_report.json"),
        restore_guide_path=Path("output/RESTORE-GUIDE.md"),
        redaction_manifest=[
            RedactionEntry(
                file_path="data/cmd_config.json",
                key_path="provider[0].key",
                reason="schema_secret",
                value_type="string",
            )
        ],
        stats={"files": 12},
    )
    assert BuildResult.from_dict(build_res.to_dict()) == build_res

    audit = AuditReport(
        passed=True,
        total_hits=0,
        gates=[AuditGateResult(gate_id="secret_regex", passed=True, hits=0, detail="clean")],
        scanned_files=12,
        scanned_sqlite_files=2,
        archive_sha256="deadbeef",
        created_at_utc="2026-05-01T10:30:00Z",
        encrypted=False,
    )
    assert AuditReport.from_dict(audit.to_dict()) == audit

    verify = VerifyResult(passed=True, detail="imported cleanly", errors=[], checks={"tables": 5})
    assert VerifyResult.from_dict(verify.to_dict()) == verify


def test_abc_interfaces_enforce_implementation() -> None:
    for abc_cls in (
        ActivityProvider,
        SecretStore,
        SchedulerProvider,
        PopupProvider,
        NotifyChannel,
        ArchiveCipher,
        ArchiveAdapter,
    ):
        with pytest.raises(TypeError):
            abc_cls()  # type: ignore[abstract]

    class DummyActivity(ActivityProvider):
        name = "dummy"

        def probe(self) -> ActivitySignal:
            return ActivitySignal(source=self.name)

    class DummyStore(SecretStore):
        name = "memory"

        def __init__(self) -> None:
            self._data: Dict[str, str] = {}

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

    class DummyScheduler(SchedulerProvider):
        name = "dummy"

        def inspect(self) -> List[Dict[str, Any]]:
            return []

        def install(self, cfg: Any) -> Tuple[bool, str]:
            return True, "ok"

        def uninstall(self, cfg: Any) -> Tuple[bool, str]:
            return True, "ok"

    class DummyPopup(PopupProvider):
        name = "dummy"

        def show_confirm(
            self,
            seconds: int,
            title: str,
            subtitle: str,
            dry_run: bool,
            lang: str = "zh",
        ) -> Tuple[PopupOutcome, str]:
            return "cancel", "cancelled"

    class DummyNotify(NotifyChannel):
        name = "dummy"
        enabled = True

        def send(self, event: NotifyEvent) -> ChannelResult:
            return ChannelResult(channel=self.name, ok=True)

    class DummyCipher(ArchiveCipher):
        scheme = "dummy-aead"

        def encrypt_file(self, src: Path, dst: Path, passphrase: str) -> Dict[str, Any]:
            return {"scheme": self.scheme}

        def decrypt_file(self, src: Path, dst: Path, passphrase: str) -> Dict[str, Any]:
            return {"scheme": self.scheme}

    class DummyAdapter(ArchiveAdapter):
        adapter_id = "dummy"

        def discover(self, cfg: Any) -> DiscoverySummary:
            return DiscoverySummary(adapter_id=self.adapter_id, source_dir=".")

        def build(
            self,
            cfg: Any,
            workdir: Path,
            output_dir: Path,
            progress_cb: Optional[Callable[..., None]] = None,
        ) -> BuildResult:
            p = output_dir / "a.zip"
            return BuildResult(
                adapter_id=self.adapter_id,
                artifacts=[p],
                primary_archive=p,
                is_split=False,
                encrypted=False,
                checksums_path=output_dir / "SHA256SUMS.txt",
                audit_report_path=output_dir / "audit.json",
                restore_guide_path=output_dir / "RESTORE-GUIDE.md",
            )

        def audit(self, result: BuildResult, cfg: Any, workdir: Path) -> AuditReport:
            return AuditReport(passed=True)

        def verify_restore(
            self, result: BuildResult, cfg: Any, workdir: Path
        ) -> Optional[VerifyResult]:
            return VerifyResult(passed=True)

    assert DummyActivity().probe().source == "dummy"
    store = DummyStore()
    store.set("pat", "value")
    assert store.exists("pat") and store.get("pat") == "value"
    assert DummyScheduler().install({}) == (True, "ok")
    assert DummyPopup().show_confirm(10, "t", "s", True)[0] == "cancel"
    assert DummyNotify().send(NotifyEvent(kind="test", title="t", body="b")).ok is True
    assert DummyCipher().scheme == "dummy-aead"
    assert DummyAdapter().discover({}).adapter_id == "dummy"


def test_personal_leak_scanner_catches_synthetic_leaks() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    script_path = repo_root / "scripts" / "check_no_personal_leaks.py"
    spec = importlib.util.spec_from_file_location("check_no_personal_leaks", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop(spec.name, None)

    synthetic_token = "gh" + "p_" + ("A1b2C3d4E5" * 3)
    synthetic_fg_pat = "github_" + "pat_" + ("Z9y8X7w6V5" * 3)
    synthetic_sk = "sk" + "-proj-" + ("q1W2e3R4t5" * 3)
    synthetic_path = "C:\\" + "Users\\" + "RealPrivatePerson\\secrets"
    placeholder_path = "C:\\" + "Users\\" + "example\\AstrBot"

    assert len(mod.scan_text(synthetic_token, "fixture.txt")) == 1
    assert len(mod.scan_text(synthetic_fg_pat, "fixture.txt")) == 1
    assert len(mod.scan_text(synthetic_sk, "fixture.txt")) == 1
    assert len(mod.scan_text(synthetic_path, "fixture.txt")) == 1
    assert len(mod.scan_text(placeholder_path, "fixture.txt")) == 0
    assert len(mod.scan_text(f"{synthetic_token}  # leak-check: ignore", "fixture.txt")) == 0
    extra_hits = mod.scan_text("custom_secret_word", "fixture.txt", extra_denylist=["secret_word"])
    assert len(extra_hits) == 1
