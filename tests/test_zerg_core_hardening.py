"""Regression tests for Wave 8B core engine, scheduler, secret store, popup & crypto hardening."""

from __future__ import annotations

import hashlib
import json
import logging
import shlex
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from astrbot_deadman.core.activity import AstrBotChatActivityProvider, _default_command_runner
from astrbot_deadman.core.config import (
    ArchiveConfig,
    DeadmanConfig,
    GitHubConfig,
    ProfileConfig,
    TimingConfig,
    WebhookTargetConfig,
    save_config,
)
from astrbot_deadman.core.controller import STANDALONE_DECRYPT_FILENAME, DeadmanController
from astrbot_deadman.core.github_sync import (
    GitHubClientSettings,
    GitHubSyncClient,
    HttpResponse,
)
from astrbot_deadman.core.interfaces import (
    ActivityProvider,
    ArchiveAdapter,
    NotifyChannel,
    PopupProvider,
)
from astrbot_deadman.core.models import (
    ActivitySignal,
    AuditGateResult,
    AuditReport,
    BuildResult,
    ChannelResult,
    DiscoverySummary,
    HeartbeatState,
    NotifyEvent,
    PopupOutcome,
    ReleaseSyncResult,
    SyncResult,
    VerifyResult,
    parse_utc_datetime,
)
from astrbot_deadman.core.notifier import (
    DesktopNotifyChannel,
    NotificationHub,
)
from astrbot_deadman.core.popup import (
    TEMPLATES_DIR,
    GraceWaitPopupProvider,
    LinuxPopupProvider,
    WindowsWpfPopupProvider,
    create_popup_provider,
)
from astrbot_deadman.core.scheduler import (
    CronSchedulerProvider,
    LinuxSystemdSchedulerProvider,
    MacOSLaunchdSchedulerProvider,
    WindowsTaskSchedulerProvider,
)
from astrbot_deadman.core.secret_store import (
    EncryptedFileSecretStore,
    MacOSKeychainSecretStore,
    SecretStoreError,
)
from astrbot_deadman.crypto import standalone_decrypt

# ---------------------------------------------------------------------------
# 1. core/models.py — Python 3.10 fractional seconds normalization (Pkg #650 P2-3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2026-05-01T10:30:00.5Z", datetime(2026, 5, 1, 10, 30, 0, 500000, tzinfo=timezone.utc)),
        ("2026-05-01T10:30:00.12Z", datetime(2026, 5, 1, 10, 30, 0, 120000, tzinfo=timezone.utc)),
        ("2026-05-01T10:30:00.1234Z", datetime(2026, 5, 1, 10, 30, 0, 123400, tzinfo=timezone.utc)),
        (
            "2026-05-01T18:30:00.12345+08:00",
            datetime(2026, 5, 1, 10, 30, 0, 123450, tzinfo=timezone.utc),
        ),
        (
            "2026-05-01T10:30:00.1234567Z",
            datetime(2026, 5, 1, 10, 30, 0, 123456, tzinfo=timezone.utc),
        ),
        (
            "2026-05-01 10:30:00.123456789",
            datetime(2026, 5, 1, 10, 30, 0, 123456, tzinfo=timezone.utc),
        ),
    ],
)
def test_parse_utc_datetime_normalizes_non_3_6_digit_fractions(
    raw: str, expected: datetime
) -> None:
    assert parse_utc_datetime(raw) == expected


# ---------------------------------------------------------------------------
# Helpers for Controller / GitHubSync Tests
# ---------------------------------------------------------------------------


class _FakeClock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current

    def advance(self, **kwargs: Any) -> datetime:
        self.current = self.current + timedelta(**kwargs)
        return self.current


class _StaticActivity(ActivityProvider):
    def __init__(self, alive: datetime) -> None:
        self.alive = alive

    @property
    def name(self) -> str:
        return "static_activity"

    def probe(self) -> ActivitySignal:
        return ActivitySignal(source=self.name, last_alive_utc=self.alive, healthy=True)


class _MemSecrets:
    def __init__(self, initial: Optional[Dict[str, str]] = None) -> None:
        self.data: Dict[str, str] = dict(initial or {})

    def get(self, key: str) -> Optional[str]:
        return self.data.get(key)

    def set(self, key: str, value: str) -> None:
        self.data[key] = value

    def delete(self, key: str) -> None:
        self.data.pop(key, None)

    def exists(self, key: str) -> bool:
        return bool(self.data.get(key))

    def available(self) -> bool:
        return True

    @property
    def name(self) -> str:
        return "mem"


def _make_cfg(
    tmp_path: Path,
    *,
    encryption_enabled: bool = False,
    repo: str = "alice/vault",
) -> Tuple[DeadmanConfig, Path]:
    cfg = DeadmanConfig(
        profile=ProfileConfig(brand_name="Test", bot_name="Bot", language="en", demo_mode=False),
        armed=True,
        paused=False,
        timing=TimingConfig(warning_hours=48.0, trigger_hours=72.0, popup_seconds=60),
        github=GitHubConfig(repo=repo),
        archive=ArchiveConfig(
            adapter="folder",
            output_dir=str(tmp_path / "out"),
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


# ---------------------------------------------------------------------------
# 2. core/controller.py & core/github_sync.py (Arch #651 P0-1, P0-2, P1-4, P1-5, P2)
# ---------------------------------------------------------------------------


def test_backup_sync_excludes_metadata_prevents_double_encrypt_and_clears_stale_audit(
    tmp_path: Path,
) -> None:
    """Arch #651 P0-1 & P2: exclude metadata, avoid double-encrypting splits, clear stale audit."""
    clock = _FakeClock(datetime(2026, 6, 1, 4, 0, 0, tzinfo=timezone.utc))
    cfg, cfg_path = _make_cfg(tmp_path, encryption_enabled=True, repo="")
    out_dir = cfg.resolve_path(cfg.archive.output_dir)
    secrets = _MemSecrets({cfg.archive.encryption_passphrase_key: "Passphrase-Strong-2026!"})

    class SplitEncryptedFolderLikeAdapter(ArchiveAdapter):
        def __init__(self, *, audit_passed: bool = True, set_encrypted_flag: bool = True) -> None:
            self._audit_passed = audit_passed
            self._set_encrypted_flag = set_encrypted_flag

        @property
        def adapter_id(self) -> str:
            return "folder_like"

        def discover(self, cfg_obj: Any) -> DiscoverySummary:
            return DiscoverySummary(adapter_id=self.adapter_id, source_dir=str(tmp_path))

        def build(
            self,
            cfg_obj: Any,
            workdir: Path,
            output_dir: Path,
            progress_cb: Optional[Any] = None,
        ) -> BuildResult:
            output_dir.mkdir(parents=True, exist_ok=True)
            p1 = output_dir / "backup.zip.enc.part001"
            p2 = output_dir / "backup.zip.enc.part002"
            p1.write_bytes(b"ADME1\x00\x00\x00part1-encrypted-bytes")
            p2.write_bytes(b"part2-continuation-bytes-without-magic")
            checksums = output_dir / cfg_obj.archive.checksums_name
            checksums.write_text("abc  backup.zip.enc.part001\n", encoding="utf-8")
            guide = output_dir / cfg_obj.archive.restore_guide_name
            guide.write_text("# Restore Guide\n", encoding="utf-8")
            audit_p = output_dir / cfg_obj.archive.audit_report_name
            audit_p.write_text("{}", encoding="utf-8")
            dec_script = output_dir / "decrypt_archive.py"
            dec_script.write_text("# helper\n", encoding="utf-8")
            # Intentionally pollute artifacts with metadata + decryptor (old FolderAdapter bug)
            return BuildResult(
                adapter_id=self.adapter_id,
                artifacts=[p1, p2, dec_script, checksums, audit_p, guide],
                primary_archive=p1,
                is_split=True,
                encrypted=self._set_encrypted_flag,
                checksums_path=checksums,
                audit_report_path=audit_p,
                restore_guide_path=guide,
            )

        def audit(self, result: BuildResult, cfg_obj: Any, workdir: Path) -> AuditReport:
            return AuditReport(
                passed=self._audit_passed,
                total_hits=0 if self._audit_passed else 2,
                gates=[
                    AuditGateResult(
                        gate_id="zero_leak",
                        passed=self._audit_passed,
                        hits=0 if self._audit_passed else 2,
                    )
                ],
                scanned_files=2,
            )

        def verify_restore(
            self, result: BuildResult, cfg_obj: Any, workdir: Path
        ) -> Optional[VerifyResult]:
            return VerifyResult(passed=True)

    # 1. Split encrypted archives + metadata in artifacts -> NO double encrypt, metadata kept!
    adapter_ok = SplitEncryptedFolderLikeAdapter(audit_passed=True, set_encrypted_flag=False)
    ctrl = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=secrets,  # type: ignore[arg-type]
        activity_provider=_StaticActivity(clock.current),
        notifier=NotificationHub(),
        adapter=adapter_ok,
        clock=clock,
    )
    res_ok = ctrl.run_backup_sync(force=True)
    assert res_ok.ok is True
    assert not list(out_dir.glob("*.enc.enc"))
    assert not list(out_dir.glob("*.part001.enc"))
    assert (out_dir / "backup.zip.enc.part001").is_file()
    assert (out_dir / "backup.zip.enc.part002").is_file()
    assert (out_dir / cfg.archive.checksums_name).is_file()
    assert (out_dir / cfg.archive.restore_guide_name).is_file()
    assert (out_dir / cfg.archive.audit_report_name).is_file()
    assert ctrl.state_store.load().last_backup_audit_passed is True

    # 2. Failed audit -> deletes ONLY archives, keeps audit-report.json, flips state to False!
    ctrl._adapter = SplitEncryptedFolderLikeAdapter(audit_passed=False, set_encrypted_flag=True)
    res_fail = ctrl.run_backup_sync(force=True)
    assert res_fail.ok is False
    assert res_fail.stage == "audit"
    assert not (out_dir / "backup.zip.enc.part001").exists()
    assert not (out_dir / "backup.zip.enc.part002").exists()
    assert (out_dir / cfg.archive.audit_report_name).is_file()
    audit_disk = json.loads((out_dir / cfg.archive.audit_report_name).read_text(encoding="utf-8"))
    assert audit_disk["passed"] is False
    assert ctrl.state_store.load().last_backup_audit_passed is False


def test_backup_sync_aborts_before_upload_and_before_heartbeat_push_when_cloud_locked(
    tmp_path: Path,
) -> None:
    """Arch #651 P0-2: re-check trigger_locked before release upload AND before heartbeat push."""
    clock = _FakeClock(datetime(2026, 6, 1, 4, 0, 0, tzinfo=timezone.utc))
    cfg, cfg_path = _make_cfg(tmp_path, encryption_enabled=False, repo="alice/vault")

    class _RaceGitHubSync:
        def __init__(self, lock_on_fetch_num: int) -> None:
            self.lock_on_fetch_num = lock_on_fetch_num
            self.fetch_calls = 0
            self.upload_calls = 0
            self.push_calls = 0
            self.last_pat_expiry = None

        def fetch_heartbeat(
            self, token: Optional[str] = None
        ) -> Tuple[Optional[HeartbeatState], Optional[str]]:
            self.fetch_calls += 1
            locked = self.fetch_calls >= self.lock_on_fetch_num
            return (
                HeartbeatState(
                    armed=True,
                    trigger_locked=locked,
                    triggered_public_utc="2026-06-01T04:01:00Z" if locked else None,
                ),
                "sha-1",
            )

        def sync_release_artifacts(self, **kwargs: Any) -> ReleaseSyncResult:
            self.upload_calls += 1
            return ReleaseSyncResult(ok=True, tag="latest-backup", archive_sha256="a" * 64)

        def push_heartbeat(
            self, hb: HeartbeatState, commit_message: Optional[str] = None
        ) -> SyncResult:
            self.push_calls += 1
            return SyncResult(ok=True, action="push_heartbeat")

    class _SimpleAdapter(ArchiveAdapter):
        @property
        def adapter_id(self) -> str:
            return "simple"

        def discover(self, cfg_obj: Any) -> DiscoverySummary:
            return DiscoverySummary(adapter_id="simple", source_dir=str(tmp_path))

        def build(
            self, cfg_obj: Any, workdir: Path, output_dir: Path, progress_cb: Optional[Any] = None
        ) -> BuildResult:
            output_dir.mkdir(parents=True, exist_ok=True)
            arc_bytes = b"PK\x03\x04clean"
            arc = output_dir / "vault.zip"
            arc.write_bytes(arc_bytes)
            cs = output_dir / "SHA256SUMS.txt"
            arc_sha = hashlib.sha256(arc_bytes).hexdigest()
            cs.write_text(f"{arc_sha}  vault.zip\n", encoding="utf-8")
            rg = output_dir / "RESTORE-GUIDE.md"
            rg.write_text("# Guide\n", encoding="utf-8")
            ar = output_dir / "audit-report.json"
            ar.write_text("{}", encoding="utf-8")
            return BuildResult(
                adapter_id="simple",
                artifacts=[arc],
                primary_archive=arc,
                is_split=False,
                encrypted=False,
                checksums_path=cs,
                audit_report_path=ar,
                restore_guide_path=rg,
            )

        def audit(self, result: BuildResult, cfg_obj: Any, workdir: Path) -> AuditReport:
            return AuditReport(passed=True, total_hits=0, scanned_files=1)

        def verify_restore(
            self, result: BuildResult, cfg_obj: Any, workdir: Path
        ) -> Optional[VerifyResult]:
            return VerifyResult(passed=True)

    # Case A: Cloud becomes locked during build -> aborts BEFORE upload AND BEFORE heartbeat push!
    gh_a = _RaceGitHubSync(lock_on_fetch_num=1)
    ctrl_a = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=_MemSecrets(),  # type: ignore[arg-type]
        activity_provider=_StaticActivity(clock.current),
        github_sync=gh_a,  # type: ignore[arg-type]
        notifier=NotificationHub(),
        adapter=_SimpleAdapter(),
        clock=clock,
    )
    res_a = ctrl_a.run_backup_sync(force=True)
    assert res_a.ok is False
    assert res_a.skipped is True
    assert res_a.reason == "trigger_locked"
    assert res_a.uploaded is False
    assert gh_a.upload_calls == 0
    assert gh_a.push_calls == 0
    assert ctrl_a.state_store.load().trigger_locked is True

    # Case B: Cloud unlocks before upload, then locks DURING upload -> aborts BEFORE heartbeat push!
    cfg_b, cfg_path_b = _make_cfg(
        tmp_path / "case_b", encryption_enabled=False, repo="alice/vault"
    )
    gh_b = _RaceGitHubSync(lock_on_fetch_num=2)
    ctrl_b = DeadmanController(
        cfg_b,
        config_path=cfg_path_b,
        secret_store=_MemSecrets(),  # type: ignore[arg-type]
        activity_provider=_StaticActivity(clock.current),
        github_sync=gh_b,  # type: ignore[arg-type]
        notifier=NotificationHub(),
        adapter=_SimpleAdapter(),
        clock=clock,
    )
    res_b = ctrl_b.run_backup_sync(force=True)
    assert res_b.ok is False
    assert res_b.skipped is True
    assert res_b.reason == "trigger_locked"
    assert gh_b.upload_calls == 1
    assert gh_b.push_calls == 0  # NEVER overwrites cloud trigger_locked=True with False!
    assert ctrl_b.state_store.load().trigger_locked is True


def test_github_sync_standalone_decrypt_canonical_name_and_rename_failure_surfaced(
    tmp_path: Path,
) -> None:
    """Arch #651 P1-4: standalone_decrypt.py keeps canonical name; rename errors surface cleanly."""
    enc = tmp_path / "continuity-backup.zip.enc"
    decryptor = tmp_path / STANDALONE_DECRYPT_FILENAME
    checksums = tmp_path / "SHA256SUMS.txt"
    enc.write_bytes(b"ADME1\x00\x00\x00encrypted-payload")
    decryptor.write_text("#!/usr/bin/env python3\nprint('ok')\n", encoding="utf-8")
    enc_sha = hashlib.sha256(enc.read_bytes()).hexdigest()
    dec_sha = hashlib.sha256(decryptor.read_bytes()).hexdigest()
    checksums.write_text(
        f"{enc_sha}  {enc.name}\n{dec_sha}  {STANDALONE_DECRYPT_FILENAME}\n",
        encoding="utf-8",
    )

    fixed_now = datetime(2026, 6, 1, 12, 30, 45, tzinfo=timezone.utc)

    def _run_sync(rename_mode: str) -> Tuple[ReleaseSyncResult, List[str], List[Tuple[int, str]]]:
        uploaded_names: List[str] = []
        renamed: List[Tuple[int, str]] = []
        next_id = {"v": 300}
        existing_assets = [
            {"id": 10, "name": "continuity-backup-20260501-000000.zip.enc", "size": 50},
            {"id": 11, "name": STANDALONE_DECRYPT_FILENAME, "size": 30},
            {"id": 12, "name": "SHA256SUMS.txt", "size": 40},
            {"id": 13, "name": "standalone_decrypt.py-20260501-000000", "size": 30},
        ]

        def transport(
            method: str,
            url: str,
            headers: Any,
            body: Any,
            timeout: float,
            proxy_url: str,
        ) -> HttpResponse:
            del headers, timeout, proxy_url
            raw = body.read() if hasattr(body, "read") else (body or b"")
            if method == "GET" and url.endswith("/releases/tags/latest-backup"):
                rel_payload = {
                    "id": 99,
                    "html_url": "https://github.com/alice/vault/releases/tag/latest-backup",
                    "upload_url": (
                        "https://uploads.github.com/repos/alice/vault/releases/99/"
                        "assets{?name,label}"
                    ),
                    "assets": existing_assets,
                }
                return HttpResponse(200, json.dumps(rel_payload).encode("utf-8"), {})
            if method == "POST" and "uploads.github.com" in url:
                name = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["name"][0]
                uploaded_names.append(name)
                aid = next_id["v"]
                next_id["v"] += 1
                resp_body = json.dumps({"id": aid, "name": name, "size": len(raw)}).encode("utf-8")
                return HttpResponse(201, resp_body, {})
            if method == "DELETE":
                return HttpResponse(204, b"", {})
            if method == "PATCH" and "/releases/assets/" in url:
                aid = int(url.rsplit("/", 1)[-1])
                new_name = json.loads(raw.decode("utf-8"))["name"]
                if rename_mode == "http_500" and new_name == STANDALONE_DECRYPT_FILENAME:
                    return HttpResponse(500, b'{"message": "Internal Error"}', {})
                if rename_mode == "exception" and new_name == STANDALONE_DECRYPT_FILENAME:
                    raise TimeoutError("rename socket dropped")
                renamed.append((aid, new_name))
                resp_body = json.dumps({"id": aid, "name": new_name}).encode("utf-8")
                return HttpResponse(200, resp_body, {})
            return HttpResponse(200, b"{}", {})

        client = GitHubSyncClient(
            GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
            token="test-token-1234",
            transport=transport,
            sleep_fn=lambda _: None,
            clock_fn=lambda: fixed_now,
        )
        res = client.sync_release_artifacts(
            artifacts=[enc, decryptor],
            checksums_path=checksums,
        )
        return res, uploaded_names, renamed

    # Happy path: staged & renamed to canonical standalone_decrypt.py (NEVER .py-YYYYMMDD!)
    ok_res, ok_uploads, ok_renames = _run_sync("ok")
    assert ok_res.ok is True
    assert STANDALONE_DECRYPT_FILENAME in ok_res.uploaded_assets
    assert not any(n.startswith("standalone_decrypt.py-2026") for n in ok_uploads)
    assert any(n.startswith("standalone_decrypt.py.staging-") for n in ok_uploads)
    assert any(new_n == STANDALONE_DECRYPT_FILENAME for _aid, new_n in ok_renames)
    assert "standalone_decrypt.py-20260501-000000" in ok_res.deleted_old_assets

    # Phase-2 rename HTTP 500 error -> MUST return ok=False cleanly!
    err_http, _, _ = _run_sync("http_500")
    assert err_http.ok is False
    assert STANDALONE_DECRYPT_FILENAME in err_http.detail

    # Phase-2 rename network exception -> caught cleanly, returns ok=False!
    err_exc, _, _ = _run_sync("exception")
    assert err_exc.ok is False
    assert "rename socket dropped" in err_exc.detail


def test_controller_tick_lock_serializes_popups_and_network_io_runs_outside_state_lock(
    tmp_path: Path,
) -> None:
    """Arch #651 P1-5: tick() serializes via _tick_lock; notifier/push run outside _state_lock."""
    t0 = datetime(2026, 5, 1, 0, 0, 0, tzinfo=timezone.utc)
    clock = _FakeClock(t0 + timedelta(hours=55))  # Stage 2 warning!
    cfg, cfg_path = _make_cfg(tmp_path, repo="")

    entered_dispatch = threading.Event()
    release_dispatch = threading.Event()
    status_completed_during_dispatch = threading.Event()

    class BlockingChannel(NotifyChannel):
        name = "blocking"
        enabled = True

        def send(self, event: NotifyEvent) -> ChannelResult:
            entered_dispatch.set()
            assert release_dispatch.wait(timeout=3.0)
            return ChannelResult(channel="blocking", ok=True, detail="sent")

    ctrl = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=_MemSecrets(),  # type: ignore[arg-type]
        activity_provider=_StaticActivity(t0),
        notifier=NotificationHub(channels=[BlockingChannel()]),
        clock=clock,
    )

    # 1. Prove get_status() acquires _state_lock immediately while notifier.dispatch() is blocked!
    tick_thread = threading.Thread(target=ctrl.tick, daemon=True)
    tick_thread.start()
    assert entered_dispatch.wait(timeout=2.0)

    def _probe_status() -> None:
        st = ctrl.get_status()
        assert st["stage"] == "warning"
        status_completed_during_dispatch.set()

    status_thread = threading.Thread(target=_probe_status, daemon=True)
    status_thread.start()
    assert status_completed_during_dispatch.wait(timeout=1.5), (
        "_state_lock was held during notifier.dispatch()!"
    )
    release_dispatch.set()
    tick_thread.join(timeout=2.0)
    status_thread.join(timeout=2.0)

    # 2. Prove overlapping tick() calls never invoke popup_provider concurrently!
    clock.advance(hours=25)  # Stage 3 confirm
    active_popups = {"current": 0, "max": 0}
    popup_guard = threading.Lock()

    class SlowPopup(PopupProvider):
        name = "slow_popup"

        def show_confirm(
            self, seconds: int, title: str, subtitle: str, dry_run: bool, lang: str = "zh"
        ) -> Tuple[PopupOutcome, str]:
            with popup_guard:
                active_popups["current"] += 1
                active_popups["max"] = max(active_popups["max"], active_popups["current"])
            time.sleep(0.08)
            with popup_guard:
                active_popups["current"] -= 1
            return "dry_run", "rehearsal"

    ctrl.notifier = NotificationHub()
    ctrl.popup_provider = SlowPopup()
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(ctrl.tick, True) for _ in range(3)]
        for f in futs:
            assert f.result().ok is True
    assert active_popups["max"] == 1


# ---------------------------------------------------------------------------
# 3. core/scheduler.py (Perf #652 P0-1 & Sec #653 H-1, H-2, H-3, M-4)
# ---------------------------------------------------------------------------


def test_windows_schtasks_inspect_single_subprocess_raw_bytes_decode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Perf #652 P0-1: _inspect_single_task decodes OEM/GBK raw bytes in ONE schtasks call."""
    import locale

    monkeypatch.setattr(sys, "platform", "win32")
    calls: List[Dict[str, Any]] = []
    gbk_payload = (
        "任务名: \\AstrBotDeadmanTick\r\n"
        "模式: 就绪\r\n"
        "下次运行时间: 2026/06/01 04:15:00\r\n"
        "上次运行时间: 2026/06/01 04:00:00\r\n"
    ).encode("gbk")

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append({"cmd": cmd, "kwargs": dict(kwargs)})
        return subprocess.CompletedProcess(cmd, 0, stdout=gbk_payload, stderr=b"")

    monkeypatch.setattr(locale, "getpreferredencoding", lambda _do_setlocale=True: "gbk")
    win = WindowsTaskSchedulerProvider(run_fn=fake_run, which_fn=lambda b: b)  # type: ignore[arg-type]
    entry = win._inspect_single_task("AstrBotDeadmanTick")
    assert len(calls) == 1
    assert calls[0]["kwargs"].get("text") is False
    assert entry["exists"] is True
    assert entry["status"] == "Ready"
    assert entry["next_run"] == "2026/06/01 04:15:00"


def test_scheduler_input_and_prefix_injection_hardening(tmp_path: Path) -> None:
    """Sec #653 H-1, H-2, H-3, M-4: reject CR/LF/NUL & bad prefixes; escape PS/cron/systemd."""
    # 1. Reject CR, LF, NUL across all providers
    win = WindowsTaskSchedulerProvider(python_exe=r"C:\Python312\python.exe")
    for bad in ("C:\\cfg\nWrite-Host pwn", "C:\\cfg\rbad", "C:\\cfg\x00bad"):
        with pytest.raises(ValueError):
            win.build_register_script({"config_path": bad})
        with pytest.raises(ValueError):
            win.build_web_register_script({"web_host": bad})

    with pytest.raises(ValueError):
        WindowsTaskSchedulerProvider(task_prefix="../escape")
    with pytest.raises(ValueError):
        WindowsTaskSchedulerProvider(task_prefix="bad;cmd")

    # 2. Windows PS 5.1 smart-quote injection check (all 5 single-quote codepoints)
    evil_path = "C:\\cfg\u2018\u2019\u201a\u201b'; Write-Output INJECTED #"
    script = win.build_register_script({"config_path": evil_path, "workdir": evil_path})
    for q in ("'", "\u2018", "\u2019", "\u201a", "\u201b"):
        assert q + q in script
    if sys.platform.startswith("win"):
        ps_bin = shutil.which("powershell.exe") or shutil.which("pwsh")
        assert ps_bin is not None
        tokenize_cmd = (
            "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
            "$src = [Console]::In.ReadToEnd(); "
            "$e = $null; "
            "$toks = [System.Management.Automation.PSParser]::Tokenize($src, [ref]$e); "
            "if ($e.Count -gt 0) { Write-Error 'PARSE_ERR'; exit 2 }; "
            "$bad = $toks | Where-Object { "
            "$_.Type -eq 'Command' -and $_.Content -eq 'Write-Output' }; "
            "if ($bad) { Write-Error 'INJECTED_COMMAND'; exit 3 }"
        )
        proc = subprocess.run(
            [ps_bin, "-NoProfile", "-NonInteractive", "-Command", tokenize_cmd],
            input=script,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        assert proc.returncode == 0, f"PS 5.1 injection check failed: {proc.stderr}"

    # 3. Cron: reject newline/NUL/bad prefix AND escape '%' -> '\%'
    with pytest.raises(ValueError):
        CronSchedulerProvider(marker_prefix="bad\nline")
    with pytest.raises(ValueError):
        CronSchedulerProvider(marker_prefix="../escape")
    cron = CronSchedulerProvider(python_exe="/usr/bin/python3")
    with pytest.raises(ValueError):
        cron.render_cron_block({"config_path": "/tmp/cfg\n* * * * * /bin/pwn #"})
    block = cron.render_cron_block({"workdir": "/tmp/wd%probe", "config_path": "/tmp/a%b.json"})
    assert r"\%" in block
    for line in block.splitlines():
        if not line.startswith("#"):
            idx = 0
            while True:
                pos = line.find("%", idx)
                if pos == -1:
                    break
                assert pos > 0 and line[pos - 1] == "\\"
                idx = pos + 1
    web_block = cron.render_web_cron_block({"workdir": "/tmp/web%dir"})
    assert r"\%" in web_block

    # 4. Systemd: reject CR/LF/NUL & '../escape' prefix; escape '%' -> '%%' & double-quote paths
    with pytest.raises(ValueError):
        LinuxSystemdSchedulerProvider(unit_prefix="../escape", unit_dir=tmp_path / "sysd")
    sysd = LinuxSystemdSchedulerProvider(unit_dir=tmp_path / "sysd", python_exe="/usr/bin/python3")
    with pytest.raises(ValueError):
        sysd.render_units({"unit_prefix": "../escape"})
    with pytest.raises(ValueError):
        sysd.render_units({"workdir": "/tmp/wd\nExecStartPre=/bin/pwn"})
    units = sysd.render_units(
        {
            "workdir": '/tmp/my "dir" %n\\sub',
            "config_path": '/tmp/cfg %u $HOME "q".json',
        }
    )
    tick_svc = units["astrbot-deadman-tick.service"]
    assert 'WorkingDirectory="/tmp/my \\"dir\\" %%n\\\\sub"' in tick_svc
    assert '"/tmp/cfg %%u $$HOME \\"q\\".json"' in tick_svc

    # 5. Launchd: reject '../escape' & control chars in label_prefix
    with pytest.raises(ValueError):
        MacOSLaunchdSchedulerProvider(label_prefix="../escape", agents_dir=tmp_path / "la")
    launchd = MacOSLaunchdSchedulerProvider(
        agents_dir=tmp_path / "la", python_exe="/usr/bin/python3"
    )
    with pytest.raises(ValueError):
        launchd.build_plists({"label_prefix": "../escape"})
    with pytest.raises(ValueError):
        launchd.build_web_plist({"label_prefix": "bad/prefix"})


# ---------------------------------------------------------------------------
# 4. core/secret_store.py (Arch #651 P1-7 & Sec #653 M-5)
# ---------------------------------------------------------------------------


def test_secret_store_concurrent_master_key_docker_fingerprint_and_pbkdf2_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Arch #651 P1-7 & Sec #653 M-5: atomic master key, stable Docker fingerprint, PBKDF2 cap."""
    # 1. Concurrent first-run set() creates a single .master.key and all secrets decrypt cleanly!
    sec_dir = tmp_path / "concurrent_secrets"
    barrier = threading.Barrier(6)

    def _write_worker(i: int) -> None:
        store = EncryptedFileSecretStore(secrets_dir=sec_dir, environ={}, iterations=10_000)
        barrier.wait()
        store.set(f"key_{i}", f"secret-value-{i}")

    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(_write_worker, i) for i in range(6)]
        for f in futs:
            f.result()

    reader = EncryptedFileSecretStore(secrets_dir=sec_dir, environ={}, iterations=10_000)
    for i in range(6):
        assert reader.get(f"key_{i}") == f"secret-value-{i}"

    # 2. Container fingerprint skips volatile hostname when CONTAINER env var is set!
    docker_dir = tmp_path / "docker_vol_secrets"
    import platform as platform_mod
    import socket

    monkeypatch.setattr(platform_mod, "node", lambda: "ephemeral-container-aaa")
    monkeypatch.setattr(socket, "gethostname", lambda: "ephemeral-container-aaa")
    writer_c = EncryptedFileSecretStore(
        secrets_dir=docker_dir, environ={"CONTAINER": "docker"}, iterations=10_000
    )
    writer_c.set("github_pat", "stable-across-container-recreate")

    monkeypatch.setattr(platform_mod, "node", lambda: "ephemeral-container-zzz")
    monkeypatch.setattr(socket, "gethostname", lambda: "ephemeral-container-zzz")
    reader_c = EncryptedFileSecretStore(
        secrets_dir=docker_dir, environ={"CONTAINER": "docker"}, iterations=10_000
    )
    assert reader_c.get("github_pat") == "stable-across-container-recreate"

    # 3. Tampered huge PBKDF2 iterations (> 2_000_000) rejected immediately!
    sec_file = docker_dir / "github_pat.sec"
    tampered = json.loads(sec_file.read_text(encoding="utf-8"))
    tampered["iterations"] = 50_000_000
    sec_file.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(SecretStoreError, match="iteration"):
        reader_c.get("github_pat")

    # 4. MacOSKeychainSecretStore.set() feeds secret via `security -i` stdin (ZERO argv leak!)
    recorded: List[Tuple[List[str], Dict[str, Any]]] = []

    def fake_mac_runner(args: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(args), dict(kwargs)))
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    mac = MacOSKeychainSecretStore(platform_override="darwin", runner=fake_mac_runner)
    secret_special = 'p@ss"with\\quotes and spaces'
    mac.set("github_pat", secret_special)
    assert recorded[-1][0] == ["security", "-i"]
    assert secret_special not in " ".join(recorded[-1][0])
    stdin_payload = str(recorded[-1][1].get("input", ""))
    parsed = shlex.split(stdin_payload)
    assert parsed[0] == "add-generic-password"
    assert parsed[parsed.index("-w") + 1] == secret_special

    # Multi-line secret uses -X hex over stdin so single-line `security -i` never breaks
    mac.set("multiline_key", "line1\nline2")
    assert recorded[-1][0] == ["security", "-i"]
    ml_stdin = str(recorded[-1][1].get("input", ""))
    assert "-X " in ml_stdin
    assert "line1\nline2".encode("utf-8").hex() in ml_stdin


# ---------------------------------------------------------------------------
# 5. core/popup.py & templates/launch_popup.vbs (Arch #651 P1-7, P2 & Sec #653 L-1)
# ---------------------------------------------------------------------------


def test_popup_kdialog_timeout_wrapper_grace_log_wpf_tree_kill_and_vbs_quoting(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Arch #651 P1-7, P2 & Sec #653 L-1."""
    # 1. kdialog uses GNU `timeout` (never `--timeout`), handles 124, rejects CLI stderr on exit 1!
    seen_cmds: List[List[str]] = []

    def kdialog_timeout_124(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        assert kwargs.get("encoding") == "utf-8"
        assert kwargs.get("errors") == "replace"
        return subprocess.CompletedProcess(cmd, 124, stdout="", stderr="")

    k_prov = LinuxPopupProvider(
        run_fn=kdialog_timeout_124,
        which_fn=lambda b: f"/usr/bin/{b}" if b in ("kdialog", "timeout") else None,
    )
    assert k_prov.show_confirm(30, "T", "S", dry_run=False)[0] == "timeout"
    assert k_prov.show_confirm(30, "T", "S", dry_run=True)[0] == "dry_run"
    assert "--timeout" not in seen_cmds[0]
    assert seen_cmds[0][:3] == ["/usr/bin/timeout", "30", "/usr/bin/kdialog"]

    # Exit 1 with CLI/display error stderr MUST return "error", NEVER "snooze"!
    def kdialog_cli_err(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd, 1, stdout="", stderr="kdialog: Unknown option 'foo'."
        )

    k_err = LinuxPopupProvider(
        run_fn=kdialog_cli_err,
        which_fn=lambda b: f"/usr/bin/{b}" if b in ("kdialog", "timeout") else None,
    )
    outcome_err, detail_err = k_err.show_confirm(30, "T", "S", dry_run=False)
    assert outcome_err == "error"
    assert "kdialog_cli_error" in detail_err

    # Missing GNU `timeout` binary fails closed AND create_popup_provider falls back to GraceWait!
    k_no_timeout = LinuxPopupProvider(
        which_fn=lambda b: "/usr/bin/kdialog" if b == "kdialog" else None
    )
    assert k_no_timeout.show_confirm(30, "T", "S", dry_run=False) == (
        "error",
        "kdialog_timeout_helper_missing",
    )
    assert isinstance(
        create_popup_provider(
            platform_name="linux",
            env={"DISPLAY": ":0"},
            which_fn=lambda b: "/usr/bin/kdialog" if b == "kdialog" else None,
            is_docker_fn=lambda: False,
        ),
        GraceWaitPopupProvider,
    )

    # 2. GraceWaitPopupProvider logs notify_cb exception instead of silent pass!
    def exploding_cb(_ev: NotifyEvent) -> None:
        raise RuntimeError("webhook exploded")

    grace = GraceWaitPopupProvider(
        notify_cb=exploding_cb,
        check_cancelled=lambda: True,
        sleep_fn=lambda _: None,
    )
    with caplog.at_level(logging.WARNING, logger="astrbot_deadman.core.popup"):
        assert grace.show_confirm(5, "T", "S", dry_run=False)[0] == "cancel"
    assert any("webhook exploded" in rec.message for rec in caplog.records)

    # 3. WindowsWpfPopupProvider kills child process tree on timeout!
    killed_pids: List[int] = []

    class FakePopen:
        pid = 42424

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            assert kwargs.get("encoding") == "utf-8"
            assert kwargs.get("errors") == "replace"

        def communicate(self, timeout: Optional[float] = None) -> Tuple[str, str]:
            if timeout is not None:
                raise subprocess.TimeoutExpired(cmd=["wscript"], timeout=timeout)
            return "", ""

        def kill(self) -> None:
            killed_pids.append(self.pid)

    taskkill_cmds: List[List[str]] = []

    def fake_taskkill(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        taskkill_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    wpf = WindowsWpfPopupProvider(use_vbs_launcher=True, which_fn=lambda b: b)
    monkeypatch.setattr(subprocess, "run", fake_taskkill)
    with pytest.raises(subprocess.TimeoutExpired):
        wpf._run_with_tree_kill(
            ["wscript.exe", "launch_popup.vbs"], hard_timeout=1, creationflags=0
        )
    assert any(cmd[:4] == ["taskkill", "/PID", "42424", "/T"] for cmd in taskkill_cmds)
    assert 42424 in killed_pids

    # 4. templates/launch_popup.vbs strictly quotes user values even when prefixed with '-'!
    vbs_text = (TEMPLATES_DIR / "launch_popup.vbs").read_text(encoding="utf-8")
    assert "expectValue" in vbs_text
    assert 'lowerArg = "-title"' in vbs_text
    assert 'Left(arg, 1) = "-"' not in vbs_text


# ---------------------------------------------------------------------------
# 6. core/notifier.py & core/activity.py (Arch #651 P2 & Sec #653 M-3 compat)
# ---------------------------------------------------------------------------


def test_notifier_windows_balloon_duration_encoding_and_url_secret_key_priority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Arch #651 P2 & Sec #653 M-3 compat."""
    # 1. Windows desktop balloon sleeps 4500ms + uses utf-8/replace on injected runner
    captured: Dict[str, Any] = {}

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    ch = DesktopNotifyChannel(
        platform_name="win32",
        env={"SESSIONNAME": "Console"},
        which_fn=lambda b: "powershell.exe" if "powershell" in b else None,
        run_fn=fake_run,
    )
    ev = NotifyEvent(kind="warning", title="Title", body="Body", severity="warning")
    assert ch.send(ev).ok is True
    assert "Start-Sleep -Milliseconds 4500;" in " ".join(captured["cmd"])
    assert captured["kwargs"]["encoding"] == "utf-8"
    assert captured["kwargs"]["errors"] == "replace"

    # When using real subprocess.run (no run_fn), spawns detached Popen without blocking!
    popen_calls: List[Dict[str, Any]] = []

    class FakeDetachedPopen:
        def __init__(self, cmd: List[str], **kwargs: Any) -> None:
            popen_calls.append({"cmd": cmd, "kwargs": kwargs})

    monkeypatch.setattr(subprocess, "Popen", FakeDetachedPopen)
    ch_detached = DesktopNotifyChannel(
        platform_name="win32",
        env={"SESSIONNAME": "Console"},
        which_fn=lambda b: "powershell.exe" if "powershell" in b else None,
    )
    assert ch_detached.send(ev).ok is True
    assert len(popen_calls) == 1
    assert "Start-Sleep -Milliseconds 4500;" in " ".join(popen_calls[0]["cmd"])

    # 2. url_secret_key lookup via secret_store takes precedence AND falls back to plaintext url
    sent_urls: List[str] = []

    def fake_transport(
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        del method, headers, body, timeout, bypass_proxy, proxy_url
        sent_urls.append(url)
        return 200, b'{"ok": true}'

    secrets = _MemSecrets(
        {
            "wh_url_secret": "https://discord.com/api/webhooks/111/from-secret-store",
            "contact_url_secret": "https://ntfy.example.invalid/from-secret-store",
        }
    )
    cfg = DeadmanConfig()
    cfg.notifications.desktop.enabled = False
    cfg.notifications.webhooks.append(
        WebhookTargetConfig(
            name="masked-override",
            provider="discord",
            enabled=True,
            url="https://stale-or-plaintext.invalid/ignored",
            url_secret_key="wh_url_secret",
            events=["warning"],
        )
    )
    cfg.notifications.webhooks.append(
        WebhookTargetConfig(
            name="plaintext-fallback",
            provider="generic",
            enabled=True,
            url="https://plaintext-fallback.invalid/hook",
            url_secret_key="missing_secret_key",
            events=["warning"],
        )
    )
    cfg.notifications.post_release_contacts.append(
        WebhookTargetConfig(
            name="trusted-contact",
            provider="ntfy",
            enabled=True,
            url="",
            url_secret_key="contact_url_secret",
        )
    )
    hub = NotificationHub.from_config(cfg, secret_store=secrets, transport=fake_transport)
    res_list = hub.dispatch(ev)
    assert all(r.ok for r in res_list)
    assert "https://discord.com/api/webhooks/111/from-secret-store" in sent_urls
    assert "https://plaintext-fallback.invalid/hook" in sent_urls

    pr_res = hub.send_post_release_notices(repo="alice/vault")
    assert len(pr_res) == 1 and pr_res[0].ok is True
    assert "https://ntfy.example.invalid/from-secret-store" in sent_urls


def test_activity_runner_encoding_and_sqlite_close_on_pragma_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Arch #651 P2: activity runner sets utf-8/replace; _open_readonly closes conn on failure."""
    seen_kwargs: Dict[str, Any] = {}

    def fake_subproc_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_kwargs.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout="0\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_subproc_run)
    rc, out, _err = _default_command_runner(["xprintidle"], 2.0)
    assert rc == 0 and out == "0\n"
    assert seen_kwargs["encoding"] == "utf-8"
    assert seen_kwargs["errors"] == "replace"

    # PRAGMA error closes sqlite connection instead of leaking fd!
    db_file = tmp_path / "dummy.db"
    db_file.write_bytes(b"")
    closed = {"flag": False}

    class FailingPragmaConn:
        def execute(self, sql: str) -> None:
            raise sqlite3.OperationalError("simulated pragma busy failure")

        def close(self) -> None:
            closed["flag"] = True

    monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: FailingPragmaConn())
    prov = AstrBotChatActivityProvider(db_path=db_file, owner_ids=["u1"])
    with pytest.raises(sqlite3.OperationalError):
        prov._open_readonly(db_file)
    assert closed["flag"] is True


# ---------------------------------------------------------------------------
# 7. crypto/standalone_decrypt.py (Sec #653 L-4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("orig_name", "expected_name"),
    [
        ("archive.zip:ads", "archive.zip_ads"),
        ('bad<name>:"|?*file.zip', "bad_name______file.zip"),
        ("trailing_dots.zip. . ", "trailing_dots.zip"),
        ("CON.txt", "_CON.txt"),
        ("NUL", "_NUL"),
        ("   ...   ", "vault.dat.decrypted"),
        ("../../dir/clean.zip", "clean.zip"),
    ],
)
def test_standalone_decrypt_safe_default_output_strips_windows_illegal_and_ads(
    tmp_path: Path, orig_name: str, expected_name: str
) -> None:
    src = tmp_path / "vault.dat"
    out = standalone_decrypt._safe_default_output(src, {"orig_name": orig_name})
    assert out.parent == tmp_path
    assert out.name == expected_name
    assert ":" not in out.name
    assert not out.name.endswith((".", " "))
