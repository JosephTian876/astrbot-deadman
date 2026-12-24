"""Comprehensive v1.2.0 tests for Local<->Cloud dedup, unlock reset, and cloud workflow parity.

Covers:
1. Local <-> Cloud zero-double-send deduplication (all 4 lifecycle scenarios + edge cases)
2. `_build_post_release_event` template metadata parity with `deadman-watch.yml`
3. `unlock_post_trigger()` remote `cloud_state.json` reset + cycle-aware self-healing
4. `deadman-watch.yml` YAML validation, stdlib-only check, and all 5 parity bug fixes
5. All 10 cloud webhook providers with native mentions + deterministic auto-fallback
6. Cloud `im_targets` dispatch (`onebot_v11` & `astrbot_openapi`), HTTPS/public URL guard,
   Lagrange int IDs, NTQQ negative message_id, two-layer `@all` auto-fallback, single-pass
   allowlist template safety, and `::add-mask::` + secret scrubbing.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import http.server
import io
import json
import os
import socketserver
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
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
    save_config,
)
from astrbot_deadman.core.controller import UNLOCK_CONFIRM_PHRASE, DeadmanController
from astrbot_deadman.core.interfaces import (
    ActivityProvider,
    NotifyChannel,
    PopupProvider,
    SecretStore,
)
from astrbot_deadman.core.models import (
    ActivitySignal,
    AuditGateResult,
    AuditReport,
    ChannelResult,
    CloudState,
    HeartbeatState,
    LocalRuntimeState,
    NotifyEvent,
    PopupOutcome,
    SyncResult,
    format_utc_datetime,
)
from astrbot_deadman.core.notifier import NotificationHub
from astrbot_deadman.core.state import StateStore
from astrbot_deadman.templates import (
    extract_embedded_python,
    load_default_workflow_template,
    render_deadman_workflow,
    validate_workflow_yaml,
)

# ---------------------------------------------------------------------------
# Helpers & Deterministic Doubles
# ---------------------------------------------------------------------------


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _load_embedded_namespace() -> Dict[str, Any]:
    raw_yaml = load_default_workflow_template()
    validate_workflow_yaml(raw_yaml)
    script = extract_embedded_python(raw_yaml)
    ns: Dict[str, Any] = {"__name__": "deadman_watch_embedded"}
    exec(compile(script, "deadman-watch.yml", "exec"), ns)
    return ns


class _FakeClock:
    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, **kwargs: Any) -> datetime:
        self.current = self.current + timedelta(**kwargs)
        return self.current


class _FakeActivity(ActivityProvider):
    def __init__(self, last_alive: Optional[datetime], source: str = "fake_os") -> None:
        self._source = source
        self.last_alive = last_alive

    @property
    def name(self) -> str:
        return self._source

    def probe(self) -> ActivitySignal:
        return ActivitySignal(
            source=self._source,
            last_alive_utc=self.last_alive,
            healthy=True,
            detail="ok",
        )


class _MemorySecrets(SecretStore):
    def __init__(self) -> None:
        self._store: Dict[str, str] = {}

    @property
    def name(self) -> str:
        return "memory"

    def available(self) -> bool:
        return True

    def get(self, key: str) -> Optional[str]:
        return self._store.get(key)

    def set(self, key: str, value: str) -> None:
        self._store[key] = value

    def delete(self, key: str) -> None:
        self._store.pop(key, None)

    def exists(self, key: str) -> bool:
        return bool(self._store.get(key))


class _FakePopup(PopupProvider):
    def __init__(self, outcome: PopupOutcome = "timeout") -> None:
        self.outcome = outcome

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
        return (self.outcome, "fake_timeout")


class _TaggedChannel(NotifyChannel):
    """Post-release channel double with explicit `is_cloud_syncable` attribute."""

    def __init__(
        self,
        name: str,
        *,
        ok: bool = True,
        enabled: bool = True,
        is_cloud_syncable: bool = True,
    ) -> None:
        self._name = name
        self._ok = ok
        self._enabled = enabled
        self.is_cloud_syncable = is_cloud_syncable
        self.received: List[NotifyEvent] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def enabled(self) -> bool:
        return self._enabled

    def send(self, event: NotifyEvent) -> ChannelResult:
        self.received.append(event)
        return ChannelResult(channel=self._name, ok=self._ok, detail="ok" if self._ok else "fail")


def _serialize_cloud_state(cs: CloudState) -> Dict[str, Any]:
    return cs.to_dict()


def _deserialize_cloud_state(data: Dict[str, Any]) -> CloudState:
    return CloudState.from_dict(data)


class _CloudStateGitHubSync:
    """In-memory GitHubSyncClient double tracking both heartbeat.json and cloud_state.json."""

    def __init__(
        self,
        *,
        cloud_hb: Optional[HeartbeatState] = None,
        cloud_state: Optional[CloudState] = None,
        clock: Optional[_FakeClock] = None,
    ) -> None:
        self.cloud_hb = cloud_hb
        self.cloud_state_dict: Optional[Dict[str, Any]] = (
            _serialize_cloud_state(cloud_state) if cloud_state is not None else None
        )
        self.clock = clock
        self.last_pat_expiry = None
        self.pushed_cloud_states: List[Dict[str, Any]] = []
        self.fetch_cloud_state_calls = 0
        self.make_public_calls = 0

    def fetch_heartbeat(self) -> Tuple[Optional[HeartbeatState], Optional[str]]:
        if self.cloud_hb is None:
            return (None, None)
        return (HeartbeatState.from_dict(self.cloud_hb.to_dict()), "hb-sha-1")

    def push_heartbeat(
        self,
        hb: HeartbeatState,
        commit_message: Optional[str] = None,
        *,
        max_conflict_retries: int = 2,
    ) -> SyncResult:
        del commit_message, max_conflict_retries
        self.cloud_hb = HeartbeatState.from_dict(hb.to_dict())
        now_iso = format_utc_datetime(self.clock()) if self.clock else hb.updated_at_utc
        return SyncResult(ok=True, action="push_heartbeat", http_status=200, updated_at_utc=now_iso)

    def fetch_cloud_state(self) -> Tuple[Optional[CloudState], Optional[str]]:
        self.fetch_cloud_state_calls += 1
        if self.cloud_state_dict is None:
            return (None, None)
        return (_deserialize_cloud_state(dict(self.cloud_state_dict)), "cs-sha-1")

    def push_cloud_state(
        self,
        cs: CloudState,
        commit_message: Optional[str] = None,
        *,
        max_conflict_retries: int = 2,
    ) -> SyncResult:
        del commit_message, max_conflict_retries
        snap = _serialize_cloud_state(cs)
        self.cloud_state_dict = snap
        self.pushed_cloud_states.append(snap)
        now_iso = format_utc_datetime(self.clock()) if self.clock else cs.last_check_utc
        return SyncResult(
            ok=True,
            action="push_cloud_state",
            http_status=200,
            updated_at_utc=now_iso,
        )

    def make_repo_public(
        self,
        *,
        confirm_armed: bool = True,
        expected_repo: Optional[str] = None,
        dry_run: bool = False,
    ) -> SyncResult:
        del confirm_armed, expected_repo, dry_run
        self.make_public_calls += 1
        now_iso = format_utc_datetime(self.clock()) if self.clock else "2026-05-05T00:00:00Z"
        return SyncResult(
            ok=True,
            action="make_repo_public",
            http_status=200,
            updated_at_utc=now_iso,
        )


def _setup_ready_controller(
    tmp_path: Path,
    *,
    t0: datetime,
    t_now: datetime,
    gh: _CloudStateGitHubSync,
    post_release_channels: List[NotifyChannel],
    owner_channels: Optional[List[NotifyChannel]] = None,
    sealed_note_text: str = "",
    lang: str = "zh",
) -> Tuple[DeadmanController, DeadmanConfig, _FakeClock]:
    clock = _FakeClock(t_now)
    cfg = DeadmanConfig(
        profile=ProfileConfig(
            brand_name="AstrBot Deadman",
            bot_name="KazuBot",
            language=lang,
            demo_mode=False,
        ),
        armed=True,
        paused=False,
        timing=TimingConfig(warning_hours=48.0, trigger_hours=72.0, popup_seconds=300),
        github=GitHubConfig(repo="demo-owner/demo-vault", release_tag="latest-backup"),
        archive=ArchiveConfig(output_dir="output", restore_guide_name="RESTORE-GUIDE.md"),
        state_dir="state",
        state_file="state/local_state.json",
        secrets_dir="state/secrets",
        base_dir=tmp_path,
    )
    cfg_path = tmp_path / "deadman.json"
    save_config(cfg, cfg_path, validate=False)

    if sealed_note_text:
        msg_path = cfg.resolve_path(cfg.state_dir) / "MESSAGE.md"
        msg_path.parent.mkdir(parents=True, exist_ok=True)
        msg_path.write_text(sealed_note_text, encoding="utf-8")

    # Verified zero-hit audit report gate.
    out_dir = cfg.resolve_path(cfg.archive.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = AuditReport(
        passed=True,
        total_hits=0,
        gates=[AuditGateResult(gate_id="secrets", passed=True, hits=0)],
        archive_sha256="a" * 64,
    )
    (out_dir / cfg.archive.audit_report_name).write_text(
        json.dumps(report.to_dict(), indent=2), encoding="utf-8"
    )

    state_store = StateStore(cfg.resolve_path(cfg.state_file))
    state_store.save(
        LocalRuntimeState(
            last_alive_utc=format_utc_datetime(t0),
            last_alive_source="fake_os",
            last_backup_audit_passed=True,
            last_backup_sha256="a" * 64,
        )
    )
    hub = NotificationHub(
        channels=owner_channels or [],
        post_release_channels=post_release_channels,
    )
    ctrl = DeadmanController(
        cfg,
        config_path=cfg_path,
        state_store=state_store,
        secret_store=_MemorySecrets(),
        activity_provider=_FakeActivity(t0),
        github_sync=gh,  # type: ignore[arg-type]
        notifier=hub,
        popup_provider=_FakePopup("timeout"),
        clock=clock,
    )
    return ctrl, cfg, clock


class _MockWatchdogHTTPServer:
    """Local HTTP server mocking GitHub REST API and configurable webhook responses."""

    def __init__(
        self,
        *,
        repo_private: bool = False,
        webhook_responder: Optional[Callable[[str, Dict[str, str], Any], Tuple[int, Any]]] = None,
    ) -> None:
        self.repo_private = repo_private
        self.webhook_responder = webhook_responder
        self.lock = threading.Lock()
        self.webhook_requests: List[Dict[str, Any]] = []
        self.github_requests: List[Dict[str, Any]] = []
        self._httpd: Optional[socketserver.TCPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        assert self._httpd is not None
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> None:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, payload: Any) -> None:
                raw = (
                    json.dumps(payload).encode("utf-8")
                    if isinstance(payload, (dict, list))
                    else str(payload).encode("utf-8")
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                with outer.lock:
                    outer.github_requests.append({"method": "GET", "path": self.path})
                    self._send(
                        200, {"full_name": "demo-owner/demo-vault", "private": outer.repo_private}
                    )

            def do_PATCH(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw.decode("utf-8")) if raw else {}
                with outer.lock:
                    outer.github_requests.append(
                        {"method": "PATCH", "path": self.path, "body": body}
                    )
                    if "private" in body:
                        outer.repo_private = bool(body["private"])
                    self._send(
                        200, {"full_name": "demo-owner/demo-vault", "private": outer.repo_private}
                    )

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length else b""
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except Exception:
                    parsed = raw.decode("utf-8", errors="replace")
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with outer.lock:
                    outer.webhook_requests.append(
                        {"path": self.path, "headers": hdrs, "body": parsed, "raw": raw}
                    )
                    if outer.webhook_responder is not None:
                        st, resp = outer.webhook_responder(self.path, hdrs, parsed)
                        self._send(st, resp)
                        return
                self._send(200, {"ok": True})

        class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._httpd = _Server(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


def _run_cloud_script(
    tmp_path: Path,
    workdir: Path,
    *,
    env_overrides: Optional[Dict[str, str]] = None,
) -> Tuple[subprocess.CompletedProcess[str], Dict[str, str], str]:
    script_path = tmp_path / "watchdog_extracted.py"
    if not script_path.exists():
        script_path.write_text(
            extract_embedded_python(load_default_workflow_template()), encoding="utf-8"
        )
    out_file = workdir / "gh_output.txt"
    sum_file = workdir / "gh_summary.md"
    for f in (out_file, sum_file):
        if f.exists():
            f.unlink()

    env = dict(os.environ)
    env.pop("GITHUB_ACTIONS", None)
    env.update(
        {
            "EVENT_NAME": "schedule",
            "INPUT_ACTION": "",
            "INPUT_NOTE": "",
            "ACTOR": "demo-owner",
            "GITHUB_REPOSITORY": "demo-owner/demo-vault",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_OUTPUT": str(out_file),
            "GITHUB_STEP_SUMMARY": str(sum_file),
            "WORKFLOW_LANG": "zh",
            "RELEASE_TOKEN": "test-release-token",
            "DEADMAN_CLOUD_NOTIFY_JSON": "",
            "DEADMAN_POST_RELEASE_JSON": "",
            "LAST_COMMIT_EPOCH": str(
                int((datetime.now(timezone.utc) - timedelta(days=1)).timestamp())
            ),
        }
    )
    if env_overrides:
        env.update(env_overrides)

    proc = subprocess.run(
        [sys.executable, str(script_path)],
        cwd=str(workdir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    outputs: Dict[str, str] = {}
    if out_file.is_file():
        for line in out_file.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                outputs[k] = v
    summary = sum_file.read_text(encoding="utf-8") if sum_file.is_file() else ""
    return proc, outputs, summary


class _FakeUrllibResp:
    def __init__(self, status: int, body: Any) -> None:
        self.status = status
        self._raw = (
            json.dumps(body, ensure_ascii=False).encode("utf-8")
            if isinstance(body, (dict, list))
            else (body if isinstance(body, bytes) else str(body).encode("utf-8"))
        )
        self.headers: Dict[str, str] = {}

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> _FakeUrllibResp:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


def _make_http_error(url: str, code: int, body: Any) -> urllib.error.HTTPError:
    raw = (
        json.dumps(body, ensure_ascii=False).encode("utf-8")
        if isinstance(body, (dict, list))
        else str(body).encode("utf-8")
    )
    return urllib.error.HTTPError(url, code, f"HTTP {code}", {}, io.BytesIO(raw))


# ---------------------------------------------------------------------------
# 1. Local <-> Cloud Zero-Double-Send Dedup & Unlock Reset (All 4 Scenarios)
# ---------------------------------------------------------------------------


def test_post_release_event_includes_all_six_template_metadata_fields(tmp_path: Path) -> None:
    t0 = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    t_trig = t0 + timedelta(hours=74)
    gh = _CloudStateGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True, last_alive_utc=_iso_utc(t0), last_backup_audit_passed=True
        ),
        clock=_FakeClock(t_trig),
    )
    ctrl, _cfg, _clock = _setup_ready_controller(
        tmp_path,
        t0=t0,
        t_now=t_trig,
        gh=gh,
        post_release_channels=[],
        sealed_note_text="Farewell note from owner. Please care for KazuBot.",
    )
    released_iso = _iso_utc(t_trig)
    event = ctrl._build_post_release_event(released_iso)

    assert event.kind == "triggered_public"
    assert event.repo == "demo-owner/demo-vault"
    assert event.repo_url == "https://github.com/demo-owner/demo-vault"
    assert event.extra["released_at"] == released_iso
    assert event.extra["triggered_public_utc"] == released_iso
    assert event.extra["bot_name"] == "KazuBot"
    assert event.extra["repo_url"] == "https://github.com/demo-owner/demo-vault"
    assert (
        event.extra["release_url"]
        == "https://github.com/demo-owner/demo-vault/releases/tag/latest-backup"
    )
    assert (
        event.extra["restore_guide_url"]
        == "https://github.com/demo-owner/demo-vault/releases/download/"
        "latest-backup/RESTORE-GUIDE.md"
    )
    assert "Please care for KazuBot." in event.extra["sealed_note"]
    assert "Please care for KazuBot." in event.body


def test_dedup_scenario_1_local_trigger_pushes_cloud_state_and_cloud_cron_skips(
    tmp_path: Path,
) -> None:
    """Scenario 1: Local triggers -> pushes post_release_sent_utc & trigger_utc -> cloud skips."""
    t0 = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    t_trig = t0 + timedelta(hours=75)
    existing_cs = CloudState(
        pat_alert_stage="30d",
        watchdog_keepalive_utc="2026-05-01T00:00:00Z",
    )
    gh = _CloudStateGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True, last_alive_utc=_iso_utc(t0), last_backup_audit_passed=True
        ),
        cloud_state=existing_cs,
        clock=_FakeClock(t_trig),
    )
    local_im = _TaggedChannel("local_onebot", ok=True, is_cloud_syncable=False)
    cloud_wh = _TaggedChannel("cloud_webhook", ok=True, is_cloud_syncable=True)

    ctrl, _cfg, _clock = _setup_ready_controller(
        tmp_path / "local",
        t0=t0,
        t_now=t_trig,
        gh=gh,
        post_release_channels=[local_im, cloud_wh],
    )

    res = ctrl.tick()
    assert res.ok is True
    assert res.action == "triggered_public"
    assert res.released is True
    assert len(local_im.received) == 1
    assert len(cloud_wh.received) == 1
    assert len(gh.pushed_cloud_states) == 1

    pushed_cs = gh.pushed_cloud_states[0]
    assert pushed_cs["post_release_sent_utc"] == res.triggered_public_utc
    assert pushed_cs["post_release_sent_for_trigger_utc"] == res.triggered_public_utc
    # Preserves unrelated cloud_state fields!
    assert pushed_cs["pat_alert_stage"] == "30d"
    assert pushed_cs["watchdog_keepalive_utc"] == "2026-05-01T00:00:00Z"

    # Now feed the exact synced heartbeat.json + cloud_state.json into deadman-watch.yml cron!
    srv = _MockWatchdogHTTPServer(repo_private=False)
    srv.start()
    try:
        workdir = tmp_path / "cloud_repo"
        (workdir / "state").mkdir(parents=True)
        assert gh.cloud_hb is not None
        (workdir / "state" / "heartbeat.json").write_text(
            json.dumps(gh.cloud_hb.to_dict(), indent=2), encoding="utf-8"
        )
        (workdir / "state" / "cloud_state.json").write_text(
            json.dumps(pushed_cs, indent=2), encoding="utf-8"
        )
        pr_secret = json.dumps(
            {
                "webhooks": [
                    {"provider": "generic", "name": "trusted", "url": f"{srv.base_url}/wh/pr"}
                ]
            }
        )
        proc, outputs, _summary = _run_cloud_script(
            tmp_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": srv.base_url,
                "DEADMAN_POST_RELEASE_JSON": pr_secret,
            },
        )
        assert proc.returncode == 0, proc.stderr
        assert srv.webhook_requests == [], "Cloud cron MUST NOT double-send after local trigger!"
        assert outputs["state_changed"] == "false"
        assert "post_release_already_sent_for_cycle" in proc.stdout
    finally:
        srv.stop()


def test_dedup_scenario_1b_local_only_channels_or_cloud_already_sent(tmp_path: Path) -> None:
    """(a) No cloud-syncable channels -> still marks cloud_state; (b) already_sent -> local only."""
    t0 = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    t_trig = t0 + timedelta(hours=75)
    released_iso = _iso_utc(t_trig)

    # (a) Only local-only post-release channel exists -> marks cloud_state as sent!
    gh_a = _CloudStateGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True, last_alive_utc=_iso_utc(t0), last_backup_audit_passed=True
        ),
        clock=_FakeClock(t_trig),
    )
    local_only_a = _TaggedChannel("local_qq", ok=True, is_cloud_syncable=False)
    ctrl_a, _, _ = _setup_ready_controller(
        tmp_path / "case_a",
        t0=t0,
        t_now=t_trig,
        gh=gh_a,
        post_release_channels=[local_only_a],
    )
    res_a = ctrl_a.tick()
    assert res_a.action == "triggered_public"
    assert len(local_only_a.received) == 1
    assert len(gh_a.pushed_cloud_states) == 1
    assert gh_a.pushed_cloud_states[0]["post_release_sent_utc"] == released_iso
    assert gh_a.pushed_cloud_states[0]["post_release_sent_for_trigger_utc"] == released_iso

    # (b) Remote cloud_state ALREADY has post_release_sent_utc for this cycle ->
    #     dispatch ONLY local-only channels, NEVER cloud-syncable webhooks/emails!
    already_cs = CloudState(
        post_release_sent_utc=released_iso,
        post_release_sent_for_trigger_utc=released_iso,
    )
    gh_b = _CloudStateGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True, last_alive_utc=_iso_utc(t0), last_backup_audit_passed=True
        ),
        cloud_state=already_cs,
        clock=_FakeClock(t_trig),
    )
    local_only_b = _TaggedChannel("local_qq", ok=True, is_cloud_syncable=False)
    cloud_wh_b = _TaggedChannel("cloud_wh", ok=True, is_cloud_syncable=True)
    ctrl_b, _, _ = _setup_ready_controller(
        tmp_path / "case_b",
        t0=t0,
        t_now=t_trig,
        gh=gh_b,
        post_release_channels=[local_only_b, cloud_wh_b],
    )
    res_b = ctrl_b.tick()
    assert res_b.action == "triggered_public"
    assert len(local_only_b.received) == 1
    assert len(cloud_wh_b.received) == 0, "Cloud-syncable channel must skip when already sent!"
    assert gh_b.pushed_cloud_states == []


def test_dedup_scenario_2_local_cloud_sends_fail_triggers_cloud_failover(tmp_path: Path) -> None:
    """Scenario 2: All cloud-syncable sends fail locally -> sent_utc stays None -> cloud fails."""
    t0 = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    t_trig = t0 + timedelta(hours=75)
    gh = _CloudStateGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True, last_alive_utc=_iso_utc(t0), last_backup_audit_passed=True
        ),
        cloud_state=CloudState(),
        clock=_FakeClock(t_trig),
    )
    # Local-only succeeds, but ALL cloud-syncable channels fail (e.g. local network outage).
    local_im = _TaggedChannel("local_onebot", ok=True, is_cloud_syncable=False)
    cloud_wh1 = _TaggedChannel("cloud_wh1", ok=False, is_cloud_syncable=True)
    cloud_wh2 = _TaggedChannel("cloud_wh2", ok=False, is_cloud_syncable=True)

    ctrl, _, _ = _setup_ready_controller(
        tmp_path / "local",
        t0=t0,
        t_now=t_trig,
        gh=gh,
        post_release_channels=[local_im, cloud_wh1, cloud_wh2],
    )
    res = ctrl.tick()
    assert res.action == "triggered_public"
    assert len(local_im.received) == 1
    assert len(cloud_wh1.received) == 1
    assert len(cloud_wh2.received) == 1
    # MUST NOT push post_release_sent_utc because ALL cloud-syncable channels failed!
    assert gh.pushed_cloud_states == []
    assert gh.cloud_state_dict is not None
    assert gh.cloud_state_dict["post_release_sent_utc"] is None

    # Next GitHub Actions cron run MUST fail over and deliver!
    srv = _MockWatchdogHTTPServer(repo_private=False)
    srv.start()
    try:
        workdir = tmp_path / "cloud_failover"
        (workdir / "state").mkdir(parents=True)
        assert gh.cloud_hb is not None
        (workdir / "state" / "heartbeat.json").write_text(
            json.dumps(gh.cloud_hb.to_dict(), indent=2), encoding="utf-8"
        )
        (workdir / "state" / "cloud_state.json").write_text(
            json.dumps(gh.cloud_state_dict, indent=2), encoding="utf-8"
        )
        pr_secret = json.dumps(
            {
                "webhooks": [
                    {"provider": "generic", "name": "failover", "url": f"{srv.base_url}/wh/fo"}
                ]
            }
        )
        proc, outputs, _ = _run_cloud_script(
            tmp_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": srv.base_url,
                "DEADMAN_POST_RELEASE_JSON": pr_secret,
            },
        )
        assert proc.returncode == 0, proc.stderr
        assert len(srv.webhook_requests) == 1
        assert outputs["cloud_state_changed"] == "true"
        cs_after = json.loads((workdir / "state" / "cloud_state.json").read_text(encoding="utf-8"))
        assert cs_after["post_release_sent_utc"] is not None
        assert cs_after["post_release_sent_for_trigger_utc"] == res.triggered_public_utc
    finally:
        srv.stop()


def test_dedup_scenario_3_cloud_triggered_then_local_boots_locked_from_cloud_skips(
    tmp_path: Path,
) -> None:
    """Scenario 3: Cloud triggered while offline -> local boot hits locked_from_cloud (0 sends)."""
    t0 = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    t_cloud_trig = t0 + timedelta(hours=73)
    t_boot = t0 + timedelta(hours=90)
    trig_iso = _iso_utc(t_cloud_trig)

    cs = CloudState(
        post_release_sent_utc=trig_iso,
        post_release_sent_for_trigger_utc=trig_iso,
    )
    gh = _CloudStateGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True,
            last_alive_utc=_iso_utc(t0),
            last_backup_audit_passed=True,
            triggered_public_utc=trig_iso,
            trigger_locked=True,
        ),
        cloud_state=cs,
        clock=_FakeClock(t_boot),
    )
    local_im = _TaggedChannel("local_onebot", ok=True, is_cloud_syncable=False)
    cloud_wh = _TaggedChannel("cloud_wh", ok=True, is_cloud_syncable=True)
    ctrl, _, _ = _setup_ready_controller(
        tmp_path,
        t0=t0,
        t_now=t_boot,
        gh=gh,
        post_release_channels=[local_im, cloud_wh],
    )
    res = ctrl.tick()
    assert res.stage == "trigger_locked"
    assert res.action == "locked_from_cloud"
    assert res.trigger_locked is True
    assert local_im.received == []
    assert cloud_wh.received == []
    assert gh.make_public_calls == 0


def test_dedup_scenario_4_unlock_resets_cloud_state_and_cycle_aware_self_heals(
    tmp_path: Path,
) -> None:
    """Scenario 4: unlock_post_trigger clears cloud_state; new cycle also self-heals on mismatch."""
    t0 = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    t_trig1 = t0 + timedelta(hours=74)
    trig1_iso = _iso_utc(t_trig1)

    cs_after_c1 = CloudState(
        pat_alert_stage="7d",
        post_release_sent_utc=trig1_iso,
        post_release_sent_for_trigger_utc=trig1_iso,
    )
    gh = _CloudStateGitHubSync(
        cloud_hb=HeartbeatState(
            armed=True,
            last_alive_utc=_iso_utc(t0),
            last_backup_audit_passed=True,
            triggered_public_utc=trig1_iso,
            trigger_locked=True,
        ),
        cloud_state=cs_after_c1,
        clock=_FakeClock(t_trig1 + timedelta(hours=2)),
    )
    ctrl, _, _ = _setup_ready_controller(
        tmp_path / "local",
        t0=t0,
        t_now=t_trig1 + timedelta(hours=2),
        gh=gh,
        post_release_channels=[],
    )
    st = ctrl.state_store.load()
    st.trigger_locked = True
    st.triggered_public_utc = trig1_iso
    ctrl.state_store.save(st)

    unlock_res = ctrl.unlock_post_trigger(UNLOCK_CONFIRM_PHRASE)
    assert unlock_res.ok is True
    assert unlock_res.trigger_locked is False
    assert len(gh.pushed_cloud_states) == 1
    reset_cs = gh.pushed_cloud_states[0]
    assert reset_cs["post_release_sent_utc"] is None
    assert reset_cs["post_release_sent_for_trigger_utc"] is None
    assert reset_cs["pat_alert_stage"] == "7d"

    # Also test cycle-aware self-healing in deadman-watch.yml:
    # Even if cloud_state still had Cycle 1's trigger timestamp (e.g. unlock push failed offline),
    # Cycle 2 with triggered_public_utc = T2 != T1 MUST STILL FIRE!
    srv = _MockWatchdogHTTPServer(repo_private=False)
    srv.start()
    try:
        workdir = tmp_path / "cloud_cycle2"
        (workdir / "state").mkdir(parents=True)
        trig2_iso = _iso_utc(t_trig1 + timedelta(days=10))
        (workdir / "state" / "heartbeat.json").write_text(
            json.dumps(
                HeartbeatState(
                    armed=True,
                    last_alive_utc=_iso_utc(t_trig1 + timedelta(days=5)),
                    last_backup_audit_passed=True,
                    triggered_public_utc=trig2_iso,
                    trigger_locked=True,
                ).to_dict(),
                indent=2,
            ),
            encoding="utf-8",
        )
        (workdir / "state" / "cloud_state.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "post_release_sent_utc": trig1_iso,
                    "post_release_sent_for_trigger_utc": trig1_iso,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        pr_secret = json.dumps(
            {
                "webhooks": [
                    {"provider": "generic", "name": "c2", "url": f"{srv.base_url}/wh/c2"}
                ]
            }
        )
        proc, outputs, _ = _run_cloud_script(
            tmp_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": srv.base_url,
                "DEADMAN_POST_RELEASE_JSON": pr_secret,
            },
        )
        assert proc.returncode == 0, proc.stderr
        assert len(srv.webhook_requests) == 1
        assert outputs["cloud_state_changed"] == "true"
        cs_c2 = json.loads((workdir / "state" / "cloud_state.json").read_text(encoding="utf-8"))
        assert cs_c2["post_release_sent_for_trigger_utc"] == trig2_iso

        # Legacy v1.1.x compat: sent_utc set & post_release_sent_for_trigger_utc=None -> skip!
        srv.webhook_requests.clear()
        (workdir / "state" / "cloud_state.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "post_release_sent_utc": trig1_iso,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        proc_legacy, out_legacy, _ = _run_cloud_script(
            tmp_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": srv.base_url,
                "DEADMAN_POST_RELEASE_JSON": pr_secret,
            },
        )
        assert proc_legacy.returncode == 0, proc_legacy.stderr
        assert srv.webhook_requests == []
        assert out_legacy["state_changed"] == "false"
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# 2. YAML Validation & Pure-Stdlib Embedded Script Verification
# ---------------------------------------------------------------------------


def test_workflow_yaml_validation_and_pure_stdlib_imports() -> None:
    for lang in ("zh", "en"):
        rendered = render_deadman_workflow(lang=lang, interval_hours=3, minute_offset=23)
        validate_workflow_yaml(rendered)

    script = extract_embedded_python(load_default_workflow_template())
    tree = ast.parse(script)
    stdlib_names = getattr(sys, "stdlib_module_names", frozenset())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in stdlib_names, f"Non-stdlib import in deadman-watch.yml: {top}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in stdlib_names, f"Non-stdlib from-import in deadman-watch.yml: {top}"


# ---------------------------------------------------------------------------
# 3. Cloud Workflow Parity Bug Fixes (HTTP 200 JSON Errors + 4 Provider Fixes)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "provider,payload,expect_error",
    [
        ("feishu", {"code": 19021, "msg": "sign match fail"}, True),
        ("feishu", {"StatusCode": 19024, "StatusMessage": "keyword not found"}, True),
        ("feishu", {"code": 0, "StatusCode": 0}, False),
        ("dingtalk", {"errcode": 310000, "errmsg": "keywords not in content"}, True),
        ("dingtalk", {"errcode": 0, "errmsg": "ok"}, False),
        ("wecom", {"errcode": 93000, "errmsg": "invalid webhook"}, True),
        ("wecom", {"errcode": 0, "errmsg": "ok"}, False),
        ("telegram", {"ok": False, "description": "Bad Request: chat not found"}, True),
        ("telegram", {"ok": True, "result": {"message_id": 1}}, False),
        ("pushplus", {"code": 900, "msg": "token invalid"}, True),
        ("pushplus", {"code": 200, "msg": "success"}, False),
        ("serverchan", {"code": 40001, "message": "invalid sendkey"}, True),
        ("serverchan", {"code": 0, "message": ""}, False),
        ("bark", {"code": 400, "message": "failed"}, True),
        ("bark", {"code": 200, "message": "success"}, False),
    ],
)
def test_check_provider_api_error_detects_http_200_json_failures(
    provider: str, payload: Dict[str, Any], expect_error: bool
) -> None:
    ns = _load_embedded_namespace()
    err = ns["_check_provider_api_error"](provider, json.dumps(payload).encode("utf-8"))
    if expect_error:
        assert err is not None and provider in err
    else:
        assert err is None


def test_http_200_provider_error_never_sets_post_release_sent_utc(tmp_path: Path) -> None:
    """When Feishu returns HTTP 200 with code != 0, cron MUST NOT set post_release_sent_utc!"""
    srv = _MockWatchdogHTTPServer(
        repo_private=False,
        webhook_responder=lambda _p, _h, _b: (200, {"code": 19021, "msg": "sign error"}),
    )
    srv.start()
    try:
        workdir = tmp_path / "repo_http200_err"
        (workdir / "state").mkdir(parents=True)
        trig_iso = "2026-06-04T00:00:00Z"
        (workdir / "state" / "heartbeat.json").write_text(
            json.dumps(
                HeartbeatState(
                    armed=True,
                    last_alive_utc="2026-06-01T00:00:00Z",
                    last_backup_audit_passed=True,
                    triggered_public_utc=trig_iso,
                    trigger_locked=True,
                ).to_dict(),
                indent=2,
            ),
            encoding="utf-8",
        )
        pr_secret = json.dumps(
            {
                "webhooks": [
                    {
                        "provider": "feishu",
                        "name": "fs",
                        "url": f"{srv.base_url}/feishu",
                        "fallback_without_mention": False,
                    }
                ]
            }
        )
        proc, outputs, summary = _run_cloud_script(
            tmp_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": srv.base_url,
                "DEADMAN_POST_RELEASE_JSON": pr_secret,
            },
        )
        assert proc.returncode == 0, proc.stderr
        assert outputs["cloud_state_changed"] == "false"
        assert not (workdir / "state" / "cloud_state.json").exists()
        assert "FAIL" in summary
        assert "feishu_error(19021)" in summary
    finally:
        srv.stop()


def test_parity_fixes_pushplus_ntfy_generic_serverchan() -> None:
    ns = _load_embedded_namespace()
    build_req = ns["_build_webhook_request"]
    event = {
        "kind": "triggered_public",
        "title": "死手已释放",
        "body": "Archive is public.",
        "severity": "critical",
        "repo": "demo-owner/demo-vault",
        "repo_url": "https://github.com/demo-owner/demo-vault",
        "remaining_hours": 0.0,
        "extra": {},
    }
    now_iso = "2026-06-04T00:00:00Z"

    # 1. PushPlus topic (chat_id) + default URL synthesis
    pp_url, _pp_hdrs, pp_raw, _ = build_req(
        "pushplus",
        {"provider": "pushplus", "token": "pp-tok-123", "chat_id": "family-group"},
        event,
        now_iso,
    )
    assert pp_url == "https://www.pushplus.plus/send"
    pp_json = json.loads(pp_raw.decode("utf-8"))
    assert pp_json["token"] == "pp-tok-123"
    assert pp_json["topic"] == "family-group"

    # 2. ntfy Bearer secret + Click + Tags + RFC2047 UTF-8 Title
    _nf_url, nf_hdrs, _nf_raw, _ = build_req(
        "ntfy",
        {"provider": "ntfy", "url": "https://ntfy.example.com/topic", "secret": "ntfy-bearer-9"},
        event,
        now_iso,
    )
    assert nf_hdrs["Authorization"] == "Bearer ntfy-bearer-9"
    assert nf_hdrs["Click"] == "https://github.com/demo-owner/demo-vault"
    assert nf_hdrs["Tags"] == "rotating_light"
    assert nf_hdrs["Priority"] == "5"
    assert nf_hdrs["Title"].startswith("=?")

    # 3. generic X-Deadman-Signature + structured mentions
    gen_secret = "generic-hmac-secret-42"
    _gn_url, gn_hdrs, gn_raw, _ = build_req(
        "generic",
        {
            "provider": "generic",
            "url": "https://hooks.example.com/dm",
            "secret": gen_secret,
            "mention_all": True,
            "mention_users": ["u1", "u2"],
        },
        event,
        now_iso,
    )
    expected_sig = hmac.new(gen_secret.encode("utf-8"), gn_raw, hashlib.sha256).hexdigest()
    assert gn_hdrs["X-Deadman-Signature"] == f"sha256={expected_sig}"
    gn_json = json.loads(gn_raw.decode("utf-8"))
    assert gn_json["mentions"] == {"all": True, "users": ["u1", "u2"]}

    # 4. serverchan sendkey URL synthesis
    sc_url, _sc_hdrs, _sc_raw, _ = build_req(
        "serverchan",
        {"provider": "serverchan", "secret": "SCT999888777"},
        event,
        now_iso,
    )
    assert sc_url == "https://sctapi.ftqq.com/SCT999888777.send"


# ---------------------------------------------------------------------------
# 4. All Cloud Webhook Mention Wire Formats & Safe Auto-Fallback
# ---------------------------------------------------------------------------


def test_cloud_webhook_mentions_wire_formats_and_fallbacks() -> None:
    ns = _load_embedded_namespace()
    build_req = ns["_build_webhook_request"]
    event = {
        "kind": "triggered_public",
        "title": "Release <Alert> & Notice",
        "body": "See repo @everyone",
        "severity": "critical",
        "repo": "demo-owner/demo-vault",
        "repo_url": "https://github.com/demo-owner/demo-vault",
        "extra": {},
    }
    now_iso = "2026-06-04T00:00:00Z"

    # --- Feishu: <at user_id="all"> + <at user_id="..."> + strip-at fallback ---
    _u, _h, fs_raw, fs_m = build_req(
        "feishu",
        {
            "provider": "feishu",
            "url": "https://open.feishu.cn/open-apis/bot/v2/hook/x",
            "mention_all": True,
            "mention_users": ["ou_abc123"],
        },
        event,
        now_iso,
    )
    assert fs_m is True
    fs_body = json.loads(fs_raw.decode("utf-8"))
    assert '<at user_id="all">所有人</at>' in fs_body["content"]["text"]
    assert '<at user_id="ou_abc123"></at>' in fs_body["content"]["text"]

    # Feishu reactive strip-at fallback on HTTP 200 code != 0
    calls: List[Dict[str, Any]] = []

    def _fake_feishu_open(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        body = json.loads(req.data.decode("utf-8"))
        calls.append(body)
        if len(calls) == 1:
            return _FakeUrllibResp(200, {"code": 11246, "msg": "at all forbidden"})
        return _FakeUrllibResp(200, {"code": 0, "msg": "ok"})

    ns["_urlopen_safe"] = _fake_feishu_open
    _lbl, ok, detail = ns["_send_webhook"](
        {
            "provider": "feishu",
            "name": "fs-fb",
            "url": "https://open.feishu.cn/open-apis/bot/v2/hook/x",
            "mention_all": True,
            "fallback_without_mention": True,
        },
        event,
        now_iso,
    )
    assert ok is True
    assert "fallback_no_mention" in detail
    assert len(calls) == 2
    assert "<at " in calls[0]["content"]["text"]
    assert "<at " not in calls[1]["content"]["text"]

    # --- DingTalk: at block + verbatim @mobile/@userid in markdown.text ---
    _u, _h, dt_raw, dt_m = build_req(
        "dingtalk",
        {
            "provider": "dingtalk",
            "url": "https://oapi.dingtalk.com/robot/send?access_token=abc",
            "mention_all": True,
            "mention_users": ["13800138000", "mobile:13900139000", "staff_alice"],
        },
        event,
        now_iso,
    )
    assert dt_m is True
    dt_body = json.loads(dt_raw.decode("utf-8"))
    assert dt_body["at"] == {
        "isAtAll": True,
        "atMobiles": ["13800138000", "13900139000"],
        "atUserIds": ["staff_alice"],
    }
    assert "@13800138000" in dt_body["markdown"]["text"]
    assert "@13900139000" in dt_body["markdown"]["text"]
    assert "@staff_alice" in dt_body["markdown"]["text"]

    # --- WeCom: auto-switch to text (<=2048 UTF-8 bytes) with mentions; markdown when off ---
    long_cjk_event = dict(event, body="归档已公开测试中文字符" * 200)
    _u, _h, wc_raw, wc_m = build_req(
        "wecom",
        {
            "provider": "wecom",
            "url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x",
            "mention_all": True,
            "mention_users": ["zhangsan", "13800138000"],
        },
        long_cjk_event,
        now_iso,
    )
    assert wc_m is True
    wc_body = json.loads(wc_raw.decode("utf-8"))
    assert wc_body["msgtype"] == "text"
    assert wc_body["text"]["mentioned_list"] == ["@all", "zhangsan"]
    assert wc_body["text"]["mentioned_mobile_list"] == ["13800138000"]
    assert len(wc_body["text"]["content"].encode("utf-8")) <= 2048

    _u, _h, wc_plain_raw, wc_plain_m = build_req(
        "wecom",
        {
            "provider": "wecom",
            "url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x",
        },
        event,
        now_iso,
    )
    assert wc_plain_m is False
    assert json.loads(wc_plain_raw.decode("utf-8"))["msgtype"] == "markdown"

    # --- Discord: top-level content + safe allowed_mentions (no 50035, parse: [] default) ---
    _u, _h, dc_raw, dc_m = build_req(
        "discord",
        {
            "provider": "discord",
            "url": "https://discord.com/api/webhooks/1/tok",
            "mention_all": True,
            "mention_users": ["123456789012345678", "role:987654321098765432"],
        },
        event,
        now_iso,
    )
    assert dc_m is True
    dc_body = json.loads(dc_raw.decode("utf-8"))
    assert "@everyone" in dc_body["content"]
    assert "<@123456789012345678>" in dc_body["content"]
    assert "<@&987654321098765432>" in dc_body["content"]
    assert dc_body["allowed_mentions"] == {
        "parse": ["everyone"],
        "users": ["123456789012345678"],
        "roles": ["987654321098765432"],
    }
    assert "users" not in dc_body["allowed_mentions"]["parse"]
    assert "roles" not in dc_body["allowed_mentions"]["parse"]

    # Mentions off -> allowed_mentions MUST be {"parse": []} to block @everyone injection!
    _u, _h, dc_off_raw, dc_off_m = build_req(
        "discord",
        {"provider": "discord", "url": "https://discord.com/api/webhooks/1/tok"},
        event,
        now_iso,
    )
    assert dc_off_m is False
    dc_off = json.loads(dc_off_raw.decode("utf-8"))
    assert dc_off["allowed_mentions"] == {"parse": []}

    # --- Telegram: HTML escape for numeric user_id + HTTP 400 plain-text fallback ---
    _u, _h, tg_raw, tg_m = build_req(
        "telegram",
        {
            "provider": "telegram",
            "url": "https://api.telegram.org/bot123:abc/sendMessage",
            "chat_id": "-10012345",
            "mention_all": True,  # ignored cleanly
            "mention_users": ["alice_user", "987654321"],
        },
        event,
        now_iso,
    )
    assert tg_m is True
    tg_body = json.loads(tg_raw.decode("utf-8"))
    assert tg_body["parse_mode"] == "HTML"
    assert '<a href="tg://user?id=987654321">@987654321</a>' in tg_body["text"]
    assert "@alice_user" in tg_body["text"]
    assert "Release &lt;Alert&gt; &amp; Notice" in tg_body["text"]

    tg_calls: List[Dict[str, Any]] = []

    def _fake_tg_open(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        body = json.loads(req.data.decode("utf-8"))
        tg_calls.append(body)
        if len(tg_calls) == 1:
            raise _make_http_error(req.full_url, 400, {"ok": False, "description": "can't parse"})
        return _FakeUrllibResp(200, {"ok": True})

    ns["_urlopen_safe"] = _fake_tg_open
    _lbl, tg_ok, tg_det = ns["_send_webhook"](
        {
            "provider": "telegram",
            "name": "tg-fb",
            "url": "https://api.telegram.org/bot123:abc/sendMessage",
            "chat_id": "-10012345",
            "mention_users": ["987654321"],
            "fallback_without_mention": True,
        },
        event,
        now_iso,
    )
    assert tg_ok is True
    assert "fallback_no_mention" in tg_det
    assert len(tg_calls) == 2
    assert tg_calls[0].get("parse_mode") == "HTML"
    assert "parse_mode" not in tg_calls[1]

    # Auth failure (HTTP 401) and timeout MUST NEVER fallback-retry!
    auth_calls = 0

    def _fake_401(req: Any, timeout: int) -> _FakeUrllibResp:
        nonlocal auth_calls
        del timeout
        auth_calls += 1
        raise _make_http_error(req.full_url, 401, {"message": "Unauthorized"})

    ns["_urlopen_safe"] = _fake_401
    _lbl, dc_401_ok, _ = ns["_send_webhook"](
        {
            "provider": "discord",
            "name": "dc-auth",
            "url": "https://discord.com/api/webhooks/1/tok",
            "mention_all": True,
        },
        event,
        now_iso,
    )
    assert dc_401_ok is False
    assert auth_calls == 1


# ---------------------------------------------------------------------------
# 5. Cloud `im_targets` Dispatch, Template Safety, & `::add-mask::` Scrubbing
# ---------------------------------------------------------------------------


def test_single_pass_template_safety_and_reachability_guard() -> None:
    ns = _load_embedded_namespace()
    render_tpl = ns["render_post_release_template"]
    is_syncable = ns["is_cloud_syncable_url"]

    rendered = render_tpl(
        "{bot_name} released at {released_at} | {repo_url} | {release_url} | "
        "{restore_guide_url} | {sealed_note} | {bot_name.__class__} | "
        "{bot_name:999999999} | {nope}",
        {
            "bot_name": "KazuBot",
            "released_at": "2026-06-04T00:00:00Z",
            "repo_url": "https://github.com/o/r",
            "release_url": "https://github.com/o/r/releases/tag/latest-backup",
            "restore_guide_url": (
                "https://github.com/o/r/releases/download/latest-backup/RESTORE-GUIDE.md"
            ),
            # Deliberately includes literal {repo_url} to verify ZERO double-expansion!
            "sealed_note": "Literal {repo_url} inside note",
        },
    )
    assert "KazuBot released at 2026-06-04T00:00:00Z" in rendered
    assert "Literal {repo_url} inside note" in rendered
    assert "{bot_name.__class__}" in rendered
    assert "{bot_name:999999999}" in rendered
    assert "{nope}" in rendered

    # Long sealed_note truncation
    truncated = render_tpl("{sealed_note}", {"sealed_note": "A" * 1200}, max_sealed_note_chars=800)
    assert len(truncated) == 803 and truncated.endswith("...")

    # Reachability guard (strict HTTPS + globally routable public host)
    for bad in (
        "",
        "http://onebot.example.com",
        "https://127.0.0.1:3002",
        "https://localhost:3002",
        "https://[::1]:3002",
        "https://192.168.1.50:3002",
        "https://10.0.0.5:3002",
        "https://172.16.0.10:3002",
        "https://100.64.10.20:3002",
        "https://169.254.169.254/latest",
        "https://[::ffff:127.0.0.1]/api",
        "https://napcat:3000",
        "https://astrbot.local/api",
        "https://bot.internal/api",
    ):
        assert is_syncable(bad, require_https=True) is False, f"Should reject {bad!r}"

    for good in (
        "https://onebot.example.com",
        "https://bot.my-domain.org:8443/onebot",
        "https://8.8.8.8:8443",
    ):
        assert is_syncable(good, require_https=True) is True, f"Should allow {good!r}"


def test_cloud_im_targets_onebot_v11_int_ids_two_layer_fallback_and_auth_no_retry() -> None:
    ns = _load_embedded_namespace()
    event = ns["build_post_release_event"](
        "zh",
        "demo-owner/demo-vault",
        "https://github.com/demo-owner/demo-vault",
        "2026-06-04T00:00:00Z",
        "Farewell note",
        bot_name="KazuBot",
    )
    now_iso = "2026-06-04T00:00:00Z"

    # 1. Non-HTTPS / private URL rejected with ZERO HTTP calls!
    called_urls: List[str] = []

    def _must_not_call(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        called_urls.append(req.full_url)
        return _FakeUrllibResp(200, {"status": "ok", "retcode": 0})

    ns["_urlopen_safe"] = _must_not_call
    _lbl, ok_priv, det_priv = ns["_send_im_target"](
        {
            "engine": "onebot_v11",
            "label": "lan-bot",
            "endpoint_url": "http://onebot.example.com",
            "target_type": "group",
            "target_id": "123456",
            "token": "secret-tok",
        },
        event,
        now_iso,
    )
    assert ok_priv is False
    assert det_priv == "insecure_or_non_public_url"
    assert called_urls == []

    # 2. Layer 1 pre-flight downgrade + Lagrange int group_id + NTQQ negative message_id
    #    + strips ?access_token= from URL and sends Bearer header ONLY!
    pf_reqs: List[Tuple[str, Dict[str, str], Dict[str, Any]]] = []

    def _fake_preflight(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        hdrs = {k.lower(): v for k, v in req.header_items()}
        body = json.loads(req.data.decode("utf-8"))
        pf_reqs.append((req.full_url, hdrs, body))
        if req.full_url.endswith("/get_group_at_all_remain"):
            return _FakeUrllibResp(
                200,
                {
                    "status": "ok",
                    "retcode": 0,
                    "data": {
                        "can_at_all": False,
                        "remain_at_all_count_for_group": 0,
                        "remain_at_all_count_for_uin": 0,
                    },
                },
            )
        return _FakeUrllibResp(
            200, {"status": "ok", "retcode": 0, "data": {"message_id": -2147483001}}
        )

    ns["_urlopen_safe"] = _fake_preflight
    _lbl, ok_pf, det_pf = ns["_send_im_target"](
        {
            "engine": "onebot_v11",
            "label": "qq-main",
            "endpoint_url": "https://onebot.example.com/api?access_token=QRY_SECRET_777",
            "target_type": "group",
            "target_id": "888888",
            "mention_all": True,
            "mention_users": ["10002"],
            "custom_message": "Hi from {bot_name}: {release_url}",
            "fallback_without_mention": True,
        },
        event,
        now_iso,
    )
    assert ok_pf is True
    assert det_pf == "sent_fallback_preflight_no_at_all"
    assert len(pf_reqs) == 2
    assert "access_token" not in pf_reqs[0][0]
    assert "access_token" not in pf_reqs[1][0]
    assert pf_reqs[1][1]["authorization"] == "Bearer QRY_SECRET_777"
    send_body = pf_reqs[1][2]
    assert type(send_body["group_id"]) is int and send_body["group_id"] == 888888
    assert send_body["auto_escape"] is False
    # Pre-flight stripped at(all), kept specific user mention (string qq!) + leading space!
    assert send_body["message"][0] == {"type": "at", "data": {"qq": "10002"}}
    assert send_body["message"][1]["type"] == "text"
    assert send_body["message"][1]["data"]["text"].startswith(" Hi from KazuBot:")
    assert "/releases/tag/latest-backup" in send_body["message"][1]["data"]["text"]

    # 3. Layer 2 reactive fallback (probe 404 -> send_group_msg retcode 100 -> retry without @all)
    l2_reqs: List[Tuple[str, Dict[str, Any]]] = []

    def _fake_layer2(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        body = json.loads(req.data.decode("utf-8"))
        l2_reqs.append((req.full_url, body))
        if req.full_url.endswith("/get_group_at_all_remain"):
            raise _make_http_error(req.full_url, 404, {"status": "failed", "retcode": 1404})
        if len(l2_reqs) == 2:
            return _FakeUrllibResp(200, {"status": "failed", "retcode": 100, "wording": "rejected"})
        return _FakeUrllibResp(200, {"status": "async", "retcode": 0, "data": {"message_id": -5}})

    ns["_urlopen_safe"] = _fake_layer2
    _lbl, ok_l2, det_l2 = ns["_send_im_target"](
        {
            "engine": "onebot_v11",
            "label": "qq-l2",
            "endpoint_url": "https://onebot.example.com",
            "token": "OB_TOK_123",
            "target_type": "group",
            "target_id": "999001",
            "mention_all": True,
            "fallback_without_mention": True,
        },
        event,
        now_iso,
    )
    assert ok_l2 is True
    assert "sent_fallback_no_at_all(orig_retcode=100)" == det_l2
    assert l2_reqs[1][1]["message"][0] == {"type": "at", "data": {"qq": "all"}}
    assert all(seg["type"] == "text" for seg in l2_reqs[2][1]["message"])

    # 4. Timeout MUST NOT fallback-retry!
    timeout_calls = 0

    def _fake_timeout(req: Any, timeout: int) -> _FakeUrllibResp:
        nonlocal timeout_calls
        del timeout
        if req.full_url.endswith("/get_group_at_all_remain"):
            raise _make_http_error(req.full_url, 404, {})
        timeout_calls += 1
        raise TimeoutError("timed out")

    ns["_urlopen_safe"] = _fake_timeout
    _lbl, ok_to, det_to = ns["_send_im_target"](
        {
            "engine": "onebot_v11",
            "label": "qq-to",
            "endpoint_url": "https://onebot.example.com",
            "token": "OB_TOK_123",
            "target_type": "group",
            "target_id": "999001",
            "mention_all": True,
            "fallback_without_mention": True,
        },
        event,
        now_iso,
    )
    assert ok_to is False
    assert det_to == "TimeoutError"
    assert timeout_calls == 1

    # 5. Private OneBot target uses /send_private_msg with integer user_id and zero @all
    priv_reqs: List[Tuple[str, Dict[str, Any]]] = []

    def _fake_priv(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        priv_reqs.append((req.full_url, json.loads(req.data.decode("utf-8"))))
        return _FakeUrllibResp(200, {"status": "ok", "retcode": 0})

    ns["_urlopen_safe"] = _fake_priv
    _lbl, ok_p, _ = ns["_send_im_target"](
        {
            "engine": "onebot_v11",
            "label": "qq-dm",
            "endpoint_url": "https://onebot.example.com",
            "token": "OB_TOK_123",
            "target_type": "private",
            "target_id": "12345678",
            "mention_all": True,
        },
        event,
        now_iso,
    )
    assert ok_p is True
    assert priv_reqs[0][0] == "https://onebot.example.com/send_private_msg"
    assert type(priv_reqs[0][1]["user_id"]) is int and priv_reqs[0][1]["user_id"] == 12345678
    assert all(seg["type"] == "text" for seg in priv_reqs[0][1]["message"])

    # 6. Auth failure (HTTP 401 / retcode 1401) MUST NEVER fallback-retry!
    ob_auth_calls = 0

    def _fake_ob_auth(req: Any, timeout: int) -> _FakeUrllibResp:
        nonlocal ob_auth_calls
        del timeout
        if req.full_url.endswith("/get_group_at_all_remain"):
            raise _make_http_error(req.full_url, 404, {})
        ob_auth_calls += 1
        return _FakeUrllibResp(200, {"status": "failed", "retcode": 1401})

    ns["_urlopen_safe"] = _fake_ob_auth
    _lbl, ok_ob_auth, det_ob_auth = ns["_send_im_target"](
        {
            "engine": "onebot_v11",
            "label": "qq-auth",
            "endpoint_url": "https://onebot.example.com",
            "token": "BAD_TOK_999",
            "target_type": "group",
            "target_id": "999001",
            "mention_all": True,
            "fallback_without_mention": True,
        },
        event,
        now_iso,
    )
    assert ok_ob_auth is False
    assert "1401" in det_ob_auth
    assert ob_auth_calls == 1

    # 7. Cascading Layer 2 fallback: @all + @user fails -> @user fails -> plain text succeeds!
    cascade_payloads: List[Dict[str, Any]] = []

    def _fake_cascade(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        if req.full_url.endswith("/get_group_at_all_remain"):
            raise _make_http_error(req.full_url, 404, {})
        body = json.loads(req.data.decode("utf-8"))
        cascade_payloads.append(body)
        if len(cascade_payloads) < 3:
            return _FakeUrllibResp(200, {"status": "failed", "retcode": 1200})
        return _FakeUrllibResp(200, {"status": "ok", "retcode": 0})

    ns["_urlopen_safe"] = _fake_cascade
    _lbl, ok_cas, det_cas = ns["_send_im_target"](
        {
            "engine": "onebot_v11",
            "label": "qq-cas",
            "endpoint_url": "https://onebot.example.com",
            "token": "OB_TOK_123",
            "target_type": "group",
            "target_id": "999001",
            "mention_all": True,
            "mention_users": ["10002"],
            "fallback_without_mention": True,
        },
        event,
        now_iso,
    )
    assert ok_cas is True
    assert det_cas == "sent_fallback_plain_text(orig_retcode=1200)"
    assert len(cascade_payloads) == 3
    assert cascade_payloads[0]["message"][0] == {"type": "at", "data": {"qq": "all"}}
    assert cascade_payloads[1]["message"][0] == {"type": "at", "data": {"qq": "10002"}}
    assert all(seg["type"] == "text" for seg in cascade_payloads[2]["message"])


def test_cloud_im_targets_astrbot_openapi_and_add_mask_secret_scrubbing(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    ns = _load_embedded_namespace()
    event = ns["build_post_release_event"](
        "en",
        "demo-owner/demo-vault",
        "https://github.com/demo-owner/demo-vault",
        "2026-06-04T00:00:00Z",
        "Note body",
        bot_name="KazuBot",
    )
    now_iso = "2026-06-04T00:00:00Z"

    secret_api_key = "abk_TOPSECRET_OPENAPI_KEY_998877"
    secret_endpoint = "https://astrbot.secret-host.example.com/custom-path"
    captured: List[Tuple[str, Dict[str, str], Dict[str, Any]]] = []

    def _fake_astrbot_err(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        hdrs = {k.lower(): v for k, v in req.header_items()}
        body = json.loads(req.data.decode("utf-8"))
        captured.append((req.full_url, hdrs, body))
        # Echo both secret key & endpoint in upstream error message to prove scrubbing!
        return _FakeUrllibResp(
            200,
            {
                "status": "error",
                "message": f"bad token {secret_api_key} at {secret_endpoint}",
            },
        )

    ns["_urlopen_safe"] = _fake_astrbot_err
    monkeypatch.setenv("GITHUB_ACTIONS", "true")

    _lbl, ok, detail = ns["_send_im_target"](
        {
            "engine": "astrbot_openapi",
            "label": "discord-bridge",
            "endpoint_url": secret_endpoint,
            "token": secret_api_key,
            "target_type": "group",
            "target_id": "discord_main:GroupMessage:555666",
            "platform_type": "discord",
            "mention_all": True,
            "mention_users": ["123456789"],
            "custom_message": "{bot_name} backup ready: {restore_guide_url}",
        },
        event,
        now_iso,
    )
    out = capsys.readouterr().out
    # In GitHub Actions, ::add-mask:: MUST be emitted for extracted token & URL!
    assert f"::add-mask::{secret_api_key}" in out
    assert f"::add-mask::{secret_endpoint}" in out
    # Error detail MUST scrub both the raw token and endpoint URL!
    assert ok is False
    assert secret_api_key not in detail
    assert secret_endpoint not in detail
    assert "***" in detail

    # Verify normalized AstrBot OpenAPI wire request
    assert len(captured) == 1
    req_url, req_hdrs, req_body = captured[0]
    assert req_url == f"{secret_endpoint}/api/v1/im/messages"
    assert req_hdrs["x-api-key"] == secret_api_key
    assert req_hdrs["authorization"] == f"Bearer {secret_api_key}"
    assert req_body["umo"] == "discord_main:GroupMessage:555666"
    assert req_body["unified_msg_origin"] == "discord_main:GroupMessage:555666"
    msg_text = req_body["message"][0]["text"]
    assert msg_text.startswith("@everyone <@123456789> KazuBot backup ready:")
    assert "RESTORE-GUIDE.md" in msg_text

    # When GITHUB_ACTIONS is unset (local execution), NEVER print raw token even as ::add-mask::!
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    ns["_send_im_target"](
        {
            "engine": "astrbot_openapi",
            "label": "local-test",
            "endpoint_url": secret_endpoint,
            "token": secret_api_key,
            "target_type": "group",
            "target_id": "aiocqhttp:GroupMessage:777",
        },
        event,
        now_iso,
    )
    local_out = capsys.readouterr().out
    assert secret_api_key not in local_out
    assert secret_endpoint not in local_out


# ---------------------------------------------------------------------------
# 6. Wave 3B Cloud Workflow Security & Parity Regressions (P1-6, P2-7..10)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pf_response",
    [
        ("http", 401, {"message": "Unauthorized"}),
        ("http", 403, {"message": "Forbidden"}),
        ("json", 200, {"status": "failed", "retcode": 1401, "wording": "bad token"}),
        ("json", 200, {"status": "failed", "retcode": 1403, "wording": "forbidden"}),
    ],
)
def test_cloud_onebot_layer1_auth_failure_aborts_without_sending_group_msg(
    pf_response: Tuple[str, int, Dict[str, Any]],
) -> None:
    ns = _load_embedded_namespace()
    event = ns["build_post_release_event"](
        "zh",
        "demo-owner/demo-vault",
        "https://github.com/demo-owner/demo-vault",
        "2026-06-04T00:00:00Z",
        "Note",
    )
    called_urls: List[str] = []

    def _fake_open(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        called_urls.append(req.full_url)
        kind, status, body = pf_response
        if kind == "http":
            raise _make_http_error(req.full_url, status, body)
        return _FakeUrllibResp(status, body)

    ns["_urlopen_safe"] = _fake_open
    _lbl, ok, detail = ns["_send_im_target"](
        {
            "engine": "onebot_v11",
            "label": "qq-auth-pf",
            "endpoint_url": "https://onebot.example.com",
            "token": "OB_AUTH_SECRET_999",
            "target_type": "group",
            "target_id": "888888",
            "mention_all": True,
            "fallback_without_mention": True,
        },
        event,
        "2026-06-04T00:00:00Z",
    )
    assert ok is False
    assert detail.startswith("onebot_auth_failed:")
    assert "OB_AUTH_SECRET_999" not in detail
    assert len(called_urls) == 1
    assert called_urls[0].endswith("/get_group_at_all_remain")


@pytest.mark.parametrize(
    "raw_body",
    [
        b"",
        b"   ",
        b"not json",
        b"[]",
        b'{"status": "ok"}',
        b'{"status": "ok", "retcode": false}',
        b'{"status": "ok", "retcode": "bad"}',
        b'{"retcode": 0}',
    ],
)
def test_cloud_check_onebot_response_rejects_empty_invalid_or_missing_retcode(
    raw_body: bytes,
) -> None:
    ns = _load_embedded_namespace()
    ok, _rc, no_retry, _detail = ns["_check_onebot_response"](200, raw_body)
    assert ok is False
    assert no_retry is True


@pytest.mark.parametrize(
    "obfuscated_url",
    [
        "https://127.1:3000/onebot",
        "https://0177.0.0.1:3000/onebot",
        "https://0x7f.0.0.1:3000/onebot",
        "https://192.168.1:3000/onebot",
        "https://2130706433:3000/onebot",
        "https://0x7f000001/onebot",
        "https://127.0.0.01/onebot",
        "https://192.0.2.1/onebot",
        "https://224.0.0.1/onebot",
        "https://[fe80::1%eth0]:3000/onebot",
        "https://[fc00::1]:3000/onebot",
    ],
)
def test_cloud_is_cloud_syncable_url_rejects_shorthand_octal_hex_and_non_global_ips(
    obfuscated_url: str,
) -> None:
    ns = _load_embedded_namespace()
    assert ns["is_cloud_syncable_url"](obfuscated_url, require_https=True) is False
    assert ns["is_cloud_syncable_url"](obfuscated_url, require_https=False) is False


def test_cloud_webhook_wecom_dingtalk_prefixes_and_custom_message_no_redundant_title() -> None:
    ns = _load_embedded_namespace()
    build_req = ns["_build_webhook_request"]
    event = ns["build_post_release_event"](
        "zh",
        "demo-owner/demo-vault",
        "https://github.com/demo-owner/demo-vault",
        "2026-06-04T00:00:00Z",
        "Farewell text",
        bot_name="MyBot",
    )
    now_iso = "2026-06-04T00:00:00Z"
    title = event["title"]

    # 1. WeCom strips userid:/user: prefixes cleanly + custom_message has NO redundant title
    _u, _h, wc_raw, _ = build_req(
        "wecom",
        {
            "provider": "wecom",
            "url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k",
            "mention_users": ["userid:alice", "user:bob", "mobile:13800138000"],
            "custom_message": "Custom goodbye from {bot_name}",
        },
        event,
        now_iso,
    )
    wc_body = json.loads(wc_raw.decode("utf-8"))
    assert wc_body["msgtype"] == "text"
    assert wc_body["text"]["mentioned_list"] == ["alice", "bob"]
    assert wc_body["text"]["mentioned_mobile_list"] == ["13800138000"]
    assert wc_body["text"]["content"] == "Custom goodbye from MyBot"
    assert title not in wc_body["text"]["content"]

    # WeCom markdown mode with custom_message also omits redundant title
    _u, _h, wc_md_raw, _ = build_req(
        "wecom",
        {
            "provider": "wecom",
            "url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k",
            "custom_message": "Only custom markdown for {bot_name}",
        },
        event,
        now_iso,
    )
    wc_md = json.loads(wc_md_raw.decode("utf-8"))
    assert wc_md["msgtype"] == "markdown"
    assert wc_md["markdown"]["content"] == "Only custom markdown for MyBot"

    # 2. DingTalk supports user: prefix + custom_message omits redundant title
    _u, _h, dt_raw, _ = build_req(
        "dingtalk",
        {
            "provider": "dingtalk",
            "url": "https://oapi.dingtalk.com/robot/send?access_token=t",
            "mention_users": ["user:charlie", "userid:dave"],
            "custom_message": "Custom DT for {bot_name}",
        },
        event,
        now_iso,
    )
    dt_body = json.loads(dt_raw.decode("utf-8"))
    assert dt_body["at"]["atUserIds"] == ["charlie", "dave"]
    assert dt_body["markdown"]["text"].startswith("Custom DT for MyBot")
    assert title not in dt_body["markdown"]["text"]

    # 3. Discord, Telegram, Feishu custom_message omit redundant title
    _u, _h, dc_raw, _ = build_req(
        "discord",
        {
            "provider": "discord",
            "url": "https://discord.com/api/webhooks/1/tok",
            "mention_users": ["user:12345"],
            "custom_message": "Custom DC for {bot_name}",
        },
        event,
        now_iso,
    )
    dc_body = json.loads(dc_raw.decode("utf-8"))
    assert dc_body["content"] == "<@12345> Custom DC for MyBot"
    assert title not in dc_body["content"]

    _u, _h, tg_raw, _ = build_req(
        "telegram",
        {
            "provider": "telegram",
            "url": "https://api.telegram.org/bot123:tok/sendMessage",
            "chat_id": "-1001",
            "custom_message": "Custom TG for {bot_name}",
        },
        event,
        now_iso,
    )
    tg_body = json.loads(tg_raw.decode("utf-8"))
    assert tg_body["text"] == "Custom TG for MyBot"

    _u, _h, fs_raw, _ = build_req(
        "feishu",
        {
            "provider": "feishu",
            "url": "https://open.feishu.cn/open-apis/bot/v2/hook/x",
            "custom_message": "Custom FS for {bot_name}",
        },
        event,
        now_iso,
    )
    fs_body = json.loads(fs_raw.decode("utf-8"))
    assert fs_body["content"]["text"] == "Custom FS for MyBot"


def test_cloud_astrbot_openapi_discord_roles_and_http_400_fallback() -> None:
    ns = _load_embedded_namespace()
    event = ns["build_post_release_event"](
        "en",
        "demo-owner/demo-vault",
        "https://github.com/demo-owner/demo-vault",
        "2026-06-04T00:00:00Z",
        "Note body",
        bot_name="MyBot",
    )
    now_iso = "2026-06-04T00:00:00Z"

    sent_texts: List[str] = []

    def _fake_400_then_200(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        body = json.loads(req.data.decode("utf-8"))
        sent_texts.append(body["message"][0]["text"])
        if len(sent_texts) == 1:
            raise _make_http_error(req.full_url, 400, {"status": "error", "message": "bad mention"})
        return _FakeUrllibResp(200, {"status": "ok"})

    ns["_urlopen_safe"] = _fake_400_then_200
    _lbl, ok, detail = ns["_send_im_target"](
        {
            "engine": "astrbot_openapi",
            "label": "dc-roles",
            "endpoint_url": "https://astrbot.example.com",
            "token": "abk_test_key",
            "target_type": "group",
            "target_id": "discord:GroupMessage:555",
            "platform_type": "discord",
            "mention_all": True,
            "mention_users": ["role:999888", "<@!111222>", "<@&777666>", "user:333444"],
            "custom_message": "Hello {bot_name}",
            "fallback_without_mention": True,
        },
        event,
        now_iso,
    )
    assert ok is True
    assert "fallback_no_mention" in detail
    assert len(sent_texts) == 2
    assert "@everyone" in sent_texts[0]
    assert "<@111222>" in sent_texts[0]
    assert "<@333444>" in sent_texts[0]
    assert "<@&999888>" in sent_texts[0]
    assert "<@&777666>" in sent_texts[0]
    # Second call stripped all mentions cleanly
    assert sent_texts[1] == "Hello MyBot"

    # HTTP 401 MUST NOT fallback-retry!
    auth_calls = 0

    def _fake_401(req: Any, timeout: int) -> _FakeUrllibResp:
        nonlocal auth_calls
        del timeout
        auth_calls += 1
        raise _make_http_error(req.full_url, 401, {"message": "Unauthorized"})

    ns["_urlopen_safe"] = _fake_401
    _lbl, ok_401, _ = ns["_send_im_target"](
        {
            "engine": "astrbot_openapi",
            "label": "dc-401",
            "endpoint_url": "https://astrbot.example.com",
            "token": "abk_test_key",
            "target_type": "group",
            "target_id": "discord:GroupMessage:555",
            "platform_type": "discord",
            "mention_all": True,
            "fallback_without_mention": True,
        },
        event,
        now_iso,
    )
    assert ok_401 is False
    assert auth_calls == 1


def test_sealed_note_no_double_truncation_local_and_cloud(tmp_path: Path) -> None:
    from astrbot_deadman.core.notifier import (
        build_template_variables,
        render_post_release_template,
    )

    # Specifically crafted with spaces at 798..801 to trigger the old double-truncation bug!
    long_note = ("A" * 798) + "   " + ("B" * 250)

    # 1. Local controller._build_post_release_event + notifier.render_post_release_template
    t0 = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    t_trig = t0 + timedelta(hours=74)
    gh = _CloudStateGitHubSync(clock=_FakeClock(t_trig))
    ctrl, _, _ = _setup_ready_controller(
        tmp_path,
        t0=t0,
        t_now=t_trig,
        gh=gh,
        post_release_channels=[],
        sealed_note_text=long_note,
    )
    local_ev = ctrl._build_post_release_event(_iso_utc(t_trig))
    assert local_ev.extra["sealed_note"] == long_note
    local_rendered = render_post_release_template(
        "{sealed_note}", build_template_variables(local_ev)
    )
    assert len(local_rendered) <= 800
    assert local_rendered.endswith("…")
    assert not local_rendered.endswith(".…")
    assert "...." not in local_rendered

    # 2. Cloud deadman-watch.yml build_post_release_event + render_post_release_template
    ns = _load_embedded_namespace()
    cloud_ev = ns["build_post_release_event"](
        "zh",
        "demo-owner/demo-vault",
        "https://github.com/demo-owner/demo-vault",
        "2026-06-04T00:00:00Z",
        long_note,
    )
    assert cloud_ev["extra"]["sealed_note"] == long_note
    cloud_vars = ns["_extract_template_vars"](cloud_ev, "2026-06-04T00:00:00Z")
    cloud_rendered = ns["render_post_release_template"]("{sealed_note}", cloud_vars)
    assert cloud_rendered == ("A" * 798) + "..."
    assert "...." not in cloud_rendered


def test_cloud_strip_token_query_and_onebot_bool_nonpositive_validation() -> None:
    ns = _load_embedded_namespace()

    # ?token= stripped alongside ?access_token=
    cleaned, tok = ns["_strip_access_token_query"](
        "https://onebot.example.com/api?foo=1&token=SECRET_TOK_123&bar=2"
    )
    assert tok == "SECRET_TOK_123"
    assert "SECRET_TOK_123" not in cleaned
    assert "token=" not in cleaned
    assert "foo=1" in cleaned and "bar=2" in cleaned

    event = ns["build_post_release_event"](
        "zh",
        "demo-owner/demo-vault",
        "https://github.com/demo-owner/demo-vault",
        "2026-06-04T00:00:00Z",
        "Note",
    )

    # Reject bool and <= 0 target_id
    for bad_tid in (True, False, 0, -1, "0", "-5", "abc"):
        _lbl, ok, det = ns["_send_im_target"](
            {
                "engine": "onebot_v11",
                "label": "bad-tid",
                "endpoint_url": "https://onebot.example.com",
                "target_type": "group",
                "target_id": bad_tid,
            },
            event,
            "2026-06-04T00:00:00Z",
        )
        assert ok is False and det == "invalid_target_id"

    # Reject bool and <= 0 mention_users AND ignore bool remain_at_all_count_for_group!
    sent_bodies: List[Dict[str, Any]] = []

    def _fake_ob(req: Any, timeout: int) -> _FakeUrllibResp:
        del timeout
        body = json.loads(req.data.decode("utf-8"))
        if req.full_url.endswith("/get_group_at_all_remain"):
            return _FakeUrllibResp(
                200,
                {
                    "status": "ok",
                    "retcode": 0,
                    "data": {
                        "can_at_all": True,
                        "remain_at_all_count_for_group": False,
                        "remain_at_all_count_for_uin": True,
                    },
                },
            )
        sent_bodies.append(body)
        return _FakeUrllibResp(200, {"status": "ok", "retcode": 0, "data": {"message_id": 1}})

    ns["_urlopen_safe"] = _fake_ob
    _lbl, ok_v, _ = ns["_send_im_target"](
        {
            "engine": "onebot_v11",
            "label": "filter-uids",
            "endpoint_url": "https://onebot.example.com/?token=QRY_TOK_888",
            "target_type": "group",
            "target_id": 123456,
            "mention_all": True,
            "mention_users": [True, False, 0, "0", "@0", -10, "10001", "@10001", "10002"],
        },
        event,
        "2026-06-04T00:00:00Z",
    )
    assert ok_v is True
    assert len(sent_bodies) == 1
    at_qqs = [s["data"]["qq"] for s in sent_bodies[0]["message"] if s["type"] == "at"]
    # False remain_at_all_count_for_group was NOT misread as int <= 0, and 0/bool UIDs dropped!
    assert at_qqs == ["all", "10001", "10002"]
