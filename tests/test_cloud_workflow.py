"""Comprehensive unit & integration tests for the cloud watchdog workflow and renderer."""

from __future__ import annotations

import base64
import email
import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import socketserver
import subprocess
import sys
import threading
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest
import yaml

from astrbot_deadman.core.models import CloudState, HeartbeatState
from astrbot_deadman.templates import (
    ALLOWED_COMMIT_MESSAGES,
    DEFAULT_WORKFLOW_PATH,
    MAX_MOBILE_DESCRIPTION_LEN,
    PEAK_CRON_MINUTES,
    PINNED_CHECKOUT_ACTION,
    SUPPORTED_INTERVAL_HOURS,
    build_cron_expression,
    estimate_monthly_actions_minutes,
    extract_embedded_python,
    load_default_workflow_template,
    render_deadman_workflow,
    validate_workflow_yaml,
)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_github_output(path: Path) -> Dict[str, str]:
    outputs: Dict[str, str] = {}
    if not path.is_file():
        return outputs
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, val = line.split("=", 1)
            outputs[key] = val
    return outputs


class _MockCloudServer:
    """Thread-safe local HTTP server mocking GitHub REST API and webhook endpoints."""

    def __init__(
        self,
        *,
        repo_private: bool = True,
        pat_expiration_header: Optional[str] = None,
        repo_get_status: int = 200,
    ) -> None:
        self.repo_private = repo_private
        self.pat_expiration_header = pat_expiration_header
        self.repo_get_status = repo_get_status
        self.lock = threading.Lock()
        self.github_requests: List[Dict[str, Any]] = []
        self.webhook_requests: List[Dict[str, Any]] = []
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

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _send_json(
                self,
                status: int,
                payload: Dict[str, Any],
                extra_headers: Optional[Dict[str, str]] = None,
            ) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                with outer.lock:
                    outer.github_requests.append(
                        {
                            "method": "GET",
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                        }
                    )
                    extra: Dict[str, str] = {}
                    if outer.pat_expiration_header:
                        extra["github-authentication-token-expiration"] = (
                            outer.pat_expiration_header
                        )
                    if outer.repo_get_status != 200:
                        self._send_json(
                            outer.repo_get_status, {"message": "error"}, extra_headers=extra
                        )
                        return
                    self._send_json(
                        200,
                        {"full_name": "demo-owner/demo-vault", "private": outer.repo_private},
                        extra_headers=extra,
                    )

            def do_PATCH(self) -> None:  # noqa: N802
                raw = self._read_body()
                body = json.loads(raw.decode("utf-8")) if raw else {}
                with outer.lock:
                    outer.github_requests.append(
                        {
                            "method": "PATCH",
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": body,
                        }
                    )
                    if "private" in body:
                        outer.repo_private = bool(body["private"])
                    self._send_json(
                        200,
                        {"full_name": "demo-owner/demo-vault", "private": outer.repo_private},
                    )

            def do_POST(self) -> None:  # noqa: N802
                raw = self._read_body()
                parsed_body: Any
                try:
                    parsed_body = json.loads(raw.decode("utf-8"))
                except Exception:
                    parsed_body = raw.decode("utf-8", errors="replace")
                with outer.lock:
                    outer.webhook_requests.append(
                        {
                            "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()},
                            "body": parsed_body,
                        }
                    )
                self._send_json(200, {"ok": True})

        class ReusableThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._httpd = ReusableThreadingServer(("127.0.0.1", 0), Handler)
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


@pytest.fixture
def extracted_script_path(tmp_path: Path) -> Path:
    """Extract the real embedded Python script from deadman-watch.yml to an executable file."""
    script_code = extract_embedded_python(load_default_workflow_template())
    script_file = tmp_path / "extracted_watchdog.py"
    script_file.write_text(script_code, encoding="utf-8")
    return script_file


def _run_embedded_watchdog(
    script_path: Path,
    workdir: Path,
    *,
    env_overrides: Optional[Dict[str, str]] = None,
) -> Tuple[subprocess.CompletedProcess[str], Dict[str, str], str]:
    output_file = workdir / "github_output.txt"
    summary_file = workdir / "github_summary.md"
    if output_file.exists():
        output_file.unlink()
    if summary_file.exists():
        summary_file.unlink()

    env = dict(os.environ)
    # Strip inherited runner env; ::add-mask:: under GITHUB_ACTIONS=true is explicitly
    # covered in tests/test_v12_cloud_dedup.py.
    env.pop("GITHUB_ACTIONS", None)
    env.update(
        {
            "EVENT_NAME": "schedule",
            "INPUT_ACTION": "",
            "INPUT_NOTE": "",
            "ACTOR": "demo-owner",
            "GITHUB_REPOSITORY": "demo-owner/demo-vault",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_OUTPUT": str(output_file),
            "GITHUB_STEP_SUMMARY": str(summary_file),
            "WORKFLOW_LANG": "zh",
            "RELEASE_TOKEN": "",
            "DEADMAN_RELEASE_TOKEN": "",
            "DEADMAN_CLOUD_NOTIFY_JSON": "",
            "DEADMAN_POST_RELEASE_JSON": "",
            "LAST_COMMIT_EPOCH": str(
                int((datetime.now(timezone.utc) - timedelta(days=2)).timestamp())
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
    outputs = _parse_github_output(output_file)
    summary = summary_file.read_text(encoding="utf-8") if summary_file.is_file() else ""
    return proc, outputs, summary


def _write_state(workdir: Path, name: str, payload: Dict[str, Any]) -> Path:
    path = workdir / "state" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def _read_state(workdir: Path, name: str) -> Dict[str, Any]:
    return json.loads((workdir / "state" / name).read_text(encoding="utf-8"))


def test_default_template_yaml_and_hardening_contracts() -> None:
    raw_yaml = load_default_workflow_template()
    assert DEFAULT_WORKFLOW_PATH.is_file()

    parsed = validate_workflow_yaml(raw_yaml)
    assert isinstance(parsed, dict)
    assert parsed["permissions"] == {"contents": "write"}
    assert parsed["concurrency"]["cancel-in-progress"] is False

    on_section = parsed.get("on") or parsed.get(True)
    assert isinstance(on_section, dict)
    dispatch_inputs = on_section["workflow_dispatch"]["inputs"]
    assert set(dispatch_inputs.keys()) == {"action", "note"}
    for input_name, spec in dispatch_inputs.items():
        desc = spec["description"]
        assert 1 <= len(desc) <= MAX_MOBILE_DESCRIPTION_LEN, (
            f"Mobile description too long for {input_name}: {desc!r}"
        )

    assert dispatch_inputs["action"]["default"] == "keepalive - 重置计时"
    assert dispatch_inputs["action"]["options"] == [
        "keepalive - 重置计时",
        "pause - 暂停监控",
        "resume - 恢复监控",
        "check - 仅查状态",
    ]

    steps = parsed["jobs"]["watch"]["steps"]
    checkout_steps = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert len(checkout_steps) == 1
    assert checkout_steps[0]["uses"] == PINNED_CHECKOUT_ACTION
    assert re.match(r"^actions/checkout@[0-9a-f]{40}$", checkout_steps[0]["uses"])

    # Security hardening: ZERO ${{ ... }} interpolation inside any run: block!
    for step in steps:
        run_block = step.get("run")
        if isinstance(run_block, str):
            assert "${{" not in run_block
            assert "${{ github.event.inputs" not in run_block

    commit_step = steps[-1]
    assert "git pull --rebase --autostash" in commit_step["run"]
    for allowed_msg in ALLOWED_COMMIT_MESSAGES:
        assert allowed_msg in commit_step["run"]

    script = extract_embedded_python(raw_yaml)
    compile(script, "deadman-watch.yml", "exec")

    # Unified defaults across TimingConfig, HeartbeatState, and deadman-watch.yml
    from astrbot_deadman.core.config import TimingConfig

    ns: Dict[str, Any] = {}
    exec(compile(script, "deadman-watch.yml", "exec"), ns)
    default_hb = ns["DEFAULT_HEARTBEAT"]
    timing = TimingConfig()
    model_hb = HeartbeatState()
    assert default_hb["popup_seconds"] == model_hb.popup_seconds == timing.popup_seconds == 300
    assert (
        default_hb["cloud_grace_minutes"]
        == model_hb.cloud_grace_minutes
        == timing.cloud_grace_minutes
        == 15
    )


def test_renderer_supports_intervals_languages_and_validation() -> None:
    # Default rendering matches bundled template verbatim when minute_offset=23.
    rendered_default = render_deadman_workflow(
        workflow_name="AstrBot 死手控制",
        interval_hours=3,
        minute_offset=23,
        lang="zh",
    )
    assert rendered_default == load_default_workflow_template()

    # Supported intervals and monthly minute estimates.
    expected_estimates = {1: 720, 3: 240, 6: 120, 12: 60}
    for interval in SUPPORTED_INTERVAL_HOURS:
        assert estimate_monthly_actions_minutes(interval) == expected_estimates[interval]
        cron = build_cron_expression(interval_hours=interval, minute_offset=23)
        expected_cron = "23 * * * *" if interval == 1 else f"23 */{interval} * * *"
        assert cron == expected_cron

    # Randomized minute_offset never hits :00/:15/:30/:45 peak minutes.
    for _ in range(50):
        cron = build_cron_expression(interval_hours=3, minute_offset=None)
        minute = int(cron.split()[0])
        assert 1 <= minute <= 59
        assert minute not in PEAK_CRON_MINUTES

    # Peak minute_offset explicitly supplied is shifted off-peak.
    for peak in PEAK_CRON_MINUTES:
        cron = build_cron_expression(interval_hours=6, minute_offset=peak)
        minute = int(cron.split()[0])
        assert minute not in PEAK_CRON_MINUTES

    # English rendering + quote escaping in workflow_name.
    rendered_en = render_deadman_workflow(
        workflow_name="Owner's Continuity Watch",
        interval_hours=6,
        minute_offset=17,
        lang="en",
    )
    parsed_en = yaml.safe_load(rendered_en)
    assert parsed_en["name"] == "Owner's Continuity Watch"
    on_en = parsed_en.get("on") or parsed_en.get(True)
    assert on_en["schedule"] == [{"cron": "17 */6 * * *"}]
    inputs_en = on_en["workflow_dispatch"]["inputs"]
    assert inputs_en["action"]["description"] == "Action"
    assert inputs_en["note"]["description"] == "Note"
    assert len(inputs_en["action"]["description"]) <= MAX_MOBILE_DESCRIPTION_LEN
    assert len(inputs_en["note"]["description"]) <= MAX_MOBILE_DESCRIPTION_LEN

    # Validation errors on bad arguments.
    with pytest.raises(ValueError):
        render_deadman_workflow(interval_hours=2)
    with pytest.raises(ValueError):
        render_deadman_workflow(minute_offset=60)
    with pytest.raises(ValueError):
        render_deadman_workflow(lang="jp")
    with pytest.raises(ValueError):
        render_deadman_workflow(workflow_name="Bad\nInjected: true")
    with pytest.raises(ValueError):
        estimate_monthly_actions_minutes(4)


def test_mobile_and_bare_dispatch_actions(
    extracted_script_path: Path, tmp_path: Path
) -> None:
    workdir = tmp_path / "repo_dispatch"
    workdir.mkdir()
    old_alive = _iso_utc(datetime.now(timezone.utc) - timedelta(hours=30))
    future_snooze = _iso_utc(datetime.now(timezone.utc) + timedelta(hours=10))
    _write_state(
        workdir,
        "heartbeat.json",
        HeartbeatState(
            armed=True,
            paused=False,
            last_alive_utc=old_alive,
            snooze_until_utc=future_snooze,
            last_backup_audit_passed=True,
        ).to_dict(),
    )

    # 1. Mobile keepalive with bilingual option + malicious multiline note injection attempt.
    proc, outputs, _summary = _run_embedded_watchdog(
        extracted_script_path,
        workdir,
        env_overrides={
            "EVENT_NAME": "workflow_dispatch",
            "INPUT_ACTION": "keepalive - 重置计时",
            "INPUT_NOTE": "ok\ncommit_message=evil\nstate_changed=false",
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs["state_changed"] == "true"
    assert outputs["heartbeat_changed"] == "true"
    assert outputs["cloud_state_changed"] == "false"
    assert outputs["commit_message"] == "chore(deadman): cloud keepalive [skip ci]"
    assert outputs["commit_message"] in ALLOWED_COMMIT_MESSAGES
    hb = HeartbeatState.from_dict(_read_state(workdir, "heartbeat.json"))
    assert hb.last_alive_utc != old_alive
    assert hb.snooze_until_utc is None
    assert not (workdir / "state" / "cloud_state.json").exists()

    # 2. Mobile pause sets paused=True and paused_updated_at_utc without altering last_alive_utc.
    alive_before_pause = hb.last_alive_utc
    proc, outputs, _summary = _run_embedded_watchdog(
        extracted_script_path,
        workdir,
        env_overrides={
            "EVENT_NAME": "workflow_dispatch",
            "INPUT_ACTION": "pause - 暂停监控",
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs["heartbeat_changed"] == "true"
    assert outputs["commit_message"] == "chore(deadman): pause watch [skip ci]"
    hb_paused = HeartbeatState.from_dict(_read_state(workdir, "heartbeat.json"))
    assert hb_paused.paused is True
    assert hb_paused.paused_updated_at_utc is not None
    assert hb_paused.last_alive_utc == alive_before_pause

    # 3. Mobile resume sets paused=False and updates paused_updated_at_utc.
    proc, outputs, _summary = _run_embedded_watchdog(
        extracted_script_path,
        workdir,
        env_overrides={
            "EVENT_NAME": "workflow_dispatch",
            "INPUT_ACTION": "resume - 恢复监控",
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs["heartbeat_changed"] == "true"
    assert outputs["commit_message"] == "chore(deadman): resume watch [skip ci]"
    hb_resumed = HeartbeatState.from_dict(_read_state(workdir, "heartbeat.json"))
    assert hb_resumed.paused is False
    assert hb_resumed.paused_updated_at_utc is not None

    # 4. Mobile check is strictly read-only.
    before_bytes = (workdir / "state" / "heartbeat.json").read_bytes()
    proc, outputs, summary = _run_embedded_watchdog(
        extracted_script_path,
        workdir,
        env_overrides={
            "EVENT_NAME": "workflow_dispatch",
            "INPUT_ACTION": "check - 仅查状态",
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs["state_changed"] == "false"
    assert (workdir / "state" / "heartbeat.json").read_bytes() == before_bytes
    assert "Deadman Cloud Watchdog Summary" in summary

    # 5. Legacy bare CLI/API 'keepalive' works identically.
    proc, outputs, _summary = _run_embedded_watchdog(
        extracted_script_path,
        workdir,
        env_overrides={
            "EVENT_NAME": "workflow_dispatch",
            "INPUT_ACTION": "keepalive",
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs["state_changed"] == "true"
    assert outputs["commit_message"] == "chore(deadman): cloud keepalive [skip ci]"

    # 6. Unsupported action fails closed with non-zero exit.
    proc, _outputs, _summary = _run_embedded_watchdog(
        extracted_script_path,
        workdir,
        env_overrides={
            "EVENT_NAME": "workflow_dispatch",
            "INPUT_ACTION": "destroy - bad",
        },
    )
    assert proc.returncode != 0


@pytest.mark.parametrize(
    "case_name,hb_overrides,token",
    [
        ("armed_false", {"armed": False}, "test-token-safe"),
        ("paused_true", {"paused": True}, "test-token-safe"),
        (
            "snoozed_active",
            {"snooze_until_utc": _iso_utc(datetime.now(timezone.utc) + timedelta(hours=6))},
            "test-token-safe",
        ),
        ("snooze_corrupt_fail_closed", {"snooze_until_utc": "not-a-timestamp"}, "test-token-safe"),
        ("audit_failed", {"last_backup_audit_passed": False}, "test-token-safe"),
        ("missing_last_alive", {"last_alive_utc": None}, "test-token-safe"),
        ("missing_release_token", {}, ""),
        ("already_trigger_locked", {"trigger_locked": True}, "test-token-safe"),
    ],
)
def test_safety_gates_block_public_release(
    extracted_script_path: Path,
    tmp_path: Path,
    case_name: str,
    hb_overrides: Dict[str, Any],
    token: str,
) -> None:
    server = _MockCloudServer(repo_private=True)
    server.start()
    try:
        workdir = tmp_path / f"gate_{case_name}"
        workdir.mkdir()
        base_hb = HeartbeatState(
            armed=True,
            paused=False,
            warning_hours=48.0,
            trigger_hours=72.0,
            cloud_grace_minutes=30,
            last_alive_utc=_iso_utc(datetime.now(timezone.utc) - timedelta(hours=100)),
            last_backup_audit_passed=True,
        ).to_dict()
        base_hb.update(hb_overrides)
        _write_state(workdir, "heartbeat.json", base_hb)

        notify_cfg = json.dumps(
            {"webhooks": [{"provider": "generic", "name": "ops", "url": f"{server.base_url}/wh"}]}
        )
        proc, outputs, _summary = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": token,
                "DEADMAN_CLOUD_NOTIFY_JSON": notify_cfg,
                "DEADMAN_POST_RELEASE_JSON": notify_cfg,
            },
        )
        assert proc.returncode == 0, proc.stderr
        patch_calls = [r for r in server.github_requests if r["method"] == "PATCH"]
        assert patch_calls == [], f"Safety gate {case_name} unexpectedly sent PATCH!"
        assert server.repo_private is True
        assert outputs["heartbeat_changed"] == "false"
        if case_name != "missing_release_token":
            assert server.webhook_requests == []
    finally:
        server.stop()


def test_cloud_prewarning_fires_once_per_cycle_and_deduplicates(
    extracted_script_path: Path, tmp_path: Path
) -> None:
    server = _MockCloudServer(repo_private=True)
    server.start()
    try:
        workdir = tmp_path / "repo_warn"
        workdir.mkdir()
        cycle_ts = _iso_utc(datetime.now(timezone.utc) - timedelta(hours=50))
        _write_state(
            workdir,
            "heartbeat.json",
            HeartbeatState(
                armed=True,
                paused=False,
                warning_hours=48.0,
                trigger_hours=72.0,
                cloud_grace_minutes=30,
                last_alive_utc=cycle_ts,
                last_backup_audit_passed=True,
            ).to_dict(),
        )
        hb_before = (workdir / "state" / "heartbeat.json").read_bytes()

        feishu_secret = "feishu-hmac-test-secret"
        dingtalk_secret = "dingtalk-hmac-test-secret"
        notify_cfg = json.dumps(
            {
                "webhooks": [
                    {"provider": "generic", "name": "gen", "url": f"{server.base_url}/wh/generic"},
                    {
                        "provider": "feishu",
                        "name": "fs",
                        "url": f"{server.base_url}/wh/feishu",
                        "secret": feishu_secret,
                    },
                    {
                        "provider": "dingtalk",
                        "name": "dt",
                        "url": f"{server.base_url}/wh/dingtalk",
                        "secret": dingtalk_secret,
                    },
                ]
            }
        )

        # Run 1: fires once and records cloud_warning_sent_for_cycle.
        proc1, out1, _ = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": "test-release-token",
                "DEADMAN_CLOUD_NOTIFY_JSON": notify_cfg,
            },
        )
        assert proc1.returncode == 0, proc1.stderr
        assert out1["state_changed"] == "true"
        assert out1["heartbeat_changed"] == "false"
        assert out1["cloud_state_changed"] == "true"
        assert (workdir / "state" / "heartbeat.json").read_bytes() == hb_before
        assert len(server.webhook_requests) == 3

        # Verify generic payload + cryptographic HMAC signatures for Feishu and DingTalk.
        by_path = {req["path"].split("?")[0]: req for req in server.webhook_requests}
        assert by_path["/wh/generic"]["body"]["event"] == "warning"

        fs_body = by_path["/wh/feishu"]["body"]
        expected_fs = base64.b64encode(
            hmac.new(
                f"{fs_body['timestamp']}\n{feishu_secret}".encode("utf-8"),
                digestmod=hashlib.sha256,
            ).digest()
        ).decode("utf-8")
        assert fs_body["sign"] == expected_fs

        dt_req = by_path["/wh/dingtalk"]
        dt_qs = urllib.parse.parse_qs(urllib.parse.urlparse(dt_req["path"]).query)
        dt_ts = dt_qs["timestamp"][0]
        expected_dt = base64.b64encode(
            hmac.new(
                dingtalk_secret.encode("utf-8"),
                f"{dt_ts}\n{dingtalk_secret}".encode("utf-8"),
                digestmod=hashlib.sha256,
            ).digest()
        ).decode("utf-8")
        assert dt_qs["sign"][0] == expected_dt

        cs = CloudState.from_dict(_read_state(workdir, "cloud_state.json"))
        assert cs.cloud_warning_sent_for_cycle == cycle_ts

        # Run 2 (same cycle): MUST NOT fire again!
        server.webhook_requests.clear()
        proc2, out2, _ = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": "test-release-token",
                "DEADMAN_CLOUD_NOTIFY_JSON": notify_cfg,
            },
        )
        assert proc2.returncode == 0, proc2.stderr
        assert server.webhook_requests == []
        assert out2["state_changed"] == "false"
        assert out2["cloud_state_changed"] == "false"
    finally:
        server.stop()


def test_pat_expiry_alert_and_deduplication(
    extracted_script_path: Path, tmp_path: Path
) -> None:
    five_days_dt = (datetime.now(timezone.utc) + timedelta(days=5)).replace(microsecond=0)
    five_days_hdr = five_days_dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    server = _MockCloudServer(repo_private=True, pat_expiration_header=five_days_hdr)
    server.start()
    try:
        workdir = tmp_path / "repo_pat"
        workdir.mkdir()
        _write_state(
            workdir,
            "heartbeat.json",
            HeartbeatState(
                armed=True,
                paused=False,
                last_alive_utc=_iso_utc(datetime.now(timezone.utc) - timedelta(hours=5)),
                last_backup_audit_passed=True,
            ).to_dict(),
        )
        notify_cfg = json.dumps(
            [{"provider": "generic", "name": "pat-watch", "url": f"{server.base_url}/wh/pat"}]
        )

        # Run 1: detects 7d stage, alerts once, persists in cloud_state.json.
        proc1, out1, _ = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": "test-expiring-token",
                "DEADMAN_CLOUD_NOTIFY_JSON": notify_cfg,
            },
        )
        assert proc1.returncode == 0, proc1.stderr
        assert out1["heartbeat_changed"] == "false"
        assert out1["cloud_state_changed"] == "true"
        assert len(server.webhook_requests) == 1
        assert server.webhook_requests[0]["body"]["event"] == "pat_expiry"
        assert server.webhook_requests[0]["body"]["extra"]["stage"] == "7d"

        cs1 = CloudState.from_dict(_read_state(workdir, "cloud_state.json"))
        assert cs1.pat_alert_stage == "7d"
        assert cs1.pat_expires_at_utc == _iso_utc(five_days_dt)

        # Run 2: same 5d expiry header -> deduplicated, zero webhook calls, no commit!
        server.webhook_requests.clear()
        proc2, out2, _ = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": "test-expiring-token",
                "DEADMAN_CLOUD_NOTIFY_JSON": notify_cfg,
            },
        )
        assert proc2.returncode == 0, proc2.stderr
        assert server.webhook_requests == []
        assert out2["state_changed"] == "false"

        # Run 3: escalates to 1d (<24h remaining) -> fires once again!
        twelve_hours_dt = (datetime.now(timezone.utc) + timedelta(hours=12)).replace(microsecond=0)
        server.pat_expiration_header = twelve_hours_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        proc3, out3, _ = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": "test-expiring-token",
                "DEADMAN_CLOUD_NOTIFY_JSON": notify_cfg,
            },
        )
        assert proc3.returncode == 0, proc3.stderr
        assert len(server.webhook_requests) == 1
        assert server.webhook_requests[0]["body"]["extra"]["stage"] == "1d"
        assert server.webhook_requests[0]["body"]["severity"] == "critical"
        cs3 = CloudState.from_dict(_read_state(workdir, "cloud_state.json"))
        assert cs3.pat_alert_stage == "1d"
        assert out3["cloud_state_changed"] == "true"

        # Run 4: PAT rotated to 60 days out -> resets pat_alert_stage back to 'ok' without alerting.
        server.webhook_requests.clear()
        sixty_days_dt = (datetime.now(timezone.utc) + timedelta(days=60)).replace(microsecond=0)
        server.pat_expiration_header = sixty_days_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        proc4, out4, _ = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": "test-rotated-token",
                "DEADMAN_CLOUD_NOTIFY_JSON": notify_cfg,
            },
        )
        assert proc4.returncode == 0, proc4.stderr
        assert server.webhook_requests == []
        cs4 = CloudState.from_dict(_read_state(workdir, "cloud_state.json"))
        assert cs4.pat_alert_stage == "ok"
        assert cs4.pat_expires_at_utc == _iso_utc(sixty_days_dt)
        assert out4["cloud_state_changed"] == "true"

        # Run 5: HTTP 401 (expired/revoked PAT with no header) -> triggers 'expired' alert once!
        server.pat_expiration_header = None
        server.repo_get_status = 401
        proc5, out5, _ = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": "test-revoked-token",
                "DEADMAN_CLOUD_NOTIFY_JSON": notify_cfg,
            },
        )
        assert proc5.returncode == 0, proc5.stderr
        assert len(server.webhook_requests) == 1
        assert server.webhook_requests[0]["body"]["extra"]["stage"] == "expired"
        assert CloudState.from_dict(_read_state(workdir, "cloud_state.json")).pat_alert_stage == (
            "expired"
        )
        assert out5["cloud_state_changed"] == "true"
    finally:
        server.stop()


def test_45_day_anti_disable_watchdog_never_modifies_last_alive(
    extracted_script_path: Path, tmp_path: Path
) -> None:
    workdir = tmp_path / "repo_watchdog"
    workdir.mkdir()
    original_alive = _iso_utc(datetime.now(timezone.utc) - timedelta(hours=12))
    _write_state(
        workdir,
        "heartbeat.json",
        HeartbeatState(
            armed=True,
            paused=True,
            last_alive_utc=original_alive,
            last_backup_audit_passed=True,
        ).to_dict(),
    )
    hb_before = (workdir / "state" / "heartbeat.json").read_bytes()

    epoch_46d_ago = int((datetime.now(timezone.utc) - timedelta(days=46)).timestamp())
    proc, outputs, _summary = _run_embedded_watchdog(
        extracted_script_path,
        workdir,
        env_overrides={
            "EVENT_NAME": "schedule",
            "LAST_COMMIT_EPOCH": str(epoch_46d_ago),
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs["state_changed"] == "true"
    assert outputs["heartbeat_changed"] == "false"
    assert outputs["cloud_state_changed"] == "true"
    assert outputs["commit_message"] == "chore(deadman): anti-disable watchdog ping [skip ci]"

    # Heartbeat file MUST remain completely untouched (last_alive_utc never altered!).
    assert (workdir / "state" / "heartbeat.json").read_bytes() == hb_before
    hb_after = HeartbeatState.from_dict(_read_state(workdir, "heartbeat.json"))
    assert hb_after.last_alive_utc == original_alive

    cs = CloudState.from_dict(_read_state(workdir, "cloud_state.json"))
    assert cs.watchdog_keepalive_utc is not None
    assert cs.last_check_utc is not None


def test_full_public_trigger_and_idempotent_post_release_notification(
    extracted_script_path: Path, tmp_path: Path
) -> None:
    server = _MockCloudServer(repo_private=True)
    server.start()
    try:
        workdir = tmp_path / "repo_trigger"
        workdir.mkdir()
        (workdir / "MESSAGE.md").write_text(
            "# Continuity Note\n\nPlease follow RESTORE-GUIDE.md to recover the archive.\n",
            encoding="utf-8",
        )
        _write_state(
            workdir,
            "heartbeat.json",
            HeartbeatState(
                armed=True,
                paused=False,
                warning_hours=48.0,
                trigger_hours=72.0,
                cloud_grace_minutes=30,
                last_alive_utc=_iso_utc(datetime.now(timezone.utc) - timedelta(hours=80)),
                last_backup_audit_passed=True,
            ).to_dict(),
        )
        post_release_cfg = json.dumps(
            {
                "webhooks": [
                    {
                        "provider": "generic",
                        "name": "trusted-contact",
                        "url": f"{server.base_url}/wh/post-release",
                    }
                ]
            }
        )

        # Run 1: flips repo public, locks trigger, fires post-release notice ONCE!
        proc1, out1, _ = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": "test-release-token",
                "DEADMAN_POST_RELEASE_JSON": post_release_cfg,
            },
        )
        assert proc1.returncode == 0, proc1.stderr
        assert out1["state_changed"] == "true"
        assert out1["heartbeat_changed"] == "true"
        assert out1["cloud_state_changed"] == "true"
        assert out1["commit_message"] == "chore(deadman): triggered public release [skip ci]"

        patch_calls = [r for r in server.github_requests if r["method"] == "PATCH"]
        assert len(patch_calls) == 1
        assert patch_calls[0]["path"] == "/repos/demo-owner/demo-vault"
        assert patch_calls[0]["body"] == {"private": False}
        assert server.repo_private is False

        hb = HeartbeatState.from_dict(_read_state(workdir, "heartbeat.json"))
        assert hb.trigger_locked is True
        assert hb.triggered_public_utc is not None

        cs = CloudState.from_dict(_read_state(workdir, "cloud_state.json"))
        assert cs.post_release_sent_utc is not None

        assert len(server.webhook_requests) == 1
        pr_body = server.webhook_requests[0]["body"]
        assert pr_body["event"] == "triggered_public"
        assert pr_body["repo_url"] == "https://github.com/demo-owner/demo-vault"
        assert "RESTORE-GUIDE.md" in pr_body["body"]
        assert "RESTORE-GUIDE.md" in pr_body["extra"]["message_excerpt"]

        # Run 2: already public + trigger_locked + post_release_sent_utc -> 0 PATCH, 0 webhooks!
        server.github_requests.clear()
        server.webhook_requests.clear()
        proc2, out2, _ = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": "test-release-token",
                "DEADMAN_POST_RELEASE_JSON": post_release_cfg,
            },
        )
        assert proc2.returncode == 0, proc2.stderr
        assert [r for r in server.github_requests if r["method"] == "PATCH"] == []
        assert server.webhook_requests == []
        assert out2["state_changed"] == "false"
    finally:
        server.stop()


def test_all_ten_webhook_providers_and_zero_secret_leaks(
    extracted_script_path: Path, tmp_path: Path
) -> None:
    server = _MockCloudServer(repo_private=True)
    server.start()
    try:
        workdir = tmp_path / "repo_all_webhooks"
        workdir.mkdir()
        _write_state(
            workdir,
            "heartbeat.json",
            HeartbeatState(
                armed=True,
                paused=False,
                warning_hours=48.0,
                trigger_hours=72.0,
                cloud_grace_minutes=30,
                last_alive_utc=_iso_utc(datetime.now(timezone.utc) - timedelta(hours=52)),
                last_backup_audit_passed=True,
            ).to_dict(),
        )

        secret_release_tok = "TOPSECRET_RELEASE_TOKEN_MARKER_9911"
        secret_wh_path = "SECRET_HOOK_SEGMENT_7722"
        secret_hmac_val = "TOPSECRET_HMAC_KEY_8833"
        secret_pp_tok = "TOPSECRET_PUSHPLUS_KEY_6644"

        providers = [
            {
                "provider": "telegram",
                "name": "tg",
                "url": f"{server.base_url}/{secret_wh_path}/telegram",
                "chat_id": "10001",
            },
            {
                "provider": "discord",
                "name": "dc",
                "url": f"{server.base_url}/{secret_wh_path}/discord",
            },
            {
                "provider": "bark",
                "name": "bk",
                "url": f"{server.base_url}/{secret_wh_path}/bark",
                "group": "vault",
            },
            {
                "provider": "serverchan",
                "name": "sc",
                "url": f"{server.base_url}/{secret_wh_path}/serverchan",
            },
            {
                "provider": "pushplus",
                "name": "pp",
                "url": f"{server.base_url}/{secret_wh_path}/pushplus",
                "token": secret_pp_tok,
            },
            {
                "provider": "feishu",
                "name": "fs",
                "url": f"{server.base_url}/{secret_wh_path}/feishu",
                "secret": secret_hmac_val,
            },
            {
                "provider": "dingtalk",
                "name": "dt",
                "url": f"{server.base_url}/{secret_wh_path}/dingtalk",
                "secret": secret_hmac_val,
            },
            {
                "provider": "wecom",
                "name": "wc",
                "url": f"{server.base_url}/{secret_wh_path}/wecom",
            },
            {
                "provider": "ntfy",
                "name": "nf",
                "url": f"{server.base_url}/{secret_wh_path}/ntfy",
            },
            {
                "provider": "generic",
                "name": "gn",
                "url": f"{server.base_url}/{secret_wh_path}/generic",
            },
        ]

        proc, outputs, summary = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": server.base_url,
                "RELEASE_TOKEN": secret_release_tok,
                "DEADMAN_CLOUD_NOTIFY_JSON": json.dumps({"webhooks": providers}),
            },
        )
        assert proc.returncode == 0, proc.stderr
        assert len(server.webhook_requests) == 10

        received = {
            req["path"].split("?")[0].rsplit("/", 1)[-1]: req for req in server.webhook_requests
        }
        assert set(received.keys()) == {
            "telegram",
            "discord",
            "bark",
            "serverchan",
            "pushplus",
            "feishu",
            "dingtalk",
            "wecom",
            "ntfy",
            "generic",
        }
        assert received["telegram"]["body"]["chat_id"] == "10001"
        assert received["discord"]["body"]["embeds"][0]["color"] == 0xF59E0B
        assert received["bark"]["body"]["level"] == "timeSensitive"
        assert "desp" in received["serverchan"]["body"]
        assert received["pushplus"]["body"]["token"] == secret_pp_tok
        assert "sign" in received["feishu"]["body"]
        assert "sign=" in received["dingtalk"]["path"]
        assert received["wecom"]["body"]["msgtype"] == "markdown"
        assert received["ntfy"]["headers"]["priority"] == "4"
        assert received["generic"]["body"]["event"] == "warning"

        # Guarantee ZERO secret/token/URL leaks across all observable outputs & persisted files!
        combined_observable = "\n".join(
            [
                proc.stdout,
                proc.stderr,
                summary,
                json.dumps(outputs),
                (workdir / "state" / "heartbeat.json").read_text(encoding="utf-8"),
                (workdir / "state" / "cloud_state.json").read_text(encoding="utf-8"),
            ]
        )
        for sensitive in (
            secret_release_tok,
            secret_wh_path,
            secret_hmac_val,
            secret_pp_tok,
        ):
            assert sensitive not in combined_observable
    finally:
        server.stop()


def test_smtp_post_release_email_and_zero_password_leak(
    extracted_script_path: Path, tmp_path: Path
) -> None:
    """Verify stdlib SMTP email delivery in DEADMAN_POST_RELEASE_JSON with zero secret leaks."""
    captured_rcpts: List[str] = []
    captured_data: List[str] = []

    class _MiniSmtpServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        address_family = socket.AF_INET
        allow_reuse_address = True
        daemon_threads = True

    class _MiniSmtpHandler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(10.0)
            try:
                self.wfile.write(b"220 mock-smtp ready\r\n")
                self.wfile.flush()
                in_data = False
                buf: List[str] = []
                while True:
                    raw_line = self.rfile.readline()
                    if not raw_line:
                        break
                    line = raw_line.decode("utf-8", errors="replace")
                    if in_data:
                        if line.strip() == ".":
                            captured_data.append("".join(buf))
                            in_data = False
                            self.wfile.write(b"250 OK\r\n")
                        else:
                            buf.append(line)
                    else:
                        upper = line.strip().upper()
                        if upper.startswith(("EHLO", "HELO")):
                            self.wfile.write(b"250-mock-smtp\r\n250 OK\r\n")
                        elif upper.startswith("AUTH"):
                            self.wfile.write(b"235 Authentication successful\r\n")
                        elif upper.startswith("MAIL FROM:"):
                            self.wfile.write(b"250 OK\r\n")
                        elif upper.startswith("RCPT TO:"):
                            captured_rcpts.append(line.strip())
                            self.wfile.write(b"250 OK\r\n")
                        elif upper == "DATA":
                            in_data = True
                            self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        elif upper == "QUIT":
                            self.wfile.write(b"221 Bye\r\n")
                            self.wfile.flush()
                            break
                        else:
                            self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
            except (TimeoutError, OSError):
                return

    smtp_srv = _MiniSmtpServer(("127.0.0.1", 0), _MiniSmtpHandler)
    smtp_port = smtp_srv.server_address[1]
    smtp_thread = threading.Thread(target=smtp_srv.serve_forever, daemon=True)
    smtp_thread.start()

    api_srv = _MockCloudServer(repo_private=True)
    api_srv.start()
    try:
        workdir = tmp_path / "repo_smtp"
        workdir.mkdir()
        (workdir / "MESSAGE.md").write_text("Trusted contact recovery instructions.\n", "utf-8")
        _write_state(
            workdir,
            "heartbeat.json",
            HeartbeatState(
                armed=True,
                paused=False,
                warning_hours=48.0,
                trigger_hours=72.0,
                cloud_grace_minutes=0,
                last_alive_utc=_iso_utc(datetime.now(timezone.utc) - timedelta(hours=75)),
                last_backup_audit_passed=True,
            ).to_dict(),
        )
        smtp_password = "TOPSECRET_SMTP_PASSWORD_5511"
        post_cfg = json.dumps(
            {
                "email": {
                    "enabled": True,
                    "smtp_host": "127.0.0.1",
                    "smtp_port": smtp_port,
                    "use_ssl": False,
                    "use_starttls": False,
                    "from_addr": "watchdog@example.com",
                    "to_addrs": ["contact@example.com"],
                    "password": smtp_password,
                }
            }
        )

        assert 'local_hostname="localhost"' in extracted_script_path.read_text(encoding="utf-8")
        proc, outputs, summary = _run_embedded_watchdog(
            extracted_script_path,
            workdir,
            env_overrides={
                "GITHUB_API_URL": api_srv.base_url,
                "RELEASE_TOKEN": "test-release-token",
                "DEADMAN_POST_RELEASE_JSON": post_cfg,
                "WORKFLOW_LANG": "en",
            },
        )
        assert proc.returncode == 0, proc.stderr
        assert len(captured_rcpts) == 1
        assert "contact@example.com" in captured_rcpts[0]
        assert len(captured_data) == 1
        parsed_email = email.message_from_string(captured_data[0])
        decoded_body = parsed_email.get_payload(decode=True).decode("utf-8")
        assert "https://github.com/demo-owner/demo-vault" in decoded_body
        assert "Trusted contact recovery instructions." in decoded_body

        cs = CloudState.from_dict(_read_state(workdir, "cloud_state.json"))
        assert cs.post_release_sent_utc is not None
        assert smtp_password not in proc.stdout
        assert smtp_password not in proc.stderr
        assert smtp_password not in summary
        assert smtp_password not in json.dumps(outputs)
    finally:
        api_srv.stop()
        smtp_srv.shutdown()
        smtp_srv.server_close()
        smtp_thread.join(timeout=3.0)


def test_45_day_watchdog_reads_real_git_commit_epoch_fallback(
    extracted_script_path: Path, tmp_path: Path
) -> None:
    """When LAST_COMMIT_EPOCH env is unset, watchdog reads `git log -1 --format=%ct`."""
    workdir = tmp_path / "repo_git_fallback"
    workdir.mkdir()
    old_epoch = int((datetime.now(timezone.utc) - timedelta(days=47)).timestamp())
    old_git_date = f"{old_epoch} +0000"

    original_alive = _iso_utc(datetime.now(timezone.utc) - timedelta(hours=8))
    _write_state(
        workdir,
        "heartbeat.json",
        HeartbeatState(
            armed=False,
            paused=False,
            last_alive_utc=original_alive,
        ).to_dict(),
    )

    git_env = dict(os.environ)
    git_env.update(
        {
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "GIT_AUTHOR_DATE": old_git_date,
            "GIT_COMMITTER_DATE": old_git_date,
        }
    )
    subprocess.run(["git", "init"], cwd=str(workdir), env=git_env, check=True, capture_output=True)
    subprocess.run(
        ["git", "add", "state/heartbeat.json"],
        cwd=str(workdir),
        env=git_env,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "commit", "-m", "initial"],
        cwd=str(workdir),
        env=git_env,
        check=True,
        capture_output=True,
    )

    hb_before = (workdir / "state" / "heartbeat.json").read_bytes()
    proc, outputs, _ = _run_embedded_watchdog(
        extracted_script_path,
        workdir,
        env_overrides={"LAST_COMMIT_EPOCH": ""},
    )
    assert proc.returncode == 0, proc.stderr
    assert outputs["heartbeat_changed"] == "false"
    assert outputs["cloud_state_changed"] == "true"
    assert outputs["commit_message"] == "chore(deadman): anti-disable watchdog ping [skip ci]"
    assert (workdir / "state" / "heartbeat.json").read_bytes() == hb_before
    assert CloudState.from_dict(_read_state(workdir, "cloud_state.json")).watchdog_keepalive_utc

