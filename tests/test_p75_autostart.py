"""Comprehensive unit tests for Phase 7.5 cross-platform dual autostart & CLI --scope."""

from __future__ import annotations

import json
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Tuple

import pytest

from astrbot_deadman.cli import main as cli_main
from astrbot_deadman.core.config import DeadmanConfig, save_config
from astrbot_deadman.core.interfaces import SchedulerProvider
from astrbot_deadman.core.scheduler import (
    CronSchedulerProvider,
    DaemonSchedulerProvider,
    LinuxSystemdSchedulerProvider,
    MacOSLaunchdSchedulerProvider,
    WindowsTaskSchedulerProvider,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _patch_frozen(
    monkeypatch: pytest.MonkeyPatch,
    *,
    meipass: Path,
    executable: Path,
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(meipass), raising=False)
    monkeypatch.setattr(sys, "executable", str(executable))


def _assert_valid_powershell_syntax(script: str) -> None:
    if not sys.platform.startswith("win"):
        return
    ps_bin = shutil.which("powershell.exe") or shutil.which("pwsh")
    assert ps_bin is not None
    parse_cmd = (
        "$t=$null; $e=$null; "
        "$src = [Console]::In.ReadToEnd(); "
        "[void][System.Management.Automation.Language.Parser]::ParseInput("
        "$src, [ref]$t, [ref]$e); "
        "if ($e.Count -gt 0) { $e | ForEach-Object { Write-Error $_.Message }; exit 1 }"
    )
    proc = subprocess.run(
        [ps_bin, "-NoProfile", "-NonInteractive", "-Command", parse_cmd],
        input=script,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert proc.returncode == 0, f"PowerShell syntax errors: {proc.stderr}"


# ---------------------------------------------------------------------------
# 1. SchedulerProvider ABC Default Web Autostart Contract
# ---------------------------------------------------------------------------


def test_scheduler_provider_default_web_autostart_methods_preserve_backward_compat() -> None:
    class MinimalCustomScheduler(SchedulerProvider):
        @property
        def name(self) -> str:
            return "minimal_custom"

        def inspect(self) -> List[Dict[str, Any]]:
            return []

        def install(self, cfg: Any) -> Tuple[bool, str]:
            del cfg
            return True, "ok"

        def uninstall(self, cfg: Any) -> Tuple[bool, str]:
            del cfg
            return True, "ok"

    sched = MinimalCustomScheduler()
    info = sched.inspect_web_autostart()
    assert info == {
        "supported": False,
        "installed": False,
        "enabled": False,
        "status": "unsupported",
        "name": "",
        "provider": "minimal_custom",
        "detail": "Not supported on this scheduler",
    }
    assert sched.install_web_autostart({}) == (
        False,
        "Web console autostart is not supported by this scheduler",
    )
    assert sched.uninstall_web_autostart({}) == (
        False,
        "Web console autostart is not supported by this scheduler",
    )


# ---------------------------------------------------------------------------
# 2. WindowsTaskSchedulerProvider: Dual Trigger Tick & Independent WebConsole
# ---------------------------------------------------------------------------


def test_windows_guardian_tick_dual_triggers_and_ps_syntax() -> None:
    win = WindowsTaskSchedulerProvider(
        task_prefix="AstrBotDeadman",
        tick_interval_minutes=15,
        backup_time="04:15",
        python_exe=r"C:\Python312\python.exe",
    )
    script = win.build_register_script({"config_path": r"C:\deadman\config.json"})

    assert "$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name" in script
    assert "$tickLogonTrigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser" in script
    assert (
        "$tickRepeatTrigger = New-ScheduledTaskTrigger -Once "
        "-At ((Get-Date).AddMinutes(1)) "
        "-RepetitionInterval (New-TimeSpan -Minutes 15)"
    ) in script
    assert "-Trigger @($tickLogonTrigger, $tickRepeatTrigger)" in script
    assert "-StartWhenAvailable" in script
    assert "New-ScheduledTaskTrigger -Daily -At '04:15'" in script
    assert "AstrBotDeadmanTick" in script
    assert "AstrBotDeadmanBackupSync" in script
    assert "AstrBotDeadmanWebConsole" not in script

    _assert_valid_powershell_syntax(script)


def test_windows_web_console_script_source_pythonw_and_config_variants(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)
    py_exe = tmp_path / "python.exe"
    pyw_exe = tmp_path / "pythonw.exe"
    py_exe.write_bytes(b"")
    pyw_exe.write_bytes(b"")

    win = WindowsTaskSchedulerProvider(task_prefix="MyBot", python_exe=str(py_exe))
    assert win.web_task_name == "MyBotWebConsole"

    # 1. Flat dict with config_path + custom web_host/web_port
    script = win.build_web_register_script(
        {
            "config_path": str(tmp_path / "config.json"),
            "workdir": str(tmp_path),
            "web_host": "0.0.0.0",
            "web_port": 19999,
        }
    )
    assert str(pyw_exe) in script
    assert "-m astrbot_deadman console --foreground" in script
    assert "--config" in script
    assert "--host 0.0.0.0 --port 19999 --no-browser" in script
    assert "$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name" in script
    assert "New-ScheduledTaskTrigger -AtLogOn -User $currentUser" in script
    assert "-AllowStartIfOnBatteries" in script
    assert "-DontStopIfGoingOnBatteries" in script
    assert "-MultipleInstances IgnoreNew" in script
    assert "-ExecutionTimeLimit (New-TimeSpan -Seconds 0)" in script
    assert "-RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)" in script
    assert "Register-ScheduledTask -TaskName 'MyBotWebConsole'" in script
    assert "-Force | Out-Null" in script
    _assert_valid_powershell_syntax(script)

    # 2. Omitting config_path omits --config; defaults to 127.0.0.1:18972
    script_no_cfg = win.build_web_register_script({})
    assert "--config" not in script_no_cfg
    assert "--host 127.0.0.1 --port 18972 --no-browser" in script_no_cfg
    _assert_valid_powershell_syntax(script_no_cfg)

    # 3. DeadmanConfig (uses cfg.web.bind_host & cfg.web.port)
    dm_cfg = DeadmanConfig(base_dir=tmp_path)
    dm_cfg.web.bind_host = "127.0.0.2"
    dm_cfg.web.port = 18888
    script_dm = win.build_web_register_script(dm_cfg)
    assert "--host 127.0.0.2 --port 18888 --no-browser" in script_dm
    assert f"-WorkingDirectory '{tmp_path}'" in script_dm

    # 4. Duck-typed object with cfg.web.host & cfg.web.port
    duck_cfg = SimpleNamespace(web=SimpleNamespace(host="127.0.0.3", port=18777))
    script_duck = win.build_web_register_script(duck_cfg)
    assert "--host 127.0.0.3 --port 18777 --no-browser" in script_duck

    # 5. Invalid port raises ValueError
    with pytest.raises(ValueError, match="web_port"):
        win.build_web_register_script({"web_port": 70000})


def test_windows_web_console_script_frozen_exe_omits_dash_m(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    meipass = tmp_path / "_MEI_P75"
    meipass.mkdir()
    portable = tmp_path / "portable"
    portable.mkdir()
    fake_exe = portable / "astrbot-deadman-windows-x64.exe"
    fake_exe.write_bytes(b"MZ")
    cfg_path = portable / "config.json"

    _patch_frozen(monkeypatch, meipass=meipass, executable=fake_exe)

    win = WindowsTaskSchedulerProvider(task_prefix="PortableDeadman")
    script = win.build_web_register_script(
        {"config_path": str(cfg_path), "web_host": "127.0.0.1", "web_port": 18972}
    )
    assert str(fake_exe.resolve()) in script
    assert "-m astrbot_deadman" not in script
    assert "console --foreground --config" in script
    assert "--host 127.0.0.1 --port 18972 --no-browser" in script
    assert "PortableDeadmanWebConsole" in script
    _assert_valid_powershell_syntax(script)


def test_windows_web_autostart_inspect_locales_oem_and_ps_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Chinese localized schtasks output ("正在运行" -> Running -> enabled=True)
    def zh_running(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        assert "AstrBotDeadmanWebConsole" in cmd
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=(
                "任务名: \\AstrBotDeadmanWebConsole\n"
                "模式: 正在运行\n"
                "上次运行时间: 2026/05/01 08:00:00\n"
                "下次运行时间: N/A\n"
            ),
            stderr="",
        )

    win_run = WindowsTaskSchedulerProvider(run_fn=zh_running, which_fn=lambda b: b)
    res_run = win_run.inspect_web_autostart()
    assert res_run["supported"] is True
    assert res_run["installed"] is True
    assert res_run["enabled"] is True
    assert res_run["status"] == "Running"
    assert res_run["name"] == "AstrBotDeadmanWebConsole"
    assert res_run["provider"] == "windows_task_scheduler"
    assert res_run["detail"] == ""

    # 2. Disabled Chinese task ("已禁用" -> Disabled -> installed=True, enabled=False)
    def zh_disabled(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        return subprocess.CompletedProcess(cmd, 0, stdout="状态: 已禁用\n", stderr="")

    res_dis = WindowsTaskSchedulerProvider(
        run_fn=zh_disabled, which_fn=lambda b: b
    ).inspect_web_autostart()
    assert res_dis["installed"] is True
    assert res_dis["enabled"] is False
    assert res_dis["status"] == "Disabled"

    # 3. Missing task
    def missing_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="ERROR: cannot find")

    res_miss = WindowsTaskSchedulerProvider(
        run_fn=missing_run, which_fn=lambda b: b
    ).inspect_web_autostart()
    assert res_miss["supported"] is True
    assert res_miss["installed"] is False
    assert res_miss["enabled"] is False
    assert res_miss["status"] == "missing"

    # 4. OEM fallback under PYTHONUTF8=1 (first call garbled UTF-8, OEM retry decodes Chinese!)
    monkeypatch.setattr(sys, "platform", "win32")
    encodings_seen: List[str] = []

    def oem_retry_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        enc = str(kwargs.get("encoding", ""))
        encodings_seen.append(enc)
        if enc == "oem":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="模式: 就绪\n上次运行时间: 2026/05/01 09:00:00\n",
                stderr="",
            )
        # Simulated mojibake when GBK output is decoded as UTF-8
        return subprocess.CompletedProcess(cmd, 0, stdout="\ufffd\ufffd: \ufffd\ufffd\n", stderr="")

    res_oem = WindowsTaskSchedulerProvider(
        run_fn=oem_retry_run, which_fn=lambda b: b
    ).inspect_web_autostart()
    assert "oem" in encodings_seen
    assert res_oem["installed"] is True
    assert res_oem["enabled"] is True
    assert res_oem["status"] == "Ready"

    # 5. PowerShell fallback when both schtasks attempts are non-EN/CJK
    ps_called = {"yes": False}

    def ps_fallback_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        if "powershell" in cmd[0].lower():
            ps_called["yes"] = True
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps(
                    {"state": "Ready", "next_run": "", "last_run": "2026/05/01 9:00:00"}
                ),
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="Unbekannt: Bereit\n", stderr="")

    res_ps = WindowsTaskSchedulerProvider(
        run_fn=ps_fallback_run, which_fn=lambda b: b
    ).inspect_web_autostart()
    assert ps_called["yes"] is True
    assert res_ps["installed"] is True
    assert res_ps["enabled"] is True
    assert res_ps["status"] == "Ready"


def test_windows_guardian_and_web_install_uninstall_strict_isolation() -> None:
    registered: Dict[str, str] = {}
    deleted_names: List[str] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        if "powershell" in cmd[0].lower():
            script = cmd[-1]
            for name in ("IsoTick", "IsoBackupSync", "IsoWebConsole"):
                if f"-TaskName '{name}'" in script:
                    registered[name] = script
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "/Delete" in cmd:
            tn = cmd[cmd.index("/TN") + 1]
            deleted_names.append(tn)
            if tn in registered:
                del registered[tn]
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="错误: 找不到")
        if "/Query" in cmd:
            tn = cmd[cmd.index("/TN") + 1]
            if tn in registered:
                return subprocess.CompletedProcess(cmd, 0, stdout="Status: Ready\n", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="cannot find")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    win = WindowsTaskSchedulerProvider(
        task_prefix="Iso",
        python_exe=r"C:\Python312\python.exe",
        run_fn=fake_run,
        which_fn=lambda b: b,
    )

    # Install guardian only
    ok_g, _ = win.install({})
    assert ok_g is True
    assert set(registered.keys()) == {"IsoTick", "IsoBackupSync"}
    assert win.inspect_web_autostart()["installed"] is False

    # Install web only -> guardian remains intact
    ok_w, _ = win.install_web_autostart({"web_port": 18999})
    assert ok_w is True
    assert set(registered.keys()) == {"IsoTick", "IsoBackupSync", "IsoWebConsole"}
    assert win.inspect_web_autostart()["enabled"] is True

    # Uninstall web only -> Tick & BackupSync untouched!
    deleted_names.clear()
    ok_uw, _ = win.uninstall_web_autostart({})
    assert ok_uw is True
    assert deleted_names == ["IsoWebConsole"]
    assert set(registered.keys()) == {"IsoTick", "IsoBackupSync"}
    assert all(item["exists"] for item in win.inspect())

    # Re-install web, then uninstall guardian -> WebConsole untouched!
    assert win.install_web_autostart({})[0] is True
    deleted_names.clear()
    ok_ug, _ = win.uninstall({})
    assert ok_ug is True
    assert deleted_names == ["IsoTick", "IsoBackupSync"]
    assert set(registered.keys()) == {"IsoWebConsole"}
    assert win.inspect_web_autostart()["installed"] is True


# ---------------------------------------------------------------------------
# 3. LinuxSystemdSchedulerProvider: Independent Web Service & Isolation
# ---------------------------------------------------------------------------


def test_linux_systemd_web_autostart_lifecycle_and_isolation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)
    unit_dir = tmp_path / "systemd-user"
    enabled_units: Dict[str, bool] = {}
    calls: List[List[str]] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        calls.append(cmd)
        if cmd[0].endswith("loginctl"):
            return subprocess.CompletedProcess(cmd, 0, stdout="yes\n", stderr="")
        if "enable" in cmd:
            for arg in cmd[cmd.index("--now") + 1 :]:
                enabled_units[arg] = True
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "disable" in cmd:
            for arg in cmd[cmd.index("--now") + 1 :]:
                enabled_units[arg] = False
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "is-enabled" in cmd:
            unit = cmd[-1]
            if enabled_units.get(unit, False):
                return subprocess.CompletedProcess(cmd, 0, stdout="enabled\n", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="disabled\n", stderr="")
        if "is-active" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="active\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    sched = LinuxSystemdSchedulerProvider(
        unit_prefix="astrbot-deadman",
        unit_dir=unit_dir,
        python_exe="/usr/bin/python3",
        username="example",
        run_fn=fake_run,
        which_fn=lambda b: f"/usr/bin/{b}",
    )

    assert sched.web_service_name == "astrbot-deadman-web.service"
    assert sched.inspect_web_autostart()["installed"] is False
    assert sched.inspect_web_autostart()["supported"] is True

    # Install guardian + web independently
    assert sched.install({"config_path": "/etc/deadman/config.json"})[0] is True
    ok_w, msg_w = sched.install_web_autostart(
        {
            "config_path": "/etc/deadman/config.json",
            "workdir": "/opt/deadman",
            "web_host": "127.0.0.1",
            "web_port": 19100,
        }
    )
    assert ok_w is True
    assert "astrbot-deadman-web.service" in msg_w

    web_unit_path = unit_dir / "astrbot-deadman-web.service"
    assert web_unit_path.is_file()
    unit_text = web_unit_path.read_text(encoding="utf-8")
    assert "Restart=on-failure" in unit_text
    assert "RestartSec=5" in unit_text
    assert "WantedBy=default.target" in unit_text
    assert "WorkingDirectory=/opt/deadman" in unit_text
    assert (
        "ExecStart=/usr/bin/python3 -m astrbot_deadman console --foreground "
        "--config /etc/deadman/config.json --host 127.0.0.1 --port 19100 --no-browser"
    ) in unit_text

    # Inspect enabled vs disabled
    info_en = sched.inspect_web_autostart()
    assert info_en["supported"] is True
    assert info_en["installed"] is True
    assert info_en["enabled"] is True
    assert info_en["status"] == "enabled"

    enabled_units["astrbot-deadman-web.service"] = False
    info_dis = sched.inspect_web_autostart()
    assert info_dis["installed"] is True
    assert info_dis["enabled"] is False
    assert info_dis["status"] == "disabled"

    # Uninstall web -> guardian units stay intact!
    assert sched.uninstall_web_autostart({})[0] is True
    assert not web_unit_path.exists()
    assert (unit_dir / "astrbot-deadman-tick.timer").is_file()
    assert (unit_dir / "astrbot-deadman-backup.timer").is_file()

    # Reinstall web, uninstall guardian -> web unit stays intact!
    assert sched.install_web_autostart({})[0] is True
    assert sched.uninstall({})[0] is True
    assert not (unit_dir / "astrbot-deadman-tick.timer").exists()
    assert web_unit_path.is_file()


# ---------------------------------------------------------------------------
# 4. MacOSLaunchdSchedulerProvider: Independent Web Plist & Isolation
# ---------------------------------------------------------------------------


def test_macos_launchd_web_autostart_plist_and_isolation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)
    agents_dir = tmp_path / "LaunchAgents"
    calls: List[List[str]] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        del kwargs
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    sched = MacOSLaunchdSchedulerProvider(
        agents_dir=agents_dir,
        python_exe="/usr/local/bin/python3",
        run_fn=fake_run,
        which_fn=lambda b: "/bin/launchctl",
    )

    assert sched.inspect_web_autostart()["installed"] is False
    assert sched.inspect_web_autostart()["supported"] is True

    assert sched.install({"workdir": "/opt/deadman"})[0] is True
    ok_w, _ = sched.install_web_autostart(
        {
            "config_path": "/opt/deadman/config.json",
            "workdir": "/opt/deadman",
            "web_host": "127.0.0.1",
            "web_port": 18980,
        }
    )
    assert ok_w is True

    web_plist = agents_dir / "io.astrbot-deadman.web.plist"
    assert web_plist.is_file()
    parsed = plistlib.loads(web_plist.read_bytes())
    assert parsed["Label"] == "io.astrbot-deadman.web"
    assert parsed["RunAtLoad"] is True
    assert parsed["KeepAlive"] == {"SuccessfulExit": False}
    assert parsed["WorkingDirectory"] == "/opt/deadman"
    assert parsed["ProgramArguments"] == [
        "/usr/local/bin/python3",
        "-m",
        "astrbot_deadman",
        "console",
        "--foreground",
        "--config",
        "/opt/deadman/config.json",
        "--host",
        "127.0.0.1",
        "--port",
        "18980",
        "--no-browser",
    ]

    info = sched.inspect_web_autostart()
    assert info["supported"] is True
    assert info["installed"] is True
    assert info["enabled"] is True
    assert info["status"] == "installed"
    assert info["name"] == "io.astrbot-deadman.web"

    # Disabled flag inside plist reports enabled=False
    parsed["Disabled"] = True
    web_plist.write_bytes(plistlib.dumps(parsed, fmt=plistlib.FMT_XML))
    info_dis = sched.inspect_web_autostart()
    assert info_dis["installed"] is True
    assert info_dis["enabled"] is False
    assert info_dis["status"] == "disabled"

    # Isolation: uninstall web leaves tick/backup intact
    assert sched.uninstall_web_autostart({})[0] is True
    assert not web_plist.exists()
    assert (agents_dir / "io.astrbot-deadman.tick.plist").is_file()
    assert (agents_dir / "io.astrbot-deadman.backup.plist").is_file()

    # Isolation: reinstall web, uninstall guardian leaves web intact
    assert sched.install_web_autostart({})[0] is True
    assert sched.uninstall({})[0] is True
    assert not (agents_dir / "io.astrbot-deadman.tick.plist").exists()
    assert web_plist.is_file()


# ---------------------------------------------------------------------------
# 5. CronSchedulerProvider: Independent Fenced Blocks
# ---------------------------------------------------------------------------


def test_cron_web_autostart_independent_fenced_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)
    store = {"text": "0 3 * * * /usr/local/bin/user-job\n"}

    def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[-1] == "-l":
            return subprocess.CompletedProcess(cmd, 0, stdout=store["text"], stderr="")
        if cmd[-1] == "-":
            store["text"] = kwargs.get("input", "")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    cron = CronSchedulerProvider(
        python_exe="/usr/bin/python3",
        run_fn=fake_run,
        which_fn=lambda b: "/usr/bin/crontab",
    )

    assert cron.web_begin_marker == "# BEGIN astrbot-deadman-web"
    assert cron.web_end_marker == "# END astrbot-deadman-web"
    assert cron.inspect_web_autostart()["installed"] is False

    # Install guardian, then web
    assert cron.install({})[0] is True
    assert cron.install_web_autostart({"web_host": "127.0.0.1", "web_port": 18975})[0] is True

    text = store["text"]
    assert "user-job" in text
    assert "# astrbot-deadman:begin" in text
    assert "# astrbot-deadman:end" in text
    assert "# BEGIN astrbot-deadman-web" in text
    assert "# END astrbot-deadman-web" in text
    assert "@reboot /usr/bin/python3 -m astrbot_deadman console --foreground" in text
    assert "--host 127.0.0.1 --port 18975 --no-browser >/dev/null 2>&1 &" in text

    # Second web install is strictly idempotent
    snapshot = store["text"]
    assert cron.install_web_autostart({"web_host": "127.0.0.1", "web_port": 18975})[0] is True
    assert store["text"] == snapshot
    assert store["text"].count("# BEGIN astrbot-deadman-web") == 1

    # Inspect both independently
    g_info = cron.inspect()
    w_info = cron.inspect_web_autostart()
    assert g_info[0]["exists"] is True and len(g_info[0]["entries"]) == 2
    assert w_info["supported"] is True
    assert w_info["installed"] is True
    assert w_info["enabled"] is True
    assert len(w_info["entries"]) == 1

    # Uninstall web ONLY -> guardian & user job remain intact!
    assert cron.uninstall_web_autostart({})[0] is True
    assert "# BEGIN astrbot-deadman-web" not in store["text"]
    assert "# astrbot-deadman:begin" in store["text"]
    assert "user-job" in store["text"]
    assert cron.inspect()[0]["exists"] is True
    assert cron.inspect_web_autostart()["installed"] is False

    # Reinstall web, uninstall guardian ONLY -> web & user job remain intact!
    assert cron.install_web_autostart({})[0] is True
    assert cron.uninstall({})[0] is True
    assert "# astrbot-deadman:begin" not in store["text"]
    assert "# BEGIN astrbot-deadman-web" in store["text"]
    assert "user-job" in store["text"]
    assert cron.inspect()[0]["exists"] is False
    assert cron.inspect_web_autostart()["enabled"] is True


# ---------------------------------------------------------------------------
# 6. DaemonSchedulerProvider: Unsupported Container Note
# ---------------------------------------------------------------------------


def test_daemon_scheduler_web_autostart_unsupported_with_docker_note() -> None:
    daemon = DaemonSchedulerProvider()
    info = daemon.inspect_web_autostart()
    assert info["supported"] is False
    assert info["installed"] is False
    assert info["enabled"] is False
    assert info["status"] == "unsupported"
    assert info["provider"] == "daemon"
    assert "restart: unless-stopped" in info["detail"]

    ok_i, msg_i = daemon.install_web_autostart({})
    assert ok_i is False
    assert "restart: unless-stopped" in msg_i

    ok_u, msg_u = daemon.uninstall_web_autostart({})
    assert ok_u is False
    assert "restart: unless-stopped" in msg_u


# ---------------------------------------------------------------------------
# 7. CLI `tasks --scope {guardian,web,all}` & `web` Alias
# ---------------------------------------------------------------------------


def test_cli_tasks_scope_guardian_web_all(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = DeadmanConfig(base_dir=tmp_path)
    cfg.web.bind_host = "127.0.0.1"
    cfg.web.port = 19234
    cfg_path = tmp_path / "config.json"
    save_config(cfg, cfg_path)

    class RecordingScheduler(SchedulerProvider):
        def __init__(self) -> None:
            self.guardian_installed = False
            self.web_installed = False
            self.calls: List[Tuple[str, Any]] = []

        @property
        def name(self) -> str:
            return "recording_test"

        def inspect(self) -> List[Dict[str, Any]]:
            return [
                {
                    "name": "TestTick",
                    "exists": self.guardian_installed,
                    "status": "Ready" if self.guardian_installed else "missing",
                    "provider": self.name,
                }
            ]

        def install(self, sched_cfg: Any) -> Tuple[bool, str]:
            self.calls.append(("install_guardian", dict(sched_cfg)))
            self.guardian_installed = True
            return True, "guardian installed"

        def uninstall(self, sched_cfg: Any) -> Tuple[bool, str]:
            self.calls.append(("uninstall_guardian", dict(sched_cfg)))
            self.guardian_installed = False
            return True, "guardian removed"

        def inspect_web_autostart(self) -> Dict[str, Any]:
            return {
                "supported": True,
                "installed": self.web_installed,
                "enabled": self.web_installed,
                "status": "Ready" if self.web_installed else "missing",
                "name": "TestWebConsole",
                "provider": self.name,
                "detail": "",
            }

        def install_web_autostart(self, sched_cfg: Any) -> Tuple[bool, str]:
            self.calls.append(("install_web", dict(sched_cfg)))
            self.web_installed = True
            return True, "web installed"

        def uninstall_web_autostart(self, sched_cfg: Any) -> Tuple[bool, str]:
            self.calls.append(("uninstall_web", dict(sched_cfg)))
            self.web_installed = False
            return True, "web removed"

    fake = RecordingScheduler()
    monkeypatch.setattr(
        "astrbot_deadman.cli.create_scheduler_provider",
        lambda **_kwargs: fake,
    )

    # 1. Default scope is guardian (backward compatibility)
    assert cli_main(["--config", str(cfg_path), "tasks", "install", "--json"]) == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["ok"] is True
    assert out1["scope"] == "guardian"
    assert fake.guardian_installed is True
    assert fake.web_installed is False

    # 2. --scope web installs ONLY web and passes config web_host/web_port
    assert (
        cli_main(["--config", str(cfg_path), "tasks", "install", "--scope", "web", "--json"]) == 0
    )
    out2 = json.loads(capsys.readouterr().out)
    assert out2["ok"] is True
    assert out2["scope"] == "web"
    assert out2["web_autostart"]["enabled"] is True
    assert fake.calls[-1][0] == "install_web"
    assert fake.calls[-1][1]["web_host"] == "127.0.0.1"
    assert fake.calls[-1][1]["web_port"] == 19234

    # 3. --scope web status (human & json)
    assert (
        cli_main(["--config", str(cfg_path), "tasks", "status", "--scope", "web", "--json"]) == 0
    )
    out3 = json.loads(capsys.readouterr().out)
    assert out3["web_autostart"]["name"] == "TestWebConsole"
    assert out3["web_autostart"]["enabled"] is True

    # 4. --scope all status
    assert (
        cli_main(["--config", str(cfg_path), "tasks", "status", "--scope", "all", "--json"]) == 0
    )
    out4 = json.loads(capsys.readouterr().out)
    assert out4["scope"] == "all"
    assert "tasks" in out4 and "web_autostart" in out4

    # 5. --scope all uninstall removes both
    assert (
        cli_main(["--config", str(cfg_path), "tasks", "uninstall", "--scope", "all", "--json"]) == 0
    )
    out5 = json.loads(capsys.readouterr().out)
    assert out5["ok"] is True
    assert out5["guardian_ok"] is True and out5["web_ok"] is True
    assert fake.guardian_installed is False and fake.web_installed is False

    # 6. --scope all install installs both
    assert (
        cli_main(["--config", str(cfg_path), "tasks", "install", "--scope", "all", "--json"]) == 0
    )
    out6 = json.loads(capsys.readouterr().out)
    assert out6["ok"] is True
    assert fake.guardian_installed is True and fake.web_installed is True

    # 7. --scope web uninstall removes ONLY web
    assert (
        cli_main(["--config", str(cfg_path), "tasks", "uninstall", "--scope", "web", "--json"]) == 0
    )
    out7 = json.loads(capsys.readouterr().out)
    assert out7["ok"] is True
    assert fake.guardian_installed is True
    assert fake.web_installed is False


def test_cli_tasks_web_scope_daemon_mode_and_web_alias(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = DeadmanConfig(base_dir=tmp_path)
    cfg_path = tmp_path / "config.json"
    save_config(cfg, cfg_path)

    # Daemon mode does not support OS web autostart -> returns exit code 1 honestly
    rc = cli_main(
        [
            "--config",
            str(cfg_path),
            "tasks",
            "install",
            "--mode",
            "daemon",
            "--scope",
            "web",
            "--json",
        ]
    )
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False
    assert data["web_autostart"]["supported"] is False

    # `web` CLI alias works identically to `console`
    with pytest.raises(SystemExit) as exc_help:
        cli_main(["web", "--help"])
    assert exc_help.value.code == 0
    help_out = capsys.readouterr().out
    assert "--foreground" in help_out and "--no-browser" in help_out

    # Human-readable (non-JSON) tasks status works across all three scopes
    for scope in ("guardian", "web", "all"):
        rc_h = cli_main(
            ["--config", str(cfg_path), "tasks", "status", "--mode", "daemon", "--scope", scope]
        )
        assert rc_h == 0
        text = capsys.readouterr().out
        assert f"scope={scope}" in text


def test_all_schedulers_web_autostart_frozen_omits_dash_m(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    meipass = tmp_path / "_MEI_ALL"
    meipass.mkdir()
    portable = tmp_path / "dist"
    portable.mkdir()
    fake_bin = portable / "astrbot-deadman"
    fake_bin.write_bytes(b"ELF")
    cfg_path = portable / "config.json"

    _patch_frozen(monkeypatch, meipass=meipass, executable=fake_bin)
    cfg = {"config_path": str(cfg_path), "web_host": "127.0.0.1", "web_port": 18972}

    # Linux systemd
    systemd = LinuxSystemdSchedulerProvider(unit_dir=tmp_path / "systemd")
    _fname, unit_text = systemd.render_web_unit(cfg)
    assert "-m astrbot_deadman" not in unit_text
    assert "console --foreground --config" in unit_text
    assert "--no-browser" in unit_text

    # POSIX cron
    cron = CronSchedulerProvider()
    cron_block = cron.render_web_cron_block(cfg)
    assert "-m astrbot_deadman" not in cron_block
    assert "console --foreground --config" in cron_block
    assert "--no-browser >/dev/null 2>&1 &" in cron_block

    # macOS launchd
    launchd = MacOSLaunchdSchedulerProvider(agents_dir=tmp_path / "agents")
    _pname, raw_plist = launchd.build_web_plist(cfg)
    parsed = plistlib.loads(raw_plist)
    assert "-m" not in parsed["ProgramArguments"]
    assert parsed["ProgramArguments"][:3] == [str(fake_bin.resolve()), "console", "--foreground"]
    assert "--no-browser" in parsed["ProgramArguments"]
