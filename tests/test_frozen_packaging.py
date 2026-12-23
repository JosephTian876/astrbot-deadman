"""Unit tests for frozen-binary runtime helpers, zero-arg CLI default, icon & Release CI."""

from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

from astrbot_deadman import __version__
from astrbot_deadman.adapters.astrbot.adapter import _discover_astrbot_python_candidates
from astrbot_deadman.adapters.astrbot.plugin_rules.loader import PluginRuleRegistry
from astrbot_deadman.cli import _resolve_config_path
from astrbot_deadman.cli import main as cli_main
from astrbot_deadman.core.config import load_config, resolve_path
from astrbot_deadman.core.controller import _standalone_decrypt_source_path
from astrbot_deadman.core.popup import WindowsWpfPopupProvider
from astrbot_deadman.core.runtime import (
    build_self_command,
    bundle_asset_path,
    bundle_root,
    detached_subprocess_env,
    is_frozen,
    runtime_base_dir,
)
from astrbot_deadman.core.scheduler import (
    CronSchedulerProvider,
    LinuxSystemdSchedulerProvider,
    MacOSLaunchdSchedulerProvider,
    WindowsTaskSchedulerProvider,
)
from astrbot_deadman.templates.workflow_renderer import load_default_workflow_template
from astrbot_deadman.web.launcher import build_server_command, spawn_detached_server
from astrbot_deadman.web.server import DeadmanWebServer

REPO_ROOT = Path(__file__).resolve().parent.parent


def _patch_frozen(
    monkeypatch: pytest.MonkeyPatch,
    *,
    meipass: Path,
    executable: Path,
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(meipass), raising=False)
    monkeypatch.setattr(sys, "executable", str(executable))


def test_runtime_helpers_unfrozen(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)
    monkeypatch.chdir(tmp_path)

    assert is_frozen() is False
    root = bundle_root()
    assert root.name == "astrbot_deadman"
    assert (root / "web" / "ui" / "index.html").is_file()
    assert (root / "templates" / "deadman-watch.yml").is_file()
    assert (root / "crypto" / "standalone_decrypt.py").is_file()
    assert runtime_base_dir() == tmp_path.resolve()

    cmd = build_self_command(["tick", "--dry-run"])
    assert cmd[1:4] == ["-m", "astrbot_deadman", "tick"]
    assert cmd[-1] == "--dry-run"


def test_runtime_helpers_frozen_portable_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    meipass = tmp_path / "_MEI12345"
    meipass.mkdir()
    portable_dir = tmp_path / "portable_drop"
    portable_dir.mkdir()
    fake_exe = portable_dir / "astrbot-deadman-windows-x64.exe"
    fake_exe.write_bytes(b"MZ")

    unrelated_cwd = tmp_path / "unrelated_cwd"
    unrelated_cwd.mkdir()
    monkeypatch.chdir(unrelated_cwd)
    _patch_frozen(monkeypatch, meipass=meipass, executable=fake_exe)

    assert is_frozen() is True
    assert bundle_root() == meipass.resolve()
    assert runtime_base_dir() == portable_dir.resolve()
    assert _resolve_config_path(None) == (portable_dir / "config.json").resolve()
    assert resolve_path("state/local_state.json") == (
        portable_dir / "state" / "local_state.json"
    ).resolve()

    cfg = load_config(None, missing_ok=True)
    assert cfg.base_dir == portable_dir.resolve()
    assert cfg.resolve_path(cfg.state_dir) == (portable_dir / "state").resolve()

    cmd = build_self_command(["tick", "--config", str(portable_dir / "config.json")])
    assert cmd == [str(fake_exe.resolve()), "tick", "--config", str(portable_dir / "config.json")]
    assert "-m" not in cmd

    bg_cmd = build_self_command(["backup-sync"], background=True, platform_name="win32")
    assert bg_cmd == [str(fake_exe.resolve()), "backup-sync"]
    assert "-m" not in bg_cmd


def test_build_self_command_unfrozen_windows_prefers_pythonw(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)
    py_exe = tmp_path / "python.exe"
    pyw_exe = tmp_path / "pythonw.exe"
    py_exe.write_bytes(b"")
    pyw_exe.write_bytes(b"")

    fg = build_self_command(
        ["tick"], background=False, python_exe=str(py_exe), platform_name="win32"
    )
    assert fg == [str(py_exe), "-m", "astrbot_deadman", "tick"]

    bg = build_self_command(
        ["tick"], background=True, python_exe=str(py_exe), platform_name="win32"
    )
    assert bg == [str(pyw_exe), "-m", "astrbot_deadman", "tick"]


def test_frozen_launcher_and_all_schedulers_omit_dash_m(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    meipass = tmp_path / "_MEI999"
    meipass.mkdir()
    portable_dir = tmp_path / "bin"
    portable_dir.mkdir()
    fake_exe = portable_dir / "astrbot-deadman-windows-x64.exe"
    fake_exe.write_bytes(b"MZ")
    cfg_path = portable_dir / "config.json"

    _patch_frozen(monkeypatch, meipass=meipass, executable=fake_exe)

    srv_cmd = build_server_command(
        config_path=cfg_path,
        host="127.0.0.1",
        port=18976,
        demo_mode=True,
        platform_name="win32",
    )
    assert srv_cmd[:3] == [str(fake_exe.resolve()), "console", "--foreground"]
    assert "-m" not in srv_cmd
    assert "--demo" in srv_cmd
    assert str(cfg_path) in srv_cmd

    # Frozen detached child process MUST set PYINSTALLER_RESET_ENVIRONMENT=1 and scrub _PYI_* vars
    # so the detached child unpacks its own independent _MEI* temp dir and survives parent exit.
    sanitized_env = detached_subprocess_env(
        {
            "PATH": r"C:\Windows\System32",
            "_PYI_APPLICATION_HOME_DIR": str(meipass),
            "_MEIPASS2": str(meipass),
        }
    )
    assert sanitized_env["PYINSTALLER_RESET_ENVIRONMENT"] == "1"
    assert "_PYI_APPLICATION_HOME_DIR" not in sanitized_env
    assert "_MEIPASS2" not in sanitized_env

    seen_popen: List[Dict[str, Any]] = []

    class _FakeProc:
        pid = 9876

    def _fake_popen(cmd: List[str], **kwargs: Any) -> _FakeProc:
        seen_popen.append({"cmd": cmd, **kwargs})
        return _FakeProc()

    cfg = load_config(cfg_path, missing_ok=True)
    spawned_pid = spawn_detached_server(
        cfg,
        config_path=cfg_path,
        host="127.0.0.1",
        port=18976,
        demo_mode=True,
        platform_name="win32",
        popen_fn=_fake_popen,
    )
    assert spawned_pid == 9876
    assert len(seen_popen) == 1
    assert seen_popen[0]["env"]["PYINSTALLER_RESET_ENVIRONMENT"] == "1"
    assert seen_popen[0]["cmd"][:3] == [str(fake_exe.resolve()), "console", "--foreground"]

    # Windows Task Scheduler
    win = WindowsTaskSchedulerProvider(task_prefix="PortableDeadman")
    win_script = win.build_register_script({"config_path": str(cfg_path)})
    assert str(fake_exe.resolve()) in win_script
    assert "PortableDeadmanTick" in win_script
    assert "PortableDeadmanBackupSync" in win_script
    assert "-m astrbot_deadman" not in win_script
    assert "tick --config" in win_script
    assert "backup-sync --config" in win_script

    # Linux systemd --user
    systemd = LinuxSystemdSchedulerProvider(unit_dir=tmp_path / "systemd")
    units = systemd.render_units({"config_path": str(cfg_path)})
    assert "-m astrbot_deadman" not in units["astrbot-deadman-tick.service"]
    assert "tick --config" in units["astrbot-deadman-tick.service"]

    # POSIX cron
    cron = CronSchedulerProvider()
    cron_block = cron.render_cron_block({"config_path": str(cfg_path)})
    assert "-m astrbot_deadman" not in cron_block
    assert "tick --config" in cron_block
    assert "backup-sync --config" in cron_block

    # macOS launchd
    launchd = MacOSLaunchdSchedulerProvider(agents_dir=tmp_path / "agents")
    plists = launchd.build_plists({"config_path": str(cfg_path)})
    tick_plist_xml = plists["io.astrbot-deadman.tick.plist"].decode("utf-8")
    assert "<string>-m</string>" not in tick_plist_xml
    assert "<string>tick</string>" in tick_plist_xml


def test_frozen_bundled_assets_resolve_from_meipass(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    meipass = tmp_path / "_MEI_ASSETS"
    (meipass / "web" / "ui").mkdir(parents=True)
    (meipass / "web" / "ui" / "index.html").write_text("<html>frozen</html>", encoding="utf-8")
    (meipass / "templates").mkdir(parents=True)
    (meipass / "templates" / "deadman-watch.yml").write_text("name: 'Frozen'\n", encoding="utf-8")
    (meipass / "templates" / "popup_confirm.ps1").write_text("# ps1\n", encoding="utf-8")
    (meipass / "templates" / "launch_popup.vbs").write_text("' vbs\n", encoding="utf-8")
    (meipass / "crypto").mkdir(parents=True)
    (meipass / "crypto" / "standalone_decrypt.py").write_text("# decrypt\n", encoding="utf-8")
    rules_dir = meipass / "adapters" / "astrbot" / "plugin_rules"
    rules_dir.mkdir(parents=True)
    (rules_dir / "sample_rule.json").write_text(
        '{"schema_version": 1, "plugin_id": "sample_frozen_plugin", "display_name": "Sample"}\n',
        encoding="utf-8",
    )

    fake_exe = tmp_path / "app" / "astrbot-deadman-windows-x64.exe"
    fake_exe.parent.mkdir(parents=True)
    fake_exe.write_bytes(b"MZ")

    _patch_frozen(monkeypatch, meipass=meipass, executable=fake_exe)

    assert bundle_asset_path("web", "ui", "index.html").is_file()
    assert _standalone_decrypt_source_path() == (meipass / "crypto" / "standalone_decrypt.py")
    assert load_default_workflow_template().strip() == "name: 'Frozen'"

    popup = WindowsWpfPopupProvider()
    assert popup.script_path == (meipass / "templates" / "popup_confirm.ps1")
    assert popup.vbs_launcher_path == (meipass / "templates" / "launch_popup.vbs")

    cfg = load_config(None, missing_ok=True)
    srv = DeadmanWebServer(cfg, write_meta_file=False)
    assert srv.ui_dir == (meipass / "web" / "ui")

    reg = PluginRuleRegistry.load_default()
    assert reg.match("sample_frozen_plugin") is not None

    # Frozen AstrBot sandbox candidate discovery must NEVER include the frozen .exe itself!
    monkeypatch.setattr("shutil.which", lambda _name: None)
    py_cands = _discover_astrbot_python_candidates(None, tmp_path)
    assert fake_exe.resolve() not in [c.resolve() for c in py_cands]


def test_cli_zero_arg_defaults_to_console_launch(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    captured: List[Dict[str, Any]] = []

    def fake_launch_console(**kwargs: Any) -> Dict[str, Any]:
        captured.append(dict(kwargs))
        return {
            "ok": True,
            "reused": False,
            "pid": 4242,
            "host": "127.0.0.1",
            "port": 18972,
            "demo_mode": False,
            "base_url": "http://127.0.0.1:18972/",
            "url": "http://127.0.0.1:18972/?token=abc",
            "browser_opened": True,
            "browser_detail": "windows_app:msedge.exe",
        }

    monkeypatch.setattr("astrbot_deadman.cli.launch_console", fake_launch_console)
    monkeypatch.chdir(tmp_path)

    rc = cli_main([])
    assert rc == 0
    assert len(captured) == 1
    assert captured[0]["demo_mode"] is False
    assert captured[0]["no_browser"] is False
    assert captured[0]["config_path"] == (tmp_path / "config.json").resolve()
    out = capsys.readouterr().out
    assert "http://127.0.0.1:18972/" in out


def test_cli_help_and_version_do_not_launch_console(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail_if_called(**_kwargs: Any) -> Dict[str, Any]:
        raise AssertionError("launch_console must not be called for --help / --version")

    monkeypatch.setattr("astrbot_deadman.cli.launch_console", fail_if_called)

    with pytest.raises(SystemExit) as exc_help:
        cli_main(["--help"])
    assert exc_help.value.code == 0
    assert "astrbot-deadman" in capsys.readouterr().out

    with pytest.raises(SystemExit) as exc_ver:
        cli_main(["--version"])
    assert exc_ver.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_packaging_files_and_icon_valid() -> None:
    spec_path = REPO_ROOT / "packaging" / "astrbot_deadman.spec"
    build_script = REPO_ROOT / "packaging" / "build_exe.py"
    entry_script = REPO_ROOT / "packaging" / "entrypoint.py"
    icon_path = REPO_ROOT / "packaging" / "icon.ico"

    assert spec_path.is_file()
    assert build_script.is_file()
    assert entry_script.is_file()
    assert icon_path.is_file()

    # Validate Windows ICO header (reserved=0, type=1, count>=4)
    raw_ico = icon_path.read_bytes()
    reserved, ico_type, count = struct.unpack("<HHH", raw_ico[:6])
    assert reserved == 0
    assert ico_type == 1
    assert count >= 4


def test_release_workflow_yaml_valid() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
    assert wf_path.is_file()
    parsed = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    assert isinstance(parsed, dict)

    # PyYAML 1.1 parses bare `on:` as boolean True.
    triggers = parsed.get("on") or parsed.get(True)
    assert isinstance(triggers, dict)
    assert "push" in triggers
    assert "v*" in triggers["push"]["tags"]
    assert "workflow_dispatch" in triggers

    jobs = parsed.get("jobs")
    assert isinstance(jobs, dict)
    for required_job in ("build-python", "build-windows-exe", "publish-release"):
        assert required_job in jobs

    assert jobs["build-windows-exe"]["runs-on"] == "windows-latest"
    assert set(jobs["publish-release"]["needs"]) == {"build-python", "build-windows-exe"}

    # Verify Node 24-native checkout & setup-python actions are used across jobs.
    raw_text = wf_path.read_text(encoding="utf-8")
    assert "actions/checkout@v6" in raw_text
    assert "actions/setup-python@v6" in raw_text
    assert "SHA256SUMS.txt" in raw_text
    assert "astrbot-deadman-windows-x64.exe" in raw_text
    assert "standalone_decrypt.py" in raw_text
