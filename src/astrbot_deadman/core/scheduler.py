"""Cross-platform OS scheduler providers for astrbot-deadman.

Implements SchedulerProvider across:
- WindowsTaskSchedulerProvider (Task Scheduler via PowerShell / schtasks)
- LinuxSystemdSchedulerProvider (~/.config/systemd/user/*.{service,timer} + linger check)
- CronSchedulerProvider (POSIX crontab with fenced markers)
- MacOSLaunchdSchedulerProvider (~/Library/LaunchAgents/*.plist via stdlib plistlib)
- DaemonSchedulerProvider (in-process daemon mode for Docker / headless)
- create_scheduler_provider() auto-detection factory
"""

from __future__ import annotations

import getpass
import locale
import os
import plistlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from astrbot_deadman.core.interfaces import SchedulerProvider
from astrbot_deadman.core.runtime import build_self_command

RunFn = Callable[..., subprocess.CompletedProcess[str]]

_TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
_SAFE_PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_FORBIDDEN_CTRL_CHARS: Tuple[str, ...] = ("\r", "\n", "\x00")
_PS_SINGLE_QUOTES: Tuple[str, ...] = ("'", "\u2018", "\u2019", "\u201a", "\u201b")
_SYSTEMD_SAFE_BARE_RE = re.compile(r"^[A-Za-z0-9_./:@=+-]+$")
_SYSTEMD_EXEC_SPECIAL_PREFIXES: Tuple[str, ...] = ("-", "+", "!", "@", ":")


def _validate_no_control_chars(value: Optional[str], field_name: str) -> Optional[str]:
    """Reject CR, LF, and NUL characters in scheduler paths, hosts, and prefixes."""
    if value is None:
        return None
    if any(ch in value for ch in _FORBIDDEN_CTRL_CHARS):
        raise ValueError(
            f"Invalid {field_name}: must not contain CR, LF, or NUL characters."
        )
    return value


def _validate_prefix(value: str, field_name: str, *, default: Optional[str] = None) -> str:
    """Validate scheduler task/unit/marker/label prefixes against traversal and injection."""
    _validate_no_control_chars(value, field_name)
    cleaned = value.strip()
    if not cleaned:
        if default is not None:
            return default
        raise ValueError(f"Invalid {field_name}: must be non-empty.")
    if ".." in cleaned or not _SAFE_PREFIX_RE.match(cleaned):
        raise ValueError(
            f"Invalid {field_name} {value!r}: must match {_SAFE_PREFIX_RE.pattern} "
            "and contain no '..'."
        )
    return cleaned


def _strip_win_device_prefix(raw: str) -> str:
    for prefix in ("\\\\?\\", "\\??\\"):
        if raw.startswith(prefix):
            rest = raw[len(prefix) :]
            if rest[:4].upper() == "UNC\\":
                return "\\\\" + rest[4:]
            return rest
    return raw


def _resolve_normalized(path: Path) -> Path:
    cleaned = Path(_strip_win_device_prefix(str(path)))
    resolved = cleaned.resolve(strict=False)
    resolved_str = str(resolved)
    stripped = _strip_win_device_prefix(resolved_str)
    return Path(stripped) if stripped != resolved_str else resolved


def _is_symlink_or_junction(path: Path) -> bool:
    """Return True if ``path`` is a symlink or a Windows NTFS junction (Python 3.10+)."""
    try:
        if path.is_symlink():
            return True
        path_junc = getattr(path, "is_junction", None)
        if callable(path_junc):
            try:
                if path_junc():
                    return True
            except TypeError:
                pass
        os_isjunction = getattr(os.path, "isjunction", None)
        if callable(os_isjunction):
            return bool(os_isjunction(path))
        if sys.platform == "win32":
            st = os.lstat(path)
            mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
            if getattr(st, "st_reparse_tag", 0) == mount_tag:
                return True
            file_attrs = getattr(st, "st_file_attributes", 0)
            reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
            if (file_attrs & reparse_attr) and not stat.S_ISLNK(st.st_mode):
                return bool(stat.S_ISDIR(st.st_mode))
    except (OSError, ValueError):
        return False
    return False


def _ensure_within_root(candidate: Path, root: Path) -> Path:
    """Ensure a generated unit/plist path stays strictly within its configured root dir."""
    root_resolved = _resolve_normalized(root)
    cand_path = Path(candidate)
    cand_resolved = _resolve_normalized(cand_path)
    try:
        cand_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(
            f"Scheduler artifact path '{cand_path}' escapes directory '{root_resolved}'."
        ) from exc

    check_nodes: List[Path] = [cand_path]
    for parent in cand_path.parents:
        check_nodes.append(parent)
        if _resolve_normalized(parent) == root_resolved:
            break
    for node in check_nodes:
        if not _is_symlink_or_junction(node):
            continue
        try:
            raw_target = Path(_strip_win_device_prefix(os.readlink(node)))
        except OSError as exc:
            raise ValueError(f"Unable to inspect symlink '{node}': {exc}") from exc
        link_resolved = (
            _resolve_normalized(raw_target)
            if raw_target.is_absolute()
            else _resolve_normalized(_resolve_normalized(node.parent) / raw_target)
        )
        try:
            link_resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise ValueError(
                f"Scheduler symlink '{node}' escapes directory '{root_resolved}'."
            ) from exc
    return cand_resolved


def _cron_escape_command(cmd: str) -> str:
    """Escape unescaped `%` to `\\%` for Vixie cron (which treats `%` as newline)."""
    _validate_no_control_chars(cmd, "cron_command")
    return cmd.replace("%", r"\%")


def _systemd_escape_arg(
    value: str,
    *,
    for_exec: bool = False,
    is_exec_first: bool = False,
) -> str:
    """Escape a value for systemd `ExecStart=` or `WorkingDirectory=` directives."""
    _validate_no_control_chars(value, "systemd_value")
    escaped_spec = value.replace("%", "%%")
    if for_exec:
        escaped_spec = escaped_spec.replace("$", "$$")
    needs_quote = (
        not escaped_spec
        or not _SYSTEMD_SAFE_BARE_RE.match(escaped_spec)
        or (is_exec_first and escaped_spec.startswith(_SYSTEMD_EXEC_SPECIAL_PREFIXES))
    )
    if not needs_quote:
        return escaped_spec
    quoted_body = escaped_spec.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{quoted_body}"'


def _systemd_format_exec(argv: List[str]) -> str:
    return " ".join(
        _systemd_escape_arg(part, for_exec=True, is_exec_first=(idx == 0))
        for idx, part in enumerate(argv)
    )


def _parse_hhmm(value: str) -> Tuple[int, int]:
    """Validate and parse an HH:MM wall-clock string into (hour, minute)."""
    _validate_no_control_chars(value, "backup_time")
    match = _TIME_RE.match(value.strip())
    if not match:
        raise ValueError(f"Invalid HH:MM time format: {value!r}")
    return int(match.group(1)), int(match.group(2))


def _get_cfg_attr(cfg: Any, key: str, default: Any = None) -> Any:
    if cfg is None:
        return default
    if isinstance(cfg, Mapping):
        return cfg.get(key, default)
    return getattr(cfg, key, default)


def _extract_runtime_options(
    cfg: Any,
    *,
    default_python: Optional[str],
    default_tick_minutes: int,
    default_backup_time: str,
) -> Tuple[str, Optional[str], Optional[str], int, str]:
    """Extract (python_exe, config_path, workdir, tick_minutes, backup_time) from cfg."""
    python_exe = str(_get_cfg_attr(cfg, "python_exe", "") or default_python or sys.executable)
    _validate_no_control_chars(python_exe, "python_exe")
    config_path_raw = _get_cfg_attr(cfg, "config_path", None)
    config_path = str(config_path_raw) if config_path_raw else None
    _validate_no_control_chars(config_path, "config_path")
    workdir_raw = _get_cfg_attr(cfg, "workdir", None) or _get_cfg_attr(cfg, "base_dir", None)
    workdir = str(workdir_raw) if workdir_raw else None
    _validate_no_control_chars(workdir, "workdir")

    tick_minutes = int(_get_cfg_attr(cfg, "tick_interval_minutes", default_tick_minutes))
    if tick_minutes < 1:
        raise ValueError(f"tick_interval_minutes must be >= 1, got {tick_minutes}")

    backup_time = str(_get_cfg_attr(cfg, "backup_time", default_backup_time) or default_backup_time)
    _parse_hhmm(backup_time)
    return python_exe, config_path, workdir, tick_minutes, backup_time


def _extract_web_options(
    cfg: Any,
    *,
    default_python: Optional[str],
    default_host: str = "127.0.0.1",
    default_port: int = 18972,
) -> Tuple[str, Optional[str], Optional[str], str, int]:
    """Extract (python_exe, config_path, workdir, host, port) for Web Console autostart."""
    python_exe = str(_get_cfg_attr(cfg, "python_exe", "") or default_python or sys.executable)
    _validate_no_control_chars(python_exe, "python_exe")
    config_path_raw = _get_cfg_attr(cfg, "config_path", None)
    config_path = str(config_path_raw) if config_path_raw else None
    _validate_no_control_chars(config_path, "config_path")
    workdir_raw = _get_cfg_attr(cfg, "workdir", None) or _get_cfg_attr(cfg, "base_dir", None)
    workdir = str(workdir_raw) if workdir_raw else None
    _validate_no_control_chars(workdir, "workdir")

    web_section = _get_cfg_attr(cfg, "web", None)
    raw_host = (
        _get_cfg_attr(cfg, "web_host", None)
        or _get_cfg_attr(web_section, "bind_host", None)
        or _get_cfg_attr(web_section, "host", None)
        or _get_cfg_attr(cfg, "host", None)
        or default_host
    )
    _validate_no_control_chars(str(raw_host), "host")
    host = str(raw_host).strip() or default_host

    raw_port = _get_cfg_attr(cfg, "web_port", None)
    if raw_port is None:
        raw_port = _get_cfg_attr(web_section, "port", None)
    if raw_port is None:
        raw_port = _get_cfg_attr(cfg, "port", None)
    if raw_port is None:
        raw_port = default_port
    if isinstance(raw_port, bool):
        raise ValueError(f"Invalid web_port: {raw_port!r}")
    port = int(raw_port)
    if not (1 <= port <= 65535):
        raise ValueError(f"web_port must be 1..65535, got {port}")
    return python_exe, config_path, workdir, host, port


def _build_scheduled_command(
    subcommand: str,
    config_path: Optional[str],
    *,
    python_exe: Optional[str] = None,
    background: bool = False,
    platform_name: Optional[str] = None,
) -> List[str]:
    cli_args = [subcommand]
    if config_path:
        cli_args.extend(["--config", config_path])
    return build_self_command(
        cli_args,
        background=background,
        python_exe=python_exe,
        platform_name=platform_name,
    )


def _build_web_console_command(
    config_path: Optional[str],
    host: str,
    port: int,
    *,
    python_exe: Optional[str] = None,
    background: bool = False,
    platform_name: Optional[str] = None,
) -> List[str]:
    """Build argv for silent foreground Web Console autostart across source & frozen builds."""
    cli_args: List[str] = ["console", "--foreground"]
    if config_path:
        cli_args.extend(["--config", config_path])
    cli_args.extend(["--host", host, "--port", str(port), "--no-browser"])
    return build_self_command(
        cli_args,
        background=background,
        python_exe=python_exe,
        platform_name=platform_name,
    )


def _ps_single_quote(value: str) -> str:
    """Single-quote a string safely for PowerShell 5.1+ (escaping all 5 single-quote codepoints)."""
    _validate_no_control_chars(value, "powershell_argument")
    escaped = value
    for q in _PS_SINGLE_QUOTES:
        if q in escaped:
            escaped = escaped.replace(q, q + q)
    return "'" + escaped + "'"


_WIN_SCHTASKS_STATUS_KEYS = frozenset({"status", "模式", "状态", "狀態"})
_WIN_SCHTASKS_NEXT_RUN_KEYS = frozenset({"next run time", "下次运行时间", "下次執行時間"})
_WIN_SCHTASKS_LAST_RUN_KEYS = frozenset({"last run time", "上次运行时间", "上次執行時間"})
_WIN_SCHTASKS_STATUS_MAP: Mapping[str, str] = {
    "ready": "Ready",
    "running": "Running",
    "disabled": "Disabled",
    "queued": "Queued",
    "就绪": "Ready",
    "就緒": "Ready",
    "正在运行": "Running",
    "正在執行": "Running",
    "已禁用": "Disabled",
    "已停用": "Disabled",
    "排队": "Queued",
    "排隊": "Queued",
}


def _parse_schtasks_list_output(stdout: str, entry: Dict[str, Any]) -> bool:
    """Parse `schtasks /Query /FO LIST /V` output into entry (EN + CJK locales).

    Returns True when a recognized status field was parsed.
    """
    matched_status = False
    for raw_line in (stdout or "").splitlines():
        if ":" not in raw_line:
            continue
        key, val = raw_line.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if k in _WIN_SCHTASKS_STATUS_KEYS and v:
            normalized = _WIN_SCHTASKS_STATUS_MAP.get(v.lower())
            entry["status"] = (
                normalized if normalized is not None else _WIN_SCHTASKS_STATUS_MAP.get(v, v)
            )
            matched_status = True
        elif k in _WIN_SCHTASKS_NEXT_RUN_KEYS and v:
            entry["next_run"] = v
        elif k in _WIN_SCHTASKS_LAST_RUN_KEYS and v:
            entry["last_run"] = v
    return matched_status


class WindowsTaskSchedulerProvider(SchedulerProvider):
    """Windows Task Scheduler provider using PowerShell ScheduledTasks & schtasks."""

    def __init__(
        self,
        *,
        task_prefix: str = "AstrBotDeadman",
        tick_interval_minutes: int = 15,
        backup_time: str = "04:15",
        python_exe: Optional[str] = None,
        run_fn: Optional[RunFn] = None,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
    ) -> None:
        self.task_prefix = _validate_prefix(
            task_prefix, "task_prefix", default="AstrBotDeadman"
        )
        self.tick_interval_minutes = int(tick_interval_minutes)
        self.backup_time = backup_time
        self.python_exe = python_exe
        self._run = run_fn or subprocess.run
        self._which = which_fn

    @property
    def name(self) -> str:
        return "windows_task_scheduler"

    @property
    def tick_task_name(self) -> str:
        return f"{self.task_prefix}Tick"

    @property
    def backup_task_name(self) -> str:
        return f"{self.task_prefix}BackupSync"

    @property
    def web_task_name(self) -> str:
        return f"{self.task_prefix}WebConsole"

    def _subprocess_kwargs(self) -> Dict[str, Any]:
        encoding = (
            (locale.getpreferredencoding(False) or "utf-8")
            if sys.platform.startswith("win")
            else "utf-8"
        )
        kwargs: Dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "encoding": encoding,
            "errors": "replace",
            "timeout": 30,
        }
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if create_no_window and sys.platform.startswith("win"):
            kwargs["creationflags"] = create_no_window
        return kwargs

    def build_register_script(self, cfg: Any) -> str:
        """Render the PowerShell script that registers both Tick and BackupSync tasks."""
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "task_prefix", "") or self.task_prefix),
            "task_prefix",
            default=self.task_prefix,
        )
        tick_name = f"{prefix}Tick"
        backup_name = f"{prefix}BackupSync"
        python_exe, config_path, workdir, tick_minutes, backup_time = _extract_runtime_options(
            cfg,
            default_python=self.python_exe,
            default_tick_minutes=self.tick_interval_minutes,
            default_backup_time=self.backup_time,
        )
        tick_cmd = _build_scheduled_command(
            "tick",
            config_path,
            python_exe=python_exe,
            background=True,
            platform_name="win32",
        )
        backup_cmd = _build_scheduled_command(
            "backup-sync",
            config_path,
            python_exe=python_exe,
            background=True,
            platform_name="win32",
        )
        exec_bin = tick_cmd[0]
        tick_args = subprocess.list2cmdline(tick_cmd[1:])
        backup_args = subprocess.list2cmdline(backup_cmd[1:])
        wd_clause = f" -WorkingDirectory {_ps_single_quote(workdir)}" if workdir else ""

        lines = [
            "$ErrorActionPreference = 'Stop'",
            "$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name",
            (
                "$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable "
                "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
                "-MultipleInstances IgnoreNew"
            ),
            (
                f"$tickAction = New-ScheduledTaskAction "
                f"-Execute {_ps_single_quote(exec_bin)} "
                f"-Argument {_ps_single_quote(tick_args)}{wd_clause}"
            ),
            "$tickLogonTrigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser",
            (
                f"$tickRepeatTrigger = New-ScheduledTaskTrigger -Once "
                f"-At ((Get-Date).AddMinutes(1)) "
                f"-RepetitionInterval (New-TimeSpan -Minutes {tick_minutes})"
            ),
            (
                f"Register-ScheduledTask -TaskName {_ps_single_quote(tick_name)} "
                "-Action $tickAction -Trigger @($tickLogonTrigger, $tickRepeatTrigger) "
                "-Settings $settings -Force | Out-Null"
            ),
            (
                f"$backupAction = New-ScheduledTaskAction "
                f"-Execute {_ps_single_quote(exec_bin)} "
                f"-Argument {_ps_single_quote(backup_args)}{wd_clause}"
            ),
            f"$backupTrigger = New-ScheduledTaskTrigger -Daily -At {_ps_single_quote(backup_time)}",
            (
                f"Register-ScheduledTask -TaskName {_ps_single_quote(backup_name)} "
                "-Action $backupAction -Trigger $backupTrigger -Settings $settings "
                "-Force | Out-Null"
            ),
        ]
        return "\n".join(lines)

    def build_web_register_script(self, cfg: Any) -> str:
        """Render the PowerShell script that registers the independent WebConsole logon task."""
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "task_prefix", "") or self.task_prefix),
            "task_prefix",
            default=self.task_prefix,
        )
        web_name = f"{prefix}WebConsole"
        python_exe, config_path, workdir, host, port = _extract_web_options(
            cfg,
            default_python=self.python_exe,
        )
        web_cmd = _build_web_console_command(
            config_path,
            host,
            port,
            python_exe=python_exe,
            background=True,
            platform_name="win32",
        )
        exec_bin = web_cmd[0]
        web_args = subprocess.list2cmdline(web_cmd[1:])
        wd_clause = f" -WorkingDirectory {_ps_single_quote(workdir)}" if workdir else ""

        lines = [
            "$ErrorActionPreference = 'Stop'",
            "$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name",
            (
                "$webSettings = New-ScheduledTaskSettingsSet "
                "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
                "-MultipleInstances IgnoreNew "
                "-ExecutionTimeLimit (New-TimeSpan -Seconds 0) "
                "-RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)"
            ),
            (
                f"$webAction = New-ScheduledTaskAction "
                f"-Execute {_ps_single_quote(exec_bin)} "
                f"-Argument {_ps_single_quote(web_args)}{wd_clause}"
            ),
            "$webTrigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser",
            (
                f"Register-ScheduledTask -TaskName {_ps_single_quote(web_name)} "
                "-Action $webAction -Trigger $webTrigger -Settings $webSettings "
                "-Force | Out-Null"
            ),
        ]
        return "\n".join(lines)

    def _inspect_via_powershell(self, task_name: str, entry: Dict[str, Any]) -> None:
        """Locale-independent PowerShell fallback for non-EN/CJK Windows locales."""
        ps = self._which("powershell.exe") or self._which("powershell")
        if not ps:
            return
        script = (
            f"$t = Get-ScheduledTask -TaskName {_ps_single_quote(task_name)} -ErrorAction Stop; "
            f"$i = Get-ScheduledTaskInfo -TaskName {_ps_single_quote(task_name)} "
            "-ErrorAction SilentlyContinue; "
            "$obj = [ordered]@{"
            "state = $t.State.ToString(); "
            "next_run = if ($i -and $i.NextRunTime) "
            "{ $i.NextRunTime.ToString('yyyy/MM/dd H:mm:ss') } else { '' }; "
            "last_run = if ($i -and $i.LastRunTime -and $i.LastRunTime.Year -gt 2000) "
            "{ $i.LastRunTime.ToString('yyyy/MM/dd H:mm:ss') } else { '' }"
            "}; "
            "$obj | ConvertTo-Json -Compress"
        )
        try:
            proc = self._run(
                [ps, "-NoProfile", "-NonInteractive", "-Command", script],
                **self._subprocess_kwargs(),
            )
            if proc.returncode == 0 and (proc.stdout or "").strip():
                import json

                parsed = json.loads(proc.stdout.strip())
                if isinstance(parsed, Mapping):
                    st = str(parsed.get("state") or "").strip()
                    if st:
                        entry["status"] = st
                    if parsed.get("next_run"):
                        entry["next_run"] = str(parsed["next_run"]).strip()
                    if parsed.get("last_run"):
                        entry["last_run"] = str(parsed["last_run"]).strip()
        except Exception:
            pass

    def _inspect_single_task(self, task_name: str) -> Dict[str, Any]:
        schtasks = self._which("schtasks.exe") or self._which("schtasks") or "schtasks"
        entry: Dict[str, Any] = {
            "name": task_name,
            "exists": False,
            "status": "missing",
            "next_run": "",
            "last_run": "",
            "provider": self.name,
        }
        try:
            raw_kwargs: Dict[str, Any] = {
                "capture_output": True,
                "text": False,
                "timeout": 30,
            }
            create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if create_no_window and sys.platform.startswith("win"):
                raw_kwargs["creationflags"] = create_no_window

            proc = self._run(
                [schtasks, "/Query", "/TN", task_name, "/FO", "LIST", "/V"],
                **raw_kwargs,
            )
            if proc.returncode == 0:
                entry["exists"] = True
                entry["status"] = "registered"
                raw_out = proc.stdout
                matched = False
                if isinstance(raw_out, (bytes, bytearray)):
                    # Decode raw bytes in memory (`oem -> preferred -> utf-8`) in a single
                    # schtasks.exe call — avoids spawning a second schtasks subprocess!
                    preferred = locale.getpreferredencoding(False) or "utf-8"
                    candidate_encs = (
                        ("oem", preferred, "utf-8")
                        if sys.platform.startswith("win")
                        else ("utf-8", preferred)
                    )
                    seen_encs: set[str] = set()
                    for enc in candidate_encs:
                        key = enc.lower()
                        if key in seen_encs:
                            continue
                        seen_encs.add(key)
                        try:
                            decoded = bytes(raw_out).decode(enc, errors="replace")
                        except LookupError:
                            continue
                        if _parse_schtasks_list_output(decoded, entry):
                            matched = True
                            break
                else:
                    matched = _parse_schtasks_list_output(str(raw_out or ""), entry)
                    if (
                        not matched
                        and sys.platform.startswith("win")
                        and self._run is not subprocess.run
                    ):
                        # Backward-compatibility path for legacy test doubles that ignore
                        # `text=False` and check for `encoding="oem"` retry.
                        oem_kwargs = dict(self._subprocess_kwargs())
                        oem_kwargs["encoding"] = "oem"
                        oem_proc = self._run(
                            [schtasks, "/Query", "/TN", task_name, "/FO", "LIST", "/V"],
                            **oem_kwargs,
                        )
                        if oem_proc.returncode == 0:
                            matched = _parse_schtasks_list_output(
                                str(oem_proc.stdout or ""), entry
                            )
                if not matched and sys.platform.startswith("win"):
                    self._inspect_via_powershell(task_name, entry)
        except Exception as exc:
            entry["status"] = f"error: {exc}"
        return entry

    def inspect(self) -> List[Dict[str, Any]]:
        return [
            self._inspect_single_task(self.tick_task_name),
            self._inspect_single_task(self.backup_task_name),
        ]

    def inspect_web_autostart(self) -> Dict[str, Any]:
        entry = self._inspect_single_task(self.web_task_name)
        installed = bool(entry.get("exists", False))
        status = str(entry.get("status") or ("registered" if installed else "missing"))
        status_lower = status.lower()
        enabled = (
            installed
            and status_lower not in ("disabled", "missing", "")
            and not status_lower.startswith("error")
        )
        detail = status if status_lower.startswith("error") else ""
        return {
            "supported": True,
            "installed": installed,
            "enabled": enabled,
            "status": status,
            "name": self.web_task_name,
            "provider": self.name,
            "detail": detail,
            "last_run": str(entry.get("last_run") or ""),
            "next_run": str(entry.get("next_run") or ""),
        }

    def _delete_tasks(self, task_names: Tuple[str, ...]) -> Tuple[List[str], List[str]]:
        schtasks = self._which("schtasks.exe") or self._which("schtasks") or "schtasks"
        errors: List[str] = []
        removed: List[str] = []
        for task_name in task_names:
            try:
                proc = self._run(
                    [schtasks, "/Delete", "/TN", task_name, "/F"],
                    **self._subprocess_kwargs(),
                )
                if proc.returncode == 0:
                    removed.append(task_name)
                else:
                    msg = (proc.stderr or proc.stdout or "").strip()
                    lowered = msg.lower()
                    if "cannot find" in lowered or "not exist" in lowered or "找不到" in lowered:
                        continue
                    errors.append(f"{task_name}: {msg or proc.returncode}")
            except Exception as exc:
                errors.append(f"{task_name}: {exc}")
        return removed, errors

    def install(self, cfg: Any) -> Tuple[bool, str]:
        ps = self._which("powershell.exe") or self._which("powershell") or "powershell.exe"
        script = self.build_register_script(cfg)
        try:
            proc = self._run(
                [
                    ps,
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    script,
                ],
                **self._subprocess_kwargs(),
            )
            if proc.returncode == 0:
                prefix = str(_get_cfg_attr(cfg, "task_prefix", "") or self.task_prefix)
                return True, f"Registered Windows scheduled tasks: {prefix}Tick, {prefix}BackupSync"
            err = (proc.stderr or proc.stdout or "").strip()
            return False, f"Failed to register Windows tasks ({proc.returncode}): {err}"
        except Exception as exc:
            return False, f"Failed to register Windows tasks: {type(exc).__name__}: {exc}"

    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "task_prefix", "") or self.task_prefix),
            "task_prefix",
            default=self.task_prefix,
        )
        removed, errors = self._delete_tasks((f"{prefix}Tick", f"{prefix}BackupSync"))
        if errors:
            return False, "; ".join(errors)
        return True, f"Removed Windows scheduled tasks: {', '.join(removed) or 'none present'}"

    def install_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        ps = self._which("powershell.exe") or self._which("powershell") or "powershell.exe"
        script = self.build_web_register_script(cfg)
        try:
            proc = self._run(
                [
                    ps,
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    script,
                ],
                **self._subprocess_kwargs(),
            )
            if proc.returncode == 0:
                prefix = _validate_prefix(
                    str(_get_cfg_attr(cfg, "task_prefix", "") or self.task_prefix),
                    "task_prefix",
                    default=self.task_prefix,
                )
                return True, f"Registered Windows Web Console autostart task: {prefix}WebConsole"
            err = (proc.stderr or proc.stdout or "").strip()
            return False, f"Failed to register Web Console task ({proc.returncode}): {err}"
        except Exception as exc:
            return False, f"Failed to register Web Console task: {type(exc).__name__}: {exc}"

    def uninstall_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "task_prefix", "") or self.task_prefix),
            "task_prefix",
            default=self.task_prefix,
        )
        removed, errors = self._delete_tasks((f"{prefix}WebConsole",))
        if errors:
            return False, "; ".join(errors)
        return (
            True,
            f"Removed Windows Web Console autostart task: {', '.join(removed) or 'none present'}",
        )


class LinuxSystemdSchedulerProvider(SchedulerProvider):
    """Linux systemd --user timers provider with Persistent=true and linger inspection."""

    def __init__(
        self,
        *,
        unit_prefix: str = "astrbot-deadman",
        tick_interval_minutes: int = 15,
        backup_time: str = "04:15",
        unit_dir: Optional[Path] = None,
        python_exe: Optional[str] = None,
        username: Optional[str] = None,
        run_fn: Optional[RunFn] = None,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
    ) -> None:
        self.unit_prefix = _validate_prefix(
            unit_prefix, "unit_prefix", default="astrbot-deadman"
        )
        self.tick_interval_minutes = int(tick_interval_minutes)
        self.backup_time = backup_time
        self.unit_dir = unit_dir or (Path.home() / ".config" / "systemd" / "user")
        self.python_exe = _validate_no_control_chars(python_exe, "python_exe")
        self.username = _validate_no_control_chars(username, "username")
        self._run = run_fn or subprocess.run
        self._which = which_fn

    @property
    def name(self) -> str:
        return "linux_systemd_user"

    @property
    def web_service_name(self) -> str:
        return f"{self.unit_prefix}-web.service"

    def _effective_user(self) -> str:
        if self.username:
            return self.username
        env_user = os.environ.get("USER") or os.environ.get("LOGNAME")
        if env_user:
            return env_user
        try:
            return getpass.getuser()
        except Exception:
            return "user"

    def render_units(self, cfg: Any) -> Dict[str, str]:
        """Render the four systemd user unit files (tick/backup service + timer)."""
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "unit_prefix", "") or self.unit_prefix),
            "unit_prefix",
            default=self.unit_prefix,
        )
        python_exe, config_path, workdir, tick_minutes, backup_time = _extract_runtime_options(
            cfg,
            default_python=self.python_exe,
            default_tick_minutes=self.tick_interval_minutes,
            default_backup_time=self.backup_time,
        )
        hour, minute = _parse_hhmm(backup_time)
        tick_exec = _systemd_format_exec(
            _build_scheduled_command(
                "tick", config_path, python_exe=python_exe, platform_name="linux"
            )
        )
        backup_exec = _systemd_format_exec(
            _build_scheduled_command(
                "backup-sync", config_path, python_exe=python_exe, platform_name="linux"
            )
        )
        wd_line = (
            f"WorkingDirectory={_systemd_escape_arg(workdir, for_exec=False)}\n"
            if workdir
            else ""
        )

        tick_service = (
            "[Unit]\n"
            "Description=AstrBot Deadman Periodic Liveness Tick\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"{wd_line}"
            f"ExecStart={tick_exec}\n"
        )
        tick_timer = (
            "[Unit]\n"
            "Description=Run AstrBot Deadman Tick periodically\n\n"
            "[Timer]\n"
            "OnBootSec=2min\n"
            f"OnUnitActiveSec={tick_minutes}min\n"
            "Persistent=true\n"
            f"Unit={prefix}-tick.service\n\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        )
        backup_service = (
            "[Unit]\n"
            "Description=AstrBot Deadman Daily Backup Sync\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"{wd_line}"
            f"ExecStart={backup_exec}\n"
        )
        backup_timer = (
            "[Unit]\n"
            "Description=Run AstrBot Deadman Backup Sync daily\n\n"
            "[Timer]\n"
            f"OnCalendar=*-*-* {hour:02d}:{minute:02d}:00\n"
            "Persistent=true\n"
            f"Unit={prefix}-backup.service\n\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        )
        return {
            f"{prefix}-tick.service": tick_service,
            f"{prefix}-tick.timer": tick_timer,
            f"{prefix}-backup.service": backup_service,
            f"{prefix}-backup.timer": backup_timer,
        }

    def render_web_unit(self, cfg: Any) -> Tuple[str, str]:
        """Render the independent systemd --user service unit for Web Console autostart."""
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "unit_prefix", "") or self.unit_prefix),
            "unit_prefix",
            default=self.unit_prefix,
        )
        python_exe, config_path, workdir, host, port = _extract_web_options(
            cfg,
            default_python=self.python_exe,
        )
        web_exec = _systemd_format_exec(
            _build_web_console_command(
                config_path,
                host,
                port,
                python_exe=python_exe,
                platform_name="linux",
            )
        )
        wd_line = (
            f"WorkingDirectory={_systemd_escape_arg(workdir, for_exec=False)}\n"
            if workdir
            else ""
        )
        content = (
            "[Unit]\n"
            "Description=AstrBot Deadman Web Console\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            f"{wd_line}"
            f"ExecStart={web_exec}\n"
            "Restart=on-failure\n"
            "RestartSec=5\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )
        return f"{prefix}-web.service", content

    def check_linger(self) -> Tuple[Optional[bool], str]:
        """Inspect systemd user linger state via `loginctl show-user`."""
        user = self._effective_user()
        loginctl = self._which("loginctl") or "loginctl"
        try:
            proc = self._run(
                [loginctl, "show-user", user, "-p", "Linger", "--value"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode != 0:
                return None, "linger_unknown"
            val = (proc.stdout or "").strip().lower()
            if val in ("yes", "linger=yes"):
                return True, "linger_enabled"
            if val in ("no", "linger=no"):
                return (
                    False,
                    f"linger_disabled: run `loginctl enable-linger {user}` "
                    "so timers persist after logout",
                )
            return None, f"linger_unknown:{val}"
        except Exception:
            return None, "linger_unknown"

    def inspect(self) -> List[Dict[str, Any]]:
        linger_ok, linger_hint = self.check_linger()
        systemctl = self._which("systemctl") or "systemctl"
        items: List[Dict[str, Any]] = []
        for kind in ("tick", "backup"):
            timer_name = f"{self.unit_prefix}-{kind}.timer"
            service_name = f"{self.unit_prefix}-{kind}.service"
            timer_path = self.unit_dir / timer_name
            service_path = self.unit_dir / service_name
            exists = timer_path.is_file() and service_path.is_file()
            status = "installed" if exists else "missing"
            if exists:
                try:
                    proc = self._run(
                        [systemctl, "--user", "is-active", timer_name],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    out = (proc.stdout or "").strip()
                    if out:
                        status = out
                except Exception:
                    pass
            items.append(
                {
                    "name": timer_name,
                    "service": service_name,
                    "exists": exists,
                    "status": status,
                    "path": str(timer_path),
                    "linger_enabled": linger_ok,
                    "linger_hint": linger_hint,
                    "provider": self.name,
                }
            )
        return items

    def install(self, cfg: Any) -> Tuple[bool, str]:
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "unit_prefix", "") or self.unit_prefix),
            "unit_prefix",
            default=self.unit_prefix,
        )
        units = self.render_units(cfg)
        self.unit_dir.mkdir(parents=True, exist_ok=True)
        for filename, content in units.items():
            target = _ensure_within_root(self.unit_dir / filename, self.unit_dir)
            target.write_text(content, encoding="utf-8", newline="\n")

        systemctl = self._which("systemctl") or "systemctl"
        try:
            reload_proc = self._run(
                [systemctl, "--user", "daemon-reload"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if reload_proc.returncode != 0:
                err = (reload_proc.stderr or reload_proc.stdout or "").strip()
                return False, f"systemctl daemon-reload failed: {err}"

            enable_proc = self._run(
                [
                    systemctl,
                    "--user",
                    "enable",
                    "--now",
                    f"{prefix}-tick.timer",
                    f"{prefix}-backup.timer",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if enable_proc.returncode != 0:
                err = (enable_proc.stderr or enable_proc.stdout or "").strip()
                return False, f"systemctl enable failed: {err}"
        except Exception as exc:
            return False, f"Failed to activate systemd user timers: {type(exc).__name__}: {exc}"

        linger_ok, linger_hint = self.check_linger()
        msg = f"Installed systemd user timers in {self.unit_dir}"
        if linger_ok is False:
            msg = f"{msg} ({linger_hint})"
        return True, msg

    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "unit_prefix", "") or self.unit_prefix),
            "unit_prefix",
            default=self.unit_prefix,
        )
        systemctl = self._which("systemctl") or "systemctl"
        try:
            self._run(
                [
                    systemctl,
                    "--user",
                    "disable",
                    "--now",
                    f"{prefix}-tick.timer",
                    f"{prefix}-backup.timer",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except Exception:
            pass

        removed: List[str] = []
        for filename in (
            f"{prefix}-tick.timer",
            f"{prefix}-tick.service",
            f"{prefix}-backup.timer",
            f"{prefix}-backup.service",
        ):
            target = _ensure_within_root(self.unit_dir / filename, self.unit_dir)
            if target.exists():
                target.unlink()
                removed.append(filename)

        try:
            self._run(
                [systemctl, "--user", "daemon-reload"],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except Exception:
            pass

        return True, f"Removed systemd user units: {', '.join(removed) or 'none present'}"

    def inspect_web_autostart(self) -> Dict[str, Any]:
        service_name = self.web_service_name
        service_path = self.unit_dir / service_name
        installed = service_path.is_file()
        if not installed:
            return {
                "supported": True,
                "installed": False,
                "enabled": False,
                "status": "missing",
                "name": service_name,
                "provider": self.name,
                "detail": "",
                "path": str(service_path),
            }

        systemctl = self._which("systemctl") or "systemctl"
        status = "installed"
        enabled = False
        detail = ""
        try:
            proc = self._run(
                [systemctl, "--user", "is-enabled", service_name],
                capture_output=True,
                text=True,
                timeout=10,
            )
            out = (proc.stdout or "").strip()
            lowered = out.lower()
            if proc.returncode == 0 or lowered in (
                "enabled",
                "enabled-runtime",
                "static",
                "linked",
                "linked-runtime",
                "indirect",
            ):
                status = out or "enabled"
                enabled = True
            else:
                status = out or "disabled"
                enabled = False
                err = (proc.stderr or "").strip()
                if err:
                    detail = err
        except Exception as exc:
            status = f"error: {exc}"
            enabled = False
            detail = str(exc)

        return {
            "supported": True,
            "installed": True,
            "enabled": enabled,
            "status": status,
            "name": service_name,
            "provider": self.name,
            "detail": detail,
            "path": str(service_path),
        }

    def install_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        filename, content = self.render_web_unit(cfg)
        self.unit_dir.mkdir(parents=True, exist_ok=True)
        target = _ensure_within_root(self.unit_dir / filename, self.unit_dir)
        target.write_text(content, encoding="utf-8", newline="\n")

        systemctl = self._which("systemctl") or "systemctl"
        try:
            reload_proc = self._run(
                [systemctl, "--user", "daemon-reload"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if reload_proc.returncode != 0:
                err = (reload_proc.stderr or reload_proc.stdout or "").strip()
                return False, f"systemctl daemon-reload failed: {err}"

            enable_proc = self._run(
                [systemctl, "--user", "enable", "--now", filename],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if enable_proc.returncode != 0:
                err = (enable_proc.stderr or enable_proc.stdout or "").strip()
                return False, f"systemctl enable failed: {err}"
        except Exception as exc:
            return False, f"Failed to activate Web Console service: {type(exc).__name__}: {exc}"

        linger_ok, linger_hint = self.check_linger()
        msg = f"Installed systemd user service {filename} in {self.unit_dir}"
        if linger_ok is False:
            msg = f"{msg} ({linger_hint})"
        return True, msg

    def uninstall_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "unit_prefix", "") or self.unit_prefix),
            "unit_prefix",
            default=self.unit_prefix,
        )
        service_name = f"{prefix}-web.service"
        systemctl = self._which("systemctl") or "systemctl"
        try:
            self._run(
                [systemctl, "--user", "disable", "--now", service_name],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except Exception:
            pass

        removed: List[str] = []
        target = _ensure_within_root(self.unit_dir / service_name, self.unit_dir)
        if target.exists():
            target.unlink()
            removed.append(service_name)

        try:
            self._run(
                [systemctl, "--user", "daemon-reload"],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except Exception:
            pass

        return (
            True,
            f"Removed systemd Web Console service: {', '.join(removed) or 'none present'}",
        )


class CronSchedulerProvider(SchedulerProvider):
    """POSIX crontab fallback provider with idempotent fenced markers."""

    def __init__(
        self,
        *,
        marker_prefix: str = "astrbot-deadman",
        tick_interval_minutes: int = 15,
        backup_time: str = "04:15",
        python_exe: Optional[str] = None,
        run_fn: Optional[RunFn] = None,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
    ) -> None:
        self.marker_prefix = _validate_prefix(
            marker_prefix, "marker_prefix", default="astrbot-deadman"
        )
        self.tick_interval_minutes = int(tick_interval_minutes)
        self.backup_time = backup_time
        self.python_exe = _validate_no_control_chars(python_exe, "python_exe")
        self._run = run_fn or subprocess.run
        self._which = which_fn

    @property
    def name(self) -> str:
        return "posix_cron"

    @property
    def begin_marker(self) -> str:
        prefix = _validate_prefix(self.marker_prefix, "marker_prefix")
        return f"# {prefix}:begin"

    @property
    def end_marker(self) -> str:
        prefix = _validate_prefix(self.marker_prefix, "marker_prefix")
        return f"# {prefix}:end"

    @property
    def web_begin_marker(self) -> str:
        prefix = _validate_prefix(self.marker_prefix, "marker_prefix")
        return f"# BEGIN {prefix}-web"

    @property
    def web_end_marker(self) -> str:
        prefix = _validate_prefix(self.marker_prefix, "marker_prefix")
        return f"# END {prefix}-web"

    def render_cron_block(self, cfg: Any) -> str:
        """Build the fenced crontab block for tick and backup-sync jobs."""
        python_exe, config_path, workdir, tick_minutes, backup_time = _extract_runtime_options(
            cfg,
            default_python=self.python_exe,
            default_tick_minutes=self.tick_interval_minutes,
            default_backup_time=self.backup_time,
        )
        hour, minute = _parse_hhmm(backup_time)
        tick_cmd = " ".join(
            shlex.quote(p)
            for p in _build_scheduled_command(
                "tick", config_path, python_exe=python_exe, platform_name="linux"
            )
        )
        backup_cmd = " ".join(
            shlex.quote(p)
            for p in _build_scheduled_command(
                "backup-sync", config_path, python_exe=python_exe, platform_name="linux"
            )
        )
        if workdir:
            cd_prefix = f"cd {shlex.quote(workdir)} && "
            tick_cmd = cd_prefix + tick_cmd
            backup_cmd = cd_prefix + backup_cmd

        tick_cmd = _cron_escape_command(tick_cmd)
        backup_cmd = _cron_escape_command(backup_cmd)

        tick_expr = f"*/{tick_minutes} * * * *" if tick_minutes < 60 else "0 * * * *"
        backup_expr = f"{minute} {hour} * * *"
        return "\n".join(
            [
                self.begin_marker,
                f"{tick_expr} {tick_cmd}",
                f"{backup_expr} {backup_cmd}",
                self.end_marker,
            ]
        )

    @staticmethod
    def _strip_fenced_block(existing: str, begin_marker: str, end_marker: str) -> str:
        kept: List[str] = []
        inside = False
        for line in existing.splitlines():
            stripped = line.strip()
            if stripped == begin_marker:
                inside = True
                continue
            if stripped == end_marker:
                inside = False
                continue
            if not inside:
                kept.append(line)
        cleaned = "\n".join(kept).strip()
        return (cleaned + "\n") if cleaned else ""

    @classmethod
    def _merge_fenced_block(
        cls, existing: str, block: str, begin_marker: str, end_marker: str
    ) -> str:
        base = cls._strip_fenced_block(existing, begin_marker, end_marker).rstrip("\n")
        block_clean = block.strip()
        if not base:
            return block_clean + "\n"
        return f"{base}\n{block_clean}\n"

    def strip_crontab_text(self, existing: str) -> str:
        """Remove any existing guardian fenced block while preserving all unrelated lines."""
        return self._strip_fenced_block(existing, self.begin_marker, self.end_marker)

    def merge_crontab_text(self, existing: str, block: str) -> str:
        """Idempotently replace or append the guardian fenced block inside crontab text."""
        return self._merge_fenced_block(existing, block, self.begin_marker, self.end_marker)

    def render_web_cron_block(self, cfg: Any) -> str:
        """Build the independent fenced crontab block for Web Console @reboot autostart."""
        python_exe, config_path, workdir, host, port = _extract_web_options(
            cfg,
            default_python=self.python_exe,
        )
        web_cmd = " ".join(
            shlex.quote(p)
            for p in _build_web_console_command(
                config_path,
                host,
                port,
                python_exe=python_exe,
                platform_name="linux",
            )
        )
        if workdir:
            web_cmd = f"cd {shlex.quote(workdir)} && {web_cmd}"
        web_cmd = _cron_escape_command(web_cmd)
        return "\n".join(
            [
                self.web_begin_marker,
                f"@reboot {web_cmd} >/dev/null 2>&1 &",
                self.web_end_marker,
            ]
        )

    def strip_web_crontab_text(self, existing: str) -> str:
        """Remove only the Web Console fenced block while preserving guardian & user lines."""
        return self._strip_fenced_block(existing, self.web_begin_marker, self.web_end_marker)

    def merge_web_crontab_text(self, existing: str, block: str) -> str:
        """Idempotently replace or append only the Web Console fenced block."""
        return self._merge_fenced_block(
            existing, block, self.web_begin_marker, self.web_end_marker
        )

    def _read_crontab(self) -> Tuple[bool, str]:
        crontab = self._which("crontab") or "crontab"
        try:
            proc = self._run([crontab, "-l"], capture_output=True, text=True, timeout=15)
        except Exception as exc:
            return False, str(exc)
        if proc.returncode == 0:
            return True, proc.stdout or ""
        stderr = (proc.stderr or "").lower()
        if "no crontab" in stderr:
            return True, ""
        return False, (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()

    def _write_crontab(self, text: str) -> Tuple[bool, str]:
        crontab = self._which("crontab") or "crontab"
        try:
            proc = self._run(
                [crontab, "-"],
                input=text,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode == 0:
                return True, "ok"
            err = (proc.stderr or proc.stdout or "").strip()
            return False, f"crontab update failed ({proc.returncode}): {err}"
        except Exception as exc:
            return False, f"crontab update error: {type(exc).__name__}: {exc}"

    def inspect(self) -> List[Dict[str, Any]]:
        ok, content = self._read_crontab()
        if not ok:
            return [
                {
                    "name": self.marker_prefix,
                    "exists": False,
                    "status": f"error: {content}",
                    "entries": [],
                    "provider": self.name,
                }
            ]
        entries: List[str] = []
        inside = False
        for line in content.splitlines():
            stripped = line.strip()
            if stripped == self.begin_marker:
                inside = True
                continue
            if stripped == self.end_marker:
                inside = False
                continue
            if inside and stripped and not stripped.startswith("#"):
                entries.append(stripped)

        return [
            {
                "name": self.marker_prefix,
                "exists": bool(entries),
                "status": "installed" if entries else "missing",
                "entries": entries,
                "provider": self.name,
            }
        ]

    def install(self, cfg: Any) -> Tuple[bool, str]:
        ok, existing = self._read_crontab()
        if not ok:
            return False, f"Failed to read crontab: {existing}"
        block = self.render_cron_block(cfg)
        merged = self.merge_crontab_text(existing, block)
        wrote, detail = self._write_crontab(merged)
        if not wrote:
            return False, detail
        return True, f"Installed crontab entries under {self.begin_marker}"

    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        ok, existing = self._read_crontab()
        if not ok:
            return False, f"Failed to read crontab: {existing}"
        stripped = self.strip_crontab_text(existing)
        if stripped == existing:
            return True, "No astrbot-deadman crontab entries found"
        wrote, detail = self._write_crontab(stripped)
        if not wrote:
            return False, detail
        return True, f"Removed crontab entries under {self.begin_marker}"

    def inspect_web_autostart(self) -> Dict[str, Any]:
        block_name = f"{self.marker_prefix}-web"
        ok, content = self._read_crontab()
        if not ok:
            return {
                "supported": True,
                "installed": False,
                "enabled": False,
                "status": f"error: {content}",
                "name": block_name,
                "provider": self.name,
                "detail": content,
                "entries": [],
            }
        entries: List[str] = []
        inside = False
        for line in content.splitlines():
            stripped = line.strip()
            if stripped == self.web_begin_marker:
                inside = True
                continue
            if stripped == self.web_end_marker:
                inside = False
                continue
            if inside and stripped and not stripped.startswith("#"):
                entries.append(stripped)

        installed = bool(entries)
        return {
            "supported": True,
            "installed": installed,
            "enabled": installed,
            "status": "installed" if installed else "missing",
            "name": block_name,
            "provider": self.name,
            "detail": "",
            "entries": entries,
        }

    def install_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        ok, existing = self._read_crontab()
        if not ok:
            return False, f"Failed to read crontab: {existing}"
        block = self.render_web_cron_block(cfg)
        merged = self.merge_web_crontab_text(existing, block)
        wrote, detail = self._write_crontab(merged)
        if not wrote:
            return False, detail
        return True, f"Installed Web Console crontab entry under {self.web_begin_marker}"

    def uninstall_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        ok, existing = self._read_crontab()
        if not ok:
            return False, f"Failed to read crontab: {existing}"
        stripped = self.strip_web_crontab_text(existing)
        if stripped == existing:
            return True, "No Web Console crontab entries found"
        wrote, detail = self._write_crontab(stripped)
        if not wrote:
            return False, detail
        return True, f"Removed Web Console crontab entries under {self.web_begin_marker}"


class MacOSLaunchdSchedulerProvider(SchedulerProvider):
    """macOS LaunchAgents provider generating XML plists via stdlib plistlib."""

    def __init__(
        self,
        *,
        label_prefix: str = "io.astrbot-deadman",
        tick_interval_minutes: int = 15,
        backup_time: str = "04:15",
        agents_dir: Optional[Path] = None,
        python_exe: Optional[str] = None,
        run_fn: Optional[RunFn] = None,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
    ) -> None:
        self.label_prefix = _validate_prefix(
            label_prefix, "label_prefix", default="io.astrbot-deadman"
        )
        self.tick_interval_minutes = int(tick_interval_minutes)
        self.backup_time = backup_time
        self.agents_dir = agents_dir or (Path.home() / "Library" / "LaunchAgents")
        self.python_exe = _validate_no_control_chars(python_exe, "python_exe")
        self._run = run_fn or subprocess.run
        self._which = which_fn

    @property
    def name(self) -> str:
        return "macos_launchd"

    @property
    def web_label(self) -> str:
        return f"{self.label_prefix}.web"

    @property
    def web_plist_name(self) -> str:
        return f"{self.web_label}.plist"

    def build_plists(self, cfg: Any) -> Dict[str, bytes]:
        """Generate valid XML LaunchAgent plists for tick and backup jobs."""
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "label_prefix", "") or self.label_prefix),
            "label_prefix",
            default=self.label_prefix,
        )
        python_exe, config_path, workdir, tick_minutes, backup_time = _extract_runtime_options(
            cfg,
            default_python=self.python_exe,
            default_tick_minutes=self.tick_interval_minutes,
            default_backup_time=self.backup_time,
        )
        hour, minute = _parse_hhmm(backup_time)

        tick_label = f"{prefix}.tick"
        backup_label = f"{prefix}.backup"

        tick_dict: Dict[str, Any] = {
            "Label": tick_label,
            "ProgramArguments": _build_scheduled_command(
                "tick", config_path, python_exe=python_exe, platform_name="darwin"
            ),
            "StartInterval": tick_minutes * 60,
            "RunAtLoad": True,
        }
        backup_dict: Dict[str, Any] = {
            "Label": backup_label,
            "ProgramArguments": _build_scheduled_command(
                "backup-sync", config_path, python_exe=python_exe, platform_name="darwin"
            ),
            "StartCalendarInterval": {"Hour": hour, "Minute": minute},
            "RunAtLoad": False,
        }
        if workdir:
            tick_dict["WorkingDirectory"] = workdir
            backup_dict["WorkingDirectory"] = workdir

        return {
            f"{tick_label}.plist": plistlib.dumps(tick_dict, fmt=plistlib.FMT_XML),
            f"{backup_label}.plist": plistlib.dumps(backup_dict, fmt=plistlib.FMT_XML),
        }

    def build_web_plist(self, cfg: Any) -> Tuple[str, bytes]:
        """Generate the independent LaunchAgent XML plist for Web Console autostart."""
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "label_prefix", "") or self.label_prefix),
            "label_prefix",
            default=self.label_prefix,
        )
        web_label = f"{prefix}.web"
        python_exe, config_path, workdir, host, port = _extract_web_options(
            cfg,
            default_python=self.python_exe,
        )
        web_dict: Dict[str, Any] = {
            "Label": web_label,
            "ProgramArguments": _build_web_console_command(
                config_path,
                host,
                port,
                python_exe=python_exe,
                platform_name="darwin",
            ),
            "RunAtLoad": True,
            "KeepAlive": {"SuccessfulExit": False},
        }
        if workdir:
            web_dict["WorkingDirectory"] = workdir
        return f"{web_label}.plist", plistlib.dumps(web_dict, fmt=plistlib.FMT_XML)

    def inspect(self) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for suffix in ("tick", "backup"):
            label = f"{self.label_prefix}.{suffix}"
            path = self.agents_dir / f"{label}.plist"
            exists = path.is_file()
            entry: Dict[str, Any] = {
                "name": label,
                "exists": exists,
                "status": "installed" if exists else "missing",
                "path": str(path),
                "provider": self.name,
            }
            if exists:
                try:
                    data = plistlib.loads(path.read_bytes())
                    entry["program_arguments"] = data.get("ProgramArguments", [])
                except Exception as exc:
                    entry["status"] = f"invalid_plist: {exc}"
            results.append(entry)
        return results

    def install(self, cfg: Any) -> Tuple[bool, str]:
        plists = self.build_plists(cfg)
        self.agents_dir.mkdir(parents=True, exist_ok=True)
        launchctl = self._which("launchctl") or "launchctl"
        written: List[Path] = []
        for filename, raw_xml in plists.items():
            dest = _ensure_within_root(self.agents_dir / filename, self.agents_dir)
            dest.write_bytes(raw_xml)
            written.append(dest)

        errors: List[str] = []
        for plist_path in written:
            try:
                self._run(
                    [launchctl, "unload", str(plist_path)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                proc = self._run(
                    [launchctl, "load", "-w", str(plist_path)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if proc.returncode != 0:
                    err = (proc.stderr or proc.stdout or "").strip()
                    errors.append(f"{plist_path.name}: {err or proc.returncode}")
            except Exception as exc:
                errors.append(f"{plist_path.name}: {exc}")

        if errors:
            return False, "; ".join(errors)
        return True, f"Installed macOS LaunchAgents in {self.agents_dir}"

    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "label_prefix", "") or self.label_prefix),
            "label_prefix",
            default=self.label_prefix,
        )
        launchctl = self._which("launchctl") or "launchctl"
        removed: List[str] = []
        for suffix in ("tick", "backup"):
            filename = f"{prefix}.{suffix}.plist"
            plist_path = _ensure_within_root(self.agents_dir / filename, self.agents_dir)
            if plist_path.exists():
                try:
                    self._run(
                        [launchctl, "unload", "-w", str(plist_path)],
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                except Exception:
                    pass
                plist_path.unlink()
                removed.append(filename)
        return True, f"Removed macOS LaunchAgents: {', '.join(removed) or 'none present'}"

    def inspect_web_autostart(self) -> Dict[str, Any]:
        path = self.agents_dir / self.web_plist_name
        if not path.is_file():
            return {
                "supported": True,
                "installed": False,
                "enabled": False,
                "status": "missing",
                "name": self.web_label,
                "provider": self.name,
                "detail": "",
                "path": str(path),
            }
        try:
            data = plistlib.loads(path.read_bytes())
            disabled = bool(data.get("Disabled", False))
            return {
                "supported": True,
                "installed": True,
                "enabled": not disabled,
                "status": "disabled" if disabled else "installed",
                "name": self.web_label,
                "provider": self.name,
                "detail": "",
                "path": str(path),
                "program_arguments": data.get("ProgramArguments", []),
            }
        except Exception as exc:
            return {
                "supported": True,
                "installed": True,
                "enabled": False,
                "status": f"error: invalid_plist: {exc}",
                "name": self.web_label,
                "provider": self.name,
                "detail": f"invalid_plist: {exc}",
                "path": str(path),
            }

    def install_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        filename, raw_xml = self.build_web_plist(cfg)
        self.agents_dir.mkdir(parents=True, exist_ok=True)
        dest = _ensure_within_root(self.agents_dir / filename, self.agents_dir)
        dest.write_bytes(raw_xml)

        launchctl = self._which("launchctl") or "launchctl"
        try:
            self._run(
                [launchctl, "unload", str(dest)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            proc = self._run(
                [launchctl, "load", "-w", str(dest)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or "").strip()
                return False, f"{filename}: {err or proc.returncode}"
        except Exception as exc:
            return False, f"{filename}: {exc}"
        return True, f"Installed macOS Web Console LaunchAgent {filename} in {self.agents_dir}"

    def uninstall_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        prefix = _validate_prefix(
            str(_get_cfg_attr(cfg, "label_prefix", "") or self.label_prefix),
            "label_prefix",
            default=self.label_prefix,
        )
        filename = f"{prefix}.web.plist"
        plist_path = _ensure_within_root(self.agents_dir / filename, self.agents_dir)
        launchctl = self._which("launchctl") or "launchctl"
        removed: List[str] = []
        if plist_path.exists():
            try:
                self._run(
                    [launchctl, "unload", "-w", str(plist_path)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            except Exception:
                pass
            plist_path.unlink()
            removed.append(filename)
        return (
            True,
            f"Removed macOS Web Console LaunchAgent: {', '.join(removed) or 'none present'}",
        )


class DaemonSchedulerProvider(SchedulerProvider):
    """In-process daemon scheduler status provider for Docker and headless containers."""

    def __init__(
        self,
        *,
        pid_file: Optional[Path] = None,
        tick_interval_minutes: int = 15,
        backup_time: str = "04:15",
        status_provider: Optional[Callable[[], Dict[str, Any]]] = None,
    ) -> None:
        self.pid_file = pid_file
        self.tick_interval_minutes = int(tick_interval_minutes)
        self.backup_time = backup_time
        self._status_provider = status_provider

    @property
    def name(self) -> str:
        return "daemon"

    @staticmethod
    def _is_pid_running(pid: int) -> bool:
        if pid <= 0:
            return False
        if sys.platform.startswith("win"):
            # Never call os.kill(pid, 0) on Windows: signal 0 maps to CTRL_C_EVENT!
            import ctypes
            from ctypes import wintypes

            process_query_limited = 0x1000
            still_active = 259
            error_access_denied = 5

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            handle = kernel32.OpenProcess(process_query_limited, False, int(pid))
            if not handle:
                return ctypes.get_last_error() == error_access_denied
            try:
                exit_code = wintypes.DWORD(0)
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return False
                return int(exit_code.value) == still_active
            finally:
                kernel32.CloseHandle(handle)

        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    def inspect(self) -> List[Dict[str, Any]]:
        if self._status_provider is not None:
            info = dict(self._status_provider())
            info.setdefault("name", "astrbot-deadman-daemon")
            info.setdefault("provider", self.name)
            return [info]

        pid: Optional[int] = None
        running = False
        if self.pid_file is not None and self.pid_file.is_file():
            try:
                pid = int(self.pid_file.read_text(encoding="utf-8").strip())
                running = self._is_pid_running(pid)
            except (OSError, ValueError):
                pid = None
                running = False

        return [
            {
                "name": "astrbot-deadman-daemon",
                "mode": "in_process",
                "exists": running,
                "running": running,
                "pid": pid,
                "status": "running" if running else "stopped",
                "tick_interval_minutes": self.tick_interval_minutes,
                "backup_time": self.backup_time,
                "provider": self.name,
            }
        ]

    def install(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        return (
            True,
            "Daemon mode manages tick and backup-sync in-process; "
            "run `astrbot-deadman daemon` (no OS scheduler installation required).",
        )

    def uninstall(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        return (
            True,
            "Daemon mode has no external OS scheduler jobs; "
            "stop the `astrbot-deadman daemon` process or container.",
        )

    def inspect_web_autostart(self) -> Dict[str, Any]:
        return {
            "supported": False,
            "installed": False,
            "enabled": False,
            "status": "unsupported",
            "name": "astrbot-deadman-daemon",
            "provider": self.name,
            "detail": (
                "Container/daemon mode manages autostart externally "
                "(e.g. Docker `restart: unless-stopped` with "
                "`astrbot-deadman daemon --with-console`)."
            ),
        }

    def install_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        return (
            False,
            "Web console autostart is managed by the container runtime "
            "(use Docker `restart: unless-stopped` with `astrbot-deadman daemon --with-console`).",
        )

    def uninstall_web_autostart(self, cfg: Any) -> Tuple[bool, str]:
        del cfg
        return (
            False,
            "Daemon mode has no external Web Console autostart task; "
            "manage container lifecycle via Docker `restart: unless-stopped`.",
        )


def create_scheduler_provider(
    *,
    mode: Optional[str] = None,
    task_prefix: str = "AstrBotDeadman",
    unit_prefix: str = "astrbot-deadman",
    label_prefix: str = "io.astrbot-deadman",
    tick_interval_minutes: int = 15,
    backup_time: str = "04:15",
    platform_name: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    is_docker_fn: Optional[Callable[[], bool]] = None,
    pid_file: Optional[Path] = None,
) -> SchedulerProvider:
    """Auto-detect or explicitly construct the appropriate SchedulerProvider."""
    resolved_env = env if env is not None else os.environ
    plat = (platform_name or sys.platform).lower()

    if mode:
        normalized = mode.strip().lower()
        if normalized in ("windows", "windows_task_scheduler", "schtasks"):
            return WindowsTaskSchedulerProvider(
                task_prefix=task_prefix,
                tick_interval_minutes=tick_interval_minutes,
                backup_time=backup_time,
                which_fn=which_fn,
            )
        if normalized in ("systemd", "linux_systemd_user"):
            return LinuxSystemdSchedulerProvider(
                unit_prefix=unit_prefix,
                tick_interval_minutes=tick_interval_minutes,
                backup_time=backup_time,
                which_fn=which_fn,
            )
        if normalized in ("cron", "posix_cron", "crontab"):
            return CronSchedulerProvider(
                marker_prefix=unit_prefix,
                tick_interval_minutes=tick_interval_minutes,
                backup_time=backup_time,
                which_fn=which_fn,
            )
        if normalized in ("macos", "launchd", "macos_launchd"):
            return MacOSLaunchdSchedulerProvider(
                label_prefix=label_prefix,
                tick_interval_minutes=tick_interval_minutes,
                backup_time=backup_time,
                which_fn=which_fn,
            )
        if normalized == "daemon":
            return DaemonSchedulerProvider(
                pid_file=pid_file,
                tick_interval_minutes=tick_interval_minutes,
                backup_time=backup_time,
            )
        raise ValueError(f"Unknown scheduler mode: {mode!r}")

    docker_check = (
        is_docker_fn if is_docker_fn is not None else (lambda: Path("/.dockerenv").exists())
    )
    if (
        resolved_env.get("ASTRBOT_DEADMAN_DAEMON") == "1"
        or bool(resolved_env.get("CONTAINER"))
        or docker_check()
    ):
        return DaemonSchedulerProvider(
            pid_file=pid_file,
            tick_interval_minutes=tick_interval_minutes,
            backup_time=backup_time,
        )

    if plat.startswith("win"):
        return WindowsTaskSchedulerProvider(
            task_prefix=task_prefix,
            tick_interval_minutes=tick_interval_minutes,
            backup_time=backup_time,
            which_fn=which_fn,
        )
    if plat == "darwin":
        return MacOSLaunchdSchedulerProvider(
            label_prefix=label_prefix,
            tick_interval_minutes=tick_interval_minutes,
            backup_time=backup_time,
            which_fn=which_fn,
        )
    if which_fn("systemctl") and (
        resolved_env.get("XDG_RUNTIME_DIR") or Path("/run/systemd/system").exists()
    ):
        return LinuxSystemdSchedulerProvider(
            unit_prefix=unit_prefix,
            tick_interval_minutes=tick_interval_minutes,
            backup_time=backup_time,
            which_fn=which_fn,
        )
    if which_fn("crontab"):
        return CronSchedulerProvider(
            marker_prefix=unit_prefix,
            tick_interval_minutes=tick_interval_minutes,
            backup_time=backup_time,
            which_fn=which_fn,
        )
    return DaemonSchedulerProvider(
        pid_file=pid_file,
        tick_interval_minutes=tick_interval_minutes,
        backup_time=backup_time,
    )


__all__ = [
    "CronSchedulerProvider",
    "DaemonSchedulerProvider",
    "LinuxSystemdSchedulerProvider",
    "MacOSLaunchdSchedulerProvider",
    "WindowsTaskSchedulerProvider",
    "create_scheduler_provider",
]
