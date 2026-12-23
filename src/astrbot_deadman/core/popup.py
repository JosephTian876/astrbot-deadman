"""Cross-platform pre-trigger confirmation popup providers for astrbot-deadman.

Implements PopupProvider across:
- WindowsWpfPopupProvider (invokes templates/popup_confirm.ps1 via VBS or PowerShell)
- MacOSPopupProvider (osascript dialog with `giving up after`)
- LinuxPopupProvider (zenity with `--timeout` or kdialog wrapped with GNU `timeout`)
- GraceWaitPopupProvider (headless/Docker interruptible grace window + trigger_pending alert)
- create_popup_provider() auto-selection factory
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from astrbot_deadman.core.interfaces import PopupProvider
from astrbot_deadman.core.models import NotifyEvent, PopupOutcome
from astrbot_deadman.core.runtime import bundle_asset_path, is_frozen

logger = logging.getLogger(__name__)

RunFn = Callable[..., subprocess.CompletedProcess[str]]

TEMPLATES_DIR = bundle_asset_path("templates")

EXIT_CODE_TO_OUTCOME: Dict[int, PopupOutcome] = {
    0: "cancel",
    2: "snooze",
    10: "timeout",
    20: "dry_run",
}


def map_popup_exit_code(exit_code: int) -> PopupOutcome:
    """Map popup_confirm.ps1 exit code (0/2/10/20) to a typed PopupOutcome."""
    return EXIT_CODE_TO_OUTCOME.get(int(exit_code), "error")


def _normalize_lang(lang: str) -> str:
    return "en" if str(lang).strip().lower().startswith("en") else "zh"


def _button_labels(lang: str) -> Tuple[str, str]:
    if _normalize_lang(lang) == "en":
        return "I'm Here · Cancel", "Snooze 24h"
    return "我还在 · 取消释放", "延后 24 小时"


class WindowsWpfPopupProvider(PopupProvider):
    """Windows topmost WPF countdown confirmation window backed by popup_confirm.ps1."""

    def __init__(
        self,
        *,
        script_path: Optional[Path] = None,
        vbs_launcher_path: Optional[Path] = None,
        use_vbs_launcher: bool = True,
        run_fn: Optional[RunFn] = None,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
    ) -> None:
        base_templates = bundle_asset_path("templates") if is_frozen() else TEMPLATES_DIR
        self.script_path = script_path or (base_templates / "popup_confirm.ps1")
        self.vbs_launcher_path = vbs_launcher_path or (base_templates / "launch_popup.vbs")
        self.use_vbs_launcher = bool(use_vbs_launcher)
        self._run = run_fn or subprocess.run
        self._which = which_fn

    @property
    def name(self) -> str:
        return "windows_wpf"

    def build_command(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> List[str]:
        """Build the wscript/powershell command line for popup_confirm.ps1."""
        normalized_lang = _normalize_lang(lang)
        ps_args = [
            "-Title",
            title,
            "-Subtitle",
            subtitle,
            "-Seconds",
            str(max(1, int(seconds))),
            "-Lang",
            normalized_lang,
        ]
        if dry_run:
            ps_args.append("-DryRun")

        wscript = self._which("wscript.exe") or self._which("wscript")
        if self.use_vbs_launcher and wscript and self.vbs_launcher_path.is_file():
            return [wscript, "//Nologo", str(self.vbs_launcher_path), *ps_args]

        ps = self._which("powershell.exe") or self._which("powershell") or "powershell.exe"
        return [
            ps,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-STA",
            "-WindowStyle",
            "Hidden",
            "-File",
            str(self.script_path),
            *ps_args,
        ]

    @staticmethod
    def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
        """Terminate the popup launcher and any spawned child WPF PowerShell process."""
        if sys.platform.startswith("win") and getattr(proc, "pid", None):
            try:
                tk_kwargs: Dict[str, Any] = {
                    "capture_output": True,
                    "timeout": 5,
                    "check": False,
                }
                create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                if create_no_window:
                    tk_kwargs["creationflags"] = create_no_window
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    **tk_kwargs,
                )
            except Exception as exc:
                logger.debug("taskkill tree cleanup failed for pid=%s: %s", proc.pid, exc)
        try:
            proc.kill()
        except OSError:
            pass

    def _run_with_tree_kill(
        self,
        cmd: List[str],
        hard_timeout: int,
        creationflags: int,
    ) -> subprocess.CompletedProcess[str]:
        popen_kwargs: Dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if creationflags:
            popen_kwargs["creationflags"] = creationflags
        proc = subprocess.Popen(cmd, **popen_kwargs)
        try:
            stdout, stderr = proc.communicate(timeout=hard_timeout)
        except subprocess.TimeoutExpired:
            self._kill_process_tree(proc)
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
            raise
        return subprocess.CompletedProcess(
            cmd,
            int(proc.returncode if proc.returncode is not None else 1),
            stdout=stdout or "",
            stderr=stderr or "",
        )

    def show_confirm(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> Tuple[PopupOutcome, str]:
        if not self.script_path.is_file():
            return "error", f"popup_script_missing: {self.script_path}"

        cmd = self.build_command(seconds, title, subtitle, dry_run, lang)
        hard_timeout = max(int(seconds) + 30, 45)
        create_no_window = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        eff_flags = create_no_window if (create_no_window and sys.platform.startswith("win")) else 0

        try:
            if self._run is subprocess.run:
                proc = self._run_with_tree_kill(cmd, hard_timeout, eff_flags)
            else:
                kwargs: Dict[str, Any] = {
                    "capture_output": True,
                    "text": True,
                    "encoding": "utf-8",
                    "errors": "replace",
                    "timeout": hard_timeout,
                }
                if eff_flags:
                    kwargs["creationflags"] = eff_flags
                proc = self._run(cmd, **kwargs)
        except subprocess.TimeoutExpired:
            return "error", "popup_process_timeout"
        except Exception as exc:
            return "error", f"popup_launch_error: {type(exc).__name__}: {exc}"

        outcome = map_popup_exit_code(proc.returncode)
        detail_map: Dict[PopupOutcome, str] = {
            "cancel": "user_cancelled",
            "snooze": "user_snoozed_24h",
            "timeout": "countdown_expired",
            "dry_run": "dry_run_countdown_expired",
            "error": (
                f"unexpected_exit_code:{proc.returncode}: "
                f"{(proc.stderr or proc.stdout or '').strip()[:200]}"
            ).rstrip(": "),
        }
        return outcome, detail_map[outcome]


class MacOSPopupProvider(PopupProvider):
    """macOS confirmation dialog using `osascript` with `giving up after`."""

    def __init__(
        self,
        *,
        run_fn: Optional[RunFn] = None,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
    ) -> None:
        self._run = run_fn or subprocess.run
        self._which = which_fn

    @property
    def name(self) -> str:
        return "macos_osascript"

    def build_command(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> List[str]:
        osascript = self._which("osascript") or "osascript"
        cancel_btn, snooze_btn = _button_labels(lang)
        body = f"[DRY RUN] {subtitle}" if dry_run else subtitle
        script_lines = [
            "on run argv",
            "set dlgTitle to item 1 of argv",
            "set dlgText to item 2 of argv",
            "set dlgSecs to (item 3 of argv) as integer",
            "set btnCancel to item 4 of argv",
            "set btnSnooze to item 5 of argv",
            (
                "set res to display dialog dlgText with title dlgTitle "
                "buttons {btnSnooze, btnCancel} default button btnCancel "
                "with icon caution giving up after dlgSecs"
            ),
            'if gave up of res then return "GAVE_UP"',
            'if button returned of res is btnSnooze then return "SNOOZE"',
            'return "CANCEL"',
            "end run",
        ]
        cmd: List[str] = [osascript]
        for line in script_lines:
            cmd.extend(["-e", line])
        cmd.extend(["--", title, body, str(max(1, int(seconds))), cancel_btn, snooze_btn])
        return cmd

    def show_confirm(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> Tuple[PopupOutcome, str]:
        if not self._which("osascript"):
            return "error", "osascript_not_found"
        cmd = self.build_command(seconds, title, subtitle, dry_run, lang)
        try:
            proc = self._run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(int(seconds) + 20, 30),
            )
        except subprocess.TimeoutExpired:
            return "error", "macos_popup_process_timeout"
        except Exception as exc:
            return "error", f"macos_popup_error: {type(exc).__name__}: {exc}"

        out = (proc.stdout or "").strip().upper()
        err = (proc.stderr or "").strip()
        if proc.returncode == 0:
            if out == "GAVE_UP":
                return ("dry_run", "dry_run_countdown_expired") if dry_run else (
                    "timeout",
                    "countdown_expired",
                )
            if out == "SNOOZE":
                return "snooze", "user_snoozed_24h"
            if out == "CANCEL":
                return "cancel", "user_cancelled"
            return "error", f"unexpected_osascript_output:{out}"

        # -128 is macOS AppleScript standard "User canceled" (ESC/window close) -> fail-safe cancel.
        if "-128" in err or "user canceled" in err.lower():
            return "cancel", "user_closed_dialog"
        return "error", f"osascript_failed({proc.returncode}): {err[:200]}"


class LinuxPopupProvider(PopupProvider):
    """Linux desktop confirmation dialog using `zenity` or GNU-`timeout`-wrapped `kdialog`."""

    _KDIALOG_CLI_ERROR_MARKERS: Tuple[str, ...] = (
        "unknown option",
        "invalid option",
        "unrecognized option",
        "could not connect",
        "cannot connect",
        "qt.qpa",
        "failed to",
        "kdialog:",
    )

    def __init__(
        self,
        *,
        preferred_tool: Optional[str] = None,
        run_fn: Optional[RunFn] = None,
        which_fn: Callable[[str], Optional[str]] = shutil.which,
    ) -> None:
        self.preferred_tool = preferred_tool
        self._run = run_fn or subprocess.run
        self._which = which_fn

    @property
    def name(self) -> str:
        return "linux_dialog"

    def _detect_tool(self) -> Optional[Tuple[str, str]]:
        candidates = (
            [self.preferred_tool] if self.preferred_tool else ["zenity", "kdialog"]
        )
        for tool in candidates:
            if not tool:
                continue
            path = self._which(tool)
            if path:
                return tool, path
        return None

    def show_confirm(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> Tuple[PopupOutcome, str]:
        detected = self._detect_tool()
        if detected is None:
            return "error", "no_linux_dialog_tool"
        tool, binary = detected
        cancel_btn, snooze_btn = _button_labels(lang)
        secs = max(1, int(seconds))
        body = f"[DRY RUN]\n{subtitle}" if dry_run else subtitle

        if tool == "zenity":
            cmd = [
                binary,
                "--question",
                "--title",
                title,
                "--text",
                body,
                "--ok-label",
                cancel_btn,
                "--cancel-label",
                cancel_btn,
                "--extra-button",
                snooze_btn,
                "--timeout",
                str(secs),
                "--width",
                "460",
            ]
        else:
            # KDE `kdialog --yesnocancel` does NOT support `--timeout` (passing it
            # causes immediate exit 1). Wrap with GNU `timeout` (exit 124 on expiry)
            # and fail closed if the `timeout` utility is unavailable.
            timeout_bin = self._which("timeout")
            if not timeout_bin:
                return "error", "kdialog_timeout_helper_missing"
            cmd = [
                timeout_bin,
                str(secs),
                binary,
                "--title",
                title,
                "--yesnocancel",
                body,
                "--yes-label",
                cancel_btn,
                "--no-label",
                snooze_btn,
            ]

        try:
            proc = self._run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=secs + 20,
            )
        except subprocess.TimeoutExpired:
            return "error", f"{tool}_process_timeout"
        except Exception as exc:
            return "error", f"{tool}_error: {type(exc).__name__}: {exc}"

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        if tool == "zenity":
            if proc.returncode == 0:
                return "cancel", "user_cancelled"
            if proc.returncode == 5:
                return ("dry_run", "dry_run_countdown_expired") if dry_run else (
                    "timeout",
                    "countdown_expired",
                )
            if proc.returncode == 1 and stdout == snooze_btn:
                return "snooze", "user_snoozed_24h"
            if proc.returncode == 1:
                return "cancel", "user_closed_dialog"
            return "error", f"zenity_exit_{proc.returncode}"

        # kdialog exit codes: 0=Yes(cancel), 1=No(snooze), 2=Cancel/Close(cancel), 124=timeout
        if proc.returncode in (0, 2):
            return "cancel", "user_cancelled"
        if proc.returncode == 1:
            stderr_low = stderr.lower()
            if any(marker in stderr_low for marker in self._KDIALOG_CLI_ERROR_MARKERS):
                return "error", f"kdialog_cli_error: {stderr[:200]}"
            return "snooze", "user_snoozed_24h"
        if proc.returncode == 124:
            return ("dry_run", "dry_run_countdown_expired") if dry_run else (
                "timeout",
                "countdown_expired",
            )
        return "error", f"kdialog_exit_{proc.returncode}"


class GraceWaitPopupProvider(PopupProvider):
    """Headless/Docker pre-trigger grace window with urgent notification & interruptible polling."""

    def __init__(
        self,
        *,
        notify_cb: Optional[Callable[[NotifyEvent], Any]] = None,
        check_cancelled: Optional[Callable[[], bool]] = None,
        poll_interval_seconds: float = 5.0,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        repo: str = "",
        repo_url: str = "",
    ) -> None:
        self._notify_cb = notify_cb
        self._check_cancelled = check_cancelled
        self.poll_interval_seconds = max(0.05, float(poll_interval_seconds))
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn
        self._use_slept_clock = sleep_fn is not time.sleep and monotonic_fn is time.monotonic
        self.repo = repo
        self.repo_url = repo_url

    @property
    def name(self) -> str:
        return "grace_wait"

    def _poll_cancelled(self) -> bool:
        if self._check_cancelled is None:
            return False
        try:
            return bool(self._check_cancelled())
        except Exception:
            return False

    def show_confirm(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> Tuple[PopupOutcome, str]:
        total_seconds = max(0.0, float(seconds))

        # 1. Dispatch urgent trigger_pending alert before waiting.
        if self._notify_cb is not None:
            event = NotifyEvent(
                kind="trigger_pending",
                title=title,
                body=subtitle,
                severity="critical",
                repo=self.repo,
                repo_url=self.repo_url,
                remaining_hours=total_seconds / 3600.0,
                extra={
                    "dry_run": dry_run,
                    "grace_seconds": int(total_seconds),
                    "lang": _normalize_lang(lang),
                },
            )
            try:
                self._notify_cb(event)
            except Exception as exc:
                logger.warning("GraceWaitPopupProvider notify_cb failed: %s", exc)

        # 2. Immediate cancellation check before sleeping.
        if self._poll_cancelled():
            return "cancel", "cancelled_during_grace_window"

        # 3. Interruptible 5s sleep slices with polling.
        start = self._monotonic()
        slept = 0.0
        while True:
            elapsed = slept if self._use_slept_clock else (self._monotonic() - start)
            remaining = total_seconds - elapsed
            if remaining <= 0:
                break
            slice_sec = min(self.poll_interval_seconds, remaining)
            self._sleep(slice_sec)
            slept += slice_sec
            if self._poll_cancelled():
                return "cancel", "cancelled_during_grace_window"

        if dry_run:
            return "dry_run", "grace_window_elapsed_dry_run"
        return "timeout", "grace_window_elapsed"


def create_popup_provider(
    *,
    headless: Optional[bool] = None,
    platform_name: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    is_docker_fn: Optional[Callable[[], bool]] = None,
    notify_cb: Optional[Callable[[NotifyEvent], Any]] = None,
    check_cancelled: Optional[Callable[[], bool]] = None,
    poll_interval_seconds: float = 5.0,
    repo: str = "",
    repo_url: str = "",
) -> PopupProvider:
    """Auto-select the appropriate PopupProvider for desktop or headless environments."""
    resolved_env = env if env is not None else os.environ
    plat = (platform_name or sys.platform).lower()
    docker_check = (
        is_docker_fn if is_docker_fn is not None else (lambda: Path("/.dockerenv").exists())
    )

    def _grace_provider() -> GraceWaitPopupProvider:
        return GraceWaitPopupProvider(
            notify_cb=notify_cb,
            check_cancelled=check_cancelled,
            poll_interval_seconds=poll_interval_seconds,
            repo=repo,
            repo_url=repo_url,
        )

    if (
        headless is True
        or resolved_env.get("ASTRBOT_DEADMAN_HEADLESS") == "1"
        or bool(resolved_env.get("CONTAINER"))
        or docker_check()
    ):
        return _grace_provider()

    if plat.startswith("win"):
        if resolved_env.get("SESSIONNAME", "").strip().lower() == "services":
            return _grace_provider()
        return WindowsWpfPopupProvider(which_fn=which_fn)

    if plat == "darwin":
        if which_fn("osascript"):
            return MacOSPopupProvider(which_fn=which_fn)
        return _grace_provider()

    # Linux / POSIX desktop
    has_display = bool(resolved_env.get("DISPLAY") or resolved_env.get("WAYLAND_DISPLAY"))
    has_zenity = bool(which_fn("zenity"))
    has_kdialog_timed = bool(which_fn("kdialog") and which_fn("timeout"))
    if has_display and (has_zenity or has_kdialog_timed):
        return LinuxPopupProvider(which_fn=which_fn)
    return _grace_provider()


__all__ = [
    "EXIT_CODE_TO_OUTCOME",
    "GraceWaitPopupProvider",
    "LinuxPopupProvider",
    "MacOSPopupProvider",
    "TEMPLATES_DIR",
    "WindowsWpfPopupProvider",
    "create_popup_provider",
    "map_popup_exit_code",
]
