"""Cross-platform detached Web Console launcher for astrbot-deadman.

Supports:
- Single-instance detection and reuse via ``state/console_server.json`` + ``/health``
- Detached background process startup surviving terminal close:
  * Windows: ``pythonw.exe`` + ``DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP |
    CREATE_BREAKAWAY_FROM_JOB`` (gracefully falling back when Job Objects block breakaway)
  * macOS / Linux: ``start_new_session=True`` with redirected file descriptors
- Cross-platform browser opening:
  * Windows: Edge / Chrome ``--app=<url>`` for native desktop feel (fallback ``webbrowser``)
  * macOS: ``open <url>``
  * Linux: ``xdg-open <url>`` (gracefully prints URL in headless SSH / Docker sessions)
- One-time launch token minting (``POST /internal/mint-token``) & clean shutdown
  (``POST /internal/shutdown``) authenticated by ``X-Instance-Secret``, strictly
  bypassing any OS HTTP proxy on loopback.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from astrbot_deadman import APP_NAME
from astrbot_deadman.core.config import DeadmanConfig, load_config
from astrbot_deadman.core.logging_utils import emit_json, safe_print
from astrbot_deadman.core.runtime import detached_subprocess_env, is_frozen, runtime_base_dir
from astrbot_deadman.web.server import CONSOLE_SERVER_META_FILENAME


def _loopback_opener() -> urllib.request.OpenerDirector:
    """Return a urllib opener that NEVER routes loopback IPC through OS proxies."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _loopback_json_request(
    method: str,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    payload: Optional[Mapping[str, Any]] = None,
    timeout: float = 3.0,
) -> Tuple[int, Optional[Dict[str, Any]]]:
    req_headers: Dict[str, str] = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    body: Optional[bytes] = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req_headers["Content-Type"] = "application/json; charset=utf-8"
        req_headers["Content-Length"] = str(len(body))
    elif method.upper() == "POST":
        body = b"{}"
        req_headers["Content-Type"] = "application/json; charset=utf-8"
        req_headers["Content-Length"] = "2"

    req = urllib.request.Request(url=url, data=body, headers=req_headers, method=method.upper())
    opener = _loopback_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", resp.getcode() or 200))
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except ValueError:
                parsed = None
            return status, parsed if isinstance(parsed, dict) else None
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else None
        except Exception:
            parsed = None
        return int(exc.code), parsed if isinstance(parsed, dict) else None
    except Exception:
        return 0, None


def _meta_file_path(cfg: DeadmanConfig) -> Path:
    return cfg.resolve_path(cfg.state_dir) / CONSOLE_SERVER_META_FILENAME


def read_console_metadata(cfg: DeadmanConfig) -> Optional[Dict[str, Any]]:
    """Read state/console_server.json if present and valid."""
    path = _meta_file_path(cfg)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _connect_host_for_bind(bind_host: str) -> str:
    cleaned = (bind_host or "").strip()
    if cleaned in ("", "0.0.0.0", "::"):
        return "127.0.0.1"
    return cleaned


def probe_console_health(host: str, port: int, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    """Probe GET /health on the target host:port and verify it belongs to astrbot-deadman."""
    connect_host = _connect_host_for_bind(host)
    url = f"http://{connect_host}:{int(port)}/health"
    status, data = _loopback_json_request("GET", url, timeout=timeout)
    if status == 200 and isinstance(data, dict) and data.get("ok") and data.get("app") == APP_NAME:
        return data
    return None


def mint_one_time_launch_url(
    host: str,
    port: int,
    instance_secret: str,
    *,
    timeout: float = 3.0,
) -> Optional[str]:
    """Request a single-use launch URL via POST /internal/mint-token."""
    if not instance_secret:
        return None
    connect_host = _connect_host_for_bind(host)
    url = f"http://{connect_host}:{int(port)}/internal/mint-token"
    status, data = _loopback_json_request(
        "POST",
        url,
        headers={"X-Instance-Secret": instance_secret},
        timeout=timeout,
    )
    if status == 200 and isinstance(data, dict) and data.get("ok") and data.get("token"):
        return f"http://{connect_host}:{int(port)}/?token={data['token']}"
    return None


def is_headless_environment(
    *,
    env: Optional[Mapping[str, str]] = None,
    platform_name: Optional[str] = None,
    is_docker_fn: Optional[Callable[[], bool]] = None,
) -> bool:
    """Return True when running in a headless SSH, container, or service session."""
    resolved_env = env if env is not None else os.environ
    plat = (platform_name or sys.platform).lower()
    docker_check = (
        is_docker_fn if is_docker_fn is not None else (lambda: Path("/.dockerenv").exists())
    )
    if (
        resolved_env.get("ASTRBOT_DEADMAN_HEADLESS") == "1"
        or bool(resolved_env.get("CONTAINER"))
        or docker_check()
    ):
        return True
    if plat.startswith("win"):
        return resolved_env.get("SESSIONNAME", "").strip().lower() == "services"
    if plat == "darwin":
        return bool(resolved_env.get("SSH_CONNECTION") and not resolved_env.get("TERM_PROGRAM"))
    # Linux / POSIX
    has_display = bool(
        (resolved_env.get("DISPLAY") or "").strip()
        or (resolved_env.get("WAYLAND_DISPLAY") or "").strip()
    )
    return not has_display


def find_windows_app_browser(
    *,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Locate Microsoft Edge or Google Chrome on Windows for `--app=<url>` launch."""
    for exe in ("msedge.exe", "msedge", "chrome.exe", "chrome"):
        found = which_fn(exe)
        if found:
            return found

    resolved_env = env if env is not None else os.environ
    rel_candidates = (
        ("PROGRAMFILES(X86)", Path("Microsoft/Edge/Application/msedge.exe")),
        ("PROGRAMFILES", Path("Microsoft/Edge/Application/msedge.exe")),
        ("LOCALAPPDATA", Path("Microsoft/Edge/Application/msedge.exe")),
        ("PROGRAMFILES", Path("Google/Chrome/Application/chrome.exe")),
        ("PROGRAMFILES(X86)", Path("Google/Chrome/Application/chrome.exe")),
        ("LOCALAPPDATA", Path("Google/Chrome/Application/chrome.exe")),
    )
    for env_key, rel_path in rel_candidates:
        base = (resolved_env.get(env_key) or "").strip()
        if not base:
            continue
        candidate = Path(base) / rel_path
        if candidate.is_file():
            return str(candidate)
    return None


def open_console_browser(
    url: str,
    *,
    platform_name: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    popen_fn: Callable[..., Any] = subprocess.Popen,
) -> Tuple[bool, str]:
    """Open the Web Console in the best native desktop browser or skip gracefully if headless."""
    plat = (platform_name or sys.platform).lower()
    if is_headless_environment(env=env, platform_name=plat):
        return False, "headless_environment"

    try:
        if plat.startswith("win"):
            browser = find_windows_app_browser(which_fn=which_fn, env=env)
            if browser:
                flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(
                    subprocess, "DETACHED_PROCESS", 0
                )
                popen_fn(
                    [browser, f"--app={url}"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=flags,
                    close_fds=True,
                )
                return True, f"windows_app:{Path(browser).name}"
            if hasattr(os, "startfile"):
                os.startfile(url)  # type: ignore[attr-defined]
                return True, "windows_startfile"
            webbrowser.open(url)
            return True, "webbrowser"

        if plat == "darwin":
            opener = which_fn("open")
            if opener:
                popen_fn(
                    [opener, url],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    close_fds=True,
                )
                return True, "macos_open"
            webbrowser.open(url)
            return True, "webbrowser"

        xdg = which_fn("xdg-open")
        if xdg:
            popen_fn(
                [xdg, url],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
            return True, "linux_xdg_open"
        webbrowser.open(url)
        return True, "webbrowser"
    except Exception as exc:
        return False, f"browser_open_failed:{type(exc).__name__}:{exc}"


def _preferred_windows_python(python_exe: Optional[str] = None) -> str:
    """Prefer pythonw.exe adjacent to python.exe on Windows so no console window flashes."""
    base = Path(python_exe or sys.executable)
    if base.name.lower() == "python.exe":
        candidate = base.with_name("pythonw.exe")
        if candidate.is_file():
            return str(candidate)
    return str(base)


def build_server_command(
    *,
    config_path: Optional[Path] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
    demo_mode: bool = False,
    python_exe: Optional[str] = None,
    platform_name: Optional[str] = None,
) -> List[str]:
    """Build the argv command to launch the Web Console server.

    - Frozen binary (PyInstaller): runs ``<exe> console --foreground ...`` directly.
    - Unfrozen Python: runs ``<pythonw|python> -m astrbot_deadman.web.server ...``.
    """
    plat = (platform_name or sys.platform).lower()
    if is_frozen():
        exe = str(python_exe) if python_exe else str(Path(sys.executable).resolve())
        cmd = [exe, "console", "--foreground"]
    else:
        exe = (
            _preferred_windows_python(python_exe)
            if plat.startswith("win")
            else (python_exe or sys.executable)
        )
        cmd = [exe, "-m", "astrbot_deadman.web.server"]
    if config_path is not None:
        cmd.extend(["--config", str(config_path)])
    if host:
        cmd.extend(["--host", host])
    if port is not None:
        cmd.extend(["--port", str(int(port))])
    if demo_mode:
        cmd.append("--demo")
    return cmd


def spawn_detached_server(
    cfg: DeadmanConfig,
    *,
    config_path: Optional[Path] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
    demo_mode: bool = False,
    python_exe: Optional[str] = None,
    platform_name: Optional[str] = None,
    popen_fn: Callable[..., Any] = subprocess.Popen,
) -> int:
    """Spawn the Web Console server fully detached from the current terminal."""
    plat = (platform_name or sys.platform).lower()
    cmd = build_server_command(
        config_path=config_path,
        host=host,
        port=port,
        demo_mode=demo_mode,
        python_exe=python_exe,
        platform_name=plat,
    )
    cwd = str(cfg.base_dir) if cfg.base_dir is not None else str(runtime_base_dir())
    child_env = detached_subprocess_env()
    log_path = cfg.resolve_path(cfg.state_dir) / "console_server.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)

    with log_path.open("ab") as log_fh:
        if plat.startswith("win"):
            base_flags = (
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                | getattr(subprocess, "DETACHED_PROCESS", 0)
                | getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            breakaway = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
            try:
                proc = popen_fn(
                    cmd,
                    cwd=cwd,
                    env=child_env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=log_fh,
                    creationflags=base_flags | breakaway,
                    close_fds=True,
                )
            except OSError:
                # Some Windows Job Objects disallow CREATE_BREAKAWAY_FROM_JOB.
                proc = popen_fn(
                    cmd,
                    cwd=cwd,
                    env=child_env,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=log_fh,
                    creationflags=base_flags,
                    close_fds=True,
                )
            return int(getattr(proc, "pid", 0))

        proc = popen_fn(
            cmd,
            cwd=cwd,
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=log_fh,
            start_new_session=True,
            close_fds=True,
        )
        return int(getattr(proc, "pid", 0))


def console_status(
    *,
    config_path: Optional[Union[str, Path]] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
) -> Dict[str, Any]:
    """Inspect whether the local Web Console server is running and healthy."""
    resolved = Path(config_path).expanduser().resolve() if config_path is not None else None
    cfg = load_config(resolved, missing_ok=True)
    meta = read_console_metadata(cfg)

    probe_host = host or (str(meta.get("host")) if meta else cfg.web.bind_host)
    probe_port = int(port if port is not None else (meta.get("port") if meta else cfg.web.port))
    health = probe_console_health(probe_host, probe_port)
    connect_host = _connect_host_for_bind(probe_host)

    return {
        "ok": True,
        "running": health is not None,
        "pid": health.get("pid") if health else (meta.get("pid") if meta else None),
        "host": probe_host,
        "port": probe_port,
        "url": f"http://{connect_host}:{probe_port}/",
        "demo_mode": bool(health.get("demo_mode"))
        if health
        else bool(meta.get("demo_mode") if meta else False),
        "health": health,
    }


def stop_console(
    *,
    config_path: Optional[Union[str, Path]] = None,
    timeout_seconds: float = 5.0,
) -> Dict[str, Any]:
    """Gracefully stop a running detached Web Console server via /internal/shutdown."""
    resolved = Path(config_path).expanduser().resolve() if config_path is not None else None
    cfg = load_config(resolved, missing_ok=True)
    meta = read_console_metadata(cfg)
    meta_path = _meta_file_path(cfg)

    if meta is None:
        return {"ok": True, "stopped": False, "detail": "No running console metadata found."}

    host = str(meta.get("host") or cfg.web.bind_host)
    port = int(meta.get("port") or cfg.web.port)
    secret = str(meta.get("instance_secret") or "")
    connect_host = _connect_host_for_bind(host)

    if probe_console_health(host, port, timeout=1.5) is None:
        try:
            meta_path.unlink(missing_ok=True)
        except OSError:
            pass
        return {
            "ok": True,
            "stopped": False,
            "detail": "Console server was not running (cleaned stale metadata).",
        }

    status, _data = _loopback_json_request(
        "POST",
        f"http://{connect_host}:{port}/internal/shutdown",
        headers={"X-Instance-Secret": secret},
        timeout=3.0,
    )
    if status not in (200, 202):
        return {
            "ok": False,
            "stopped": False,
            "detail": f"Shutdown request rejected (HTTP {status}).",
        }

    deadline = time.monotonic() + max(1.0, float(timeout_seconds))
    while time.monotonic() < deadline:
        if probe_console_health(host, port, timeout=0.5) is None:
            for attempt in range(6):
                try:
                    meta_path.unlink(missing_ok=True)
                    break
                except PermissionError:
                    time.sleep(0.025 * (attempt + 1))
                except OSError:
                    break
            return {
                "ok": True,
                "stopped": True,
                "detail": f"Stopped console on {connect_host}:{port}.",
            }
        time.sleep(0.15)

    return {
        "ok": False,
        "stopped": False,
        "detail": f"Console on {connect_host}:{port} did not exit within {timeout_seconds:.1f}s.",
    }


def launch_console(
    *,
    config_path: Optional[Union[str, Path]] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
    no_browser: bool = False,
    demo_mode: bool = False,
    startup_timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """Start (or reuse) a detached Web Console server and optionally open the browser."""
    if config_path is not None:
        resolved: Optional[Path] = Path(config_path).expanduser().resolve()
    elif is_frozen():
        resolved = (runtime_base_dir() / "config.json").resolve()
    else:
        resolved = None
    cfg = load_config(resolved, missing_ok=True)
    effective_timeout = (
        float(startup_timeout)
        if startup_timeout is not None
        else (25.0 if is_frozen() else 10.0)
    )

    target_host = (host or cfg.web.bind_host or "127.0.0.1").strip()
    target_port = int(port if port is not None else cfg.web.port)
    connect_host = _connect_host_for_bind(target_host)

    reused = False
    meta = read_console_metadata(cfg)
    health = None
    if meta is not None:
        meta_host = str(meta.get("host") or target_host)
        meta_port = int(meta.get("port") or target_port)
        if (host is None or meta_host == target_host) and (
            port is None or meta_port == target_port
        ):
            cand = probe_console_health(meta_host, meta_port, timeout=1.5)
            if cand is not None and bool(cand.get("demo_mode")) == bool(demo_mode):
                health = cand
                target_host = meta_host
                target_port = meta_port
                connect_host = _connect_host_for_bind(target_host)
                reused = True

    pid: Optional[int] = int(health["pid"]) if (health and health.get("pid")) else None

    if not reused:
        spawned_pid = spawn_detached_server(
            cfg,
            config_path=resolved,
            host=target_host,
            port=target_port,
            demo_mode=demo_mode,
        )
        deadline = time.monotonic() + max(2.0, effective_timeout)
        while time.monotonic() < deadline:
            meta = read_console_metadata(cfg)
            probe_port = (
                int(meta["port"])
                if (meta and meta.get("port") and target_port == 0)
                else target_port
            )
            if probe_port > 0:
                health = probe_console_health(target_host, probe_port, timeout=1.0)
                if health is not None:
                    target_port = probe_port
                    pid = int(health.get("pid") or spawned_pid)
                    break
            time.sleep(0.15)

        if health is None:
            return {
                "ok": False,
                "detail": (
                    f"Timed out waiting for Web Console server on {connect_host}:{target_port}."
                ),
                "host": target_host,
                "port": target_port,
                "demo_mode": demo_mode,
            }
        meta = read_console_metadata(cfg)

    base_url = f"http://{connect_host}:{target_port}/"
    launch_url = base_url
    if meta and meta.get("instance_secret"):
        minted = mint_one_time_launch_url(target_host, target_port, str(meta["instance_secret"]))
        if minted:
            launch_url = minted

    browser_opened = False
    browser_detail = "skipped_no_browser"
    if not no_browser:
        browser_opened, browser_detail = open_console_browser(launch_url)

    return {
        "ok": True,
        "reused": reused,
        "pid": pid,
        "host": target_host,
        "port": target_port,
        "demo_mode": demo_mode,
        "base_url": base_url,
        "url": launch_url,
        "browser_opened": browser_opened,
        "browser_detail": browser_detail,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Detached launcher for astrbot-deadman Web Console."
    )
    parser.add_argument("--config", type=Path, default=None, help="Path to DeadmanConfig JSON.")
    parser.add_argument(
        "--host", default=None, help="Host interface to bind (default: from config)."
    )
    parser.add_argument(
        "--port", type=int, default=None, help="TCP port to bind (default: from config)."
    )
    parser.add_argument(
        "--no-browser", action="store_true", help="Do not open a browser automatically."
    )
    parser.add_argument(
        "--demo", action="store_true", help="Launch in safe zero-mutation Demo Mode."
    )
    parser.add_argument(
        "--stop", action="store_true", help="Stop the running detached console server."
    )
    parser.add_argument("--status", action="store_true", help="Show console server running status.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    args = parser.parse_args(argv)

    if args.stop:
        res = stop_console(config_path=args.config)
        if args.json:
            emit_json(res)
        else:
            safe_print(res["detail"])
        return 0 if res.get("ok") else 1

    if args.status:
        res = console_status(config_path=args.config, host=args.host, port=args.port)
        if args.json:
            emit_json(res)
        else:
            state = "running" if res["running"] else "stopped"
            mode = " [DEMO]" if res["demo_mode"] else ""
            safe_print(f"Console status: {state}{mode} ({res['url']}, pid={res['pid']})")
        return 0

    res = launch_console(
        config_path=args.config,
        host=args.host,
        port=args.port,
        no_browser=args.no_browser,
        demo_mode=args.demo,
    )
    if args.json:
        emit_json(res)
    elif res.get("ok"):
        mode_tag = " [DEMO MODE]" if res["demo_mode"] else ""
        safe_print(f"AstrBot Deadman Console{mode_tag} listening at: {res['url']}")
        if not res["browser_opened"]:
            safe_print(f"Open the URL above in your browser ({res['browser_detail']}).")
    else:
        safe_print(
            f"Error: {res.get('detail', 'Failed to launch console')}",
            stream=sys.stderr,
        )
    return 0 if res.get("ok") else 1


__all__ = [
    "build_server_command",
    "console_status",
    "find_windows_app_browser",
    "is_headless_environment",
    "launch_console",
    "main",
    "mint_one_time_launch_url",
    "open_console_browser",
    "probe_console_health",
    "read_console_metadata",
    "spawn_detached_server",
    "stop_console",
]

if __name__ == "__main__":
    raise SystemExit(main())
