"""Unified cross-platform CLI entry point for ``astrbot-deadman``."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import signal
import sys
import threading
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from astrbot_deadman import APP_NAME, __version__
from astrbot_deadman.core.config import CLOUD_CHECK_INTERVALS, load_config
from astrbot_deadman.core.controller import DeadmanController
from astrbot_deadman.core.logging_utils import (
    _DEFAULT_STDOUT,
    DEFAULT_LOG_LOGGER,
    _EncodingSafeStreamHandler,
    _sanitize_text_for_stream,
    _SecretRedactingFilter,
    _SecretRedactingFormatter,
    _write_text_safe,
    attach_file_logging,
    detach_file_logging,
    emit_json,
    safe_print,
)
from astrbot_deadman.core.runtime import is_frozen, runtime_base_dir
from astrbot_deadman.core.scheduler import create_scheduler_provider
from astrbot_deadman.core.secret_store import create_default_secret_store
from astrbot_deadman.crypto.aead import (
    CryptoError,
    DecryptionError,
    StreamingAeadCipher,
    inspect_envelope,
)
from astrbot_deadman.web.launcher import console_status, launch_console, stop_console
from astrbot_deadman.web.server import (
    ARM_CONFIRM_PHRASES,
    UNLOCK_CONFIRM_PHRASES,
    DeadmanWebServer,
    bootstrap_private_repository,
    discover_source,
)

logger = logging.getLogger(__name__)
_CLI_CONSOLE_HANDLER_ATTR = "_deadman_cli_console_handler"


def _configure_console_logging(verbose: bool, *, json_mode: bool = False) -> None:
    """Configure stderr logging without blocking INFO records destined for the file handler.

    Under ``--json`` (without ``--verbose``), stderr logging is silenced so machine-readable
    CLI output produces zero stderr noise while ``deadman.log`` still captures warnings/errors.
    """
    if verbose:
        console_level = logging.DEBUG
    elif json_mode:
        console_level = logging.CRITICAL + 1
    else:
        console_level = logging.WARNING

    root = logging.getLogger()
    cli_handler: Optional[logging.Handler] = None
    for existing in root.handlers:
        if getattr(existing, _CLI_CONSOLE_HANDLER_ATTR, False):
            cli_handler = existing
            break

    if cli_handler is None and not root.handlers:
        cli_handler = _EncodingSafeStreamHandler()
        cli_handler.setFormatter(
            _SecretRedactingFormatter("%(levelname)s %(name)s: %(message)s", use_utc=False)
        )
        cli_handler.addFilter(_SecretRedactingFilter())
        setattr(cli_handler, _CLI_CONSOLE_HANDLER_ATTR, True)
        root.addHandler(cli_handler)

    if cli_handler is not None:
        cli_handler.setLevel(console_level)

    if cli_handler is not None or not root.handlers:
        root.setLevel(logging.DEBUG if verbose else logging.WARNING)


def _resolve_config_path(explicit: Optional[Path]) -> Path:
    if explicit is not None:
        return explicit.expanduser().resolve()
    env_cfg = os.environ.get("ASTRBOT_DEADMAN_CONFIG", "").strip()
    if env_cfg:
        return Path(env_cfg).expanduser().resolve()
    default_local = runtime_base_dir() / "config.json"
    return default_local.resolve()


def _safe_print(
    text: str = "",
    *,
    stream: Any = _DEFAULT_STDOUT,
    flush: bool = False,
) -> None:
    """Write ``text`` cleanly to ``stream`` (default ``sys.stdout``) without encoding crashes."""
    safe_print(text, stream=stream, flush=flush)


def _emit(
    payload: Any,
    *,
    as_json: bool,
    human_text: str,
    stream: Any = _DEFAULT_STDOUT,
) -> None:
    if as_json:
        emit_json(payload, stream=stream)
    else:
        _safe_print(human_text, stream=stream)


def _safe_input(prompt: str, *, fallback_prompt: Optional[str] = None) -> str:
    chosen = prompt
    encoding = getattr(sys.stdout, "encoding", None)
    if encoding:
        try:
            chosen.encode(encoding)
        except (UnicodeEncodeError, LookupError):
            chosen = (
                fallback_prompt
                if fallback_prompt is not None
                else _sanitize_text_for_stream(prompt, sys.stdout)
            )
    return input(chosen).strip()


class _EncodingSafeArgumentParser(argparse.ArgumentParser):
    """``ArgumentParser`` whose help/error output degrades cleanly on non-UTF-8 pipes."""

    def _print_message(self, message: str, file: Any = None) -> None:
        if not message:
            return
        target = sys.stderr if file is None else file
        _write_text_safe(message, target)


def _prompt_secret(prompt: str) -> str:
    if sys.stdin is not None and sys.stdin.isatty():
        return getpass.getpass(prompt)
    line = sys.stdin.readline()
    return line.rstrip("\r\n")


def _safe_default_decrypt_output(src: Path, header: Dict[str, Any]) -> Path:
    if src.name.lower().endswith(".enc") and len(src.name) > 4:
        return src.with_name(src.name[:-4])
    raw_orig = str(header.get("orig_name") or "").replace("\\", "/")
    candidate = Path(raw_orig).name.strip()
    if candidate and candidate not in (".", "..") and candidate != src.name:
        return src.with_name(candidate)
    return src.with_name(src.name + ".decrypted")


def _hide_owned_windows_console_if_standalone() -> None:
    """Hide a newly-allocated Windows console window when frozen server runs silently."""
    if not (sys.platform.startswith("win") and is_frozen()):
        return
    try:
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        buf = (ctypes.c_uint32 * 4)()
        if int(kernel32.GetConsoleProcessList(buf, 4)) == 1:
            hwnd = kernel32.GetConsoleWindow()
            if hwnd:
                user32.ShowWindow(hwnd, 0)
    except Exception:
        pass


def _cmd_console(args: argparse.Namespace, *, force_demo: bool = False) -> int:
    cfg_path = _resolve_config_path(args.config)
    demo = bool(force_demo or getattr(args, "demo", False))
    as_json = bool(args.json)

    if getattr(args, "stop", False):
        res = stop_console(config_path=cfg_path)
        _emit(res, as_json=as_json, human_text=res["detail"])
        return 0 if res.get("ok") else 1

    if getattr(args, "status", False):
        res = console_status(config_path=cfg_path, host=args.host, port=args.port)
        state = "running" if res["running"] else "stopped"
        mode = " [DEMO]" if res["demo_mode"] else ""
        _emit(
            res,
            as_json=as_json,
            human_text=f"Console: {state}{mode} ({res['url']}, pid={res['pid']})",
        )
        return 0

    if getattr(args, "foreground", False):
        if getattr(args, "no_browser", False):
            _hide_owned_windows_console_if_standalone()
        cfg = load_config(cfg_path, missing_ok=True)
        server = DeadmanWebServer(
            cfg,
            config_path=cfg_path,
            bind_host=args.host,
            port=args.port,
            demo_mode=True if demo else None,
        )
        server.bind()
        if server.is_headless_auth_required():
            server.ensure_headless_auth_token()
        mode_tag = " [DEMO]" if server.demo_mode else ""
        if not server.demo_mode:
            logger.info("console foreground serving at %s/", server.base_url)
        _safe_print(f"{APP_NAME} Web Console{mode_tag} serving at {server.base_url}/", flush=True)
        server.serve_forever()
        if not server.demo_mode:
            logger.info("console foreground stopped")
        return 0

    res = launch_console(
        config_path=cfg_path,
        host=args.host,
        port=args.port,
        no_browser=bool(args.no_browser),
        demo_mode=demo,
    )
    if not demo:
        if res.get("ok"):
            logger.info(
                "console launch ok=True host=%s port=%s pid=%s reused=%s",
                res.get("host"),
                res.get("port"),
                res.get("pid"),
                res.get("reused"),
            )
        else:
            logger.error("console launch failed: %s", res.get("detail", "unknown error"))
    if as_json:
        emit_json(res)
    elif res.get("ok"):
        mode_tag = " [DEMO]" if res["demo_mode"] else ""
        _safe_print(f"{APP_NAME} Web Console{mode_tag}: {res['url']}")
        if not res["browser_opened"]:
            _safe_print(f"Open in browser ({res['browser_detail']}).")
    else:
        _safe_print(
            f"Error: {res.get('detail', 'Failed to launch console')}",
            stream=sys.stderr,
        )
    return 0 if res.get("ok") else 1


def _cmd_daemon(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    cfg = load_config(cfg_path, missing_ok=True)
    controller = DeadmanController(cfg, config_path=cfg_path)

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_signal)
            except (OSError, ValueError):
                pass

    pid_file = cfg.resolve_path(cfg.state_dir) / "daemon.pid"
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    pid_file.write_text(f"{os.getpid()}\n", encoding="utf-8")

    console_server: Optional[DeadmanWebServer] = None
    if args.with_console:
        console_server = DeadmanWebServer(
            cfg,
            config_path=cfg_path,
            bind_host=args.host,
            port=args.port,
            controller=controller,
        )
        console_server.start_in_thread()
        _safe_print(
            f"Embedded Web Console listening at {console_server.base_url}/",
            flush=True,
        )

    try:
        summary = controller.run_daemon(
            stop_event,
            tick_interval_seconds=float(args.tick_interval),
            backup_check_interval_seconds=float(args.backup_interval),
            run_immediately=not bool(args.no_immediate),
            check_backup_on_start=bool(args.check_backup_on_start),
            dry_run=True if args.dry_run else None,
        )
    finally:
        if console_server is not None:
            console_server.stop()
        try:
            pid_file.unlink(missing_ok=True)
        except OSError:
            pass

    _emit(
        summary.to_dict(),
        as_json=bool(args.json),
        human_text=(
            f"Daemon stopped cleanly: ticks={summary.ticks_executed}, "
            f"backup_checks={summary.backup_checks_executed}, errors={len(summary.errors)}"
        ),
    )
    return 0


def _cmd_tick(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    controller = DeadmanController.from_config_path(cfg_path)
    res = controller.tick(
        dry_run=True if args.dry_run else None,
        force_push=bool(args.force_push),
    )
    _emit(
        res.to_dict(),
        as_json=bool(args.json),
        human_text=f"[{res.stage}] {res.action}: {res.detail}",
    )
    return 0 if res.ok else 1


def _cmd_heartbeat(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    controller = DeadmanController.from_config_path(cfg_path)
    res = controller.record_keepalive(
        source=args.source,
        push_cloud=not bool(args.no_push),
        note=args.note or "",
    )
    _emit(
        res.to_dict(),
        as_json=bool(args.json),
        human_text=res.detail,
    )
    return 0 if res.ok else 1


def _cmd_status(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    controller = DeadmanController.from_config_path(cfg_path)
    snap = controller.get_status(include_remote=bool(args.remote))
    lines = [
        f"Stage:          {snap['stage']}",
        f"Armed:          {snap['armed']} | Paused: {snap['paused']} "
        f"| Trigger Locked: {snap['trigger_locked']}",
        f"Last Alive UTC: {snap['last_alive_utc'] or 'none'} ({snap['last_alive_source'] or '-'})",
        f"Idle Hours:     {snap['idle_hours'] if snap['idle_hours'] is not None else 'n/a'} "
        f"(warn={snap['timing']['warning_hours']}h, trigger={snap['timing']['trigger_hours']}h)",
        f"Repository:     {snap['cloud']['repo'] or '(not configured)'}",
        f"Adapter:        {snap['backup']['adapter']} "
        f"(encrypted={snap['backup']['encryption_enabled']})",
        f"Last Backup:    {snap['backup']['last_backup_sync_utc'] or 'never'} "
        f"(audit_passed={snap['backup']['last_backup_audit_passed']})",
    ]
    _emit(snap, as_json=bool(args.json), human_text="\n".join(lines))
    return 0


def _cmd_backup_sync(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    controller = DeadmanController.from_config_path(cfg_path)

    def _progress(*p_args: Any, **p_kwargs: Any) -> None:
        if args.json:
            return
        if len(p_args) == 3 and isinstance(p_args[1], int) and isinstance(p_args[2], int):
            asset, done_b, total_b = p_args
            pct = (done_b / total_b * 100.0) if total_b > 0 else 100.0
            _safe_print(f"  upload {asset}: {pct:.1f}%", flush=True)
        elif p_args:
            _safe_print("  " + " ".join(str(x) for x in p_args), flush=True)
        elif p_kwargs:
            _safe_print(f"  {p_kwargs}", flush=True)

    res = controller.run_backup_sync(force=bool(args.force), progress_cb=_progress)
    _emit(
        res.to_dict(),
        as_json=bool(args.json),
        human_text=f"[{res.stage}] {res.reason}: {res.detail}",
    )
    return 0 if res.ok else 1


def _cmd_discover(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    cfg = load_config(cfg_path, missing_ok=True)
    try:
        candidates, summary = discover_source(cfg, adapter_id=args.adapter, path_override=args.path)
    except ValueError as exc:
        _safe_print(f"Error: {exc}", stream=sys.stderr)
        return 2

    payload = {"ok": True, "candidates": candidates, "discovery": summary.to_dict()}
    lines = [
        f"Adapter:          {summary.adapter_id}",
        f"Source Dir:       {summary.source_dir or '(not found)'}",
        f"Detected Version: {summary.detected_version or 'n/a'}",
        f"Groups Found:     {len(summary.groups)} | Plugins Found: {len(summary.plugins)}",
        f"Estimated Size:   {summary.estimated_size_bytes / (1024 * 1024):.2f} MiB",
    ]
    if summary.warnings:
        lines.append("Warnings:")
        for w in summary.warnings:
            lines.append(f"  - {w}")
    _emit(payload, as_json=bool(args.json), human_text="\n".join(lines))
    return 0


def _cmd_bootstrap_repo(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    cfg = load_config(cfg_path, missing_ok=True)
    secret_store = create_default_secret_store(cfg.resolve_path(cfg.secrets_dir))

    token: Optional[str] = None
    if args.token_stdin:
        token = _prompt_secret("Enter GitHub PAT: ").strip()

    message_text: Optional[str] = None
    if args.message_file is not None:
        if not args.message_file.is_file():
            _safe_print(
                f"Error: message file not found: {args.message_file}",
                stream=sys.stderr,
            )
            return 1
        message_text = args.message_file.read_text(encoding="utf-8-sig")

    status_code, payload = bootstrap_private_repository(
        cfg,
        repo=args.repo,
        secret_store=secret_store,
        token=token,
        message=message_text,
        interval_hours=args.interval_hours,
        lang=args.lang,
        sync_secrets=not bool(args.no_sync_secrets),
        sync_cloud_notify=bool(args.sync_cloud_notify),
        sync_post_release=bool(args.sync_post_release),
        config_path=cfg_path,
    )
    ok = status_code == 200 and bool(payload.get("ok"))
    if ok:
        logger.info(
            "bootstrap-repo ok=True repo=%s files=%d",
            payload.get("repo"),
            len(payload.get("files_bootstrapped", [])),
        )
    else:
        logger.error(
            "bootstrap-repo failed repo=%s status=%d detail=%s",
            args.repo,
            status_code,
            payload.get("detail", "bootstrap failed"),
        )
    human = (
        f"Bootstrapped private repository {payload.get('repo')} "
        f"({len(payload.get('files_bootstrapped', []))} files)."
        if ok
        else f"Error: {payload.get('detail', 'bootstrap failed')}"
    )
    _emit(payload, as_json=bool(args.json), human_text=human)
    return 0 if ok else 1


def _cmd_arm(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    confirm = (args.confirm or "").strip()
    if not confirm and sys.stdin is not None and sys.stdin.isatty():
        confirm = _safe_input(
            "Type 'CONFIRM ARM' (or '确认启用') to arm the switch: ",
            fallback_prompt="Type 'CONFIRM ARM' to arm the switch: ",
        )
    if confirm.lower() not in ARM_CONFIRM_PHRASES:
        err = {
            "ok": False,
            "error": "invalid_confirm_text",
            "detail": "Confirmation required: pass --confirm 'CONFIRM ARM' or '确认启用'.",
        }
        logger.warning("arm blocked: invalid_confirm_text")
        _emit(err, as_json=bool(args.json), human_text=f"Error: {err['detail']}")
        return 2

    controller = DeadmanController.from_config_path(cfg_path)
    if not args.local_only and controller.github_sync is not None:
        snap = controller.github_sync.inspect_remote()
        if not snap.reachable:
            err = {
                "ok": False,
                "error": "remote_unreachable",
                "remote_detail": snap.detail,
                "detail": f"GitHub unreachable: {snap.detail}",
            }
            logger.warning("arm blocked: remote_unreachable detail=%s", snap.detail)
            _emit(err, as_json=bool(args.json), human_text=f"Error: {err['detail']}")
            return 1
        if snap.is_private is not True:
            err = {
                "ok": False,
                "error": "repo_not_private",
                "detail": "Refused to arm: repository is not private.",
            }
            logger.warning("arm blocked: repo_not_private")
            _emit(err, as_json=bool(args.json), human_text=f"Error: {err['detail']}")
            return 1
        if not snap.has_cloud_release_secret:
            err = {
                "ok": False,
                "error": "missing_release_secret",
                "detail": "Refused to arm: DEADMAN_RELEASE_TOKEN secret is not set.",
            }
            logger.warning("arm blocked: missing_release_secret")
            _emit(err, as_json=bool(args.json), human_text=f"Error: {err['detail']}")
            return 1

    res = controller.set_armed(True, force_local_only=bool(args.local_only))
    _emit(res.to_dict(), as_json=bool(args.json), human_text=res.detail)
    return 0 if res.ok else 1


def _cmd_disarm(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    controller = DeadmanController.from_config_path(cfg_path)
    res = controller.set_armed(False, force_local_only=bool(args.local_only))
    _emit(res.to_dict(), as_json=bool(args.json), human_text=res.detail)
    return 0 if res.ok else 1


def _cmd_pause(args: argparse.Namespace, *, paused: bool) -> int:
    cfg_path = _resolve_config_path(args.config)
    controller = DeadmanController.from_config_path(cfg_path)
    res = controller.set_paused(paused, push_cloud=not bool(args.no_push))
    _emit(res.to_dict(), as_json=bool(args.json), human_text=res.detail)
    return 0 if res.ok else 1


def _cmd_unlock_trigger(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    confirm = (args.confirm or "").strip()
    if not confirm and sys.stdin is not None and sys.stdin.isatty():
        confirm = _safe_input(
            "Type 'UNLOCK' (or '确认解除锁定') to clear post-trigger lock: ",
            fallback_prompt="Type 'UNLOCK' to clear post-trigger lock: ",
        )
    if confirm.lower() not in UNLOCK_CONFIRM_PHRASES:
        err = {
            "ok": False,
            "error": "invalid_confirm_text",
            "detail": "Confirmation required: pass --confirm 'UNLOCK' or '确认解除锁定'.",
        }
        logger.warning("unlock-trigger blocked: invalid_confirm_text")
        _emit(err, as_json=bool(args.json), human_text=f"Error: {err['detail']}")
        return 2

    controller = DeadmanController.from_config_path(cfg_path)
    res = controller.unlock_post_trigger("UNLOCK", push_cloud=not bool(args.no_push))
    _emit(res.to_dict(), as_json=bool(args.json), human_text=res.detail)
    return 0 if res.ok else 1


def _cmd_decrypt(args: argparse.Namespace) -> int:
    src: Path = args.archive
    if not src.is_file():
        _safe_print(f"Error: File not found: {src}", stream=sys.stderr)
        return 1

    try:
        header = inspect_envelope(src)
    except (CryptoError, OSError) as exc:
        _safe_print(f"Error: {exc}", stream=sys.stderr)
        return 1

    if args.inspect:
        emit_json(header)
        return 0

    dst: Path = (
        args.output if args.output is not None else _safe_default_decrypt_output(src, header)
    )
    if dst.exists() and not args.force:
        _safe_print(
            f"Error: Output file already exists: {dst} (use --force to overwrite).",
            stream=sys.stderr,
        )
        return 1

    try:
        passphrase = _prompt_secret("Enter archive passphrase: ")
    except (EOFError, KeyboardInterrupt):
        _safe_print("\nCancelled.", stream=sys.stderr)
        return 130

    if not passphrase:
        _safe_print("Error: Passphrase cannot be empty.", stream=sys.stderr)
        return 1

    try:
        meta = StreamingAeadCipher().decrypt_file(src, dst, passphrase)
    except (DecryptionError, CryptoError, OSError) as exc:
        _safe_print(f"Error: {exc}", stream=sys.stderr)
        return 1

    payload = {
        "ok": True,
        "output": str(dst),
        "orig_size": meta["orig_size"],
        "orig_sha256": meta["orig_sha256"],
        "chunks": meta["chunks"],
    }
    _emit(
        payload,
        as_json=bool(args.json),
        human_text=f"OK: decrypted {dst} ({meta['orig_size']} bytes, sha256={meta['orig_sha256']})",
    )
    return 0


def _cmd_tasks(args: argparse.Namespace) -> int:
    cfg_path = _resolve_config_path(args.config)
    cfg = load_config(cfg_path, missing_ok=True)
    provider = create_scheduler_provider(
        mode=args.mode,
        pid_file=cfg.resolve_path(cfg.state_dir) / "daemon.pid",
    )
    sched_cfg: Dict[str, Any] = {
        "python_exe": sys.executable,
        "config_path": str(cfg_path) if cfg_path else None,
        "workdir": str(cfg.base_dir) if cfg.base_dir else str(runtime_base_dir()),
        "web_host": cfg.web.bind_host,
        "web_port": cfg.web.port,
    }

    action = args.task_action
    scope = getattr(args, "scope", "guardian") or "guardian"

    if action == "status":
        lines = [f"Scheduler provider: {provider.name} (scope={scope})"]
        payload: Dict[str, Any] = {"ok": True, "provider": provider.name, "scope": scope}
        if scope in ("guardian", "all"):
            tasks = provider.inspect()
            payload["tasks"] = tasks
            for item in tasks:
                lines.append(
                    f"  - {item.get('name', 'task')}: {item.get('status', 'unknown')} "
                    f"(exists={item.get('exists', False)})"
                )
        if scope in ("web", "all"):
            web_info = provider.inspect_web_autostart()
            payload["web_autostart"] = web_info
            web_label = web_info.get("name") or "web-console"
            line = (
                f"  - {web_label}: {web_info.get('status', 'unknown')} "
                f"(supported={web_info.get('supported', False)}, "
                f"enabled={web_info.get('enabled', False)})"
            )
            if web_info.get("detail"):
                line += f" — {web_info['detail']}"
            lines.append(line)
        _emit(payload, as_json=bool(args.json), human_text="\n".join(lines))
        return 0

    if scope == "guardian":
        ok, detail = (
            provider.install(sched_cfg) if action == "install" else provider.uninstall(sched_cfg)
        )
        (logger.info if ok else logger.warning)(
            "tasks action=%s scope=%s provider=%s ok=%s detail=%s",
            action,
            scope,
            provider.name,
            ok,
            detail,
        )
        tasks = provider.inspect()
        _emit(
            {
                "ok": ok,
                "provider": provider.name,
                "scope": scope,
                "detail": detail,
                "tasks": tasks,
            },
            as_json=bool(args.json),
            human_text=detail,
        )
        return 0 if ok else 1

    if scope == "web":
        ok, detail = (
            provider.install_web_autostart(sched_cfg)
            if action == "install"
            else provider.uninstall_web_autostart(sched_cfg)
        )
        (logger.info if ok else logger.warning)(
            "tasks action=%s scope=%s provider=%s ok=%s detail=%s",
            action,
            scope,
            provider.name,
            ok,
            detail,
        )
        web_info = provider.inspect_web_autostart()
        _emit(
            {
                "ok": ok,
                "provider": provider.name,
                "scope": scope,
                "detail": detail,
                "web_autostart": web_info,
            },
            as_json=bool(args.json),
            human_text=detail,
        )
        return 0 if ok else 1

    # scope == "all"
    g_ok, g_detail = (
        provider.install(sched_cfg) if action == "install" else provider.uninstall(sched_cfg)
    )
    w_ok, w_detail = (
        provider.install_web_autostart(sched_cfg)
        if action == "install"
        else provider.uninstall_web_autostart(sched_cfg)
    )
    ok = g_ok and w_ok
    detail = f"{g_detail}; {w_detail}"
    (logger.info if ok else logger.warning)(
        "tasks action=%s scope=%s provider=%s ok=%s detail=%s",
        action,
        scope,
        provider.name,
        ok,
        detail,
    )
    _emit(
        {
            "ok": ok,
            "provider": provider.name,
            "scope": scope,
            "detail": detail,
            "guardian_ok": g_ok,
            "web_ok": w_ok,
            "tasks": provider.inspect(),
            "web_autostart": provider.inspect_web_autostart(),
        },
        as_json=bool(args.json),
        human_text=detail,
    )
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ``astrbot-deadman`` CLI ArgumentParser."""
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "-c",
        "--config",
        type=Path,
        default=argparse.SUPPRESS,
        help="Path to config.json (default: ./config.json or ASTRBOT_DEADMAN_CONFIG).",
    )
    shared.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output.",
    )
    shared.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable verbose debug logging.",
    )

    parser = _EncodingSafeArgumentParser(
        prog=APP_NAME,
        description="Cross-platform dead-man's switch engine with sanitized continuity archives.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {__version__}",
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="Path to config.json (default: ./config.json or ASTRBOT_DEADMAN_CONFIG).",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="Enable verbose debug logging."
    )

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    # console (with 'web' alias)
    p_console = sub.add_parser(
        "console",
        aliases=["web"],
        parents=[shared],
        help="Launch or manage the local/headless Web Console.",
    )
    p_console.add_argument("--host", default=None, help="Bind host override.")
    p_console.add_argument("--port", type=int, default=None, help="Bind port override.")
    p_console.add_argument("--no-browser", action="store_true", help="Do not open a browser.")
    p_console.add_argument(
        "--foreground",
        action="store_true",
        help="Run Web Console in foreground (ideal for Docker / systemd).",
    )
    p_console.add_argument("--demo", action="store_true", help="Start in safe Demo Mode.")
    p_console.add_argument("--stop", action="store_true", help="Stop detached console server.")
    p_console.add_argument("--status", action="store_true", help="Inspect detached console status.")

    # demo
    p_demo = sub.add_parser(
        "demo",
        parents=[shared],
        help="Launch the Web Console in safe zero-mutation Demo Mode.",
    )
    p_demo.add_argument("--host", default=None, help="Bind host override.")
    p_demo.add_argument("--port", type=int, default=None, help="Bind port override.")
    p_demo.add_argument("--no-browser", action="store_true", help="Do not open a browser.")
    p_demo.add_argument("--foreground", action="store_true", help="Run Demo Console in foreground.")
    p_demo.add_argument("--stop", action="store_true", help="Stop detached console server.")
    p_demo.add_argument("--status", action="store_true", help="Inspect detached console status.")

    # daemon
    p_daemon = sub.add_parser(
        "daemon",
        parents=[shared],
        help="Run single-process headless tick + backup loop (ideal for Linux/Docker).",
    )
    p_daemon.add_argument(
        "--tick-interval",
        type=float,
        default=900.0,
        help="Seconds between liveness ticks (default: 900).",
    )
    p_daemon.add_argument(
        "--backup-interval",
        type=float,
        default=3600.0,
        help="Seconds between scheduled backup checks (default: 3600).",
    )
    p_daemon.add_argument("--dry-run", action="store_true", help="Never flip repo public.")
    p_daemon.add_argument(
        "--no-immediate", action="store_true", help="Wait one interval before first tick."
    )
    p_daemon.add_argument(
        "--check-backup-on-start",
        action="store_true",
        help="Run backup due-check immediately at startup.",
    )
    p_daemon.add_argument(
        "--with-console",
        action="store_true",
        help="Also run the Web Console HTTP server in-process.",
    )
    p_daemon.add_argument("--host", default=None, help="Web Console host (with --with-console).")
    p_daemon.add_argument(
        "--port", type=int, default=None, help="Web Console port (with --with-console)."
    )

    # tick
    p_tick = sub.add_parser(
        "tick", parents=[shared], help="Run one 4-stage deadman evaluation tick."
    )
    p_tick.add_argument(
        "--dry-run", action="store_true", help="Rehearsal mode (never flip repo public)."
    )
    p_tick.add_argument(
        "--force-push", action="store_true", help="Force heartbeat push bypassing throttle."
    )

    # heartbeat
    p_hb = sub.add_parser(
        "heartbeat", parents=[shared], help="Record an explicit owner keepalive signal."
    )
    p_hb.add_argument("--source", default="cli", help="Keepalive source label (default: cli).")
    p_hb.add_argument("--note", default="", help="Optional short note.")
    p_hb.add_argument(
        "--no-push", action="store_true", help="Update local state without pushing to GitHub."
    )

    # status
    p_status = sub.add_parser(
        "status", parents=[shared], help="Show current deadman timer & backup status."
    )
    p_status.add_argument(
        "--remote", action="store_true", help="Also inspect remote GitHub repository."
    )

    # backup-sync
    p_bs = sub.add_parser(
        "backup-sync",
        parents=[shared],
        help="Build sanitized archive, run zero-leak audit, and sync GitHub Release.",
    )
    p_bs.add_argument(
        "--force", action="store_true", help="Run even if backup_interval_days has not elapsed."
    )

    # discover
    p_disc = sub.add_parser(
        "discover",
        parents=[shared],
        help="Inspect AstrBot or folder source read-only (groups, 4-tier plugins, size).",
    )
    p_disc.add_argument(
        "--adapter", choices=("astrbot", "folder"), default=None, help="Adapter to inspect."
    )
    p_disc.add_argument("--path", default=None, help="Override data/source directory path.")

    # bootstrap-repo
    p_boot = sub.add_parser(
        "bootstrap-repo",
        parents=[shared],
        help="Initialize a private GitHub continuity repository via pure REST API (fail-closed).",
    )
    p_boot.add_argument(
        "--repo", required=True, help="Target private repository slug ('owner/repo')."
    )
    p_boot.add_argument(
        "--token-stdin",
        action="store_true",
        help="Read GitHub PAT securely from prompt/stdin instead of stored SecretStore.",
    )
    p_boot.add_argument(
        "--interval-hours",
        type=int,
        choices=CLOUD_CHECK_INTERVALS,
        default=3,
        help="Cloud watchdog check interval in hours (default: 3).",
    )
    p_boot.add_argument("--lang", choices=("zh", "en"), default=None, help="Workflow language.")
    p_boot.add_argument(
        "--message-file", type=Path, default=None, help="Path to custom MESSAGE.md."
    )
    p_boot.add_argument(
        "--no-sync-secrets", action="store_true", help="Skip syncing GitHub Actions secrets."
    )
    p_boot.add_argument(
        "--sync-cloud-notify", action="store_true", help="Sync DEADMAN_CLOUD_NOTIFY_JSON."
    )
    p_boot.add_argument(
        "--sync-post-release", action="store_true", help="Sync DEADMAN_POST_RELEASE_JSON."
    )

    # arm / disarm / pause / resume / unlock-trigger
    p_arm = sub.add_parser(
        "arm", parents=[shared], help="Arm the dead-man's switch (requires confirmation)."
    )
    p_arm.add_argument(
        "--confirm", default="", help="Confirmation phrase ('CONFIRM ARM' or '确认启用')."
    )
    p_arm.add_argument(
        "--local-only", action="store_true", help="Arm locally without remote verification."
    )

    p_disarm = sub.add_parser(
        "disarm", parents=[shared], help="Disarm the dead-man's switch back to drill mode."
    )
    p_disarm.add_argument(
        "--local-only", action="store_true", help="Disarm locally without pushing to cloud."
    )

    p_pause = sub.add_parser("pause", parents=[shared], help="Pause dead-man monitoring.")
    p_pause.add_argument(
        "--no-push", action="store_true", help="Pause locally without pushing to cloud."
    )

    p_resume = sub.add_parser(
        "resume", parents=[shared], help="Resume dead-man monitoring and reset timer."
    )
    p_resume.add_argument(
        "--no-push", action="store_true", help="Resume locally without pushing to cloud."
    )

    p_unlock = sub.add_parser(
        "unlock-trigger",
        parents=[shared],
        help="Explicitly clear the post-trigger read-only lock after recovery.",
    )
    p_unlock.add_argument(
        "--confirm", default="", help="Confirmation phrase ('UNLOCK' or '确认解除锁定')."
    )
    p_unlock.add_argument(
        "--no-push", action="store_true", help="Unlock locally without pushing to cloud."
    )

    # decrypt
    p_dec = sub.add_parser(
        "decrypt",
        parents=[shared],
        help="Decrypt or inspect an ADME1 AEAD-encrypted continuity archive.",
    )
    p_dec.add_argument("archive", type=Path, help="Path to encrypted archive (.enc).")
    p_dec.add_argument("-o", "--output", type=Path, default=None, help="Output file path.")
    p_dec.add_argument("-f", "--force", action="store_true", help="Overwrite existing output file.")
    p_dec.add_argument(
        "--inspect", action="store_true", help="Print non-secret ADME1 header metadata."
    )

    # tasks
    p_tasks = sub.add_parser(
        "tasks",
        parents=[shared],
        help="Install, uninstall, or inspect OS scheduled tasks / timers.",
    )
    p_tasks.add_argument(
        "task_action",
        choices=("install", "uninstall", "status"),
        help="Scheduler action to perform.",
    )
    p_tasks.add_argument(
        "--mode",
        choices=("windows", "systemd", "cron", "macos", "daemon"),
        default=None,
        help="Override auto-detected OS scheduler backend.",
    )
    p_tasks.add_argument(
        "--scope",
        choices=("guardian", "web", "all"),
        default="guardian",
        help=(
            "Target scope: guardian (tick + backup, default), "
            "web (Web Console autostart), or all."
        ),
    )

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point registered as ``astrbot-deadman``."""
    parser = build_parser()
    args = parser.parse_args(argv)

    _configure_console_logging(
        bool(getattr(args, "verbose", False)),
        json_mode=bool(getattr(args, "json", False)),
    )

    cmd = args.command
    if not cmd:
        # Zero-argument invocation (e.g. double-clicking the standalone Windows .exe)
        # defaults cleanly to launching the Black-Box Web Console.
        args.host = None
        args.port = None
        args.no_browser = False
        args.foreground = False
        args.demo = False
        args.stop = False
        args.status = False
        cmd = "console"

    is_demo_cmd = cmd == "demo" or (
        cmd in ("console", "web") and bool(getattr(args, "demo", False))
    )
    file_handler: Optional[logging.Handler] = None
    owns_file_handler = False

    try:
        if cmd != "decrypt" and not is_demo_cmd:
            cfg_path = _resolve_config_path(getattr(args, "config", None))
            cfg = load_config(cfg_path, missing_ok=True)
            if not cfg.profile.demo_mode:
                log_path = cfg.resolved_log_file()
                if log_path is not None:
                    pkg_logger = logging.getLogger(DEFAULT_LOG_LOGGER)
                    pre_existing = set(pkg_logger.handlers)
                    log_level = (
                        logging.DEBUG if getattr(args, "verbose", False) else logging.INFO
                    )
                    file_handler = attach_file_logging(log_path, level=log_level)
                    owns_file_handler = (
                        file_handler is not None and file_handler not in pre_existing
                    )

        if cmd in ("console", "web"):
            return _cmd_console(args, force_demo=False)
        if cmd == "demo":
            return _cmd_console(args, force_demo=True)
        if cmd == "daemon":
            return _cmd_daemon(args)
        if cmd == "tick":
            return _cmd_tick(args)
        if cmd == "heartbeat":
            return _cmd_heartbeat(args)
        if cmd == "status":
            return _cmd_status(args)
        if cmd == "backup-sync":
            return _cmd_backup_sync(args)
        if cmd == "discover":
            return _cmd_discover(args)
        if cmd == "bootstrap-repo":
            return _cmd_bootstrap_repo(args)
        if cmd == "arm":
            return _cmd_arm(args)
        if cmd == "disarm":
            return _cmd_disarm(args)
        if cmd == "pause":
            return _cmd_pause(args, paused=True)
        if cmd == "resume":
            return _cmd_pause(args, paused=False)
        if cmd == "unlock-trigger":
            return _cmd_unlock_trigger(args)
        if cmd == "decrypt":
            return _cmd_decrypt(args)
        if cmd == "tasks":
            return _cmd_tasks(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        logger.error("CLI command '%s' failed: %s: %s", cmd, type(exc).__name__, exc)
        if getattr(args, "json", False):
            emit_json({"ok": False, "error": type(exc).__name__, "detail": str(exc)})
        else:
            _safe_print(f"Error: {exc}", stream=sys.stderr)
        return 1
    finally:
        if owns_file_handler:
            detach_file_logging(file_handler)

    parser.print_help()
    return 2


__all__ = ["build_parser", "main"]

if __name__ == "__main__":
    raise SystemExit(main())
