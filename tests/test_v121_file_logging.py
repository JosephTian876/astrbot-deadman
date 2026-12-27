"""Comprehensive unit tests for v1.2.1 rotating secret-redacting file logging."""

from __future__ import annotations

import io
import json
import logging
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List

import pytest

from astrbot_deadman.cli import _configure_console_logging, _emit, _safe_print
from astrbot_deadman.cli import main as cli_main
from astrbot_deadman.core.config import DeadmanConfig, save_config
from astrbot_deadman.core.controller import DeadmanController
from astrbot_deadman.core.logging_utils import (
    DEFAULT_LOG_LOGGER,
    REDACTED_PLACEHOLDER,
    _EncodingSafeStreamHandler,
    _SafeRotatingFileHandler,
    _SecretRedactingFilter,
    _SecretRedactingFormatter,
    attach_file_logging,
    detach_file_logging,
    redact_secrets,
)
from astrbot_deadman.core.models import LocalRuntimeState, format_utc_datetime, utc_now
from astrbot_deadman.core.state import StateStore
from astrbot_deadman.web import server as web_server_mod


def _make_folder_config(
    tmp_path: Path,
    *,
    log_file: str = "state/deadman.log",
    demo_mode: bool = False,
) -> tuple[DeadmanConfig, Path, Path]:
    src = tmp_path / "source_data"
    src.mkdir(parents=True, exist_ok=True)
    (src / "readme.txt").write_text("Continuity test payload — 中文内容\n", encoding="utf-8")

    cfg = DeadmanConfig(base_dir=tmp_path)
    cfg.profile.demo_mode = demo_mode
    cfg.archive.adapter = "folder"
    cfg.archive.folder.source_dir = str(src)
    cfg.archive.folder.pii_mode = "scan_only"
    cfg.archive.output_dir = "output"
    cfg.state_dir = "state"
    cfg.state_file = "state/local_state.json"
    cfg.log_file = log_file
    cfg.secrets_dir = "state/secrets"
    cfg.notifications.desktop.enabled = False
    cfg_path = tmp_path / "config.json"
    save_config(cfg, cfg_path)
    return cfg, cfg_path, src


def test_cli_tick_backup_sync_and_lifecycle_write_utf8_log(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """tick, backup-sync, heartbeat, pause, resume, arm, disarm, daemon all write clean logs."""
    cfg, cfg_path, _src = _make_folder_config(tmp_path, log_file="logs/nested/deadman.log")
    log_path = tmp_path / "logs" / "nested" / "deadman.log"
    assert not log_path.exists()

    # Pre-seed recent alive timestamp so tick evaluates cleanly in active stage.
    StateStore(cfg.resolve_path(cfg.state_file)).save(
        LocalRuntimeState(
            last_alive_utc=format_utc_datetime(utc_now()),
            last_alive_source="unit_test_信号",
        )
    )

    rc_tick = cli_main(["--config", str(cfg_path), "tick", "--json"])
    assert rc_tick == 0
    tick_data = json.loads(capsys.readouterr().out)
    assert tick_data["ok"] is True

    rc_bs = cli_main(["--config", str(cfg_path), "backup-sync", "--force", "--json"])
    assert rc_bs == 0
    bs_data = json.loads(capsys.readouterr().out)
    assert bs_data["ok"] is True

    assert (
        cli_main(
            [
                "--config",
                str(cfg_path),
                "heartbeat",
                "--source",
                "cli_测试",
                "--no-push",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert cli_main(["--config", str(cfg_path), "pause", "--no-push", "--json"]) == 0
    capsys.readouterr()
    assert cli_main(["--config", str(cfg_path), "resume", "--no-push", "--json"]) == 0
    capsys.readouterr()
    assert (
        cli_main(
            ["--config", str(cfg_path), "arm", "--confirm", "CONFIRM ARM", "--local-only", "--json"]
        )
        == 0
    )
    capsys.readouterr()
    assert cli_main(["--config", str(cfg_path), "disarm", "--local-only", "--json"]) == 0
    capsys.readouterr()

    assert log_path.is_file()
    log_text = log_path.read_text(encoding="utf-8")
    assert "[INFO]" in log_text
    assert "tick stage=active action=active" in log_text
    assert "source=unit_test_信号" in log_text
    assert "idle_h=" in log_text
    assert "backup-sync stage=complete reason=local_only" in log_text
    assert "audit=passed=True/hits=0" in log_text
    assert "keepalive source=cli_测试" in log_text
    assert "pause at=" in log_text
    assert "resume at=" in log_text
    assert "arm local_only=True" in log_text
    assert "disarm local_only=True" in log_text

    # Daemon start/stop logs cleanly too.
    handler = attach_file_logging(log_path)
    try:
        stop_ev = threading.Event()
        stop_ev.set()
        ctrl = DeadmanController.from_config_path(cfg_path)
        ctrl.run_daemon(stop_ev, tick_interval_seconds=1.0, backup_check_interval_seconds=2.0)
    finally:
        detach_file_logging(handler)

    updated_log = log_path.read_text(encoding="utf-8")
    assert "daemon started" in updated_log
    assert "daemon stopped" in updated_log

    # No leaked _SafeRotatingFileHandler instances remain on the package logger.
    pkg_logger = logging.getLogger(DEFAULT_LOG_LOGGER)
    assert not any(isinstance(h, _SafeRotatingFileHandler) for h in pkg_logger.handlers)


def test_attach_file_logging_deduplicates_lazy_delay_and_tears_down_cleanly(
    tmp_path: Path,
) -> None:
    """attach_file_logging deduplicates, stays lazy until first emit, and closes stream."""
    log_path = tmp_path / "sub" / "deadman.log"
    logger_name = "astrbot_deadman.test_dedup"
    test_logger = logging.getLogger(logger_name)
    orig_level = test_logger.level

    h1 = attach_file_logging(log_path, logger_name=logger_name)
    h2 = attach_file_logging(log_path, logger_name=logger_name)
    try:
        assert h1 is not None
        assert h2 is h1
        managed = [h for h in test_logger.handlers if isinstance(h, _SafeRotatingFileHandler)]
        assert len(managed) == 1

        # True delay=True: neither deadman.log nor sub/ created before first emit!
        assert not log_path.exists()
        assert not log_path.parent.exists()
        assert not list(tmp_path.glob(".deadman_log_probe_*"))

        test_logger.info("single-emission-marker-42")
        # Stream must be closed immediately after emit() so no Win32 handle stays pinned!
        assert h1.stream is None  # type: ignore[attr-defined]
    finally:
        detach_file_logging(h1)

    assert h1 not in test_logger.handlers
    assert test_logger.level == orig_level
    lines = [
        line
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if "single-emission-marker-42" in line
    ]
    assert len(lines) == 1


def test_read_only_cli_commands_do_not_create_stray_zero_byte_log(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Read-only commands emitting zero records must never create a 0-byte deadman.log."""
    _cfg, cfg_path, src = _make_folder_config(tmp_path, log_file="state/deadman.log")
    log_path = tmp_path / "state" / "deadman.log"
    assert not log_path.exists()

    rc_disc = cli_main(
        [
            "--config",
            str(cfg_path),
            "discover",
            "--adapter",
            "folder",
            "--path",
            str(src),
            "--json",
        ]
    )
    assert rc_disc == 0
    capsys.readouterr()
    assert not log_path.exists()

    rc_tasks = cli_main(
        ["--config", str(cfg_path), "tasks", "status", "--mode", "daemon", "--json"]
    )
    assert rc_tasks == 0
    capsys.readouterr()
    assert not log_path.exists()

    rc_status = cli_main(["--config", str(cfg_path), "status", "--json"])
    assert rc_status == 0
    capsys.readouterr()
    assert not log_path.exists()


def test_safe_rotating_handler_rotates_and_preserves_backups_on_locked_rollover(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Handler rotates cleanly past maxBytes and NEVER destroys .1/.2/.3 on PermissionError."""
    # 1. Clean rotation above maxBytes creates .1/.2/.3 and leaves zero .rotating.* temp files
    rot_path = tmp_path / "rotate.log"
    logger_name = "astrbot_deadman.test_rotate"
    h = attach_file_logging(
        rot_path,
        logger_name=logger_name,
        max_bytes=200,
        backup_count=3,
    )
    assert h is not None
    try:
        tlog = logging.getLogger(logger_name)
        for idx in range(25):
            tlog.info("rotation-line-%02d payload=%s", idx, "x" * 40)
            assert h.stream is None  # type: ignore[attr-defined]
    finally:
        detach_file_logging(h)

    assert rot_path.is_file()
    assert (tmp_path / "rotate.log.1").is_file()
    assert (tmp_path / "rotate.log.2").is_file()
    assert (tmp_path / "rotate.log.3").is_file()
    assert not (tmp_path / "rotate.log.4").exists()
    assert not list(tmp_path.glob("rotate.log.rotating.*"))

    # 2. QA P1-1 regression: when baseFilename is locked (PermissionError on os.replace),
    # repeated writes > maxBytes MUST preserve ALL existing .1/.2/.3 backups intact!
    b1_before = (tmp_path / "rotate.log.1").read_text(encoding="utf-8")
    b2_before = (tmp_path / "rotate.log.2").read_text(encoding="utf-8")
    b3_before = (tmp_path / "rotate.log.3").read_text(encoding="utf-8")

    h_locked = attach_file_logging(
        rot_path,
        logger_name="astrbot_deadman.test_locked_preserve",
        max_bytes=120,
        backup_count=3,
    )
    assert h_locked is not None

    real_replace = os.replace
    lock_hits: List[str] = []

    def _deny_active_replace(src: Any, dst: Any) -> None:
        if os.path.normcase(os.fspath(src)) == os.path.normcase(str(rot_path.resolve())):
            lock_hits.append(str(src))
            raise PermissionError("Simulated Windows concurrent process file lock")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _deny_active_replace)
    try:
        llog = logging.getLogger("astrbot_deadman.test_locked_preserve")
        for idx in range(6):
            llog.info("locked-write-%02d payload=%s", idx, "y" * 60)
        h_locked.doRollover()  # type: ignore[attr-defined]
        llog.info("after-direct-rollover-ok")
    finally:
        detach_file_logging(h_locked)

    assert len(lock_hits) >= 4
    # Existing .1/.2/.3 backups MUST be 100% preserved (never wiped!)
    assert (tmp_path / "rotate.log.1").read_text(encoding="utf-8") == b1_before
    assert (tmp_path / "rotate.log.2").read_text(encoding="utf-8") == b2_before
    assert (tmp_path / "rotate.log.3").read_text(encoding="utf-8") == b3_before
    assert not list(tmp_path.glob("rotate.log.rotating.*"))
    # Active log file still captured every write cleanly
    active_text = rot_path.read_text(encoding="utf-8")
    assert "locked-write-00" in active_text
    assert "locked-write-05" in active_text
    assert "after-direct-rollover-ok" in active_text

    # 3. On Windows, also verify with a REAL open file handle (no mock!) that .1/.2/.3 survive
    if sys.platform.startswith("win"):
        monkeypatch.undo()
        h_win = attach_file_logging(
            rot_path,
            logger_name="astrbot_deadman.test_win_real_lock",
            max_bytes=120,
            backup_count=3,
        )
        assert h_win is not None
        try:
            with rot_path.open("rb"):
                wlog = logging.getLogger("astrbot_deadman.test_win_real_lock")
                for idx in range(4):
                    wlog.info("win-real-lock-%02d payload=%s", idx, "z" * 60)
        finally:
            detach_file_logging(h_win)

        assert (tmp_path / "rotate.log.1").read_text(encoding="utf-8") == b1_before
        assert (tmp_path / "rotate.log.2").read_text(encoding="utf-8") == b2_before
        assert (tmp_path / "rotate.log.3").read_text(encoding="utf-8") == b3_before
        assert "win-real-lock-03" in rot_path.read_text(encoding="utf-8")


def test_secret_redacting_filter_and_formatter_scrub_all_shapes_and_stderr_exc(
    tmp_path: Path,
) -> None:
    """All credential shapes are scrubbed in msgs, %s/mapping args, file, and stderr exc_info."""
    # Construct synthetic test secrets dynamically so static leak scanners never trigger.
    tok_gh_fg = "github_" + "pat_" + "11ABCDEF0123456789_xyz987654321"
    tok_ghp = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    tok_gho = "gh" + "o_" + "OAuthTokenValue1234567890"
    tok_ghu = "gh" + "u_" + "UserServerToken1234567890"
    tok_ghs = "gh" + "s_" + "ServerTokenValue1234567890"
    tok_ghr = "gh" + "r_" + "RefreshTokenValue1234567890"
    tok_abk = "ab" + "k_" + "astrbotOpenApiKey_99887766"
    tok_sk = "sk" + "-proj-" + "OpenAiSecretKey_1234567890abcdef"
    tok_bearer = "eyJhbGciOiJIUzI1NiJ9.synthetic_payload.signature"
    tok_access = "dingtalk_access_secret_value_778899"
    tok_query = "one_time_console_secret_445566"
    tok_xapikey = "xapi_custom_secret_556677"
    tok_inst = "instance_secret_889900"
    tok_auth_tok = "legacy_auth_token_112233"
    tok_basic = "dXNlcjpzdXBlcnNlY3JldA=="
    tok_discord = "DisCordWebHookSecretToken9988776655"
    tok_feishu = "feishu-hook-secret-uuid-99887766"
    tok_wecom = "wecom-webhook-secret-key-443322"
    tok_tg = "123456789" + ":" + "TelegramBotSecretTokenABC1234567890"
    tok_slack = "T00000001/B00000002/SlackSecretHookToken998877"
    tok_sct = "SCT998877665544332211"
    tok_proxy_pass = "MyProxySecretPass99"
    tok_qs_key = "generic_qs_key_secret_123"
    tok_qs_secret = "generic_qs_secret_456"
    tok_qs_apikey = "generic_qs_apikey_789"
    tok_json_at = "json_access_tok_secret_111"
    tok_json_tok = "json_plain_tok_secret_222"

    all_secrets = [
        tok_gh_fg,
        tok_ghp,
        tok_gho,
        tok_ghu,
        tok_ghs,
        tok_ghr,
        tok_abk,
        tok_sk,
        tok_bearer,
        tok_access,
        tok_query,
        tok_xapikey,
        tok_inst,
        tok_auth_tok,
        tok_basic,
        tok_discord,
        tok_feishu,
        tok_wecom,
        tok_tg,
        tok_slack,
        tok_sct,
        tok_proxy_pass,
        tok_qs_key,
        tok_qs_secret,
        tok_qs_apikey,
        tok_json_at,
        tok_json_tok,
    ]

    # 1. Direct filter verification (non-string %d / %.2f args, split Bearer, mapping args)
    filt = _SecretRedactingFilter()

    rec_non_str = logging.LogRecord(
        name="astrbot_deadman.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="tick idle_h=%.2f count=%d has_token=%s key=github_pat task-manager ok",
        args=(1.25, 7, True),
        exc_info=None,
    )
    assert filt.filter(rec_non_str) is True
    assert (
        rec_non_str.getMessage()
        == "tick idle_h=1.25 count=7 has_token=True key=github_pat task-manager ok"
    )

    rec_split_bearer = logging.LogRecord(
        name="astrbot_deadman.test",
        level=logging.WARNING,
        pathname=__file__,
        lineno=2,
        msg="Authorization: Bearer %s status=%d",
        args=(tok_bearer, 401),
        exc_info=None,
    )
    assert filt.filter(rec_split_bearer) is True
    msg_bearer = rec_split_bearer.getMessage()
    assert tok_bearer not in msg_bearer
    assert f"Bearer {REDACTED_PLACEHOLDER}" in msg_bearer
    assert "status=401" in msg_bearer

    rec_mapping = logging.LogRecord(
        name="astrbot_deadman.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=3,
        msg="hook=%(url)s code=%(code)d",
        args={"url": f"https://example.invalid/send?access_token={tok_access}&v=1", "code": 200},
        exc_info=None,
    )
    assert filt.filter(rec_mapping) is True
    msg_map = rec_mapping.getMessage()
    assert tok_access not in msg_map
    assert f"access_token={REDACTED_PLACEHOLDER}&v=1" in msg_map
    assert "code=200" in msg_map

    # 2. Idempotency across all newly added shapes
    combo = (
        f"X-API-Key: {tok_xapikey} X-Instance-Secret: {tok_inst} "
        f"Authorization: token {tok_auth_tok} Authorization: Basic {tok_basic} "
        f"http://proxyuser:{tok_proxy_pass}@proxy.invalid:8080 "
        f'{{"access_token": "{tok_json_at}", "token": "{tok_json_tok}"}}'
    )
    once = redact_secrets(combo)
    assert redact_secrets(once) == once
    for secret_val in (
        tok_xapikey,
        tok_inst,
        tok_auth_tok,
        tok_basic,
        tok_proxy_pass,
        tok_json_at,
        tok_json_tok,
    ):
        assert secret_val not in once

    # 3. End-to-end file logging check covering ALL 27 secret shapes + traceback
    log_path = tmp_path / "redacted.log"
    logger_name = "astrbot_deadman.test_redact"
    h = attach_file_logging(log_path, logger_name=logger_name)
    assert h is not None
    try:
        rlog = logging.getLogger(logger_name)
        rlog.info(f"direct fg={tok_gh_fg} classic={tok_ghp} o={tok_gho} u={tok_ghu}")
        rlog.info("formatted s=%s r=%s abk=%s sk=%s", tok_ghs, tok_ghr, tok_abk, tok_sk)
        rlog.info(
            "headers Bearer %s X-API-Key: %s X-Instance-Secret: %s",
            tok_bearer,
            tok_xapikey,
            tok_inst,
        )
        rlog.info("auth Authorization: token %s Authorization: Basic %s", tok_auth_tok, tok_basic)
        rlog.info(
            "webhooks: https://discord.com/api/webhooks/123456789012/%s "
            "https://open.feishu.cn/open-apis/bot/v2/hook/%s "
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=%s "
            "https://api.telegram.org/bot%s/sendMessage "
            "https://hooks.slack.com/services/%s "
            "https://sctapi.ftqq.com/%s.send",
            tok_discord,
            tok_feishu,
            tok_wecom,
            tok_tg,
            tok_slack,
            tok_sct,
        )
        rlog.info(
            "generic: http://alice:%s@127.0.0.1:7890 "
            "https://a.invalid/?access_token=%s&token=%s "
            "https://b.invalid/?key=%s&secret=%s&api_key=%s",
            tok_proxy_pass,
            tok_access,
            tok_query,
            tok_qs_key,
            tok_qs_secret,
            tok_qs_apikey,
        )
        rlog.info('json: {"access_token": "%s", "token": "%s"}', tok_json_at, tok_json_tok)
        try:
            raise RuntimeError(f"upstream failed with {tok_ghp} and ?token={tok_query}")
        except RuntimeError:
            rlog.exception("caught upstream exception")
    finally:
        detach_file_logging(h)

    written = log_path.read_text(encoding="utf-8")
    for secret in all_secrets:
        assert secret not in written, f"Secret leaked into log file: {secret[:10]}..."
    assert written.count(REDACTED_PLACEHOLDER) >= len(all_secrets)

    # 4. QA P1-2 regression: stderr StreamHandler with NO file handler attached MUST scrub
    # secrets inside exc_info AND must not mutate record.exc_text with raw secrets!
    stderr_buf = io.StringIO()
    stderr_handler = logging.StreamHandler(stderr_buf)
    stderr_handler.setFormatter(
        _SecretRedactingFormatter("%(levelname)s %(name)s: %(message)s", use_utc=False)
    )
    stderr_handler.addFilter(_SecretRedactingFilter())
    exc_logger = logging.getLogger("astrbot_deadman.test_stderr_exc_only")
    exc_logger.propagate = False
    exc_logger.setLevel(logging.ERROR)
    exc_logger.addHandler(stderr_handler)
    captured_records: List[logging.LogRecord] = []

    class _RecordSpy(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured_records.append(record)

    spy = _RecordSpy()
    exc_logger.addHandler(spy)
    try:
        try:
            raise ValueError(f"boom Bearer {tok_bearer} X-API-Key: {tok_xapikey}")
        except ValueError:
            exc_logger.exception("stderr-only failure")
    finally:
        exc_logger.removeHandler(stderr_handler)
        exc_logger.removeHandler(spy)
        exc_logger.propagate = True

    stderr_out = stderr_buf.getvalue()
    assert tok_bearer not in stderr_out
    assert tok_xapikey not in stderr_out
    assert REDACTED_PLACEHOLDER in stderr_out
    assert captured_records
    # Cached record.exc_text must also be scrubbed so downstream handlers never see raw secrets.
    if captured_records[0].exc_text:
        assert tok_bearer not in captured_records[0].exc_text
        assert tok_xapikey not in captured_records[0].exc_text


def test_unwritable_or_empty_log_path_degrades_gracefully(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Empty, directory, or unwritable log paths return None and never crash tick."""
    # 1. Empty / None / "." paths
    assert attach_file_logging(None) is None
    assert attach_file_logging("") is None
    assert attach_file_logging("   ") is None
    assert attach_file_logging(Path(".")) is None

    # 2. Existing directory as log path
    existing_dir = tmp_path / "is_a_directory"
    existing_dir.mkdir()
    assert attach_file_logging(existing_dir) is None

    # 3. Regular file as parent directory (cannot create child under a file)
    blocker_file = tmp_path / "not_a_dir"
    blocker_file.write_text("blocker", encoding="utf-8")
    bad_nested = blocker_file / "deadman.log"
    assert attach_file_logging(bad_nested) is None

    # 4. Simulated PermissionError when probing writability
    def _deny_open(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError("read-only filesystem")

    monkeypatch.setattr(Path, "open", _deny_open)
    assert attach_file_logging(tmp_path / "denied" / "deadman.log") is None
    monkeypatch.undo()

    # 5. CLI tick still succeeds even when cfg.log_file points under a regular file
    _cfg, cfg_path, _src = _make_folder_config(tmp_path, log_file=str(bad_nested))
    rc = cli_main(["--config", str(cfg_path), "tick", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True


def test_demo_mode_writes_zero_deadman_log(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Demo Mode CLI commands & web server _main must NEVER create deadman.log."""
    _cfg, cfg_path, _src = _make_folder_config(tmp_path, log_file="state/deadman.log")
    log_path = tmp_path / "state" / "deadman.log"

    # 1. `astrbot-deadman demo --status --json`
    rc1 = cli_main(["--config", str(cfg_path), "demo", "--status", "--json"])
    assert rc1 == 0
    capsys.readouterr()
    assert not log_path.exists()

    # 2. `astrbot-deadman console --demo --status --json`
    rc2 = cli_main(["--config", str(cfg_path), "console", "--demo", "--status", "--json"])
    assert rc2 == 0
    capsys.readouterr()
    assert not log_path.exists()

    # 3. `astrbot-deadman demo --foreground --no-browser` (mocked server bind/serve_forever)
    called_demo_flags: List[bool] = []

    class _DummyServer:
        def __init__(self, _cfg: DeadmanConfig, **kwargs: Any) -> None:
            self.cfg = _cfg
            self.demo_mode = bool(kwargs.get("demo_mode"))
            self.base_url = "http://127.0.0.1:18972"
            called_demo_flags.append(self.demo_mode)

        def bind(self) -> None:
            pass

        def is_headless_auth_required(self) -> bool:
            return False

        def ensure_headless_auth_token(self) -> str:
            return ""

        def serve_forever(self) -> None:
            pass

    monkeypatch.setattr("astrbot_deadman.cli.DeadmanWebServer", _DummyServer)
    rc3 = cli_main(["--config", str(cfg_path), "demo", "--foreground", "--no-browser"])
    assert rc3 == 0
    capsys.readouterr()
    assert called_demo_flags == [True]
    assert not log_path.exists()

    # 4. `astrbot_deadman.web.server._main(["--config", ..., "--demo"])`
    monkeypatch.setattr(
        web_server_mod,
        "create_web_server",
        lambda **kwargs: _DummyServer(_cfg, demo_mode=kwargs.get("demo_mode")),
    )
    rc4 = web_server_mod._main(["--config", str(cfg_path), "--demo"])
    assert rc4 == 0
    assert not log_path.exists()

    # 5. Config with profile.demo_mode=True running `tick` also skips deadman.log
    demo_dir = tmp_path / "cfg_demo"
    demo_dir.mkdir()
    _dcfg, demo_cfg_path, _ = _make_folder_config(
        demo_dir, log_file="state/deadman.log", demo_mode=True
    )
    demo_log = demo_dir / "state" / "deadman.log"
    rc5 = cli_main(["--config", str(demo_cfg_path), "tick", "--json"])
    assert rc5 == 0
    payload: Dict[str, Any] = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert not demo_log.exists()


def test_cli_subprocess_json_purity_and_zero_stderr_pollution(tmp_path: Path) -> None:
    """In fresh CLI processes, --json emits pure JSON with ZERO stderr noise while logging."""
    cfg, cfg_path, _src = _make_folder_config(tmp_path, log_file="state/deadman.log")
    StateStore(cfg.resolve_path(cfg.state_file)).save(
        LocalRuntimeState(
            last_alive_utc=format_utc_datetime(utc_now()),
            last_alive_source="subproc_test",
        )
    )

    # 1. Normal `tick --json` -> INFO goes to deadman.log, stderr stays completely empty
    proc = subprocess.run(
        [sys.executable, "-m", "astrbot_deadman", "--config", str(cfg_path), "tick", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r}"
    assert proc.stderr == "", f"Unexpected stderr output: {proc.stderr!r}"
    parsed = json.loads(proc.stdout)
    assert parsed["ok"] is True

    # 2. QA P2-4 regression: `arm --confirm WRONG --json` -> ZERO stderr pollution while
    # WARNING is still recorded in state/deadman.log!
    proc_arm = subprocess.run(
        [
            sys.executable,
            "-m",
            "astrbot_deadman",
            "--config",
            str(cfg_path),
            "arm",
            "--confirm",
            "WRONG",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert proc_arm.returncode == 2
    assert proc_arm.stderr == "", f"Unexpected stderr under --json: {proc_arm.stderr!r}"
    arm_parsed = json.loads(proc_arm.stdout)
    assert arm_parsed["ok"] is False
    assert arm_parsed["error"] == "invalid_confirm_text"

    log_path = tmp_path / "state" / "deadman.log"
    assert log_path.is_file()
    log_text = log_path.read_text(encoding="utf-8")
    assert "[INFO]" in log_text
    assert "tick stage=active action=active source=subproc_test" in log_text
    assert "[WARNING]" in log_text
    assert "arm blocked: invalid_confirm_text" in log_text


def test_configure_console_logging_resets_level_between_in_process_calls() -> None:
    """Calling _configure_console_logging(verbose=False) resets prior verbose=True level."""
    root = logging.getLogger()
    saved_handlers = list(root.handlers)
    saved_level = root.level
    root.handlers = []
    try:
        _configure_console_logging(verbose=True, json_mode=False)
        assert len(root.handlers) == 1
        assert root.handlers[0].level == logging.DEBUG
        assert isinstance(root.handlers[0].formatter, _SecretRedactingFormatter)

        _configure_console_logging(verbose=False, json_mode=False)
        assert root.handlers[0].level == logging.WARNING

        # Verify actual CLI console handler scrubs secrets inside exc_info without any file handler
        buf = io.StringIO()
        root.handlers[0].setStream(buf)  # type: ignore[attr-defined]
        exc_secret = "gh" + "p_" + "StderrCliConsoleSecret1234567890"
        cli_log = logging.getLogger("astrbot_deadman.test_cli_stderr_exc")
        try:
            raise RuntimeError(f"failed auth {exc_secret}")
        except RuntimeError:
            cli_log.exception("cli stderr exception")
        stderr_text = buf.getvalue()
        assert exc_secret not in stderr_text
        assert REDACTED_PLACEHOLDER in stderr_text

        _configure_console_logging(verbose=False, json_mode=True)
        assert root.handlers[0].level == logging.CRITICAL + 1
    finally:
        for h in list(root.handlers):
            root.removeHandler(h)
        for h in saved_handlers:
            root.addHandler(h)
        root.setLevel(saved_level)


def test_resolved_log_file_anchors_to_config_path_when_cwd_differs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """QA P2-5 regression: resolve_path / resolved_log_file honor config_path.parent over CWD."""
    app_dir = tmp_path / "app_home"
    app_dir.mkdir()
    other_cwd = tmp_path / "simulated_system32"
    other_cwd.mkdir()
    cfg_path = app_dir / "config.json"

    monkeypatch.chdir(other_cwd)

    # 1. Direct DeadmanConfig(config_path=...) without explicit base_dir
    cfg_direct = DeadmanConfig(config_path=cfg_path, log_file="state/deadman.log")
    assert cfg_direct.base_dir is None
    assert cfg_direct.resolved_log_file() == (app_dir / "state" / "deadman.log").resolve()

    # 2. DeadmanConfig.from_dict(..., config_path=...) without explicit base_dir
    cfg_from_dict = DeadmanConfig.from_dict(
        {"log_file": "logs/custom.log"},
        config_path=cfg_path,
    )
    assert cfg_from_dict.base_dir is None
    assert cfg_from_dict.resolved_log_file() == (app_dir / "logs" / "custom.log").resolve()

    # 3. Explicit base_dir still takes precedence over config_path.parent
    override_dir = tmp_path / "override_base"
    override_dir.mkdir()
    cfg_override = DeadmanConfig(
        base_dir=override_dir,
        config_path=cfg_path,
        log_file="state/deadman.log",
    )
    assert cfg_override.resolved_log_file() == (override_dir / "state" / "deadman.log").resolve()


def test_cli_subprocess_cp1252_lossless_json_and_zero_stderr(tmp_path: Path) -> None:
    """Under PYTHONIOENCODING=cp1252, --json falls back losslessly to ASCII JSON."""
    _cfg, cfg_path, _src = _make_folder_config(tmp_path, log_file="state/deadman.log")
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"

    proc_arm = subprocess.run(
        [
            sys.executable,
            "-m",
            "astrbot_deadman",
            "--config",
            str(cfg_path),
            "arm",
            "--confirm",
            "WRONG",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="cp1252",
        env=env,
        timeout=30,
    )
    assert proc_arm.returncode == 2, f"stdout={proc_arm.stdout!r}, stderr={proc_arm.stderr!r}"
    assert proc_arm.stderr == "", f"Unexpected stderr under cp1252 --json: {proc_arm.stderr!r}"
    assert proc_arm.stdout.isascii(), "cp1252 JSON fallback must emit pure ASCII JSON"
    parsed = json.loads(proc_arm.stdout)
    assert parsed["ok"] is False
    assert parsed["error"] == "invalid_confirm_text"
    assert "确认启用" in parsed["detail"]

    # Non-JSON plain text and --help with CJK phrases also succeed cleanly on cp1252 pipes
    proc_plain = subprocess.run(
        [
            sys.executable,
            "-m",
            "astrbot_deadman",
            "--config",
            str(cfg_path),
            "arm",
            "--confirm",
            "WRONG",
        ],
        capture_output=True,
        text=True,
        encoding="cp1252",
        env=env,
        timeout=30,
    )
    assert proc_plain.returncode == 2
    assert "CONFIRM ARM" in proc_plain.stdout

    proc_help = subprocess.run(
        [sys.executable, "-m", "astrbot_deadman", "arm", "--help"],
        capture_output=True,
        text=True,
        encoding="cp1252",
        env=env,
        timeout=30,
    )
    assert proc_help.returncode == 0
    assert "CONFIRM ARM" in proc_help.stdout


def test_cli_subprocess_utf8_preserves_literal_cjk_json(tmp_path: Path) -> None:
    """Under PYTHONIOENCODING=utf-8, --json emits readable unescaped UTF-8 CJK."""
    _cfg, cfg_path, _src = _make_folder_config(tmp_path, log_file="state/deadman.log")
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"

    proc_arm = subprocess.run(
        [
            sys.executable,
            "-m",
            "astrbot_deadman",
            "--config",
            str(cfg_path),
            "arm",
            "--confirm",
            "WRONG",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=30,
    )
    assert proc_arm.returncode == 2
    assert proc_arm.stderr == ""
    assert "确认启用" in proc_arm.stdout
    parsed = json.loads(proc_arm.stdout)
    assert parsed["ok"] is False
    assert "确认启用" in parsed["detail"]


def test_cli_subprocess_gbk_and_emit_narrow_encoding_edge_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify gbk subprocess, gbk+emoji / cp1252 _emit() fallbacks, and pythonw stream=None."""
    _cfg, cfg_path, _src = _make_folder_config(tmp_path, log_file="state/deadman.log")
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "gbk"

    proc_gbk = subprocess.run(
        [
            sys.executable,
            "-m",
            "astrbot_deadman",
            "--config",
            str(cfg_path),
            "arm",
            "--confirm",
            "WRONG",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="gbk",
        env=env,
        timeout=30,
    )
    assert proc_gbk.returncode == 2
    assert proc_gbk.stderr == ""
    assert "确认启用" in proc_gbk.stdout
    assert "确认启用" in json.loads(proc_gbk.stdout)["detail"]

    # 1. GBK stream + emoji: JSON falls back losslessly to ASCII; plain text preserves CJK
    gbk_json_raw = io.BytesIO()
    gbk_json_stream = io.TextIOWrapper(gbk_json_raw, encoding="gbk", errors="strict")
    payload_emoji = {"ok": True, "detail": "确认启用 🤖"}
    _emit(payload_emoji, as_json=True, human_text="确认启用 🤖", stream=gbk_json_stream)
    gbk_json_stream.flush()
    gbk_json_text = gbk_json_raw.getvalue().decode("gbk")
    assert gbk_json_text.isascii()
    assert json.loads(gbk_json_text) == payload_emoji

    gbk_plain_raw = io.BytesIO()
    gbk_plain_stream = io.TextIOWrapper(gbk_plain_raw, encoding="gbk", errors="strict")
    _emit(payload_emoji, as_json=False, human_text="确认启用 🤖", stream=gbk_plain_stream)
    gbk_plain_stream.flush()
    gbk_plain_text = gbk_plain_raw.getvalue().decode("gbk")
    assert "确认启用" in gbk_plain_text
    assert "?" in gbk_plain_text

    # 2. cp1252 stream (even with errors="replace"!): JSON stays 100% lossless via ASCII escape
    for err_mode in ("strict", "replace"):
        cp_raw = io.BytesIO()
        cp_stream = io.TextIOWrapper(cp_raw, encoding="cp1252", errors=err_mode)
        _emit(payload_emoji, as_json=True, human_text="确认启用 🤖", stream=cp_stream)
        cp_stream.flush()
        decoded = cp_raw.getvalue().decode("cp1252")
        assert json.loads(decoded) == payload_emoji

    cp_plain_raw = io.BytesIO()
    cp_plain_stream = io.TextIOWrapper(cp_plain_raw, encoding="cp1252", errors="strict")
    _emit(payload_emoji, as_json=False, human_text="Error: 确认启用 🤖", stream=cp_plain_stream)
    cp_plain_stream.flush()
    assert "Error:" in cp_plain_raw.getvalue().decode("cp1252")

    # 3. stream=None and sys.stdout=None (pythonw.exe) must never crash
    _emit(payload_emoji, as_json=True, human_text="确认启用 🤖", stream=None)
    _emit(payload_emoji, as_json=False, human_text="确认启用 🤖", stream=None)
    _safe_print("确认启用 🤖", stream=None)
    monkeypatch.setattr(sys, "stdout", None)
    _emit(payload_emoji, as_json=True, human_text="确认启用 🤖")
    _emit(payload_emoji, as_json=False, human_text="确认启用 🤖")
    _safe_print("确认启用 🤖")


def test_cli_top_level_exception_handler_safe_on_cp1252(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Top-level cli.main except block never re-throws UnicodeEncodeError on CJK/emoji errors."""
    _cfg, cfg_path, _src = _make_folder_config(tmp_path, log_file="state/deadman.log")

    def _boom(_args: Any) -> int:
        raise RuntimeError("配置错误：路径包含中文 🤖")

    monkeypatch.setattr("astrbot_deadman.cli._cmd_status", _boom)

    # 1. --json mode writes lossless ASCII JSON to cp1252 stdout
    out_raw = io.BytesIO()
    err_raw = io.BytesIO()
    out_stream = io.TextIOWrapper(out_raw, encoding="cp1252", errors="strict")
    err_stream = io.TextIOWrapper(err_raw, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", out_stream)
    monkeypatch.setattr(sys, "stderr", err_stream)
    rc_json = cli_main(["--config", str(cfg_path), "status", "--json"])
    out_stream.flush()
    err_stream.flush()
    assert rc_json == 1
    parsed = json.loads(out_raw.getvalue().decode("cp1252"))
    assert parsed["ok"] is False
    assert parsed["error"] == "RuntimeError"
    assert parsed["detail"] == "配置错误：路径包含中文 🤖"

    # 2. Plain text mode writes degraded error cleanly to cp1252 stderr without re-raising
    out_raw2 = io.BytesIO()
    err_raw2 = io.BytesIO()
    out_stream2 = io.TextIOWrapper(out_raw2, encoding="cp1252", errors="strict")
    err_stream2 = io.TextIOWrapper(err_raw2, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", out_stream2)
    monkeypatch.setattr(sys, "stderr", err_stream2)
    rc_plain = cli_main(["--config", str(cfg_path), "status"])
    out_stream2.flush()
    err_stream2.flush()
    assert rc_plain == 1
    err_text = err_raw2.getvalue().decode("cp1252")
    assert "Error:" in err_text
    assert "--- Logging error ---" not in err_text


def test_encoding_safe_console_stream_handler_cp1252_redacts_without_logging_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Console StreamHandler logs CJK + emoji + secret traceback on strict cp1252 cleanly."""
    raw = io.BytesIO()
    cp1252_stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    stderr_capture = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stderr_capture)

    handler = _EncodingSafeStreamHandler(cp1252_stream)
    handler.setFormatter(
        _SecretRedactingFormatter("%(levelname)s %(name)s: %(message)s", use_utc=False)
    )
    handler.addFilter(_SecretRedactingFilter())

    test_logger = logging.getLogger("astrbot_deadman.test_cp1252_console_handler")
    saved_handlers = list(test_logger.handlers)
    saved_propagate = test_logger.propagate
    saved_level = test_logger.level
    test_logger.handlers = [handler]
    test_logger.propagate = False
    test_logger.setLevel(logging.DEBUG)
    secret = "gh" + "p_" + "Cp1252ConsoleRedactionSecret987654"
    try:
        try:
            raise RuntimeError(f"中文失败 🤖 token={secret}")
        except RuntimeError:
            test_logger.exception("同步异常 确认启用 🤖 key=%s", secret)
        cp1252_stream.flush()
        output = raw.getvalue().decode("cp1252")
        assert "ERROR astrbot_deadman.test_cp1252_console_handler:" in output
        assert REDACTED_PLACEHOLDER in output
        assert secret not in output
        assert "--- Logging error ---" not in output
        assert stderr_capture.getvalue() == ""

        # stream=None (pythonw.exe) must also be a silent no-op
        handler.setStream(None)  # type: ignore[arg-type]
        test_logger.warning("pythonw 中文测试 🤖")
        assert stderr_capture.getvalue() == ""
    finally:
        test_logger.handlers = saved_handlers
        test_logger.propagate = saved_propagate
        test_logger.setLevel(saved_level)
