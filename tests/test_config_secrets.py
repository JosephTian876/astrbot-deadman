"""Unit tests for config, secret_store, and state persistence layers."""

from __future__ import annotations

import codecs
import json
import logging
import os
import stat
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

import pytest

from astrbot_deadman.core.config import (
    ConfigValidationError,
    DeadmanConfig,
    WebhookTargetConfig,
    load_config,
    resolve_path,
    save_config,
)
from astrbot_deadman.core.models import LocalRuntimeState
from astrbot_deadman.core.secret_store import (
    ChainedSecretStore,
    DockerSecretStore,
    EncryptedFileSecretStore,
    EnvSecretStore,
    MacOSKeychainSecretStore,
    ReadOnlySecretStoreError,
    SecretStoreError,
    WindowsDpapiSecretStore,
    create_default_secret_store,
    scrub_secret,
)
from astrbot_deadman.core.state import StateStore

# ---------------------------------------------------------------------------
# Configuration tests
# ---------------------------------------------------------------------------


def test_config_defaults_and_roundtrip() -> None:
    cfg = DeadmanConfig()
    cfg.validate()

    assert cfg.profile.brand_name == "AstrBot Deadman"
    assert cfg.profile.bot_name == "My Companion"
    assert cfg.profile.language == "zh"
    assert cfg.profile.demo_mode is False
    assert cfg.armed is False
    assert cfg.paused is False
    assert cfg.paused_updated_at_utc is None
    assert cfg.timing.warning_hours == 48.0
    assert cfg.timing.trigger_hours == 72.0
    assert cfg.timing.popup_seconds == 300
    assert cfg.timing.snooze_hours == 24.0
    assert cfg.timing.cloud_grace_minutes == 15
    assert cfg.timing.heartbeat_min_interval_minutes == 120
    assert cfg.timing.backup_interval_days == 7
    assert cfg.timing.cloud_check_interval_hours == 3
    assert cfg.timing.cloud_watchdog_days == 45
    assert cfg.activity.os_idle_enabled is True
    assert cfg.activity.astrbot_chat_enabled is False
    assert cfg.github.branch == "main"
    assert cfg.github.proxy_mode == "system"
    assert cfg.github.timeout_seconds == 25
    assert cfg.archive.adapter == "astrbot"
    assert cfg.archive.encryption_enabled is False
    assert cfg.archive.astrbot.default_unknown_plugin_policy == "holdback"
    assert cfg.archive.folder.pii_mode == "scan_only"
    assert cfg.notifications.desktop.enabled is True
    assert cfg.notifications.cloud_prewarning_enabled is True
    assert cfg.web.bind_host == "127.0.0.1"
    assert cfg.web.port == 18972
    assert cfg.web.allowed_hosts == ["127.0.0.1", "localhost"]

    reloaded = DeadmanConfig.from_dict(cfg.to_dict())
    assert reloaded == cfg


def test_config_precedence_cli_over_env_over_file_over_defaults(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config.json"
    file_payload = {
        "armed": True,
        "profile": {"language": "en", "bot_name": "FileBot"},
        "timing": {"warning_hours": 36.0, "trigger_hours": 96.0, "popup_seconds": 180},
        "github": {"repo": "owner/from-file", "proxy_mode": "direct"},
        "web": {"port": 19001},
    }
    cfg_path.write_text(json.dumps(file_payload), encoding="utf-8")

    fake_env = {
        "ASTRBOT_DEADMAN_WARNING_HOURS": "24",
        "ASTRBOT_DEADMAN_TIMING__TRIGGER_HOURS": "84",
        "ASTRBOT_DEADMAN_GITHUB_REPO": "owner/from-env-flat",
        "ASTRBOT_DEADMAN_GITHUB__REPO": "owner/from-env-nested",
        "ASTRBOT_DEADMAN_WEB__PORT": "19002",
        "ASTRBOT_DEADMAN_WEB_ALLOWED_HOSTS": "127.0.0.1,localhost,console.internal",
        "ASTRBOT_DEADMAN_ARCHIVE__ASTRBOT__PLUGIN_POLICIES": '{"demo_plugin": "generic_scrub"}',
        # Reserved secret env vars should be ignored cleanly without warning.
        "ASTRBOT_DEADMAN_GITHUB_TOKEN": "demo-pat-value-not-real",
        "ASTRBOT_DEADMAN_MASTER_KEY": "demo-master-key",
    }

    cli_overrides = {
        "timing.warning_hours": 12.0,
        "web": {"port": 19003},
        "github.proxy_mode": None,  # unset CLI flag should NOT clobber file/env value
    }

    cfg = load_config(cfg_path, env=fake_env, cli_overrides=cli_overrides)

    # Defaults preserved where untouched
    assert cfg.timing.snooze_hours == 24.0
    # File overrides default
    assert cfg.armed is True
    assert cfg.profile.language == "en"
    assert cfg.profile.bot_name == "FileBot"
    assert cfg.timing.popup_seconds == 180
    assert cfg.github.proxy_mode == "direct"
    # Env overrides file (nested __ overrides flat alias)
    assert cfg.timing.trigger_hours == 84.0
    assert cfg.github.repo == "owner/from-env-nested"
    assert cfg.web.allowed_hosts == ["127.0.0.1", "localhost", "console.internal"]
    assert cfg.archive.astrbot.plugin_policies == {"demo_plugin": "generic_scrub"}
    # CLI overrides env & file
    assert cfg.timing.warning_hours == 12.0
    assert cfg.web.port == 19003


def test_config_unknown_keys_tolerated_with_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    cfg_path = tmp_path / "future_config.json"
    future_payload = {
        "future_root_feature": {"enabled": True},
        "profile": {"language": "zh", "future_theme_v9": "solarized"},
        "timing": {"warning_hours": 24, "trigger_hours": 48, "quantum_jitter": 7},
        "github": {"repo": "owner/vault", "future_enterprise_flag": True},
        "archive": {
            "adapter": "folder",
            "future_compression": "zstd",
            "folder": {"source_dir": "docs", "future_scan": True},
            "astrbot": {"unknown_subkey": 42},
        },
        "notifications": {
            "future_channel": {},
            "webhooks": [
                {"name": "alert", "provider": "ntfy", "url": "https://ntfy.example/topic", "x": 1}
            ],
        },
        "web": {"future_cors": "*"},
    }
    cfg_path.write_text(json.dumps(future_payload), encoding="utf-8")

    with caplog.at_level(logging.WARNING, logger="astrbot_deadman.core.config"):
        cfg = load_config(cfg_path, env={})

    assert cfg.timing.warning_hours == 24.0
    assert cfg.archive.adapter == "folder"
    assert len(cfg.notifications.webhooks) == 1
    assert cfg.notifications.webhooks[0].provider == "ntfy"

    warning_text = "\n".join(rec.message for rec in caplog.records)
    assert "future_root_feature" in warning_text
    assert "future_theme_v9" in warning_text
    assert "quantum_jitter" in warning_text
    assert "future_enterprise_flag" in warning_text
    assert "future_compression" in warning_text


@pytest.mark.parametrize(
    "mutator",
    [
        lambda c: setattr(c.timing, "warning_hours", 0.0),
        lambda c: setattr(c.timing, "warning_hours", -5.0),
        lambda c: setattr(c.timing, "warning_hours", 72.0),  # equal to trigger_hours
        lambda c: setattr(c.timing, "warning_hours", 80.0),  # greater than trigger_hours
        lambda c: setattr(c.timing, "popup_seconds", 29),
        lambda c: setattr(c.timing, "backup_interval_days", 0),
        lambda c: setattr(c.timing, "cloud_check_interval_hours", 2),
        lambda c: setattr(c.timing, "cloud_check_interval_hours", 24),
        lambda c: setattr(c.timing, "snooze_hours", 0.0),
        lambda c: setattr(c.timing, "cloud_grace_minutes", -1),
        lambda c: setattr(c.timing, "heartbeat_min_interval_minutes", 0),
        lambda c: setattr(c.timing, "cloud_watchdog_days", 0),
        lambda c: setattr(c.github, "proxy_mode", "socks_invalid"),
        lambda c: setattr(c.github, "timeout_seconds", 0),
        lambda c: setattr(c.profile, "language", "fr"),
        lambda c: setattr(c.archive, "adapter", "unknown"),
        lambda c: setattr(c.archive.folder, "pii_mode", "magic"),
        lambda c: setattr(c.archive.astrbot, "default_unknown_plugin_policy", "allow_all"),
        lambda c: c.archive.astrbot.plugin_policies.__setitem__("p1", "bad_policy"),
        lambda c: setattr(c.web, "port", 0),
        lambda c: setattr(c.web, "port", 70000),
        lambda c: c.notifications.webhooks.append(
            WebhookTargetConfig(name="bad", provider="carrier_pigeon")
        ),
    ],
)
def test_config_validation_rejects_invalid_bounds(mutator: Any) -> None:
    cfg = DeadmanConfig()
    mutator(cfg)
    with pytest.raises(ConfigValidationError):
        cfg.validate()


def test_config_validation_accepts_all_valid_intervals_and_proxy_modes() -> None:
    for interval in (1, 3, 6, 12):
        for proxy_mode in ("system", "custom", "direct"):
            cfg = DeadmanConfig()
            cfg.timing.cloud_check_interval_hours = interval
            cfg.github.proxy_mode = proxy_mode
            cfg.timing.popup_seconds = 30
            cfg.timing.backup_interval_days = 1
            cfg.validate()


def test_config_atomic_save_and_load_without_bom(tmp_path: Path) -> None:
    cfg_path = tmp_path / "nested" / "deadman.json"
    cfg = DeadmanConfig()
    cfg.profile.brand_name = "Continuity Guard 守护"
    cfg.profile.language = "en"
    cfg.armed = True
    cfg.timing.warning_hours = 12.0
    cfg.timing.trigger_hours = 36.0
    cfg.github.repo = "example-owner/continuity-vault"
    cfg.notifications.webhooks.append(
        WebhookTargetConfig(
            name="primary-ntfy",
            provider="ntfy",
            url="https://ntfy.example/deadman-test",
            events=["warning", "pat_expiry"],
        )
    )

    saved = save_config(cfg, cfg_path)
    assert saved == cfg_path
    raw_bytes = cfg_path.read_bytes()
    assert not raw_bytes.startswith(codecs.BOM_UTF8)
    # No leftover temporary files
    assert list(cfg_path.parent.glob("*.tmp")) == []

    loaded = load_config(cfg_path, env={})
    assert loaded == cfg
    assert loaded.base_dir == cfg_path.parent.resolve()
    assert loaded.resolve_path("state/local_state.json") == (
        cfg_path.parent / "state" / "local_state.json"
    ).resolve()


def test_resolve_path_relative_and_absolute(tmp_path: Path) -> None:
    abs_path = (tmp_path / "absolute" / "item.txt").resolve()
    assert resolve_path(abs_path, base_dir=tmp_path / "other") == abs_path
    expected = (tmp_path / "rel" / "sub.json").resolve()
    assert resolve_path("rel/sub.json", base_dir=tmp_path) == expected


def test_config_rejects_bad_types_and_conflicting_smtp_tls(tmp_path: Path) -> None:
    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ConfigValidationError):
        load_config(bad_json, env={})

    with pytest.raises(ConfigValidationError):
        DeadmanConfig.from_dict({"timing": {"popup_seconds": True}})

    with pytest.raises(ConfigValidationError):
        DeadmanConfig.from_dict({"timing": {"warning_hours": float("nan")}})

    cfg = DeadmanConfig()
    cfg.notifications.email.enabled = True
    cfg.notifications.email.use_ssl = True
    cfg.notifications.email.use_starttls = True
    with pytest.raises(ConfigValidationError):
        cfg.validate()


def test_load_config_missing_file_behavior(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.json"
    cfg = load_config(missing, env={}, missing_ok=True)
    assert cfg == DeadmanConfig()

    with pytest.raises(FileNotFoundError):
        load_config(missing, env={}, missing_ok=False)


# ---------------------------------------------------------------------------
# Secret store tests
# ---------------------------------------------------------------------------


def test_scrub_secret_masks_raw_overlapping_and_urlencoded_values() -> None:
    secret_long = "token-secret/with+chars=123456"
    secret_short = "token-secret"
    url_encoded = "token-secret%2Fwith%2Bchars%3D123456"
    msg = (
        f"Request failed: raw={secret_long} short={secret_short} "
        f"encoded=https://example.test/?k={url_encoded}"
    )

    scrubbed = scrub_secret(msg, secret_short, secret_long, "", None)
    assert secret_long not in scrubbed
    assert secret_short not in scrubbed
    assert url_encoded not in scrubbed
    assert scrubbed.count("[REDACTED]") == 3


def test_env_secret_store_read_and_readonly() -> None:
    env = {
        "ASTRBOT_DEADMAN_GITHUB_TOKEN": "demo-github-token-value\n",
        "ASTRBOT_DEADMAN_SECRET_CUSTOM_HOOK": "hook-secret-abc",
        "CUSTOM_MAPPED_VAR": "mapped-value-999",
    }
    store = EnvSecretStore(
        key_to_env={"special_key": "CUSTOM_MAPPED_VAR"},
        environ=env,
    )
    assert store.available() is True
    assert store.get("github_pat") == "demo-github-token-value"
    assert store.exists("github_pat") is True
    assert store.get("custom_hook") == "hook-secret-abc"
    assert store.get("special_key") == "mapped-value-999"
    assert store.get("missing_key") is None
    assert store.exists("missing_key") is False

    with pytest.raises(ReadOnlySecretStoreError):
        store.set("github_pat", "new-val")
    with pytest.raises(ReadOnlySecretStoreError):
        store.delete("github_pat")


def test_docker_secret_store_read_and_path_traversal_guard(tmp_path: Path) -> None:
    missing_dir = tmp_path / "no_secrets"
    assert DockerSecretStore(missing_dir).available() is False

    secrets_dir = tmp_path / "run_secrets"
    secrets_dir.mkdir()
    (secrets_dir / "github_pat").write_text("docker-pat-value\n", encoding="utf-8")

    store = DockerSecretStore(secrets_dir)
    assert store.available() is True
    assert store.get("github_pat") == "docker-pat-value"
    assert store.exists("github_pat") is True
    assert store.get("absent") is None

    with pytest.raises(ValueError):
        store.get("../outside")
    with pytest.raises(ReadOnlySecretStoreError):
        store.set("github_pat", "val")
    with pytest.raises(ReadOnlySecretStoreError):
        store.delete("github_pat")


@pytest.mark.parametrize("prefer_cryptography", [True, False])
def test_encrypted_file_secret_store_roundtrip_and_tamper_detection(
    tmp_path: Path,
    prefer_cryptography: bool,
) -> None:
    secrets_dir = tmp_path / "enc_secrets"
    store = EncryptedFileSecretStore(
        secrets_dir=secrets_dir,
        environ={"ASTRBOT_DEADMAN_MASTER_KEY": "unit-test-master-passphrase"},
        iterations=10_000,
        prefer_cryptography=prefer_cryptography,
    )
    assert store.available() is True
    secret_val = "sensitive-api-credential-value-7890"
    store.set("github_pat", secret_val)

    sec_file = secrets_dir / "github_pat.sec"
    assert sec_file.is_file()
    raw_disk = sec_file.read_text(encoding="utf-8")
    assert secret_val not in raw_disk
    envelope = json.loads(raw_disk)
    if prefer_cryptography:
        assert envelope["alg"] == "aes-256-gcm"
    else:
        assert envelope["alg"] == "pbkdf2-hmac-sha256-xor-fallback"

    if os.name != "nt":
        assert stat.S_IMODE(sec_file.stat().st_mode) == 0o600

    assert store.exists("github_pat") is True
    assert store.get("github_pat") == secret_val

    # Wrong master key must fail authentication
    wrong_key_store = EncryptedFileSecretStore(
        secrets_dir=secrets_dir,
        environ={"ASTRBOT_DEADMAN_MASTER_KEY": "different-wrong-key"},
        iterations=10_000,
        prefer_cryptography=prefer_cryptography,
    )
    with pytest.raises(SecretStoreError):
        wrong_key_store.get("github_pat")

    # Renaming a secret file to another key must fail AAD / MAC check
    swapped = secrets_dir / "other_key.sec"
    swapped.write_text(raw_disk, encoding="utf-8")
    with pytest.raises(SecretStoreError):
        store.get("other_key")

    # Tampering ciphertext must fail authentication
    tampered = dict(envelope)
    ct_chars = list(tampered["ciphertext"])
    ct_chars[0] = "A" if ct_chars[0] != "A" else "B"
    tampered["ciphertext"] = "".join(ct_chars)
    sec_file.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(SecretStoreError):
        store.get("github_pat")

    store.delete("github_pat")
    assert store.get("github_pat") is None
    assert store.exists("github_pat") is False


def test_encrypted_file_secret_store_local_keyfile_and_cross_mode_read(tmp_path: Path) -> None:
    secrets_dir = tmp_path / "local_key_secrets"
    fallback_writer = EncryptedFileSecretStore(
        secrets_dir=secrets_dir,
        environ={},
        iterations=10_000,
        prefer_cryptography=False,
    )
    fallback_writer.set("smtp_password", "mail-pass-unicode-测试")
    assert (secrets_dir / ".master.key").is_file()

    # A reader with cryptography enabled must still read fallback-encrypted envelopes seamlessly.
    aes_reader = EncryptedFileSecretStore(
        secrets_dir=secrets_dir,
        environ={},
        iterations=10_000,
        prefer_cryptography=True,
    )
    assert aes_reader.get("smtp_password") == "mail-pass-unicode-测试"


def test_windows_dpapi_non_windows_clean_unavailable(tmp_path: Path) -> None:
    store = WindowsDpapiSecretStore(tmp_path / "dpapi", platform_override="linux")
    assert store.available() is False
    assert store.get("github_pat") is None
    assert store.exists("github_pat") is False
    with pytest.raises(SecretStoreError):
        store.set("github_pat", "demo-value")


def test_secret_store_module_import_does_not_import_win32_apis() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; "
                "before = set(sys.modules); "
                "import astrbot_deadman.core.secret_store; "
                "added = set(sys.modules) - before; "
                "assert 'ctypes' not in added, added; "
                "assert 'ctypes.wintypes' not in added, added; "
                "assert 'winreg' not in added, added; "
                "assert 'win32crypt' not in added, added"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_encrypted_file_store_enforces_0600_on_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chmod_calls: List[tuple[Path, int]] = []

    def fake_chmod(path: Path, mode: int) -> None:
        chmod_calls.append((Path(path), mode))

    monkeypatch.setattr("astrbot_deadman.core.secret_store._POSIX_CHMOD_ENABLED", True)
    monkeypatch.setattr("astrbot_deadman.core.secret_store.os.chmod", fake_chmod)

    secrets_dir = tmp_path / "posix_secrets"
    store = EncryptedFileSecretStore(
        secrets_dir=secrets_dir,
        master_key="posix-test-key",
        iterations=10_000,
    )
    store.set("github_pat", "posix-secret-val")

    sec_modes = [mode for p, mode in chmod_calls if p.name == "github_pat.sec"]
    assert 0o600 in sec_modes
    dir_modes = [mode for p, mode in chmod_calls if p == secrets_dir]
    assert 0o700 in dir_modes


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI requires Windows")
def test_windows_dpapi_roundtrip_on_windows(tmp_path: Path) -> None:
    secrets_dir = tmp_path / "dpapi_real"
    store = WindowsDpapiSecretStore(secrets_dir=secrets_dir)
    assert store.available() is True

    secret_val = "win-dpapi-roundtrip-secret-测试-42"
    store.set("github_pat", secret_val)

    dpapi_file = secrets_dir / "github_pat.dpapi"
    assert dpapi_file.is_file()
    raw_disk = dpapi_file.read_text(encoding="utf-8")
    assert secret_val not in raw_disk

    assert store.exists("github_pat") is True
    assert store.get("github_pat") == secret_val

    store.delete("github_pat")
    assert not dpapi_file.exists()
    assert store.get("github_pat") is None
    assert store.exists("github_pat") is False

    # Entropy binding: different entropy cannot decrypt
    s1 = WindowsDpapiSecretStore(secrets_dir=secrets_dir, entropy=b"entropy-a")
    s2 = WindowsDpapiSecretStore(secrets_dir=secrets_dir, entropy=b"entropy-b")
    s1.set("bound_key", "bound-secret-val")
    assert s1.get("bound_key") == "bound-secret-val"
    with pytest.raises(SecretStoreError):
        s2.get("bound_key")
    s1.delete("bound_key")


def test_macos_keychain_store_with_mock_runner() -> None:
    non_mac = MacOSKeychainSecretStore(platform_override="linux")
    assert non_mac.available() is False
    assert non_mac.get("github_pat") is None

    vault: Dict[str, str] = {}

    def fake_runner(
        args: List[str], **kwargs: Any
    ) -> subprocess.CompletedProcess[str]:
        import shlex

        cmd = args[1]
        if cmd == "-i":
            # Secret MUST be fed via stdin, NEVER via process argv.
            stdin_line = str(kwargs.get("input", "")).strip()
            parts = shlex.split(stdin_line)
            assert parts[0] == "add-generic-password"
            account = parts[parts.index("-a") + 1]
            if "-w" in parts:
                val = parts[parts.index("-w") + 1]
            else:
                val = bytes.fromhex(parts[parts.index("-X") + 1]).decode("utf-8")
            vault[account] = val
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        account = args[args.index("-a") + 1]
        if cmd == "find-generic-password":
            if account in vault:
                return subprocess.CompletedProcess(args, 0, stdout=vault[account] + "\n", stderr="")
            return subprocess.CompletedProcess(args, 44, stdout="", stderr="could not be found")
        if cmd == "delete-generic-password":
            vault.pop(account, None)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="unknown")

    mac_store = MacOSKeychainSecretStore(
        service="astrbot-deadman-test",
        platform_override="darwin",
        runner=fake_runner,
    )
    assert mac_store.available() is True
    assert mac_store.get("github_pat") is None

    mac_store.set("github_pat", "mac-keychain-secret-123")
    assert mac_store.exists("github_pat") is True
    assert mac_store.get("github_pat") == "mac-keychain-secret-123"

    mac_store.delete("github_pat")
    assert mac_store.get("github_pat") is None


def test_chained_secret_store_priority_and_source_of(tmp_path: Path) -> None:
    env_dict: Dict[str, str] = {}
    docker_dir = tmp_path / "docker_secrets"
    docker_dir.mkdir()
    enc_dir = tmp_path / "enc_secrets"

    env_store = EnvSecretStore(environ=env_dict)
    docker_store = DockerSecretStore(secrets_dir=docker_dir)
    enc_store = EncryptedFileSecretStore(
        secrets_dir=enc_dir,
        master_key="chain-test-master",
        iterations=10_000,
    )
    chain = ChainedSecretStore([env_store, docker_store, enc_store])

    assert chain.source_of("github_pat") == "none"
    assert chain.get("github_pat") is None
    assert chain.writable_store is enc_store

    # Write lands in highest available writable store (enc_store)
    chain.set("github_pat", "from-encrypted-file")
    assert chain.get("github_pat") == "from-encrypted-file"
    assert chain.source_of("github_pat") == "encrypted_file"

    # Docker secret shadows encrypted file
    (docker_dir / "github_pat").write_text("from-docker-secret\n", encoding="utf-8")
    assert chain.get("github_pat") == "from-docker-secret"
    assert chain.source_of("github_pat") == "docker_secret"

    # Env shadows Docker secret
    env_dict["ASTRBOT_DEADMAN_GITHUB_TOKEN"] = "from-env-var"
    assert chain.get("github_pat") == "from-env-var"
    assert chain.source_of("github_pat") == "env"

    # Deleting clears writable store without crashing on read-only stores
    chain.delete("github_pat")
    assert enc_store.get("github_pat") is None


def test_create_default_secret_store_factory(tmp_path: Path) -> None:
    store = create_default_secret_store(
        secrets_dir=tmp_path / "secrets",
        docker_secrets_dir=tmp_path / "missing_docker",
        environ={},
        master_key="factory-master-key",
    )
    assert store.available() is True
    store.set("console_auth_token", "factory-token-xyz")
    assert store.get("console_auth_token") == "factory-token-xyz"
    expected_source = "windows_dpapi" if sys.platform == "win32" else (
        "macos_keychain" if sys.platform == "darwin" else "encrypted_file"
    )
    assert store.source_of("console_auth_token") == expected_source
    store.delete("console_auth_token")
    assert store.get("console_auth_token") is None


# ---------------------------------------------------------------------------
# StateStore tests
# ---------------------------------------------------------------------------


def test_state_store_recovery_from_missing_empty_and_corrupt(tmp_path: Path) -> None:
    state_path = tmp_path / "state" / "local_state.json"
    store = StateStore(state_path)

    # Missing file -> fresh defaults
    assert store.exists() is False
    assert store.load() == LocalRuntimeState()

    # Empty file -> fresh defaults
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text("   \n", encoding="utf-8")
    assert store.load() == LocalRuntimeState()

    # Corrupt JSON -> backs up corrupt file and recovers cleanly
    state_path.write_text("{truncated json", encoding="utf-8")
    strict_store = StateStore(state_path, recover_corrupt=False)
    with pytest.raises(json.JSONDecodeError):
        strict_store.load()

    recovered = store.load()
    assert recovered == LocalRuntimeState()
    backups = list(state_path.parent.glob("local_state.json.corrupt.*.bak"))
    assert len(backups) == 1

    # Save writes pure UTF-8 without BOM
    st = LocalRuntimeState(
        last_alive_utc="2026-06-01T12:00:00Z",
        last_alive_source="os_idle",
        last_backup_audit_passed=True,
    )
    store.save(st)
    raw_bytes = state_path.read_bytes()
    assert not raw_bytes.startswith(codecs.BOM_UTF8)
    assert store.load() == st
    assert list(state_path.parent.glob("*.tmp")) == []

    # Reset restores default state
    reset_st = store.reset()
    assert reset_st == LocalRuntimeState()
    assert store.load() == LocalRuntimeState()


def test_state_store_atomic_thread_concurrency(tmp_path: Path) -> None:
    state_path = tmp_path / "state" / "concurrent_state.json"
    store = StateStore(state_path)
    store.save(LocalRuntimeState(last_popup_exit_code=0))

    worker_count = 8
    increments_per_worker = 25
    barrier = threading.Barrier(worker_count)

    def worker(worker_id: int) -> None:
        barrier.wait()
        for step in range(increments_per_worker):

            def bump(st: LocalRuntimeState, s: int = step) -> LocalRuntimeState:
                st.last_popup_exit_code = (st.last_popup_exit_code or 0) + 1
                st.last_alive_source = f"worker-{worker_id}-{s}"
                return st

            store.update(bump)
            # Interleave concurrent readers to verify no torn reads occur
            snap = store.load()
            assert snap.last_popup_exit_code is not None
            assert snap.last_popup_exit_code >= 1

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures = [pool.submit(worker, idx) for idx in range(worker_count)]
        for fut in futures:
            fut.result()

    final_state = store.load()
    assert final_state.last_popup_exit_code == worker_count * increments_per_worker
    assert list(state_path.parent.glob("*.tmp")) == []
