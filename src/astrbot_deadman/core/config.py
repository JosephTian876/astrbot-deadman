"""Typed configuration schema, precedence loader, validation, and atomic persistence.

Configuration precedence (highest to lowest):
  CLI overrides > Environment variables (ASTRBOT_DEADMAN_*) > JSON config file > Safe defaults

Unknown keys in JSON config files are tolerated with a warning for smooth forward
and backward compatibility across versions.
"""

from __future__ import annotations

import copy
import json
import logging
import math
import os
import tempfile
import time
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from astrbot_deadman.core.models import (
    PLUGIN_POLICIES,
    PRIVATE_CHAT_POLICIES,
    PluginPolicy,
    PrivateChatPolicy,
)
from astrbot_deadman.core.runtime import is_frozen, runtime_base_dir

logger = logging.getLogger(__name__)

LANGUAGES: Tuple[str, ...] = ("zh", "en")
CLOUD_CHECK_INTERVALS: Tuple[int, ...] = (1, 3, 6, 12)
PROXY_MODES: Tuple[str, ...] = ("system", "custom", "direct")
ADAPTER_TYPES: Tuple[str, ...] = ("astrbot", "folder")
PII_MODES: Tuple[str, ...] = ("scan_only", "scrub_and_audit")
IM_TARGET_ENGINES: Tuple[str, ...] = ("astrbot_openapi", "onebot_v11")
IM_TARGET_TYPES: Tuple[str, ...] = ("group", "private")
WEBHOOK_PROVIDERS: Tuple[str, ...] = (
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
)

ENV_PREFIX = "ASTRBOT_DEADMAN_"

# Flat convenience env var aliases mapping to dotted config paths.
FLAT_ENV_ALIASES: Mapping[str, str] = {
    "ASTRBOT_DEADMAN_ARMED": "armed",
    "ASTRBOT_DEADMAN_PAUSED": "paused",
    "ASTRBOT_DEADMAN_PAUSED_UPDATED_AT_UTC": "paused_updated_at_utc",
    "ASTRBOT_DEADMAN_BRAND_NAME": "profile.brand_name",
    "ASTRBOT_DEADMAN_BOT_NAME": "profile.bot_name",
    "ASTRBOT_DEADMAN_LANGUAGE": "profile.language",
    "ASTRBOT_DEADMAN_DEMO_MODE": "profile.demo_mode",
    "ASTRBOT_DEADMAN_WARNING_HOURS": "timing.warning_hours",
    "ASTRBOT_DEADMAN_TRIGGER_HOURS": "timing.trigger_hours",
    "ASTRBOT_DEADMAN_POPUP_SECONDS": "timing.popup_seconds",
    "ASTRBOT_DEADMAN_SNOOZE_HOURS": "timing.snooze_hours",
    "ASTRBOT_DEADMAN_CLOUD_GRACE_MINUTES": "timing.cloud_grace_minutes",
    "ASTRBOT_DEADMAN_HEARTBEAT_MIN_INTERVAL_MINUTES": "timing.heartbeat_min_interval_minutes",
    "ASTRBOT_DEADMAN_BACKUP_INTERVAL_DAYS": "timing.backup_interval_days",
    "ASTRBOT_DEADMAN_CLOUD_CHECK_INTERVAL_HOURS": "timing.cloud_check_interval_hours",
    "ASTRBOT_DEADMAN_CLOUD_WATCHDOG_DAYS": "timing.cloud_watchdog_days",
    "ASTRBOT_DEADMAN_OS_IDLE_ENABLED": "activity.os_idle_enabled",
    "ASTRBOT_DEADMAN_ASTRBOT_CHAT_ENABLED": "activity.astrbot_chat_enabled",
    "ASTRBOT_DEADMAN_ASTRBOT_OWNER_IDS": "activity.astrbot_owner_ids",
    "ASTRBOT_DEADMAN_WEBHOOK_KEEPALIVE_ENABLED": "activity.webhook_keepalive_enabled",
    "ASTRBOT_DEADMAN_GITHUB_REPO": "github.repo",
    "ASTRBOT_DEADMAN_GITHUB_BRANCH": "github.branch",
    "ASTRBOT_DEADMAN_GITHUB_API_BASE": "github.api_base",
    "ASTRBOT_DEADMAN_GITHUB_TIMEOUT_SECONDS": "github.timeout_seconds",
    "ASTRBOT_DEADMAN_GITHUB_PROXY_MODE": "github.proxy_mode",
    "ASTRBOT_DEADMAN_GITHUB_PROXY_URL": "github.proxy_url",
    "ASTRBOT_DEADMAN_GITHUB_ALLOW_GH_CLI_FALLBACK": "github.allow_gh_cli_fallback",
    "ASTRBOT_DEADMAN_ADAPTER": "archive.adapter",
    "ASTRBOT_DEADMAN_OUTPUT_DIR": "archive.output_dir",
    "ASTRBOT_DEADMAN_ARCHIVE_ENCRYPTION_ENABLED": "archive.encryption_enabled",
    "ASTRBOT_DEADMAN_ASTRBOT_DATA_DIR": "archive.astrbot.data_dir",
    "ASTRBOT_DEADMAN_ASTRBOT_APP_DIR": "archive.astrbot.app_dir",
    "ASTRBOT_DEADMAN_ASTRBOT_PRIVATE_CHAT_POLICY": "archive.astrbot.private_chat_policy",
    "ASTRBOT_DEADMAN_ASTRBOT_PRIVATE_WHITELIST": "archive.astrbot.private_whitelist",
    "ASTRBOT_DEADMAN_FOLDER_SOURCE_DIR": "archive.folder.source_dir",
    "ASTRBOT_DEADMAN_FOLDER_PII_MODE": "archive.folder.pii_mode",
    "ASTRBOT_DEADMAN_WEB_BIND_HOST": "web.bind_host",
    "ASTRBOT_DEADMAN_WEB_PORT": "web.port",
    "ASTRBOT_DEADMAN_WEB_ALLOWED_HOSTS": "web.allowed_hosts",
    "ASTRBOT_DEADMAN_WEB_HEADLESS_AUTH_ENABLED": "web.headless_auth_enabled",
    "ASTRBOT_DEADMAN_STATE_DIR": "state_dir",
    "ASTRBOT_DEADMAN_STATE_FILE": "state_file",
    "ASTRBOT_DEADMAN_LOG_FILE": "log_file",
    "ASTRBOT_DEADMAN_SECRETS_DIR": "secrets_dir",
}

# Env vars owned by secrets/CLI layers that should never trigger unknown-config warnings.
RESERVED_NON_CONFIG_ENV_VARS = frozenset(
    {
        "ASTRBOT_DEADMAN_CONFIG",
        "ASTRBOT_DEADMAN_GITHUB_TOKEN",
        "ASTRBOT_DEADMAN_MASTER_KEY",
        "ASTRBOT_DEADMAN_ARCHIVE_PASSPHRASE",
        "ASTRBOT_DEADMAN_SMTP_PASSWORD",
        "ASTRBOT_DEADMAN_CONSOLE_AUTH_TOKEN",
        "ASTRBOT_DEADMAN_WEBHOOK_KEEPALIVE_TOKEN",
        "ASTRBOT_DEADMAN_OPENAPI_KEY",
    }
)
RESERVED_NON_CONFIG_ENV_PREFIXES: Tuple[str, ...] = ("ASTRBOT_DEADMAN_SECRET_",)


class ConfigValidationError(ValueError):
    """Raised when configuration values violate schema or invariant constraints."""


def _warn_unknown_keys(data: Mapping[str, Any], valid_keys: Sequence[str], section: str) -> None:
    allowed = set(valid_keys)
    for key in data:
        if key not in allowed:
            logger.warning("Ignoring unknown config key '%s' in section '%s'.", key, section)


def _as_bool(value: Any, field_path: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value in (0, 1):
            return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("1", "true", "yes", "on"):
            return True
        if norm in ("0", "false", "no", "off"):
            return False
    raise ConfigValidationError(f"Invalid boolean value for '{field_path}': {value!r}")


def _as_int(value: Any, field_path: str) -> int:
    if isinstance(value, bool):
        raise ConfigValidationError(f"Expected integer for '{field_path}', got bool.")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text)
        except ValueError as exc:
            raise ConfigValidationError(
                f"Invalid integer value for '{field_path}': {value!r}"
            ) from exc
    if isinstance(value, float) and value.is_integer():
        return int(value)
    raise ConfigValidationError(f"Invalid integer value for '{field_path}': {value!r}")


def _as_float(value: Any, field_path: str) -> float:
    if isinstance(value, bool):
        raise ConfigValidationError(f"Expected number for '{field_path}', got bool.")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ConfigValidationError(
            f"Invalid numeric value for '{field_path}': {value!r}"
        ) from exc
    if math.isnan(num) or math.isinf(num):
        raise ConfigValidationError(f"Non-finite number for '{field_path}': {value!r}")
    return num


def _as_str(value: Any, field_path: str) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        raise ConfigValidationError(
            f"Expected string for '{field_path}', got {type(value).__name__}"
        )
    return str(value)


def _as_opt_str(value: Any, field_path: str) -> Optional[str]:
    if value is None:
        return None
    text = _as_str(value, field_path).strip()
    return text or None


def _as_str_list(value: Any, field_path: str) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        if raw.startswith("["):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ConfigValidationError(
                    f"Invalid JSON list for '{field_path}': {exc}"
                ) from exc
            if not isinstance(parsed, list):
                raise ConfigValidationError(f"Expected list for '{field_path}'.")
            return [str(item).strip() for item in parsed if str(item).strip()]
        return [part.strip() for part in raw.split(",") if part.strip()]
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if item is not None and str(item).strip()]
    raise ConfigValidationError(f"Expected list of strings for '{field_path}'.")


def _dedup_str_list(values: Sequence[str]) -> List[str]:
    """Strip, drop blanks, and deduplicate string values while preserving order."""
    seen: set[str] = set()
    result: List[str] = []
    for item in values:
        if item is None:
            continue
        cleaned = str(item).strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def _as_mapping(value: Any, section: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigValidationError(
            f"Expected JSON object for section '{section}', got {type(value).__name__}."
        )
    return value


def _as_str_dict(value: Any, field_path: str) -> Dict[str, str]:
    if value is None:
        return {}
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConfigValidationError(
                f"Invalid JSON object for '{field_path}': {exc}"
            ) from exc
        if not isinstance(parsed, Mapping):
            raise ConfigValidationError(f"Expected mapping for '{field_path}'.")
        return {str(k): str(v) for k, v in parsed.items()}
    if isinstance(value, Mapping):
        return {str(k): str(v) for k, v in value.items()}
    raise ConfigValidationError(f"Expected mapping for '{field_path}'.")


@dataclass
class ProfileConfig:
    """Branding, language, and safe demo-mode flags."""

    brand_name: str = "AstrBot Deadman"
    bot_name: str = "My Companion"
    language: str = "zh"
    demo_mode: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "brand_name": self.brand_name,
            "bot_name": self.bot_name,
            "language": self.language,
            "demo_mode": self.demo_mode,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProfileConfig:
        mapping = _as_mapping(data, "profile")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "profile")
        defaults = cls()
        return cls(
            brand_name=_as_str(
                mapping.get("brand_name", defaults.brand_name), "profile.brand_name"
            ),
            bot_name=_as_str(mapping.get("bot_name", defaults.bot_name), "profile.bot_name"),
            language=_as_str(
                mapping.get("language", defaults.language), "profile.language"
            ).strip(),
            demo_mode=_as_bool(mapping.get("demo_mode", defaults.demo_mode), "profile.demo_mode"),
        )


@dataclass
class TimingConfig:
    """Dead-man thresholds, popup window, sync throttle, and cloud watchdog intervals."""

    warning_hours: float = 48.0
    trigger_hours: float = 72.0
    popup_seconds: int = 300
    snooze_hours: float = 24.0
    cloud_grace_minutes: int = 15
    heartbeat_min_interval_minutes: int = 120
    backup_interval_days: int = 7
    cloud_check_interval_hours: int = 3
    cloud_watchdog_days: int = 45

    def to_dict(self) -> Dict[str, Any]:
        return {
            "warning_hours": self.warning_hours,
            "trigger_hours": self.trigger_hours,
            "popup_seconds": self.popup_seconds,
            "snooze_hours": self.snooze_hours,
            "cloud_grace_minutes": self.cloud_grace_minutes,
            "heartbeat_min_interval_minutes": self.heartbeat_min_interval_minutes,
            "backup_interval_days": self.backup_interval_days,
            "cloud_check_interval_hours": self.cloud_check_interval_hours,
            "cloud_watchdog_days": self.cloud_watchdog_days,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TimingConfig:
        mapping = _as_mapping(data, "timing")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "timing")
        defaults = cls()
        return cls(
            warning_hours=_as_float(
                mapping.get("warning_hours", defaults.warning_hours), "timing.warning_hours"
            ),
            trigger_hours=_as_float(
                mapping.get("trigger_hours", defaults.trigger_hours), "timing.trigger_hours"
            ),
            popup_seconds=_as_int(
                mapping.get("popup_seconds", defaults.popup_seconds), "timing.popup_seconds"
            ),
            snooze_hours=_as_float(
                mapping.get("snooze_hours", defaults.snooze_hours), "timing.snooze_hours"
            ),
            cloud_grace_minutes=_as_int(
                mapping.get("cloud_grace_minutes", defaults.cloud_grace_minutes),
                "timing.cloud_grace_minutes",
            ),
            heartbeat_min_interval_minutes=_as_int(
                mapping.get(
                    "heartbeat_min_interval_minutes",
                    defaults.heartbeat_min_interval_minutes,
                ),
                "timing.heartbeat_min_interval_minutes",
            ),
            backup_interval_days=_as_int(
                mapping.get("backup_interval_days", defaults.backup_interval_days),
                "timing.backup_interval_days",
            ),
            cloud_check_interval_hours=_as_int(
                mapping.get("cloud_check_interval_hours", defaults.cloud_check_interval_hours),
                "timing.cloud_check_interval_hours",
            ),
            cloud_watchdog_days=_as_int(
                mapping.get("cloud_watchdog_days", defaults.cloud_watchdog_days),
                "timing.cloud_watchdog_days",
            ),
        )


@dataclass
class ActivityConfig:
    """Liveness signal provider switches and owner identification."""

    os_idle_enabled: bool = True
    astrbot_chat_enabled: bool = False
    astrbot_owner_ids: List[str] = field(default_factory=list)
    webhook_keepalive_enabled: bool = False
    webhook_keepalive_token_key: str = "webhook_keepalive_token"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "os_idle_enabled": self.os_idle_enabled,
            "astrbot_chat_enabled": self.astrbot_chat_enabled,
            "astrbot_owner_ids": list(self.astrbot_owner_ids),
            "webhook_keepalive_enabled": self.webhook_keepalive_enabled,
            "webhook_keepalive_token_key": self.webhook_keepalive_token_key,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ActivityConfig:
        mapping = _as_mapping(data, "activity")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "activity")
        defaults = cls()
        return cls(
            os_idle_enabled=_as_bool(
                mapping.get("os_idle_enabled", defaults.os_idle_enabled),
                "activity.os_idle_enabled",
            ),
            astrbot_chat_enabled=_as_bool(
                mapping.get("astrbot_chat_enabled", defaults.astrbot_chat_enabled),
                "activity.astrbot_chat_enabled",
            ),
            astrbot_owner_ids=_as_str_list(
                mapping.get("astrbot_owner_ids", defaults.astrbot_owner_ids),
                "activity.astrbot_owner_ids",
            ),
            webhook_keepalive_enabled=_as_bool(
                mapping.get("webhook_keepalive_enabled", defaults.webhook_keepalive_enabled),
                "activity.webhook_keepalive_enabled",
            ),
            webhook_keepalive_token_key=_as_str(
                mapping.get("webhook_keepalive_token_key", defaults.webhook_keepalive_token_key),
                "activity.webhook_keepalive_token_key",
            ),
        )


@dataclass
class GitHubConfig:
    """Remote GitHub continuity repository and network settings."""

    repo: str = ""
    branch: str = "main"
    heartbeat_path: str = "state/heartbeat.json"
    cloud_state_path: str = "state/cloud_state.json"
    release_tag: str = "latest-backup"
    release_name: str = "Latest Sanitized Continuity Archive"
    token_env_var: str = "ASTRBOT_DEADMAN_GITHUB_TOKEN"
    token_secret_key: str = "github_pat"
    api_base: str = "https://api.github.com"
    timeout_seconds: int = 25
    proxy_mode: str = "system"
    proxy_url: str = ""
    allow_gh_cli_fallback: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "repo": self.repo,
            "branch": self.branch,
            "heartbeat_path": self.heartbeat_path,
            "cloud_state_path": self.cloud_state_path,
            "release_tag": self.release_tag,
            "release_name": self.release_name,
            "token_env_var": self.token_env_var,
            "token_secret_key": self.token_secret_key,
            "api_base": self.api_base,
            "timeout_seconds": self.timeout_seconds,
            "proxy_mode": self.proxy_mode,
            "proxy_url": self.proxy_url,
            "allow_gh_cli_fallback": self.allow_gh_cli_fallback,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GitHubConfig:
        mapping = _as_mapping(data, "github")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "github")
        defaults = cls()
        return cls(
            repo=_as_str(mapping.get("repo", defaults.repo), "github.repo").strip(),
            branch=_as_str(mapping.get("branch", defaults.branch), "github.branch").strip(),
            heartbeat_path=_as_str(
                mapping.get("heartbeat_path", defaults.heartbeat_path), "github.heartbeat_path"
            ),
            cloud_state_path=_as_str(
                mapping.get("cloud_state_path", defaults.cloud_state_path),
                "github.cloud_state_path",
            ),
            release_tag=_as_str(
                mapping.get("release_tag", defaults.release_tag), "github.release_tag"
            ),
            release_name=_as_str(
                mapping.get("release_name", defaults.release_name), "github.release_name"
            ),
            token_env_var=_as_str(
                mapping.get("token_env_var", defaults.token_env_var), "github.token_env_var"
            ),
            token_secret_key=_as_str(
                mapping.get("token_secret_key", defaults.token_secret_key),
                "github.token_secret_key",
            ),
            api_base=_as_str(mapping.get("api_base", defaults.api_base), "github.api_base").strip(),
            timeout_seconds=_as_int(
                mapping.get("timeout_seconds", defaults.timeout_seconds), "github.timeout_seconds"
            ),
            proxy_mode=_as_str(
                mapping.get("proxy_mode", defaults.proxy_mode), "github.proxy_mode"
            ).strip(),
            proxy_url=_as_str(
                mapping.get("proxy_url", defaults.proxy_url), "github.proxy_url"
            ).strip(),
            allow_gh_cli_fallback=_as_bool(
                mapping.get("allow_gh_cli_fallback", defaults.allow_gh_cli_fallback),
                "github.allow_gh_cli_fallback",
            ),
        )


@dataclass
class AstrBotAdapterConfig:
    """AstrBot archive discovery, group/private scope, and 4-tier plugin policy settings."""

    data_dir: str = ""
    app_dir: str = ""
    astrbot_version_override: str = ""
    whitelist_groups: List[str] = field(default_factory=list)
    private_chat_policy: PrivateChatPolicy = "strip_all"
    private_whitelist: List[str] = field(default_factory=list)
    plugin_policies: Dict[str, PluginPolicy] = field(default_factory=dict)
    default_unknown_plugin_policy: PluginPolicy = "holdback"
    extra_owner_ids: List[str] = field(default_factory=list)
    extra_official_api_hosts: List[str] = field(default_factory=list)
    include_media_cache: bool = False
    verify_sandbox_import: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "data_dir": self.data_dir,
            "app_dir": self.app_dir,
            "astrbot_version_override": self.astrbot_version_override,
            "whitelist_groups": list(self.whitelist_groups),
            "private_chat_policy": self.private_chat_policy,
            "private_whitelist": list(self.private_whitelist),
            "plugin_policies": dict(self.plugin_policies),
            "default_unknown_plugin_policy": self.default_unknown_plugin_policy,
            "extra_owner_ids": list(self.extra_owner_ids),
            "extra_official_api_hosts": list(self.extra_official_api_hosts),
            "include_media_cache": self.include_media_cache,
            "verify_sandbox_import": self.verify_sandbox_import,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AstrBotAdapterConfig:
        mapping = _as_mapping(data, "archive.astrbot")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "archive.astrbot")
        defaults = cls()
        raw_policies = _as_str_dict(
            mapping.get("plugin_policies", defaults.plugin_policies),
            "archive.astrbot.plugin_policies",
        )
        default_policy = _as_str(
            mapping.get("default_unknown_plugin_policy", defaults.default_unknown_plugin_policy),
            "archive.astrbot.default_unknown_plugin_policy",
        ).strip()
        private_policy = _as_str(
            mapping.get("private_chat_policy", defaults.private_chat_policy),
            "archive.astrbot.private_chat_policy",
        ).strip()
        return cls(
            data_dir=_as_str(
                mapping.get("data_dir", defaults.data_dir), "archive.astrbot.data_dir"
            ),
            app_dir=_as_str(mapping.get("app_dir", defaults.app_dir), "archive.astrbot.app_dir"),
            astrbot_version_override=_as_str(
                mapping.get("astrbot_version_override", defaults.astrbot_version_override),
                "archive.astrbot.astrbot_version_override",
            ),
            whitelist_groups=_as_str_list(
                mapping.get("whitelist_groups", defaults.whitelist_groups),
                "archive.astrbot.whitelist_groups",
            ),
            private_chat_policy=private_policy,  # type: ignore[arg-type]
            private_whitelist=_as_str_list(
                mapping.get("private_whitelist", defaults.private_whitelist),
                "archive.astrbot.private_whitelist",
            ),
            plugin_policies=raw_policies,  # type: ignore[arg-type]
            default_unknown_plugin_policy=default_policy,  # type: ignore[arg-type]
            extra_owner_ids=_as_str_list(
                mapping.get("extra_owner_ids", defaults.extra_owner_ids),
                "archive.astrbot.extra_owner_ids",
            ),
            extra_official_api_hosts=_as_str_list(
                mapping.get("extra_official_api_hosts", defaults.extra_official_api_hosts),
                "archive.astrbot.extra_official_api_hosts",
            ),
            include_media_cache=_as_bool(
                mapping.get("include_media_cache", defaults.include_media_cache),
                "archive.astrbot.include_media_cache",
            ),
            verify_sandbox_import=_as_bool(
                mapping.get("verify_sandbox_import", defaults.verify_sandbox_import),
                "archive.astrbot.verify_sandbox_import",
            ),
        )


@dataclass
class FolderAdapterConfig:
    """Generic folder archive adapter settings."""

    source_dir: str = ""
    exclude_globs: List[str] = field(default_factory=list)
    respect_deadmanignore: bool = True
    pii_mode: str = "scan_only"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_dir": self.source_dir,
            "exclude_globs": list(self.exclude_globs),
            "respect_deadmanignore": self.respect_deadmanignore,
            "pii_mode": self.pii_mode,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FolderAdapterConfig:
        mapping = _as_mapping(data, "archive.folder")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "archive.folder")
        defaults = cls()
        return cls(
            source_dir=_as_str(
                mapping.get("source_dir", defaults.source_dir), "archive.folder.source_dir"
            ),
            exclude_globs=_as_str_list(
                mapping.get("exclude_globs", defaults.exclude_globs), "archive.folder.exclude_globs"
            ),
            respect_deadmanignore=_as_bool(
                mapping.get("respect_deadmanignore", defaults.respect_deadmanignore),
                "archive.folder.respect_deadmanignore",
            ),
            pii_mode=_as_str(
                mapping.get("pii_mode", defaults.pii_mode), "archive.folder.pii_mode"
            ).strip(),
        )


@dataclass
class ArchiveConfig:
    """Archive output, splitting, optional AEAD encryption, and adapter selection."""

    adapter: str = "astrbot"
    output_dir: str = "output"
    archive_name: str = "continuity-backup.zip"
    audit_report_name: str = "audit-report.json"
    checksums_name: str = "SHA256SUMS.txt"
    restore_guide_name: str = "RESTORE-GUIDE.md"
    max_single_file_mib: int = 1800
    split_size_mib: int = 1800
    custom_denylist: List[str] = field(default_factory=list)
    encryption_enabled: bool = False
    encryption_passphrase_key: str = "archive_passphrase"
    astrbot: AstrBotAdapterConfig = field(default_factory=AstrBotAdapterConfig)
    folder: FolderAdapterConfig = field(default_factory=FolderAdapterConfig)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "adapter": self.adapter,
            "output_dir": self.output_dir,
            "archive_name": self.archive_name,
            "audit_report_name": self.audit_report_name,
            "checksums_name": self.checksums_name,
            "restore_guide_name": self.restore_guide_name,
            "max_single_file_mib": self.max_single_file_mib,
            "split_size_mib": self.split_size_mib,
            "custom_denylist": list(self.custom_denylist),
            "encryption_enabled": self.encryption_enabled,
            "encryption_passphrase_key": self.encryption_passphrase_key,
            "astrbot": self.astrbot.to_dict(),
            "folder": self.folder.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArchiveConfig:
        mapping = _as_mapping(data, "archive")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "archive")
        defaults = cls()
        return cls(
            adapter=_as_str(mapping.get("adapter", defaults.adapter), "archive.adapter").strip(),
            output_dir=_as_str(
                mapping.get("output_dir", defaults.output_dir), "archive.output_dir"
            ),
            archive_name=_as_str(
                mapping.get("archive_name", defaults.archive_name), "archive.archive_name"
            ),
            audit_report_name=_as_str(
                mapping.get("audit_report_name", defaults.audit_report_name),
                "archive.audit_report_name",
            ),
            checksums_name=_as_str(
                mapping.get("checksums_name", defaults.checksums_name), "archive.checksums_name"
            ),
            restore_guide_name=_as_str(
                mapping.get("restore_guide_name", defaults.restore_guide_name),
                "archive.restore_guide_name",
            ),
            max_single_file_mib=_as_int(
                mapping.get("max_single_file_mib", defaults.max_single_file_mib),
                "archive.max_single_file_mib",
            ),
            split_size_mib=_as_int(
                mapping.get("split_size_mib", defaults.split_size_mib), "archive.split_size_mib"
            ),
            custom_denylist=_as_str_list(
                mapping.get("custom_denylist", defaults.custom_denylist), "archive.custom_denylist"
            ),
            encryption_enabled=_as_bool(
                mapping.get("encryption_enabled", defaults.encryption_enabled),
                "archive.encryption_enabled",
            ),
            encryption_passphrase_key=_as_str(
                mapping.get("encryption_passphrase_key", defaults.encryption_passphrase_key),
                "archive.encryption_passphrase_key",
            ),
            astrbot=AstrBotAdapterConfig.from_dict(mapping.get("astrbot") or {}),
            folder=FolderAdapterConfig.from_dict(mapping.get("folder") or {}),
        )


@dataclass
class AstrBotImNotifyConfig:
    """AstrBot OpenAPI IM notification settings."""

    enabled: bool = False
    api_url: str = ""
    openapi_key_secret: str = "astrbot_openapi_key"
    openapi_key_file: str = ""
    target_umo: str = ""
    timeout_seconds: int = 25
    bypass_proxy: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "api_url": self.api_url,
            "openapi_key_secret": self.openapi_key_secret,
            "openapi_key_file": self.openapi_key_file,
            "target_umo": self.target_umo,
            "timeout_seconds": self.timeout_seconds,
            "bypass_proxy": self.bypass_proxy,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AstrBotImNotifyConfig:
        mapping = _as_mapping(data, "notifications.astrbot_im")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "notifications.astrbot_im")
        defaults = cls()
        return cls(
            enabled=_as_bool(
                mapping.get("enabled", defaults.enabled), "notifications.astrbot_im.enabled"
            ),
            api_url=_as_str(
                mapping.get("api_url", defaults.api_url), "notifications.astrbot_im.api_url"
            ).strip(),
            openapi_key_secret=_as_str(
                mapping.get("openapi_key_secret", defaults.openapi_key_secret),
                "notifications.astrbot_im.openapi_key_secret",
            ),
            openapi_key_file=_as_str(
                mapping.get("openapi_key_file", defaults.openapi_key_file),
                "notifications.astrbot_im.openapi_key_file",
            ),
            target_umo=_as_str(
                mapping.get("target_umo", defaults.target_umo),
                "notifications.astrbot_im.target_umo",
            ).strip(),
            timeout_seconds=_as_int(
                mapping.get("timeout_seconds", defaults.timeout_seconds),
                "notifications.astrbot_im.timeout_seconds",
            ),
            bypass_proxy=_as_bool(
                mapping.get("bypass_proxy", defaults.bypass_proxy),
                "notifications.astrbot_im.bypass_proxy",
            ),
        )


@dataclass
class DesktopNotifyConfig:
    """Local desktop toast / balloon notification toggle."""

    enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {"enabled": self.enabled}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DesktopNotifyConfig:
        mapping = _as_mapping(data, "notifications.desktop")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "notifications.desktop")
        defaults = cls()
        return cls(
            enabled=_as_bool(
                mapping.get("enabled", defaults.enabled), "notifications.desktop.enabled"
            )
        )


@dataclass
class EmailNotifyConfig:
    """SMTP email notification configuration."""

    enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 465
    use_ssl: bool = True
    use_starttls: bool = False
    username: str = ""
    password_secret_key: str = "smtp_password"
    from_addr: str = ""
    to_addrs: List[str] = field(default_factory=list)
    timeout_seconds: int = 20

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "smtp_host": self.smtp_host,
            "smtp_port": self.smtp_port,
            "use_ssl": self.use_ssl,
            "use_starttls": self.use_starttls,
            "username": self.username,
            "password_secret_key": self.password_secret_key,
            "from_addr": self.from_addr,
            "to_addrs": list(self.to_addrs),
            "timeout_seconds": self.timeout_seconds,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EmailNotifyConfig:
        mapping = _as_mapping(data, "notifications.email")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "notifications.email")
        defaults = cls()
        return cls(
            enabled=_as_bool(
                mapping.get("enabled", defaults.enabled), "notifications.email.enabled"
            ),
            smtp_host=_as_str(
                mapping.get("smtp_host", defaults.smtp_host), "notifications.email.smtp_host"
            ).strip(),
            smtp_port=_as_int(
                mapping.get("smtp_port", defaults.smtp_port), "notifications.email.smtp_port"
            ),
            use_ssl=_as_bool(
                mapping.get("use_ssl", defaults.use_ssl), "notifications.email.use_ssl"
            ),
            use_starttls=_as_bool(
                mapping.get("use_starttls", defaults.use_starttls),
                "notifications.email.use_starttls",
            ),
            username=_as_str(
                mapping.get("username", defaults.username), "notifications.email.username"
            ),
            password_secret_key=_as_str(
                mapping.get("password_secret_key", defaults.password_secret_key),
                "notifications.email.password_secret_key",
            ),
            from_addr=_as_str(
                mapping.get("from_addr", defaults.from_addr), "notifications.email.from_addr"
            ).strip(),
            to_addrs=_as_str_list(
                mapping.get("to_addrs", defaults.to_addrs), "notifications.email.to_addrs"
            ),
            timeout_seconds=_as_int(
                mapping.get("timeout_seconds", defaults.timeout_seconds),
                "notifications.email.timeout_seconds",
            ),
        )


@dataclass
class PostReleaseImTargetConfig:
    """Single post-release IM farewell target (AstrBot OpenAPI or OneBot v11)."""

    id: str = ""
    label: str = ""
    enabled: bool = True
    engine: str = "astrbot_openapi"
    target_type: str = "group"
    target_id: str = ""
    endpoint_url: str = ""
    token_secret_key: str = ""
    mention_all: bool = False
    mention_users: List[str] = field(default_factory=list)
    custom_message: str = ""
    fallback_without_mention: bool = True
    timeout_seconds: int = 20
    bypass_proxy: bool = True

    def __post_init__(self) -> None:
        self.id = str(self.id or "").strip()
        self.label = str(self.label or "").strip()
        self.engine = str(self.engine or "astrbot_openapi").strip().lower()
        self.target_type = str(self.target_type or "group").strip().lower()
        self.target_id = str(self.target_id or "").strip()
        self.endpoint_url = str(self.endpoint_url or "").strip()
        self.token_secret_key = str(self.token_secret_key or "").strip()
        self.mention_users = _dedup_str_list(self.mention_users)
        self.custom_message = "" if self.custom_message is None else str(self.custom_message)

    @property
    def effective_mention_all(self) -> bool:
        """Mentions apply only to group targets; private DMs ignore mention_all at send time."""
        return bool(self.mention_all and self.target_type == "group")

    @property
    def effective_mention_users(self) -> List[str]:
        """Mentions apply only to group targets; private DMs ignore mention_users at send time."""
        return list(self.mention_users) if self.target_type == "group" else []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "enabled": self.enabled,
            "engine": self.engine,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "endpoint_url": self.endpoint_url,
            "token_secret_key": self.token_secret_key,
            "mention_all": self.mention_all,
            "mention_users": list(self.mention_users),
            "custom_message": self.custom_message,
            "fallback_without_mention": self.fallback_without_mention,
            "timeout_seconds": self.timeout_seconds,
            "bypass_proxy": self.bypass_proxy,
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        section: str = "notifications.post_release_im_targets[]",
    ) -> PostReleaseImTargetConfig:
        mapping = _as_mapping(data, section)
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], section)
        defaults = cls()
        return cls(
            id=_as_str(mapping.get("id", defaults.id), f"{section}.id").strip(),
            label=_as_str(mapping.get("label", defaults.label), f"{section}.label").strip(),
            enabled=_as_bool(mapping.get("enabled", defaults.enabled), f"{section}.enabled"),
            engine=_as_str(mapping.get("engine", defaults.engine), f"{section}.engine")
            .strip()
            .lower(),
            target_type=_as_str(
                mapping.get("target_type", defaults.target_type), f"{section}.target_type"
            )
            .strip()
            .lower(),
            target_id=_as_str(
                mapping.get("target_id", defaults.target_id), f"{section}.target_id"
            ).strip(),
            endpoint_url=_as_str(
                mapping.get("endpoint_url", defaults.endpoint_url), f"{section}.endpoint_url"
            ).strip(),
            token_secret_key=_as_str(
                mapping.get("token_secret_key", defaults.token_secret_key),
                f"{section}.token_secret_key",
            ).strip(),
            mention_all=_as_bool(
                mapping.get("mention_all", defaults.mention_all), f"{section}.mention_all"
            ),
            mention_users=_dedup_str_list(
                _as_str_list(
                    mapping.get("mention_users", defaults.mention_users),
                    f"{section}.mention_users",
                )
            ),
            custom_message=_as_str(
                mapping.get("custom_message", defaults.custom_message),
                f"{section}.custom_message",
            ),
            fallback_without_mention=_as_bool(
                mapping.get("fallback_without_mention", defaults.fallback_without_mention),
                f"{section}.fallback_without_mention",
            ),
            timeout_seconds=_as_int(
                mapping.get("timeout_seconds", defaults.timeout_seconds),
                f"{section}.timeout_seconds",
            ),
            bypass_proxy=_as_bool(
                mapping.get("bypass_proxy", defaults.bypass_proxy), f"{section}.bypass_proxy"
            ),
        )


@dataclass
class WebhookTargetConfig:
    """Single universal webhook notification target across 10 built-in providers."""

    name: str = ""
    provider: str = "generic"
    enabled: bool = True
    url_secret_key: str = ""
    url: str = ""
    secret_key: str = ""
    chat_id: str = ""
    events: List[str] = field(default_factory=list)
    timeout_seconds: int = 20
    mention_all: bool = False
    mention_users: List[str] = field(default_factory=list)
    custom_message: str = ""
    fallback_without_mention: bool = True

    def __post_init__(self) -> None:
        self.mention_users = _dedup_str_list(self.mention_users)
        self.custom_message = "" if self.custom_message is None else str(self.custom_message)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "provider": self.provider,
            "enabled": self.enabled,
            "url_secret_key": self.url_secret_key,
            "url": self.url,
            "secret_key": self.secret_key,
            "chat_id": self.chat_id,
            "events": list(self.events),
            "timeout_seconds": self.timeout_seconds,
            "mention_all": self.mention_all,
            "mention_users": list(self.mention_users),
            "custom_message": self.custom_message,
            "fallback_without_mention": self.fallback_without_mention,
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        section: str = "notifications.webhooks[]",
    ) -> WebhookTargetConfig:
        mapping = _as_mapping(data, section)
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], section)
        defaults = cls()
        return cls(
            name=_as_str(mapping.get("name", defaults.name), f"{section}.name").strip(),
            provider=_as_str(mapping.get("provider", defaults.provider), f"{section}.provider")
            .strip()
            .lower(),
            enabled=_as_bool(mapping.get("enabled", defaults.enabled), f"{section}.enabled"),
            url_secret_key=_as_str(
                mapping.get("url_secret_key", defaults.url_secret_key),
                f"{section}.url_secret_key",
            ),
            url=_as_str(mapping.get("url", defaults.url), f"{section}.url").strip(),
            secret_key=_as_str(
                mapping.get("secret_key", defaults.secret_key), f"{section}.secret_key"
            ),
            chat_id=_as_str(mapping.get("chat_id", defaults.chat_id), f"{section}.chat_id").strip(),
            events=_as_str_list(mapping.get("events", defaults.events), f"{section}.events"),
            timeout_seconds=_as_int(
                mapping.get("timeout_seconds", defaults.timeout_seconds),
                f"{section}.timeout_seconds",
            ),
            mention_all=_as_bool(
                mapping.get("mention_all", defaults.mention_all), f"{section}.mention_all"
            ),
            mention_users=_dedup_str_list(
                _as_str_list(
                    mapping.get("mention_users", defaults.mention_users),
                    f"{section}.mention_users",
                )
            ),
            custom_message=_as_str(
                mapping.get("custom_message", defaults.custom_message),
                f"{section}.custom_message",
            ),
            fallback_without_mention=_as_bool(
                mapping.get("fallback_without_mention", defaults.fallback_without_mention),
                f"{section}.fallback_without_mention",
            ),
        )


@dataclass
class NotificationsConfig:
    """All local, cloud pre-warning, and post-release notification channels."""

    astrbot_im: AstrBotImNotifyConfig = field(default_factory=AstrBotImNotifyConfig)
    desktop: DesktopNotifyConfig = field(default_factory=DesktopNotifyConfig)
    email: EmailNotifyConfig = field(default_factory=EmailNotifyConfig)
    webhooks: List[WebhookTargetConfig] = field(default_factory=list)
    post_release_contacts: List[WebhookTargetConfig] = field(default_factory=list)
    post_release_im_targets: List[PostReleaseImTargetConfig] = field(default_factory=list)
    post_release_emails: List[str] = field(default_factory=list)
    cloud_prewarning_enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "astrbot_im": self.astrbot_im.to_dict(),
            "desktop": self.desktop.to_dict(),
            "email": self.email.to_dict(),
            "webhooks": [w.to_dict() for w in self.webhooks],
            "post_release_contacts": [c.to_dict() for c in self.post_release_contacts],
            "post_release_im_targets": [t.to_dict() for t in self.post_release_im_targets],
            "post_release_emails": list(self.post_release_emails),
            "cloud_prewarning_enabled": self.cloud_prewarning_enabled,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NotificationsConfig:
        mapping = _as_mapping(data, "notifications")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "notifications")
        defaults = cls()

        raw_webhooks = mapping.get("webhooks", [])
        if raw_webhooks is None:
            raw_webhooks = []
        if not isinstance(raw_webhooks, list):
            raise ConfigValidationError("Expected list for 'notifications.webhooks'.")
        webhooks = [
            WebhookTargetConfig.from_dict(item, section=f"notifications.webhooks[{idx}]")
            for idx, item in enumerate(raw_webhooks)
        ]

        raw_contacts = mapping.get("post_release_contacts", [])
        if raw_contacts is None:
            raw_contacts = []
        if not isinstance(raw_contacts, list):
            raise ConfigValidationError("Expected list for 'notifications.post_release_contacts'.")
        contacts = [
            WebhookTargetConfig.from_dict(
                item, section=f"notifications.post_release_contacts[{idx}]"
            )
            for idx, item in enumerate(raw_contacts)
        ]

        raw_im_targets = mapping.get("post_release_im_targets", [])
        if raw_im_targets is None:
            raw_im_targets = []
        if not isinstance(raw_im_targets, list):
            raise ConfigValidationError(
                "Expected list for 'notifications.post_release_im_targets'."
            )
        im_targets = [
            PostReleaseImTargetConfig.from_dict(
                item, section=f"notifications.post_release_im_targets[{idx}]"
            )
            for idx, item in enumerate(raw_im_targets)
        ]

        return cls(
            astrbot_im=AstrBotImNotifyConfig.from_dict(mapping.get("astrbot_im") or {}),
            desktop=DesktopNotifyConfig.from_dict(mapping.get("desktop") or {}),
            email=EmailNotifyConfig.from_dict(mapping.get("email") or {}),
            webhooks=webhooks,
            post_release_contacts=contacts,
            post_release_im_targets=im_targets,
            post_release_emails=_as_str_list(
                mapping.get("post_release_emails", defaults.post_release_emails),
                "notifications.post_release_emails",
            ),
            cloud_prewarning_enabled=_as_bool(
                mapping.get("cloud_prewarning_enabled", defaults.cloud_prewarning_enabled),
                "notifications.cloud_prewarning_enabled",
            ),
        )


@dataclass
class WebConfig:
    """Web Console server bind, host allowlist, and headless authentication settings."""

    bind_host: str = "127.0.0.1"
    port: int = 18972
    allowed_hosts: List[str] = field(default_factory=lambda: ["127.0.0.1", "localhost"])
    headless_auth_enabled: bool = False
    auth_token_secret_key: str = "console_auth_token"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bind_host": self.bind_host,
            "port": self.port,
            "allowed_hosts": list(self.allowed_hosts),
            "headless_auth_enabled": self.headless_auth_enabled,
            "auth_token_secret_key": self.auth_token_secret_key,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WebConfig:
        mapping = _as_mapping(data, "web")
        _warn_unknown_keys(mapping, [f.name for f in fields(cls)], "web")
        defaults = cls()
        allowed_hosts = (
            _as_str_list(mapping["allowed_hosts"], "web.allowed_hosts")
            if "allowed_hosts" in mapping and mapping["allowed_hosts"] is not None
            else list(defaults.allowed_hosts)
        )
        return cls(
            bind_host=_as_str(
                mapping.get("bind_host", defaults.bind_host), "web.bind_host"
            ).strip(),
            port=_as_int(mapping.get("port", defaults.port), "web.port"),
            allowed_hosts=allowed_hosts,
            headless_auth_enabled=_as_bool(
                mapping.get("headless_auth_enabled", defaults.headless_auth_enabled),
                "web.headless_auth_enabled",
            ),
            auth_token_secret_key=_as_str(
                mapping.get("auth_token_secret_key", defaults.auth_token_secret_key),
                "web.auth_token_secret_key",
            ),
        )


@dataclass
class DeadmanConfig:
    """Top-level configuration object for astrbot-deadman."""

    profile: ProfileConfig = field(default_factory=ProfileConfig)
    armed: bool = False
    paused: bool = False
    paused_updated_at_utc: Optional[str] = None
    timing: TimingConfig = field(default_factory=TimingConfig)
    activity: ActivityConfig = field(default_factory=ActivityConfig)
    github: GitHubConfig = field(default_factory=GitHubConfig)
    archive: ArchiveConfig = field(default_factory=ArchiveConfig)
    notifications: NotificationsConfig = field(default_factory=NotificationsConfig)
    web: WebConfig = field(default_factory=WebConfig)
    state_dir: str = "state"
    state_file: str = "state/local_state.json"
    log_file: str = "state/deadman.log"
    secrets_dir: str = "state/secrets"
    base_dir: Optional[Path] = field(default=None, repr=False, compare=False)
    config_path: Optional[Path] = field(default=None, repr=False, compare=False)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "profile": self.profile.to_dict(),
            "armed": self.armed,
            "paused": self.paused,
            "paused_updated_at_utc": self.paused_updated_at_utc,
            "timing": self.timing.to_dict(),
            "activity": self.activity.to_dict(),
            "github": self.github.to_dict(),
            "archive": self.archive.to_dict(),
            "notifications": self.notifications.to_dict(),
            "web": self.web.to_dict(),
            "state_dir": self.state_dir,
            "state_file": self.state_file,
            "log_file": self.log_file,
            "secrets_dir": self.secrets_dir,
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        base_dir: Optional[Union[str, Path]] = None,
        config_path: Optional[Union[str, Path]] = None,
    ) -> DeadmanConfig:
        mapping = _as_mapping(data, "root")
        valid_root_keys = [
            f.name for f in fields(cls) if f.name not in ("base_dir", "config_path")
        ]
        _warn_unknown_keys(mapping, valid_root_keys, "root")
        defaults = cls()
        return cls(
            profile=ProfileConfig.from_dict(mapping.get("profile") or {}),
            armed=_as_bool(mapping.get("armed", defaults.armed), "armed"),
            paused=_as_bool(mapping.get("paused", defaults.paused), "paused"),
            paused_updated_at_utc=_as_opt_str(
                mapping.get("paused_updated_at_utc", defaults.paused_updated_at_utc),
                "paused_updated_at_utc",
            ),
            timing=TimingConfig.from_dict(mapping.get("timing") or {}),
            activity=ActivityConfig.from_dict(mapping.get("activity") or {}),
            github=GitHubConfig.from_dict(mapping.get("github") or {}),
            archive=ArchiveConfig.from_dict(mapping.get("archive") or {}),
            notifications=NotificationsConfig.from_dict(mapping.get("notifications") or {}),
            web=WebConfig.from_dict(mapping.get("web") or {}),
            state_dir=_as_str(mapping.get("state_dir", defaults.state_dir), "state_dir"),
            state_file=_as_str(mapping.get("state_file", defaults.state_file), "state_file"),
            log_file=_as_str(mapping.get("log_file", defaults.log_file), "log_file"),
            secrets_dir=_as_str(mapping.get("secrets_dir", defaults.secrets_dir), "secrets_dir"),
            base_dir=Path(base_dir).resolve() if base_dir is not None else None,
            config_path=Path(config_path).expanduser().resolve()
            if config_path is not None
            else None,
        )

    def validate(self) -> None:
        """Validate all schema invariants, raising ConfigValidationError on violation."""
        errors: List[str] = []

        if self.profile.language not in LANGUAGES:
            errors.append(
                f"profile.language must be one of {LANGUAGES}, got {self.profile.language!r}"
            )

        t = self.timing
        if not (t.warning_hours > 0 and t.warning_hours < t.trigger_hours):
            errors.append(
                f"timing must satisfy 0 < warning_hours ({t.warning_hours}) "
                f"< trigger_hours ({t.trigger_hours})"
            )
        if t.popup_seconds < 30:
            errors.append(f"timing.popup_seconds must be >= 30, got {t.popup_seconds}")
        if t.snooze_hours <= 0:
            errors.append(f"timing.snooze_hours must be > 0, got {t.snooze_hours}")
        if t.cloud_grace_minutes < 0:
            errors.append(
                f"timing.cloud_grace_minutes must be >= 0, got {t.cloud_grace_minutes}"
            )
        if t.heartbeat_min_interval_minutes < 1:
            errors.append(
                "timing.heartbeat_min_interval_minutes must be >= 1, "
                f"got {t.heartbeat_min_interval_minutes}"
            )
        if t.backup_interval_days < 1:
            errors.append(
                f"timing.backup_interval_days must be >= 1, got {t.backup_interval_days}"
            )
        if t.cloud_check_interval_hours not in CLOUD_CHECK_INTERVALS:
            errors.append(
                f"timing.cloud_check_interval_hours must be in {CLOUD_CHECK_INTERVALS}, "
                f"got {t.cloud_check_interval_hours}"
            )
        if t.cloud_watchdog_days < 1:
            errors.append(
                f"timing.cloud_watchdog_days must be >= 1, got {t.cloud_watchdog_days}"
            )

        if self.github.proxy_mode not in PROXY_MODES:
            errors.append(
                f"github.proxy_mode must be one of {PROXY_MODES}, got {self.github.proxy_mode!r}"
            )
        if self.github.timeout_seconds < 1:
            errors.append(
                f"github.timeout_seconds must be >= 1, got {self.github.timeout_seconds}"
            )

        if self.archive.adapter not in ADAPTER_TYPES:
            errors.append(
                f"archive.adapter must be one of {ADAPTER_TYPES}, got {self.archive.adapter!r}"
            )
        if self.archive.max_single_file_mib < 1:
            errors.append(
                f"archive.max_single_file_mib must be >= 1, got {self.archive.max_single_file_mib}"
            )
        if self.archive.split_size_mib < 1:
            errors.append(
                f"archive.split_size_mib must be >= 1, got {self.archive.split_size_mib}"
            )
        if self.archive.astrbot.private_chat_policy not in PRIVATE_CHAT_POLICIES:
            errors.append(
                "archive.astrbot.private_chat_policy must be one of "
                f"{PRIVATE_CHAT_POLICIES}, got {self.archive.astrbot.private_chat_policy!r}"
            )
        if self.archive.astrbot.default_unknown_plugin_policy not in PLUGIN_POLICIES:
            errors.append(
                "archive.astrbot.default_unknown_plugin_policy must be one of "
                f"{PLUGIN_POLICIES}, got {self.archive.astrbot.default_unknown_plugin_policy!r}"
            )
        for plugin_id, policy in self.archive.astrbot.plugin_policies.items():
            if policy not in PLUGIN_POLICIES:
                errors.append(
                    f"archive.astrbot.plugin_policies[{plugin_id!r}] must be one of "
                    f"{PLUGIN_POLICIES}, got {policy!r}"
                )
        if self.archive.folder.pii_mode not in PII_MODES:
            errors.append(
                f"archive.folder.pii_mode must be one of {PII_MODES}, "
                f"got {self.archive.folder.pii_mode!r}"
            )

        if self.notifications.astrbot_im.timeout_seconds < 1:
            errors.append("notifications.astrbot_im.timeout_seconds must be >= 1")
        if not (1 <= self.notifications.email.smtp_port <= 65535):
            errors.append(
                f"notifications.email.smtp_port must be 1..65535, "
                f"got {self.notifications.email.smtp_port}"
            )
        if self.notifications.email.timeout_seconds < 1:
            errors.append("notifications.email.timeout_seconds must be >= 1")
        if (
            self.notifications.email.enabled
            and self.notifications.email.use_ssl
            and self.notifications.email.use_starttls
        ):
            errors.append("notifications.email cannot enable both use_ssl and use_starttls")

        for list_name, targets in (
            ("notifications.webhooks", self.notifications.webhooks),
            ("notifications.post_release_contacts", self.notifications.post_release_contacts),
        ):
            for idx, target in enumerate(targets):
                if target.provider not in WEBHOOK_PROVIDERS:
                    errors.append(
                        f"{list_name}[{idx}].provider must be one of {WEBHOOK_PROVIDERS}, "
                        f"got {target.provider!r}"
                    )
                if target.timeout_seconds < 1:
                    errors.append(f"{list_name}[{idx}].timeout_seconds must be >= 1")

        for idx, im_target in enumerate(self.notifications.post_release_im_targets):
            if im_target.engine not in IM_TARGET_ENGINES:
                errors.append(
                    f"notifications.post_release_im_targets[{idx}].engine must be one of "
                    f"{IM_TARGET_ENGINES}, got {im_target.engine!r}"
                )
            if im_target.target_type not in IM_TARGET_TYPES:
                errors.append(
                    f"notifications.post_release_im_targets[{idx}].target_type must be one of "
                    f"{IM_TARGET_TYPES}, got {im_target.target_type!r}"
                )
            if im_target.timeout_seconds < 1:
                errors.append(
                    f"notifications.post_release_im_targets[{idx}].timeout_seconds must be >= 1"
                )

        if not (1 <= self.web.port <= 65535):
            errors.append(f"web.port must be 1..65535, got {self.web.port}")

        if errors:
            raise ConfigValidationError("; ".join(errors))

    def resolve_path(
        self,
        rel_or_abs: Union[str, Path],
        base_dir: Optional[Union[str, Path]] = None,
    ) -> Path:
        """Resolve a relative or absolute path anchored at base_dir or this config's directory."""
        if base_dir is not None:
            anchor: Optional[Union[str, Path]] = base_dir
        elif self.base_dir is not None:
            anchor = self.base_dir
        elif self.config_path is not None:
            anchor = Path(self.config_path).expanduser().resolve().parent
        else:
            anchor = None
        return resolve_path(rel_or_abs, base_dir=anchor)

    def resolved_log_file(self) -> Optional[Path]:
        """Resolve ``log_file`` anchored at this config's directory, or ``None`` if blank."""
        raw = (self.log_file or "").strip()
        if not raw:
            return None
        try:
            return self.resolve_path(raw)
        except (OSError, ValueError):
            return None


def resolve_path(
    rel_or_abs: Union[str, Path],
    base_dir: Optional[Union[str, Path]] = None,
) -> Path:
    """Resolve a relative or absolute path, expanding `~` and anchoring relative paths."""
    candidate = Path(rel_or_abs).expanduser()
    if candidate.is_absolute():
        return candidate.resolve()
    anchor = Path(base_dir).expanduser() if base_dir is not None else runtime_base_dir()
    return (anchor / candidate).resolve()


def _deep_merge(base: Dict[str, Any], overlay: Mapping[str, Any]) -> Dict[str, Any]:
    result = copy.deepcopy(base)
    for key, val in overlay.items():
        if isinstance(val, Mapping) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], val)
        else:
            result[key] = copy.deepcopy(val)
    return result


def _set_nested_path(target: Dict[str, Any], parts: Sequence[str], value: Any) -> None:
    cursor: Dict[str, Any] = target
    for segment in parts[:-1]:
        existing = cursor.get(segment)
        if not isinstance(existing, dict):
            existing = {}
            cursor[segment] = existing
        cursor = existing
    cursor[parts[-1]] = value


def _extract_env_overrides(env: Mapping[str, str]) -> Dict[str, Any]:
    """Extract config overrides from `ASTRBOT_DEADMAN_*` environment variables.

    Supports both flat aliases (e.g. `ASTRBOT_DEADMAN_WARNING_HOURS`) and structured
    double-underscore paths (e.g. `ASTRBOT_DEADMAN_TIMING__WARNING_HOURS`). When both
    are set for the same field, the structured double-underscore variable takes priority.
    """
    flat_overlay: Dict[str, Any] = {}
    nested_overlay: Dict[str, Any] = {}

    for env_key, env_val in env.items():
        if not env_key.startswith(ENV_PREFIX):
            continue
        if env_key in RESERVED_NON_CONFIG_ENV_VARS or any(
            env_key.startswith(pfx) for pfx in RESERVED_NON_CONFIG_ENV_PREFIXES
        ):
            continue

        suffix = env_key[len(ENV_PREFIX) :]
        if not suffix:
            continue

        if "__" in suffix:
            parts = [seg.lower() for seg in suffix.split("__") if seg]
            if parts:
                _set_nested_path(nested_overlay, parts, env_val)
        elif env_key in FLAT_ENV_ALIASES:
            parts = FLAT_ENV_ALIASES[env_key].split(".")
            _set_nested_path(flat_overlay, parts, env_val)
        else:
            # Top-level single-segment keys (e.g. ASTRBOT_DEADMAN_ARMED already in aliases,
            # or future unknown top-level env keys tolerated gracefully).
            candidate = suffix.lower()
            valid_top = {
                f.name for f in fields(DeadmanConfig) if f.name not in ("base_dir", "config_path")
            }
            if candidate in valid_top:
                flat_overlay[candidate] = env_val
            else:
                logger.warning("Ignoring unknown environment variable '%s'.", env_key)

    return _deep_merge(flat_overlay, nested_overlay)


def _normalize_cli_overrides(cli_overrides: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize CLI overrides supporting nested dicts and dot-notation keys."""
    normalized: Dict[str, Any] = {}
    for key, val in cli_overrides.items():
        if val is None:
            continue
        if "." in key:
            parts = [seg for seg in key.split(".") if seg]
            if parts:
                _set_nested_path(normalized, parts, val)
        elif isinstance(val, Mapping):
            sub = _normalize_cli_overrides(val)
            if sub:
                existing = normalized.get(key)
                if isinstance(existing, dict):
                    normalized[key] = _deep_merge(existing, sub)
                else:
                    normalized[key] = sub
        else:
            normalized[key] = val
    return normalized


def load_config(
    config_path: Optional[Union[str, Path]] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    cli_overrides: Optional[Mapping[str, Any]] = None,
    base_dir: Optional[Union[str, Path]] = None,
    validate: bool = True,
    missing_ok: bool = True,
) -> DeadmanConfig:
    """Load configuration with precedence: CLI > Env (ASTRBOT_DEADMAN_*) > JSON file > Defaults."""
    merged: Dict[str, Any] = DeadmanConfig().to_dict()
    resolved_base: Optional[Path] = Path(base_dir).resolve() if base_dir is not None else None
    resolved_cfg_path: Optional[Path] = None

    if config_path is not None:
        cfg_file = Path(config_path).expanduser().resolve()
        resolved_cfg_path = cfg_file
        if resolved_base is None:
            resolved_base = cfg_file.parent
        if cfg_file.is_file():
            try:
                raw_text = cfg_file.read_text(encoding="utf-8-sig")
                file_data = json.loads(raw_text) if raw_text.strip() else {}
            except json.JSONDecodeError as exc:
                raise ConfigValidationError(
                    f"Invalid JSON in config file '{cfg_file}': {exc}"
                ) from exc
            except OSError as exc:
                raise ConfigValidationError(
                    f"Failed reading config file '{cfg_file}': {exc}"
                ) from exc
            if not isinstance(file_data, Mapping):
                raise ConfigValidationError(
                    f"Config file '{cfg_file}' must contain a JSON object at the root."
                )
            merged = _deep_merge(merged, file_data)
        elif not missing_ok:
            raise FileNotFoundError(f"Config file not found: {cfg_file}")
    elif resolved_base is None and is_frozen():
        resolved_base = runtime_base_dir()

    effective_env = env if env is not None else os.environ
    env_overlay = _extract_env_overrides(effective_env)
    if env_overlay:
        merged = _deep_merge(merged, env_overlay)

    if cli_overrides:
        cli_overlay = _normalize_cli_overrides(cli_overrides)
        if cli_overlay:
            merged = _deep_merge(merged, cli_overlay)

    cfg = DeadmanConfig.from_dict(
        merged,
        base_dir=resolved_base,
        config_path=resolved_cfg_path,
    )
    if validate:
        cfg.validate()
    return cfg


def save_config(
    cfg: DeadmanConfig,
    path: Union[str, Path],
    *,
    validate: bool = True,
) -> Path:
    """Atomically persist DeadmanConfig to a UTF-8 JSON file (without BOM)."""
    if validate:
        cfg.validate()

    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(cfg.to_dict(), indent=2, ensure_ascii=False) + "\n"

    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())

        last_exc: Optional[OSError] = None
        for attempt in range(4):
            try:
                os.replace(tmp_path, target)
                last_exc = None
                break
            except PermissionError as exc:
                last_exc = exc
                time.sleep(0.015 * (attempt + 1))
        if last_exc is not None:
            raise last_exc
        return target
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


__all__ = [
    "ADAPTER_TYPES",
    "ActivityConfig",
    "ArchiveConfig",
    "AstrBotAdapterConfig",
    "AstrBotImNotifyConfig",
    "CLOUD_CHECK_INTERVALS",
    "ConfigValidationError",
    "DeadmanConfig",
    "DesktopNotifyConfig",
    "ENV_PREFIX",
    "EmailNotifyConfig",
    "FLAT_ENV_ALIASES",
    "FolderAdapterConfig",
    "GitHubConfig",
    "IM_TARGET_ENGINES",
    "IM_TARGET_TYPES",
    "LANGUAGES",
    "NotificationsConfig",
    "PII_MODES",
    "PROXY_MODES",
    "PostReleaseImTargetConfig",
    "ProfileConfig",
    "TimingConfig",
    "WEBHOOK_PROVIDERS",
    "WebConfig",
    "WebhookTargetConfig",
    "load_config",
    "resolve_path",
    "save_config",
]
