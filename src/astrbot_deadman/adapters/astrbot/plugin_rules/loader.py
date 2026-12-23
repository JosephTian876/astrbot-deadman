"""Declarative per-plugin sanitization rule schema and registry loader.

Allows built-in and community AstrBot plugins to define exact config, JSON,
SQLite, and main-DB preference sanitization rules in pure JSON files without
modifying Python code.
"""

from __future__ import annotations

import fnmatch
import functools
import json
import logging
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from astrbot_deadman.core.runtime import bundle_asset_path, is_frozen

logger = logging.getLogger(__name__)

SUPPORTED_SCHEMA_VERSION = 1
_BUILTIN_RULES_PACKAGE = "astrbot_deadman.adapters.astrbot.plugin_rules"


class RuleValidationError(ValueError):
    """Raised when a declarative plugin sanitization rule JSON is invalid."""


def normalize_plugin_key(name: str) -> str:
    """Normalize a plugin ID or directory name for case/separator-insensitive matching."""
    return name.strip().lower().replace("-", "_")


def _strip_plugin_prefix(norm_name: str) -> str:
    for prefix in ("astrbot_plugin_", "astrbot_"):
        if norm_name.startswith(prefix) and len(norm_name) > len(prefix):
            return norm_name[len(prefix) :]
    return norm_name


@functools.lru_cache(maxsize=512)
def _compile_segment_glob(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX path glob where ``*`` never crosses ``/`` and ``**`` spans directories."""
    pat = pattern.replace("\\", "/").lstrip("/")
    i = 0
    n = len(pat)
    out: List[str] = ["^"]
    while i < n:
        if pat[i : i + 3] == "**/":
            out.append("(?:.+/)?")
            i += 3
            continue
        if pat[i : i + 3] == "/**":
            out.append("(?:/.*)?")
            i += 3
            continue
        if pat[i : i + 2] == "**":
            out.append(".*")
            i += 2
            continue
        ch = pat[i]
        if ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pat[j] in ("!", "^"):
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                out.append(r"\[")
                i += 1
            else:
                body = pat[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                body = body.replace("\\", "\\\\")
                out.append(f"[{body}]")
                i = j + 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def match_rule_glob(
    rel_posix: str,
    patterns: Sequence[str],
    *,
    match_basename: bool = False,
) -> bool:
    """Match a relative POSIX path against declarative rule globs safely.

    - When ``match_basename=False`` (used for ``include_globs`` and rule
      ``path_glob``): ``*`` NEVER crosses ``/`` so bare patterns like ``*.db``
      or ``world.sqlite3`` match ONLY top-level paths and never descend into
      untrusted subdirectories.
    - When ``match_basename=True`` (used for ``exclude_globs``): bare patterns
      without ``/`` match filenames at any depth, and ``dir/**`` patterns match
      ``dir`` at root or any nested depth.
    """
    norm = rel_posix.replace("\\", "/").lstrip("/")
    if not norm:
        return False
    name = norm.rsplit("/", 1)[-1]
    for raw_pat in patterns:
        pat = raw_pat.replace("\\", "/").lstrip("/")
        if not pat:
            continue
        if _compile_segment_glob(pat).match(norm) is not None:
            return True
        if match_basename:
            if "/" not in pat and fnmatch.fnmatchcase(name, pat):
                return True
            if pat.endswith("/**"):
                prefix = pat[:-3].strip("/")
                if prefix.startswith("**/"):
                    prefix = prefix[3:].strip("/")
                if prefix and (norm.startswith(f"{prefix}/") or f"/{prefix}/" in f"/{norm}"):
                    return True
    return False


def _as_str_list(value: Any, field_name: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise RuleValidationError(f"Expected list for '{field_name}', got {type(value).__name__}")
    return [str(item).strip() for item in value if item is not None and str(item).strip()]


def _as_dict(value: Any, field_name: str) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise RuleValidationError(f"Expected object for '{field_name}', got {type(value).__name__}")
    return dict(value)


@dataclass(frozen=True)
class PluginConfigRule:
    """Declarative config sanitization instructions for a plugin's config JSON."""

    clear_paths: Tuple[str, ...] = ()
    reset_values: Mapping[str, Any] = field(default_factory=dict)
    filter_whitelist_groups: Tuple[str, ...] = ()
    reset_values_when_stripping_private: Mapping[str, Any] = field(default_factory=dict)
    filter_whitelist_private: Tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PluginConfigRule:
        mapping = _as_dict(data, "config_rules")
        return cls(
            clear_paths=tuple(_as_str_list(mapping.get("clear_paths"), "config_rules.clear_paths")),
            reset_values=_as_dict(mapping.get("reset_values"), "config_rules.reset_values"),
            filter_whitelist_groups=tuple(
                _as_str_list(
                    mapping.get("filter_whitelist_groups"),
                    "config_rules.filter_whitelist_groups",
                )
            ),
            reset_values_when_stripping_private=_as_dict(
                mapping.get("reset_values_when_stripping_private"),
                "config_rules.reset_values_when_stripping_private",
            ),
            filter_whitelist_private=tuple(
                _as_str_list(
                    mapping.get("filter_whitelist_private"),
                    "config_rules.filter_whitelist_private",
                )
            ),
        )

    def effective_reset_values(self, private_chat_policy: str = "strip_all") -> Dict[str, Any]:
        """Return active reset values for the given ``private_chat_policy``."""
        merged = dict(self.reset_values)
        if private_chat_policy == "strip_all" and self.reset_values_when_stripping_private:
            merged.update(self.reset_values_when_stripping_private)
        return merged


@dataclass(frozen=True)
class JsonTransformRule:
    """Declarative sanitization rule applied to matching JSON files under plugin_data."""

    path_glob: str
    clear_keys: Tuple[str, ...] = ()
    reset_values: Mapping[str, Any] = field(default_factory=dict)
    drop_private_keys_in: Tuple[str, ...] = ()
    drop_owner_keys_in: Tuple[str, ...] = ()
    anonymize_group_keys_in: Tuple[str, ...] = ()
    filter_private_items_in: Tuple[Mapping[str, Any], ...] = ()
    scrub_text_fields: Tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> JsonTransformRule:
        mapping = _as_dict(data, "json_transforms[]")
        path_glob = str(mapping.get("path_glob") or "").strip()
        if not path_glob:
            raise RuleValidationError("json_transforms entry requires non-empty 'path_glob'")
        raw_filters = mapping.get("filter_private_items_in") or []
        if not isinstance(raw_filters, list):
            raise RuleValidationError("Expected list for 'filter_private_items_in'")
        filters = tuple(dict(item) for item in raw_filters if isinstance(item, Mapping))
        return cls(
            path_glob=path_glob,
            clear_keys=tuple(_as_str_list(mapping.get("clear_keys"), "clear_keys")),
            reset_values=_as_dict(mapping.get("reset_values"), "reset_values"),
            drop_private_keys_in=tuple(
                _as_str_list(mapping.get("drop_private_keys_in"), "drop_private_keys_in")
            ),
            drop_owner_keys_in=tuple(
                _as_str_list(mapping.get("drop_owner_keys_in"), "drop_owner_keys_in")
            ),
            anonymize_group_keys_in=tuple(
                _as_str_list(mapping.get("anonymize_group_keys_in"), "anonymize_group_keys_in")
            ),
            filter_private_items_in=filters,
            scrub_text_fields=tuple(
                _as_str_list(mapping.get("scrub_text_fields"), "scrub_text_fields")
            ),
        )


@dataclass(frozen=True)
class SqlitePrivateFilter:
    """Declarative private-row deletion specification for a SQLite table."""

    table: str
    umo_column: Optional[str] = None
    scope_column: Optional[str] = None
    private_scope_values: Tuple[str, ...] = ("private", "dm", "friend", "user", "direct")
    user_column: Optional[str] = None
    group_column: Optional[str] = None
    where_sql: Optional[str] = None
    platform_column: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SqlitePrivateFilter:
        mapping = _as_dict(data, "delete_where_private[]")
        table = str(mapping.get("table") or "").strip()
        if not table:
            raise RuleValidationError("delete_where_private entry requires non-empty 'table'")
        raw_scopes = mapping.get("private_scope_values")
        scopes = (
            tuple(_as_str_list(raw_scopes, "private_scope_values"))
            if raw_scopes is not None
            else ("private", "dm", "friend", "user", "direct")
        )
        return cls(
            table=table,
            umo_column=(str(mapping["umo_column"]).strip() if mapping.get("umo_column") else None),
            scope_column=(
                str(mapping["scope_column"]).strip() if mapping.get("scope_column") else None
            ),
            private_scope_values=scopes,
            user_column=(
                str(mapping["user_column"]).strip() if mapping.get("user_column") else None
            ),
            group_column=(
                str(mapping["group_column"]).strip() if mapping.get("group_column") else None
            ),
            where_sql=(str(mapping["where_sql"]).strip() if mapping.get("where_sql") else None),
            platform_column=str(mapping.get("platform_column") or "").strip(),
        )


@dataclass(frozen=True)
class SqliteGroupColumnRule:
    """Declarative group-ID anonymization specification for a SQLite table column."""

    table: str
    column: str
    is_umo: bool = False
    platform_column: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SqliteGroupColumnRule:
        mapping = _as_dict(data, "anonymize_group_columns[]")
        table = str(mapping.get("table") or "").strip()
        column = str(mapping.get("column") or "").strip()
        if not table or not column:
            raise RuleValidationError(
                "anonymize_group_columns entry requires non-empty 'table' and 'column'"
            )
        return cls(
            table=table,
            column=column,
            is_umo=bool(mapping.get("is_umo", False)),
            platform_column=(
                str(mapping["platform_column"]).strip() if mapping.get("platform_column") else None
            ),
        )


@dataclass(frozen=True)
class SqliteTextScrubRule:
    """Declarative text/JSON column scrubbing specification for a SQLite table."""

    table: str
    columns: Tuple[str, ...]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SqliteTextScrubRule:
        mapping = _as_dict(data, "scrub_text_columns[]")
        table = str(mapping.get("table") or "").strip()
        columns = tuple(_as_str_list(mapping.get("columns"), "scrub_text_columns[].columns"))
        if not table or not columns:
            raise RuleValidationError(
                "scrub_text_columns entry requires non-empty 'table' and 'columns'"
            )
        return cls(table=table, columns=columns)


@dataclass(frozen=True)
class SqliteRule:
    """Declarative SQLite sanitization instructions for matching plugin databases."""

    path_glob: str
    truncate_tables: Tuple[str, ...] = ()
    delete_where_private: Tuple[SqlitePrivateFilter, ...] = ()
    anonymize_group_columns: Tuple[SqliteGroupColumnRule, ...] = ()
    fts_rebuild_tables: Tuple[str, ...] = ()
    scrub_text_columns: Tuple[SqliteTextScrubRule, ...] = ()
    truncate_tables_when_stripping_private: Tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SqliteRule:
        mapping = _as_dict(data, "sqlite[]")
        path_glob = str(mapping.get("path_glob") or "").strip()
        if not path_glob:
            raise RuleValidationError("sqlite rule entry requires non-empty 'path_glob'")
        raw_del = mapping.get("delete_where_private") or []
        raw_anon = mapping.get("anonymize_group_columns") or []
        raw_scrub = mapping.get("scrub_text_columns") or []
        return cls(
            path_glob=path_glob,
            truncate_tables=tuple(
                _as_str_list(mapping.get("truncate_tables"), "sqlite.truncate_tables")
            ),
            delete_where_private=tuple(
                SqlitePrivateFilter.from_dict(item) for item in raw_del if isinstance(item, Mapping)
            ),
            anonymize_group_columns=tuple(
                SqliteGroupColumnRule.from_dict(item)
                for item in raw_anon
                if isinstance(item, Mapping)
            ),
            fts_rebuild_tables=tuple(
                _as_str_list(mapping.get("fts_rebuild_tables"), "sqlite.fts_rebuild_tables")
            ),
            scrub_text_columns=tuple(
                SqliteTextScrubRule.from_dict(item)
                for item in raw_scrub
                if isinstance(item, Mapping)
            ),
            truncate_tables_when_stripping_private=tuple(
                _as_str_list(
                    mapping.get("truncate_tables_when_stripping_private"),
                    "sqlite.truncate_tables_when_stripping_private",
                )
            ),
        )

    def effective_truncate_tables(self, private_chat_policy: str = "strip_all") -> Tuple[str, ...]:
        """Return tables to truncate for the given ``private_chat_policy``."""
        if private_chat_policy != "strip_all" or not self.truncate_tables_when_stripping_private:
            return self.truncate_tables
        seen = set(self.truncate_tables)
        extra = tuple(
            t for t in self.truncate_tables_when_stripping_private if t not in seen
        )
        return self.truncate_tables + extra


@dataclass(frozen=True)
class PluginDataRule:
    """Declarative data-directory sanitization instructions for ``plugin_data/<plugin>/``."""

    default_action: str = "deny"
    include_globs: Tuple[str, ...] = ()
    exclude_globs: Tuple[str, ...] = ()
    reset_json: Mapping[str, Any] = field(default_factory=dict)
    json_transforms: Tuple[JsonTransformRule, ...] = ()
    sqlite: Tuple[SqliteRule, ...] = ()
    exclude_globs_when_stripping_private: Tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PluginDataRule:
        mapping = _as_dict(data, "data_rules")
        default_action = str(mapping.get("default_action", "deny")).strip().lower()
        if default_action not in ("deny", "allow"):
            raise RuleValidationError(
                f"data_rules.default_action must be 'deny' or 'allow', got {default_action!r}"
            )
        raw_json_tx = mapping.get("json_transforms") or []
        raw_sqlite = mapping.get("sqlite") or []
        return cls(
            default_action=default_action,
            include_globs=tuple(
                _as_str_list(mapping.get("include_globs"), "data_rules.include_globs")
            ),
            exclude_globs=tuple(
                _as_str_list(mapping.get("exclude_globs"), "data_rules.exclude_globs")
            ),
            reset_json=_as_dict(mapping.get("reset_json"), "data_rules.reset_json"),
            json_transforms=tuple(
                JsonTransformRule.from_dict(item)
                for item in raw_json_tx
                if isinstance(item, Mapping)
            ),
            sqlite=tuple(
                SqliteRule.from_dict(item) for item in raw_sqlite if isinstance(item, Mapping)
            ),
            exclude_globs_when_stripping_private=tuple(
                _as_str_list(
                    mapping.get("exclude_globs_when_stripping_private"),
                    "data_rules.exclude_globs_when_stripping_private",
                )
            ),
        )

    def effective_exclude_globs(self, private_chat_policy: str = "strip_all") -> Tuple[str, ...]:
        """Return exclude globs active for the given ``private_chat_policy``."""
        if private_chat_policy != "strip_all" or not self.exclude_globs_when_stripping_private:
            return self.exclude_globs
        seen = set(self.exclude_globs)
        extra = tuple(
            g for g in self.exclude_globs_when_stripping_private if g not in seen
        )
        return self.exclude_globs + extra


@dataclass(frozen=True)
class PluginRule:
    """Top-level declarative sanitization rule for a single AstrBot plugin."""

    schema_version: int
    plugin_id: str
    aliases: Tuple[str, ...] = ()
    display_name: str = ""
    display_name_zh: str = ""
    config_rules: PluginConfigRule = field(default_factory=PluginConfigRule)
    data_rules: PluginDataRule = field(default_factory=PluginDataRule)
    main_db_preferences_drop_keys: Tuple[str, ...] = ()
    source: str = "builtin"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, source: str = "builtin") -> PluginRule:
        if not isinstance(data, Mapping):
            raise RuleValidationError("Plugin rule root must be a JSON object")
        version = int(data.get("schema_version", 0))
        if version != SUPPORTED_SCHEMA_VERSION:
            raise RuleValidationError(
                f"Unsupported plugin rule schema_version={version!r} "
                f"(expected {SUPPORTED_SCHEMA_VERSION})"
            )
        plugin_id = str(data.get("plugin_id") or "").strip()
        if not plugin_id:
            raise RuleValidationError("Plugin rule requires non-empty 'plugin_id'")
        aliases = tuple(_as_str_list(data.get("aliases"), "aliases"))
        display_name = str(data.get("display_name") or plugin_id).strip()
        display_name_zh = str(data.get("display_name_zh") or "").strip()
        return cls(
            schema_version=version,
            plugin_id=plugin_id,
            aliases=aliases,
            display_name=display_name,
            display_name_zh=display_name_zh,
            config_rules=PluginConfigRule.from_dict(data.get("config_rules") or {}),
            data_rules=PluginDataRule.from_dict(data.get("data_rules") or {}),
            main_db_preferences_drop_keys=tuple(
                _as_str_list(
                    data.get("main_db_preferences_drop_keys"),
                    "main_db_preferences_drop_keys",
                )
            ),
            source=source,
        )

    def all_keys(self) -> Tuple[str, ...]:
        """Return normalized plugin_id and all normalized aliases."""
        keys = [normalize_plugin_key(self.plugin_id)]
        for alias in self.aliases:
            norm = normalize_plugin_key(alias)
            if norm and norm not in keys:
                keys.append(norm)
        return tuple(keys)


class PluginRuleRegistry:
    """Registry of declarative plugin sanitization rules (built-in + user overrides)."""

    def __init__(self) -> None:
        self._rules_by_id: Dict[str, PluginRule] = {}
        self._alias_index: Dict[str, str] = {}

    def register(self, rule: PluginRule) -> None:
        """Register or override a plugin rule and update its alias lookup table."""
        norm_id = normalize_plugin_key(rule.plugin_id)
        # Remove stale aliases if overriding an existing rule.
        old = self._rules_by_id.get(norm_id)
        if old is not None:
            for old_key in old.all_keys():
                if self._alias_index.get(old_key) == norm_id:
                    self._alias_index.pop(old_key, None)

        self._rules_by_id[norm_id] = rule
        for key in rule.all_keys():
            self._alias_index[key] = norm_id

    def match(self, plugin_name: str) -> Optional[PluginRule]:
        """Find a registered rule matching ``plugin_name`` by ID or alias."""
        if not plugin_name or not plugin_name.strip():
            return None
        norm = normalize_plugin_key(plugin_name)
        target_id = self._alias_index.get(norm)
        if target_id is not None:
            return self._rules_by_id.get(target_id)
        stripped = _strip_plugin_prefix(norm)
        target_id = self._alias_index.get(stripped)
        if target_id is not None:
            return self._rules_by_id.get(target_id)
        return None

    def list_rules(self) -> List[PluginRule]:
        """Return all registered rules sorted by canonical ``plugin_id``."""
        return sorted(self._rules_by_id.values(), key=lambda r: r.plugin_id)

    def load_json_text(self, raw_text: str, *, source: str) -> PluginRule:
        """Parse, validate, and register a rule from raw JSON text."""
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise RuleValidationError(f"Invalid JSON in rule '{source}': {exc}") from exc
        rule = PluginRule.from_dict(payload, source=source)
        self.register(rule)
        return rule

    def load_directory(self, directory: Path, *, strict: bool = False) -> int:
        """Load all ``*.json`` rule files from ``directory`` (sorted deterministically)."""
        if not directory.is_dir():
            return 0
        loaded = 0
        for json_path in sorted(directory.glob("*.json")):
            if not json_path.is_file():
                continue
            try:
                raw_text = json_path.read_text(encoding="utf-8-sig")
                self.load_json_text(raw_text, source=str(json_path))
                loaded += 1
            except (OSError, RuleValidationError) as exc:
                if strict:
                    raise
                logger.warning("Skipping invalid plugin rule file '%s': %s", json_path, exc)
        return loaded

    def load_builtins(self) -> int:
        """Load all built-in declarative JSON rules packaged with astrbot-deadman."""
        loaded = 0
        if is_frozen():
            frozen_rules_dir = bundle_asset_path("adapters", "astrbot", "plugin_rules")
            if frozen_rules_dir.is_dir():
                for json_path in sorted(frozen_rules_dir.glob("*.json")):
                    if not json_path.is_file():
                        continue
                    raw_text = json_path.read_text(encoding="utf-8-sig")
                    self.load_json_text(raw_text, source=f"builtin:{json_path.name}")
                    loaded += 1
                if loaded > 0:
                    return loaded

        pkg_root = resources.files(_BUILTIN_RULES_PACKAGE)
        entries = sorted(
            (entry for entry in pkg_root.iterdir() if entry.name.endswith(".json")),
            key=lambda item: item.name,
        )
        for entry in entries:
            raw_text = entry.read_text(encoding="utf-8-sig")
            self.load_json_text(raw_text, source=f"builtin:{entry.name}")
            loaded += 1
        return loaded

    @classmethod
    def load_default(
        cls,
        user_rule_dirs: Sequence[Path] = (),
        *,
        strict_user_rules: bool = False,
    ) -> PluginRuleRegistry:
        """Create a registry with built-in rules plus optional user override directories."""
        registry = cls()
        registry.load_builtins()
        for user_dir in user_rule_dirs:
            registry.load_directory(Path(user_dir), strict=strict_user_rules)
        return registry


__all__ = [
    "JsonTransformRule",
    "PluginConfigRule",
    "PluginDataRule",
    "PluginRule",
    "PluginRuleRegistry",
    "RuleValidationError",
    "SUPPORTED_SCHEMA_VERSION",
    "SqliteGroupColumnRule",
    "SqlitePrivateFilter",
    "SqliteRule",
    "SqliteTextScrubRule",
    "match_rule_glob",
    "normalize_plugin_key",
]
