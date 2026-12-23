"""AstrBot deep-sanitization archive adapter package."""

from astrbot_deadman.adapters.astrbot.adapter import AstrBotAdapter
from astrbot_deadman.adapters.astrbot.auditor import (
    GATE_IDS,
    AuditContext,
    ZeroLeakAuditor,
    mask_sensitive,
)
from astrbot_deadman.adapters.astrbot.config_scrubber import (
    ConfigScrubResult,
    extract_astrbot_schema_secret_keys,
    extract_plugin_schema_secret_keys,
    scrub_astrbot_main_config,
    scrub_config_file,
    scrub_plugin_config,
)
from astrbot_deadman.adapters.astrbot.db_scrubber import (
    MainDbScrubResult,
    PluginScrubReport,
    ScrubContext,
    sanitize_plugin_code_dir,
    scrub_kb_databases,
    scrub_main_db,
    scrub_plugin_data,
)
from astrbot_deadman.adapters.astrbot.discovery import (
    AstrBotDiscoveryContext,
    detect_astrbot_version,
    discover_astrbot,
    discover_astrbot_context,
)
from astrbot_deadman.adapters.astrbot.plugin_rules.loader import (
    PluginRule,
    PluginRuleRegistry,
)
from astrbot_deadman.adapters.astrbot.restore_guide import generate_restore_guide
from astrbot_deadman.adapters.astrbot.umo import (
    ParsedUmo,
    discover_owner_ids,
    extract_group_id,
    is_private_umo,
    parse_umo,
)

__all__ = [
    "AstrBotAdapter",
    "AstrBotDiscoveryContext",
    "AuditContext",
    "ConfigScrubResult",
    "GATE_IDS",
    "MainDbScrubResult",
    "ParsedUmo",
    "PluginRule",
    "PluginRuleRegistry",
    "PluginScrubReport",
    "ScrubContext",
    "ZeroLeakAuditor",
    "detect_astrbot_version",
    "discover_astrbot",
    "discover_astrbot_context",
    "discover_owner_ids",
    "extract_astrbot_schema_secret_keys",
    "extract_group_id",
    "extract_plugin_schema_secret_keys",
    "generate_restore_guide",
    "is_private_umo",
    "mask_sensitive",
    "parse_umo",
    "sanitize_plugin_code_dir",
    "scrub_astrbot_main_config",
    "scrub_config_file",
    "scrub_kb_databases",
    "scrub_main_db",
    "scrub_plugin_config",
    "scrub_plugin_data",
]
