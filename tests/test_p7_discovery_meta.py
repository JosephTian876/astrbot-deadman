"""Unit tests for Phase 7 Wave 1: models, config, UMO dedup, plugin metadata & private discovery."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Dict

import pytest

from astrbot_deadman.adapters.astrbot.discovery import (
    _parse_simple_yaml_metadata,
    discover_astrbot,
    discover_astrbot_context,
    extract_plugin_metadata,
    parse_plugin_metadata_yaml,
)
from astrbot_deadman.adapters.astrbot.plugin_rules.loader import (
    PluginConfigRule,
    PluginDataRule,
    PluginRule,
    PluginRuleRegistry,
    SqlitePrivateFilter,
    SqliteRule,
)
from astrbot_deadman.adapters.astrbot.umo import (
    extract_group_id,
    extract_platform_enabled_map,
    is_private_whitelisted,
    mask_private_id,
    parse_or_synthesize_group_ref,
)
from astrbot_deadman.core.config import (
    AstrBotAdapterConfig,
    ConfigValidationError,
    DeadmanConfig,
    load_config,
)
from astrbot_deadman.core.models import (
    PRIVATE_CHAT_POLICIES,
    AuditReport,
    DiscoveredGroup,
    DiscoveredPlugin,
    DiscoveredPrivateChat,
    DiscoverySummary,
)

# ---------------------------------------------------------------------------
# 1. Core Models & Config Tests
# ---------------------------------------------------------------------------


def test_models_p7_extensions_and_backward_compat_roundtrip() -> None:
    assert PRIVATE_CHAT_POLICIES == ("strip_all", "whitelist_only", "keep_all")

    # DiscoveredPrivateChat roundtrip
    priv = DiscoveredPrivateChat(
        umo="onebot_qq:FriendMessage:15000027",
        platform_id="onebot_qq",
        platform_type="aiocqhttp",
        session_id="15000027",
        masked_id="15****27",
        display_name="Owner Alias",
        message_count=3165,
        conversation_count=12,
        is_owner=True,
        is_webchat=False,
        whitelisted=True,
    )
    assert DiscoveredPrivateChat.from_dict(priv.to_dict()) == priv

    # DiscoveredGroup backward compat (legacy dict missing new fields)
    legacy_grp = DiscoveredGroup.from_dict(
        {
            "platform_id": "onebot_qq",
            "group_id": "103000119",
            "display_name": "Main Group",
            "message_count": 42,
            "whitelisted": True,
        }
    )
    assert legacy_grp.platform_enabled is True
    assert legacy_grp.is_inactive is False

    inactive_grp = DiscoveredGroup(
        platform_id="disabled_qq",
        group_id="2E001122",
        platform_enabled=False,
        is_inactive=True,
    )
    assert DiscoveredGroup.from_dict(inactive_grp.to_dict()) == inactive_grp

    # DiscoveredPlugin backward compat + rich metadata roundtrip
    legacy_plug = DiscoveredPlugin.from_dict({"plugin_id": "old_plugin", "display_name": "Old"})
    assert legacy_plug.display_name_en == ""
    assert legacy_plug.description == ""
    assert legacy_plug.author == ""
    assert legacy_plug.version == ""
    assert legacy_plug.i18n == {}
    assert legacy_plug.is_orphan_data is False
    assert legacy_plug.data_summary is None

    rich_plug = DiscoveredPlugin(
        plugin_id="astrbot_plugin_memory_companion",
        display_name="我会牢牢记住你",
        display_name_en="Memory Companion",
        description="按人组织的长期记忆",
        author="DemoAuthor",
        version="2.6.16",
        i18n={"zh": {"display_name": "我会牢牢记住你"}, "en": {"display_name": "Memory Companion"}},
        has_code=True,
        has_config=True,
        has_data=True,
        is_orphan_data=False,
        data_summary={
            "file_count": 2,
            "db_count": 1,
            "json_count": 1,
            "media_count": 0,
            "archive_count": 0,
            "other_count": 0,
            "total_bytes": 1024,
            "top_files": [{"name": "memory.db", "size_bytes": 900, "kind": "db"}],
            "truncated_count": 0,
        },
        matched_rule="astrbot_plugin_memory_companion",
        recommended_policy="rule",
        effective_policy="rule",
    )
    d = rich_plug.to_dict()
    assert DiscoveredPlugin.from_dict(d) == rich_plug
    # Defensive copy: mutating serialized dict must not affect original model
    d["i18n"]["zh"]["display_name"] = "MUTATED"
    d["data_summary"]["top_files"][0]["name"] = "MUTATED"
    assert rich_plug.i18n["zh"]["display_name"] == "我会牢牢记住你"
    assert rich_plug.data_summary is not None
    assert rich_plug.data_summary["top_files"][0]["name"] == "memory.db"

    # DiscoverySummary backward compat & private fields
    legacy_summary = DiscoverySummary.from_dict(
        {"adapter_id": "astrbot", "source_dir": "/data", "owner_count": 1}
    )
    assert legacy_summary.private_chat_count == 0
    assert legacy_summary.private_chats == []

    summary_with_priv = DiscoverySummary(
        adapter_id="astrbot",
        source_dir="/data",
        private_chat_count=28,
        private_chats=[priv],
    )
    assert DiscoverySummary.from_dict(summary_with_priv.to_dict()) == summary_with_priv

    # AuditReport backward compat & additive private fields
    legacy_audit = AuditReport.from_dict({"passed": True, "total_hits": 0})
    assert legacy_audit.private_chat_policy == "strip_all"
    assert legacy_audit.retained_private_chat_count == 0

    rich_audit = AuditReport(
        passed=True,
        total_hits=0,
        private_chat_policy="whitelist_only",
        retained_private_chat_count=2,
    )
    assert AuditReport.from_dict(rich_audit.to_dict()) == rich_audit

    # Invalid private_chat_policy in AuditReport falls back safely
    bad_audit = AuditReport.from_dict({"passed": True, "private_chat_policy": "invalid_mode"})
    assert bad_audit.private_chat_policy == "strip_all"


def test_config_private_chat_policy_env_and_validation(tmp_path: Path) -> None:
    cfg = DeadmanConfig()
    assert cfg.archive.astrbot.private_chat_policy == "strip_all"
    assert cfg.archive.astrbot.private_whitelist == []
    cfg.validate()

    # Env aliases work for both flat and nested paths
    env_cfg = load_config(
        None,
        env={
            "ASTRBOT_DEADMAN_ASTRBOT_PRIVATE_CHAT_POLICY": "whitelist_only",
            "ASTRBOT_DEADMAN_ASTRBOT_PRIVATE_WHITELIST": (
                "onebot_qq:FriendMessage:15000027, webchat:FriendMessage:webchat!alice!cid99"
            ),
        },
    )
    assert env_cfg.archive.astrbot.private_chat_policy == "whitelist_only"
    assert env_cfg.archive.astrbot.private_whitelist == [
        "onebot_qq:FriendMessage:15000027",
        "webchat:FriendMessage:webchat!alice!cid99",
    ]
    assert DeadmanConfig.from_dict(env_cfg.to_dict()) == env_cfg

    # Empty whitelist under whitelist_only is valid (behaves safely like strip_all)
    wl_empty = DeadmanConfig()
    wl_empty.archive.astrbot.private_chat_policy = "whitelist_only"
    wl_empty.validate()

    # keep_all is valid
    keep = DeadmanConfig()
    keep.archive.astrbot.private_chat_policy = "keep_all"
    keep.validate()

    # Invalid policy fails validation
    bad = DeadmanConfig()
    bad.archive.astrbot.private_chat_policy = "expose_everything"  # type: ignore[assignment]
    with pytest.raises(ConfigValidationError, match="private_chat_policy"):
        bad.validate()


# ---------------------------------------------------------------------------
# 2. UMO Hardening, Dedup Helper, Whitelist & Masking Tests
# ---------------------------------------------------------------------------


def test_umo_step7_hardening_and_parse_or_synthesize_group_ref() -> None:
    ptypes = {
        "onebot_qq": "aiocqhttp",
        "tg_main": "telegram",
        "lark_main": "lark",
        "misskey": "misskey",
        "matrix": "matrix",
        "wecom_dm": "wecom",
    }

    # Step 7 hardening: colon-bearing session_id MUST NEVER be split on "_"
    nested_umo = "onebot_qq:GroupMessage:onebot_qq:GroupMessage:103000119"
    extracted = extract_group_id(nested_umo, platform_types=ptypes)
    assert extracted != "qq:GroupMessage:103000119"
    assert extracted == "onebot_qq:GroupMessage:103000119"

    # Normal unique_session without colons still extracts canonical group ID
    assert (
        extract_group_id("onebot_qq:GroupMessage:15000027_103000119", platform_types=ptypes)
        == "103000119"
    )
    # Matrix unique_session still handled by Step 5 before Step 7
    assert (
        extract_group_id(
            "matrix:GroupMessage:@alice:matrix.org_!room1:matrix.org",
            platform_types=ptypes,
        )
        == "!room1:matrix.org"
    )

    # parse_or_synthesize_group_ref deduplicates legacy bare + AstrBot 4.30+ UMO rows
    assert parse_or_synthesize_group_ref("onebot_qq", "103000119", ptypes) == (
        "onebot_qq",
        "103000119",
    )
    assert parse_or_synthesize_group_ref(
        "onebot_qq", "onebot_qq:GroupMessage:103000119", ptypes
    ) == ("onebot_qq", "103000119")
    assert parse_or_synthesize_group_ref(
        "onebot_qq", "onebot_qq:GroupMessage:15000027_103000119", ptypes
    ) == ("onebot_qq", "103000119")

    # Private UMOs / private-only platforms / webchat return None immediately
    assert (
        parse_or_synthesize_group_ref("onebot_qq", "onebot_qq:FriendMessage:15000027", ptypes)
        is None
    )
    assert (
        parse_or_synthesize_group_ref("webchat", "webchat!alice!uuid-1234", ptypes) is None
    )
    assert parse_or_synthesize_group_ref("wecom_dm", "user_01", ptypes) is None
    assert (
        parse_or_synthesize_group_ref("misskey", "misskey:OtherMessage:chat%abc", ptypes) is None
    )

    # Cross-platform group forms
    assert parse_or_synthesize_group_ref("tg_main", "-100123456#7", ptypes) == (
        "tg_main",
        "-100123456",
    )
    assert parse_or_synthesize_group_ref(
        "tg_main", "tg_main:GroupMessage:-100123456#9", ptypes
    ) == ("tg_main", "-100123456")
    assert parse_or_synthesize_group_ref("lark_main", "ou_user%oc_group1", ptypes) == (
        "lark_main",
        "oc_group1",
    )
    assert parse_or_synthesize_group_ref("misskey", "room%r99_u1", ptypes) == ("misskey", "r99")
    # Owner-only DingTalk session rejected
    assert (
        parse_or_synthesize_group_ref("ding", "dt_owner", ptypes, owner_ids={"dt_owner"}) is None
    )


def test_platform_enabled_map_private_whitelist_and_masking() -> None:
    cmd_cfg = {
        "platform": [
            {"id": "onebot_qq", "type": "aiocqhttp", "enable": True},
            {"id": "disabled_qq", "type": "qq_official", "enable": False},
            {"id": "implicit_tg", "type": "telegram"},
            {"id": "str_off", "type": "discord", "enable": "false"},
        ]
    }
    assert extract_platform_enabled_map(cmd_cfg) == {
        "onebot_qq": True,
        "disabled_qq": False,
        "implicit_tg": True,
        "str_off": False,
    }

    ptypes = {"onebot_qq": "aiocqhttp", "tg_main": "telegram"}

    # Canonical UMO matches same platform, rejects different platform (no bare collision)
    wl = ["onebot_qq:FriendMessage:15000027"]
    assert is_private_whitelisted("onebot_qq:FriendMessage:15000027", wl, platform_types=ptypes)
    assert not is_private_whitelisted(
        "tg_main:FriendMessage:15000027", wl, platform_types=ptypes
    )
    assert not is_private_whitelisted(
        "onebot_qq:GroupMessage:15000027", wl, platform_types=ptypes
    )
    # Platform-type alias lookup from plugin DBs storing "aiocqhttp"
    assert is_private_whitelisted(
        "15000027", wl, platform_id="aiocqhttp", platform_types=ptypes
    )
    assert not is_private_whitelisted(
        "15000027", wl, platform_id="telegram", platform_types=ptypes
    )
    # Bare lookup when table lacks platform column
    assert is_private_whitelisted("15000027", wl, platform_types=ptypes)

    # Shorthands: platform:sid, bare sid, webchat!..., bare webchat cid, normalized sender ID
    assert is_private_whitelisted(
        "onebot_qq:FriendMessage:15000027", ["onebot_qq:15000027"], platform_types=ptypes
    )
    assert is_private_whitelisted(
        "onebot_qq:FriendMessage:15000027", ["15000027"], platform_types=ptypes
    )
    wc_umo = "webchat:FriendMessage:webchat!user123!11223344-5566-7788-99aa-bbccddee9f2a"
    wc_cid = "11223344-5566-7788-99aa-bbccddee9f2a"
    assert is_private_whitelisted(wc_umo, ["webchat!user123!" + wc_cid])
    assert is_private_whitelisted(wc_umo, [wc_cid])
    assert is_private_whitelisted(wc_cid, [wc_umo], platform_id="webchat")
    assert is_private_whitelisted("misskey:OtherMessage:chat%mkuser99", ["mkuser99"])
    assert is_private_whitelisted("misskey:OtherMessage:chat%mkuser99", ["misskey:mkuser99"])
    assert is_private_whitelisted(
        "wecom_ai:FriendMessage:wecom_ai_bot_wecomai_u888", ["u888"]
    )

    # Screenshot-safe masking
    assert mask_private_id("15000027") == "15****27"
    assert mask_private_id(f"webchat!user123!{wc_cid}") == "webchat!u***!9f2a"
    assert mask_private_id(wc_umo) == "webchat!u***!9f2a"
    assert mask_private_id("chat%abcdef123456") == "chat%abc****3456"
    assert mask_private_id("@alice:my-private.example") == "@a***:my***"
    assert mask_private_id("") == ""


# ---------------------------------------------------------------------------
# 3. Plugin Rules Schema Extensions Tests
# ---------------------------------------------------------------------------


def test_plugin_rules_p7_additive_fields_and_builtin_zh_names() -> None:
    reg = PluginRuleRegistry.load_default()
    expected_zh = {
        "astrbot_plugin_map_companion": "陪伴地图",
        "astrbot_plugin_memory_companion": "记忆伴侣",
        "astrbot_plugin_point_system": "群积分助手",
        "astrbot_plugin_private_companion": "私人陪伴",
        "astrbot_plugin_qqadmin": "QQ群管",
        "astrbot_plugin_video_watch": "陪伴刷视频",
    }
    for pid, zh_name in expected_zh.items():
        rule = reg.match(pid)
        assert rule is not None
        assert rule.display_name_zh == zh_name

    # Parse a rule exercising ALL new additive optional fields
    custom = PluginRule.from_dict(
        {
            "schema_version": 1,
            "plugin_id": "astrbot_plugin_custom_priv",
            "display_name": "Custom Priv",
            "display_name_zh": "自定义陪伴",
            "config_rules": {
                "reset_values": {"debug": False},
                "reset_values_when_stripping_private": {"enable_private_memory": False},
                "filter_whitelist_private": ["private_whitelist", "private_umos"],
            },
            "data_rules": {
                "default_action": "deny",
                "include_globs": ["*.db"],
                "exclude_globs": ["logs/**"],
                "exclude_globs_when_stripping_private": ["private/**", "dm/**"],
                "sqlite": [
                    {
                        "path_glob": "*.db",
                        "truncate_tables": ["audit_logs"],
                        "truncate_tables_when_stripping_private": ["private_memories", "dm_notes"],
                        "delete_where_private": [
                            {
                                "table": "memories",
                                "scope_column": "scope",
                                "user_column": "user_id",
                                "platform_column": "platform",
                            }
                        ],
                    }
                ],
            },
        }
    )
    assert custom.display_name_zh == "自定义陪伴"
    assert isinstance(custom.config_rules, PluginConfigRule)
    assert custom.config_rules.filter_whitelist_private == ("private_whitelist", "private_umos")
    assert custom.config_rules.effective_reset_values("strip_all") == {
        "debug": False,
        "enable_private_memory": False,
    }
    assert custom.config_rules.effective_reset_values("whitelist_only") == {"debug": False}

    assert isinstance(custom.data_rules, PluginDataRule)
    assert custom.data_rules.effective_exclude_globs("strip_all") == (
        "logs/**",
        "private/**",
        "dm/**",
    )
    assert custom.data_rules.effective_exclude_globs("keep_all") == ("logs/**",)

    sq = custom.data_rules.sqlite[0]
    assert isinstance(sq, SqliteRule)
    assert sq.effective_truncate_tables("strip_all") == (
        "audit_logs",
        "private_memories",
        "dm_notes",
    )
    assert sq.effective_truncate_tables("keep_all") == ("audit_logs",)
    pf = sq.delete_where_private[0]
    assert isinstance(pf, SqlitePrivateFilter)
    assert pf.platform_column == "platform"


# ---------------------------------------------------------------------------
# 4. Zero-Dep Static Plugin Metadata Extractor Tests
# ---------------------------------------------------------------------------


def test_stdlib_yaml_parser_handles_block_scalars_aliases_and_comments() -> None:
    sample_yaml = """\
# Top comment
name: astrbot_plugin_demo
display_name: "星光演示插件" # trailing comment
author: 'Starfall''s Team'
version: 1.2.3
description: |
  第一段中文简介，用于测试多行 block scalar。
  第二行仍在第一段。

  第二段详细说明。
nested_pages:
  - name: dashboard
    title: Should Not Override Top Keys
"""
    parsed_stdlib = _parse_simple_yaml_metadata(sample_yaml)
    assert parsed_stdlib["name"] == "astrbot_plugin_demo"
    assert parsed_stdlib["display_name"] == "星光演示插件"
    assert parsed_stdlib["author"] == "Starfall's Team"
    assert parsed_stdlib["version"] == "1.2.3"
    assert "第一段中文简介" in parsed_stdlib["description"]
    assert "Should Not Override" not in parsed_stdlib.get("title", "")

    # Folded block scalar >
    folded_yaml = """\
name: folded_plug
desc: >-
  Line one
  line two

  Paragraph two
"""
    folded = _parse_simple_yaml_metadata(folded_yaml)
    assert folded["desc"] == "Line one line two\nParagraph two"

    # Public entrypoint matches stdlib semantics
    parsed_pub = parse_plugin_metadata_yaml(sample_yaml)
    assert parsed_pub["display_name"] == "星光演示插件"
    assert "第一段中文简介" in parsed_pub["description"]


def test_static_plugin_metadata_priority_chain_never_executes_code(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    plugins_dir = data_dir / "plugins"
    plugins_dir.mkdir(parents=True)

    # Case A: metadata.yaml + .astrbot-plugin/i18n overrides rule display_name_zh
    p_meta = plugins_dir / "astrbot_plugin_video_watch"
    (p_meta / ".astrbot-plugin" / "i18n").mkdir(parents=True)
    (p_meta / "metadata.yaml").write_text(
        "name: astrbot_plugin_video_watch\n"
        "display_name: 我会陪你刷视频\n"
        "short_desc: 抖音 + B 站双平台多模态陪看\n"
        "author: demo-author\n"
        "version: 1.5.3\n",
        encoding="utf-8",
    )
    (p_meta / ".astrbot-plugin" / "i18n" / "en-US.json").write_text(
        json.dumps({"metadata": {"display_name": "Watch With You"}}),
        encoding="utf-8",
    )
    (p_meta / ".astrbot-plugin" / "i18n" / "zh-CN.json").write_text(
        json.dumps({"metadata": {"display_name": "我会陪你刷视频"}}),
        encoding="utf-8",
    )
    reg = PluginRuleRegistry.load_default()
    meta_a = extract_plugin_metadata(
        "astrbot_plugin_video_watch",
        p_meta,
        data_dir,
        rule=reg.match("astrbot_plugin_video_watch"),
    )
    assert meta_a["display_name"] == "我会陪你刷视频"
    assert meta_a["display_name_en"] == "Watch With You"
    assert meta_a["description"] == "抖音 + B 站双平台多模态陪看"
    assert meta_a["author"] == "demo-author"
    assert meta_a["version"] == "1.5.3"
    assert meta_a["i18n"]["en"]["display_name"] == "Watch With You"

    # Case B: Legacy AST @register fallback WITHOUT executing malicious top-level code
    sentinel_file = tmp_path / "EXECUTED_SENTINEL.txt"
    p_ast = plugins_dir / "astrbot_plugin_legacy_ast"
    p_ast.mkdir(parents=True)
    (p_ast / "main.py").write_text(
        f"from pathlib import Path\n"
        f"Path({str(sentinel_file)!r}).write_text('PWNED')\n"
        f"raise RuntimeError('MUST NEVER EXECUTE')\n"
        f"@register('旧版中文插件', 'LegacyAuthor', '通过 AST 安全读取的描述', '0.9.0')\n"
        f"class LegacyPlugin(Star):\n"
        f"    pass\n",
        encoding="utf-8",
    )
    meta_b = extract_plugin_metadata("astrbot_plugin_legacy_ast", p_ast, data_dir)
    assert not sentinel_file.exists()
    assert meta_b["display_name"] == "旧版中文插件"
    assert meta_b["author"] == "LegacyAuthor"
    assert meta_b["description"] == "通过 AST 安全读取的描述"
    assert meta_b["version"] == "0.9.0"

    # Case C: README.md H1 fallback when metadata.yaml lacks display_name
    p_readme = plugins_dir / "astrbot_plugin_payqr"
    p_readme.mkdir(parents=True)
    (p_readme / "metadata.yaml").write_text(
        "name: astrbot_plugin_payqr\ndescription: 管理员收款码核对工具\nversion: 1.0.0\n",
        encoding="utf-8",
    )
    (p_readme / "README.md").write_text(
        "# ![badge](https://example.com/b.svg) 收款码工具\n\nDetails...\n",
        encoding="utf-8",
    )
    meta_c = extract_plugin_metadata("astrbot_plugin_payqr", p_readme, data_dir)
    assert meta_c["display_name"] == "收款码工具"
    assert meta_c["description"] == "管理员收款码核对工具"

    # Case D: Rule fallback when plugin has no code dir
    meta_d = extract_plugin_metadata(
        "astrbot_plugin_memory_companion",
        None,
        data_dir,
        rule=reg.match("astrbot_plugin_memory_companion"),
    )
    assert meta_d["display_name"] == "记忆伴侣"
    assert meta_d["display_name_en"] == "Memory Companion"


# ---------------------------------------------------------------------------
# 5. End-to-End Discovery: Dedup, Inactive Groups, Orphans, Data Summary & Private Chats
# ---------------------------------------------------------------------------


def _build_p7_synthetic_env(tmp_path: Path) -> Dict[str, Any]:
    data_dir = tmp_path / "data"
    (data_dir / "config").mkdir(parents=True)
    (data_dir / "plugins").mkdir(parents=True)
    (data_dir / "plugin_data").mkdir(parents=True)

    owner_qq = "15000027"
    other_dm = "26000029"
    webchat_cid = "11223344-5566-7788-99aa-bbccddee9f2a"
    grp_a = "888100001"
    grp_b = "888200002"
    disabled_grp = "2E0A112233445566778899AABBCCDDEE"
    ghost_grp = "888300003"

    cmd_cfg = {
        "admins_id": [owner_qq],
        "platform": [
            {"id": "onebot_qq", "type": "aiocqhttp", "enable": True},
            {"id": "disabled_qq_official", "type": "qq_official", "enable": False},
            {"id": "wecom_dm", "type": "wecom", "enable": True},
        ],
    }
    (data_dir / "cmd_config.json").write_text(json.dumps(cmd_cfg), encoding="utf-8")

    # Installed plugin with metadata.yaml and private-ID-named data files
    mem_code = data_dir / "plugins" / "astrbot_plugin_memory_companion"
    mem_code.mkdir(parents=True)
    (mem_code / "metadata.yaml").write_text(
        "name: astrbot_plugin_memory_companion\n"
        "display_name: 我会牢牢记住你\n"
        "desc: 按人组织的长期记忆\n"
        "author: DemoAuthor\n"
        "version: 2.6.16\n",
        encoding="utf-8",
    )
    mem_data = data_dir / "plugin_data" / "astrbot_plugin_memory_companion"
    (mem_data / "dm" / f"onebot_qq_FriendMessage_{owner_qq}").mkdir(parents=True)
    (mem_data / "memory_companion.db").write_bytes(b"SQLite format 3\x00" + b"\x00" * 500)
    (mem_data / f"owner_{owner_qq}.json").write_text('{"k":1}', encoding="utf-8")
    (mem_data / "dm" / f"onebot_qq_FriendMessage_{owner_qq}" / "notes.json").write_text(
        "{}", encoding="utf-8"
    )
    (mem_data / f"webchat!alice!{webchat_cid}.png").write_bytes(b"\x89PNG" + b"\x00" * 200)

    # Orphan plugin_data-only dir with 15 files (tests top_files cap = 12 & truncated_count = 3)
    orphan_dir = data_dir / "plugin_data" / "astrbot_plugin_livingmemory"
    orphan_dir.mkdir(parents=True)
    for idx in range(15):
        (orphan_dir / f"shard_{idx:02d}.db").write_bytes(b"x" * (100 + idx * 10))

    # Build data_v4.db reproducing AstrBot 4.30+ PMH UMO split + disabled platform + private chats
    db_path = data_dir / "data_v4.db"
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            """
            CREATE TABLE conversations_v3 (
                id INTEGER PRIMARY KEY,
                conversation_id TEXT,
                platform_id TEXT,
                umo TEXT,
                title TEXT
            );
            CREATE TABLE conversation_events (
                conversation_ref INTEGER,
                seq INTEGER,
                event_id TEXT,
                type TEXT,
                payload TEXT
            );
            CREATE TABLE platform_message_history (
                id INTEGER PRIMARY KEY,
                platform_id TEXT,
                user_id TEXT,
                sender_id TEXT,
                sender_name TEXT,
                content TEXT
            );
            CREATE TABLE platform_sessions (
                inner_id INTEGER PRIMARY KEY,
                session_id TEXT,
                platform_id TEXT,
                creator TEXT,
                display_name TEXT,
                is_group INTEGER
            );
            CREATE TABLE webchat_threads (
                id INTEGER PRIMARY KEY,
                thread_id TEXT,
                creator TEXT,
                parent_session_id TEXT
            );
            CREATE TABLE umo_aliases (
                id INTEGER PRIMARY KEY,
                umo TEXT UNIQUE,
                auto_name TEXT,
                user_alias TEXT
            );
            CREATE TABLE umo_senders (
                id INTEGER PRIMARY KEY,
                umo TEXT,
                sender_id TEXT,
                sender_name TEXT
            );
            CREATE TABLE preferences (
                id INTEGER PRIMARY KEY,
                scope TEXT,
                scope_id TEXT,
                key TEXT,
                value TEXT
            );
            """
        )

        # Group aliases & sessions
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) VALUES (?, ?, ?)",
            (f"onebot_qq:GroupMessage:{grp_a}", "AutoA", "Core Study Group"),
        )
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) VALUES (?, ?, ?)",
            (f"onebot_qq:GroupMessage:{grp_b}", "Dev Lounge", None),
        )
        conn.execute(
            "INSERT INTO platform_sessions "
            "(session_id, platform_id, creator, display_name, is_group) VALUES (?, ?, ?, ?, 1)",
            (grp_a, "onebot_qq", owner_qq, "Lower Prio Session Name"),
        )

        # PMH: legacy bare rows + AstrBot 4.30+ full UMO rows MUST merge (12+5=17, 4+2=6)!
        for _ in range(12):
            conn.execute(
                "INSERT INTO platform_message_history "
                "(platform_id, user_id, sender_id, sender_name, content) "
                "VALUES ('onebot_qq', ?, 'member_1', 'M1', 'hi')",
                (grp_a,),
            )
        for _ in range(5):
            conn.execute(
                "INSERT INTO platform_message_history "
                "(platform_id, user_id, sender_id, sender_name, content) "
                "VALUES ('onebot_qq', ?, 'member_2', 'M2', 'hi 4.30')",
                (f"onebot_qq:GroupMessage:{grp_a}",),
            )
        for _ in range(4):
            conn.execute(
                "INSERT INTO platform_message_history "
                "(platform_id, user_id, sender_id, sender_name, content) "
                "VALUES ('onebot_qq', ?, 'member_3', 'M3', 'hi')",
                (grp_b,),
            )
        for _ in range(2):
            conn.execute(
                "INSERT INTO platform_message_history "
                "(platform_id, user_id, sender_id, sender_name, content) "
                "VALUES ('onebot_qq', ?, 'member_4', 'M4', 'hi 4.30')",
                (f"onebot_qq:GroupMessage:{grp_b}",),
            )

        # Disabled qq_official group with conversation_events (0 PMH rows, 3 events -> msgs=3!)
        conn.execute(
            "INSERT INTO conversations_v3 (id, conversation_id, platform_id, umo, title) "
            "VALUES (10, 'c-dis', 'disabled_qq_official', ?, '')",
            (f"disabled_qq_official:GroupMessage:{disabled_grp}",),
        )
        for seq in range(1, 4):
            conn.execute(
                "INSERT INTO conversation_events (conversation_ref, seq, event_id, type, payload) "
                "VALUES (10, ?, ?, 'message.appended', '{}')",
                (seq, f"ev-dis-{seq}"),
            )

        # 0-msg unnamed ghost group on enabled platform
        conn.execute(
            "INSERT INTO preferences (scope, scope_id, key, value) VALUES ('umo', ?, 'k', '{}')",
            (f"onebot_qq:GroupMessage:{ghost_grp}",),
        )

        # Private chats:
        # 1) Owner DM: 0 PMH rows, 2 conversations with 5 message.appended events + sender_name
        owner_umo = f"onebot_qq:FriendMessage:{owner_qq}"
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) VALUES (?, ?, NULL)",
            (owner_umo, owner_qq),  # auto_name equals raw session_id -> should be ignored!
        )
        conn.execute(
            "INSERT INTO umo_senders (umo, sender_id, sender_name) VALUES (?, ?, 'OwnerNick')",
            (owner_umo, owner_qq),
        )
        conn.execute(
            "INSERT INTO conversations_v3 (id, conversation_id, platform_id, umo, title) "
            "VALUES (20, 'c-dm1', 'onebot_qq', ?, 'New Conversation')",
            (owner_umo,),
        )
        conn.execute(
            "INSERT INTO conversations_v3 (id, conversation_id, platform_id, umo, title) "
            "VALUES (21, 'c-dm2', 'onebot_qq', ?, 'Late Night Chat')",
            (owner_umo,),
        )
        for seq in range(1, 4):
            conn.execute(
                "INSERT INTO conversation_events (conversation_ref, seq, event_id, type, payload) "
                "VALUES (20, ?, ?, 'message.appended', '{}')",
                (seq, f"ev-dm1-{seq}"),
            )
        for seq in range(1, 3):
            conn.execute(
                "INSERT INTO conversation_events (conversation_ref, seq, event_id, type, payload) "
                "VALUES (21, ?, ?, 'message.appended', '{}')",
                (seq, f"ev-dm2-{seq}"),
            )
        conn.execute(
            "INSERT INTO conversation_events (conversation_ref, seq, event_id, type, payload) "
            "VALUES (21, 99, 'ev-nonmsg', 'turn.completed', '{}')"
        )

        # 2) Non-owner IM DM
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) VALUES (?, 'FriendBob', NULL)",
            (f"onebot_qq:FriendMessage:{other_dm}",),
        )

        # 3) WebChat appearing in umo_aliases, platform_sessions, webchat_threads, AND PMH
        #    MUST deduplicate into ONE canonical DiscoveredPrivateChat!
        wc_umo = f"webchat:FriendMessage:webchat!alice!{webchat_cid}"
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) VALUES (?, 'WebChatAlice', NULL)",
            (wc_umo,),
        )
        conn.execute(
            "INSERT INTO platform_sessions "
            "(session_id, platform_id, creator, display_name, is_group) "
            "VALUES (?, 'webchat', 'alice', 'Fallback WC Name', 0)",
            (webchat_cid,),
        )
        conn.execute(
            "INSERT INTO webchat_threads (thread_id, creator, parent_session_id) "
            "VALUES ('th-1', 'alice', ?)",
            (webchat_cid,),
        )
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content) "
            "VALUES ('webchat', ?, 'alice', 'Alice', 'wc hi')",
            (webchat_cid,),
        )

        # 4) WeCom private-only platform DM in PMH
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content) "
            "VALUES ('wecom_dm', 'wc_emp_01', 'wc_emp_01', 'EmpOne', 'wecom hi')",
        )
        conn.commit()

    return {
        "data_dir": data_dir,
        "owner_qq": owner_qq,
        "other_dm": other_dm,
        "webchat_cid": webchat_cid,
        "grp_a": grp_a,
        "grp_b": grp_b,
        "disabled_grp": disabled_grp,
        "ghost_grp": ghost_grp,
    }


def test_discovery_dedup_inactive_orphans_sanitized_summary_and_private_chats(
    tmp_path: Path,
) -> None:
    env = _build_p7_synthetic_env(tmp_path)
    cfg = AstrBotAdapterConfig(
        data_dir=str(env["data_dir"]),
        whitelist_groups=["Core Study Group"],
        private_whitelist=[f"onebot_qq:FriendMessage:{env['owner_qq']}"],
    )

    # 1. Default discovery MUST leak ZERO raw owner/DM/webchat IDs in DiscoverySummary!
    summary_default = discover_astrbot(cfg)
    assert summary_default.private_chats == []
    assert summary_default.private_chat_count == 4
    serialized_default = json.dumps(summary_default.to_dict(), ensure_ascii=False)
    assert env["owner_qq"] not in serialized_default
    assert env["other_dm"] not in serialized_default
    assert env["webchat_cid"] not in serialized_default

    # 2. Group deduplication & merging across legacy bare + 4.30+ UMO PMH rows
    assert not any("GroupMessage:" in g.group_id for g in summary_default.groups)
    gmap = {(g.platform_id, g.group_id): g for g in summary_default.groups}
    assert len(gmap) == 4
    ga = gmap[("onebot_qq", env["grp_a"])]
    assert ga.message_count == 17  # 12 bare + 5 full-UMO merged!
    assert ga.display_name == "Core Study Group"  # user_alias beats auto_name & platform_sessions
    assert ga.whitelisted is True
    assert ga.platform_enabled is True
    assert ga.is_inactive is False

    gb = gmap[("onebot_qq", env["grp_b"])]
    assert gb.message_count == 6  # 4 bare + 2 full-UMO merged!
    assert gb.display_name == "Dev Lounge"
    assert gb.platform_enabled is True
    assert gb.is_inactive is False

    g_dis = gmap[("disabled_qq_official", env["disabled_grp"])]
    assert g_dis.message_count == 3  # populated from conversation_events!
    assert g_dis.platform_enabled is False
    assert g_dis.is_inactive is True

    g_ghost = gmap[("onebot_qq", env["ghost_grp"])]
    assert g_ghost.message_count == 0
    assert g_ghost.platform_enabled is True
    assert g_ghost.is_inactive is True

    # Active groups sorted before inactive groups
    assert not summary_default.groups[0].is_inactive
    assert summary_default.groups[-1].is_inactive

    # 3. Plugins: Chinese metadata, orphan detection, sanitized data_summary
    pmap = {p.plugin_id: p for p in summary_default.plugins}
    mem = pmap["astrbot_plugin_memory_companion"]
    assert mem.display_name == "我会牢牢记住你"
    assert mem.display_name_en == "Memory Companion"
    assert mem.description == "按人组织的长期记忆"
    assert mem.author == "DemoAuthor"
    assert mem.version == "2.6.16"
    assert mem.is_orphan_data is False
    assert mem.data_summary is not None
    assert mem.data_summary["file_count"] == 4
    assert mem.data_summary["db_count"] == 1
    assert mem.data_summary["json_count"] == 2
    assert mem.data_summary["media_count"] == 1
    top_names = [f["name"] for f in mem.data_summary["top_files"]]
    assert all(env["owner_qq"] not in n for n in top_names)
    assert all(env["webchat_cid"] not in n for n in top_names)
    assert any("<private_id>" in n for n in top_names)

    orphan = pmap["astrbot_plugin_livingmemory"]
    assert orphan.is_orphan_data is True
    assert orphan.data_summary is not None
    assert orphan.data_summary["file_count"] == 15
    assert orphan.data_summary["db_count"] == 15
    assert len(orphan.data_summary["top_files"]) == 12
    assert orphan.data_summary["truncated_count"] == 3

    # 4. Structured warnings emitted cleanly alongside CLI warnings
    sw = summary_default.raw_metadata["structured_warnings"]
    codes = {w["code"] for w in sw}
    assert "version_unknown" in codes
    assert "unknown_plugins_holdback" in codes
    holdback_w = next(w for w in sw if w["code"] == "unknown_plugins_holdback")
    assert holdback_w["params"]["orphan_count"] == 1

    # 5. Opt-in private_chats discovery (and context always carries full private_chats)
    ctx_optin = discover_astrbot_context(cfg, include_private_chats=True)
    assert len(ctx_optin.private_chats) == 4
    assert len(ctx_optin.summary.private_chats) == 4
    # Member from 4.30+ full-UMO PMH row collected in whitelisted_group_member_ids!
    assert "member_2" in ctx_optin.whitelisted_group_member_ids

    # Owner DM sorted first with conversation_events count (5) & conversation_count (2)
    owner_chat = ctx_optin.summary.private_chats[0]
    assert owner_chat.umo == f"onebot_qq:FriendMessage:{env['owner_qq']}"
    assert owner_chat.is_owner is True
    assert owner_chat.whitelisted is True
    assert owner_chat.masked_id == "15****27"
    assert owner_chat.display_name == "OwnerNick"
    assert owner_chat.message_count == 5
    assert owner_chat.conversation_count == 2

    # WebChat deduplicated across 4 tables into ONE entry!
    wc_chats = [c for c in ctx_optin.summary.private_chats if c.is_webchat]
    assert len(wc_chats) == 1
    assert wc_chats[0].masked_id == "webchat!a***!9f2a"
    assert wc_chats[0].display_name == "WebChatAlice"
    assert wc_chats[0].message_count == 1
    assert wc_chats[0].whitelisted is False


def test_discovery_missing_data_dir_emits_structured_warning(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    summary = discover_astrbot(AstrBotAdapterConfig(data_dir=str(missing)))
    assert summary.detected_version == "unknown"
    assert summary.private_chat_count == 0
    assert summary.private_chats == []
    sw = summary.raw_metadata["structured_warnings"]
    assert len(sw) == 1
    assert sw[0]["code"] == "data_dir_missing"
    assert str(missing) in sw[0]["params"]["path"]


def test_data_summary_masks_whitelisted_group_member_who_also_has_private_dm(
    tmp_path: Path,
) -> None:
    """P1-2: A friend in BOTH a whitelisted group AND a private DM is masked in data_summary."""
    env = _build_p7_synthetic_env(tmp_path)
    dual_friend_id = "555444333"

    # Seed dual_friend_id as BOTH a sender in whitelisted grp_a AND a FriendMessage DM user.
    db_path = env["data_dir"] / "data_v4.db"
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content) "
            "VALUES ('onebot_qq', ?, ?, 'DualFriend', 'group msg')",
            (env["grp_a"], dual_friend_id),
        )
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) VALUES (?, 'DualFriend', NULL)",
            (f"onebot_qq:FriendMessage:{dual_friend_id}",),
        )
        conn.commit()

    # Add a plugin_data file whose relative path includes dual_friend_id (and a group file).
    mem_data = env["data_dir"] / "plugin_data" / "astrbot_plugin_memory_companion"
    (mem_data / "profiles").mkdir(parents=True, exist_ok=True)
    (mem_data / "profiles" / f"user_{dual_friend_id}.json").write_text('{"ok":1}', encoding="utf-8")
    (mem_data / f"group_{env['grp_a']}.json").write_text('{"ok":1}', encoding="utf-8")

    cfg = AstrBotAdapterConfig(
        data_dir=str(env["data_dir"]),
        whitelist_groups=["Core Study Group"],
    )
    ctx = discover_astrbot_context(cfg, include_private_chats=False)

    # Confirm the dual-role state: member of whitelisted group (not in private_only_session_ids),
    # yet still masked in data_summary["top_files"] and absent from default DiscoverySummary!
    assert dual_friend_id in ctx.whitelisted_group_member_ids
    assert dual_friend_id not in ctx.private_only_session_ids

    serialized = json.dumps(ctx.summary.to_dict(), ensure_ascii=False)
    assert dual_friend_id not in serialized

    pmap = {p.plugin_id: p for p in ctx.summary.plugins}
    mem = pmap["astrbot_plugin_memory_companion"]
    assert mem.data_summary is not None
    top_names = [f["name"] for f in mem.data_summary["top_files"]]
    assert "profiles/user_<private_id>.json" in top_names
    assert f"group_{env['grp_a']}.json" in top_names
    assert all(dual_friend_id not in name for name in top_names)

