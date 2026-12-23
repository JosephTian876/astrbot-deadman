"""Comprehensive tests for the AstrBot 18-platform UMO parser, declarative rules,
discovery, 3-layer config scrubber, and dynamic SQLite / 4-tier plugin scrubber.
"""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Dict

import pytest

from astrbot_deadman.adapters.astrbot.config_scrubber import (
    _PRIVATE_UMO_INLINE_RE,
    extract_astrbot_schema_secret_keys,
    extract_plugin_schema_secret_keys,
    is_harvestable_secret,
    scrub_astrbot_main_config,
    scrub_config_file,
    scrub_plugin_config,
    scrub_text_value,
)
from astrbot_deadman.adapters.astrbot.db_scrubber import (
    ScrubContext,
    sanitize_plugin_code_dir,
    scrub_kb_databases,
    scrub_main_db,
    scrub_plugin_data,
)
from astrbot_deadman.adapters.astrbot.discovery import (
    detect_astrbot_version,
    discover_astrbot,
    discover_astrbot_context,
)
from astrbot_deadman.adapters.astrbot.plugin_rules.loader import (
    PluginRuleRegistry,
    RuleValidationError,
)
from astrbot_deadman.adapters.astrbot.umo import (
    BUILTIN_PLATFORMS,
    compute_anon_group_id,
    discover_owner_ids,
    extract_group_id,
    extract_webchat_cid,
    is_private_umo,
    parse_umo,
    parse_webchat_session,
    rewrite_group_umo,
)
from astrbot_deadman.core.config import AstrBotAdapterConfig, DeadmanConfig

# Construct synthetic test secrets dynamically so static repo secret scanners never trip.
FAKE_OPENAI_KEY = "sk" + "-proj-FakeOpenAIKeyForUnitTest1234567890"
FAKE_GOOGLE_KEY = "AI" + "zaSyFakeGoogleKeyForUnitTest1234567890123"
FAKE_GH_PAT = "gh" + "p_FakeGitHubClassicToken1234567890abcd"
FAKE_GH_FINE = "github_" + "pat_FakeFineGrainedToken1234567890abcdef"
FAKE_SLACK_BOT = "xo" + "xb-1111111111-2222222222-FakeSlackBotToken"
FAKE_TG_TOKEN = "123456789" + ":FakeTelegramBotToken_1234567890abcdefg"
FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiJ9"
    ".eyJzdWIiOiJ0ZXN0X3VzZXIifQ"
    ".FakeSignaturePayload1234567890abcd"
)
FAKE_PEM = "-----BEGIN RSA " + "PRIVATE" + " KEY-----\nFAKEKEYDATA\n-----END RSA PRIVATE KEY-----"
FAKE_CRED_URL = "https://" + "svc_acct:SuperPass99@internal-api.private-corp.net/v1"
FAKE_WIN_HOME = "C:\\" + "Users\\" + "real_dev_person\\Documents\\secret.txt"
FAKE_LINUX_HOME = "/home/" + "real_dev_person/.config/bot"
FAKE_MAC_HOME = "/Users/" + "real_dev_person/Library/bot"


# ---------------------------------------------------------------------------
# 1. Universal 18-platform UMO parser tests
# ---------------------------------------------------------------------------


def test_umo_parses_all_18_platforms_and_special_delimiters() -> None:
    expected_platforms = {
        "aiocqhttp",
        "qqofficial",
        "qqofficial_webhook",
        "telegram",
        "discord",
        "lark",
        "dingtalk",
        "slack",
        "wecom",
        "wecom_ai_bot",
        "weixin_oc",
        "weixin_official_account",
        "webchat",
        "kook",
        "line",
        "mattermost",
        "satori",
        "misskey",
        "matrix",
    }
    assert expected_platforms.issubset(BUILTIN_PLATFORMS)

    cases = [
        ("aiocqhttp:GroupMessage:888000111", "aiocqhttp", "GroupMessage", "888000111"),
        (
            "qqofficial:GroupMessage:GRP_OPENID_32HEX",
            "qqofficial",
            "GroupMessage",
            "GRP_OPENID_32HEX",
        ),
        (
            "qqofficial_webhook:FriendMessage:USR_OPENID",
            "qqofficial_webhook",
            "FriendMessage",
            "USR_OPENID",
        ),
        (
            "telegram:GroupMessage:-1001234567890#42",
            "telegram",
            "GroupMessage",
            "-1001234567890#42",
        ),
        (
            "discord:GroupMessage:987654321012345678",
            "discord",
            "GroupMessage",
            "987654321012345678",
        ),
        (
            "lark:GroupMessage:ou_sender01%oc_group99",
            "lark",
            "GroupMessage",
            "ou_sender01%oc_group99",
        ),
        ("dingtalk:GroupMessage:cidAbC+/123==", "dingtalk", "GroupMessage", "cidAbC+/123=="),
        ("slack:GroupMessage:U012345_C987654", "slack", "GroupMessage", "U012345_C987654"),
        ("wecom:FriendMessage:external_user_1", "wecom", "FriendMessage", "external_user_1"),
        (
            "wecom_ai_bot:GroupMessage:wecom_ai_bot_wecomai_chat77",
            "wecom_ai_bot",
            "GroupMessage",
            "wecom_ai_bot_wecomai_chat77",
        ),
        (
            "weixin_oc:FriendMessage:wxid_demo@im.wechat",
            "weixin_oc",
            "FriendMessage",
            "wxid_demo@im.wechat",
        ),
        (
            "weixin_official_account:FriendMessage:oOpenId_12345",
            "weixin_official_account",
            "FriendMessage",
            "oOpenId_12345",
        ),
        (
            "webchat:FriendMessage:webchat!alice!550e8400-e29b-41d4-a716-446655440000",
            "webchat",
            "FriendMessage",
            "webchat!alice!550e8400-e29b-41d4-a716-446655440000",
        ),
        ("kook:GroupMessage:channel_12345", "kook", "GroupMessage", "channel_12345"),
        ("line:GroupMessage:C1234567890abcdef", "line", "GroupMessage", "C1234567890abcdef"),
        ("mattermost:GroupMessage:mm_chan_xyz", "mattermost", "GroupMessage", "mm_chan_xyz"),
        ("satori:GroupMessage:sat_chan_01", "satori", "GroupMessage", "sat_chan_01"),
        (
            "misskey:GroupMessage:room%9z8y7x6w_user01",
            "misskey",
            "GroupMessage",
            "room%9z8y7x6w_user01",
        ),
        ("misskey:OtherMessage:note%user01", "misskey", "OtherMessage", "note%user01"),
        (
            "matrix:GroupMessage:@alice:matrix.example.org_!room99:matrix.example.org",
            "matrix",
            "GroupMessage",
            "@alice:matrix.example.org_!room99:matrix.example.org",
        ),
        # Arbitrary custom platform ID
        (
            "custom_irc_bridge:GroupMessage:#general:irc.local",
            "custom_irc_bridge",
            "GroupMessage",
            "#general:irc.local",
        ),
    ]
    for raw, exp_pid, exp_type, exp_sid in cases:
        parsed = parse_umo(raw)
        assert parsed is not None, f"Failed to parse {raw}"
        assert parsed.platform_id == exp_pid
        assert parsed.message_type == exp_type
        assert parsed.session_id == exp_sid

    assert parse_umo("not_a_umo") is None
    assert parse_umo("bad!pid:GroupMessage:123") is None
    assert parse_umo("aiocqhttp:UnknownType:123") is None


def test_is_private_umo_and_webchat_parsing() -> None:
    assert is_private_umo("aiocqhttp:FriendMessage:10001") is True
    assert is_private_umo("misskey:OtherMessage:note%user01") is True
    assert is_private_umo("kook:OtherMessage:sys_notice") is True
    assert is_private_umo("webchat:FriendMessage:webchat!alice!cid-123") is True
    assert is_private_umo("webchat:GroupMessage:webchat!alice!cid-123") is True
    assert is_private_umo("webchat!alice!cid-123") is True
    assert is_private_umo("weixin_oc:FriendMessage:u1@im.wechat") is True
    assert is_private_umo("aiocqhttp:GroupMessage:888000111") is False

    assert parse_webchat_session("webchat:FriendMessage:webchat!alice!cid-999") == (
        "alice",
        "cid-999",
    )
    assert extract_webchat_cid("webchat:FriendMessage:webchat!alice!cid-999") == "cid-999"


def test_extract_group_id_unique_session_and_dingtalk_owner_rejection() -> None:
    owners = {"10001", "ou_owner99", "dt_owner_staff", "@owner:matrix.example.org"}

    assert extract_group_id("telegram:GroupMessage:-1001234567890#42", owners) == "-1001234567890"
    assert extract_group_id("aiocqhttp:GroupMessage:10001_888000111", owners) == "888000111"
    assert extract_group_id("aiocqhttp:GroupMessage:22222_888000111", owners) == "888000111"
    assert extract_group_id("lark:GroupMessage:ou_owner99%oc_group42", owners) == "oc_group42"
    assert extract_group_id("lark:GroupMessage:oc_group42", owners) == "oc_group42"
    assert extract_group_id("slack:GroupMessage:U12345_C98765", owners) == "C98765"
    assert extract_group_id("misskey:GroupMessage:room%roomABC_user99", owners) == "roomABC"
    assert extract_group_id("misskey:GroupMessage:room%roomABC", owners) == "roomABC"
    assert (
        extract_group_id(
            "matrix:GroupMessage:@owner:matrix.example.org_!roomXYZ:matrix.example.org",
            owners,
        )
        == "!roomXYZ:matrix.example.org"
    )
    assert (
        extract_group_id("wecom_ai_bot:GroupMessage:wecom_ai_bot_wecomai_chat77", owners)
        == "wecom_ai_bot_wecomai_chat77"
    )
    assert extract_group_id("dingtalk:GroupMessage:cidAbC+/123==", owners) == "cidAbC+/123=="
    # DingTalk unique_session=True overwrites group ID with sender_id -> reject if owner!
    assert extract_group_id("dingtalk:GroupMessage:dt_owner_staff", owners) is None
    assert extract_group_id("misskey:OtherMessage:note%owner", owners) is None

    # Rewrite strips unique_session sender while preserving Telegram topic / Misskey room%
    assert (
        rewrite_group_umo("aiocqhttp:GroupMessage:10001_888000111", "888000111")
        == "aiocqhttp:GroupMessage:888000111"
    )
    assert (
        rewrite_group_umo("telegram:GroupMessage:-1001234567890#42", "anon_grp_abcdef1234")
        == "telegram:GroupMessage:anon_grp_abcdef1234#42"
    )
    assert (
        rewrite_group_umo("misskey:GroupMessage:room%roomABC_user99", "anon_grp_1122334455")
        == "misskey:GroupMessage:room%anon_grp_1122334455"
    )


def test_compute_anon_group_id_and_discover_owner_ids() -> None:
    anon_num_1 = compute_anon_group_id("888000111", "salt-1")
    anon_num_2 = compute_anon_group_id("888000111", "salt-1")
    assert anon_num_1 == anon_num_2
    assert anon_num_1.startswith("99") and len(anon_num_1) == 10 and anon_num_1.isdigit()

    anon_str = compute_anon_group_id("oc_group_alpha", "salt-1")
    assert anon_str.startswith("anon_grp_") and len(anon_str) == len("anon_grp_") + 10
    assert anon_str != compute_anon_group_id("oc_group_alpha", "salt-2")

    owners = discover_owner_ids(
        {
            "admins_id": [
                "astrbot",
                "AstrBot",
                "10001",
                "ou_lark_owner",
                "wxid_owner@im.wechat",
                "@owner:matrix.example.org",
                "",
            ]
        },
        extra_owner_ids=["U_SLACK_ADMIN", "astrbot"],
    )
    assert owners == {
        "10001",
        "ou_lark_owner",
        "wxid_owner@im.wechat",
        "@owner:matrix.example.org",
        "U_SLACK_ADMIN",
    }


# ---------------------------------------------------------------------------
# 2. Declarative plugin_rules loader tests
# ---------------------------------------------------------------------------


def test_plugin_rule_registry_builtins_and_user_override(tmp_path: Path) -> None:
    registry = PluginRuleRegistry.load_default()
    rules = registry.list_rules()
    rule_ids = {r.plugin_id for r in rules}
    assert rule_ids == {
        "astrbot_plugin_memory_companion",
        "astrbot_plugin_private_companion",
        "astrbot_plugin_map_companion",
        "astrbot_plugin_point_system",
        "astrbot_plugin_qqadmin",
        "astrbot_plugin_video_watch",
    }
    for rule in rules:
        assert rule.schema_version == 1
        assert rule.data_rules.default_action == "deny"

    # Alias resolution
    assert registry.match("memory_companion") is not None
    assert registry.match("astrbot-plugin-video-watch") is not None
    assert registry.match("unknown_community_plugin") is None

    # User override takes precedence over built-in
    override_dir = tmp_path / "user_rules"
    override_dir.mkdir()
    (override_dir / "override_video.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "plugin_id": "astrbot_plugin_video_watch",
                "aliases": ["video_watch"],
                "display_name": "Custom Video Watch Rule",
                "config_rules": {"clear_paths": ["custom_token"]},
                "data_rules": {"default_action": "deny", "include_globs": ["*.json"]},
            }
        ),
        encoding="utf-8",
    )
    overridden = PluginRuleRegistry.load_default(user_rule_dirs=[override_dir])
    matched = overridden.match("video_watch")
    assert matched is not None
    assert matched.display_name == "Custom Video Watch Rule"
    assert matched.config_rules.clear_paths == ("custom_token",)

    # Invalid user rule raises in strict mode
    bad_dir = tmp_path / "bad_rules"
    bad_dir.mkdir()
    (bad_dir / "broken.json").write_text('{"schema_version": 99}', encoding="utf-8")
    with pytest.raises(RuleValidationError):
        PluginRuleRegistry.load_default(user_rule_dirs=[bad_dir], strict_user_rules=True)


# ---------------------------------------------------------------------------
# Helper: Realistic synthetic multi-platform AstrBot environment
# ---------------------------------------------------------------------------


def _build_synthetic_astrbot_env(tmp_path: Path) -> Dict[str, Any]:
    app_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    (app_dir / "astrbot" / "core" / "config").mkdir(parents=True)
    (app_dir / "astrbot" / "__init__.py").write_text('__version__ = "4.30.5"\n', encoding="utf-8")
    (app_dir / "astrbot" / "core" / "config" / "default.py").write_text(
        'CONFIG_METADATA_2 = {\n'
        '    "items": {"brand_new_core_secret": {"type": "string", "secret": True}}\n'
        '}\n',
        encoding="utf-8",
    )

    (data_dir / "config").mkdir(parents=True)
    (data_dir / "plugins").mkdir(parents=True)
    (data_dir / "plugin_data").mkdir(parents=True)

    # cmd_config.json with multi-platform credentials, non-digit owners, relay & official URLs
    cmd_config = {
        "admins_id": ["astrbot", "10001", "ou_lark_owner", "dt_owner_01"],
        "dashboard": {
            "username": "my_admin",
            "password": "hashed_dashboard_password",
            "pbkdf2_password": "pbkdf2_secret_value",
            "jwt_secret": "super_jwt_secret_123456",
            "totp": {"enable": True, "secret": "BASE32TOTPSECRET", "recovery_code_hash": "hash123"},
            "ssl": {"cert_file": FAKE_LINUX_HOME + "/cert.pem", "key_file": "", "ca_certs": ""},
        },
        "platform": [
            {
                "id": "qq_main",
                "type": "aiocqhttp",
                "enable": True,
                "ws_reverse_token": "ws_secret_token_999",
            },
            {
                "id": "weixin_personal",
                "type": "weixin_oc",
                "enable": True,
                "weixin_oc_token": "wx_token_secret_123",
                "weixin_oc_account_id": "wx_acct_999",
                "weixin_oc_sync_buf": "sync_buf_secret_data",
                "weixin_oc_context_tokens": {"u1@im.wechat": "ctx_tok_xyz"},
            },
            {
                "id": "wecom_bot",
                "type": "wecom_ai_bot",
                "enable": True,
                "wecomaibot_ws_bot_id": "ws_bot_id_12345",
                "wecomaibot_ws_secret": "ws_bot_secret_98765",
                "wecomaibot_token": "wecom_tok_123",
                "wecomaibot_encoding_aes_key": "aes_key_wecom_12345",
                "msg_push_webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abcdefgh1234567890",
                "webhook_uuid": "uuid-webhook-secret-111",
            },
            {
                "id": "wecom_app",
                "type": "wecom",
                "enable": True,
                "corpid": "ww1234567890abcdef",
                "secret": "wecom_app_secret",
                "token": "wecom_cb_token",
                "encoding_aes_key": "wecom_aes_key_value",
            },
            {
                "id": "lark_work",
                "type": "lark",
                "enable": True,
                "app_id": "cli_a1b2c3d4e5f60708",
                "app_secret": "lark_secret_val_999",
                "domain": "https://open.feishu.cn",
            },
            {
                "id": "ding_work",
                "type": "dingtalk",
                "enable": True,
                "client_id": "ding_client_id_123",
                "client_secret": "ding_client_secret_456",
            },
            {
                "id": "tg_main",
                "type": "telegram",
                "enable": True,
                "telegram_token": FAKE_TG_TOKEN,
                "telegram_api_base_url": "https://api.telegram.org/bot",
            },
        ],
        "provider_sources": [
            {
                "id": "openai_official",
                "api_base": "https://api.openai.com/v1",
                "key": [FAKE_OPENAI_KEY],
            },
            {
                "id": "custom_relay",
                "api_base": "https://private-relay.secret-proxy.net/v1",
                "key": [FAKE_GOOGLE_KEY],
            },
        ],
        "provider_settings": {
            "websearch_tavily_key": ["tvly_secret_key_12345"],
            "file_extract": {
                "enable": True,
                "provider": "moonshotai",
                "moonshotai_api_key": "moonshot_secret_987654",
            },
            "sandbox": {
                "shipyard_endpoint": "https://shipyard.internal-box.net",
                "shipyard_access_token": "shipyard_tok_123456",
                "shipyard_neo_endpoint": "https://neo.internal-box.net",
                "shipyard_neo_access_token": "shipyard_neo_tok_7890",
                "cua_api_key": "cua_secret_key_55555",
            },
            "brand_new_core_secret": "newly_declared_core_secret_val",
        },
        "platform_settings": {
            "id_whitelist": [
                "qq_main:GroupMessage:888000111",
                "qq_main:FriendMessage:10001",
                "qq_main:GroupMessage:777000222",
            ],
            "path_mapping": [f"{FAKE_WIN_HOME}:/app/files"],
        },
        "backup_dir": FAKE_MAC_HOME,
        "http_proxy": FAKE_CRED_URL,
        "disabled_plugins": ["excluded_plugin_x"],
    }
    (data_dir / "cmd_config.json").write_text(json.dumps(cmd_config, indent=2), encoding="utf-8")

    # Multi-profile abconf_123.json (Audit #500 critical gap!)
    abconf = {
        "admins_id": ["astrbot", "ou_abconf_admin"],
        "platform": [
            {
                "id": "slack_alt",
                "type": "slack",
                "enable": True,
                "bot_token": FAKE_SLACK_BOT,
                "signing_secret": "slack_signing_secret_xyz",
            }
        ],
        "provider_sources": [
            {
                "id": "relay_alt",
                "api_base": "https://alt-relay.hidden-host.org/v1",
                "key": [FAKE_GH_PAT],
            }
        ],
    }
    (data_dir / "config" / "abconf_123.json").write_text(
        json.dumps(abconf, indent=2), encoding="utf-8"
    )

    # Known plugin: astrbot_plugin_memory_companion (code + config + data)
    mem_code = data_dir / "plugins" / "astrbot_plugin_memory_companion"
    mem_code.mkdir(parents=True)
    (mem_code / "main.py").write_text("print('memory plugin')\n", encoding="utf-8")
    mem_data = data_dir / "plugin_data" / "memory_companion"
    mem_data.mkdir(parents=True)
    mem_db = mem_data / "memory_companion.db"
    with closing(sqlite3.connect(str(mem_db))) as conn:
        conn.executescript(
            """
            CREATE TABLE private_memories (id INTEGER PRIMARY KEY, content TEXT);
            INSERT INTO private_memories VALUES (1, 'PRIVATE_SENTINEL_MEM_TABLE_999');

            CREATE TABLE memories (
                id INTEGER PRIMARY KEY,
                umo TEXT,
                scope_type TEXT,
                group_id TEXT,
                user_id TEXT,
                content TEXT
            );
            INSERT INTO memories VALUES (
                1, 'qq_main:FriendMessage:10001', 'private', '', '10001',
                'PRIVATE_SENTINEL_DM_ROW_888'
            );
            INSERT INTO memories VALUES (
                2, 'qq_main:GroupMessage:888000111', 'group', '888000111', '20002',
                'Whitelisted group memory mentioning 10001 and CustomDenyWord'
            );
            INSERT INTO memories VALUES (
                3, 'qq_main:GroupMessage:777000222', 'group', '777000222', '20003',
                'Other group general note'
            );

            CREATE VIRTUAL TABLE memories_fts
            USING fts5(content, content='memories', content_rowid='id');
            INSERT INTO memories_fts(memories_fts) VALUES('rebuild');
            """
        )
        conn.commit()
    (mem_data / "state.json").write_text(
        json.dumps(
            {
                "owner_id": "10001",
                "sessions": {
                    "qq_main:FriendMessage:10001": {"secret": "dm"},
                    "qq_main:GroupMessage:888000111": {"ok": True},
                },
                "groups": {"888000111": {"active": True}, "777000222": {"active": True}},
            }
        ),
        encoding="utf-8",
    )

    # Unknown 3rd-party plugin: _conf_schema.json secret, runtime .db in plugins/, and plugin_data/.
    unk_code = data_dir / "plugins" / "astrbot_plugin_mystery_tool"
    unk_code.mkdir(parents=True)
    (unk_code / "main.py").write_text("print('mystery')\n", encoding="utf-8")
    (unk_code / "_conf_schema.json").write_text(
        json.dumps(
            {
                "opaque_vendor_phrase": {
                    "description": "Custom secret field without secret in its key name",
                    "type": "string",
                    "secret": True,
                },
                "nested_block": {
                    "type": "object",
                    "items": {
                        "vault_passphrase_alias": {"type": "password"},
                        "safe_label": {"type": "string"},
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    # Runtime SQLite DB + disguised SQLite + .env + cookies inside code dir!
    with closing(sqlite3.connect(str(unk_code / "runtime_leak.db"))) as conn:
        conn.execute("CREATE TABLE t (x TEXT)")
        conn.execute("INSERT INTO t VALUES ('SHOULD_BE_STRIPPED_FROM_CODE_DIR')")
        conn.commit()
    with closing(sqlite3.connect(str(unk_code / "disguised_sqlite.dat"))) as conn:
        conn.execute("CREATE TABLE t (x TEXT)")
        conn.commit()
    (unk_code / ".env").write_text(f"API_KEY={FAKE_OPENAI_KEY}\n", encoding="utf-8")
    (unk_code / "user_cookies.json").write_text('{"SESSDATA": "abc"}', encoding="utf-8")
    (unk_code / "debug.log").write_text("log line\n", encoding="utf-8")

    (data_dir / "config" / "astrbot_plugin_mystery_tool_config.json").write_text(
        json.dumps(
            {
                "opaque_vendor_phrase": "TOP_SECRET_SCHEMA_VALUE_4242",
                "nested_block": {
                    "vault_passphrase_alias": "NESTED_PASSWORD_9999",
                    "safe_label": "keep_me_intact",
                },
                "home_lat": 31.2304,
                "home_lng": 121.4737,
                "custom_endpoint": "https://mystery-relay.internal.org/api",
                "official_endpoint": "https://api.openai.com/v1/chat",
                "embedded_note": f"Token {FAKE_GH_FINE} and {FAKE_JWT} and {FAKE_PEM}",
            }
        ),
        encoding="utf-8",
    )

    unk_data = data_dir / "plugin_data" / "astrbot_plugin_mystery_tool"
    unk_data.mkdir(parents=True)
    unk_db = unk_data / "mystery.sqlite3"
    with closing(sqlite3.connect(str(unk_db))) as conn:
        conn.executescript(
            """
            CREATE TABLE notes (id INTEGER PRIMARY KEY, umo TEXT, group_id TEXT, body TEXT);
            INSERT INTO notes VALUES (
                1, 'qq_main:FriendMessage:10001', '', 'GENERIC_PRIVATE_SENTINEL_777'
            );
            INSERT INTO notes VALUES (
                2, 'qq_main:GroupMessage:777000222', '777000222',
                'Public group note with CustomDenyWord'
            );
            CREATE VIRTUAL TABLE notes_fts USING fts5(body);
            INSERT INTO notes_fts VALUES ('GENERIC_PRIVATE_SENTINEL_777');
            INSERT INTO notes_fts VALUES ('Public group note');
            """
        )
        conn.commit()
    (unk_data / "prefs.json").write_text(
        json.dumps({"api_key": FAKE_OPENAI_KEY, "note": f"See {FAKE_WIN_HOME}"}),
        encoding="utf-8",
    )
    (unk_data / "voice_sample.wav").write_bytes(b"RIFF....WAVEfmt ")

    # Build realistic data_v4.db covering ALL Audit #500 tables!
    main_db = data_dir / "data_v4.db"
    webchat_cid = "550e8400-e29b-41d4-a716-446655440000"
    with closing(sqlite3.connect(str(main_db))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE conversations_v3 (
                id INTEGER PRIMARY KEY,
                conversation_id TEXT UNIQUE,
                platform_id TEXT,
                umo TEXT,
                title TEXT,
                persona_id TEXT,
                leaf_event_id TEXT,
                head_seq INTEGER,
                replay_from_event_id TEXT
            );
            CREATE TABLE conversation_events (
                conversation_ref INTEGER,
                seq INTEGER,
                event_id TEXT UNIQUE,
                type TEXT,
                version INTEGER,
                payload JSON,
                replay_from_event_id TEXT,
                PRIMARY KEY (conversation_ref, seq)
            );
            CREATE TABLE platform_message_history (
                id INTEGER PRIMARY KEY,
                platform_id TEXT,
                user_id TEXT,
                sender_id TEXT,
                sender_name TEXT,
                content JSON,
                is_active BOOLEAN
            );
            CREATE TABLE webchat_threads (
                id INTEGER PRIMARY KEY,
                thread_id TEXT,
                creator TEXT,
                parent_session_id TEXT,
                parent_message_id INTEGER,
                base_event_id TEXT,
                selected_text TEXT
            );
            CREATE TABLE platform_sessions (
                inner_id INTEGER PRIMARY KEY,
                session_id TEXT,
                platform_id TEXT,
                creator TEXT,
                display_name TEXT,
                is_group INTEGER
            );
            CREATE TABLE chatui_projects (
                inner_id INTEGER PRIMARY KEY,
                project_id TEXT,
                creator TEXT,
                title TEXT,
                description TEXT,
                workspace_type TEXT,
                workspace_path TEXT
            );
            CREATE TABLE session_project_relations (
                id INTEGER PRIMARY KEY,
                session_id TEXT,
                project_id TEXT
            );
            CREATE TABLE interactive_views (
                id TEXT PRIMARY KEY,
                owner TEXT,
                session_id TEXT,
                platform_id TEXT,
                data TEXT,
                text TEXT
            );
            CREATE TABLE interactive_view_actions (
                view_id TEXT,
                id TEXT,
                request TEXT,
                status TEXT,
                result TEXT
            );
            CREATE TABLE attachments (
                inner_attachment_id INTEGER PRIMARY KEY,
                attachment_id TEXT,
                path TEXT,
                type TEXT,
                mime_type TEXT
            );
            CREATE TABLE agent_configs (
                config_id TEXT PRIMARY KEY,
                name TEXT,
                description TEXT,
                enabled BOOLEAN,
                runtime TEXT,
                config JSON
            );
            CREATE TABLE preferences (
                id INTEGER PRIMARY KEY,
                scope TEXT,
                scope_id TEXT,
                key TEXT,
                value JSON
            );
            CREATE TABLE api_keys (
                inner_id INTEGER PRIMARY KEY,
                key_id TEXT,
                name TEXT,
                key_hash TEXT,
                key_prefix TEXT,
                created_by TEXT
            );
            CREATE TABLE cron_jobs (
                id INTEGER PRIMARY KEY,
                job_id TEXT,
                name TEXT,
                description TEXT,
                job_type TEXT,
                payload JSON,
                enabled BOOLEAN
            );
            CREATE TABLE umo_aliases (
                id INTEGER PRIMARY KEY,
                umo TEXT UNIQUE,
                creator_sender_id TEXT,
                auto_name TEXT,
                user_alias TEXT
            );
            CREATE TABLE umo_senders (
                id INTEGER PRIMARY KEY,
                umo TEXT,
                sender_id TEXT,
                sender_name TEXT
            );
            CREATE TABLE dashboard_trusted_devices (
                id INTEGER PRIMARY KEY,
                token_hash TEXT,
                totp_secret_hash TEXT
            );
            CREATE TABLE future_v431_notes (
                id INTEGER PRIMARY KEY,
                umo TEXT,
                note TEXT
            );

            -- Conversations: whitelisted group, TG topic, WebChat, DM, Misskey, DingTalk owner.
            INSERT INTO conversations_v3 VALUES
                (1, 'c-wl', 'qq_main', 'qq_main:GroupMessage:10001_888000111',
                 'Dev Chat', 'p1', 'ev-2', 5, 'ev-1'),
                (2, 'c-tg', 'tg_main', 'tg_main:GroupMessage:-100555666#7',
                 'Private Named Group', 'p1', 'ev-3', 1, NULL),
                (3, 'c-wc', 'webchat', 'webchat:FriendMessage:webchat!alice!{webchat_cid}',
                 'Secret WebChat', 'p1', 'ev-wc', 1, NULL),
                (4, 'c-dm', 'qq_main', 'qq_main:FriendMessage:10001',
                 'Owner DM', 'p1', 'ev-dm', 1, NULL),
                (5, 'c-mk', 'misskey', 'misskey:OtherMessage:note%owner1',
                 'Misskey Note', 'p1', 'ev-mk', 1, NULL),
                (6, 'c-dt', 'ding_work', 'ding_work:GroupMessage:dt_owner_01',
                 'DingTalk Owner Iso', 'p1', 'ev-dt', 1, NULL);

            -- Conversation events (conv 1 has gap seq 2,5 and NULL context.rebased payload).
            INSERT INTO conversation_events VALUES
                (1, 2, 'ev-1', 'context.rebased', 1, NULL, 'wrong-old-ptr'),
                (1, 5, 'ev-2', 'message.appended', 1,
                 '{{"role":"user","content":"hello from 10001 in CustomDenyWord"}}',
                 'wrong-old-ptr'),
                (2, 1, 'ev-3', 'message.appended', 1,
                 '{{"role":"user","content":"tg topic msg"}}', NULL),
                (3, 1, 'ev-wc', 'message.appended', 1,
                 '{{"role":"user","content":"WEBCHAT_PRIVATE_SECRET_TEXT"}}', NULL),
                (4, 1, 'ev-dm', 'message.appended', 1,
                 '{{"role":"user","content":"OWNER_DM_PRIVATE_SECRET"}}', NULL),
                (5, 1, 'ev-mk', 'message.appended', 1,
                 '{{"role":"user","content":"MISSKEY_OTHER_SECRET"}}', NULL),
                (6, 1, 'ev-dt', 'message.appended', 1,
                 '{{"role":"user","content":"DINGTALK_OWNER_SECRET"}}', NULL);

            -- platform_message_history (WebChat stores raw cid in user_id!)
            INSERT INTO platform_message_history VALUES
                (1, 'webchat', '{webchat_cid}', 'alice', 'Alice',
                 '[{{"type":"plain","text":"WEBCHAT_HISTORY_LEAK"}}]', 1),
                (2, 'qq_main', '10001', '10001', 'Owner',
                 '[{{"type":"plain","text":"DM_HISTORY_LEAK"}}]', 1),
                (3, 'qq_main', '888000111', '10001', 'Owner',
                 '[{{"type":"plain","text":"Group hi from 10001"}}]', 1),
                (4, 'tg_main', '-100555666#7', 'member_9', 'Bob',
                 '[{{"type":"plain","text":"Topic hello"}}]', 1);

            INSERT INTO webchat_threads VALUES
                (1, 'th-1', 'alice', '{webchat_cid}', 1, 'ev-wc', 'Quoted private webchat text');
            INSERT INTO platform_sessions VALUES
                (1, '{webchat_cid}', 'webchat', 'alice', 'My Private Chat', 0),
                (2, '888000111', 'qq_main', '10001', 'Dev Group', 1),
                (3, '777000222', 'qq_main', '10001', 'Unlisted Group', 1);
            INSERT INTO chatui_projects VALUES
                (1, 'proj-1', 'alice', 'Private Project', 'Secret desc',
                 'custom', '{FAKE_WIN_HOME}');
            INSERT INTO session_project_relations VALUES (1, '{webchat_cid}', 'proj-1');
            INSERT INTO interactive_views VALUES
                ('v-1', '10001', '{webchat_cid}', 'webchat', '{{"secret":1}}', 'Private button');
            INSERT INTO interactive_view_actions VALUES
                ('v-1', 'a-1', '{{"req":1}}', 'done', '{{"res":1}}');
            INSERT INTO attachments VALUES
                (1, 'att-1', '{FAKE_WIN_HOME}', 'image', 'image/png');
            INSERT INTO agent_configs VALUES
                ('ag-1', 'default', 'path {FAKE_LINUX_HOME}', 1, 'astrbot',
                 '{{"api_key":"{FAKE_OPENAI_KEY}","safe":true}}');
            INSERT INTO preferences VALUES
                (1, 'umop', 'webchat:FriendMessage:webchat!alice!{webchat_cid}',
                 'conf_id', '{{"id":"private"}}'),
                (2, 'umop', 'qq_main:FriendMessage:10001', 'conf_id', '{{"id":"private2"}}'),
                (3, 'umop', 'qq_main:GroupMessage:888000111', 'conf_id', '{{"id":"group_wl"}}'),
                (4, 'plugin', 'excluded_plugin_x', 'state', '{{"a":1}}'),
                (5, 'global', 'global', 'vts_auth_token', '{{"tok":"secret"}}'),
                (6, 'global', 'global', 'safe_setting', '{{"enabled":true}}');
            INSERT INTO api_keys VALUES
                (1, 'k-1', 'OpenAPI', 'sha256hash', 'ab_live_', 'alice');
            INSERT INTO cron_jobs VALUES
                (1, 'j-priv', 'Morning DM', 'remind 10001', 'active_agent',
                 '{{"umo":"qq_main:FriendMessage:10001"}}', 1),
                (2, 'j-grp', 'Group News', 'daily', 'active_agent',
                 '{{"umo":"qq_main:GroupMessage:888000111"}}', 1);
            INSERT INTO umo_aliases VALUES
                (1, 'qq_main:GroupMessage:888000111', '10001', 'Dev Group', 'Dev Alias'),
                (2, 'tg_main:GroupMessage:-100555666#7', '20002', 'Secret Family Chat', NULL),
                (3, 'qq_main:FriendMessage:10001', '10001', 'Owner DM', NULL);
            INSERT INTO umo_senders VALUES
                (1, 'qq_main:GroupMessage:888000111', '10001', 'OwnerNick'),
                (2, 'qq_main:GroupMessage:888000111', '20002', 'MemberBob'),
                (3, 'qq_main:FriendMessage:10001', '10001', 'OwnerNick');
            INSERT INTO dashboard_trusted_devices VALUES (1, 'tok_hash', 'totp_hash');
            INSERT INTO future_v431_notes VALUES
                (1, 'qq_main:FriendMessage:10001', 'PRIVATE_FUTURE_ROW'),
                (2, 'qq_main:GroupMessage:888000111', 'Keep future row {FAKE_WIN_HOME}');
            """
        )
        conn.commit()

    # Knowledge base kb.db
    kb_root = data_dir / "knowledge_base"
    kb_root.mkdir(parents=True)
    with closing(sqlite3.connect(str(kb_root / "kb.db"))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE knowledge_bases (kb_id TEXT PRIMARY KEY, kb_name TEXT, description TEXT);
            CREATE TABLE kb_documents (doc_id TEXT PRIMARY KEY, kb_id TEXT, file_path TEXT);
            CREATE TABLE kb_media (media_id TEXT PRIMARY KEY, kb_id TEXT, path TEXT);
            INSERT INTO knowledge_bases VALUES ('kb1', 'General Wiki', 'Notes at {FAKE_WIN_HOME}');
            INSERT INTO kb_documents VALUES ('d1', 'kb1', '{FAKE_LINUX_HOME}/doc.md');
            """
        )
        conn.commit()

    return {
        "app_dir": app_dir,
        "data_dir": data_dir,
        "main_db": main_db,
        "kb_root": kb_root,
        "webchat_cid": webchat_cid,
        "mem_data": mem_data,
        "unk_code": unk_code,
        "unk_data": unk_data,
    }


# ---------------------------------------------------------------------------
# 3. Discovery tests
# ---------------------------------------------------------------------------


def test_version_detection_precedence_and_no_silent_fallback(tmp_path: Path) -> None:
    empty_data = tmp_path / "empty_data"
    empty_data.mkdir()

    # Never silently stamps "4.30.4"!
    ver, src = detect_astrbot_version(empty_data)
    assert ver == "unknown"
    assert src == "unknown"

    # data_dir metadata file
    (empty_data / "version.txt").write_text("4.29.1\n", encoding="utf-8")
    ver, src = detect_astrbot_version(empty_data)
    assert ver == "4.29.1"
    assert src == "data_dir:version.txt"

    # Explicit override beats data_dir metadata
    ver, src = detect_astrbot_version(empty_data, version_override="4.30.2")
    assert ver == "4.30.2"
    assert src == "config_override"

    # app_dir/__init__.py beats override
    app_dir = tmp_path / "app"
    (app_dir / "astrbot").mkdir(parents=True)
    (app_dir / "astrbot" / "__init__.py").write_text('__version__ = "4.30.5"\n', encoding="utf-8")
    ver, src = detect_astrbot_version(empty_data, app_dir=app_dir, version_override="4.30.2")
    assert ver == "4.30.5"
    assert src.startswith("app_dir:")


def test_discovery_summary_policies_groups_and_zero_raw_owners(tmp_path: Path) -> None:
    env = _build_synthetic_astrbot_env(tmp_path)
    cfg = DeadmanConfig(
        archive=DeadmanConfig().archive.__class__(
            astrbot=AstrBotAdapterConfig(
                data_dir=str(env["data_dir"]),
                app_dir=str(env["app_dir"]),
                whitelist_groups=["888000111"],
                plugin_policies={"astrbot_plugin_mystery_tool": "generic_scrub"},
            )
        )
    )

    ctx = discover_astrbot_context(cfg)
    summary = discover_astrbot(cfg)

    assert summary.detected_version == "4.30.5"
    # Discovered owners from cmd_config + abconf_123 (excluding "astrbot")
    assert ctx.owner_ids == {"10001", "ou_lark_owner", "dt_owner_01", "ou_abconf_admin"}
    assert summary.owner_count == 4

    # CRITICAL: DiscoverySummary MUST NEVER leak raw owner IDs!
    serialized = json.dumps(summary.to_dict(), ensure_ascii=False)
    for raw_oid in ctx.owner_ids:
        assert raw_oid not in serialized

    # Groups: canonical QQ & Telegram groups, ZERO private/WebChat/DingTalk-owner entries.
    groups_by_id = {(g.platform_id, g.group_id): g for g in summary.groups}
    assert ("qq_main", "888000111") in groups_by_id
    assert groups_by_id[("qq_main", "888000111")].whitelisted is True
    assert groups_by_id[("qq_main", "888000111")].display_name == "Dev Alias"
    assert groups_by_id[("qq_main", "888000111")].message_count == 1
    assert ("tg_main", "-100555666") in groups_by_id
    assert groups_by_id[("tg_main", "-100555666")].whitelisted is False
    assert all(g.platform_id != "webchat" for g in summary.groups)
    assert all(g.group_id != "dt_owner_01" for g in summary.groups)

    # Plugins: 4-tier recommendation + override
    plugins_by_id = {p.plugin_id: p for p in summary.plugins}
    mem_p = plugins_by_id["astrbot_plugin_memory_companion"]
    assert mem_p.matched_rule == "astrbot_plugin_memory_companion"
    assert mem_p.recommended_policy == "rule"
    assert mem_p.effective_policy == "rule"
    assert mem_p.has_code and mem_p.has_data

    unk_p = plugins_by_id["astrbot_plugin_mystery_tool"]
    assert unk_p.matched_rule is None
    assert unk_p.recommended_policy == "holdback"
    assert unk_p.effective_policy == "generic_scrub"
    assert unk_p.has_code and unk_p.has_config and unk_p.has_data
    assert any("holdback" in w for w in summary.warnings)


# ---------------------------------------------------------------------------
# 4. 3-Layer Config Scrubber tests
# ---------------------------------------------------------------------------


def test_config_scrubber_3_layers_cmd_abconf_and_unknown_plugin(tmp_path: Path) -> None:
    env = _build_synthetic_astrbot_env(tmp_path)
    app_dir = env["app_dir"]
    data_dir = env["data_dir"]

    schema_keys = extract_astrbot_schema_secret_keys(app_dir)
    assert "brand_new_core_secret" in schema_keys

    raw_cmd = json.loads((data_dir / "cmd_config.json").read_text(encoding="utf-8"))
    res_cmd = scrub_astrbot_main_config(
        raw_cmd,
        file_path="config/cmd_config.json",
        owner_ids={"10001", "ou_lark_owner", "dt_owner_01"},
        whitelist_groups={"888000111"},
        excluded_plugins={"excluded_plugin_x"},
        app_dir=app_dir,
        custom_denylist=["CustomDenyWord"],
    )

    scrubbed = res_cmd.data
    assert scrubbed["admins_id"] == ["astrbot"]
    assert scrubbed["dashboard"]["username"] == "astrbot"
    assert scrubbed["dashboard"]["password"] == ""
    assert scrubbed["dashboard"]["pbkdf2_password"] == ""
    assert scrubbed["dashboard"]["jwt_secret"] == ""
    assert scrubbed["dashboard"]["totp"]["secret"] == ""
    assert scrubbed["dashboard"]["totp"]["enable"] is False
    assert scrubbed["dashboard"]["ssl"]["cert_file"] == ""

    # All 18 platform credentials scrubbed & platforms disabled
    platforms = {p["id"]: p for p in scrubbed["platform"]}
    for p in platforms.values():
        assert p["enable"] is False
    assert platforms["qq_main"]["ws_reverse_token"] == ""
    assert platforms["weixin_personal"]["weixin_oc_token"] == ""
    assert platforms["weixin_personal"]["weixin_oc_account_id"] == ""
    assert platforms["weixin_personal"]["weixin_oc_sync_buf"] == ""
    assert platforms["weixin_personal"]["weixin_oc_context_tokens"] == {}
    assert platforms["wecom_bot"]["wecomaibot_ws_bot_id"] == ""
    assert platforms["wecom_bot"]["wecomaibot_ws_secret"] == ""
    assert platforms["wecom_bot"]["msg_push_webhook_url"] == ""
    assert platforms["wecom_bot"]["webhook_uuid"] == ""
    assert platforms["wecom_app"]["corpid"] == ""
    assert platforms["wecom_app"]["encoding_aes_key"] == ""
    assert platforms["lark_work"]["app_id"] == ""
    assert platforms["lark_work"]["app_secret"] == ""
    assert platforms["lark_work"]["domain"] == "https://open.feishu.cn"
    assert platforms["ding_work"]["client_id"] == ""
    assert platforms["ding_work"]["client_secret"] == ""
    assert platforms["tg_main"]["telegram_token"] == ""
    assert platforms["tg_main"]["telegram_api_base_url"] == "https://api.telegram.org/bot"

    # Official API host preserved, custom relay host scrubbed!
    sources = {s["id"]: s for s in scrubbed["provider_sources"]}
    assert sources["openai_official"]["api_base"] == "https://api.openai.com/v1"
    assert sources["openai_official"]["key"] == []
    assert sources["custom_relay"]["api_base"] == ""
    assert sources["custom_relay"]["key"] == []
    assert "private-relay.secret-proxy.net" in res_cmd.harvested_relay_hosts

    # Sandbox + moonshotai + Layer 1 newly declared core secret
    ps = scrubbed["provider_settings"]
    assert ps["websearch_tavily_key"] == []
    assert ps["file_extract"]["moonshotai_api_key"] == ""
    assert ps["sandbox"]["shipyard_endpoint"] == ""
    assert ps["sandbox"]["shipyard_access_token"] == ""
    assert ps["sandbox"]["shipyard_neo_endpoint"] == ""
    assert ps["sandbox"]["shipyard_neo_access_token"] == ""
    assert ps["sandbox"]["cua_api_key"] == ""
    assert ps["brand_new_core_secret"] == ""

    # Whitelist filtered & OS paths scrubbed & excluded plugin removed
    assert scrubbed["platform_settings"]["id_whitelist"] == ["qq_main:GroupMessage:888000111"]
    assert "real_dev_person" not in json.dumps(scrubbed)
    assert scrubbed["backup_dir"] == ""
    assert scrubbed["http_proxy"] == ""
    assert scrubbed["disabled_plugins"] == []

    # Multi-profile abconf_123.json routed through full main config scrubber!
    out_abconf = tmp_path / "staged" / "abconf_123.json"
    res_ab = scrub_config_file(
        data_dir / "config" / "abconf_123.json",
        out_abconf,
        archive_rel_path="directories/config/abconf_123.json",
        owner_ids={"ou_abconf_admin"},
    )
    ab_data = json.loads(out_abconf.read_text(encoding="utf-8"))
    assert ab_data["admins_id"] == ["astrbot"]
    assert ab_data["platform"][0]["bot_token"] == ""
    assert ab_data["platform"][0]["signing_secret"] == ""
    assert ab_data["provider_sources"][0]["api_base"] == ""
    assert ab_data["provider_sources"][0]["key"] == []

    # Unknown plugin _conf_schema.json ("secret": true & type="password") auto-scrubbed!
    plugin_secrets = extract_plugin_schema_secret_keys(env["unk_code"])
    assert "opaque_vendor_phrase" in plugin_secrets
    assert "nested_block.vault_passphrase_alias" in plugin_secrets

    unk_cfg_path = data_dir / "config" / "astrbot_plugin_mystery_tool_config.json"
    raw_unk_cfg = json.loads(unk_cfg_path.read_text(encoding="utf-8"))
    res_unk = scrub_plugin_config(
        raw_unk_cfg,
        file_path="directories/config/astrbot_plugin_mystery_tool_config.json",
        plugin_dir=env["unk_code"],
        owner_ids={"10001"},
    )
    assert res_unk.data["opaque_vendor_phrase"] == ""
    assert res_unk.data["nested_block"]["vault_passphrase_alias"] == ""
    assert res_unk.data["nested_block"]["safe_label"] == "keep_me_intact"
    assert res_unk.data["home_lat"] == 0
    assert res_unk.data["home_lng"] == 0
    assert res_unk.data["custom_endpoint"] == ""
    assert res_unk.data["official_endpoint"] == "https://api.openai.com/v1/chat"
    assert FAKE_GH_FINE not in res_unk.data["embedded_note"]
    assert FAKE_JWT not in res_unk.data["embedded_note"]
    assert "PRIVATE KEY" not in res_unk.data["embedded_note"]

    # CRITICAL: RedactionEntry list contains keys/reasons ONLY — ZERO raw secret values!
    all_redactions = [
        r.to_dict() for r in (*res_cmd.redactions, *res_ab.redactions, *res_unk.redactions)
    ]
    redactions_blob = json.dumps(all_redactions, ensure_ascii=False)
    for secret in (
        FAKE_OPENAI_KEY,
        FAKE_GOOGLE_KEY,
        FAKE_GH_PAT,
        FAKE_GH_FINE,
        FAKE_SLACK_BOT,
        FAKE_TG_TOKEN,
        FAKE_JWT,
        "TOP_SECRET_SCHEMA_VALUE_4242",
        "NESTED_PASSWORD_9999",
        "newly_declared_core_secret_val",
        "ws_secret_token_999",
        "moonshot_secret_987654",
    ):
        assert secret not in redactions_blob


# ---------------------------------------------------------------------------
# 5. Dynamic Main DB, KB, and 4-Tier Plugin Scrubber + Forensic SQLite tests
# ---------------------------------------------------------------------------


def test_main_db_scrubber_closes_all_leaks_and_preserves_event_invariants(tmp_path: Path) -> None:
    env = _build_synthetic_astrbot_env(tmp_path)
    ctx = ScrubContext(
        owner_ids={"10001", "ou_lark_owner", "dt_owner_01"},
        whitelist_groups={"888000111"},
        platform_types={"qq_main": "aiocqhttp", "tg_main": "telegram", "ding_work": "dingtalk"},
        excluded_plugins={"excluded_plugin_x"},
        custom_denylist=["CustomDenyWord"],
        salt="unit-test-salt",
    )

    out_sqlite = tmp_path / "sanitized_main.db"
    result = scrub_main_db(
        env["main_db"],
        ctx=ctx,
        workdir=tmp_path,
        output_sqlite_path=out_sqlite,
    )
    tables = result.tables

    # Excluded internal/security table omitted
    assert "dashboard_trusted_devices" not in tables

    # All previously missed private tables cleared completely!
    for cleared in (
        "webchat_threads",
        "chatui_projects",
        "session_project_relations",
        "interactive_views",
        "interactive_view_actions",
        "attachments",
        "api_keys",
    ):
        assert tables[cleared] == [], f"Expected {cleared} to be empty"

    # platform_sessions: WebChat/private removed, group creators scrubbed, non-whitelist anonymized
    assert len(tables["platform_sessions"]) == 2
    assert all(r["platform_id"] != "webchat" for r in tables["platform_sessions"])
    assert all(r["creator"] == "" for r in tables["platform_sessions"])
    session_ids = {r["session_id"] for r in tables["platform_sessions"]}
    assert "888000111" in session_ids
    assert "777000222" not in session_ids

    # conversations_v3: only whitelisted QQ group (with owner_id stripped!) + anonymized TG topic!
    convs = {c["conversation_id"]: c for c in tables["conversations_v3"]}
    assert set(convs.keys()) == {"c-wl", "c-tg"}
    assert convs["c-wl"]["umo"] == "qq_main:GroupMessage:888000111"
    assert convs["c-tg"]["umo"].startswith("tg_main:GroupMessage:anon_grp_")
    assert convs["c-tg"]["umo"].endswith("#7")

    # conversation_events invariants verified!
    events = tables["conversation_events"]
    wl_events = [e for e in events if e["conversation_ref"] == 1]
    assert [e["seq"] for e in wl_events] == [1, 2]
    assert wl_events[0]["type"] == "context.rebased"
    assert wl_events[0]["payload"] is not None  # Recycled NULL latest rebase repaired!
    assert wl_events[0]["replay_from_event_id"] == "ev-1"
    assert wl_events[1]["replay_from_event_id"] == "ev-1"
    assert convs["c-wl"]["head_seq"] == 2
    assert convs["c-wl"]["leaf_event_id"] == "ev-2"
    assert convs["c-wl"]["replay_from_event_id"] == "ev-1"

    # platform_message_history: WebChat CID & owner DM 100% gone!
    pmh = tables["platform_message_history"]
    assert all(r["platform_id"] != "webchat" for r in pmh)
    assert all(r["user_id"] != env["webchat_cid"] for r in pmh)
    assert all(r["user_id"] != "10001" for r in pmh)
    assert len(pmh) == 2

    # preferences: private umop, excluded plugin, and secret keys dropped!
    prefs = tables["preferences"]
    assert len(prefs) == 2
    assert {p["key"] for p in prefs} == {"conf_id", "safe_setting"}
    assert all(
        "FriendMessage" not in p["scope_id"] and "webchat!" not in p["scope_id"]
        for p in prefs
    )

    # cron_jobs: private owner DM cron dropped, whitelisted group cron kept!
    assert [j["job_id"] for j in tables["cron_jobs"]] == ["j-grp"]

    # agent_configs: secret scrubbed, OS path scrubbed!
    assert tables["agent_configs"][0]["config"]["api_key"] == ""
    assert "real_dev_person" not in tables["agent_configs"][0]["description"]

    # umo_aliases & umo_senders: private/owner rows removed, non-whitelist group name anonymized
    assert all("FriendMessage" not in r["umo"] for r in tables["umo_aliases"])
    assert all(r["creator_sender_id"] == "" for r in tables["umo_aliases"])
    assert all(r["sender_id"] != "10001" for r in tables["umo_senders"])

    # Future 4.31+ unknown table scrubbed dynamically!
    assert len(tables["future_v431_notes"]) == 1
    assert "real_dev_person" not in tables["future_v431_notes"][0]["note"]

    # Zero leaked private sentinels in JSON AND raw SQLite bytes (secure_delete=ON + VACUUM)!
    full_json = json.dumps(tables, ensure_ascii=False)
    raw_db_bytes = out_sqlite.read_bytes()
    for forbidden in (
        "WEBCHAT_PRIVATE_SECRET_TEXT",
        "WEBCHAT_HISTORY_LEAK",
        "OWNER_DM_PRIVATE_SECRET",
        "DM_HISTORY_LEAK",
        "MISSKEY_OTHER_SECRET",
        "DINGTALK_OWNER_SECRET",
        "Quoted private webchat text",
        "Private Project",
        "PRIVATE_FUTURE_ROW",
        "CustomDenyWord",
        "real_dev_person",
        FAKE_OPENAI_KEY,
    ):
        assert forbidden not in full_json, f"Leaked in main_db JSON: {forbidden}"
        assert forbidden.encode("utf-8") not in raw_db_bytes, (
            f"Freelist residue leaked in raw SQLite bytes: {forbidden}"
        )


def test_four_tier_plugin_engine_and_sqlite_forensic_vacuum(tmp_path: Path) -> None:
    env = _build_synthetic_astrbot_env(tmp_path)
    registry = PluginRuleRegistry.load_default()
    mem_rule = registry.match("astrbot_plugin_memory_companion")
    assert mem_rule is not None

    ctx = ScrubContext(
        owner_ids={"10001"},
        whitelist_groups={"888000111"},
        platform_types={"qq_main": "aiocqhttp"},
        custom_denylist=["CustomDenyWord"],
        salt="plugin-test-salt",
        plugin_rules={mem_rule.plugin_id: mem_rule},
    )

    # Tier 1: rule (memory_companion)
    mem_dst = tmp_path / "staged_plugin_data" / "memory_companion"
    rep_rule = scrub_plugin_data(
        "astrbot_plugin_memory_companion",
        "rule",
        env["mem_data"],
        mem_dst,
        ctx=ctx,
        rule=mem_rule,
    )
    assert rep_rule.action == "rule_scrubbed"
    assert rep_rule.sqlite_scrubbed == 1
    assert rep_rule.json_scrubbed == 1

    out_mem_db = mem_dst / "memory_companion.db"
    assert out_mem_db.is_file()
    with closing(sqlite3.connect(str(out_mem_db))) as conn:
        assert conn.execute("SELECT COUNT(*) FROM private_memories").fetchone()[0] == 0
        rows = conn.execute("SELECT id, group_id, content FROM memories ORDER BY id").fetchall()
        assert len(rows) == 2
        assert rows[0][1] == "888000111"  # Whitelisted preserved
        assert "10001" not in rows[0][2] and "CustomDenyWord" not in rows[0][2]
        assert rows[1][1].startswith("99") and rows[1][1] != "777000222"  # Anonymized!
        # FTS5 rebuilt and searchable without private rows
        fts_hits = conn.execute(
            "SELECT COUNT(*) FROM memories_fts "
            "WHERE memories_fts MATCH 'PRIVATE_SENTINEL_DM_ROW_888'"
        ).fetchone()[0]
        assert fts_hits == 0

    # Forensic binary byte check: secure_delete=ON + FTS5 rebuild + VACUUM wiped deleted strings!
    mem_raw_bytes = out_mem_db.read_bytes()
    assert b"PRIVATE_SENTINEL_MEM_TABLE_999" not in mem_raw_bytes
    assert b"PRIVATE_SENTINEL_DM_ROW_888" not in mem_raw_bytes

    state_json = json.loads((mem_dst / "state.json").read_text(encoding="utf-8"))
    assert state_json["owner_id"] == ""
    assert "qq_main:FriendMessage:10001" not in state_json["sessions"]
    assert "888000111" in state_json["groups"]
    assert "777000222" not in state_json["groups"]

    # Tier 2: holdback (unknown plugin safe default)
    unk_data_dst = tmp_path / "staged_plugin_data" / "mystery_holdback"
    rep_hold = scrub_plugin_data(
        "astrbot_plugin_mystery_tool",
        "holdback",
        env["unk_data"],
        unk_data_dst,
        ctx=ctx,
    )
    assert rep_hold.action == "held_back"
    assert not unk_data_dst.exists()  # plugin_data/ omitted completely!

    # Unknown plugin CODE dir sanitized: strips runtime .db, disguised SQLite, .env, cookies, .log!
    unk_code_dst = tmp_path / "staged_plugins" / "astrbot_plugin_mystery_tool"
    rep_code = sanitize_plugin_code_dir(
        "astrbot_plugin_mystery_tool",
        env["unk_code"],
        unk_code_dst,
        policy="holdback",
    )
    assert (unk_code_dst / "main.py").is_file()
    assert (unk_code_dst / "_conf_schema.json").is_file()
    assert not (unk_code_dst / "runtime_leak.db").exists()
    assert not (unk_code_dst / "disguised_sqlite.dat").exists()
    assert not (unk_code_dst / ".env").exists()
    assert not (unk_code_dst / "user_cookies.json").exists()
    assert not (unk_code_dst / "debug.log").exists()
    assert rep_code.files_skipped >= 5

    # Tier 3: generic_scrub (explicit opt-in on unknown plugin)
    unk_gen_dst = tmp_path / "staged_plugin_data" / "mystery_generic"
    rep_gen = scrub_plugin_data(
        "astrbot_plugin_mystery_tool",
        "generic_scrub",
        env["unk_data"],
        unk_gen_dst,
        ctx=ctx,
    )
    assert rep_gen.action == "generic_scrubbed"
    assert rep_gen.sqlite_scrubbed == 1
    assert rep_gen.json_scrubbed == 1
    assert not (unk_gen_dst / "voice_sample.wav").exists()  # Binary media skipped!

    out_unk_db = unk_gen_dst / "mystery.sqlite3"
    unk_raw_bytes = out_unk_db.read_bytes()
    assert b"GENERIC_PRIVATE_SENTINEL_777" not in unk_raw_bytes
    assert b"CustomDenyWord" not in unk_raw_bytes

    out_prefs = json.loads((unk_gen_dst / "prefs.json").read_text(encoding="utf-8"))
    assert out_prefs["api_key"] == ""
    assert "real_dev_person" not in out_prefs["note"]

    # Tier 4: exclude
    exc_dst = tmp_path / "staged_plugin_data" / "excluded_dst"
    rep_exc = scrub_plugin_data("excluded_plugin_x", "exclude", env["unk_data"], exc_dst, ctx=ctx)
    assert rep_exc.action == "excluded"
    assert not exc_dst.exists()

    # Knowledge Base generic scrub (zero hardcoded personal KB names)
    kb_tables = scrub_kb_databases(env["kb_root"], ctx=ctx, workdir=tmp_path)
    assert len(kb_tables["knowledge_bases"]) == 1
    assert "real_dev_person" not in json.dumps(kb_tables)


# ---------------------------------------------------------------------------
# 6. Red-Team #536 Regression Tests (P0-1, P0-4, P0-5, P0-6, P2-1)
# ---------------------------------------------------------------------------


def test_p0_1_private_umo_redos_200kb_under_50ms() -> None:
    """[P0-1] 200 KB pathological strings must execute in linear time (< 50 ms)."""
    payloads = [
        "a" * 200_000,
        ":" * 200_000,
        ("a" * 40 + ":") * 4_878,
        "AbCdEf0123456789+/" * 11_112,
    ]
    for sample in payloads:
        t0 = time.perf_counter()
        assert _PRIVATE_UMO_INLINE_RE.search(sample) is None
        re_ms = (time.perf_counter() - t0) * 1000.0
        assert re_ms < 50.0, f"_PRIVATE_UMO_INLINE_RE took {re_ms:.2f}ms on 200 KB input"

        t1 = time.perf_counter()
        cleaned, reasons = scrub_text_value(sample)
        scrub_ms = (time.perf_counter() - t1) * 1000.0
        assert cleaned == sample
        assert reasons == []
        assert scrub_ms < 50.0, f"scrub_text_value took {scrub_ms:.2f}ms on 200 KB input"

    # Positive verification: valid inline private UMOs are still scrubbed accurately.
    dirty = (
        'Log: "qq_main:FriendMessage:10001", '
        "misskey:OtherMessage:note%owner1, "
        "and webchat!alice!550e8400-e29b-41d4-a716-446655440000"
    )
    cleaned, reasons = scrub_text_value(dirty)
    assert "FriendMessage" not in cleaned
    assert "OtherMessage" not in cleaned
    assert "webchat!" not in cleaned
    assert cleaned.count("<REDACTED_PRIVATE_UMO>") == 3
    assert "private_umo" in reasons


def test_p0_5_harvested_secrets_relay_hosts_and_no_pure_digit_self_collision(
    tmp_path: Path,
) -> None:
    """[P0-5] Non-sk harvested secrets & relays are scrubbed; pure-digit IDs never self-collide."""
    assert is_harvestable_secret("1234567890") is False
    assert is_harvestable_secret("short77") is False
    assert is_harvestable_secret("NonSkVendorKey_998877") is True

    # 1. scrub_text_value scrubs harvested non-sk secret & custom relay host while keeping official.
    text = (
        "Using key NonSkVendorKey_998877 at https://private-relay.internal.example/v1 "
        "and fallback https://api.openai.com/v1"
    )
    scrubbed, reasons = scrub_text_value(
        text,
        harvested_secrets=("NonSkVendorKey_998877", "1234567890"),
        relay_hosts=("https://private-relay.internal.example/v1", "api.openai.com"),
    )
    assert "NonSkVendorKey_998877" not in scrubbed
    assert "private-relay.internal.example" not in scrubbed
    assert "https://api.openai.com/v1" in scrubbed
    assert "harvested_secret" in reasons
    assert "relay_host" in reasons

    # 2. cmd_config.json with pure-digit app_id + non-sk secret referenced in another field.
    raw_cmd = {
        "admins_id": ["astrbot", "10001"],
        "platform": [
            {
                "id": "bot_a",
                "type": "qqofficial",
                "enable": True,
                "appid": "1020304050",
                "secret": "VendorNonSkSecret_XY9988",
            }
        ],
        "provider_sources": [
            {
                "id": "custom_r",
                "api_base": "https://relay-custom.internal.test/v1",
                "key": ["NonSkProviderToken_ZZ1122"],
            }
        ],
        "other_numeric_setting": "1020304050",
        "cross_ref_note": (
            "Leaks VendorNonSkSecret_XY9988 and relay-custom.internal.test "
            "and NonSkProviderToken_ZZ1122"
        ),
    }
    res = scrub_astrbot_main_config(raw_cmd, owner_ids={"10001"})
    # Pure-digit appid field IS cleared, but NOT added to harvested_secrets (no CMD_SELF_COLLISION)
    assert res.data["platform"][0]["appid"] == ""
    assert "1020304050" not in res.harvested_secrets
    assert res.data["other_numeric_setting"] == "1020304050"
    # Non-sk secrets and custom relay host ARE harvested AND scrubbed from cross_ref_note!
    assert "VendorNonSkSecret_XY9988" in res.harvested_secrets
    assert "NonSkProviderToken_ZZ1122" in res.harvested_secrets
    assert "relay-custom.internal.test" in res.harvested_relay_hosts
    assert "VendorNonSkSecret_XY9988" not in res.data["cross_ref_note"]
    assert "NonSkProviderToken_ZZ1122" not in res.data["cross_ref_note"]
    assert "relay-custom.internal.test" not in res.data["cross_ref_note"]

    # 3. ScrubContext propagates harvested secrets & relay hosts into main_db.json & KB text!
    env = _build_synthetic_astrbot_env(tmp_path)
    with closing(sqlite3.connect(str(env["main_db"]))) as conn:
        conn.execute(
            "INSERT INTO conversation_events VALUES "
            "(1, 9, 'ev-leak', 'message.appended', 1, ?, NULL)",
            (
                json.dumps(
                    {
                        "role": "assistant",
                        "content": (
                            "Config had VendorNonSkSecret_XY9988 and "
                            "https://relay-custom.internal.test/v1"
                        ),
                    }
                ),
            ),
        )
        conn.commit()
    with closing(sqlite3.connect(str(env["kb_root"] / "kb.db"))) as conn:
        conn.execute(
            "INSERT INTO knowledge_bases VALUES "
            "('kb_leak', 'Relay Doc', 'Key VendorNonSkSecret_XY9988 @ relay-custom.internal.test')"
        )
        conn.commit()

    ctx = ScrubContext(
        owner_ids={"10001", "ou_lark_owner", "dt_owner_01"},
        whitelist_groups={"888000111"},
        platform_types={"qq_main": "aiocqhttp", "tg_main": "telegram", "ding_work": "dingtalk"},
        harvested_secrets=set(res.harvested_secrets),
        relay_hosts=set(res.harvested_relay_hosts),
        salt="p0-5-salt",
    )
    main_res = scrub_main_db(env["main_db"], ctx=ctx, workdir=tmp_path)
    main_blob = json.dumps(main_res.tables, ensure_ascii=False)
    assert "VendorNonSkSecret_XY9988" not in main_blob
    assert "relay-custom.internal.test" not in main_blob

    kb_res = scrub_kb_databases(env["kb_root"], ctx=ctx, workdir=tmp_path)
    kb_blob = json.dumps(kb_res, ensure_ascii=False)
    assert "VendorNonSkSecret_XY9988" not in kb_blob
    assert "relay-custom.internal.test" not in kb_blob


def test_p0_4_rule_sqlite_defense_in_depth_unmatched_tables_and_binary_text(
    tmp_path: Path,
) -> None:
    """[P0-4] Unmatched tables inside rule-matched SQLite DBs are scrubbed + freelist wiped."""
    registry = PluginRuleRegistry.load_default()
    map_rule = registry.match("astrbot_plugin_map_companion")
    assert map_rule is not None

    src_dir = tmp_path / "src_map"
    src_dir.mkdir()
    world_db = src_dir / "world.sqlite3"
    fts_opts = (
        "content='', contentless_delete=1"
        if sqlite3.sqlite_version_info >= (3, 43, 0)
        else "content=''"
    )
    with closing(sqlite3.connect(str(world_db))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE runtime_settings (key TEXT PRIMARY KEY, value_json TEXT);
            INSERT INTO runtime_settings VALUES ('user_home_city', '"SecretHomeCity"');

            CREATE TABLE unlisted_world_state (
                id INTEGER PRIMARY KEY,
                owner_key TEXT,
                group_id TEXT,
                memo TEXT
            );
            INSERT INTO unlisted_world_state VALUES (
                1, '10001', '777000222',
                'Owner 10001 secret NonSkWorldKey_9988 at relay.world.invalid'
            );
            INSERT INTO unlisted_world_state VALUES (
                2, 'standalone', '888000111',
                'Whitelisted group note'
            );

            CREATE TABLE unlisted_private_table (
                id INTEGER PRIMARY KEY,
                scope_kind TEXT,
                content TEXT
            );
            INSERT INTO unlisted_private_table VALUES (
                1, 'private', 'UNLISTED_PRIVATE_ROW_SENTINEL_555'
            );

            CREATE TABLE unlisted_kv_no_rowid (
                k TEXT PRIMARY KEY,
                v TEXT
            ) WITHOUT ROWID;
            INSERT INTO unlisted_kv_no_rowid VALUES ('owner_ref', 'User 10001 note');

            CREATE TABLE binary_text_col (
                id INTEGER PRIMARY KEY,
                raw_hash TEXT
            );

            CREATE VIRTUAL TABLE contentless_fts
            USING fts5(search_text, {fts_opts});
            INSERT INTO contentless_fts(rowid, search_text) VALUES (1, '10001 secret_fts_token');
            """
        )
        # Insert invalid UTF-8 bytes directly into a TEXT column (reproduces load_statistics.db!).
        conn.execute("INSERT INTO binary_text_col VALUES (1, ?)", (b"\xff\xfe\xfd_raw",))
        conn.commit()

    ctx = ScrubContext(
        owner_ids={"10001"},
        whitelist_groups={"888000111"},
        harvested_secrets={"NonSkWorldKey_9988"},
        relay_hosts={"relay.world.invalid"},
        salt="p0-4-salt",
    )
    dst_dir = tmp_path / "dst_map"
    rep = scrub_plugin_data(
        "astrbot_plugin_map_companion",
        "rule",
        src_dir,
        dst_dir,
        ctx=ctx,
        rule=map_rule,
    )
    assert rep.sqlite_scrubbed == 1
    out_db = dst_dir / "world.sqlite3"
    assert out_db.is_file()

    with closing(sqlite3.connect(str(out_db))) as conn:
        conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("SELECT COUNT(*) FROM runtime_settings").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM unlisted_private_table").fetchone()[0] == 0

        rows = conn.execute(
            "SELECT id, owner_key, group_id, memo FROM unlisted_world_state ORDER BY id"
        ).fetchall()
        assert len(rows) == 2
        assert "10001" not in rows[0][1]
        assert rows[0][2].startswith("99") and rows[0][2] != "777000222"
        assert "10001" not in rows[0][3]
        assert "NonSkWorldKey_9988" not in rows[0][3]
        assert "relay.world.invalid" not in rows[0][3]
        assert rows[1][2] == "888000111"

        kv_val = conn.execute(
            "SELECT v FROM unlisted_kv_no_rowid WHERE k = 'owner_ref'"
        ).fetchone()[0]
        assert "10001" not in kv_val

    # Forensic raw-byte check: owner ID, private sentinel, secret, relay & contentless FTS wiped!
    raw_bytes = out_db.read_bytes()
    for forbidden in (
        b"10001",
        b"SecretHomeCity",
        b"UNLISTED_PRIVATE_ROW_SENTINEL_555",
        b"NonSkWorldKey_9988",
        b"relay.world.invalid",
        b"secret_fts_token",
    ):
        assert forbidden not in raw_bytes, f"Residual byte leak in world.sqlite3: {forbidden!r}"


def test_p0_4_builtin_rules_have_no_dangerous_wildcards_and_exclude_sensitive_subtrees(
    tmp_path: Path,
) -> None:
    """[P0-4] Built-in rules forbid broad **/*.db wildcards & exclude health/browser/ops DBs."""
    registry = PluginRuleRegistry.load_default()
    for rule in registry.list_rules():
        assert rule.data_rules.default_action == "deny"
        for glob in rule.data_rules.include_globs:
            assert glob not in ("**/*.db", "**/*.sqlite", "**/*.sqlite3", "**/*.sqlite*"), (
                f"Dangerous wildcard {glob!r} in {rule.plugin_id}"
            )
        for sq in rule.data_rules.sqlite:
            assert sq.path_glob not in ("**/*.db", "**/*.sqlite", "**/*.sqlite3", "**/*.sqlite*"), (
                f"Dangerous sqlite wildcard {sq.path_glob!r} in {rule.plugin_id}"
            )

    def _mk_db(path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(str(path))) as conn:
            conn.execute("CREATE TABLE t (x TEXT)")
            conn.execute("INSERT INTO t VALUES ('safe_row')")
            conn.commit()

    ctx = ScrubContext(owner_ids={"10001"}, whitelist_groups={"888000111"}, salt="rule-test")

    # Test private_companion, map_companion, and memory_companion exclusion barriers!
    for plugin_id, vetted_rel in (
        (
            "astrbot_plugin_private_companion",
            "companion-7/installations/main/runtime/companion-v2.sqlite3",
        ),
        ("astrbot_plugin_map_companion", "world.sqlite3"),
        ("astrbot_plugin_memory_companion", "memory_companion.db"),
    ):
        rule = registry.match(plugin_id)
        assert rule is not None
        src_p = tmp_path / f"src_{plugin_id}"
        dst_p = tmp_path / f"dst_{plugin_id}"

        _mk_db(src_p / vetted_rel)
        # Sensitive DBs / subtrees that MUST NEVER be packed!
        _mk_db(src_p / "browser_profile" / "Default" / "History.db")
        _mk_db(src_p / "huawei_health" / "health.db")
        _mk_db(src_p / "unified_health.db")
        _mk_db(src_p / "companion-7" / "installations" / "main" / "runtime" / "operations.sqlite3")
        _mk_db(src_p / "extensions" / "ext1" / "ext.db")
        (src_p / "persona_backups").mkdir(parents=True, exist_ok=True)
        (src_p / "persona_backups" / "backup.json").write_text('{"priv": 1}', encoding="utf-8")
        _mk_db(src_p / "cache" / "c.db")
        _mk_db(src_p / "tmp" / "t.db")
        _mk_db(src_p / "temp" / "t.db")

        scrub_plugin_data(plugin_id, "rule", src_p, dst_p, ctx=ctx, rule=rule)
        staged_files = {
            p.relative_to(dst_p).as_posix() for p in dst_p.rglob("*") if p.is_file()
        }
        assert staged_files == {vetted_rel}, (
            f"Unexpected staged files for {plugin_id}: {staged_files}"
        )


def test_p0_4_plugin_code_scrubs_real_os_username_while_preserving_doc_placeholders(
    tmp_path: Path,
) -> None:
    """[P0-4/P0-6] Staged plugin code/docs scrub real OS user paths but keep benign examples."""
    src_code = tmp_path / "plugin_src"
    src_code.mkdir()
    real_win = "C:\\" + "Users\\" + "real_operator_99\\AppData\\plugin.cfg"
    real_linux = "/home/" + "real_operator_99/.config/astrbot"
    placeholder_win = "C:\\" + "Users\\" + "alice\\Documents\\example.txt"
    placeholder_linux = "/home/" + "user/astrbot/data"
    placeholder_mac = "/Users/" + "yourname/Downloads/file.zip"

    (src_code / "README.md").write_text(
        f"Real: {real_win}\n"
        f"Linux: {real_linux}\n"
        f"Example1: {placeholder_win}\n"
        f"Example2: {placeholder_linux}\n"
        f"Example3: {placeholder_mac}\n",
        encoding="utf-8",
    )

    dst_code = tmp_path / "plugin_dst"
    sanitize_plugin_code_dir(
        "astrbot_plugin_demo",
        src_code,
        dst_code,
        os_usernames={"real_operator_99"},
    )
    out_readme = (dst_code / "README.md").read_text(encoding="utf-8")
    assert "real_operator_99" not in out_readme
    assert "<REDACTED_PATH>" in out_readme
    assert placeholder_win in out_readme
    assert placeholder_linux in out_readme
    assert placeholder_mac in out_readme


def test_p0_6_private_only_session_ids_separated_from_whitelisted_group_members(
    tmp_path: Path,
) -> None:
    """[P0-6] Whitelisted group members who also sent DMs stay out of private_session_ids."""
    env = _build_synthetic_astrbot_env(tmp_path)
    wl_member = "member_both_5566"
    priv_only = "private_only_7788"

    with closing(sqlite3.connect(str(env["main_db"]))) as conn:
        conn.executescript(
            f"""
            INSERT INTO conversations_v3 VALUES
                (10, 'c-dm-both', 'qq_main', 'qq_main:FriendMessage:{wl_member}',
                 'DM With Group Member', 'p1', 'ev-b', 1, NULL),
                (11, 'c-dm-only', 'qq_main', 'qq_main:FriendMessage:{priv_only}',
                 'DM Private Only', 'p1', 'ev-o', 1, NULL);
            INSERT INTO conversation_events VALUES
                (10, 1, 'ev-b', 'message.appended', 1,
                 '{{"role":"user","content":"PRIVATE_DM_FROM_BOTH"}}', NULL),
                (11, 1, 'ev-o', 'message.appended', 1,
                 '{{"role":"user","content":"PRIVATE_DM_FROM_ONLY"}}', NULL);
            INSERT INTO platform_message_history VALUES
                (10, 'qq_main', '{wl_member}', '{wl_member}', 'MemberBoth',
                 '[{{"type":"plain","text":"DM_HIST_BOTH"}}]', 1),
                (11, 'qq_main', '888000111', '{wl_member}', 'MemberBoth',
                 '[{{"type":"plain","text":"Whitelisted group hi"}}]', 1),
                (12, 'qq_main', '{priv_only}', '{priv_only}', 'PrivOnly',
                 '[{{"type":"plain","text":"DM_HIST_ONLY"}}]', 1),
                (13, 'tg_main', '-100555666#7', '{priv_only}', 'PrivOnly',
                 '[{{"type":"plain","text":"Non-wl group msg"}}]', 1);
            INSERT INTO umo_senders VALUES
                (10, 'qq_main:GroupMessage:888000111', '{wl_member}', 'MemberBoth'),
                (11, 'tg_main:GroupMessage:-100555666#7', '{priv_only}', 'PrivOnly');
            """
        )
        conn.commit()

    cfg = DeadmanConfig(
        archive=DeadmanConfig().archive.__class__(
            astrbot=AstrBotAdapterConfig(
                data_dir=str(env["data_dir"]),
                app_dir=str(env["app_dir"]),
                whitelist_groups=["888000111"],
            )
        )
    )
    disc = discover_astrbot_context(cfg)

    # Exact private UMOs are strictly tracked for BOTH users.
    assert f"qq_main:FriendMessage:{wl_member}" in disc.private_umos
    assert f"qq_main:FriendMessage:{priv_only}" in disc.private_umos
    # WebChat CID & private-only user ARE in private_session_ids; whitelisted group member is NOT!
    assert env["webchat_cid"] in disc.webchat_cids
    assert priv_only in disc.private_only_session_ids
    assert wl_member not in disc.private_only_session_ids
    assert disc.private_session_ids == (disc.webchat_cids | disc.private_only_session_ids)
    assert wl_member not in disc.private_session_ids

    # Main DB scrub deletes BOTH users' DMs, keeps wl_member's whitelisted group sender_id,
    # and scrubs priv_only from non-whitelisted group rows!
    scrub_ctx = ScrubContext(
        owner_ids=set(disc.owner_ids),
        whitelist_groups={"888000111"},
        platform_types=dict(disc.platform_types),
        private_only_session_ids=set(disc.private_only_session_ids),
        salt="p0-6-salt",
    )
    main_res = scrub_main_db(env["main_db"], ctx=scrub_ctx, workdir=tmp_path)
    pmh = main_res.tables["platform_message_history"]
    blob = json.dumps(main_res.tables, ensure_ascii=False)

    assert "PRIVATE_DM_FROM_BOTH" not in blob
    assert "DM_HIST_BOTH" not in blob
    assert "PRIVATE_DM_FROM_ONLY" not in blob
    assert "DM_HIST_ONLY" not in blob
    assert priv_only not in blob
    assert any(r["user_id"] == "888000111" and r["sender_id"] == wl_member for r in pmh)


def test_p2_1_estimated_size_bytes_excludes_temp_backups_and_holdback_plugin_data(
    tmp_path: Path,
) -> None:
    """[P2-1] estimated_size_bytes counts only packed paths, not temp/backups/holdback data."""
    env = _build_synthetic_astrbot_env(tmp_path)
    data_dir: Path = env["data_dir"]

    # Create large junk files in directories that are NEVER packed!
    junk_1mb = b"X" * (1024 * 1024)
    for rel_junk in (
        "temp/big_temp.bin",
        "backups/old_backup.zip",
        "logs/giant.log",
        "cas/blob_01.bin",
        "workspaces/ws_file.bin",
        "plugin_data/astrbot_plugin_mystery_tool/huge_holdback.bin",
        "plugin_data/memory_companion/browser_profile/Default/huge_chrome.db",
    ):
        p = data_dir / rel_junk
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(junk_1mb)

    cfg = DeadmanConfig(
        archive=DeadmanConfig().archive.__class__(
            astrbot=AstrBotAdapterConfig(
                data_dir=str(data_dir),
                app_dir=str(env["app_dir"]),
                whitelist_groups=["888000111"],
            )
        )
    )
    summary = discover_astrbot(cfg)

    # Total junk added is 7 MiB; packed footprint of synthetic env is well under 512 KiB!
    assert summary.estimated_size_bytes > 0
    assert summary.estimated_size_bytes < 512 * 1024, (
        f"estimated_size_bytes={summary.estimated_size_bytes} erroneously included excluded dirs!"
    )


def test_p0_r2_1_scrub_context_scrubs_private_only_ids_and_webchat_cids_everywhere(
    tmp_path: Path,
) -> None:
    """[P0-R2-1] ScrubContext scrubs private_only_session_ids & webchat_cids in JSON/SQLite/FTS."""
    priv_user = "dm_only_user_998877"
    wc_cid = "550e8400-e29b-41d4-a716-446655449999"
    ctx = ScrubContext(
        owner_ids={"10001"},
        whitelist_groups={"888000111"},
        private_only_session_ids={priv_user},
        webchat_cids={wc_cid},
        salt="r2-1-salt",
    )

    # 1. scrub_str and scrub_json_value (both values and dict keys!)
    payload = {
        priv_user: {"note": "drop this private-only keyed entry"},
        wc_cid: {"note": "drop this webchat keyed entry"},
        "public_note": f"Mentioned {priv_user} and session {wc_cid}",
    }
    cleaned = ctx.scrub_json_value(payload)
    assert priv_user not in cleaned
    assert wc_cid not in cleaned
    assert priv_user not in cleaned["public_note"]
    assert wc_cid not in cleaned["public_note"]

    # 2. Standalone FTS5 table (like knowledge_label_cjk_fts) & regular SQLite table
    db_path = tmp_path / "memory_companion.db"
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE knowledge_nodes (id TEXT PRIMARY KEY, label TEXT);
            INSERT INTO knowledge_nodes VALUES ('n1', 'Node referencing {priv_user} & {wc_cid}');
            CREATE VIRTUAL TABLE knowledge_label_cjk_fts
            USING fts5(node_id UNINDEXED, search_text);
            INSERT INTO knowledge_label_cjk_fts(node_id, search_text)
            VALUES ('n1', 'label {priv_user} {wc_cid}');
            """
        )
        conn.commit()

    registry = PluginRuleRegistry.load_default()
    mem_rule = registry.match("astrbot_plugin_memory_companion")
    assert mem_rule is not None

    src_dir = tmp_path / "src_mc"
    src_dir.mkdir()
    (src_dir / "memory_companion.db").write_bytes(db_path.read_bytes())
    dst_dir = tmp_path / "dst_mc"
    scrub_plugin_data(
        "astrbot_plugin_memory_companion",
        "rule",
        src_dir,
        dst_dir,
        ctx=ctx,
        rule=mem_rule,
    )

    out_db = dst_dir / "memory_companion.db"
    raw = out_db.read_bytes()
    assert priv_user.encode("utf-8") not in raw
    assert wc_cid.encode("utf-8") not in raw


def test_p0_r2_2_plugin_code_skips_tests_fixtures_scrubs_indicators_and_preserves_official_hosts(
    tmp_path: Path,
) -> None:
    """[P0-R2-2] Plugin code skips tests/fixtures, scrubs indicators, keeps vendor hosts."""
    src = tmp_path / "plugin_src"
    src.mkdir()
    (src / "main.py").write_text(
        'RELAY = "https://private-relay.secret.invalid/v1"\n'
        'SECRET = "VendorNonSkSecret_889900"\n'
        'OWNER = "10001999"\n'
        'PUBLIC_A = "https://aistudio.google.com/app"\n'
        'PUBLIC_B = "https://api.fish.audio/v1/tts"\n'
        'EXAMPLE = "https://sub.example.com/api"\n',
        encoding="utf-8",
    )
    (src / "_conf_schema.json").write_text(
        json.dumps(
            {
                "endpoint": {
                    "default": "https://private-relay.secret.invalid/v1",
                    "hint": "Use https://api.fish.audio or https://docs.example.org",
                }
            }
        ),
        encoding="utf-8",
    )
    for skip_sub in ("tests", "test", "__tests__", "fixtures"):
        sub_dir = src / skip_sub
        sub_dir.mkdir(parents=True)
        (sub_dir / "test_leak.py").write_text(
            f'FAKE = "{FAKE_OPENAI_KEY}"\n',
            encoding="utf-8",
        )

    dst = tmp_path / "plugin_dst"
    sanitize_plugin_code_dir(
        "astrbot_plugin_demo",
        src,
        dst,
        harvested_secrets={"VendorNonSkSecret_889900"},
        relay_hosts={
            "private-relay.secret.invalid",
            "aistudio.google.com",
            "api.fish.audio",
            "sub.example.com",
            "docs.example.org",
        },
        owner_ids={"10001999"},
    )

    # tests/, test/, __tests__/, fixtures/ are completely omitted!
    for skip_sub in ("tests", "test", "__tests__", "fixtures"):
        assert not (dst / skip_sub).exists(), f"Expected {skip_sub}/ to be skipped"

    out_main = (dst / "main.py").read_text(encoding="utf-8")
    assert "private-relay.secret.invalid" not in out_main
    assert "VendorNonSkSecret_889900" not in out_main
    assert "10001999" not in out_main
    # Public vendor & RFC example domains are preserved untouched!
    assert "https://aistudio.google.com/app" in out_main
    assert "https://api.fish.audio/v1/tts" in out_main
    assert "https://sub.example.com/api" in out_main

    out_schema = (dst / "_conf_schema.json").read_text(encoding="utf-8")
    assert "private-relay.secret.invalid" not in out_schema
    assert "https://api.fish.audio" in out_schema
    assert "https://docs.example.org" in out_schema

    # Config scrubber also never harvests public vendor or RFC *.example.* domains as relay hosts!
    cfg_res = scrub_astrbot_main_config(
        {
            "provider_sources": [
                {"id": "g", "api_base": "https://aistudio.google.com/v1", "key": []},
                {"id": "f", "api_base": "https://api.fish.audio/v1", "key": []},
                {"id": "e1", "api_base": "https://demo.example.com/v1", "key": []},
                {"id": "e2", "api_base": "https://example.net/v1", "key": []},
            ]
        }
    )
    assert cfg_res.harvested_relay_hosts == set()
    assert cfg_res.data["provider_sources"][0]["api_base"] == "https://aistudio.google.com/v1"
    assert cfg_res.data["provider_sources"][1]["api_base"] == "https://api.fish.audio/v1"
    assert cfg_res.data["provider_sources"][2]["api_base"] == "https://demo.example.com/v1"
    assert cfg_res.data["provider_sources"][3]["api_base"] == "https://example.net/v1"


def test_p0_r3_long_owner_id_alnum_prefix_scrub_and_skip_benchmarks(tmp_path: Path) -> None:
    """[P0-R3] Long IDs scrub with alnum prefixes; short IDs stay guarded; skip benchmarks."""
    long_num_oid = "1987654321"
    long_str_oid = "ou_owner99"
    short_num_oid = "10001"

    sample = (
        f'composite_a="a{long_num_oid}\\x", '
        f'composite_8="8{long_num_oid}\\y", '
        f'composite_str="pfx{long_str_oid}sfx", '
        f'short_embedded="9{short_num_oid}9", '
        f'short_exact="{short_num_oid}"'
    )
    cleaned, reasons = scrub_text_value(
        sample,
        owner_ids={long_num_oid, long_str_oid, short_num_oid},
    )
    assert long_num_oid not in cleaned
    assert long_str_oid not in cleaned
    assert f"9{short_num_oid}9" in cleaned
    assert 'short_exact="<REDACTED_OWNER>"' in cleaned
    assert "owner_id" in reasons

    # Verify benchmarks/ dir is skipped in sanitize_plugin_code_dir()
    src = tmp_path / "plugin_bench"
    (src / "benchmarks").mkdir(parents=True)
    (src / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (src / "benchmarks" / "bench_umo.py").write_text(
        'DEMO = "qq:FriendMessage:u1"\n', encoding="utf-8"
    )
    dst = tmp_path / "plugin_bench_dst"
    sanitize_plugin_code_dir("astrbot_plugin_bench", src, dst)
    assert (dst / "main.py").is_file()
    assert not (dst / "benchmarks").exists()


def test_p0_r4_sqlite_drops_private_only_platform_rows_in_rule_and_unmatched_tables(
    tmp_path: Path,
) -> None:
    """[P0-R4] SQLite scrubber drops platform/platform_id='webchat' rows even in rule tables."""
    registry = PluginRuleRegistry.load_default()
    mem_rule = registry.match("astrbot_plugin_memory_companion")
    assert mem_rule is not None

    src_dir = tmp_path / "src_r4"
    src_dir.mkdir()
    db_path = src_dir / "memory_companion.db"
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            """
            CREATE TABLE identities (
                id INTEGER PRIMARY KEY,
                platform TEXT,
                entity_kind TEXT,
                entity_id TEXT,
                display_name TEXT,
                aliases TEXT
            );
            INSERT INTO identities VALUES
                (1, 'webchat', 'user', 'wc_u1', 'WebChat Private User', '[]'),
                (2, 'aiocqhttp', 'group', '888000111', 'Community Group', '[]');

            CREATE TABLE unlisted_platform_log (
                id INTEGER PRIMARY KEY,
                platform_id TEXT,
                note TEXT
            );
            INSERT INTO unlisted_platform_log VALUES
                (1, 'webchat', 'WEBCHAT_UNLISTED_SENTINEL'),
                (2, 'telegram', 'Public TG note');
            """
        )
        conn.commit()

    ctx = ScrubContext(owner_ids={"10001"}, whitelist_groups={"888000111"}, salt="r4-salt")
    dst_dir = tmp_path / "dst_r4"
    scrub_plugin_data(
        "astrbot_plugin_memory_companion",
        "rule",
        src_dir,
        dst_dir,
        ctx=ctx,
        rule=mem_rule,
    )

    out_db = dst_dir / "memory_companion.db"
    with closing(sqlite3.connect(str(out_db))) as conn:
        id_rows = conn.execute("SELECT platform, entity_id FROM identities").fetchall()
        assert id_rows == [("aiocqhttp", "888000111")]
        log_rows = conn.execute("SELECT platform_id, note FROM unlisted_platform_log").fetchall()
        assert log_rows == [("telegram", "Public TG note")]

    raw_bytes = out_db.read_bytes()
    assert b"WebChat Private User" not in raw_bytes
    assert b"WEBCHAT_UNLISTED_SENTINEL" not in raw_bytes
