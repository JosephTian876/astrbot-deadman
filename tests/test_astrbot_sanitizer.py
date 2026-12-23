"""Comprehensive tests for the AstrBot 18-platform UMO parser, declarative rules,
discovery, 3-layer config scrubber, and dynamic SQLite / 4-tier plugin scrubber.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Dict

import pytest

from astrbot_deadman.adapters.astrbot.config_scrubber import (
    extract_astrbot_schema_secret_keys,
    extract_plugin_schema_secret_keys,
    scrub_astrbot_main_config,
    scrub_config_file,
    scrub_plugin_config,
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
