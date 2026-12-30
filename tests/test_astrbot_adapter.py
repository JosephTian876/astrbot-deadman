"""End-to-end integration tests for AstrBotAdapter, adapter registration,
7-gate zero-leak audit, split archives, restore verification, and
DeadmanController + StreamingAeadCipher roundtrip.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import zipfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

import astrbot_deadman.adapters as adapters_pkg
from astrbot_deadman.adapters import (
    AstrBotAdapter,
    DiskSpaceError,
    FolderAdapter,
    get_adapter,
    list_adapters,
)
from astrbot_deadman.adapters.astrbot.auditor import GATE_IDS, AuditContext, ZeroLeakAuditor
from astrbot_deadman.adapters.base import compute_file_sha256, parse_checksums_file
from astrbot_deadman.core.config import (
    ArchiveConfig,
    AstrBotAdapterConfig,
    DeadmanConfig,
    GitHubConfig,
    ProfileConfig,
    save_config,
)
from astrbot_deadman.core.controller import DeadmanController, resolve_adapter
from astrbot_deadman.core.interfaces import ActivityProvider, PopupProvider, SecretStore
from astrbot_deadman.core.models import (
    ActivitySignal,
    HeartbeatState,
    PopupOutcome,
    ReleaseSyncResult,
    SyncResult,
    format_utc_datetime,
)
from astrbot_deadman.core.notifier import NotificationHub
from astrbot_deadman.crypto.aead import StreamingAeadCipher, is_encrypted_envelope

# Synthetic secret tokens constructed dynamically so static repo scanners never self-trigger.
FAKE_OPENAI_KEY = "sk" + "-proj-SyntheticAdapterTestKey1234567890"
FAKE_RELAY_KEY = "sk" + "-SyntheticRelaySecretKey9876543210abcd"
FAKE_GOOGLE_KEY = "AI" + "zaSySyntheticGoogleApiKey123456789012"
FAKE_GH_PAT = "gh" + "p_SyntheticGitHubClassicToken123456789"
FAKE_GH_FINE = "github_" + "pat_SyntheticFineGrainedToken1234567890"
FAKE_TG_TOKEN = "123456789" + ":SyntheticTelegramBotToken_1234567890ab"
FAKE_SLACK_BOT = "xo" + "xb-1111111111-2222222222-SyntheticSlackTok"
FAKE_MCP_SECRET = "sk" + "-SyntheticMcpServerApiKey123456789012"
FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiJ9"
    ".eyJzdWIiOiJzeW50aGV0aWMifQ"
    ".SyntheticSignaturePayload1234567890"
)
FAKE_PEM = (
    "-----BEGIN RSA "
    + "PRIVATE"
    + " KEY-----\nSYNTHETIC_PEM_BODY\n-----END RSA PRIVATE KEY-----"
)
FAKE_WIN_HOME = "C:\\" + "Users\\" + "alice\\Documents\\private_notes.txt"
FAKE_LINUX_HOME = "/home/" + "alice/.config/astrbot_secret"
FAKE_MAC_HOME = "/Users/" + "bob/Library/Application Support/bot"
CUSTOM_DENY_TERM = "ForbiddenSynthKeyword99"
CUSTOM_RELAY_HOST = "relay-private.internal-synth.invalid"
ABCONF_RELAY_HOST = "abconf-relay.internal-synth.invalid"


# ---------------------------------------------------------------------------
# Full Synthetic Multi-Platform AstrBot Installation Fixture
# ---------------------------------------------------------------------------


def _create_synthetic_astrbot_fixture(
    root: Path,
    *,
    include_app_dir: bool = True,
    large_faiss_bytes: int = 0,
) -> Dict[str, Any]:
    """Create a rich, 100% synthetic multi-platform AstrBot installation."""
    app_dir = root / "astrbot_app"
    data_dir = root / "astrbot_data"
    data_dir.mkdir(parents=True, exist_ok=True)

    if include_app_dir:
        (app_dir / "astrbot" / "core" / "config").mkdir(parents=True, exist_ok=True)
        (app_dir / "astrbot" / "__init__.py").write_text(
            '__version__ = "4.30.5"\n', encoding="utf-8"
        )
        (app_dir / "astrbot" / "core" / "config" / "default.py").write_text(
            "CONFIG_METADATA_2 = {\n"
            "  'provider_settings': {\n"
            "    'items': {\n"
            "      'custom_core_vault_token': {'type': 'string', 'secret': True}\n"
            "    }\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )

    owner_qq = "10001001"
    owner_tg = "tg_owner_7788"
    owner_lark = "ou_owner_lark_01"
    owner_abconf = "ou_abconf_admin_02"
    wl_qq_group = "888000111"
    other_qq_group = "777000222"
    tg_group = "-100555666"
    lark_group = "oc_lark_group_42"
    webchat_cid = "550e8400-e29b-41d4-a716-446655440000"

    # 1. Core cmd_config.json (multi-platform: QQ, Telegram, WebChat, Lark + secrets + relay)
    cmd_config: Dict[str, Any] = {
        "admins_id": ["astrbot", owner_qq, owner_tg, owner_lark],
        "dashboard": {
            "username": "operator_admin",
            "password": "SuperSecretDashboardPassword99!",
            "pbkdf2_password": "pbkdf2:sha256:600000$salt$secretdigestvalue",
            "jwt_secret": "jwt_super_secret_signing_key_value_99",
            "totp": {"enable": True, "secret": "JBSWY3DPEHPK3PXP_SYNTH"},
            "ssl": {"cert_file": FAKE_WIN_HOME, "key_file": FAKE_LINUX_HOME},
        },
        "http_proxy": f"http://{CUSTOM_RELAY_HOST}:8080",
        "backup_dir": FAKE_WIN_HOME,
        "disabled_plugins": ["astrbot_plugin_secret_excluded"],
        "platform": [
            {
                "id": "qq_main",
                "type": "aiocqhttp",
                "enable": True,
                "ws_reverse_token": "qq_ws_secret_token_998877",
            },
            {
                "id": "tg_main",
                "type": "telegram",
                "enable": True,
                "telegram_token": FAKE_TG_TOKEN,
                "telegram_api_base_url": "https://api.telegram.org/bot",
            },
            {
                "id": "lark_main",
                "type": "lark",
                "enable": True,
                "app_id": "cli_abcdef0123456789",
                "app_secret": "lark_secret_value_123456",
                "domain": "https://open.feishu.cn",
            },
            {
                "id": "webchat",
                "type": "webchat",
                "enable": True,
            },
        ],
        "provider_sources": [
            {
                "id": "openai_official",
                "type": "openai",
                "api_base": "https://api.openai.com/v1",
                "key": [FAKE_OPENAI_KEY],
            },
            {
                "id": "private_relay",
                "type": "openai",
                "api_base": f"https://{CUSTOM_RELAY_HOST}/v1",
                "key": [FAKE_RELAY_KEY],
            },
        ],
        "provider_settings": {
            "websearch_tavily_key": ["tvly-SyntheticTavilyKey1234567890"],
            "custom_core_vault_token": "CoreVaultSecretValue_778899",
            "sandbox": {
                "shipyard_endpoint": f"https://{CUSTOM_RELAY_HOST}/shipyard",
                "shipyard_access_token": "shipyard_secret_token_445566",
            },
        },
        "platform_settings": {
            "id_whitelist": [
                f"qq_main:GroupMessage:{wl_qq_group}",
                f"qq_main:FriendMessage:{owner_qq}",
                f"webchat:FriendMessage:webchat!alice!{webchat_cid}",
            ]
        },
    }
    (data_dir / "cmd_config.json").write_text(
        json.dumps(cmd_config, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # 2. Optional mcp_server.json (with secret env + OS home path)
    mcp_cfg = {
        "mcpServers": {
            "docs_helper": {
                "command": "python",
                "args": ["-m", "docs_mcp", FAKE_WIN_HOME],
                "env": {
                    "MCP_API_KEY": FAKE_MCP_SECRET,
                    "SAFE_MODE": "strict",
                },
            }
        }
    }
    (data_dir / "mcp_server.json").write_text(
        json.dumps(mcp_cfg, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # 3. Multi-profile data/config/abconf_profile01.json
    cfg_dir = data_dir / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    abconf = {
        "admins_id": ["astrbot", owner_abconf],
        "platform": [
            {
                "id": "slack_alt",
                "type": "slack",
                "enable": True,
                "bot_token": FAKE_SLACK_BOT,
                "signing_secret": "slack_signing_secret_998877",
            }
        ],
        "provider_sources": [
            {
                "id": "abconf_relay",
                "api_base": f"https://{ABCONF_RELAY_HOST}/v1",
                "key": [FAKE_GOOGLE_KEY],
            }
        ],
    }
    (cfg_dir / "abconf_profile01.json").write_text(
        json.dumps(abconf, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # 4. Built-in companion plugin (Tier 1: "rule" -> astrbot_plugin_memory_companion)
    mem_code = data_dir / "plugins" / "astrbot_plugin_memory_companion"
    mem_code.mkdir(parents=True, exist_ok=True)
    (mem_code / "main.py").write_text(
        '"""Clean companion memory plugin."""\nPLUGIN_NAME = "memory_companion"\n',
        encoding="utf-8",
    )
    (cfg_dir / "astrbot_plugin_memory_companion_config.json").write_text(
        json.dumps(
            {
                "api_key": FAKE_OPENAI_KEY,
                "owner_ids": [owner_qq],
                "enable_private_memory": True,
                "group_whitelist": [wl_qq_group, other_qq_group],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    mem_data = data_dir / "plugin_data" / "astrbot_plugin_memory_companion"
    mem_data.mkdir(parents=True, exist_ok=True)
    mem_db = mem_data / "memory_companion.db"
    with closing(sqlite3.connect(str(mem_db))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE private_memories (id INTEGER PRIMARY KEY, owner_id TEXT, content TEXT);
            INSERT INTO private_memories VALUES (1, '{owner_qq}', 'PRIVATE_COMPANION_SECRET_9001');

            CREATE TABLE memories (
                id INTEGER PRIMARY KEY,
                scope_type TEXT,
                umo TEXT,
                user_id TEXT,
                group_id TEXT,
                content TEXT
            );
            INSERT INTO memories VALUES (
                1, 'private', 'qq_main:FriendMessage:{owner_qq}', '{owner_qq}', '',
                'PRIVATE_DM_MEMORY_ROW_9002'
            );
            INSERT INTO memories VALUES (
                2, 'group', 'qq_main:GroupMessage:{wl_qq_group}', 'member_42', '{wl_qq_group}',
                'Shared group memory mentioning {owner_qq} and {CUSTOM_DENY_TERM}'
            );
            INSERT INTO memories VALUES (
                3, 'group', 'qq_main:GroupMessage:{other_qq_group}', 'member_43',
                '{other_qq_group}', 'Other group memory entry'
            );
            CREATE VIRTUAL TABLE memories_fts USING fts5(content);
            INSERT INTO memories_fts VALUES ('PRIVATE_DM_MEMORY_ROW_9002');
            INSERT INTO memories_fts VALUES ('Shared group memory');
            INSERT INTO memories_fts VALUES ('Other group memory entry');
            """
        )
        conn.commit()
    (mem_data / "state.json").write_text(
        json.dumps(
            {
                "owner_id": owner_qq,
                "sessions": {
                    f"qq_main:FriendMessage:{owner_qq}": {"secret": "dm_state"},
                    f"qq_main:GroupMessage:{wl_qq_group}": {"active": True},
                },
                "groups": {
                    wl_qq_group: {"enabled": True},
                    other_qq_group: {"enabled": True},
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 5. Unknown plugin (Tier 2: default "holdback") with _conf_schema.json + runtime DBs/secrets
    unk_code = data_dir / "plugins" / "astrbot_plugin_mystery_widget"
    unk_code.mkdir(parents=True, exist_ok=True)
    (unk_code / "main.py").write_text(
        '"""Synthetic unknown plugin."""\ndef run_widget() -> str:\n    return "ok"\n',
        encoding="utf-8",
    )
    (unk_code / "_conf_schema.json").write_text(
        json.dumps(
            {
                "opaque_vendor_key": {"type": "string", "secret": True},
                "nested_auth": {
                    "type": "object",
                    "items": {
                        "custom_passphrase": {"type": "password"},
                        "theme_color": {"type": "string"},
                    },
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    # Runtime leaks stored inside plugin CODE directory (MUST be stripped!)
    with closing(sqlite3.connect(str(unk_code / "runtime_cache.db"))) as conn:
        conn.execute("CREATE TABLE leak (v TEXT)")
        conn.execute("INSERT INTO leak VALUES (?)", (f"CODE_DIR_SQLITE_LEAK_{owner_qq}",))
        conn.commit()
    with closing(sqlite3.connect(str(unk_code / "disguised_store.dat"))) as conn:
        conn.execute("CREATE TABLE leak (v TEXT)")
        conn.execute("INSERT INTO leak VALUES (?)", (FAKE_GH_PAT,))
        conn.commit()
    (unk_code / ".env").write_text(f"WIDGET_TOKEN={FAKE_GH_PAT}\n", encoding="utf-8")
    (unk_code / "session_cookies.json").write_text(
        '{"SESSDATA": "secret_cookie"}', encoding="utf-8"
    )
    (unk_code / "runtime.log").write_text(f"Logged token {FAKE_OPENAI_KEY}\n", encoding="utf-8")

    (cfg_dir / "astrbot_plugin_mystery_widget_config.json").write_text(
        json.dumps(
            {
                "opaque_vendor_key": "SCHEMA_DECLARED_SECRET_VALUE_8877",
                "nested_auth": {
                    "custom_passphrase": "NESTED_PASSWORD_SECRET_5544",
                    "theme_color": "ocean_blue",
                },
                "home_lat": 31.2304,
                "home_lng": 121.4737,
                "custom_endpoint": f"https://{CUSTOM_RELAY_HOST}/widget",
                "official_endpoint": "https://api.openai.com/v1/models",
                "note": f"See {FAKE_GH_FINE} and {FAKE_JWT} and {FAKE_PEM}",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    unk_data = data_dir / "plugin_data" / "astrbot_plugin_mystery_widget"
    unk_data.mkdir(parents=True, exist_ok=True)
    (unk_data / "private_dump.json").write_text(
        json.dumps({"owner_secret_data": "HOLDBACK_MUST_NOT_BE_PACKED"}),
        encoding="utf-8",
    )

    # 6. Unknown plugin opted into Tier 3: "generic_scrub"
    opt_code = data_dir / "plugins" / "astrbot_plugin_notes_optin"
    opt_code.mkdir(parents=True, exist_ok=True)
    (opt_code / "main.py").write_text('"""Opt-in notes plugin."""\n', encoding="utf-8")
    opt_data = data_dir / "plugin_data" / "astrbot_plugin_notes_optin"
    opt_data.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(opt_data / "notes.sqlite3"))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE notes (id INTEGER PRIMARY KEY, umo TEXT, group_id TEXT, body TEXT);
            INSERT INTO notes VALUES (
                1, 'qq_main:FriendMessage:{owner_qq}', '', 'OPTIN_PRIVATE_SENTINEL_777'
            );
            INSERT INTO notes VALUES (
                2, 'qq_main:GroupMessage:{wl_qq_group}', '{wl_qq_group}',
                'Public note with {CUSTOM_DENY_TERM} and {FAKE_MAC_HOME}'
            );
            CREATE VIRTUAL TABLE notes_fts USING fts5(body);
            INSERT INTO notes_fts VALUES ('OPTIN_PRIVATE_SENTINEL_777');
            INSERT INTO notes_fts VALUES ('Public note');
            """
        )
        conn.commit()
    (opt_data / "settings.json").write_text(
        json.dumps({"api_key": FAKE_OPENAI_KEY, "label": "community_notes"}),
        encoding="utf-8",
    )
    (opt_data / "voice_memo.wav").write_bytes(b"RIFF....WAVEfmt ")

    # 7. Excluded plugin (Tier 4: "exclude") — code, config, and data MUST vanish!
    exc_code = data_dir / "plugins" / "astrbot_plugin_secret_excluded"
    exc_code.mkdir(parents=True, exist_ok=True)
    (exc_code / "main.py").write_text('"""Excluded plugin code."""\n', encoding="utf-8")
    (cfg_dir / "astrbot_plugin_secret_excluded_config.json").write_text(
        json.dumps({"secret_token": "EXCLUDED_PLUGIN_TOKEN_112233"}), encoding="utf-8"
    )
    exc_data = data_dir / "plugin_data" / "astrbot_plugin_secret_excluded"
    exc_data.mkdir(parents=True, exist_ok=True)
    (exc_data / "vault.json").write_text('{"never": "include"}', encoding="utf-8")

    # 8. Main SQLite DB (data_v4.db) across QQ, Telegram (#), WebChat (!), Lark (%)
    main_db = data_dir / "data_v4.db"
    with closing(sqlite3.connect(str(main_db))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE alembic_version (version_num TEXT PRIMARY KEY);
            INSERT INTO alembic_version VALUES ('4.30_rev01');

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
                data TEXT
            );
            CREATE TABLE interactive_view_actions (
                view_id TEXT,
                id TEXT,
                request TEXT
            );
            CREATE TABLE attachments (
                inner_attachment_id INTEGER PRIMARY KEY,
                attachment_id TEXT,
                path TEXT
            );
            CREATE TABLE agent_configs (
                config_id TEXT PRIMARY KEY,
                name TEXT,
                description TEXT,
                enabled BOOLEAN,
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
                key_hash TEXT
            );
            CREATE TABLE cron_jobs (
                id INTEGER PRIMARY KEY,
                job_id TEXT,
                name TEXT,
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
                token_hash TEXT
            );
            CREATE TABLE platform_stats (
                id INTEGER PRIMARY KEY,
                platform_id TEXT,
                platform_type TEXT,
                count INTEGER
            );

            INSERT INTO conversations_v3 VALUES
                (1, 'conv-qq-wl', 'qq_main', 'qq_main:GroupMessage:{owner_qq}_{wl_qq_group}',
                 'Community Dev Group', 'persona_1', 'ev-2', 5, 'ev-1'),
                (2, 'conv-tg-topic', 'tg_main', 'tg_main:GroupMessage:{tg_group}#42',
                 'Private TG Topic', 'persona_1', 'ev-3', 1, NULL),
                (3, 'conv-lark-grp', 'lark_main',
                 'lark_main:GroupMessage:{owner_lark}%{lark_group}',
                 'Lark Team Room', 'persona_1', 'ev-4', 1, NULL),
                (4, 'conv-webchat', 'webchat',
                 'webchat:FriendMessage:webchat!alice!{webchat_cid}',
                 'Private WebChat', 'persona_1', 'ev-wc', 1, NULL),
                (5, 'conv-qq-dm', 'qq_main', 'qq_main:FriendMessage:{owner_qq}',
                 'Owner Private DM', 'persona_1', 'ev-dm', 1, NULL);

            INSERT INTO conversation_events VALUES
                (1, 2, 'ev-1', 'context.rebased', 1, NULL, 'stale-ref'),
                (1, 5, 'ev-2', 'message.appended', 1,
                 '{{"role":"user","content":"Hello from {owner_qq} and {CUSTOM_DENY_TERM}"}}',
                 'stale-ref'),
                (2, 1, 'ev-3', 'message.appended', 1,
                 '{{"role":"user","content":"Telegram topic discussion"}}', NULL),
                (3, 1, 'ev-4', 'message.appended', 1,
                 '{{"role":"user","content":"Lark group discussion"}}', NULL),
                (4, 1, 'ev-wc', 'message.appended', 1,
                 '{{"role":"user","content":"WEBCHAT_SECRET_CONVERSATION_999"}}', NULL),
                (5, 1, 'ev-dm', 'message.appended', 1,
                 '{{"role":"user","content":"OWNER_DM_SECRET_CONVERSATION_888"}}', NULL);

            INSERT INTO platform_message_history VALUES
                (1, 'webchat', '{webchat_cid}', 'alice', 'Alice',
                 '[{{"type":"plain","text":"WEBCHAT_HISTORY_SECRET"}}]', 1),
                (2, 'qq_main', '{owner_qq}', '{owner_qq}', 'Owner',
                 '[{{"type":"plain","text":"OWNER_DM_HISTORY_SECRET"}}]', 1),
                (3, 'qq_main', '{wl_qq_group}', '{owner_qq}', 'Owner',
                 '[{{"type":"plain","text":"Hello group from {owner_qq}"}}]', 1),
                (4, 'tg_main', '{tg_group}#42', 'tg_member_1', 'MemberTG',
                 '[{{"type":"plain","text":"Hello TG forum topic"}}]', 1),
                (5, 'lark_main', '{lark_group}', 'ou_member_2', 'MemberLark',
                 '[{{"type":"plain","text":"Hello Lark group"}}]', 1);

            INSERT INTO webchat_threads VALUES
                (1, 'thr-1', 'alice', '{webchat_cid}', 'Private WebChat Thread Quote');
            INSERT INTO platform_sessions VALUES
                (1, '{webchat_cid}', 'webchat', 'alice', 'Secret WebChat', 0),
                (2, '{wl_qq_group}', 'qq_main', '{owner_qq}', 'Community Dev Group', 1),
                (3, '{other_qq_group}', 'qq_main', '{owner_qq}', 'Hidden Unlisted Group', 1);
            INSERT INTO chatui_projects VALUES
                (1, 'proj-1', 'alice', 'Secret Local Project', '{FAKE_WIN_HOME}');
            INSERT INTO session_project_relations VALUES (1, '{webchat_cid}', 'proj-1');
            INSERT INTO interactive_views VALUES
                ('iv-1', '{owner_qq}', '{webchat_cid}', 'webchat', '{{"priv":1}}');
            INSERT INTO interactive_view_actions VALUES ('iv-1', 'act-1', '{{"req":1}}');
            INSERT INTO attachments VALUES (1, 'att-1', '{FAKE_WIN_HOME}');
            INSERT INTO agent_configs VALUES
                ('ag-1', 'default', 'Workspace {FAKE_LINUX_HOME}', 1,
                 '{{"api_key":"{FAKE_OPENAI_KEY}","mode":"safe"}}');
            INSERT INTO preferences VALUES
                (1, 'umop', 'webchat:FriendMessage:webchat!alice!{webchat_cid}',
                 'conf_id', '{{"id":"wc"}}'),
                (2, 'umop', 'qq_main:FriendMessage:{owner_qq}', 'conf_id', '{{"id":"dm"}}'),
                (3, 'umop', 'qq_main:GroupMessage:{wl_qq_group}', 'conf_id', '{{"id":"wl"}}'),
                (4, 'plugin', 'astrbot_plugin_secret_excluded', 'k', '{{"x":1}}'),
                (5, 'global', 'global', 'secret_auth_token', '{{"tok":"secret"}}'),
                (6, 'global', 'global', 'ui_theme', '{{"theme":"dark"}}');
            INSERT INTO api_keys VALUES (1, 'ak-1', 'OpenAPI', 'hash_secret');
            INSERT INTO cron_jobs VALUES
                (1, 'cron-priv', 'Owner DM Ping',
                 '{{"umo":"qq_main:FriendMessage:{owner_qq}"}}', 1),
                (2, 'cron-grp', 'Community Daily Digest',
                 '{{"umo":"qq_main:GroupMessage:{wl_qq_group}"}}', 1);
            INSERT INTO umo_aliases VALUES
                (1, 'qq_main:GroupMessage:{wl_qq_group}', '{owner_qq}',
                 'Community Dev Group', 'Community Dev'),
                (2, 'tg_main:GroupMessage:{tg_group}#42', 'tg_member_1',
                 'Private TG Group Name', NULL),
                (3, 'lark_main:GroupMessage:{owner_lark}%{lark_group}', '{owner_lark}',
                 'Lark Team Room', NULL),
                (4, 'qq_main:FriendMessage:{owner_qq}', '{owner_qq}', 'Owner DM', NULL);
            INSERT INTO umo_senders VALUES
                (1, 'qq_main:GroupMessage:{wl_qq_group}', '{owner_qq}', 'OwnerNick'),
                (2, 'qq_main:GroupMessage:{wl_qq_group}', 'member_42', 'CommunityMember');
            INSERT INTO dashboard_trusted_devices VALUES (1, 'trusted_device_hash');
            INSERT INTO platform_stats VALUES
                (1, 'webchat', 'webchat', 12),
                (2, 'qq_main', 'aiocqhttp', 50);
            """
        )
        conn.commit()

    # 9. Knowledge base (kb.db + kb_demo/{documents.json, index.faiss})
    kb_root = data_dir / "knowledge_base"
    kb_demo = kb_root / "kb_demo"
    kb_demo.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(kb_root / "kb.db"))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE knowledge_bases (kb_id TEXT PRIMARY KEY, kb_name TEXT, description TEXT);
            CREATE TABLE kb_documents (doc_id TEXT PRIMARY KEY, kb_id TEXT, file_path TEXT);
            CREATE TABLE kb_media (media_id TEXT PRIMARY KEY, kb_id TEXT, path TEXT);
            INSERT INTO knowledge_bases VALUES ('demo', 'Public FAQ', 'Docs from {FAKE_WIN_HOME}');
            INSERT INTO kb_documents VALUES ('doc1', 'demo', '{FAKE_LINUX_HOME}/faq.md');
            """
        )
        conn.commit()
    (kb_demo / "documents.json").write_text(
        json.dumps(
            {
                "documents": [
                    {
                        "id": "doc1",
                        "text": f"Community guide without {owner_qq} or {CUSTOM_DENY_TERM}",
                    }
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    faiss_payload = (
        os.urandom(large_faiss_bytes) if large_faiss_bytes > 0 else b"FAISS_SYNTH_INDEX_BYTES_01"
    )
    (kb_demo / "index.faiss").write_bytes(faiss_payload)

    # 10. t2i_templates/ & skills/
    t2i_dir = data_dir / "t2i_templates"
    t2i_dir.mkdir(parents=True, exist_ok=True)
    (t2i_dir / "card.html").write_text(
        f"<html><body>Template path: {FAKE_WIN_HOME}</body></html>\n",
        encoding="utf-8",
    )
    (t2i_dir / "theme.png").write_bytes(b"\x89PNG\r\n\x1a\nSYNTH_PNG_DATA")

    skills_dir = data_dir / "skills" / "greeter_skill"
    skills_dir.mkdir(parents=True, exist_ok=True)
    (skills_dir / "SKILL.md").write_text(
        f"# Greeter Skill\nAvoid {CUSTOM_DENY_TERM} and {FAKE_OPENAI_KEY}\n",
        encoding="utf-8",
    )
    (skills_dir / ".env").write_text(f"SKILL_SECRET={FAKE_GH_PAT}\n", encoding="utf-8")

    return {
        "app_dir": app_dir if include_app_dir else None,
        "data_dir": data_dir,
        "owner_ids": {owner_qq, owner_tg, owner_lark, owner_abconf},
        "wl_qq_group": wl_qq_group,
        "other_qq_group": other_qq_group,
        "tg_group": tg_group,
        "lark_group": lark_group,
        "webchat_cid": webchat_cid,
    }


def _make_astrbot_config(
    tmp_path: Path,
    env: Dict[str, Any],
    *,
    language: str = "zh",
    max_single_file_mib: int = 1800,
    split_size_mib: int = 1800,
    encryption_enabled: bool = False,
    verify_sandbox_import: bool = True,
    repo: str = "",
) -> DeadmanConfig:
    return DeadmanConfig(
        profile=ProfileConfig(
            brand_name="AstrBot Deadman Test",
            bot_name="CompanionBot",
            language=language,
        ),
        github=GitHubConfig(repo=repo),
        archive=ArchiveConfig(
            adapter="astrbot",
            output_dir=str(tmp_path / "output"),
            max_single_file_mib=max_single_file_mib,
            split_size_mib=split_size_mib,
            custom_denylist=[CUSTOM_DENY_TERM],
            encryption_enabled=encryption_enabled,
            astrbot=AstrBotAdapterConfig(
                data_dir=str(env["data_dir"]),
                app_dir=str(env["app_dir"]) if env["app_dir"] is not None else "",
                whitelist_groups=[env["wl_qq_group"]],
                plugin_policies={
                    "astrbot_plugin_notes_optin": "generic_scrub",
                    "astrbot_plugin_secret_excluded": "exclude",
                },
                verify_sandbox_import=verify_sandbox_import,
            ),
        ),
        state_dir=str(tmp_path / "state"),
        state_file=str(tmp_path / "state" / "local_state.json"),
        secrets_dir=str(tmp_path / "state" / "secrets"),
        base_dir=tmp_path,
    )


# ---------------------------------------------------------------------------
# Minimal Test Doubles for DeadmanController E2E Integration Test
# ---------------------------------------------------------------------------


class _MemorySecretStore(SecretStore):
    def __init__(self, initial: Optional[Dict[str, str]] = None) -> None:
        self._store: Dict[str, str] = dict(initial or {})

    @property
    def name(self) -> str:
        return "memory"

    def available(self) -> bool:
        return True

    def get(self, key: str) -> Optional[str]:
        return self._store.get(key)

    def set(self, key: str, value: str) -> None:
        self._store[key] = value

    def delete(self, key: str) -> None:
        self._store.pop(key, None)

    def exists(self, key: str) -> bool:
        return bool(self._store.get(key))


class _FixedActivityProvider(ActivityProvider):
    def __init__(self, ts: datetime) -> None:
        self._ts = ts

    @property
    def name(self) -> str:
        return "fixed_test"

    def probe(self) -> ActivitySignal:
        return ActivitySignal(source=self.name, last_alive_utc=self._ts, healthy=True)


class _StubPopupProvider(PopupProvider):
    @property
    def name(self) -> str:
        return "stub_popup"

    def show_confirm(
        self,
        seconds: int,
        title: str,
        subtitle: str,
        dry_run: bool,
        lang: str = "zh",
    ) -> Tuple[PopupOutcome, str]:
        return ("cancel", "stub")


class _CapturingGitHubSync:
    def __init__(self) -> None:
        self.last_pat_expiry = None
        self.cloud_hb: Optional[HeartbeatState] = None
        self.uploaded_files: Dict[str, bytes] = {}
        self.disk_siblings_at_upload: List[str] = []
        self.checksums_text: str = ""
        self.restore_guide_text: str = ""
        self.audit_report_json: Dict[str, Any] = {}

    def fetch_heartbeat(
        self, token: Optional[str] = None
    ) -> Tuple[Optional[HeartbeatState], Optional[str]]:
        return (self.cloud_hb, "sha-1") if self.cloud_hb is not None else (None, None)

    def push_heartbeat(
        self,
        hb: HeartbeatState,
        commit_message: Optional[str] = None,
        *,
        max_conflict_retries: int = 2,
    ) -> SyncResult:
        self.cloud_hb = HeartbeatState.from_dict(hb.to_dict())
        return SyncResult(
            ok=True,
            action="push_heartbeat",
            commit_sha="commit-1",
            http_status=200,
            updated_at_utc=hb.updated_at_utc,
        )

    def sync_release_artifacts(
        self,
        artifacts: List[Path],
        checksums_path: Path,
        restore_guide_path: Optional[Path] = None,
        audit_report_path: Optional[Path] = None,
        release_body: str = "",
        *,
        tag: Optional[str] = None,
        release_name: Optional[str] = None,
        progress_cb: Optional[Callable[..., None]] = None,
    ) -> ReleaseSyncResult:
        if artifacts:
            self.disk_siblings_at_upload = sorted(
                p.name for p in artifacts[0].parent.iterdir() if p.is_file()
            )
        for p in artifacts:
            self.uploaded_files[p.name] = p.read_bytes()
        self.checksums_text = checksums_path.read_text(encoding="utf-8")
        if restore_guide_path and restore_guide_path.is_file():
            self.restore_guide_text = restore_guide_path.read_text(encoding="utf-8")
        if audit_report_path and audit_report_path.is_file():
            self.audit_report_json = json.loads(audit_report_path.read_text(encoding="utf-8"))
        primary_sha = hashlib.sha256(artifacts[0].read_bytes()).hexdigest()
        return ReleaseSyncResult(
            ok=True,
            tag=tag or "latest-backup",
            release_id=101,
            release_url="https://github.com/example/vault/releases/tag/latest-backup",
            uploaded_assets=[p.name for p in artifacts],
            archive_sha256=primary_sha,
            total_bytes=sum(p.stat().st_size for p in artifacts),
            http_status=201,
        )


# ---------------------------------------------------------------------------
# 1. Registry & Exports Tests
# ---------------------------------------------------------------------------


def test_builtin_adapters_registered_eagerly_and_resolvable() -> None:
    registered = list_adapters()
    assert "astrbot" in registered
    assert "folder" in registered

    ab = get_adapter("astrbot")
    fl = get_adapter("folder")
    assert isinstance(ab, AstrBotAdapter)
    assert ab.adapter_id == "astrbot"
    assert isinstance(fl, FolderAdapter)
    assert fl.adapter_id == "folder"

    # Controller dynamic resolution works without hardcoded adapter imports in core/.
    assert isinstance(resolve_adapter("astrbot"), AstrBotAdapter)
    assert isinstance(resolve_adapter("folder"), FolderAdapter)
    assert adapters_pkg.AstrBotAdapter is AstrBotAdapter
    assert adapters_pkg.FolderAdapter is FolderAdapter


# ---------------------------------------------------------------------------
# 2. Discovery Tests
# ---------------------------------------------------------------------------


def test_discover_multi_platform_4tier_plugins_and_zero_raw_owners(tmp_path: Path) -> None:
    env = _create_synthetic_astrbot_fixture(tmp_path)
    cfg = _make_astrbot_config(tmp_path, env)
    adapter = AstrBotAdapter()

    summary = adapter.discover(cfg)
    assert summary.adapter_id == "astrbot"
    assert summary.detected_version == "4.30.5"
    assert summary.owner_count == len(env["owner_ids"])

    # CRITICAL: DiscoverySummary MUST NEVER leak raw owner IDs!
    summary_json = json.dumps(summary.to_dict(), ensure_ascii=False)
    for oid in env["owner_ids"]:
        assert oid not in summary_json

    # Groups discovered across QQ, Telegram (#), and Lark (%), zero WebChat/private!
    groups_map = {(g.platform_id, g.group_id): g for g in summary.groups}
    assert ("qq_main", env["wl_qq_group"]) in groups_map
    assert groups_map[("qq_main", env["wl_qq_group"])].whitelisted is True
    assert ("tg_main", env["tg_group"]) in groups_map
    assert groups_map[("tg_main", env["tg_group"])].whitelisted is False
    assert ("lark_main", env["lark_group"]) in groups_map
    assert groups_map[("lark_main", env["lark_group"])].whitelisted is False
    assert all(g.platform_id != "webchat" for g in summary.groups)

    # 4-tier plugin recommendations & effective policies
    plugins_map = {p.plugin_id: p for p in summary.plugins}
    assert plugins_map["astrbot_plugin_memory_companion"].recommended_policy == "rule"
    assert plugins_map["astrbot_plugin_memory_companion"].effective_policy == "rule"
    assert plugins_map["astrbot_plugin_mystery_widget"].recommended_policy == "holdback"
    assert plugins_map["astrbot_plugin_mystery_widget"].effective_policy == "holdback"
    assert plugins_map["astrbot_plugin_notes_optin"].recommended_policy == "holdback"
    assert plugins_map["astrbot_plugin_notes_optin"].effective_policy == "generic_scrub"
    assert plugins_map["astrbot_plugin_secret_excluded"].effective_policy == "exclude"


# ---------------------------------------------------------------------------
# 3. Full End-to-End Build -> 7/7 Audit -> Verify Restore Tests
# ---------------------------------------------------------------------------


def test_build_audit_7_gates_and_verify_restore_e2e(tmp_path: Path) -> None:
    env = _create_synthetic_astrbot_fixture(tmp_path)
    cfg = _make_astrbot_config(tmp_path, env, language="zh")
    adapter = AstrBotAdapter()

    workdir = tmp_path / "work"
    output_dir = tmp_path / "output"
    progress_events: List[Tuple[str, str]] = []

    result = adapter.build(
        cfg,
        workdir,
        output_dir,
        progress_cb=lambda stage, detail: progress_events.append((stage, detail)),
    )

    assert result.adapter_id == "astrbot"
    assert result.encrypted is False
    assert result.is_split is False
    assert result.artifacts == [result.primary_archive]
    assert result.primary_archive.is_file()
    assert result.checksums_path.is_file()
    assert result.restore_guide_path.is_file()
    assert any(stage == "done" for stage, _ in progress_events)

    # Verify official AstrBot v1.1 ZIP layout & strictly zero duplicate members.
    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        raw_names = [i.filename for i in zf.infolist() if not i.is_dir()]
        assert len(raw_names) == len(set(raw_names)), "ZIP contains duplicate member paths!"
        members = set(raw_names)

        assert "manifest.json" in members
        assert "databases/main_db.json" in members
        assert "databases/kb_metadata.json" in members
        assert "databases/kb_demo/documents.json" in members
        assert "databases/kb_demo/index.faiss" in members
        assert "config/cmd_config.json" in members
        assert "config/mcp_server.json" in members
        assert "directories/config/abconf_profile01.json" in members
        assert "directories/config/astrbot_plugin_memory_companion_config.json" in members
        assert "directories/config/astrbot_plugin_mystery_widget_config.json" in members
        assert "directories/t2i_templates/card.html" in members
        assert "directories/t2i_templates/theme.png" in members
        assert "directories/skills/greeter_skill/SKILL.md" in members
        assert "directories/skills/greeter_skill/.env" not in members

        # 4-tier plugin verification inside archive:
        # - rule: code + scrubbed plugin_data present
        assert "directories/plugins/astrbot_plugin_memory_companion/main.py" in members
        assert (
            "directories/plugin_data/astrbot_plugin_memory_companion/memory_companion.db"
            in members
        )
        # - generic_scrub: code + scrubbed plugin_data present (audio skipped)
        assert "directories/plugins/astrbot_plugin_notes_optin/main.py" in members
        assert "directories/plugin_data/astrbot_plugin_notes_optin/notes.sqlite3" in members
        assert "directories/plugin_data/astrbot_plugin_notes_optin/voice_memo.wav" not in members
        # - holdback: clean code kept (runtime DBs/.env/cookies/logs stripped!), plugin_data OMITTED
        assert "directories/plugins/astrbot_plugin_mystery_widget/main.py" in members
        assert "directories/plugins/astrbot_plugin_mystery_widget/_conf_schema.json" in members
        assert "directories/plugins/astrbot_plugin_mystery_widget/runtime_cache.db" not in members
        assert (
            "directories/plugins/astrbot_plugin_mystery_widget/disguised_store.dat" not in members
        )
        assert "directories/plugins/astrbot_plugin_mystery_widget/.env" not in members
        assert (
            "directories/plugins/astrbot_plugin_mystery_widget/session_cookies.json" not in members
        )
        assert "directories/plugins/astrbot_plugin_mystery_widget/runtime.log" not in members
        assert not any(
            m.startswith("directories/plugin_data/astrbot_plugin_mystery_widget/")
            for m in members
        )
        # - exclude: code, config, and plugin_data completely OMITTED!
        assert not any("astrbot_plugin_secret_excluded" in m for m in members)

        # Verify manifest.json v1.1 fields & official AstrBotImporter-compatible schema
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["version"] == "1.1"
        assert manifest["astrbot_version"] == "4.30.5"
        assert manifest["origin"] == "exported"
        assert manifest["exported_at"]
        assert manifest["schema_version"] == "4.30_rev01"
        assert manifest["has_config"] is True
        assert manifest["has_knowledge_bases"] is True
        assert isinstance(manifest["tables"]["main_db"], list)
        assert all(isinstance(t, str) for t in manifest["tables"]["main_db"])
        assert "conversations_v3" in manifest["tables"]["main_db"]
        assert isinstance(manifest["tables"]["kb_metadata"], list)
        assert manifest["tables"]["kb_documents"] == {"demo": "documents"}
        assert isinstance(manifest["statistics"]["main_db"], dict)
        assert "config/cmd_config.json" in manifest["files"]
        assert "config/mcp_server.json" in manifest["files"]
        assert "plugins" in manifest["directories"]
        assert "plugin_data" in manifest["directories"]
        assert "config" in manifest["directories"]
        assert "databases/main_db.json" in manifest["checksums"]
        assert "config/cmd_config.json" in manifest["checksums"]
        assert all(
            isinstance(v, str) and v.startswith("sha256:") and len(v) == 71
            for v in manifest["checksums"].values()
        )
        assert manifest["statistics"]["total_files"] == len(members) - 1

        # Verify P2-2: zero synthetic conversation_id injected into conversation_events
        main_db_loaded = json.loads(zf.read("databases/main_db.json").decode("utf-8"))
        for ev_row in main_db_loaded["conversation_events"]:
            assert "conversation_ref" in ev_row
            assert "conversation_id" not in ev_row

    # Verify RESTORE-GUIDE.md and RedactionEntry manifest contain ZERO raw secrets!
    guide_text = result.restore_guide_path.read_text(encoding="utf-8")
    redactions_text = json.dumps([r.to_dict() for r in result.redaction_manifest])
    assert "4.30.5" in guide_text
    assert "holdback" in guide_text
    assert len(result.redaction_manifest) > 0
    for forbidden_secret in (
        FAKE_OPENAI_KEY,
        FAKE_RELAY_KEY,
        FAKE_GOOGLE_KEY,
        FAKE_GH_PAT,
        FAKE_GH_FINE,
        FAKE_TG_TOKEN,
        FAKE_SLACK_BOT,
        FAKE_MCP_SECRET,
        FAKE_JWT,
        "SCHEMA_DECLARED_SECRET_VALUE_8877",
        "NESTED_PASSWORD_SECRET_5544",
        "CoreVaultSecretValue_778899",
        "SuperSecretDashboardPassword99!",
    ):
        assert forbidden_secret not in guide_text
        assert forbidden_secret not in redactions_text

    # Run 7-gate ZeroLeakAuditor via adapter.audit() — MUST pass 7/7 with 0 hits!
    report = adapter.audit(result, cfg, workdir)
    failed_gates = [g.to_dict() for g in report.gates if not g.passed]
    assert report.passed is True, f"Audit failed: {failed_gates}"
    assert report.total_hits == 0
    assert [g.gate_id for g in report.gates] == list(GATE_IDS)
    assert all(g.passed and g.hits == 0 for g in report.gates)
    assert report.scanned_sqlite_files == 2
    assert result.audit_report_path.is_file()

    # Independent fresh adapter instance (no in-memory harvest cache) MUST also pass 7/7!
    fresh_report = AstrBotAdapter().audit(result, cfg, workdir)
    assert fresh_report.passed is True
    assert fresh_report.total_hits == 0

    # Verify restore drill passes cleanly!
    verify = adapter.verify_restore(result, cfg, workdir)
    assert verify.passed is True, f"verify_restore errors: {verify.errors}"
    assert verify.errors == []
    assert verify.checks["checksums_matched"] is True
    assert verify.checks["zip_crc_ok"] is True
    assert verify.checks["manifest_valid"] is True
    assert verify.checks["main_db_valid"] is True
    assert verify.checks["sqlite_checked"] == 2
    assert verify.checks["sandbox_import"] == "skipped_no_importer"


def test_verify_restore_skips_sandbox_gracefully_when_app_dir_absent(tmp_path: Path) -> None:
    """Docker data-only mounts (no app_dir) pass verify_restore with skipped_no_app_dir."""
    env = _create_synthetic_astrbot_fixture(tmp_path, include_app_dir=False)
    cfg = _make_astrbot_config(tmp_path, env, verify_sandbox_import=True)
    cfg.archive.astrbot.astrbot_version_override = "4.30.5"
    adapter = AstrBotAdapter()

    result = adapter.build(cfg, tmp_path / "work", tmp_path / "output")
    report = adapter.audit(result, cfg, tmp_path / "work")
    assert report.passed is True and report.total_hits == 0

    verify = adapter.verify_restore(result, cfg, tmp_path / "work")
    assert verify.passed is True
    assert verify.errors == []
    assert verify.checks["sandbox_import"] == "skipped_no_app_dir"


def test_verify_restore_runs_isolated_sandbox_importer_subprocess(tmp_path: Path) -> None:
    """When app_dir exposes astrbot.core.backup.importer, isolated subprocess check executes."""
    env = _create_synthetic_astrbot_fixture(tmp_path, include_app_dir=True)
    importer_dir = env["app_dir"] / "astrbot" / "core" / "backup"
    importer_dir.mkdir(parents=True, exist_ok=True)
    (env["app_dir"] / "astrbot" / "core" / "__init__.py").write_text("", encoding="utf-8")
    (importer_dir / "__init__.py").write_text("", encoding="utf-8")
    (importer_dir / "importer.py").write_text(
        "import json, zipfile\n"
        "class AstrBotImporter:\n"
        "    @staticmethod\n"
        "    def validate_backup_file(path: str) -> None:\n"
        "        with zipfile.ZipFile(path, 'r') as zf:\n"
        "            manifest = json.loads(zf.read('manifest.json').decode('utf-8'))\n"
        "            assert manifest['version'] == '1.1'\n"
        "            assert 'databases/main_db.json' in zf.namelist()\n",
        encoding="utf-8",
    )

    cfg = _make_astrbot_config(tmp_path, env, verify_sandbox_import=True)
    adapter = AstrBotAdapter()
    result = adapter.build(cfg, tmp_path / "work", tmp_path / "output")

    verify = adapter.verify_restore(result, cfg, tmp_path / "work")
    assert verify.passed is True, f"Sandbox verify failed: {verify.errors}"
    assert verify.errors == []
    assert verify.checks["sandbox_import"] == "passed"


# ---------------------------------------------------------------------------
# 4. Split-Archive Build + Dual SHA256SUMS + Audit + Verify Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("large_faiss_bytes", "max_mib", "split_mib"),
    [
        # Real MiB-threshold split via incompressible FAISS index (~1.3 MiB > 1 MiB)
        (int(1.3 * 1024 * 1024), 1, 1),
        # Tiny test override (max_single_file_mib=0 forces multi-part split)
        (0, 0, 0),
    ],
)
def test_split_archive_build_dual_checksums_audit_and_verify(
    tmp_path: Path,
    large_faiss_bytes: int,
    max_mib: int,
    split_mib: int,
) -> None:
    env = _create_synthetic_astrbot_fixture(tmp_path, large_faiss_bytes=large_faiss_bytes)
    cfg = _make_astrbot_config(
        tmp_path,
        env,
        language="en",
        max_single_file_mib=max_mib,
        split_size_mib=split_mib,
    )
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    output_dir = tmp_path / "output"

    result = adapter.build(cfg, workdir, output_dir)
    assert result.is_split is True
    assert len(result.artifacts) >= 2
    assert result.artifacts[0].name.endswith(".part001")
    assert result.artifacts[1].name.endswith(".part002")
    assert not (output_dir / cfg.archive.archive_name).exists()

    # Dual SHA256SUMS.txt records EVERY .partNNN AND the reassembled full archive hash!
    parsed_sums = parse_checksums_file(result.checksums_path)
    assert cfg.archive.archive_name in parsed_sums
    assert parsed_sums[cfg.archive.archive_name] == result.stats["full_archive_sha256"]
    for part in result.artifacts:
        assert part.name in parsed_sums
        assert parsed_sums[part.name] == compute_file_sha256(part)

    # RESTORE-GUIDE.md includes split reassembly commands.
    guide_text = result.restore_guide_path.read_text(encoding="utf-8")
    assert "copy /b" in guide_text
    assert "cat " in guide_text

    # Audit & verify_restore both reassemble parts and pass!
    report = adapter.audit(result, cfg, workdir)
    failed_split = [g.to_dict() for g in report.gates if not g.passed]
    assert report.passed is True, f"Split audit failed: {failed_split}"
    assert report.total_hits == 0
    assert all(g.passed for g in report.gates)

    verify = adapter.verify_restore(result, cfg, workdir)
    assert verify.passed is True, f"Split verify failed: {verify.errors}"
    assert verify.errors == []
    assert verify.checks["reassembled"] is True
    assert verify.checks["checksums_matched"] is True
    assert verify.checks["manifest_valid"] is True
    assert verify.checks["main_db_valid"] is True


# ---------------------------------------------------------------------------
# 5. Guardrails: Disk Space, Symlink Escape, and Fail-Closed Tamper Detection
# ---------------------------------------------------------------------------


def test_build_checks_disk_space_and_blocks_symlink_escapes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _create_synthetic_astrbot_fixture(tmp_path)
    cfg = _make_astrbot_config(tmp_path, env)
    adapter = AstrBotAdapter()

    # 1. Disk space guard raises DiskSpaceError immediately.
    monkeypatch.setattr(
        "astrbot_deadman.adapters.astrbot.adapter.check_free_disk_space",
        lambda _dir, _req, multiplier=2.5: (False, 1024, 999_999_999),
    )
    with pytest.raises(DiskSpaceError):
        adapter.build(cfg, tmp_path / "work", tmp_path / "output")

    monkeypatch.undo()

    # 2. External symlink/junction inside t2i_templates MUST NOT exfiltrate outside data_dir.
    outside = tmp_path / "outside_secrets"
    outside.mkdir()
    outside_secret = outside / "exfil.txt"
    outside_secret.write_text("OUTSIDE_SYMLINK_EXFIL_SENTINEL", encoding="utf-8")

    escape_target = env["data_dir"] / "t2i_templates" / "escape_dir"
    created_escape = False
    try:
        os.symlink(outside, escape_target, target_is_directory=True)
        created_escape = True
    except (OSError, NotImplementedError):
        if sys.platform == "win32":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(escape_target), str(outside)],
                capture_output=True,
                check=False,
            )
            created_escape = proc.returncode == 0 and escape_target.exists()

    if created_escape:
        res = adapter.build(cfg, tmp_path / "work2", tmp_path / "output2")
        with zipfile.ZipFile(res.primary_archive, "r") as zf:
            names = set(zf.namelist())
            assert not any("exfil.txt" in n for n in names)


def test_tampered_archive_fails_audit_and_verify_restore(tmp_path: Path) -> None:
    env = _create_synthetic_astrbot_fixture(tmp_path)
    cfg = _make_astrbot_config(tmp_path, env)
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    output_dir = tmp_path / "output"

    result = adapter.build(cfg, workdir, output_dir)

    # Inject a leaked secret file into the built ZIP without updating manifest/SHA256SUMS.
    with zipfile.ZipFile(result.primary_archive, "a", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("directories/config/leaked.txt", f"Leaked: {FAKE_OPENAI_KEY}\n")

    report = adapter.audit(result, cfg, workdir)
    assert report.passed is False
    assert report.total_hits > 0
    gates_by_id = {g.gate_id: g for g in report.gates}
    assert gates_by_id["gate_manifest_checksums"].passed is False
    assert gates_by_id["gate_secrets_and_relays"].passed is False

    verify = adapter.verify_restore(result, cfg, workdir)
    assert verify.passed is False
    assert len(verify.errors) > 0


# ---------------------------------------------------------------------------
# 6. Full DeadmanController + AstrBotAdapter + StreamingAeadCipher Roundtrip
# ---------------------------------------------------------------------------


def test_controller_e2e_astrbot_adapter_aead_encrypt_decrypt_verify_roundtrip(
    tmp_path: Path,
) -> None:
    """Proves full pipeline: build -> 7/7 audit -> verify -> AEAD encrypt -> upload -> decrypt."""
    env = _create_synthetic_astrbot_fixture(tmp_path)
    cfg = _make_astrbot_config(
        tmp_path,
        env,
        language="en",
        encryption_enabled=True,
        repo="example/astrbot-continuity-vault",
    )
    cfg_path = tmp_path / "config.json"
    save_config(cfg, cfg_path, validate=False)

    passphrase = "Synthetic-Correct-Horse-Battery-Staple-2026!"
    secrets = _MemorySecretStore({cfg.archive.encryption_passphrase_key: passphrase})
    gh = _CapturingGitHubSync()
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    cipher = StreamingAeadCipher()

    # Deliberately omit `adapter=` so DeadmanController resolves "astrbot" via AdapterRegistry!
    controller = DeadmanController(
        cfg,
        config_path=cfg_path,
        secret_store=secrets,
        activity_provider=_FixedActivityProvider(now),
        github_sync=gh,
        notifier=NotificationHub(),
        popup_provider=_StubPopupProvider(),
        cipher=cipher,
        clock=lambda: now,
    )

    sync_res = controller.run_backup_sync(force=True)
    assert sync_res.ok is True, f"Controller backup failed: {sync_res.detail}"
    assert sync_res.adapter_id == "astrbot"
    assert sync_res.encrypted is True
    assert sync_res.uploaded is True
    assert sync_res.audit_report is not None
    assert sync_res.audit_report.passed is True
    assert sync_res.audit_report.total_hits == 0
    assert sync_res.audit_report.encrypted is True
    assert [g.gate_id for g in sync_res.audit_report.gates] == list(GATE_IDS)
    assert sync_res.verify_result is not None
    assert sync_res.verify_result.passed is True

    # Plaintext .zip MUST have been deleted BEFORE upload!
    assert cfg.archive.archive_name not in gh.disk_siblings_at_upload
    enc_name = f"{cfg.archive.archive_name}.enc"
    assert enc_name in gh.uploaded_files
    assert "standalone_decrypt.py" in gh.uploaded_files
    assert "standalone_decrypt.py" in gh.restore_guide_text
    assert gh.audit_report_json["passed"] is True
    assert gh.audit_report_json["total_hits"] == 0
    assert gh.audit_report_json["encrypted"] is True

    # Decrypt uploaded .zip.enc offline and re-verify with ZeroLeakAuditor & ZIP inspection!
    enc_copy = tmp_path / "downloaded" / enc_name
    enc_copy.parent.mkdir(parents=True, exist_ok=True)
    enc_copy.write_bytes(gh.uploaded_files[enc_name])
    assert is_encrypted_envelope(enc_copy) is True

    decrypted_zip = tmp_path / "downloaded" / "restored.zip"
    cipher.decrypt_file(enc_copy, decrypted_zip, passphrase)
    assert decrypted_zip.is_file()

    # Re-run independent 7-gate audit on decrypted ZIP!
    re_audit = ZeroLeakAuditor().audit(
        decrypted_zip,
        AuditContext(
            owner_ids=env["owner_ids"],
            private_session_ids={env["webchat_cid"]},
            harvested_secrets={FAKE_OPENAI_KEY, FAKE_RELAY_KEY, FAKE_TG_TOKEN, FAKE_MCP_SECRET},
            relay_hosts={CUSTOM_RELAY_HOST, ABCONF_RELAY_HOST},
            os_usernames={"alice", "bob"},
            excluded_plugins={"astrbot_plugin_secret_excluded"},
            custom_denylist=[CUSTOM_DENY_TERM],
            whitelisted_group_ids={env["wl_qq_group"]},
        ),
        workdir=tmp_path / "decrypt_audit_work",
    )
    assert re_audit.passed is True
    assert re_audit.total_hits == 0

    with zipfile.ZipFile(decrypted_zip, "r") as zf:
        assert zf.testzip() is None
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["version"] == "1.1"
        assert manifest["astrbot_version"] == "4.30.5"
        main_db = json.loads(zf.read("databases/main_db.json").decode("utf-8"))
        assert len(main_db["conversations_v3"]) == 3
        assert main_db["webchat_threads"] == []

    # Heartbeat metadata recorded verified audit state in cloud!
    assert gh.cloud_hb is not None
    assert gh.cloud_hb.last_backup_audit_passed is True
    assert gh.cloud_hb.last_backup_utc == format_utc_datetime(now)


# ---------------------------------------------------------------------------
# 7. Phase 4 Regression Tests (P0-2, P0-3, P0-5, P1-2, P2-1)
# ---------------------------------------------------------------------------


def test_p0_2_kb_fts5_shadow_blobs_export_clean_official_documents_json(
    tmp_path: Path,
) -> None:
    """KB doc.db with FTS5 shadow BLOB tables exports clean ``{"documents": [...]}``."""
    env = _create_synthetic_astrbot_fixture(tmp_path)
    kb_root = env["data_dir"] / "knowledge_base"
    kb_fts_dir = kb_root / "kb_fts_uuid_01"
    kb_fts_dir.mkdir(parents=True, exist_ok=True)
    doc_db = kb_fts_dir / "doc.db"
    owner_qq = "10001001"

    with closing(sqlite3.connect(str(doc_db))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE documents (
                id INTEGER PRIMARY KEY,
                doc_id TEXT UNIQUE NOT NULL,
                text TEXT NOT NULL,
                metadata TEXT,
                raw_embedding BLOB
            );
            CREATE VIRTUAL TABLE documents_fts USING fts5(
                search_text,
                content='',
                tokenize='unicode61'
            );
            INSERT INTO documents VALUES (
                1,
                'chunk-uuid-1',
                'Public FAQ chunk without {owner_qq} or {CUSTOM_DENY_TERM}',
                '{{"kb_doc_id":"d1","source":"{FAKE_WIN_HOME.replace(chr(92), chr(92) * 2)}"}}',
                X'DEADBEEFCAFEBABE'
            );
            INSERT INTO documents_fts(rowid, search_text) VALUES (1, 'public faq chunk');
            """
        )
        conn.commit()
    (kb_fts_dir / "index.faiss").write_bytes(b"FAISS_FTS_INDEX_DATA")

    cfg = _make_astrbot_config(tmp_path, env)
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "output")

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        docs_payload = json.loads(
            zf.read("databases/kb_fts_uuid_01/documents.json").decode("utf-8")
        )
        assert list(docs_payload.keys()) == ["documents"]
        assert len(docs_payload["documents"]) == 1
        doc_row = docs_payload["documents"][0]
        assert doc_row["doc_id"] == "chunk-uuid-1"
        assert "raw_embedding" not in doc_row
        assert owner_qq not in doc_row["text"]
        assert CUSTOM_DENY_TERM not in doc_row["text"]
        # Metadata remains valid JSON after OS home path scrubbing!
        parsed_meta = json.loads(doc_row["metadata"])
        assert parsed_meta["kb_doc_id"] == "d1"
        assert "alice" not in doc_row["metadata"]

        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["tables"]["kb_documents"]["fts_uuid_01"] == "documents"

    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]


def test_p0_5_pipeline_order_scrubs_harvested_non_sk_key_and_relay_from_main_db(
    tmp_path: Path,
) -> None:
    """Harvested non-sk API keys & custom relay hosts are scrubbed from main_db; digits safe."""
    env = _create_synthetic_astrbot_fixture(tmp_path)
    non_sk_key = "OpaqueCustomVendorKey_XYZ987654"
    numeric_appid = "1020304050"

    # Inject a non-sk API key, a 10-digit app_id + matching non-secret numeric field into cmd_config
    cmd_path = env["data_dir"] / "cmd_config.json"
    cmd_data = json.loads(cmd_path.read_text(encoding="utf-8"))
    cmd_data["provider_sources"].append(
        {
            "id": "opaque_vendor",
            "type": "openai",
            "api_base": f"https://{CUSTOM_RELAY_HOST}/opaque",
            "key": [non_sk_key],
        }
    )
    cmd_data["platform"][0]["app_id"] = numeric_appid
    cmd_data["numeric_bot_reference"] = numeric_appid
    cmd_path.write_text(json.dumps(cmd_data, indent=2), encoding="utf-8")

    # Embed that exact non-sk key & relay host inside data_v4.db (conversation_events)!
    main_db = env["data_dir"] / "data_v4.db"
    with closing(sqlite3.connect(str(main_db))) as conn:
        conn.execute(
            "UPDATE conversation_events SET payload = ? WHERE event_id = 'ev-3'",
            (
                json.dumps(
                    {
                        "role": "user",
                        "content": (
                            f"Using relay https://{CUSTOM_RELAY_HOST}/v1 with {non_sk_key}"
                        ),
                    }
                ),
            ),
        )
        conn.commit()

    cfg = _make_astrbot_config(tmp_path, env)
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "output")

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        main_db_text = zf.read("databases/main_db.json").decode("utf-8")
        assert non_sk_key not in main_db_text
        assert CUSTOM_RELAY_HOST not in main_db_text

    # 7-gate audit MUST pass 7/7 (zero harvested secret leak AND zero pure-digit self-collision!).
    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]


@pytest.mark.parametrize("is_async", [False, True])
def test_p1_2_verify_restore_runs_real_pre_check_and_fails_on_invalid(
    tmp_path: Path,
    is_async: bool,
) -> None:
    """verify_restore invokes AstrBotImporter.pre_check() (sync & async) and honors rejections."""
    env = _create_synthetic_astrbot_fixture(tmp_path, include_app_dir=True)
    importer_dir = env["app_dir"] / "astrbot" / "core" / "backup"
    importer_dir.mkdir(parents=True, exist_ok=True)
    (env["app_dir"] / "astrbot" / "core" / "__init__.py").write_text("", encoding="utf-8")
    (importer_dir / "__init__.py").write_text("", encoding="utf-8")

    def_kw = "async def" if is_async else "def"
    (importer_dir / "importer.py").write_text(
        "import dataclasses, json, zipfile\n"
        "@dataclasses.dataclass\n"
        "class ImportPreCheckResult:\n"
        "    valid: bool = False\n"
        "    can_import: bool = False\n"
        "    version_status: str = ''\n"
        "    error: str = ''\n"
        "class AstrBotImporter:\n"
        f"    {def_kw} pre_check(self, zip_path: str) -> ImportPreCheckResult:\n"
        "        with zipfile.ZipFile(zip_path, 'r') as zf:\n"
        "            manifest = json.loads(zf.read('manifest.json').decode('utf-8'))\n"
        "            for p, digest in manifest['checksums'].items():\n"
        "                if not digest.startswith('sha256:'):\n"
        "                    return ImportPreCheckResult(False, False, '', "
        "f'Unsupported checksum format for {p}')\n"
        "            main_tbls = manifest['tables']['main_db']\n"
        "            if not isinstance(main_tbls, list) or not all("
        "isinstance(x, str) for x in main_tbls):\n"
        "                return ImportPreCheckResult(False, False, '', "
        "'manifest.json tables.main_db must be a list of strings')\n"
        "            if manifest.get('astrbot_version') != '4.30.5':\n"
        "                return ImportPreCheckResult(True, False, 'major_diff', "
        "'Major version mismatch')\n"
        "            return ImportPreCheckResult(True, True, 'match', '')\n",
        encoding="utf-8",
    )

    cfg = _make_astrbot_config(tmp_path, env, verify_sandbox_import=True)
    adapter = AstrBotAdapter()
    result = adapter.build(cfg, tmp_path / "work", tmp_path / "output")

    verify_ok = adapter.verify_restore(result, cfg, tmp_path / "work")
    assert verify_ok.passed is True, f"pre_check failed unexpectedly: {verify_ok.errors}"
    assert verify_ok.checks["sandbox_import"] == "passed"

    # Now mutate importer to reject the archive -> verify_restore MUST return passed=False!
    (importer_dir / "importer.py").write_text(
        "import dataclasses\n"
        "@dataclasses.dataclass\n"
        "class ImportPreCheckResult:\n"
        "    valid: bool = False\n"
        "    can_import: bool = False\n"
        "    version_status: str = 'major_diff'\n"
        "    error: str = 'Simulated AstrBot pre_check rejection'\n"
        "class AstrBotImporter:\n"
        f"    {def_kw} pre_check(self, zip_path: str) -> ImportPreCheckResult:\n"
        "        return ImportPreCheckResult()\n",
        encoding="utf-8",
    )
    verify_fail = adapter.verify_restore(result, cfg, tmp_path / "work")
    assert verify_fail.passed is False
    assert verify_fail.checks["sandbox_import"] == "failed"
    assert any("Simulated AstrBot pre_check rejection" in e for e in verify_fail.errors)


def test_p2_1_disk_space_estimate_excludes_temp_and_holdback_plugin_data(
    tmp_path: Path,
) -> None:
    """Included-only byte estimate ignores data/temp/ and holdback/exclude plugin_data/."""
    from astrbot_deadman.adapters.astrbot.adapter import _estimate_included_bytes
    from astrbot_deadman.adapters.astrbot.discovery import discover_astrbot_context

    env = _create_synthetic_astrbot_fixture(tmp_path)
    temp_dir = env["data_dir"] / "temp"
    temp_dir.mkdir(parents=True, exist_ok=True)
    (temp_dir / "transient_blob.bin").write_bytes(b"\x00" * (2 * 1024 * 1024))

    holdback_data = env["data_dir"] / "plugin_data" / "astrbot_plugin_mystery_widget"
    (holdback_data / "huge_unvetted.bin").write_bytes(b"\x00" * (2 * 1024 * 1024))

    cfg = _make_astrbot_config(tmp_path, env)
    ctx = discover_astrbot_context(cfg)
    included = _estimate_included_bytes(ctx)
    # Must be far below the 4 MiB of excluded temp/ + holdback plugin_data/ files!
    assert included < 1 * 1024 * 1024


def test_p1_2_discover_astrbot_python_candidates_prioritizes_sibling_embedded_python(
    tmp_path: Path,
) -> None:
    """Auto-detection finds AstrBot's sibling embedded Python before sys.executable."""
    from astrbot_deadman.adapters.astrbot.adapter import _discover_astrbot_python_candidates

    # Desktop layout: <root>/backend/app (importer_root) & <root>/backend/python/python.exe
    app_root = tmp_path / "astrbot_desktop"
    importer_root = app_root / "backend" / "app"
    importer_root.mkdir(parents=True)
    embedded_py = app_root / "backend" / "python" / "python.exe"
    embedded_py.parent.mkdir(parents=True)
    embedded_py.write_bytes(b"")

    candidates = _discover_astrbot_python_candidates(app_root, importer_root)
    assert candidates[0].resolve() == embedded_py.resolve()
    assert Path(sys.executable).resolve() in [c.resolve() for c in candidates]


def test_r2_adapter_wires_webchat_cids_and_plugin_code_scrub_signals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Adapter wires webchat_cids into ScrubContext and secrets/relays/owners into code scrub."""
    import astrbot_deadman.adapters.astrbot.adapter as adapter_mod

    env = _create_synthetic_astrbot_fixture(tmp_path)
    cfg = _make_astrbot_config(tmp_path, env)

    captured_main_db_ctx: List[Any] = []
    captured_code_calls: List[Dict[str, Any]] = []
    orig_scrub_main_db = adapter_mod.scrub_main_db
    orig_sanitize_code = adapter_mod.sanitize_plugin_code_dir

    def _spy_scrub_main_db(*args: Any, **kwargs: Any) -> Any:
        captured_main_db_ctx.append(kwargs.get("ctx"))
        return orig_scrub_main_db(*args, **kwargs)

    def _spy_sanitize_code(
        plugin_id: str,
        src_plugin_dir: Path,
        dst_plugin_dir: Path,
        *,
        policy: str = "holdback",
        include_media_cache: bool = False,
        os_usernames: Any = (),
        harvested_secrets: Any = (),
        relay_hosts: Any = (),
        owner_ids: Any = (),
    ) -> Any:
        captured_code_calls.append(
            {
                "plugin_id": plugin_id,
                "harvested_secrets": set(harvested_secrets),
                "relay_hosts": set(relay_hosts),
                "owner_ids": set(owner_ids),
            }
        )
        return orig_sanitize_code(
            plugin_id,
            src_plugin_dir,
            dst_plugin_dir,
            policy=policy,
            include_media_cache=include_media_cache,
            os_usernames=os_usernames,
        )

    monkeypatch.setattr(adapter_mod, "scrub_main_db", _spy_scrub_main_db)
    monkeypatch.setattr(adapter_mod, "sanitize_plugin_code_dir", _spy_sanitize_code)

    adapter = AstrBotAdapter()
    adapter.build(cfg, tmp_path / "work", tmp_path / "output")

    assert len(captured_main_db_ctx) == 1
    scrub_ctx = captured_main_db_ctx[0]
    if hasattr(scrub_ctx, "webchat_cids"):
        assert env["webchat_cid"] in scrub_ctx.webchat_cids

    assert len(captured_code_calls) >= 1
    assert any(FAKE_OPENAI_KEY in c["harvested_secrets"] for c in captured_code_calls)
    assert any(CUSTOM_RELAY_HOST in c["relay_hosts"] for c in captured_code_calls)
    assert any("10001001" in c["owner_ids"] for c in captured_code_calls)

    # RFC example domains filtered out of relay hosts while custom relays preserved
    filtered = adapter_mod._filter_relay_hosts(
        {"api.example.com", "sub.example.org", CUSTOM_RELAY_HOST}
    )
    assert filtered == {CUSTOM_RELAY_HOST}


def test_r3_plugin_config_scrubs_private_only_session_ids_and_webchat_cids(
    tmp_path: Path,
) -> None:
    """Plugin & core configs scrub private_only_session_ids & webchat_cids via all_private_ids."""
    env = _create_synthetic_astrbot_fixture(tmp_path)
    dm_only_user = "dm_only_friend_998877"
    webchat_cid = env["webchat_cid"]

    # Seed a DM-only user in data_v4.db (never appears in whitelisted group)
    with closing(sqlite3.connect(str(env["data_dir"] / "data_v4.db"))) as conn:
        conn.execute(
            "INSERT INTO conversations_v3 VALUES "
            "(99, 'conv-dm-only', 'qq_main', ?, 'DM Only', 'persona_1', NULL, 0, NULL)",
            (f"qq_main:FriendMessage:{dm_only_user}",),
        )
        conn.commit()

    # Reference that dm_only_user and webchat_cid inside a non-secret field of a plugin config!
    plug_cfg = env["data_dir"] / "config" / "astrbot_plugin_memory_companion_config.json"
    cfg_obj = json.loads(plug_cfg.read_text(encoding="utf-8"))
    cfg_obj["recent_targets"] = [dm_only_user, webchat_cid]
    cfg_obj["last_note"] = f"Contacted {dm_only_user} on {webchat_cid}"
    plug_cfg.write_text(json.dumps(cfg_obj, indent=2), encoding="utf-8")

    cfg = _make_astrbot_config(tmp_path, env)
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "output")

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        staged_cfg = zf.read(
            "directories/config/astrbot_plugin_memory_companion_config.json"
        ).decode("utf-8")
        assert dm_only_user not in staged_cfg
        assert webchat_cid not in staged_cfg

    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]


def test_placeholder_os_usernames_in_db_do_not_pollute_harvest_or_break_plugin_code(
    tmp_path: Path,
) -> None:
    """Free-form DB paths with placeholder usernames scrub cleanly without poisoning Gate 6."""
    from astrbot_deadman.adapters.astrbot.config_scrubber import (
        CompiledTextScrubber,
        scrub_os_home_paths,
    )

    # 1. Unit verification: scrub_os_home_paths & CompiledTextScrubber redact placeholders when
    #    preserve_placeholder=False WITHOUT adding them to harvested_os_usernames.
    win_user_path = "C:\\" + "Users\\" + "user\\Documents\\notes.txt"
    linux_ubuntu_path = "/home/" + "ubuntu/workspace/demo.py"
    win_real_path = "C:\\" + "Users\\" + "devworker99\\secret.txt"

    sink_direct: set[str] = set()
    scrubbed_direct, reasons_direct = scrub_os_home_paths(
        f"Win={win_user_path} Lin={linux_ubuntu_path} Real={win_real_path}",
        harvested_os_usernames=sink_direct,
        preserve_placeholder_users=False,
    )
    assert win_user_path not in scrubbed_direct
    assert linux_ubuntu_path not in scrubbed_direct
    assert win_real_path not in scrubbed_direct
    assert scrubbed_direct.count("<REDACTED_PATH>") == 3
    assert reasons_direct
    assert sink_direct == {"devworker99"}

    sink_compiled: set[str] = set()
    compiled = CompiledTextScrubber(preserve_placeholder_home_paths=False)
    scrubbed_compiled, reasons_compiled = compiled.scrub(
        f"Win={win_user_path} Lin={linux_ubuntu_path} Real={win_real_path}",
        harvested_os_usernames_sink=sink_compiled,
    )
    assert win_user_path not in scrubbed_compiled
    assert linux_ubuntu_path not in scrubbed_compiled
    assert win_real_path not in scrubbed_compiled
    assert scrubbed_compiled.count("<REDACTED_PATH>") == 3
    assert reasons_compiled
    assert sink_compiled == {"devworker99"}

    # 2. End-to-end: whitelisted group conversation_events contains placeholder Win/Linux home
    #    paths while plugin code contains benign fallback paths.
    env = _create_synthetic_astrbot_fixture(tmp_path)
    plugin_dir = env["data_dir"] / "plugins" / "astrbot_plugin_placeholder_paths"
    plugin_dir.mkdir(parents=True, exist_ok=True)
    benign_qq_path = "/home/" + "user/.config/QQ"
    benign_ubuntu_path = "/home/" + "ubuntu/.config/demo"
    (plugin_dir / "config.py").write_text(
        f'NAPCAT_KNOWN_DESTS = ["{benign_qq_path}"]\n'
        f'FALLBACK_ROOTS = ["{benign_ubuntu_path}"]\n',
        encoding="utf-8",
    )

    event_payload = json.dumps(
        {
            "role": "user",
            "content": f"Example paths {win_user_path} and {linux_ubuntu_path}",
        }
    )
    with closing(sqlite3.connect(str(env["data_dir"] / "data_v4.db"))) as conn:
        conn.execute(
            "INSERT INTO conversation_events VALUES "
            "(1, 6, 'ev-ph-1', 'message.appended', 1, ?, NULL)",
            (event_payload,),
        )
        conn.commit()

    cfg = _make_astrbot_config(tmp_path, env)
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "output")

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        main_db_text = zf.read("databases/main_db.json").decode("utf-8")
        assert win_user_path not in main_db_text
        assert linux_ubuntu_path not in main_db_text
        assert "<REDACTED_PATH>" in main_db_text

        staged_plugin = zf.read(
            "directories/plugins/astrbot_plugin_placeholder_paths/config.py"
        ).decode("utf-8")
        assert benign_qq_path in staged_plugin
        assert benign_ubuntu_path in staged_plugin

    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]
    assert report.total_hits == 0


def test_db_discovered_real_os_username_scrubbed_from_plugin_code_in_aligned_order(
    tmp_path: Path,
) -> None:
    """Real non-placeholder OS username & secret found ONLY in DB also scrub plugin code."""
    env = _create_synthetic_astrbot_fixture(tmp_path)
    real_uname = "devworker99"
    db_win_path = "C:\\" + "Users\\" + real_uname + "\\private\\notes.txt"
    plugin_lin_path = "/home/" + real_uname + "/app/data"
    plugin_tilde_path = "~" + real_uname + "/.cache/plugin"
    db_only_secret = "sk" + "-proj-DbOnlyDiscoveredSecretToken987654321"

    # Seed real username and secret ONLY in data_v4.db (absent from cmd_config & plugin configs).
    event_payload = json.dumps(
        {
            "role": "user",
            "content": f"Stored at {db_win_path} using token {db_only_secret}",
        }
    )
    with closing(sqlite3.connect(str(env["data_dir"] / "data_v4.db"))) as conn:
        conn.execute(
            "INSERT INTO conversation_events VALUES "
            "(1, 7, 'ev-real-1', 'message.appended', 1, ?, NULL)",
            (event_payload,),
        )
        conn.commit()

    # Plugin code references the same real username (both /home/ and tilde ~user) and secret.
    plugin_dir = env["data_dir"] / "plugins" / "astrbot_plugin_real_user_ref"
    plugin_dir.mkdir(parents=True, exist_ok=True)
    (plugin_dir / "main.py").write_text(
        f'DATA_DIR = "{plugin_lin_path}"\n'
        f'CACHE_DIR = "{plugin_tilde_path}"\n'
        f'FALLBACK_TOKEN = "{db_only_secret}"\n',
        encoding="utf-8",
    )

    cfg = _make_astrbot_config(tmp_path, env)
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "output")

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        main_db_text = zf.read("databases/main_db.json").decode("utf-8")
        assert real_uname not in main_db_text
        assert db_only_secret not in main_db_text

        staged_plugin = zf.read(
            "directories/plugins/astrbot_plugin_real_user_ref/main.py"
        ).decode("utf-8")
        assert real_uname not in staged_plugin
        assert plugin_lin_path not in staged_plugin
        assert plugin_tilde_path not in staged_plugin
        assert db_only_secret not in staged_plugin
        assert staged_plugin.count("<REDACTED_PATH>") == 2
        assert "<REDACTED_SECRET>" in staged_plugin

    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]
    assert report.total_hits == 0


def test_explicit_placeholder_host_username_still_scrubbed_and_enforced_by_gate6(
    tmp_path: Path,
) -> None:
    """When host's explicit OS username IS literally 'user', plugin code scrubs & Gate 6 catches."""
    from astrbot_deadman.adapters.astrbot.config_scrubber import (
        CompiledTextScrubber,
        scrub_os_home_paths,
        scrub_plugin_config,
    )

    qq_user_path = "/home/" + "user/.config/QQ"
    win_host_backup = "C:\\" + "Users\\" + "user\\backups"

    # Structured plugin config path fields (Layer 2f) still harvest explicit placeholder host user.
    plug_path_res = scrub_plugin_config(
        {"workspace_path": win_host_backup},
        file_path="directories/config/sample_plugin_config.json",
    )
    assert plug_path_res.data["workspace_path"] == ""
    assert "user" in plug_path_res.harvested_os_usernames

    # 1. Explicit os_usernames={"user"} overrides preserve_placeholder and still harvests "user".
    sink_direct: set[str] = set()
    scrubbed_direct, reasons_direct = scrub_os_home_paths(
        f'PATH = "{qq_user_path}"',
        os_usernames={"user"},
        harvested_os_usernames=sink_direct,
        preserve_placeholder_users=True,
    )
    assert qq_user_path not in scrubbed_direct
    assert "<REDACTED_PATH>" in scrubbed_direct
    assert reasons_direct
    assert sink_direct == {"user"}

    sink_compiled: set[str] = set()
    compiled = CompiledTextScrubber(
        os_usernames={"user"},
        preserve_placeholder_home_paths=True,
    )
    scrubbed_compiled, reasons_compiled = compiled.scrub(
        f'PATH = "{qq_user_path}"',
        harvested_os_usernames_sink=sink_compiled,
    )
    assert qq_user_path not in scrubbed_compiled
    assert "<REDACTED_PATH>" in scrubbed_compiled
    assert reasons_compiled
    assert sink_compiled == {"user"}

    # 2. End-to-end: structured config path field in cmd_config.json reveals host OS user "user".
    env = _create_synthetic_astrbot_fixture(tmp_path)
    cmd_cfg_path = env["data_dir"] / "cmd_config.json"
    cmd_cfg = json.loads(cmd_cfg_path.read_text(encoding="utf-8"))
    cmd_cfg["backup_dir"] = win_host_backup
    cmd_cfg_path.write_text(json.dumps(cmd_cfg, indent=2), encoding="utf-8")

    plugin_dir = env["data_dir"] / "plugins" / "astrbot_plugin_host_user_check"
    plugin_dir.mkdir(parents=True, exist_ok=True)
    plugin_rel = "directories/plugins/astrbot_plugin_host_user_check/config.py"
    raw_plugin_code = f'NAPCAT_PATH = "{qq_user_path}"\n'
    (plugin_dir / "config.py").write_text(raw_plugin_code, encoding="utf-8")

    cfg = _make_astrbot_config(tmp_path, env)
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "output")

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        staged_plugin = zf.read(plugin_rel).decode("utf-8")
        assert qq_user_path not in staged_plugin
        assert "<REDACTED_PATH>" in staged_plugin

    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]
    assert report.total_hits == 0

    # 3. Security verification: if an archive leaks /home/user/.config/QQ when host OS user is
    #    explicitly "user", Gate 6 MUST fail closed!
    tampered_zip = tmp_path / "output" / "tampered-host-user.zip"
    with (
        zipfile.ZipFile(result.primary_archive, "r") as zin,
        zipfile.ZipFile(tampered_zip, "w", compression=zipfile.ZIP_DEFLATED) as zout,
    ):
        manifest = json.loads(zin.read("manifest.json").decode("utf-8"))
        tampered_bytes = raw_plugin_code.encode("utf-8")
        manifest["checksums"][plugin_rel] = (
            f"sha256:{hashlib.sha256(tampered_bytes).hexdigest()}"
        )
        for info in zin.infolist():
            if info.filename == plugin_rel:
                zout.writestr(plugin_rel, tampered_bytes)
            elif info.filename == "manifest.json":
                zout.writestr(
                    "manifest.json",
                    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                )
            else:
                zout.writestr(info, zin.read(info.filename))

    tampered_result = result.__class__(
        adapter_id=result.adapter_id,
        artifacts=[tampered_zip],
        primary_archive=tampered_zip,
        is_split=False,
        encrypted=False,
        checksums_path=result.checksums_path,
        audit_report_path=tmp_path / "output" / "tampered-audit-report.json",
        restore_guide_path=result.restore_guide_path,
    )
    tampered_report = adapter.audit(tampered_result, cfg, workdir)
    assert tampered_report.passed is False
    gate6 = next(g for g in tampered_report.gates if g.gate_id == "gate_os_paths_and_denylist")
    assert gate6.passed is False
    assert gate6.hits >= 2

