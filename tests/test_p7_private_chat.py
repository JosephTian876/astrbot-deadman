"""Comprehensive tests for Wave 2: 3-mode private chat policy, Pass-1 4.30+ UMO fix,
declarative plugin rules split, 7-gate ZeroLeakAuditor adaptation, and RESTORE-GUIDE.md.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import zipfile
from contextlib import closing
from pathlib import Path
from typing import Dict, Sequence

import pytest

from astrbot_deadman.adapters.astrbot.adapter import AstrBotAdapter
from astrbot_deadman.adapters.astrbot.auditor import (
    AuditContext,
    ZeroLeakAuditor,
)
from astrbot_deadman.adapters.astrbot.config_scrubber import (
    scrub_astrbot_main_config,
    scrub_plugin_config,
    scrub_text_value,
)
from astrbot_deadman.adapters.astrbot.db_scrubber import (
    PRIVATE_MAIN_DB_TABLES,
    SECURITY_ALWAYS_CLEARED_MAIN_DB_TABLES,
    ScrubContext,
    scrub_main_db,
    scrub_plugin_data,
)
from astrbot_deadman.adapters.astrbot.plugin_rules.loader import (
    PluginDataRule,
    PluginRule,
    PluginRuleRegistry,
)
from astrbot_deadman.adapters.astrbot.restore_guide import generate_restore_guide
from astrbot_deadman.core.config import (
    ArchiveConfig,
    AstrBotAdapterConfig,
    DeadmanConfig,
    ProfileConfig,
)
from astrbot_deadman.core.models import (
    DiscoveredGroup,
    DiscoveredPrivateChat,
    DiscoverySummary,
    PrivateChatPolicy,
)

# Synthetic test tokens & paths (split cleanly so repo leak scanners exit 0).
_FAKE_OPENAI_KEY = "sk" + "-proj-PrivateChatTestSecretKey9876543210abcd"
_FAKE_TG_TOKEN = "123456789" + ":" + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"
_FAKE_RELAY_HOST = "relay-privtest.internal.invalid"
_FAKE_WIN_USER = "real" + "dev"
_FAKE_WIN_HOME = "C:" + "\\Users\\" + _FAKE_WIN_USER + "\\secret_notes\\diary.txt"
_FAKE_WIN_PROJ2 = "C:" + "\\Users\\" + _FAKE_WIN_USER + "\\proj2"
_FAKE_DENY_WORD = "TOPSECRET_CODENAME_ORION"


# ---------------------------------------------------------------------------
# Fixture Builders
# ---------------------------------------------------------------------------


def _build_rich_astrbot_env(tmp_path: Path) -> Path:
    """Create a rich synthetic multi-platform AstrBot data_dir covering all tables & plugins."""
    data_dir = tmp_path / "astrbot_data"
    cfg_dir = data_dir / "config"
    plugins_dir = data_dir / "plugins"
    pdata_dir = data_dir / "plugin_data"
    for d in (data_dir, cfg_dir, plugins_dir, pdata_dir):
        d.mkdir(parents=True, exist_ok=True)

    owner_id = "100010001"
    friend_id = "200020002"
    wl_group = "888000111"
    other_group = "777000222"
    wc_cid_1 = "11111111-aaaa-4bbb-8ccc-111111111111"
    wc_cid_2 = "22222222-dddd-4eee-8fff-222222222222"

    # 1. cmd_config.json
    cmd_cfg = {
        "admins_id": [owner_id],
        "dashboard": {
            "username": "realadmin",
            "password": "SuperSecretDashPassword!99",
            "jwt_secret": "jwt-super-secret-value-999999",
            "totp": {"enable": True, "secret": "JBSWY3DPEHPK3PXP"},
        },
        "provider": [
            {
                "id": "openai_main",
                "type": "openai_chat_completion",
                "key": [_FAKE_OPENAI_KEY],
                "api_base": f"https://{_FAKE_RELAY_HOST}/v1",
            }
        ],
        "platform": [
            {
                "id": "qq_main",
                "type": "aiocqhttp",
                "enable": True,
                "ws_reverse_token": "qq-ws-secret-token-123456",
            },
            {
                "id": "tg_main",
                "type": "telegram",
                "enable": True,
                "telegram_token": _FAKE_TG_TOKEN,
            },
        ],
        "platform_settings": {
            "id_whitelist": [
                f"qq_main:GroupMessage:{wl_group}",
                f"qq_main:GroupMessage:{other_group}",
                f"qq_main:FriendMessage:{owner_id}",
                f"qq_main:FriendMessage:{friend_id}",
            ]
        },
        "provider_ltm_settings": {
            "active_reply": {
                "whitelist": [
                    f"qq_main:GroupMessage:{wl_group}",
                    f"qq_main:FriendMessage:{owner_id}",
                    f"qq_main:FriendMessage:{friend_id}",
                ]
            }
        },
    }
    (data_dir / "cmd_config.json").write_text(
        json.dumps(cmd_cfg, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # 2. Main SQLite DB (data_v4.db)
    db_path = data_dir / "data_v4.db"
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            """
            CREATE TABLE alembic_version (version_num TEXT);
            INSERT INTO alembic_version VALUES ('4.30');

            CREATE TABLE conversations_v3 (
                id INTEGER PRIMARY KEY,
                conversation_id TEXT,
                umo TEXT,
                user_id TEXT,
                title TEXT,
                head_seq INTEGER,
                leaf_event_id TEXT,
                replay_from_event_id TEXT
            );
            CREATE TABLE conversation_events (
                id INTEGER PRIMARY KEY,
                event_id TEXT,
                conversation_ref INTEGER,
                seq INTEGER,
                type TEXT,
                payload TEXT,
                parent_event_id TEXT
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
                id INTEGER PRIMARY KEY,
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
                parent_session_id TEXT,
                selected_text TEXT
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
            CREATE TABLE api_keys (
                id INTEGER PRIMARY KEY,
                key_hash TEXT
            );
            CREATE TABLE attachments (
                id INTEGER PRIMARY KEY,
                attachment_id TEXT,
                path TEXT
            );
            CREATE TABLE interactive_views (
                id TEXT PRIMARY KEY,
                creator TEXT,
                session_id TEXT,
                platform_id TEXT,
                payload TEXT
            );
            CREATE TABLE interactive_view_actions (
                view_id TEXT,
                action_id TEXT,
                payload TEXT
            );
            CREATE TABLE dashboard_trusted_devices (
                id INTEGER PRIMARY KEY,
                device_id TEXT
            );
            CREATE TABLE preferences (
                id INTEGER PRIMARY KEY,
                scope TEXT,
                scope_id TEXT,
                key TEXT,
                value TEXT
            );
            CREATE TABLE cron_jobs (
                id INTEGER PRIMARY KEY,
                name TEXT,
                description TEXT,
                payload TEXT
            );
            CREATE TABLE umo_aliases (
                id INTEGER PRIMARY KEY,
                umo TEXT,
                auto_name TEXT,
                user_alias TEXT,
                creator_sender_id TEXT
            );
            CREATE TABLE umo_senders (
                id INTEGER PRIMARY KEY,
                umo TEXT,
                sender_id TEXT,
                sender_name TEXT
            );
            CREATE TABLE provider_stats (
                id INTEGER PRIMARY KEY,
                plugin_id TEXT,
                umo TEXT,
                tokens INTEGER
            );
            CREATE TABLE platform_stats (
                id INTEGER PRIMARY KEY,
                platform_id TEXT,
                platform_type TEXT,
                count INTEGER
            );
            CREATE TABLE future_notes (
                id INTEGER PRIMARY KEY,
                umo TEXT,
                user_id TEXT,
                body TEXT
            );
            """
        )

        # Conversations v3 (7 sessions: 2 groups, owner DM, friend DM, cross-plat TG, 2 WebChat)
        u_grp_wl = f"qq_main:GroupMessage:{wl_group}"
        u_grp_other = f"qq_main:GroupMessage:{other_group}"
        u_owner = f"qq_main:FriendMessage:{owner_id}"
        u_friend = f"qq_main:FriendMessage:{friend_id}"
        u_tg_same = f"tg_main:FriendMessage:{owner_id}"
        u_wc1 = f"webchat:FriendMessage:webchat!alice!{wc_cid_1}"
        u_wc2 = f"webchat:FriendMessage:webchat!bob!{wc_cid_2}"

        convs = [
            (1, "c-grp-wl", u_grp_wl, u_grp_wl, "Community Group"),
            (2, "c-grp-other", u_grp_other, u_grp_other, "Secret Unlisted Group"),
            (3, "c-dm-owner", u_owner, u_owner, "Owner Private Chat"),
            (4, "c-dm-friend", u_friend, u_friend, "Friend Private Chat"),
            (5, "c-dm-tg-sameid", u_tg_same, u_tg_same, "Telegram Same ID DM"),
            (6, "c-wc-1", u_wc1, u_wc1, "WebChat Session One"),
            (7, "c-wc-2", u_wc2, u_wc2, "WebChat Session Two"),
        ]
        for cid_int, cuuid, umo, uid, title in convs:
            conn.execute(
                "INSERT INTO conversations_v3 VALUES (?, ?, ?, ?, ?, 1, ?, NULL)",
                (cid_int, cuuid, umo, uid, title, f"ev-{cid_int}-1"),
            )

        # Conversation events (owner DM embeds secret, relay, OS path, denylist!)
        owner_msg = (
            f"Owner diary memory. Key={_FAKE_OPENAI_KEY} "
            f"relay=https://{_FAKE_RELAY_HOST}/api "
            f"path={_FAKE_WIN_HOME} secret={_FAKE_DENY_WORD}"
        )
        events = [
            (1, "ev-1-1", 1, 1, "message.appended", json.dumps({"text": "Hello community"})),
            (2, "ev-2-1", 2, 1, "message.appended", json.dumps({"text": "Hello unlisted"})),
            (3, "ev-3-1", 3, 1, "message.appended", json.dumps({"text": owner_msg})),
            (4, "ev-4-1", 4, 1, "message.appended", json.dumps({"text": "Friend heart chat"})),
            (5, "ev-5-1", 5, 1, "message.appended", json.dumps({"text": "TG cross-plat DM"})),
            (6, "ev-6-1", 6, 1, "message.appended", json.dumps({"text": "WebChat One memory"})),
            (7, "ev-7-1", 7, 1, "message.appended", json.dumps({"text": "WebChat Two memory"})),
        ]
        for eid_int, ev_id, cref, seq, etype, payload in events:
            conn.execute(
                "INSERT INTO conversation_events VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (eid_int, ev_id, cref, seq, etype, payload),
            )

        # platform_message_history (mix of 4.30+ full UMO rows and legacy bare rows)
        def _plain(txt: str) -> str:
            return json.dumps([{"type": "plain", "text": txt}])

        conn.executemany(
            "INSERT INTO platform_message_history VALUES (?, ?, ?, ?, ?, ?)",
            [
                (1, "qq_main", u_grp_wl, "300030003", "GroupBuddy", _plain("Hi group")),
                (2, "qq_main", u_owner, owner_id, "MyOwner", _plain("Owner PMH msg")),
                (3, "qq_main", friend_id, friend_id, "BestFriend", _plain("Friend PMH msg")),
                (4, "tg_main", owner_id, owner_id, "TgSameUser", _plain("TG PMH msg")),
                (5, "webchat", f"webchat!alice!{wc_cid_1}", "alice", "Alice", _plain("WC1 msg")),
                (6, "webchat", f"webchat!bob!{wc_cid_2}", "bob", "Bob", _plain("WC2 msg")),
            ],
        )

        # platform_sessions
        conn.executemany(
            "INSERT INTO platform_sessions VALUES (?, ?, ?, ?, ?, ?)",
            [
                (1, wl_group, "qq_main", owner_id, "Community Group", 1),
                (2, other_group, "qq_main", owner_id, "Unlisted Group", 1),
                (3, owner_id, "qq_main", owner_id, "Owner Session", 0),
                (4, friend_id, "qq_main", friend_id, "Friend Session", 0),
                (5, wc_cid_1, "webchat", "alice", "WebChat One", 0),
                (6, wc_cid_2, "webchat", "bob", "WebChat Two", 0),
            ],
        )

        # WebChat threads + ChatUI projects (policy-dependent PRIVATE_MAIN_DB_TABLES)
        conn.executemany(
            "INSERT INTO webchat_threads VALUES (?, ?, ?, ?, ?)",
            [
                (1, "thr-wc-1", "alice", wc_cid_1, f"Thread 1 note with {_FAKE_DENY_WORD}"),
                (2, "thr-wc-2", "bob", wc_cid_2, "Thread 2 unlisted"),
            ],
        )
        conn.executemany(
            "INSERT INTO chatui_projects VALUES (?, ?, ?, ?, ?)",
            [
                (1, "proj-wc-1", "alice", "Project One", _FAKE_WIN_HOME),
                (2, "proj-wc-2", "bob", "Project Two", _FAKE_WIN_PROJ2),
            ],
        )
        conn.executemany(
            "INSERT INTO session_project_relations VALUES (?, ?, ?)",
            [
                (1, wc_cid_1, "proj-wc-1"),
                (2, wc_cid_2, "proj-wc-2"),
            ],
        )

        # Security always-cleared tables (MUST be empty in ALL 3 modes!)
        conn.execute("INSERT INTO api_keys VALUES (1, 'live-api-key-hash-123456')")
        conn.execute("INSERT INTO attachments VALUES (1, 'att-1', ?)", (_FAKE_WIN_HOME,))
        conn.execute(
            "INSERT INTO interactive_views VALUES ('iv-1', ?, ?, 'webchat', '{}')",
            (owner_id, wc_cid_1),
        )
        conn.execute("INSERT INTO interactive_view_actions VALUES ('iv-1', 'act-1', '{}')")
        conn.execute("INSERT INTO dashboard_trusted_devices VALUES (1, 'dev-trusted-1')")

        # Preferences
        conn.executemany(
            "INSERT INTO preferences VALUES (?, ?, ?, ?, ?)",
            [
                (1, "umo", u_grp_wl, "persona", json.dumps("default")),
                (2, "umo", u_owner, "persona", json.dumps("companion")),
                (3, "umo", u_friend, "persona", json.dumps("friend_persona")),
                (4, "umop", u_wc1, "model", json.dumps("gpt")),
                (5, "global", "global", "private_chat:greeting", json.dumps("welcome back")),
                (6, "global", "global", "api_secret_token", json.dumps("must-always-drop")),
            ],
        )

        # Cron jobs
        conn.executemany(
            "INSERT INTO cron_jobs VALUES (?, ?, ?, ?)",
            [
                (1, "Group Reminder", "Ping group", json.dumps({"umo": u_grp_wl})),
                (2, "Owner Morning", "Ping owner", json.dumps({"umo": u_owner})),
                (3, "Friend Ping", "Ping friend", json.dumps({"umo": u_friend})),
            ],
        )

        # umo_aliases & umo_senders
        conn.executemany(
            "INSERT INTO umo_aliases VALUES (?, ?, ?, ?, ?)",
            [
                (1, u_grp_wl, "Community Group", None, owner_id),
                (2, u_owner, "OwnerNick", "Me", owner_id),
                (3, u_friend, "FriendNick", None, friend_id),
                (4, u_tg_same, "TgOwnerNick", None, owner_id),
                (5, u_wc1, "WebAlice", None, "alice"),
                (6, u_wc2, "WebBob", None, "bob"),
            ],
        )
        conn.executemany(
            "INSERT INTO umo_senders VALUES (?, ?, ?, ?)",
            [
                (1, u_grp_wl, "300030003", "GroupBuddy"),
                (2, u_owner, owner_id, "OwnerNick"),
                (3, u_friend, friend_id, "FriendNick"),
            ],
        )

        # Stats + 4.31+ future table
        conn.executemany(
            "INSERT INTO provider_stats VALUES (?, ?, ?, ?)",
            [
                (1, "", u_grp_wl, 100),
                (2, "", u_owner, 250),
                (3, "", u_friend, 50),
            ],
        )
        conn.executemany(
            "INSERT INTO platform_stats VALUES (?, ?, ?, ?)",
            [
                (1, "qq_main", "aiocqhttp", 1000),
                (2, "webchat", "webchat", 42),
            ],
        )
        conn.executemany(
            "INSERT INTO future_notes VALUES (?, ?, ?, ?)",
            [
                (1, u_grp_wl, "300030003", "group note"),
                (2, u_owner, owner_id, "owner future note"),
                (3, u_friend, friend_id, "friend future note"),
            ],
        )
        conn.commit()

    # 3. memory_companion plugin (rule-based)
    mc_code = plugins_dir / "astrbot_plugin_memory_companion"
    mc_code.mkdir(parents=True)
    (mc_code / "main.py").write_text("# memory companion\n", encoding="utf-8")
    (cfg_dir / "astrbot_plugin_memory_companion_config.json").write_text(
        json.dumps(
            {
                "api_key": _FAKE_OPENAI_KEY,
                "owner_ids": [owner_id],
                "enable_private_memory": True,
                "group_whitelist": [wl_group, other_group],
                "private_whitelist": [
                    f"qq_main:FriendMessage:{owner_id}",
                    f"qq_main:FriendMessage:{friend_id}",
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    mc_data = pdata_dir / "astrbot_plugin_memory_companion"
    mc_data.mkdir(parents=True)
    (mc_data / "browser_profile").mkdir()
    (mc_data / "browser_profile" / "cookies.json").write_text(
        json.dumps({"cookie": "secret-browser-cookie"}), encoding="utf-8"
    )
    with closing(sqlite3.connect(str(mc_data / "memory_companion.db"))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE memories (
                id INTEGER PRIMARY KEY,
                platform TEXT,
                session_id TEXT,
                scope TEXT,
                subject_id TEXT,
                group_id TEXT,
                content TEXT
            );
            CREATE TABLE private_memories (
                id INTEGER PRIMARY KEY,
                platform TEXT,
                session_id TEXT,
                content TEXT
            );
            CREATE TABLE owner_notes (
                id INTEGER PRIMARY KEY,
                content TEXT
            );
            CREATE TABLE portrait_facts (
                id INTEGER PRIMARY KEY,
                source_scope TEXT,
                fact TEXT
            );
            CREATE TABLE extraction_logs (
                id INTEGER PRIMARY KEY,
                log TEXT
            );
            INSERT INTO memories VALUES
                (1, 'qq_main', 'qq_main:GroupMessage:{wl_group}', 'group',
                 '300030003', '{wl_group}', 'Group shared memory'),
                (2, 'qq_main', 'qq_main:FriendMessage:{owner_id}', 'private',
                 '{owner_id}', '', 'Owner DM memory {_FAKE_DENY_WORD}'),
                (3, 'qq_main', 'qq_main:FriendMessage:{friend_id}', 'private',
                 '{friend_id}', '', 'Friend DM memory'),
                (4, 'tg_main', 'tg_main:FriendMessage:{owner_id}', 'private',
                 '{owner_id}', '', 'TG cross-plat memory');
            INSERT INTO private_memories VALUES
                (1, 'qq_main', 'qq_main:FriendMessage:{owner_id}', 'Owner private entry'),
                (2, 'qq_main', 'qq_main:FriendMessage:{friend_id}', 'Friend private entry');
            INSERT INTO owner_notes VALUES (1, 'Unscoped owner note without session_id');
            INSERT INTO portrait_facts VALUES
                (1, 'group', 'Public group fact'),
                (2, 'private', 'Unscoped private portrait fact');
            INSERT INTO extraction_logs VALUES (1, 'Sensitive debug extraction log');
            """
        )
        conn.commit()

    # 4. private_companion plugin (rule-based)
    pc_code = plugins_dir / "astrbot_plugin_private_companion"
    pc_code.mkdir(parents=True)
    (pc_code / "main.py").write_text("# private companion\n", encoding="utf-8")
    (cfg_dir / "astrbot_plugin_private_companion_config.json").write_text(
        json.dumps(
            {
                "api_key": _FAKE_OPENAI_KEY,
                "owner_id": owner_id,
                "enable_proactive_dm": True,
                "private_umos": [
                    f"qq_main:FriendMessage:{owner_id}",
                    f"qq_main:FriendMessage:{friend_id}",
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    pc_rt = (
        pdata_dir
        / "astrbot_plugin_private_companion"
        / "companion-7"
        / "installations"
        / "inst1"
        / "runtime"
    )
    pc_rt.mkdir(parents=True)
    with closing(sqlite3.connect(str(pc_rt / "companion-v2.sqlite3"))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE sources (
                id INTEGER PRIMARY KEY,
                platform TEXT,
                scope_kind TEXT,
                session_id TEXT,
                native_scope_id TEXT,
                body TEXT
            );
            CREATE TABLE role_journals (
                id INTEGER PRIMARY KEY,
                entry TEXT
            );
            CREATE TABLE model_call_accounts (
                id INTEGER PRIMARY KEY,
                account_secret TEXT
            );
            INSERT INTO sources VALUES
                (1, 'qq_main', 'group', 'qq_main:GroupMessage:{wl_group}',
                 '{wl_group}', 'Group source'),
                (2, 'qq_main', 'private', 'sess-uuid-owner',
                 '{owner_id}', 'Owner companion source'),
                (3, 'qq_main', 'private', 'sess-uuid-friend',
                 '{friend_id}', 'Friend companion source'),
                (4, 'tg_main', 'private', 'sess-uuid-tg',
                 '{owner_id}', 'TG same-ID companion source');
            INSERT INTO role_journals VALUES (1, 'Unscoped role journal entry');
            INSERT INTO model_call_accounts VALUES (1, 'model-account-billing-secret');
            """
        )
        conn.commit()

    # 5. Unknown plugin configured for generic_scrub
    uk_code = plugins_dir / "custom_notes_plugin"
    uk_code.mkdir(parents=True)
    (uk_code / "main.py").write_text("# custom notes\n", encoding="utf-8")
    uk_data = pdata_dir / "custom_notes_plugin"
    uk_data.mkdir(parents=True)
    with closing(sqlite3.connect(str(uk_data / "notes.db"))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE notes (
                id INTEGER PRIMARY KEY,
                platform TEXT,
                chat_type TEXT,
                umo TEXT,
                content TEXT
            );
            INSERT INTO notes VALUES
                (1, 'qq_main', 'group', 'qq_main:GroupMessage:{wl_group}', 'Public note'),
                (2, 'qq_main', 'private', 'qq_main:FriendMessage:{owner_id}',
                 'Owner generic note {_FAKE_OPENAI_KEY}'),
                (3, 'qq_main', 'private', 'qq_main:FriendMessage:{friend_id}',
                 'Friend generic note');
            """
        )
        conn.commit()

    return data_dir


def _make_cfg(
    data_dir: Path,
    *,
    policy: PrivateChatPolicy = "strip_all",
    private_whitelist: Sequence[str] = (),
    language: str = "zh",
) -> DeadmanConfig:
    return DeadmanConfig(
        profile=ProfileConfig(bot_name="TestBot", language=language),
        archive=ArchiveConfig(
            adapter="astrbot",
            custom_denylist=[_FAKE_DENY_WORD],
            astrbot=AstrBotAdapterConfig(
                data_dir=str(data_dir),
                whitelist_groups=["888000111"],
                private_chat_policy=policy,
                private_whitelist=list(private_whitelist),
                plugin_policies={
                    "custom_notes_plugin": "generic_scrub",
                },
                verify_sandbox_import=False,
            ),
        ),
    )


def _rewrite_zip_with_edits(
    src_zip: Path,
    dst_zip: Path,
    replacements: Dict[str, bytes],
) -> Path:
    """Create a mutated ZIP with updated manifest.json SHA-256 checksums for auditor tests."""
    members: Dict[str, bytes] = {}
    with zipfile.ZipFile(src_zip, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            members[info.filename] = zf.read(info.filename)
    members.update(replacements)

    manifest = json.loads(members["manifest.json"].decode("utf-8"))
    checksums: Dict[str, str] = {}
    for name, raw in sorted(members.items()):
        if name == "manifest.json":
            continue
        checksums[name] = f"sha256:{hashlib.sha256(raw).hexdigest()}"
    manifest["checksums"] = checksums
    members["manifest.json"] = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )

    with zipfile.ZipFile(dst_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, raw in sorted(members.items()):
            if name == "manifest.json":
                continue
            zf.writestr(name, raw)
        zf.writestr("manifest.json", members["manifest.json"])
    return dst_zip


# ---------------------------------------------------------------------------
# 1. Pass-1 4.30+ UMO Bug Fix in db_scrubber.py
# ---------------------------------------------------------------------------


def test_pass1_pmh_430_full_umo_enrolls_whitelisted_group_members(tmp_path: Path) -> None:
    """Pass 1 uses parse_or_synthesize_group_ref so 4.30+ full-UMO PMH rows enroll members."""
    db_path = tmp_path / "data_v4.db"
    owner_id = "100010001"
    wl_group = "888000111"
    member_430 = "430430430"
    stranger_dm = "555555555"

    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            f"""
            CREATE TABLE conversations_v3 (
                id INTEGER PRIMARY KEY, conversation_id TEXT, umo TEXT, title TEXT
            );
            CREATE TABLE umo_aliases (
                id INTEGER PRIMARY KEY, umo TEXT, auto_name TEXT,
                user_alias TEXT, creator_sender_id TEXT
            );
            CREATE TABLE platform_message_history (
                id INTEGER PRIMARY KEY, platform_id TEXT, user_id TEXT,
                sender_id TEXT, sender_name TEXT, content TEXT
            );
            INSERT INTO conversations_v3 VALUES
                (1, 'c1', 'onebot_qq:GroupMessage:{wl_group}', 'Whitelisted Group');
            INSERT INTO umo_aliases VALUES
                (1, 'onebot_qq:FriendMessage:{member_430}', 'MemberDM', NULL, '{member_430}'),
                (2, 'onebot_qq:FriendMessage:{stranger_dm}', 'StrangerDM', NULL, '{stranger_dm}');
            INSERT INTO platform_message_history VALUES
                (1, 'onebot_qq', 'onebot_qq:GroupMessage:{wl_group}',
                 '{member_430}', 'Member430', '["hello from 4.30 UMO"]'),
                (2, 'onebot_qq', 'onebot_qq:GroupMessage:{wl_group}',
                 '{owner_id}', 'TheOwner', '["owner in group"]'),
                (3, 'onebot_qq', 'onebot_qq:FriendMessage:{member_430}',
                 '{member_430}', 'Member430', '["private DM"]');
            """
        )
        conn.commit()

    ctx = ScrubContext(
        owner_ids={owner_id},
        whitelist_groups={wl_group},
        platform_types={"onebot_qq": "aiocqhttp"},
        private_chat_policy="strip_all",
    )
    res = scrub_main_db(db_path, ctx=ctx, workdir=tmp_path)

    # Member430 MUST NOT be misclassified as private-only!
    assert member_430 not in ctx.private_only_session_ids
    assert stranger_dm in ctx.private_only_session_ids

    # Private DM aliases and PMH row are still stripped under strip_all.
    assert res.tables["umo_aliases"] == []
    pmh = res.tables["platform_message_history"]
    assert len(pmh) == 2
    by_sender_name = {r["sender_name"]: r for r in pmh}
    assert by_sender_name["Member430"]["sender_id"] == member_430
    assert by_sender_name["Owner"]["sender_id"] == "<OWNER>"


# ---------------------------------------------------------------------------
# 2. End-to-End 3-Mode Tests via AstrBotAdapter (build + audit + verify_restore)
# ---------------------------------------------------------------------------


def test_e2e_strip_all_default_and_discover_include_private_chats(tmp_path: Path) -> None:
    data_dir = _build_rich_astrbot_env(tmp_path)
    cfg = _make_cfg(data_dir, policy="strip_all")
    adapter = AstrBotAdapter()

    # Default discover() MUST leak 0 raw private/owner IDs while exposing private_chat_count.
    summary_default = adapter.discover(cfg)
    assert summary_default.private_chats == []
    assert summary_default.private_chat_count >= 5
    serialized_default = json.dumps(summary_default.to_dict(), ensure_ascii=False)
    assert "100010001" not in serialized_default
    assert "200020002" not in serialized_default

    # Opt-in discover(include_private_chats=True) returns discovered private chats.
    summary_priv = adapter.discover(cfg, include_private_chats=True)
    assert len(summary_priv.private_chats) == summary_default.private_chat_count
    assert any(c.is_owner for c in summary_priv.private_chats)
    assert any(c.is_webchat for c in summary_priv.private_chats)

    workdir = tmp_path / "work"
    outdir = tmp_path / "out"
    result = adapter.build(cfg, workdir, outdir)
    report = AstrBotAdapter().audit(result, cfg, workdir)
    verify = adapter.verify_restore(result, cfg, workdir)

    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]
    assert report.total_hits == 0
    assert report.private_chat_policy == "strip_all"
    assert report.retained_private_chat_count == 0
    assert verify is not None and verify.passed is True

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        main_db = json.loads(zf.read("databases/main_db.json").decode("utf-8"))
        # Only the 2 group conversations survive.
        assert len(main_db["conversations_v3"]) == 2
        for tbl in SECURITY_ALWAYS_CLEARED_MAIN_DB_TABLES | PRIVATE_MAIN_DB_TABLES:
            assert main_db[tbl] == []
        assert all(r["platform_id"] != "webchat" for r in main_db["platform_stats"])
        assert all(r["key"] != "private_chat:greeting" for r in main_db["preferences"])
        assert all(r["key"] != "api_secret_token" for r in main_db["preferences"])

        mc_cfg = json.loads(
            zf.read("directories/config/astrbot_plugin_memory_companion_config.json").decode(
                "utf-8"
            )
        )
        assert mc_cfg["enable_private_memory"] is False
        assert mc_cfg["private_whitelist"] == []
        browser_cookie = (
            "directories/plugin_data/astrbot_plugin_memory_companion/"
            "browser_profile/cookies.json"
        )
        assert browser_cookie not in zf.namelist()


def test_e2e_whitelist_only_owner_dm_solves_owner_paradox_and_enforces_redlines(
    tmp_path: Path,
) -> None:
    """Whitelisting owner DM retains their chat rows while strictly resetting admins_id/secrets."""
    data_dir = _build_rich_astrbot_env(tmp_path)
    owner_umo = "qq_main:FriendMessage:100010001"
    cfg = _make_cfg(data_dir, policy="whitelist_only", private_whitelist=[owner_umo])
    adapter = AstrBotAdapter()

    workdir = tmp_path / "work"
    outdir = tmp_path / "out"
    result = adapter.build(cfg, workdir, outdir)
    # Audit with a FRESH AstrBotAdapter instance (no in-memory build cache dependency).
    report = AstrBotAdapter().audit(result, cfg, workdir)
    verify = adapter.verify_restore(result, cfg, workdir)

    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]
    assert report.total_hits == 0
    assert report.private_chat_policy == "whitelist_only"
    assert report.retained_private_chat_count == 1
    assert verify is not None and verify.passed is True

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        # 1. cmd_config.json security redlines ALWAYS enforced!
        cmd_cfg = json.loads(zf.read("config/cmd_config.json").decode("utf-8"))
        assert cmd_cfg["admins_id"] == ["astrbot"]
        assert cmd_cfg["dashboard"]["password"] == ""
        assert cmd_cfg["dashboard"]["jwt_secret"] == ""
        assert cmd_cfg["dashboard"]["totp"]["enable"] is False
        assert all(p["enable"] is False for p in cmd_cfg["platform"])
        assert owner_umo in cmd_cfg["platform_settings"]["id_whitelist"]
        assert "qq_main:FriendMessage:200020002" not in cmd_cfg["platform_settings"]["id_whitelist"]

        # 2. main_db.json retains ONLY owner DM + groups; purges friend, TG same-ID, & WebChat!
        main_db = json.loads(zf.read("databases/main_db.json").decode("utf-8"))
        conv_umos = {r["umo"] for r in main_db["conversations_v3"]}
        assert owner_umo in conv_umos
        assert "qq_main:GroupMessage:888000111" in conv_umos
        assert "qq_main:FriendMessage:200020002" not in conv_umos
        assert "tg_main:FriendMessage:100010001" not in conv_umos
        assert not any("webchat" in u for u in conv_umos)

        # Retained owner DM event had its secret, relay, OS path, and denylist scrubbed!
        owner_conv_id = next(
            r["id"] for r in main_db["conversations_v3"] if r["umo"] == owner_umo
        )
        owner_events = [
            e for e in main_db["conversation_events"] if e["conversation_ref"] == owner_conv_id
        ]
        assert len(owner_events) == 1
        ev_text = owner_events[0]["payload"]["text"]
        assert "Owner diary memory" in ev_text
        assert _FAKE_OPENAI_KEY not in ev_text
        assert _FAKE_RELAY_HOST not in ev_text
        assert "realdev" not in ev_text
        assert _FAKE_DENY_WORD not in ev_text

        # Security always-cleared AND private WebChat tables (0 WebChat whitelisted) are empty!
        for tbl in SECURITY_ALWAYS_CLEARED_MAIN_DB_TABLES | PRIVATE_MAIN_DB_TABLES:
            assert main_db[tbl] == []
        assert all(r["platform_id"] != "webchat" for r in main_db["platform_stats"])

        # Cross-platform same-ID TG PMH row was NOT mistakenly retained!
        pmh_pairs = {(r["platform_id"], r["user_id"]) for r in main_db["platform_message_history"]}
        assert ("qq_main", owner_umo) in pmh_pairs
        assert ("tg_main", "100010001") not in pmh_pairs
        assert ("qq_main", "200020002") not in pmh_pairs

        # Preferences, cron_jobs, future_notes
        pref_scopes = {(r["scope"], r["scope_id"], r["key"]) for r in main_db["preferences"]}
        assert ("umo", owner_umo, "persona") in pref_scopes
        assert ("global", "global", "private_chat:greeting") in pref_scopes
        assert not any(k == "api_secret_token" for _s, _sid, k in pref_scopes)
        assert not any("200020002" in sid for _s, sid, _k in pref_scopes)

        cron_names = {r["name"] for r in main_db["cron_jobs"]}
        assert cron_names == {"Group Reminder", "Owner Morning"}

        future_umos = {r["umo"] for r in main_db["future_notes"]}
        assert owner_umo in future_umos
        assert "qq_main:FriendMessage:200020002" not in future_umos

        # 3. Plugin config & SQLite rules: row-level whitelist + fail-closed on unscoped tables!
        mc_cfg = json.loads(
            zf.read("directories/config/astrbot_plugin_memory_companion_config.json").decode(
                "utf-8"
            )
        )
        assert mc_cfg["enable_private_memory"] is True
        assert mc_cfg["private_whitelist"] == [owner_umo]
        assert mc_cfg["api_key"] == ""
        assert mc_cfg["owner_ids"] == []
        browser_cookie = (
            "directories/plugin_data/astrbot_plugin_memory_companion/"
            "browser_profile/cookies.json"
        )
        assert browser_cookie not in zf.namelist()

        mc_db_out = tmp_path / "extracted_mc.db"
        mc_db_out.write_bytes(
            zf.read("directories/plugin_data/astrbot_plugin_memory_companion/memory_companion.db")
        )
        with closing(sqlite3.connect(str(mc_db_out))) as conn:
            mem_rows = conn.execute("SELECT session_id, content FROM memories").fetchall()
            mem_sids = {r[0] for r in mem_rows}
            assert owner_umo in mem_sids
            assert "qq_main:FriendMessage:200020002" not in mem_sids
            assert "tg_main:FriendMessage:100010001" not in mem_sids
            owner_mem_content = next(r[1] for r in mem_rows if r[0] == owner_umo)
            assert _FAKE_DENY_WORD not in owner_mem_content

            # Filterable private_memories keeps ONLY owner row!
            pm_rows = conn.execute("SELECT session_id FROM private_memories").fetchall()
            assert [r[0] for r in pm_rows] == [owner_umo]

            # Fail-closed: unscoped owner_notes truncated, portrait_facts private deleted,
            # extraction_logs ALWAYS truncated!
            assert conn.execute("SELECT COUNT(*) FROM owner_notes").fetchone()[0] == 0
            pf_scopes = [
                r[0] for r in conn.execute("SELECT source_scope FROM portrait_facts").fetchall()
            ]
            assert pf_scopes == ["group"]
            assert conn.execute("SELECT COUNT(*) FROM extraction_logs").fetchone()[0] == 0

        # private_companion: sources filtered by platform+native_scope_id,
        # role_journals fail-closed truncated, model_call_accounts ALWAYS truncated!
        pc_db_out = tmp_path / "extracted_pc.db"
        pc_db_out.write_bytes(
            zf.read(
                "directories/plugin_data/astrbot_plugin_private_companion/"
                "companion-7/installations/inst1/runtime/companion-v2.sqlite3"
            )
        )
        with closing(sqlite3.connect(str(pc_db_out))) as conn:
            src_bodies = {r[0] for r in conn.execute("SELECT body FROM sources").fetchall()}
            assert "Owner companion source" in src_bodies
            assert "Group source" in src_bodies
            assert "Friend companion source" not in src_bodies
            assert "TG same-ID companion source" not in src_bodies
            assert conn.execute("SELECT COUNT(*) FROM role_journals").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM model_call_accounts").fetchone()[0] == 0

        # generic_scrub plugin: keeps owner DM (with secret scrubbed) + group, drops friend!
        uk_db_out = tmp_path / "extracted_uk.db"
        uk_db_out.write_bytes(
            zf.read("directories/plugin_data/custom_notes_plugin/notes.db")
        )
        with closing(sqlite3.connect(str(uk_db_out))) as conn:
            note_rows = conn.execute("SELECT umo, content FROM notes").fetchall()
            note_umos = {r[0] for r in note_rows}
            assert owner_umo in note_umos
            assert "qq_main:FriendMessage:200020002" not in note_umos
            owner_note = next(r[1] for r in note_rows if r[0] == owner_umo)
            assert _FAKE_OPENAI_KEY not in owner_note

    # Restore guide shows whitelist_only with masked ID (never raw owner ID!).
    guide = result.restore_guide_path.read_text(encoding="utf-8")
    assert "whitelist_only" in guide
    assert "100010001" not in guide
    assert "10****01" in guide


def test_e2e_whitelist_only_friend_and_webchat_keeps_owner_strictly_forbidden(
    tmp_path: Path,
) -> None:
    """Whitelisting friend + WebChat keeps owner ID forbidden & filters WebChat tables."""
    data_dir = _build_rich_astrbot_env(tmp_path)
    friend_umo = "qq_main:FriendMessage:200020002"
    wc_cid_1 = "11111111-aaaa-4bbb-8ccc-111111111111"
    wc_umo_1 = f"webchat:FriendMessage:webchat!alice!{wc_cid_1}"
    cfg = _make_cfg(
        data_dir,
        policy="whitelist_only",
        private_whitelist=[friend_umo, wc_umo_1],
    )
    adapter = AstrBotAdapter()

    workdir = tmp_path / "work"
    outdir = tmp_path / "out"
    result = adapter.build(cfg, workdir, outdir)
    report = AstrBotAdapter().audit(result, cfg, workdir)
    verify = adapter.verify_restore(result, cfg, workdir)

    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]
    assert report.total_hits == 0
    assert report.private_chat_policy == "whitelist_only"
    assert report.retained_private_chat_count == 2
    assert verify is not None and verify.passed is True

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        main_db = json.loads(zf.read("databases/main_db.json").decode("utf-8"))
        conv_umos = {r["umo"] for r in main_db["conversations_v3"]}
        assert friend_umo in conv_umos
        assert wc_umo_1 in conv_umos
        assert "qq_main:FriendMessage:100010001" not in conv_umos
        assert not any("22222222-dddd" in u for u in conv_umos)

        # Retained WebChat tables filtered strictly to wc_cid_1 with creator/workspace scrubbed!
        assert [r["thread_id"] for r in main_db["webchat_threads"]] == ["thr-wc-1"]
        assert main_db["webchat_threads"][0]["creator"] == ""
        assert _FAKE_DENY_WORD not in main_db["webchat_threads"][0]["selected_text"]

        assert [r["session_id"] for r in main_db["session_project_relations"]] == [wc_cid_1]
        assert [r["project_id"] for r in main_db["chatui_projects"]] == ["proj-wc-1"]
        assert main_db["chatui_projects"][0]["creator"] == ""
        assert main_db["chatui_projects"][0]["workspace_path"] == ""

        # platform_stats retains webchat when a WebChat session is retained.
        assert any(r["platform_id"] == "webchat" for r in main_db["platform_stats"])
        # Security tables remain 100% empty.
        for tbl in SECURITY_ALWAYS_CLEARED_MAIN_DB_TABLES:
            assert main_db[tbl] == []


def test_e2e_whitelist_only_empty_behaves_like_strip_all(tmp_path: Path) -> None:
    data_dir = _build_rich_astrbot_env(tmp_path)
    cfg = _make_cfg(data_dir, policy="whitelist_only", private_whitelist=[])
    adapter = AstrBotAdapter()

    result = adapter.build(cfg, tmp_path / "work", tmp_path / "out")
    report = AstrBotAdapter().audit(result, cfg, tmp_path / "work")
    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]
    assert report.retained_private_chat_count == 0
    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        main_db = json.loads(zf.read("databases/main_db.json").decode("utf-8"))
        assert len(main_db["conversations_v3"]) == 2
        for tbl in PRIVATE_MAIN_DB_TABLES:
            assert main_db[tbl] == []


def test_e2e_keep_all_retains_all_dms_and_keeps_security_redlines_strict(
    tmp_path: Path,
) -> None:
    data_dir = _build_rich_astrbot_env(tmp_path)
    cfg = _make_cfg(data_dir, policy="keep_all")
    adapter = AstrBotAdapter()

    workdir = tmp_path / "work"
    outdir = tmp_path / "out"
    result = adapter.build(cfg, workdir, outdir)
    report = AstrBotAdapter().audit(result, cfg, workdir)
    verify = adapter.verify_restore(result, cfg, workdir)

    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]
    assert report.total_hits == 0
    assert report.private_chat_policy == "keep_all"
    assert report.retained_private_chat_count >= 5
    g3 = next(g for g in report.gates if g.gate_id == "gate_owner_and_private_identity")
    assert "keep_all" in g3.detail
    assert "100% strict" in g3.detail
    assert verify is not None and verify.passed is True

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        # All 7 conversations retained (2 groups + 5 private/WebChat)!
        main_db = json.loads(zf.read("databases/main_db.json").decode("utf-8"))
        assert len(main_db["conversations_v3"]) == 7
        assert len(main_db["webchat_threads"]) == 2
        assert len(main_db["chatui_projects"]) == 2
        assert all(
            p["workspace_path"] == "" and p["creator"] == ""
            for p in main_db["chatui_projects"]
        )
        # Security tables STILL 100% empty!
        for tbl in SECURITY_ALWAYS_CLEARED_MAIN_DB_TABLES:
            assert main_db[tbl] == []

        # cmd_config.json STILL resets admins_id, dashboard, platform enable, and keys!
        cmd_cfg = json.loads(zf.read("config/cmd_config.json").decode("utf-8"))
        assert cmd_cfg["admins_id"] == ["astrbot"]
        assert cmd_cfg["dashboard"]["password"] == ""
        assert all(p["enable"] is False for p in cmd_cfg["platform"])

        # memory_companion retains owner_notes & portrait_facts private,
        # while STILL excluding browser_profile/cookies.json and truncating extraction_logs!
        browser_cookie = (
            "directories/plugin_data/astrbot_plugin_memory_companion/"
            "browser_profile/cookies.json"
        )
        assert browser_cookie not in zf.namelist()
        mc_db_out = tmp_path / "keep_mc.db"
        mc_db_out.write_bytes(
            zf.read("directories/plugin_data/astrbot_plugin_memory_companion/memory_companion.db")
        )
        with closing(sqlite3.connect(str(mc_db_out))) as conn:
            assert conn.execute("SELECT COUNT(*) FROM owner_notes").fetchone()[0] == 1
            assert conn.execute("SELECT COUNT(*) FROM portrait_facts").fetchone()[0] == 2
            assert conn.execute("SELECT COUNT(*) FROM extraction_logs").fetchone()[0] == 0


def test_plugin_data_effective_exclude_globs_honors_policy(tmp_path: Path) -> None:
    """scrub_plugin_data honors exclude_globs_when_stripping_private while keeping secrets out."""
    src_dir = tmp_path / "src_plugin_data"
    (src_dir / "private").mkdir(parents=True)
    (src_dir / "private" / "memo.json").write_text(
        json.dumps({"note": f"private memo {_FAKE_OPENAI_KEY}"}), encoding="utf-8"
    )
    (src_dir / "browser_profile").mkdir(parents=True)
    (src_dir / "browser_profile" / "cookie.json").write_text(
        json.dumps({"cookie": "never-copy"}), encoding="utf-8"
    )

    rule = PluginRule(
        schema_version=1,
        plugin_id="demo_priv_plugin",
        data_rules=PluginDataRule(
            default_action="deny",
            include_globs=("**/*.json",),
            exclude_globs=("browser_profile/**",),
            exclude_globs_when_stripping_private=("private/**",),
        ),
    )

    # strip_all: excludes BOTH private/memo.json and browser_profile/cookie.json
    dst_strip = tmp_path / "dst_strip"
    scrub_plugin_data(
        "demo_priv_plugin",
        "rule",
        src_dir,
        dst_strip,
        ctx=ScrubContext(private_chat_policy="strip_all"),
        rule=rule,
    )
    assert not (dst_strip / "private" / "memo.json").exists()
    assert not (dst_strip / "browser_profile" / "cookie.json").exists()

    # keep_all: retains private/memo.json (with secret scrubbed!), STILL excludes browser_profile!
    dst_keep = tmp_path / "dst_keep"
    scrub_plugin_data(
        "demo_priv_plugin",
        "rule",
        src_dir,
        dst_keep,
        ctx=ScrubContext(private_chat_policy="keep_all"),
        rule=rule,
    )
    assert (dst_keep / "private" / "memo.json").is_file()
    memo_obj = json.loads((dst_keep / "private" / "memo.json").read_text(encoding="utf-8"))
    assert _FAKE_OPENAI_KEY not in memo_obj["note"]
    assert not (dst_keep / "browser_profile" / "cookie.json").exists()


# ---------------------------------------------------------------------------
# 3. Adversarial 7-Gate ZeroLeakAuditor Hard-Fail Tests
# ---------------------------------------------------------------------------


def test_auditor_whitelist_only_hard_fails_on_stray_dm_sqlite_row_and_raw_freelist(
    tmp_path: Path,
) -> None:
    """In whitelist_only, ANY stray non-whitelisted DM, SQLite row, or freelist byte fails!"""
    data_dir = _build_rich_astrbot_env(tmp_path)
    owner_umo = "qq_main:FriendMessage:100010001"
    cfg = _make_cfg(data_dir, policy="whitelist_only", private_whitelist=[owner_umo])
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "out")

    # Baseline passes.
    base_report = AstrBotAdapter().audit(result, cfg, workdir)
    assert base_report.passed is True, [g.to_dict() for g in base_report.gates if not g.passed]

    # A. Stray stranger UMO injected into databases/main_db.json -> Gate 3 & Gate 7 fail!
    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        main_db = json.loads(zf.read("databases/main_db.json").decode("utf-8"))
    main_db["conversations_v3"].append(
        {
            "id": 999,
            "conversation_id": "c-stranger",
            "umo": "qq_main:FriendMessage:999888777",
            "user_id": "qq_main:FriendMessage:999888777",
            "title": "Stray Stranger DM",
            "head_seq": 0,
            "leaf_event_id": None,
            "replay_from_event_id": None,
        }
    )
    stray_zip = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "stray_dm.zip",
        {"databases/main_db.json": json.dumps(main_db).encode("utf-8")},
    )
    audit_ctx = AuditContext(
        owner_ids={"100010001"},
        private_umos={owner_umo, "qq_main:FriendMessage:200020002"},
        private_only_session_ids={"200020002"},
        private_chat_policy="whitelist_only",
        retained_private_umos={owner_umo},
    )
    rep_a = ZeroLeakAuditor().audit(stray_zip, audit_ctx, workdir=workdir)
    assert rep_a.passed is False
    failed_a = {g.gate_id for g in rep_a.gates if not g.passed}
    assert "gate_owner_and_private_identity" in failed_a
    assert "gate_main_db_invariants" in failed_a

    # B. Un-vacuumed deleted stranger DM in raw SQLite freelist -> Gate 5 fails!
    dirty_db = tmp_path / "dirty_freelist.db"
    with closing(sqlite3.connect(str(dirty_db))) as conn:
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("CREATE TABLE msgs (id INTEGER PRIMARY KEY, umo TEXT, body TEXT)")
        conn.execute(
            "INSERT INTO msgs VALUES "
            "(1, 'qq_main:FriendMessage:888777666', 'stranger deleted payload')"
        )
        conn.commit()
        conn.execute("DELETE FROM msgs WHERE id = 1")
        conn.commit()  # Deliberately NO VACUUM!
    freelist_zip = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "freelist_leak.zip",
        {"directories/plugin_data/custom_notes_plugin/notes.db": dirty_db.read_bytes()},
    )
    rep_b = ZeroLeakAuditor().audit(freelist_zip, audit_ctx, workdir=workdir)
    assert rep_b.passed is False
    failed_b = {g.gate_id for g in rep_b.gates if not g.passed}
    assert "gate_sqlite_integrity_and_fts" in failed_b

    # C. Unlisted private SQLite row (bare stranger ID) -> Gate 3 row-level check hard-fails!
    stray_row_db = tmp_path / "stray_row.db"
    with closing(sqlite3.connect(str(stray_row_db))) as conn:
        conn.execute("CREATE TABLE dm_log (id INTEGER PRIMARY KEY, chat_type TEXT, user_id TEXT)")
        conn.execute("INSERT INTO dm_log VALUES (1, 'private', 'stranger_bare_42')")
        conn.commit()
    stray_row_zip = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "stray_sqlite_row.zip",
        {"directories/plugin_data/custom_notes_plugin/notes.db": stray_row_db.read_bytes()},
    )
    rep_c = ZeroLeakAuditor().audit(stray_row_zip, audit_ctx, workdir=workdir)
    assert rep_c.passed is False
    assert "gate_owner_and_private_identity" in {g.gate_id for g in rep_c.gates if not g.passed}

    # D. FTS5 shadow table with retained DM passes; stale stranger UMO hard-fails Gate 5!
    clean_fts_db = tmp_path / "clean_fts.db"
    with closing(sqlite3.connect(str(clean_fts_db))) as conn:
        conn.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(umo, body)")
        conn.execute(
            "INSERT INTO docs_fts (umo, body) VALUES (?, ?)",
            (owner_umo, "retained owner fts note"),
        )
        conn.commit()
    clean_fts_zip = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "clean_fts.zip",
        {"directories/plugin_data/custom_notes_plugin/notes.db": clean_fts_db.read_bytes()},
    )
    rep_d_clean = ZeroLeakAuditor().audit(clean_fts_zip, audit_ctx, workdir=workdir)
    assert rep_d_clean.passed is True, [g.to_dict() for g in rep_d_clean.gates if not g.passed]

    dirty_fts_db = tmp_path / "dirty_fts.db"
    with closing(sqlite3.connect(str(dirty_fts_db))) as conn:
        conn.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(umo, body)")
        conn.execute(
            "INSERT INTO docs_fts (umo, body) VALUES (?, ?)",
            ("qq_main:FriendMessage:200020002", "leaked stranger fts shadow note"),
        )
        conn.commit()
    dirty_fts_zip = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "dirty_fts.zip",
        {"directories/plugin_data/custom_notes_plugin/notes.db": dirty_fts_db.read_bytes()},
    )
    rep_d_dirty = ZeroLeakAuditor().audit(dirty_fts_zip, audit_ctx, workdir=workdir)
    assert rep_d_dirty.passed is False
    assert "gate_sqlite_integrity_and_fts" in {
        g.gate_id for g in rep_d_dirty.gates if not g.passed
    }


def test_auditor_keep_all_still_hard_fails_on_admins_id_secrets_paths_and_security_tables(
    tmp_path: Path,
) -> None:
    """Under keep_all, Gate 4/6/7 security invariants remain 100% hard-fail."""
    data_dir = _build_rich_astrbot_env(tmp_path)
    cfg = _make_cfg(data_dir, policy="keep_all")
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "out")

    audit_ctx = AuditContext(
        owner_ids={"100010001"},
        private_chat_policy="keep_all",
        retained_private_umos={"qq_main:FriendMessage:100010001"},
        harvested_secrets={_FAKE_OPENAI_KEY},
        os_usernames={"realdev"},
        custom_denylist=[_FAKE_DENY_WORD],
    )

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        cmd_cfg = json.loads(zf.read("config/cmd_config.json").decode("utf-8"))
        main_db = json.loads(zf.read("databases/main_db.json").decode("utf-8"))

    # 1. Real owner ID left in cmd_config.json["admins_id"] -> Gate 7 hard-fails!
    bad_cmd = dict(cmd_cfg, admins_id=["100010001"])
    z1 = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "bad_admins.zip",
        {"config/cmd_config.json": json.dumps(bad_cmd).encode("utf-8")},
    )
    r1 = ZeroLeakAuditor().audit(z1, audit_ctx, workdir=workdir)
    assert r1.passed is False
    assert "gate_main_db_invariants" in {g.gate_id for g in r1.gates if not g.passed}

    # 2. Leaked key + OS path + denylist + api_keys + workspace_path -> G4/G6/G7 hard-fail!
    bad_db = json.loads(json.dumps(main_db))
    bad_db["api_keys"] = [{"id": 1, "key_hash": "leaked-key"}]
    bad_db["chatui_projects"][0]["workspace_path"] = _FAKE_WIN_HOME
    bad_db["conversation_events"][0]["payload"]["text"] = (
        f"leak {_FAKE_OPENAI_KEY} {_FAKE_DENY_WORD}"
    )
    z2 = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "bad_keep_all.zip",
        {"databases/main_db.json": json.dumps(bad_db).encode("utf-8")},
    )
    r2 = ZeroLeakAuditor().audit(z2, audit_ctx, workdir=workdir)
    assert r2.passed is False
    failed = {g.gate_id for g in r2.gates if not g.passed}
    expected_failed = {
        "gate_secrets_and_relays",
        "gate_os_paths_and_denylist",
        "gate_main_db_invariants",
    }
    assert expected_failed <= failed


# ---------------------------------------------------------------------------
# 4. Config Scrubber, All 6 Plugin Rules Split & Restore Guide Unit Tests
# ---------------------------------------------------------------------------


def test_config_scrubber_private_chat_modes_and_text_value() -> None:
    owner_umo = "qq_main:FriendMessage:100010001"
    stranger_umo = "qq_main:FriendMessage:999888777"
    text = f"Keep {owner_umo}, drop {stranger_umo}, secret {_FAKE_OPENAI_KEY}"

    # strip_all scrubs both UMOs and secret
    s_strip, _ = scrub_text_value(text, owner_ids={"100010001"}, private_chat_policy="strip_all")
    assert owner_umo not in s_strip
    assert stranger_umo not in s_strip
    assert _FAKE_OPENAI_KEY not in s_strip

    # whitelist_only retains owner_umo, redacts stranger_umo and secret
    s_wl, _ = scrub_text_value(
        text,
        owner_ids={"100010001"},
        private_chat_policy="whitelist_only",
        retained_private_umos={owner_umo},
        private_whitelist={owner_umo},
    )
    assert owner_umo in s_wl
    assert stranger_umo not in s_wl
    assert "<REDACTED_PRIVATE_UMO>" in s_wl
    assert _FAKE_OPENAI_KEY not in s_wl

    # keep_all retains both UMOs while STILL scrubbing secret!
    s_keep, _ = scrub_text_value(text, owner_ids={"100010001"}, private_chat_policy="keep_all")
    assert owner_umo in s_keep
    assert stranger_umo in s_keep
    assert _FAKE_OPENAI_KEY not in s_keep

    # scrub_astrbot_main_config ALWAYS resets admins_id even in keep_all!
    res = scrub_astrbot_main_config(
        {"admins_id": ["100010001"], "dashboard": {"password": "pw"}},
        owner_ids={"100010001"},
        private_chat_policy="keep_all",
    )
    assert res.data["admins_id"] == ["astrbot"]
    assert res.data["dashboard"]["password"] == ""

    # scrub_plugin_config uses effective_reset_values & filter_whitelist_private
    registry = PluginRuleRegistry.load_default()
    mc_rule = registry.match("astrbot_plugin_memory_companion")
    assert mc_rule is not None
    raw_plugin_cfg = {
        "api_key": _FAKE_OPENAI_KEY,
        "enable_private_memory": True,
        "private_whitelist": [owner_umo, stranger_umo],
    }
    res_strip = scrub_plugin_config(
        raw_plugin_cfg,
        file_path="mc.json",
        plugin_rule=mc_rule,
        private_chat_policy="strip_all",
    )
    assert res_strip.data["enable_private_memory"] is False
    assert res_strip.data["private_whitelist"] == []

    res_wl = scrub_plugin_config(
        raw_plugin_cfg,
        file_path="mc.json",
        plugin_rule=mc_rule,
        private_chat_policy="whitelist_only",
        private_whitelist={owner_umo},
        retained_private_umos={owner_umo},
    )
    assert res_wl.data["enable_private_memory"] is True
    assert res_wl.data["private_whitelist"] == [owner_umo]
    assert res_wl.data["api_key"] == ""


def test_all_six_builtin_plugin_rules_split_cleanly() -> None:
    registry = PluginRuleRegistry.load_default()
    expected_ids = (
        "astrbot_plugin_map_companion",
        "astrbot_plugin_memory_companion",
        "astrbot_plugin_point_system",
        "astrbot_plugin_private_companion",
        "astrbot_plugin_qqadmin",
        "astrbot_plugin_video_watch",
    )
    for pid in expected_ids:
        rule = registry.match(pid)
        assert rule is not None, f"Missing builtin rule: {pid}"
        assert rule.data_rules.sqlite
        # Every rule MUST keep security/log/health/browser excludes in keep_all!
        keep_excludes = rule.data_rules.effective_exclude_globs("keep_all")
        assert "browser_profile/**" in keep_excludes
        assert "huawei_health/**" in keep_excludes
        assert "logs/**" in keep_excludes

    mc = registry.match("astrbot_plugin_memory_companion")
    assert mc is not None
    assert "private/**" in mc.data_rules.effective_exclude_globs("strip_all")
    assert "private/**" not in mc.data_rules.effective_exclude_globs("keep_all")
    mc_sq = mc.data_rules.sqlite[0]
    assert "private_memories" in mc_sq.effective_truncate_tables("strip_all")
    assert "private_memories" not in mc_sq.effective_truncate_tables("keep_all")
    assert "extraction_logs" in mc_sq.effective_truncate_tables("keep_all")

    vw = registry.match("astrbot_plugin_video_watch")
    assert vw is not None
    vw_sq = vw.data_rules.sqlite[0]
    assert "cookies" in vw_sq.effective_truncate_tables("keep_all")
    assert "auth_sessions" in vw_sq.effective_truncate_tables("keep_all")
    assert "private_subscriptions" in vw_sq.effective_truncate_tables("strip_all")
    assert "private_subscriptions" not in vw_sq.effective_truncate_tables("keep_all")


@pytest.mark.parametrize("lang", ["zh", "en"])
def test_restore_guide_renders_all_three_private_chat_policies(lang: str) -> None:
    disc = DiscoverySummary(
        adapter_id="astrbot",
        source_dir="/data",
        detected_version="4.30.5",
        groups=[
            DiscoveredGroup(
                platform_id="qq_main",
                group_id="888000111",
                display_name="Community",
                message_count=42,
                whitelisted=True,
            )
        ],
        private_chat_count=2,
    )
    retained = [
        DiscoveredPrivateChat(
            umo="qq_main:FriendMessage:100010001",
            platform_id="qq_main",
            platform_type="aiocqhttp",
            session_id="100010001",
            masked_id="10****01",
            display_name="OwnerNick",
            is_owner=True,
            whitelisted=True,
        ),
        DiscoveredPrivateChat(
            umo="webchat:FriendMessage:webchat!alice!11111111-aaaa-4bbb-8ccc-111111111111",
            platform_id="webchat",
            platform_type="webchat",
            session_id="webchat!alice!11111111-aaaa-4bbb-8ccc-111111111111",
            masked_id="webchat!a***!1111",
            display_name="WebAlice",
            is_webchat=True,
            whitelisted=True,
        ),
    ]

    g_strip = generate_restore_guide(
        discovery=disc, language=lang, private_chat_policy="strip_all"
    )
    assert "strip_all" in g_strip

    g_wl = generate_restore_guide(
        discovery=disc,
        language=lang,
        private_chat_policy="whitelist_only",
        retained_private_chats=retained,
        retained_private_chat_count=2,
    )
    assert "whitelist_only" in g_wl
    assert "10****01" in g_wl
    assert "webchat!a***!1111" in g_wl
    # Raw owner ID and raw WebChat CID MUST NEVER appear in RESTORE-GUIDE.md!
    assert "100010001" not in g_wl
    assert "11111111-aaaa-4bbb-8ccc-111111111111" not in g_wl

    g_keep = generate_restore_guide(
        discovery=disc,
        language=lang,
        private_chat_policy="keep_all",
        retained_private_chat_count=5,
    )
    assert "keep_all" in g_keep
    assert "`5`" in g_keep


# ---------------------------------------------------------------------------
# 5. Wave 3 QA Regression Tests (P0-2, P1-3, P2-1, P2-2, P2-3)
# ---------------------------------------------------------------------------


def test_p0_2_and_p1_3_retained_umo_with_json_escapes_and_cjk_punctuation(
    tmp_path: Path,
) -> None:
    """Retained UMOs followed by \\\", \\n, brackets, or CJK punctuation survive & pass Gate 3."""
    owner_umo = "qq_main:FriendMessage:100010001"
    stranger_umo = "qq_main:FriendMessage:999888777"
    wc_umo = "webchat:FriendMessage:webchat!alice!11111111-aaaa-4bbb-8ccc-111111111111"

    # P1-3: config_scrubber preserves retained UMO before CJK punctuation, quotes, \n, brackets!
    sample = (
        f"联系 {owner_umo}，然后 ({owner_umo}) 以及 \"{owner_umo}\"\n下一行；"
        f"陌生人 {stranger_umo}，以及 {wc_umo}。"
    )
    scrubbed, _ = scrub_text_value(
        sample,
        owner_ids={"100010001"},
        private_chat_policy="whitelist_only",
        retained_private_umos={owner_umo, wc_umo},
        private_whitelist={owner_umo, wc_umo},
    )
    assert f"{owner_umo}，" in scrubbed
    assert f"({owner_umo})" in scrubbed
    assert f'"{owner_umo}"\n' in scrubbed
    assert f"{wc_umo}。" in scrubbed
    assert stranger_umo not in scrubbed
    assert "<REDACTED_PRIVATE_UMO>，" in scrubbed

    # P0-2: Gate 3 passes when databases/main_db.json has nested JSON escapes (\" and \n)
    # immediately after retained UMOs, and still hard-fails if a stranger UMO appears before \".
    data_dir = _build_rich_astrbot_env(tmp_path)
    cfg = _make_cfg(data_dir, policy="whitelist_only", private_whitelist=[owner_umo])
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "out")

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        main_db = json.loads(zf.read("databases/main_db.json").decode("utf-8"))

    # Inject nested JSON-escaped \" and \n right after retained owner_umo in event payload!
    main_db["conversation_events"][0]["payload"]["nested"] = (
        f'{{"target":"{owner_umo}"}}\nline2:{owner_umo}，结束'
    )
    ok_zip = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "escaped_ok.zip",
        {"databases/main_db.json": json.dumps(main_db, ensure_ascii=False).encode("utf-8")},
    )
    audit_ctx = AuditContext(
        owner_ids={"100010001"},
        private_umos={owner_umo, "qq_main:FriendMessage:200020002"},
        private_only_session_ids={"200020002"},
        private_chat_policy="whitelist_only",
        retained_private_umos={owner_umo},
    )
    rep_ok = ZeroLeakAuditor().audit(ok_zip, audit_ctx, workdir=workdir)
    assert rep_ok.passed is True, [g.to_dict() for g in rep_ok.gates if not g.passed]

    # Stranger UMO immediately before \" still hard-fails Gate 3!
    main_db["conversation_events"][0]["payload"]["nested"] = f'{{"bad":"{stranger_umo}"}}\n'
    bad_zip = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "escaped_bad.zip",
        {"databases/main_db.json": json.dumps(main_db, ensure_ascii=False).encode("utf-8")},
    )
    rep_bad = ZeroLeakAuditor().audit(bad_zip, audit_ctx, workdir=workdir)
    assert rep_bad.passed is False
    assert "gate_owner_and_private_identity" in {
        g.gate_id for g in rep_bad.gates if not g.passed
    }


def test_p2_1_gate7_cmd_config_utf8_bom_and_fail_closed_invalid_json(tmp_path: Path) -> None:
    """Gate 7 decodes UTF-8 BOM cmd_config.json and fails closed on leaked admins or bad JSON."""
    data_dir = _build_rich_astrbot_env(tmp_path)
    cfg = _make_cfg(data_dir, policy="keep_all")
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "out")

    audit_ctx = AuditContext(
        owner_ids={"100010001"},
        private_chat_policy="keep_all",
        retained_private_umos={"qq_main:FriendMessage:100010001"},
    )
    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        cmd_cfg = json.loads(zf.read("config/cmd_config.json").decode("utf-8"))

    # 1. Valid UTF-8 BOM cmd_config.json with admins_id=["astrbot"] passes Gate 7!
    bom_ok_bytes = b"\xef\xbb\xbf" + json.dumps(cmd_cfg).encode("utf-8")
    z_bom_ok = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "bom_ok.zip",
        {"config/cmd_config.json": bom_ok_bytes},
    )
    rep_ok = ZeroLeakAuditor().audit(z_bom_ok, audit_ctx, workdir=workdir)
    assert rep_ok.passed is True, [g.to_dict() for g in rep_ok.gates if not g.passed]

    # 2. UTF-8 BOM cmd_config.json with leaked owner ID in admins_id HARD-FAILS Gate 7!
    bad_cmd = dict(cmd_cfg, admins_id=["100010001"])
    bom_bad_bytes = b"\xef\xbb\xbf" + json.dumps(bad_cmd).encode("utf-8")
    z_bom_bad = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "bom_bad_admin.zip",
        {"config/cmd_config.json": bom_bad_bytes},
    )
    rep_bad_admin = ZeroLeakAuditor().audit(z_bom_bad, audit_ctx, workdir=workdir)
    assert rep_bad_admin.passed is False
    assert "gate_main_db_invariants" in {
        g.gate_id for g in rep_bad_admin.gates if not g.passed
    }

    # 3. Corrupted / non-JSON cmd_config.json fails closed on Gate 7 (never silently skipped)!
    z_bad_json = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "bad_cmd_json.zip",
        {"config/cmd_config.json": b"\xef\xbb\xbf{invalid json"},
    )
    rep_bad_json = ZeroLeakAuditor().audit(z_bad_json, audit_ctx, workdir=workdir)
    assert rep_bad_json.passed is False
    assert "gate_main_db_invariants" in {
        g.gate_id for g in rep_bad_json.gates if not g.passed
    }


def test_p2_2_raw_sqlite_prefix_collision_fails_while_indexed_retained_passes(
    tmp_path: Path,
) -> None:
    """Prefix-colliding stray DM in raw SQLite freelist fails Gate 5; B-tree index passes."""
    data_dir = _build_rich_astrbot_env(tmp_path)
    owner_umo = "qq_main:FriendMessage:100010001"
    wc_cid = "11111111-aaaa-4bbb-8ccc-111111111111"
    wc_umo = f"webchat:FriendMessage:webchat!alice!{wc_cid}"
    cfg = _make_cfg(
        data_dir,
        policy="whitelist_only",
        private_whitelist=[owner_umo, wc_umo],
    )
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    result = adapter.build(cfg, workdir, tmp_path / "out")

    audit_ctx = AuditContext(
        owner_ids={"100010001"},
        private_umos={owner_umo, wc_umo, "qq_main:FriendMessage:200020002"},
        private_only_session_ids={"200020002"},
        private_chat_policy="whitelist_only",
        retained_private_umos={owner_umo, wc_umo},
    )

    # 1. Clean SQLite DB with secondary B-tree indexes, integral REAL timestamps,
    #    UMO-as-last-column (adjacent cell payload_size='7'), 1-byte int 57 ('9') after UMO,
    #    and overflowing WebChat full/bare rows MUST ALL PASS Gate 5 cleanly!
    indexed_db = tmp_path / "indexed_clean.db"
    with closing(sqlite3.connect(str(indexed_db))) as conn:
        conn.execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, umo TEXT, created_at REAL, body TEXT)"
        )
        conn.execute("CREATE INDEX idx_items_umo ON items(umo)")
        conn.execute("CREATE INDEX idx_items_umo_ts ON items(umo, created_at)")
        conn.executemany(
            "INSERT INTO items VALUES (?, ?, ?, ?)",
            [(i, owner_umo, 1700000000.0 + i, f"Retained note {i}") for i in range(1, 121)],
        )
        conn.execute("CREATE TABLE tags (id INTEGER PRIMARY KEY, label TEXT, umo TEXT)")
        conn.executemany(
            "INSERT INTO tags VALUES (?, ?, ?)",
            [(i, f"tag-{i:016d}", owner_umo) for i in range(1, 121)],
        )
        conn.execute("CREATE TABLE codes (id INTEGER PRIMARY KEY, umo TEXT, code INT, note TEXT)")
        conn.execute("INSERT INTO codes VALUES (1, ?, 57, 'ascii-9-int-after-umo')", (owner_umo,))
        conn.execute("CREATE TABLE wc_rows (id INTEGER PRIMARY KEY, umo TEXT, ts REAL, big TEXT)")
        conn.execute("INSERT INTO wc_rows VALUES (1, ?, 1700000001.0, ?)", (wc_umo, "X" * 6000))
        conn.execute(
            "INSERT INTO wc_rows VALUES (2, ?, 1700000002.0, 'bare-wc')",
            (f"webchat!alice!{wc_cid}",),
        )
        # P0-R1 sub-case (a): live SQLite rows where u_start - rec_start sits in 129..200 bytes
        # AND across the 256B Step 2 <-> Step 3 boundary (250B+ preceding cols + header).
        conn.execute(
            "CREATE TABLE wide_rows ("
            "id INTEGER PRIMARY KEY, p1 TEXT, p2 TEXT, p3 TEXT, umo TEXT, ts REAL, body TEXT)"
        )
        conn.executemany(
            "INSERT INTO wide_rows VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (i, "A" * 50, "B" * 50, "C" * 35, owner_umo, 1700000000.0 + i, f"wide-{i}")
                for i in range(1, 31)
            ]
            + [
                (
                    100 + i,
                    "D" * 100,
                    "E" * 100,
                    "F" * 70,
                    owner_umo,
                    1700000100.0 + i,
                    f"wider-{i}",
                )
                for i in range(1, 31)
            ],
        )
        # P0-R1 sub-case (b): live SQLite TEXT & indexed column storing "私聊 <retained_umo>"
        # where val_pos < u_start, col_end == u_end, and buf[u_start - 1] == ' '.
        conn.execute(
            "CREATE TABLE knowledge_nodes ("
            "id INTEGER PRIMARY KEY, label TEXT, ts REAL, extra TEXT)"
        )
        conn.execute("CREATE INDEX idx_kn_label ON knowledge_nodes(label)")
        conn.executemany(
            "INSERT INTO knowledge_nodes VALUES (?, ?, ?, ?)",
            [
                (i, f"私聊 {owner_umo}", 1700000200.0 + i, f"node-{i}")
                for i in range(1, 41)
            ],
        )
        conn.commit()
        conn.isolation_level = None
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("VACUUM")
    z_indexed = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "indexed_ok.zip",
        {"directories/plugin_data/custom_notes_plugin/notes.db": indexed_db.read_bytes()},
    )
    rep_idx = ZeroLeakAuditor().audit(z_indexed, audit_ctx, workdir=workdir)
    assert rep_idx.passed is True, [g.to_dict() for g in rep_idx.gates if not g.passed]

    # 2. Un-vacuumed freelist containing prefix-colliding stray numeric DM (100010001999)
    #    even alongside a live retained row followed by 1-byte int 57 ('9') MUST HARD-FAIL Gate 5!
    prefix_db = tmp_path / "prefix_collision.db"
    with closing(sqlite3.connect(str(prefix_db))) as conn:
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("CREATE TABLE msgs (id INTEGER PRIMARY KEY, umo TEXT, code INT, body TEXT)")
        conn.execute("INSERT INTO msgs VALUES (1, ?, 57, 'retained row')", (owner_umo,))
        conn.execute(
            "INSERT INTO msgs VALUES (2, 'qq_main:FriendMessage:100010001999', 57, 'stray prefix')"
        )
        conn.commit()
        conn.execute("DELETE FROM msgs WHERE id = 2")
        conn.commit()  # Deliberately NO VACUUM!
    z_prefix = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "prefix_leak.zip",
        {"directories/plugin_data/custom_notes_plugin/notes.db": prefix_db.read_bytes()},
    )
    rep_prefix = ZeroLeakAuditor().audit(z_prefix, audit_ctx, workdir=workdir)
    assert rep_prefix.passed is False
    assert "gate_sqlite_integrity_and_fts" in {
        g.gate_id for g in rep_prefix.gates if not g.passed
    }

    # 3. Prefix-colliding WebChat freelist leak (cid-1-evil when cid-1 retained) -> Gate 5 fails!
    wc_prefix_db = tmp_path / "wc_prefix_collision.db"
    with closing(sqlite3.connect(str(wc_prefix_db))) as conn:
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("CREATE TABLE msgs (id INTEGER PRIMARY KEY, umo TEXT, body TEXT)")
        conn.execute(
            "INSERT INTO msgs VALUES (1, ?, 'stray wc prefix')",
            (f"webchat!alice!{wc_cid}-evil",),
        )
        conn.commit()
        conn.execute("DELETE FROM msgs WHERE id = 1")
        conn.commit()
    z_wc_prefix = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "wc_prefix_leak.zip",
        {"directories/plugin_data/custom_notes_plugin/notes.db": wc_prefix_db.read_bytes()},
    )
    rep_wc_prefix = ZeroLeakAuditor().audit(z_wc_prefix, audit_ctx, workdir=workdir)
    assert rep_wc_prefix.passed is False
    assert "gate_sqlite_integrity_and_fts" in {
        g.gate_id for g in rep_wc_prefix.gates if not g.passed
    }

    # 4. Different-platform prefix collision ("other_qq_main:FriendMessage:100010001") where
    #    buf[u_start - 1] is '_' (an identifier char) MUST still hard-fail Gate 5!
    plat_prefix_db = tmp_path / "plat_prefix_collision.db"
    with closing(sqlite3.connect(str(plat_prefix_db))) as conn:
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("CREATE TABLE msgs (id INTEGER PRIMARY KEY, umo TEXT, ts REAL, body TEXT)")
        conn.execute(
            "INSERT INTO msgs VALUES (1, ?, 1700000001.0, 'x')",
            ("other_qq_main:FriendMessage:100010001",),
        )
        conn.commit()
        conn.execute("DELETE FROM msgs WHERE id = 1")
        conn.commit()
    z_plat_prefix = _rewrite_zip_with_edits(
        result.primary_archive,
        tmp_path / "plat_prefix_leak.zip",
        {"directories/plugin_data/custom_notes_plugin/notes.db": plat_prefix_db.read_bytes()},
    )
    rep_plat_prefix = ZeroLeakAuditor().audit(z_plat_prefix, audit_ctx, workdir=workdir)
    assert rep_plat_prefix.passed is False
    assert "gate_sqlite_integrity_and_fts" in {
        g.gate_id for g in rep_plat_prefix.gates if not g.passed
    }


def test_p2_3_scrub_context_caches_and_invalidates_compiled_scrubber() -> None:
    """ScrubContext reuses CompiledTextScrubber across calls and invalidates on mutation."""
    ctx = ScrubContext(
        owner_ids={"100010001"},
        private_chat_policy="whitelist_only",
        private_whitelist={"qq_main:FriendMessage:100010001"},
        custom_denylist=[_FAKE_DENY_WORD],
    )
    s1 = ctx._get_compiled_scrubber()
    assert ctx.scrub_str(f"hello {_FAKE_DENY_WORD}") == "hello <REDACTED>"
    s2 = ctx._get_compiled_scrubber()
    assert s1 is s2

    # Mutating harvested_secrets invalidates cache automatically!
    new_secret = "custom-vendor-secret-99887766"
    ctx.harvested_secrets.add(new_secret)
    assert new_secret not in ctx.scrub_str(f"token={new_secret}")
    s3 = ctx._get_compiled_scrubber()
    assert s3 is not s1

