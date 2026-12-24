"""Tests for v1.2.0 Wave 1: models, config, discovery UMO/members, and anti-leak hardening."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import zipfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Mapping, Optional

import pytest

from astrbot_deadman.adapters.astrbot.auditor import (
    AuditContext,
    ZeroLeakAuditor,
    mask_sensitive,
)
from astrbot_deadman.adapters.astrbot.discovery import (
    discover_astrbot,
    discover_astrbot_context,
    discover_group_recent_members,
)
from astrbot_deadman.adapters.folder import FolderAdapter, is_default_safety_excluded
from astrbot_deadman.core.config import (
    IM_TARGET_ENGINES,
    IM_TARGET_TYPES,
    ConfigValidationError,
    DeadmanConfig,
    NotificationsConfig,
    PostReleaseImTargetConfig,
    WebhookTargetConfig,
    load_config,
    save_config,
)
from astrbot_deadman.core.models import CloudState, DiscoveredGroup


def _fake_abk_key(suffix: str = "A1b2C3d4E5F6g7H8i9J0k1L2") -> str:
    """Build a synthetic AstrBot OpenAPI key without embedding a literal prefix."""
    return "abk" + "_" + suffix


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_minimal_astrbot_zip(
    tmp_path: Path,
    *,
    zip_name: str = "v12_audit.zip",
    extra_files: Optional[Mapping[str, bytes]] = None,
) -> Path:
    main_db = {
        "schema_version": "4.30",
        "tables": {
            "webchat_threads": [],
            "api_keys": [],
            "attachments": [],
            "chatui_projects": [],
            "interactive_views": [],
            "interactive_view_actions": [],
            "session_project_relations": [],
            "dashboard_trusted_devices": [],
            "conversations_v3": [],
            "conversation_events": [],
            "platform_message_history": [],
            "preferences": [],
        },
    }
    members: Dict[str, bytes] = {
        "databases/main_db.json": json.dumps(main_db, indent=2).encode("utf-8"),
        "directories/config/cmd_config.json": json.dumps(
            {"admins_id": ["astrbot"], "provider": []},
            indent=2,
        ).encode("utf-8"),
    }
    if extra_files:
        members.update(extra_files)
    checksums = {name: _sha256_bytes(content) for name, content in sorted(members.items())}
    manifest = json.dumps(
        {"version": "1.1", "astrbot_version": "4.30.5", "checksums": checksums},
        indent=2,
    ).encode("utf-8")

    zip_path = tmp_path / zip_name
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in sorted(members.items()):
            zf.writestr(name, content)
        zf.writestr("manifest.json", manifest)
    return zip_path


# ---------------------------------------------------------------------------
# 1. Core Models: CloudState & DiscoveredGroup backwards-compat & roundtrip
# ---------------------------------------------------------------------------


def test_cloud_state_post_release_sent_for_trigger_utc_roundtrip_and_compat() -> None:
    # Legacy JSON lacking post_release_sent_for_trigger_utc deserializes cleanly to None.
    legacy = CloudState.from_dict(
        {
            "schema_version": 1,
            "post_release_sent_utc": "2026-06-01T12:00:00Z",
            "pat_alert_stage": "ok",
        }
    )
    assert legacy.post_release_sent_utc == "2026-06-01T12:00:00Z"
    assert legacy.post_release_sent_for_trigger_utc is None

    # Full roundtrip including datetime coercion.
    dt = datetime(2026, 6, 1, 11, 55, 0, tzinfo=timezone.utc)
    state = CloudState.from_dict(
        {
            "post_release_sent_utc": "2026-06-01T12:00:00Z",
            "post_release_sent_for_trigger_utc": dt,
        }
    )
    assert state.post_release_sent_for_trigger_utc == "2026-06-01T11:55:00Z"
    serialized = state.to_dict()
    assert serialized["post_release_sent_for_trigger_utc"] == "2026-06-01T11:55:00Z"
    assert CloudState.from_dict(serialized) == state


def test_discovered_group_umo_and_platform_type_roundtrip_and_compat() -> None:
    legacy = DiscoveredGroup.from_dict(
        {
            "platform_id": "onebot_qq",
            "group_id": "888100001",
            "display_name": "Study Group",
            "message_count": 12,
            "whitelisted": True,
        }
    )
    assert legacy.umo == ""
    assert legacy.platform_type == ""

    grp = DiscoveredGroup(
        platform_id="tg_main",
        group_id="-100123456",
        display_name="Forum Topic",
        message_count=25,
        whitelisted=True,
        platform_enabled=True,
        is_inactive=False,
        umo="tg_main:GroupMessage:-100123456#7",
        platform_type="telegram",
    )
    data = grp.to_dict()
    assert data["umo"] == "tg_main:GroupMessage:-100123456#7"
    assert data["platform_type"] == "telegram"
    assert DiscoveredGroup.from_dict(data) == grp


# ---------------------------------------------------------------------------
# 2. Core Config: PostReleaseImTargetConfig & WebhookTargetConfig extensions
# ---------------------------------------------------------------------------


def test_post_release_im_target_config_normalization_and_roundtrip(tmp_path: Path) -> None:
    assert IM_TARGET_ENGINES == ("astrbot_openapi", "onebot_v11")
    assert IM_TARGET_TYPES == ("group", "private")

    default_target = PostReleaseImTargetConfig()
    assert default_target.id == ""
    assert default_target.label == ""
    assert default_target.enabled is True
    assert default_target.engine == "astrbot_openapi"
    assert default_target.target_type == "group"
    assert default_target.target_id == ""
    assert default_target.endpoint_url == ""
    assert default_target.token_secret_key == ""
    assert default_target.mention_all is False
    assert default_target.mention_users == []
    assert default_target.custom_message == ""
    assert default_target.fallback_without_mention is True
    assert default_target.timeout_seconds == 20
    assert default_target.bypass_proxy is True

    raw = {
        "id": "  im_qq_main ",
        "label": "  核心好友群  ",
        "enabled": True,
        "engine": " OneBot_V11 ",
        "target_type": " GROUP ",
        "target_id": " 888100001 ",
        "endpoint_url": " http://127.0.0.1:3002 ",
        "token_secret_key": " im_token_pr_qq_abc123 ",
        "mention_all": True,
        "mention_users": [" 10001 ", "20002", "10001", "", "  ", "30003"],
        "custom_message": "再见啦 {bot_name}\n仓库：{repo_url}",
        "fallback_without_mention": True,
        "timeout_seconds": 15,
        "bypass_proxy": True,
    }
    target = PostReleaseImTargetConfig.from_dict(raw)
    assert target.id == "im_qq_main"
    assert target.label == "核心好友群"
    assert target.engine == "onebot_v11"
    assert target.target_type == "group"
    assert target.target_id == "888100001"
    assert target.endpoint_url == "http://127.0.0.1:3002"
    assert target.token_secret_key == "im_token_pr_qq_abc123"
    assert target.mention_users == ["10001", "20002", "30003"]
    assert target.effective_mention_all is True
    assert target.effective_mention_users == ["10001", "20002", "30003"]
    assert PostReleaseImTargetConfig.from_dict(target.to_dict()) == target

    # Private DM target preserves config cleanly while effective mentions evaluate empty/False.
    dm_target = PostReleaseImTargetConfig.from_dict(
        {
            "id": "im_dm_1",
            "engine": "astrbot_openapi",
            "target_type": "private",
            "target_id": "onebot_qq:FriendMessage:15000027",
            "mention_all": True,
            "mention_users": "10001, 10001, 20002",
        }
    )
    assert dm_target.target_type == "private"
    assert dm_target.mention_all is True
    assert dm_target.mention_users == ["10001", "20002"]
    assert dm_target.effective_mention_all is False
    assert dm_target.effective_mention_users == []

    # Save + load config file roundtrip preserves IM targets, webhook mentions, and config_path.
    cfg = DeadmanConfig()
    cfg.notifications.post_release_im_targets = [target, dm_target]
    cfg.notifications.post_release_contacts = [
        WebhookTargetConfig(
            name="Feishu Farewell",
            provider="feishu",
            url_secret_key="webhook_url_pr_feishu_1",
            mention_all=True,
            mention_users=[" ou_1 ", "ou_2", "ou_1"],
            custom_message="Backup live: {repo_url}",
            fallback_without_mention=False,
        )
    ]
    cfg.validate()
    assert cfg.notifications.post_release_contacts[0].mention_users == ["ou_1", "ou_2"]

    cfg_path = tmp_path / "deadman.json"
    save_config(cfg, cfg_path)
    loaded = load_config(cfg_path, env={})
    assert loaded == cfg
    assert loaded.config_path == cfg_path.resolve()
    assert "config_path" not in loaded.to_dict()
    assert loaded.notifications.post_release_im_targets == [target, dm_target]
    assert loaded.notifications.post_release_contacts[0].mention_all is True
    assert loaded.notifications.post_release_contacts[0].mention_users == ["ou_1", "ou_2"]
    assert loaded.notifications.post_release_contacts[0].custom_message == "Backup live: {repo_url}"
    assert loaded.notifications.post_release_contacts[0].fallback_without_mention is False


def test_config_backwards_compat_and_im_target_validation(tmp_path: Path) -> None:
    # Legacy v1.1 config without post_release_im_targets or webhook mention fields loads cleanly.
    legacy_path = tmp_path / "legacy_v11.json"
    legacy_payload = {
        "notifications": {
            "webhooks": [
                {"name": "legacy-wh", "provider": "discord", "url": "https://example.invalid/hook"}
            ],
            "post_release_contacts": [
                {"name": "legacy-pr", "provider": "wecom", "url": "https://example.invalid/pr"}
            ],
            "post_release_emails": ["friend@example.com"],
        }
    }
    legacy_path.write_text(json.dumps(legacy_payload), encoding="utf-8")
    loaded = load_config(legacy_path, env={})
    assert loaded.notifications.post_release_im_targets == []
    wh = loaded.notifications.webhooks[0]
    assert wh.mention_all is False
    assert wh.mention_users == []
    assert wh.custom_message == ""
    assert wh.fallback_without_mention is True

    # Non-list post_release_im_targets raises ConfigValidationError.
    with pytest.raises(ConfigValidationError, match="post_release_im_targets"):
        NotificationsConfig.from_dict({"post_release_im_targets": {"bad": True}})

    # Invalid engine, target_type, and timeout_seconds fail validation.
    for mutator in (
        lambda t: setattr(t, "engine", "matrix_magic"),
        lambda t: setattr(t, "target_type", "channel"),
        lambda t: setattr(t, "timeout_seconds", 0),
    ):
        cfg = DeadmanConfig()
        im_target = PostReleaseImTargetConfig(id="t1")
        mutator(im_target)
        cfg.notifications.post_release_im_targets.append(im_target)
        with pytest.raises(ConfigValidationError):
            cfg.validate()


# ---------------------------------------------------------------------------
# 3. Discovery: DiscoveredGroup.umo / platform_type & discover_group_recent_members
# ---------------------------------------------------------------------------


def _build_v12_astrbot_env(tmp_path: Path) -> Path:
    data_dir = tmp_path / "astrbot_data"
    (data_dir / "config").mkdir(parents=True)
    (data_dir / "plugins").mkdir(parents=True)
    (data_dir / "plugin_data").mkdir(parents=True)

    cmd_cfg = {
        "admins_id": ["15000027"],
        "platform": [
            {"id": "onebot_qq", "type": "aiocqhttp", "enable": True, "self_id": "999000111"},
            {"id": "tg_main", "type": "telegram", "enable": True},
            {"id": "lark_work", "type": "feishu", "enable": True},
        ],
    }
    (data_dir / "cmd_config.json").write_text(json.dumps(cmd_cfg), encoding="utf-8")

    # Add a plugin_data file whose filename has a synthetic abk_ key (verifies filename scrubbing).
    pdir = data_dir / "plugin_data" / "astrbot_plugin_sample"
    pdir.mkdir(parents=True)
    (pdir / f"cache_{_fake_abk_key()}.json").write_text("{}", encoding="utf-8")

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
                content TEXT,
                created_at TEXT
            );
            CREATE TABLE umo_aliases (
                id INTEGER PRIMARY KEY,
                umo TEXT UNIQUE,
                auto_name TEXT,
                user_alias TEXT
            );
            """
        )

        # 1) QQ group with unique_session owner prefix in conversations_v3 + legacy & 4.30 PMH rows
        conn.execute(
            "INSERT INTO conversations_v3 (id, conversation_id, platform_id, umo, title) "
            "VALUES (1, 'c-qq-1', 'onebot_qq', 'onebot_qq:GroupMessage:15000027_888100001', '')"
        )
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) "
            "VALUES ('onebot_qq:GroupMessage:888100001', 'AutoQQ', '核心小群')"
        )
        # Overlapping prefix group 888100001999 to ensure member query never cross-contaminates!
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) "
            "VALUES ('onebot_qq:GroupMessage:888100001999', 'Other', '其他前缀群')"
        )

        # 2) Telegram forum supergroup with two topics (#7 has 1 msg, #42 has 3 msgs -> #42 wins)
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) "
            "VALUES ('tg_main:GroupMessage:-100123456#7', 'TG Topic 7', NULL)"
        )
        conn.execute(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content, created_at) "
            "VALUES ('tg_main', 'tg_main:GroupMessage:-100123456#7', 'tg_u7', 'TopicSeven', 'hi', "
            "'2026-06-01T08:00:00Z')"
        )
        for idx in range(3):
            conn.execute(
                "INSERT INTO platform_message_history "
                "(platform_id, user_id, sender_id, sender_name, content, created_at) "
                "VALUES ('tg_main', 'tg_main:GroupMessage:-100123456#42', 'tg_u42', 'Topic42', "
                "'msg', ?)",
                (f"2026-06-01T09:0{idx}:00Z",),
            )

        # 3) Group on unconfigured/removed platform ID -> platform_type == ""
        conn.execute(
            "INSERT INTO umo_aliases (umo, auto_name, user_alias) "
            "VALUES ('removed_bot:GroupMessage:777001', 'OldBotGrp', NULL)"
        )

        # 4) Rich PMH history for QQ group 888100001 (bare + 4.30 UMO + bot replies + self_id)
        qq_grp_umo = "onebot_qq:GroupMessage:888100001"
        pmh_rows = [
            # Oldest valid human (also has a later blank-name row to test name backfill!)
            ("onebot_qq", "888100001", "20000001", "Alice", "hi", "2026-06-01T08:00:00Z"),
            # Second human on legacy bare user_id
            ("onebot_qq", "888100001", "20000002", "Bob", "hey", "2026-06-01T09:00:00Z"),
            # Bot reply with sender_name == "bot" (must be filtered out)
            ("onebot_qq", qq_grp_umo, "55555555", "bot", "reply", "2026-06-01T09:30:00Z"),
            # Bot reply with platform self_id from cmd_config.json (must be filtered out)
            ("onebot_qq", qq_grp_umo, "999000111", "MyBot", "auto", "2026-06-01T09:40:00Z"),
            # Bot reply with sender_id == "astrbot" (must be filtered out)
            ("onebot_qq", qq_grp_umo, "astrbot", "System", "sys", "2026-06-01T09:45:00Z"),
            # Third human on AstrBot 4.30+ full UMO row
            ("onebot_qq", qq_grp_umo, "20000003", "Charlie", "4.30!", "2026-06-01T10:00:00Z"),
            # Alice speaks most recently with empty sender_name -> stays #1 and backfills "Alice"!
            ("onebot_qq", qq_grp_umo, "20000001", "", "latest", "2026-06-01T11:00:00Z"),
            # Prefix-overlapping different group 888100001999 (must NOT appear in 888100001)
            (
                "onebot_qq",
                "onebot_qq:GroupMessage:888100001999",
                "30000099",
                "Intruder",
                "other",
                "2026-06-01T12:00:00Z",
            ),
            # Private DM row (must NEVER appear in group members)
            (
                "onebot_qq",
                "onebot_qq:FriendMessage:888100001",
                "40000099",
                "PrivateUser",
                "dm",
                "2026-06-01T12:30:00Z",
            ),
        ]
        conn.executemany(
            "INSERT INTO platform_message_history "
            "(platform_id, user_id, sender_id, sender_name, content, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            pmh_rows,
        )
        conn.commit()
    return data_dir


def test_discovery_populates_group_umo_platform_type_and_hides_members(tmp_path: Path) -> None:
    data_dir = _build_v12_astrbot_env(tmp_path)
    cfg = DeadmanConfig()
    cfg.archive.astrbot.data_dir = str(data_dir)

    ctx = discover_astrbot_context(cfg)
    summary = discover_astrbot(cfg)
    by_key = {(g.platform_id, g.group_id): g for g in summary.groups}

    # Standard QQ group: owner prefix from unique_session stripped cleanly; platform_type populated!
    qq_grp = by_key[("onebot_qq", "888100001")]
    assert qq_grp.umo == "onebot_qq:GroupMessage:888100001"
    assert "15000027" not in qq_grp.umo
    assert qq_grp.platform_type == "aiocqhttp"
    assert qq_grp.platform_type == ctx.platform_types["onebot_qq"]

    # Telegram forum supergroup preserves most active #thread_id!
    tg_grp = by_key[("tg_main", "-100123456")]
    assert tg_grp.umo == "tg_main:GroupMessage:-100123456#42"
    assert tg_grp.platform_type == "telegram"

    # Unconfigured platform cleanly exposes empty platform_type and valid synthesized UMO.
    rem_grp = by_key[("removed_bot", "777001")]
    assert rem_grp.umo == "removed_bot:GroupMessage:777001"
    assert rem_grp.platform_type == ""

    # Privacy guarantee: default DiscoverySummary NEVER contains third-party member IDs or abk_ key!
    serialized = json.dumps(summary.to_dict(), ensure_ascii=False)
    for forbidden in ("20000001", "20000002", "20000003", "tg_u42", _fake_abk_key()):
        assert forbidden not in serialized


def test_discover_group_recent_members_readonly_filtering_and_ordering(tmp_path: Path) -> None:
    data_dir = _build_v12_astrbot_env(tmp_path)

    members = discover_group_recent_members(data_dir, "onebot_qq", "888100001", limit=10)
    # Ordered newest-first: Alice (11:00, backfilled name) -> Charlie (10:00) -> Bob (09:00)
    assert [m["sender_id"] for m in members] == ["20000001", "20000003", "20000002"]
    assert [m["sender_name"] for m in members] == ["Alice", "Charlie", "Bob"]
    assert members[0]["masked_id"] == "20****01"
    assert set(members[0].keys()) == {"sender_id", "sender_name", "masked_id"}

    # Limit enforcement & full-UMO group_id acceptance
    top2 = discover_group_recent_members(
        data_dir, "onebot_qq", "onebot_qq:GroupMessage:888100001", limit=2
    )
    assert [m["sender_id"] for m in top2] == ["20000001", "20000003"]

    # Telegram topic filtering: #7 returns only tg_u7; base group returns both tg_u42 & tg_u7
    topic7 = discover_group_recent_members(data_dir, "tg_main", "-100123456#7")
    assert [m["sender_id"] for m in topic7] == ["tg_u7"]
    all_tg = discover_group_recent_members(data_dir, "tg_main", "-100123456")
    assert [m["sender_id"] for m in all_tg] == ["tg_u42", "tg_u7"]

    # Private UMO, limit <= 0, missing DB, and empty group all return []
    assert (
        discover_group_recent_members(data_dir, "onebot_qq", "onebot_qq:FriendMessage:888100001")
        == []
    )
    assert discover_group_recent_members(data_dir, "onebot_qq", "888100001", limit=0) == []
    assert discover_group_recent_members(tmp_path / "missing", "onebot_qq", "888100001") == []
    assert discover_group_recent_members(data_dir, "onebot_qq", "999999999") == []


# ---------------------------------------------------------------------------
# 4. Anti-Leak Defense-in-Depth: FolderAdapter self-exclusion
# ---------------------------------------------------------------------------


def test_folder_adapter_self_excludes_nested_deadman_runtime_paths(tmp_path: Path) -> None:
    source_dir = tmp_path / "workspace"
    source_dir.mkdir()

    # Normal user content that MUST be archived
    (source_dir / "notes.md").write_text("# Safe Notes\nHello continuity.\n", encoding="utf-8")
    (source_dir / "docs").mkdir()
    (source_dir / "docs" / "guide.txt").write_text("User documentation.\n", encoding="utf-8")

    # Deadman runtime layout accidentally nested inside folder.source_dir!
    deadman_dir = source_dir / "deadman_runtime"
    state_dir = deadman_dir / "state"
    secrets_dir = state_dir / "secrets"
    output_dir = deadman_dir / "output"
    secrets_dir.mkdir(parents=True)
    output_dir.mkdir(parents=True)

    cfg_path = deadman_dir / "deadman.json"
    (state_dir / "local_state.json").write_text('{"armed": true}', encoding="utf-8")
    (state_dir / "deadman.log").write_text("runtime log", encoding="utf-8")
    (secrets_dir / ".master_key").write_text("super-secret-master-key-bytes", encoding="utf-8")
    (secrets_dir / "im_token_custom.bin").write_text("raw-secret-blob", encoding="utf-8")
    (output_dir / "old-backup.zip").write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    # Standalone .master_key and local_state.json anywhere in source_dir are ALSO safety-excluded!
    (source_dir / ".master_key").write_text("stray-master-key", encoding="utf-8")
    (source_dir / "nested_state").mkdir()
    (source_dir / "nested_state" / "local_state.json").write_text("{}", encoding="utf-8")
    assert is_default_safety_excluded(".master_key") is True
    assert is_default_safety_excluded("nested_state/local_state.json") is True

    # Even if .deadmanignore tries to negate/re-include them, runtime & safety exclusions WIN!
    (source_dir / ".deadmanignore").write_text(
        "!.master_key\n"
        "!local_state.json\n"
        "!deadman_runtime/deadman.json\n"
        "!deadman_runtime/state/**\n"
        "!deadman_runtime/output/**\n",
        encoding="utf-8",
    )

    cfg = DeadmanConfig()
    cfg.archive.adapter = "folder"
    cfg.archive.folder.source_dir = str(source_dir)
    cfg.archive.output_dir = "output"
    cfg.state_dir = "state"
    cfg.state_file = "state/local_state.json"
    cfg.log_file = "state/deadman.log"
    cfg.secrets_dir = "state/secrets"
    save_config(cfg, cfg_path)

    loaded_cfg = load_config(cfg_path, env={})
    assert loaded_cfg.config_path == cfg_path.resolve()

    adapter = FolderAdapter()
    summary = adapter.discover(loaded_cfg)
    assert "deadman_runtime/deadman.json" in summary.raw_metadata["runtime_excluded_paths"]
    assert "deadman_runtime/state" in summary.raw_metadata["runtime_excluded_paths"]
    assert "deadman_runtime/output" in summary.raw_metadata["runtime_excluded_paths"]

    workdir = tmp_path / "work"
    result = adapter.build(loaded_cfg, workdir, output_dir)
    report = adapter.audit(result, loaded_cfg, workdir)
    assert report.passed is True
    assert report.total_hits == 0

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        archived_names = set(zf.namelist())

    assert "notes.md" in archived_names
    assert "docs/guide.txt" in archived_names
    for forbidden in (
        ".master_key",
        "nested_state/local_state.json",
        "deadman_runtime/deadman.json",
        "deadman_runtime/state/local_state.json",
        "deadman_runtime/state/deadman.log",
        "deadman_runtime/state/secrets/.master_key",
        "deadman_runtime/state/secrets/im_token_custom.bin",
        "deadman_runtime/output/old-backup.zip",
    ):
        assert forbidden not in archived_names

    # Explicit FolderAdapter(config_path=...) also blocks tampered ZIP members in audit().
    tampered_zip = tmp_path / "tampered.zip"
    with zipfile.ZipFile(tampered_zip, "w") as zf:
        zf.writestr("notes.md", "ok")
        zf.writestr("deadman_runtime/deadman.json", '{"armed": true}')
    explicit_adapter = FolderAdapter(config_path=cfg_path)
    tampered_audit = explicit_adapter._audit_plaintext_zip(
        tampered_zip,
        loaded_cfg,
        workdir,
        encrypted=False,
        archive_sha256="0" * 64,
    )
    assert tampered_audit.passed is False
    safety_gate = next(g for g in tampered_audit.gates if g.gate_id == "safety_excludes")
    assert safety_gate.passed is False
    assert "deadman_runtime/deadman.json" in safety_gate.samples


def test_folder_adapter_does_not_exclude_user_state_when_runtime_outside(tmp_path: Path) -> None:
    source_dir = tmp_path / "user_project"
    (source_dir / "state").mkdir(parents=True)
    (source_dir / "state" / "app_data.txt").write_text("user app state", encoding="utf-8")

    # Deadman config/runtime lives in a completely separate sibling folder.
    runtime_dir = tmp_path / "deadman_app"
    runtime_dir.mkdir()
    cfg = DeadmanConfig()
    cfg.archive.adapter = "folder"
    cfg.archive.folder.source_dir = str(source_dir)
    cfg_path = runtime_dir / "config.json"
    save_config(cfg, cfg_path)
    loaded = load_config(cfg_path, env={})

    adapter = FolderAdapter()
    result = adapter.build(loaded, tmp_path / "work", runtime_dir / "output")
    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        assert "state/app_data.txt" in set(zf.namelist())


# ---------------------------------------------------------------------------
# 5. Anti-Leak Defense-in-Depth: Gate 4 catches AstrBot OpenAPI key (abk_*)
# ---------------------------------------------------------------------------


def test_auditor_gate4_catches_astrbot_openapi_key_in_text_and_sqlite(tmp_path: Path) -> None:
    fake_key = _fake_abk_key("Z9y8X7w6V5u4T3s2R1q0P9o8")
    assert mask_sensitive(fake_key) == "abk_****...****"

    auditor = ZeroLeakAuditor()
    ctx = AuditContext(require_manifest=True)

    # 1) Plaintext / JSON leak caught by Gate 4 without re-leaking raw key in samples.
    text_zip = _build_minimal_astrbot_zip(
        tmp_path,
        zip_name="abk_text.zip",
        extra_files={
            "directories/plugin_data/demo/settings.json": json.dumps(
                {"openapi_token": fake_key}
            ).encode("utf-8"),
        },
    )
    text_report = auditor.audit(text_zip, ctx, workdir=tmp_path / "work_text")
    assert text_report.passed is False
    g4 = next(g for g in text_report.gates if g.gate_id == "gate_secrets_and_relays")
    assert g4.passed is False
    assert g4.hits >= 1
    assert any("astrbot_openapi_key" in sample for sample in g4.samples)
    assert fake_key not in json.dumps(text_report.to_dict())

    # 2) Live SQLite row caught by Gate 4 without leaking raw key.
    live_db_path = tmp_path / "live_abk.db"
    live_conn = sqlite3.connect(str(live_db_path))
    try:
        live_conn.execute("CREATE TABLE kv (k TEXT, v TEXT)")
        live_conn.execute("INSERT INTO kv VALUES ('openapi', ?)", (fake_key,))
        live_conn.commit()
    finally:
        live_conn.close()

    live_sql_zip = _build_minimal_astrbot_zip(
        tmp_path,
        zip_name="abk_sqlite_live.zip",
        extra_files={"directories/plugin_data/demo/live.db": live_db_path.read_bytes()},
    )
    live_sql_report = auditor.audit(live_sql_zip, ctx, workdir=tmp_path / "work_sql_live")
    assert live_sql_report.passed is False
    live_g4 = next(g for g in live_sql_report.gates if g.gate_id == "gate_secrets_and_relays")
    assert live_g4.passed is False
    assert any("astrbot_openapi_key" in sample for sample in live_g4.samples)
    assert fake_key not in json.dumps(live_sql_report.to_dict())

    # 3) Deleted un-vacuumed SQLite freelist binary residue ALSO caught by Gate 5 raw byte scan!
    db_path = tmp_path / "freelist_abk.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("CREATE TABLE diary (id INTEGER PRIMARY KEY, body TEXT)")
        conn.execute("INSERT INTO diary VALUES (1, ?)", (f"deleted token: {fake_key}",))
        conn.commit()
        conn.execute("DELETE FROM diary WHERE id = 1")
        conn.commit()
    finally:
        conn.close()

    sql_zip = _build_minimal_astrbot_zip(
        tmp_path,
        zip_name="abk_sqlite.zip",
        extra_files={"directories/plugin_data/demo/cache.db": db_path.read_bytes()},
    )
    sql_report = auditor.audit(sql_zip, ctx, workdir=tmp_path / "work_sql")
    assert sql_report.passed is False
    assert fake_key not in json.dumps(sql_report.to_dict())
    g5 = next(g for g in sql_report.gates if g.gate_id == "gate_sqlite_integrity_and_fts")
    assert g5.passed is False
    assert any("astrbot_openapi_key" in sample for sample in g5.samples)

    # 4) Short non-key string like abk_short (< 20 chars) does NOT false-positive.
    clean_zip = _build_minimal_astrbot_zip(
        tmp_path,
        zip_name="abk_clean.zip",
        extra_files={"directories/plugin_data/demo/readme.txt": b"note: abk_short_demo_123\n"},
    )
    clean_report = auditor.audit(clean_zip, ctx, workdir=tmp_path / "work_clean")
    assert clean_report.passed is True
    assert clean_report.total_hits == 0
