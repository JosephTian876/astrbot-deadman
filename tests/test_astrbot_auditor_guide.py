"""Comprehensive tests for ZeroLeakAuditor (7 gates) and RESTORE-GUIDE.md generator."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import warnings
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import pytest

from astrbot_deadman.adapters.astrbot.auditor import (
    _PRIVATE_UMO_INLINE_RE,
    GATE_IDS,
    SQLITE_MAGIC,
    STRICT_PRIVATE_UMO_PATTERNS,
    AuditContext,
    ZeroLeakAuditor,
    mask_sensitive,
)
from astrbot_deadman.adapters.astrbot.restore_guide import generate_restore_guide
from astrbot_deadman.core.models import (
    AuditReport,
    BuildResult,
    DiscoveredGroup,
    DiscoveredPlugin,
    DiscoverySummary,
    RedactionEntry,
)

# ---------------------------------------------------------------------------
# Synthetic AstrBot ZIP builders (100% synthetic, zero personal data)
# ---------------------------------------------------------------------------


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_clean_sqlite_bytes(tmp_path: Path, name: str = "clean.db") -> bytes:
    db_path = tmp_path / name
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("CREATE TABLE groups (id TEXT PRIMARY KEY, title TEXT NOT NULL)")
        conn.execute(
            "CREATE TABLE notes ("
            "id INTEGER PRIMARY KEY, "
            "group_id TEXT NOT NULL REFERENCES groups(id), "
            "body TEXT NOT NULL)"
        )
        conn.execute("CREATE VIRTUAL TABLE notes_fts USING fts5(body)")
        conn.execute("INSERT INTO groups VALUES ('100200300', 'Public Community Group')")
        conn.execute("INSERT INTO notes VALUES (1, '100200300', 'Welcome to the community bot!')")
        conn.execute("INSERT INTO notes_fts(body) VALUES ('Welcome to the community bot!')")
        conn.commit()
    finally:
        conn.close()
    return db_path.read_bytes()


def _default_main_db_payload() -> Dict[str, Any]:
    return {
        "schema_version": "4.30",
        "tables": {
            "webchat_threads": [],
            "api_keys": [],
            "attachments": [],
            "chatui_projects": [],
            "interactive_views": [],
            "interactive_view_actions": [],
            "session_project_relations": [],
            "conversations_v3": [
                {
                    "cid": "conv-group-001",
                    "user_id": "aiocqhttp:GroupMessage:100200300",
                    "head_seq": 2,
                    "leaf_event_id": "ev-002",
                    "replay_from_event_id": "ev-001",
                }
            ],
            "conversation_events": [
                {
                    "event_id": "ev-001",
                    "cid": "conv-group-001",
                    "seq": 1,
                    "parent_event_id": None,
                    "type": "turn.started",
                    "payload": {"trigger": {"kind": "im_wake"}},
                },
                {
                    "event_id": "ev-002",
                    "cid": "conv-group-001",
                    "seq": 2,
                    "parent_event_id": "ev-001",
                    "type": "message.assistant",
                    "payload": {"text": "Hello community group!"},
                },
            ],
            "platform_message_history": [
                {
                    "id": 1,
                    "platform_id": "aiocqhttp",
                    "user_id": "100200300",
                    "sender_id": "member_001",
                    "content": {"text": "Good morning everyone"},
                }
            ],
            "preferences": [
                {
                    "scope": "umop",
                    "scope_id": "aiocqhttp:GroupMessage:100200300",
                    "key": "persona",
                    "value": "default",
                }
            ],
        },
    }


def _default_context() -> AuditContext:
    return AuditContext(
        owner_ids={"tg_owner_998877", "@matrix_owner:example.org", "8877665544"},
        private_umos={
            "telegram:FriendMessage:tg_owner_998877",
            "webchat:FriendMessage:webchat!alice!cid-priv-1",
        },
        private_session_ids={"priv_session_alpha_99", "cid-priv-1"},
        harvested_secrets={"HarvestedCustomSecretValue_998877"},
        relay_hosts={"private-relay.internal.example"},
        os_usernames={"alice"},
        excluded_plugins={"astrbot_plugin_private_excluded"},
        custom_denylist=["ForbiddenCodeWordXYZ"],
        whitelisted_group_ids={"100200300"},
        require_manifest=True,
    )


def _build_synthetic_zip(
    tmp_path: Path,
    *,
    zip_name: str = "backup.zip",
    extra_files: Optional[Mapping[str, bytes]] = None,
    unlisted_files: Optional[Mapping[str, bytes]] = None,
    main_db_override: Optional[Dict[str, Any]] = None,
    manifest_version: str = "1.1",
    checksum_overrides: Optional[Mapping[str, str]] = None,
    include_manifest: bool = True,
    duplicate_entries: Optional[List[Tuple[str, bytes]]] = None,
    trailing_manifest: bool = False,
) -> Path:
    members: Dict[str, bytes] = {
        "databases/main_db.json": json.dumps(
            main_db_override if main_db_override is not None else _default_main_db_payload(),
            ensure_ascii=False,
            indent=2,
        ).encode("utf-8"),
        "directories/config/cmd_config.json": json.dumps(
            {
                "admins_id": ["astrbot"],
                "dashboard": {"username": "astrbot", "password": ""},
                "provider": [
                    {"id": "openai", "api_key": "", "api_base": "https://api.openai.com/v1"}
                ],
            },
            indent=2,
        ).encode("utf-8"),
        "directories/plugins/astrbot_plugin_greeter/main.py": (
            b'"""Clean greeter plugin."""\n'
            b"def handle_event(msg_type: str) -> bool:\n"
            b'    return msg_type == "FriendMessage"\n'
        ),
        "directories/plugin_data/astrbot_plugin_greeter/store.db": _make_clean_sqlite_bytes(
            tmp_path, "store_clean.db"
        ),
    }
    if extra_files:
        members.update(extra_files)

    checksums = {name: _sha256_bytes(content) for name, content in sorted(members.items())}
    if checksum_overrides:
        checksums.update(checksum_overrides)

    manifest_bytes = json.dumps(
        {
            "version": manifest_version,
            "astrbot_version": "4.30.5",
            "checksums": checksums,
        },
        indent=2,
    ).encode("utf-8")

    zip_path = tmp_path / zip_name
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            if include_manifest and trailing_manifest:
                zf.writestr("manifest.json", b'{"version":"1.0","checksums":{}}')
            for name, content in sorted(members.items()):
                zf.writestr(name, content)
            if unlisted_files:
                for name, content in sorted(unlisted_files.items()):
                    zf.writestr(name, content)
            if duplicate_entries:
                for dup_name, dup_content in duplicate_entries:
                    zf.writestr(dup_name, dup_content)
            if include_manifest:
                zf.writestr("manifest.json", manifest_bytes)
    return zip_path


def _gate_by_id(report: AuditReport, gate_id: str):
    for gate in report.gates:
        if gate.gate_id == gate_id:
            return gate
    raise AssertionError(f"Gate {gate_id!r} not found in report")


# ---------------------------------------------------------------------------
# Positive tests: Clean ZIP, trailing manifest, split reassembly, cleanup
# ---------------------------------------------------------------------------


def test_clean_synthetic_zip_passes_all_7_gates(tmp_path: Path) -> None:
    workdir = tmp_path / "audit_work"
    zip_path = _build_synthetic_zip(tmp_path)
    ctx = _default_context()

    auditor = ZeroLeakAuditor()
    report = auditor.audit(zip_path, ctx, workdir=workdir)

    assert report.passed is True
    assert report.total_hits == 0
    assert [g.gate_id for g in report.gates] == list(GATE_IDS)
    assert all(g.passed and g.hits == 0 for g in report.gates)
    assert report.scanned_files >= 5
    assert report.scanned_sqlite_files == 1
    assert len(report.archive_sha256) == 64
    assert report.created_at_utc is not None
    assert list(workdir.iterdir()) == []


def test_trailing_manifest_and_split_parts_reassembly_pass(tmp_path: Path) -> None:
    workdir = tmp_path / "split_work"
    zip_path = _build_synthetic_zip(tmp_path, trailing_manifest=True)
    raw = zip_path.read_bytes()
    midpoint = len(raw) // 2
    part1 = tmp_path / "continuity-backup.zip.part001"
    part2 = tmp_path / "continuity-backup.zip.part002"
    part1.write_bytes(raw[:midpoint])
    part2.write_bytes(raw[midpoint:])

    auditor = ZeroLeakAuditor()
    report_list = auditor.audit([part1, part2], _default_context(), workdir=workdir)
    assert report_list.passed is True
    assert report_list.total_hits == 0
    assert report_list.archive_sha256 == _sha256_bytes(raw)
    assert list(workdir.iterdir()) == []

    report_auto = auditor.audit(part1, _default_context(), workdir=workdir)
    assert report_auto.passed is True
    assert report_auto.archive_sha256 == _sha256_bytes(raw)


def test_corrupt_or_missing_zip_fails_closed(tmp_path: Path) -> None:
    auditor = ZeroLeakAuditor()
    missing_report = auditor.audit(tmp_path / "does_not_exist.zip", _default_context())
    assert missing_report.passed is False
    assert missing_report.total_hits >= 1
    assert len(missing_report.gates) == 7

    bad_zip = tmp_path / "not_a_zip.zip"
    bad_zip.write_bytes(b"definitely not a valid zip archive")
    bad_report = auditor.audit(bad_zip, _default_context())
    assert bad_report.passed is False
    assert bad_report.total_hits >= 1


# ---------------------------------------------------------------------------
# Gate 1 negative tests: bad checksum, duplicate entry, manifest version/unlisted
# ---------------------------------------------------------------------------


def test_gate1_catches_bad_checksum(tmp_path: Path) -> None:
    zip_path = _build_synthetic_zip(
        tmp_path,
        checksum_overrides={"directories/config/cmd_config.json": "0" * 64},
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g1 = _gate_by_id(report, "gate_manifest_checksums")
    assert g1.passed is False
    assert g1.hits >= 1
    assert any("checksum mismatch" in s.lower() for s in g1.samples)


def test_gate1_catches_duplicate_entry(tmp_path: Path) -> None:
    zip_path = _build_synthetic_zip(
        tmp_path,
        duplicate_entries=[("directories/config/cmd_config.json", b"{}")],
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g1 = _gate_by_id(report, "gate_manifest_checksums")
    assert g1.passed is False
    assert any("duplicate member" in s.lower() for s in g1.samples)


def test_gate1_catches_old_manifest_version_and_unlisted_member(tmp_path: Path) -> None:
    zip_old = _build_synthetic_zip(tmp_path, zip_name="old.zip", manifest_version="1.0")
    rep_old = ZeroLeakAuditor().audit(zip_old, _default_context(), workdir=tmp_path / "w1")
    assert rep_old.passed is False
    g1_old = _gate_by_id(rep_old, "gate_manifest_checksums")
    assert any("version" in s.lower() for s in g1_old.samples)

    zip_unlisted = _build_synthetic_zip(
        tmp_path,
        zip_name="unlisted.zip",
        unlisted_files={"directories/config/sneaky.json": b'{"ok": true}'},
    )
    rep_unlisted = ZeroLeakAuditor().audit(
        zip_unlisted, _default_context(), workdir=tmp_path / "w2"
    )
    assert rep_unlisted.passed is False
    g1 = _gate_by_id(rep_unlisted, "gate_manifest_checksums")
    assert any("unlisted member" in s.lower() for s in g1.samples)


def test_gate1_missing_manifest_respects_require_manifest(tmp_path: Path) -> None:
    zip_path = _build_synthetic_zip(tmp_path, include_manifest=False)

    strict_ctx = _default_context()
    strict_ctx.require_manifest = True
    strict_rep = ZeroLeakAuditor().audit(zip_path, strict_ctx, workdir=tmp_path / "w1")
    assert strict_rep.passed is False
    assert _gate_by_id(strict_rep, "gate_manifest_checksums").passed is False

    relaxed_ctx = _default_context()
    relaxed_ctx.require_manifest = False
    relaxed_rep = ZeroLeakAuditor().audit(zip_path, relaxed_ctx, workdir=tmp_path / "w2")
    assert relaxed_rep.passed is True


# ---------------------------------------------------------------------------
# Gate 2 negative tests: excluded plugin, runtime .db in plugins/, .env/.key
# ---------------------------------------------------------------------------


def test_gate2_catches_excluded_plugin_and_credential_files(tmp_path: Path) -> None:
    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/plugins/astrbot_plugin_private_excluded/main.py": b"print('hi')\n",
            "directories/config/astrbot_plugin_private_excluded_config.json": b"{}",
            "directories/config/.env": b"EMPTY=1\n",
            "directories/config/server.key": b"placeholder\n",
            "directories/config/secret.dpapi": b"dpapi-blob",
            "directories/plugin_data/astrbot_plugin_greeter/store.db-wal": b"wal",
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g2 = _gate_by_id(report, "gate_excluded_paths")
    assert g2.passed is False
    assert g2.hits >= 6


def test_gate2_catches_runtime_db_and_disguised_sqlite_inside_plugins_dir(
    tmp_path: Path,
) -> None:
    runtime_db = _make_clean_sqlite_bytes(tmp_path, "runtime_plugin.db")
    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/runtime_cache.db": runtime_db,
            "directories/plugins/astrbot_plugin_greeter/disguised_cache.bin": runtime_db,
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g2 = _gate_by_id(report, "gate_excluded_paths")
    assert g2.passed is False
    assert g2.hits >= 2
    assert any("runtime database" in s.lower() for s in g2.samples)


# ---------------------------------------------------------------------------
# Gate 3 negative tests: non-QQ owner ID in SQLite, private UMO/session
# ---------------------------------------------------------------------------


def test_gate3_catches_non_qq_owner_id_in_sqlite(tmp_path: Path) -> None:
    db_path = tmp_path / "non_qq_owner.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("CREATE TABLE audit_mem (id INTEGER PRIMARY KEY, author TEXT, note TEXT)")
        conn.execute(
            "INSERT INTO audit_mem VALUES (1, '@matrix_owner:example.org', 'owner private memo')"
        )
        conn.commit()
    finally:
        conn.close()

    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/plugin_data/astrbot_plugin_greeter/mem.db": db_path.read_bytes(),
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g3 = _gate_by_id(report, "gate_owner_and_private_identity")
    assert g3.passed is False
    assert g3.hits >= 1
    report_json = json.dumps(report.to_dict())
    assert "@matrix_owner:example.org" not in report_json


def test_gate3_catches_private_umo_and_session_in_plugin_code(tmp_path: Path) -> None:
    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/leaked.py": (
                b'DEBUG_UMO = "telegram:FriendMessage:tg_owner_998877"\n'
                b'DEBUG_SESSION = "priv_session_alpha_99"\n'
            ),
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g3 = _gate_by_id(report, "gate_owner_and_private_identity")
    assert g3.passed is False
    assert g3.hits >= 2
    report_json = json.dumps(report.to_dict())
    assert "priv_session_alpha_99" not in report_json
    assert "tg_owner_998877" not in report_json


# ---------------------------------------------------------------------------
# Gate 4 negative tests: leaked secret inside directories/plugins/, masking
# ---------------------------------------------------------------------------


def test_gate4_catches_secret_inside_plugins_dir_and_masks_samples(tmp_path: Path) -> None:
    fake_sk = "sk" + "-proj-" + "SyntheticSecretToken1234567890ABCD"
    fake_gh = "gh" + "p_" + "SyntheticGitHubToken1234567890"
    fake_aiza = "AI" + "za" + "SyntheticGoogleKey12345678901234567"
    fake_aws = "AK" + "IA" + "1234567890ABCDEF"
    fake_slack = "xo" + "xb-" + "1234567890-abcdefghijkl"
    fake_tg = "123456789" + ":" + "ABCdefGHIjklMNOpqrsTUVwxyz012345678"
    fake_jwt = (
        "eyJhbGciOiJIUzI1NiJ9"
        + "."
        + "eyJzdWIiOiIxMjM0NTY3OCJ9"
        + "."
        + "SyntheticHS256SignaturePayload1234567890ABC"
    )
    fake_pem = (
        "-----BEGIN "
        + "PRIVATE"
        + " KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBK...\n"
    )
    fake_basic = "https://botuser:SuperSecretRelayPass99@proxy.example.org/v1"
    fake_webhook = (
        "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key="
        + "a1b2c3d4-e5f6-7890-abcd"
    )

    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/secret_leak.py": (
                f'API_KEY = "{fake_sk}"\n'
                f'GH_TOKEN = "{fake_gh}"\n'
                f'GOOGLE_KEY = "{fake_aiza}"\n'
                f'AWS_KEY = "{fake_aws}"\n'
                f'SLACK_KEY = "{fake_slack}"\n'
                f'TG_TOKEN = "{fake_tg}"\n'
                f'JWT = "{fake_jwt}"\n'
                f'WEBHOOK = "{fake_webhook}"\n'
                f'RELAY = "https://private-relay.internal.example/v1"\n'
                f'PROXY = "{fake_basic}"\n'
                f'HARVESTED = "HarvestedCustomSecretValue_998877"\n'
                f'KEY_PEM = """{fake_pem}"""\n'
            ).encode("utf-8"),
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g4 = _gate_by_id(report, "gate_secrets_and_relays")
    assert g4.passed is False
    assert g4.hits >= 12
    assert any("sk-****...****" in sample for sample in g4.samples)

    report_json = json.dumps(report.to_dict())
    for raw_secret in (
        fake_sk,
        "SyntheticSecretToken",
        fake_gh,
        "SyntheticGitHubToken",
        fake_aiza,
        fake_aws,
        fake_slack,
        fake_tg,
        fake_jwt,
        fake_webhook,
        "SuperSecretRelayPass99",
        "HarvestedCustomSecretValue_998877",
        "private-relay.internal.example",
    ):
        assert raw_secret not in report_json


# ---------------------------------------------------------------------------
# Gate 5 negative tests: raw SQLite freelist residue, FK violation, FTS5, corrupt DB
# ---------------------------------------------------------------------------


def test_gate5_catches_unvacuumed_sqlite_freelist_residue(tmp_path: Path) -> None:
    secret_deleted = "HarvestedCustomSecretValue_998877"
    db_path = tmp_path / "freelist_leak.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("CREATE TABLE diary (id INTEGER PRIMARY KEY, body TEXT)")
        conn.execute("INSERT INTO diary VALUES (1, ?)", (f"deleted note: {secret_deleted}",))
        conn.commit()
        conn.execute("DELETE FROM diary WHERE id = 1")
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM diary").fetchone()[0] == 0
    finally:
        conn.close()

    raw_bytes = db_path.read_bytes()
    assert secret_deleted.encode("utf-8") in raw_bytes

    zip_path = _build_synthetic_zip(
        tmp_path,
        zip_name="freelist_leak.zip",
        extra_files={
            "directories/plugin_data/astrbot_plugin_greeter/diary.db": raw_bytes,
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w1")

    assert report.passed is False
    g5 = _gate_by_id(report, "gate_sqlite_integrity_and_fts")
    assert g5.passed is False
    assert g5.hits >= 1
    assert any("raw_sqlite_residue" in s for s in g5.samples)
    assert secret_deleted not in json.dumps(report.to_dict())

    # Positive control: PRAGMA secure_delete = ON + VACUUM removes residue and passes 7/7!
    conn2 = sqlite3.connect(db_path)
    try:
        conn2.execute("PRAGMA secure_delete = ON")
        conn2.execute("VACUUM")
    finally:
        conn2.close()

    clean_bytes = db_path.read_bytes()
    assert secret_deleted.encode("utf-8") not in clean_bytes

    clean_zip = _build_synthetic_zip(
        tmp_path,
        zip_name="freelist_clean.zip",
        extra_files={
            "directories/plugin_data/astrbot_plugin_greeter/diary.db": clean_bytes,
        },
    )
    clean_report = ZeroLeakAuditor().audit(clean_zip, _default_context(), workdir=tmp_path / "w2")
    assert clean_report.passed is True
    assert clean_report.total_hits == 0


def test_gate5_catches_fk_violation_and_fts5_shadow_residue(tmp_path: Path) -> None:
    db_path = tmp_path / "fk_fts_bad.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id))"
        )
        conn.execute("INSERT INTO child VALUES (1, 9999)")
        conn.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(content)")
        conn.execute("INSERT INTO docs_fts(content) VALUES ('memo by tg_owner_998877')")
        conn.commit()
    finally:
        conn.close()

    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/plugin_data/astrbot_plugin_greeter/broken.db": db_path.read_bytes(),
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g5 = _gate_by_id(report, "gate_sqlite_integrity_and_fts")
    assert g5.passed is False
    assert any("foreign_key_check" in s for s in g5.samples)
    assert any("fts" in s.lower() for s in g5.samples)


def test_gate5_catches_corrupted_sqlite_file(tmp_path: Path) -> None:
    corrupt_sqlite = SQLITE_MAGIC + b"\xff" * 4096
    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/plugin_data/astrbot_plugin_greeter/corrupt.db": corrupt_sqlite,
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g5 = _gate_by_id(report, "gate_sqlite_integrity_and_fts")
    assert g5.passed is False
    assert g5.hits >= 1


# ---------------------------------------------------------------------------
# Gate 6 negative tests: OS home paths & custom denylist
# ---------------------------------------------------------------------------


def test_gate6_catches_os_home_path_and_custom_denylist(tmp_path: Path) -> None:
    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/config/paths.json": json.dumps(
                {
                    "win_path": "C:\\Users\\alice\\Documents\\notes.txt",
                    "linux_path": "/home/bob/.local/share/bot",
                    "macos_path": "/Users/charlie/Library/Application Support",
                    "custom_note": "Remember ForbiddenCodeWordXYZ forever",
                }
            ).encode("utf-8"),
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g6 = _gate_by_id(report, "gate_os_paths_and_denylist")
    assert g6.passed is False
    assert g6.hits >= 4
    report_json = json.dumps(report.to_dict())
    assert "ForbiddenCodeWordXYZ" not in report_json
    assert "C:\\Users\\alice" not in report_json
    assert "/Users/charlie" not in report_json


# ---------------------------------------------------------------------------
# Gate 7 negative tests: webchat_threads, sensitive tables, null payload
# ---------------------------------------------------------------------------


def test_gate7_catches_webchat_threads_and_sensitive_tables_leak(tmp_path: Path) -> None:
    bad_main = _default_main_db_payload()
    bad_main["tables"]["webchat_threads"] = [
        {"id": "wt-001", "title": "Private WebChat Thread", "user": "alice"}
    ]
    bad_main["tables"]["api_keys"] = [{"id": "ak-1", "name": "openapi"}]
    bad_main["tables"]["attachments"] = [{"id": "att-1", "path": "photo.png"}]
    bad_main["tables"]["chatui_projects"] = [{"id": "proj-1", "title": "Secret Workspace"}]
    bad_main["tables"]["interactive_views"] = [{"id": "iv-1", "state": "{}"}]

    zip_path = _build_synthetic_zip(tmp_path, main_db_override=bad_main)
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g7 = _gate_by_id(report, "gate_main_db_invariants")
    assert g7.passed is False
    assert g7.hits >= 5
    for tbl in (
        "webchat_threads",
        "api_keys",
        "attachments",
        "chatui_projects",
        "interactive_views",
    ):
        assert any(tbl in s for s in g7.samples)


def test_gate7_catches_null_event_payload_and_broken_chain(tmp_path: Path) -> None:
    bad_main = _default_main_db_payload()
    bad_main["tables"]["conversation_events"].append(
        {
            "event_id": "ev-003",
            "cid": "conv-group-001",
            "seq": 3,
            "parent_event_id": "ev-missing",
            "type": "context.rebased",
            "payload": None,
        }
    )
    bad_main["tables"]["conversations_v3"][0]["head_seq"] = 1
    zip_path = _build_synthetic_zip(tmp_path, main_db_override=bad_main)
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g7 = _gate_by_id(report, "gate_main_db_invariants")
    assert g7.passed is False
    assert g7.hits >= 3
    assert any("null payload" in s for s in g7.samples)
    assert any("dangling parent_event_id" in s for s in g7.samples)


def test_gate7_catches_webchat_and_friend_message_in_main_db(tmp_path: Path) -> None:
    bad_main = _default_main_db_payload()
    bad_main["tables"]["conversations_v3"].append(
        {
            "cid": "conv-priv-1",
            "user_id": "telegram:FriendMessage:999000111",
            "head_seq": 0,
        }
    )
    bad_main["tables"]["platform_message_history"].append(
        {
            "id": 2,
            "platform_id": "webchat",
            "user_id": "webchat!bob!cid-99",
            "sender_id": "bob",
            "content": {"text": "private webchat"},
        }
    )
    zip_path = _build_synthetic_zip(tmp_path, main_db_override=bad_main)
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")

    assert report.passed is False
    g7 = _gate_by_id(report, "gate_main_db_invariants")
    assert g7.passed is False
    assert g7.hits >= 2


# ---------------------------------------------------------------------------
# RESTORE-GUIDE.md generator tests (zh/en, single/split, plain/encrypted)
# ---------------------------------------------------------------------------


def _sample_discovery() -> DiscoverySummary:
    return DiscoverySummary(
        adapter_id="astrbot",
        source_dir="/data/astrbot",
        detected_version="4.30.5",
        owner_count=2,
        plugins=[
            DiscoveredPlugin(
                plugin_id="astrbot_plugin_memory_companion",
                display_name="Memory Companion",
                has_code=True,
                has_config=True,
                has_data=True,
                matched_rule="memory_companion.json",
                recommended_policy="rule",
                effective_policy="rule",
            ),
            DiscoveredPlugin(
                plugin_id="astrbot_plugin_custom_notes",
                display_name="Custom Notes",
                has_code=True,
                has_config=True,
                has_data=True,
                recommended_policy="holdback",
                effective_policy="generic_scrub",
            ),
            DiscoveredPlugin(
                plugin_id="astrbot_plugin_unknown_thirdparty",
                display_name="Unknown Third-Party",
                has_code=True,
                has_config=True,
                has_data=True,
                recommended_policy="holdback",
                effective_policy="holdback",
            ),
            DiscoveredPlugin(
                plugin_id="astrbot_plugin_private_excluded",
                display_name="Private Excluded",
                has_code=True,
                has_config=True,
                has_data=True,
                recommended_policy="exclude",
                effective_policy="exclude",
            ),
        ],
        groups=[
            DiscoveredGroup(
                platform_id="aiocqhttp",
                group_id="100200300",
                display_name="Open Source Community",
                message_count=420,
                whitelisted=True,
            ),
            DiscoveredGroup(
                platform_id="telegram",
                group_id="-100999888777",
                display_name="Private Secret Family Group",
                message_count=85,
                whitelisted=False,
            ),
        ],
    )


def _sample_redactions() -> List[RedactionEntry]:
    return [
        RedactionEntry(
            file_path="directories/config/cmd_config.json",
            key_path="provider[0].api_key",
            reason="LLM provider API key (schema secret=true)",
            value_type="string",
        ),
        RedactionEntry(
            file_path="directories/config/cmd_config.json",
            key_path="dashboard.password",
            reason="Dashboard administrator password",
            value_type="string",
        ),
        RedactionEntry(
            file_path="directories/config/astrbot_plugin_memory_companion_config.json",
            key_path="embedding_api_key",
            reason="Embedding provider credential",
            value_type="string",
        ),
    ]


def test_restore_guide_zh_single_unencrypted(tmp_path: Path) -> None:
    build_res = BuildResult(
        adapter_id="astrbot",
        artifacts=[tmp_path / "continuity-backup.zip"],
        primary_archive=tmp_path / "continuity-backup.zip",
        is_split=False,
        encrypted=False,
        checksums_path=tmp_path / "SHA256SUMS.txt",
        audit_report_path=tmp_path / "audit-report.json",
        restore_guide_path=tmp_path / "RESTORE-GUIDE.md",
        redaction_manifest=_sample_redactions(),
        stats={"archive_sha256": "a" * 64},
    )

    guide = generate_restore_guide(
        discovery=_sample_discovery(),
        build_result=build_res,
        language="zh",
        bot_name="CompanionBot",
        generated_at_utc="2026-12-23T12:00:00Z",
    )

    assert "CompanionBot" in guide
    assert "4.30.5" in guide
    assert "soulter/astrbot:v4.30.5" in guide
    assert "4.30.x" in guide
    assert "4.31+" in guide

    assert "Get-FileHash" in guide
    assert "sha256sum -c SHA256SUMS.txt" in guide
    assert "copy /b" not in guide
    assert "decrypt_archive.py" not in guide
    assert "astrbot-deadman decrypt" not in guide

    assert "provider[0].api_key" in guide
    assert "embedding_api_key" in guide
    assert "`rule`" in guide
    assert "`generic_scrub`" in guide
    assert "`holdback`" in guide
    assert "`exclude`" in guide
    assert "plugin_data/" in guide

    assert "100200300" in guide
    assert "Open Source Community" in guide
    assert "-100999888777" not in guide
    assert "Private Secret Family Group" not in guide

    for step in ("1.", "2.", "3.", "4.", "5."):
        assert f"- [ ] **{step}" in guide


def test_restore_guide_en_split_encrypted_and_zero_secrets(tmp_path: Path) -> None:
    fake_secret = "sk" + "-live-" + "ShouldNeverAppearInGuide1234567890"
    redactions_with_accidental_token = _sample_redactions() + [
        RedactionEntry(
            file_path="directories/config/custom.json",
            key_path="relay_token",
            reason=f"Matched secret pattern {fake_secret}",
            value_type="string",
        )
    ]

    parts = [
        tmp_path / "continuity-backup.zip.part001.enc",
        tmp_path / "continuity-backup.zip.part002.enc",
    ]
    build_res = BuildResult(
        adapter_id="astrbot",
        artifacts=parts,
        primary_archive=tmp_path / "continuity-backup.zip",
        is_split=True,
        encrypted=True,
        checksums_path=tmp_path / "SHA256SUMS.txt",
        audit_report_path=tmp_path / "audit-report.json",
        restore_guide_path=tmp_path / "RESTORE-GUIDE.md",
        redaction_manifest=redactions_with_accidental_token,
    )

    guide = generate_restore_guide(
        discovery=_sample_discovery(),
        build_result=build_res,
        language="en",
        bot_name="CompanionBot",
        generated_at_utc="2026-12-23T12:00:00Z",
    )

    assert "soulter/astrbot:v4.30.5" in guide
    assert "4.30.x" in guide
    assert "4.31+" in guide

    assert "Get-FileHash" in guide
    assert "sha256sum -c SHA256SUMS.txt" in guide
    expected_copy = (
        'copy /b "continuity-backup.zip.part001"+"continuity-backup.zip.part002" '
        '"continuity-backup.zip"'
    )
    expected_cat = (
        'cat "continuity-backup.zip.part001" "continuity-backup.zip.part002" > '
        '"continuity-backup.zip"'
    )
    assert expected_copy in guide
    assert expected_cat in guide

    assert "python decrypt_archive.py continuity-backup.zip.part001.enc" in guide
    assert "astrbot-deadman decrypt continuity-backup.zip.part001.enc" in guide
    assert "trusted handover channel" in guide

    assert fake_secret not in guide
    assert "ShouldNeverAppearInGuide" not in guide
    assert "sk-****...****" in guide

    assert "-100999888777" not in guide
    assert "Private Secret Family Group" not in guide


def test_restore_guide_zh_split_unencrypted_and_single_encrypted_variants() -> None:
    zh_split = generate_restore_guide(
        discovery=_sample_discovery(),
        redactions=_sample_redactions(),
        language="zh",
        artifacts=["bot-archive.zip.part001", "bot-archive.zip.part002"],
        is_split=True,
        encrypted=False,
    )
    expected_zh_copy = (
        'copy /b "bot-archive.zip.part001"+"bot-archive.zip.part002" "bot-archive.zip"'
    )
    assert expected_zh_copy in zh_split
    assert 'cat "bot-archive.zip.part001" "bot-archive.zip.part002" > "bot-archive.zip"' in zh_split
    assert "decrypt_archive.py" not in zh_split

    en_single_enc = generate_restore_guide(
        discovery=None,
        redactions=[],
        language="en",
        astrbot_version="unknown",
        artifacts=["bot-archive.zip.enc"],
        is_split=False,
        encrypted=True,
    )
    assert "soulter/astrbot:latest" in en_single_enc
    assert "python decrypt_archive.py bot-archive.zip.enc" in en_single_enc
    assert "astrbot-deadman decrypt bot-archive.zip.enc" in en_single_enc
    assert "copy /b" not in en_single_enc


def test_mask_sensitive_never_exposes_token_body() -> None:
    token = "sk" + "-ant-api03-" + "VerySecretBodyText1234567890"
    masked = mask_sensitive(token)
    assert masked == "sk-****...****"
    assert "VerySecretBodyText" not in masked
    assert mask_sensitive("short") == "****"


def test_restore_guide_rejects_unsupported_language() -> None:
    with pytest.raises(ValueError):
        generate_restore_guide(language="fr")


# ---------------------------------------------------------------------------
# Phase 4 Regression Tests (P0-1, P0-3, P0-5, P0-6, P1-3, P1-4, P2-2, P2-3)
# ---------------------------------------------------------------------------


def test_p0_1_private_umo_regex_redos_200kb_fast_and_accurate() -> None:
    """Bounded non-backtracking private UMO regex finishes in milliseconds on 200 KB inputs."""
    pathological_inputs = [
        "a" * 200_000,
        ("platform_" + "x" * 20 + ":") * 7_000,
        ("QWxhZGRpbjpvcGVuIHNlc2FtZQ==" * 8_000)[:200_000],
        "webchat!" + ("a" * 200_000),
    ]
    for payload in pathological_inputs:
        t0 = time.perf_counter()
        for _rid, pat in STRICT_PRIVATE_UMO_PATTERNS:
            assert pat.search(payload) is None
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"ReDoS regression: took {elapsed_ms:.2f}ms"

    # Accuracy check: still catches FriendMessage, OtherMessage, and webchat! UMOs.
    assert _PRIVATE_UMO_INLINE_RE.search('umo="qq_main:FriendMessage:user_123"') is not None
    assert _PRIVATE_UMO_INLINE_RE.search('umo="lark_main:OtherMessage:ou_999"') is not None
    assert STRICT_PRIVATE_UMO_PATTERNS[1][1].search("webchat!u1!cid-abc-123") is not None


def test_p0_3_gate1_accepts_official_sha256_prefix_and_rejects_invalid_prefix(
    tmp_path: Path,
) -> None:
    """Gate 1 accepts AstrBot's official ``sha256:<64-hex>`` checksum format."""
    members = {
        "databases/main_db.json": json.dumps(_default_main_db_payload()).encode("utf-8"),
        "config/cmd_config.json": b'{"admins_id": ["astrbot"]}',
    }
    prefixed_checksums = {
        name: f"sha256:{_sha256_bytes(data)}" for name, data in sorted(members.items())
    }
    manifest = {
        "version": "1.1",
        "astrbot_version": "4.30.5",
        "tables": {"main_db": sorted(_default_main_db_payload()["tables"].keys())},
        "checksums": prefixed_checksums,
    }
    good_zip = tmp_path / "official_prefixed.zip"
    with zipfile.ZipFile(good_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(members.items()):
            zf.writestr(name, data)
        zf.writestr("manifest.json", json.dumps(manifest).encode("utf-8"))

    rep = ZeroLeakAuditor().audit(good_zip, _default_context(), workdir=tmp_path / "w1")
    assert rep.passed is True
    assert _gate_by_id(rep, "gate_manifest_checksums").passed is True

    # Unsupported algorithm prefix (md5:) MUST fail Gate 1.
    bad_manifest = dict(manifest)
    bad_manifest["checksums"] = {
        name: f"md5:{_sha256_bytes(data)}" for name, data in sorted(members.items())
    }
    bad_zip = tmp_path / "bad_algo.zip"
    with zipfile.ZipFile(bad_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(members.items()):
            zf.writestr(name, data)
        zf.writestr("manifest.json", json.dumps(bad_manifest).encode("utf-8"))

    bad_rep = ZeroLeakAuditor().audit(bad_zip, _default_context(), workdir=tmp_path / "w2")
    assert bad_rep.passed is False
    assert _gate_by_id(bad_rep, "gate_manifest_checksums").passed is False


def test_p0_5_audit_context_ignores_pure_digit_harvested_secrets(tmp_path: Path) -> None:
    """Pure-digit numeric values never trigger false Gate 4 self-collisions."""
    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/config/bot_meta.json": json.dumps(
                {"numeric_id": "1020304050", "note": "safe"}
            ).encode("utf-8"),
        },
    )
    ctx = _default_context()
    ctx = AuditContext(
        owner_ids=ctx.owner_ids,
        harvested_secrets={"1020304050", "RealNonNumericSecret_9988"},
        os_usernames={"realoperator99"},
    )
    assert "1020304050" not in ctx.harvested_secrets
    assert "RealNonNumericSecret_9988" in ctx.harvested_secrets

    rep = ZeroLeakAuditor().audit(zip_path, ctx, workdir=tmp_path / "w")
    assert rep.passed is True


def test_p0_6_gate6_allows_doc_placeholder_users_but_catches_real_os_usernames(
    tmp_path: Path,
) -> None:
    """Third-party plugin README examples do not false-positive Gate 6; real OS users fail."""
    win_prefix = "C:\\" + "Users\\"
    linux_prefix = "/home" + "/"
    mac_prefix = "/Users" + "/"
    readme_text = (
        "# Community Plugin\n"
        "Example paths:\n"
        f"- Windows: {win_prefix}YourName\\astrbot and {win_prefix}Administrator\\data\n"
        f"- Linux: {linux_prefix}ubuntu/astrbot and {linux_prefix}user/.config "
        f"and {linux_prefix}runner/work\n"
        f"- macOS: {mac_prefix}alice/Documents and {mac_prefix}bob/Library\n"
    ).encode("utf-8")

    zip_clean = _build_synthetic_zip(
        tmp_path,
        zip_name="doc_placeholders.zip",
        extra_files={"directories/plugins/astrbot_plugin_greeter/README.md": readme_text},
    )
    real_ctx = AuditContext(
        owner_ids={"tg_owner_998877"},
        os_usernames={"realhostperson99"},
    )
    rep_clean = ZeroLeakAuditor().audit(zip_clean, real_ctx, workdir=tmp_path / "w1")
    assert rep_clean.passed is True
    assert _gate_by_id(rep_clean, "gate_os_paths_and_denylist").hits == 0

    # Real host OS username (even if it happens to collide with a common name like 'ubuntu'
    # when explicitly listed in os_usernames) MUST be caught strictly!
    zip_real_leak = _build_synthetic_zip(
        tmp_path,
        zip_name="real_os_leak.zip",
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/README.md": (
                f"Path: {win_prefix}realhostperson99\\secret\n"
            ).encode("utf-8"),
        },
    )
    rep_leak = ZeroLeakAuditor().audit(zip_real_leak, real_ctx, workdir=tmp_path / "w2")
    assert rep_leak.passed is False
    assert _gate_by_id(rep_leak, "gate_os_paths_and_denylist").hits >= 1

    ubuntu_host_ctx = AuditContext(owner_ids={"tg_owner_998877"}, os_usernames={"ubuntu"})
    rep_ubuntu = ZeroLeakAuditor().audit(zip_clean, ubuntu_host_ctx, workdir=tmp_path / "w3")
    assert rep_ubuntu.passed is False
    assert _gate_by_id(rep_ubuntu, "gate_os_paths_and_denylist").hits >= 1


def test_p0_6_gates_3_and_7_allow_regular_group_members_and_block_private_only_ids(
    tmp_path: Path,
) -> None:
    """Regular group members in whitelisted groups pass; webchat_cids & private_only_sids fail."""
    main_ok = _default_main_db_payload()
    main_ok["tables"]["platform_message_history"].append(
        {
            "id": 2,
            "platform_id": "aiocqhttp",
            "user_id": "100200300",
            "sender_id": "regular_group_member_42",
            "content": {"text": "Hi from a whitelisted group member"},
        }
    )
    ctx = AuditContext(
        owner_ids={"8877665544"},
        private_umos={"aiocqhttp:FriendMessage:8877665544"},
        webchat_cids={"wc-cid-strict-001"},
        private_only_session_ids={"dm_only_stranger_99"},
        whitelisted_group_ids={"100200300"},
    )
    zip_ok = _build_synthetic_zip(tmp_path, zip_name="grp_ok.zip", main_db_override=main_ok)
    rep_ok = ZeroLeakAuditor().audit(zip_ok, ctx, workdir=tmp_path / "w1")
    assert rep_ok.passed is True

    # Leaking a webchat_cid or private_only_session_id MUST fail both Gate 3 and Gate 7.
    main_bad = _default_main_db_payload()
    main_bad["tables"]["platform_message_history"].append(
        {
            "id": 3,
            "platform_id": "aiocqhttp",
            "user_id": "100200300",
            "sender_id": "dm_only_stranger_99",
            "content": {"text": "leaked wc-cid-strict-001"},
        }
    )
    zip_bad = _build_synthetic_zip(tmp_path, zip_name="grp_bad.zip", main_db_override=main_bad)
    rep_bad = ZeroLeakAuditor().audit(zip_bad, ctx, workdir=tmp_path / "w2")
    assert rep_bad.passed is False
    assert _gate_by_id(rep_bad, "gate_owner_and_private_identity").hits >= 2
    assert _gate_by_id(rep_bad, "gate_main_db_invariants").hits >= 1


def test_p1_3_sqlite_non_utf8_text_column_does_not_crash_gate5(tmp_path: Path) -> None:
    """SQLite TEXT-affinity columns holding invalid UTF-8 bytes never crash Gate 5."""
    db_path = tmp_path / "load_statistics.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE stats (id INTEGER PRIMARY KEY, resource_url_hash TEXT, note TEXT)"
        )
        # CAST(X'...' AS TEXT) stores SQLITE_TEXT storage class with invalid UTF-8 bytes.
        conn.execute(
            "INSERT INTO stats VALUES (1, CAST(X'80FFFEFD' AS TEXT), 'clean metric row')"
        )
        conn.commit()
    finally:
        conn.close()

    # Confirm default sqlite3 decoding WOULD fail without text_factory!
    verify_conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.OperationalError):
            verify_conn.execute("SELECT resource_url_hash FROM stats").fetchall()
    finally:
        verify_conn.close()

    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/plugin_data/astrbot_plugin_greeter/load_statistics.db": (
                db_path.read_bytes()
            ),
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")
    assert report.passed is True
    assert _gate_by_id(report, "gate_sqlite_integrity_and_fts").hits == 0


def test_p1_4_batched_sqlite_scan_pinpoints_int_owner_and_deep_text_leaks(
    tmp_path: Path,
) -> None:
    """Batched SQLite scanning catches numeric INTEGER owner IDs and deep-row text leaks."""
    db_path = tmp_path / "batched_leak.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE logs (id INTEGER PRIMARY KEY, uid INTEGER, ratio REAL, body TEXT)"
        )
        rows = [
            (i, 1000 + i, 0.5, f"Normal clean community message #{i}")
            for i in range(1, 1600)
        ]
        # Inject an INTEGER owner_id matching _default_context().owner_ids ("8877665544")
        rows[500] = (501, 8877665544, 0.5, "Clean text but numeric owner int")
        # Inject a harvested secret deep inside a later 64 KiB batch
        rows[1450] = (1451, 9999, 0.5, "Leak: HarvestedCustomSecretValue_998877")
        conn.executemany("INSERT INTO logs VALUES (?, ?, ?, ?)", rows)
        conn.commit()
    finally:
        conn.close()

    zip_path = _build_synthetic_zip(
        tmp_path,
        extra_files={
            "directories/plugin_data/astrbot_plugin_greeter/logs.db": db_path.read_bytes(),
        },
    )
    report = ZeroLeakAuditor().audit(zip_path, _default_context(), workdir=tmp_path / "w")
    assert report.passed is False
    g3 = _gate_by_id(report, "gate_owner_and_private_identity")
    g4 = _gate_by_id(report, "gate_secrets_and_relays")
    assert g3.passed is False and any("logs.uid" in s for s in g3.samples)
    assert g4.passed is False and any("logs.body" in s for s in g4.samples)


def test_p2_2_gate7_resolves_conversation_ref_directly_without_synthetic_cid(
    tmp_path: Path,
) -> None:
    """Gate 7 resolves AstrBot 4.30.5 ``conversation_ref -> conversations_v3.id`` natively."""
    native_main = {
        "webchat_threads": [],
        "api_keys": [],
        "attachments": [],
        "chatui_projects": [],
        "interactive_views": [],
        "interactive_view_actions": [],
        "session_project_relations": [],
        "conversations_v3": [
            {
                "id": 7,
                "conversation_id": "conv-native-uuid-7",
                "umo": "aiocqhttp:GroupMessage:100200300",
                "head_seq": 2,
                "leaf_event_id": "ev-native-2",
                "replay_from_event_id": "ev-native-1",
            }
        ],
        "conversation_events": [
            {
                "conversation_ref": 7,
                "seq": 1,
                "event_id": "ev-native-1",
                "type": "context.rebased",
                "payload": {"messages": []},
                "replay_from_event_id": "ev-native-1",
            },
            {
                "conversation_ref": 7,
                "seq": 2,
                "event_id": "ev-native-2",
                "type": "message.appended",
                "payload": {"role": "user", "content": "Native schema ok"},
                "replay_from_event_id": "ev-native-1",
            },
        ],
    }
    zip_ok = _build_synthetic_zip(
        tmp_path, zip_name="native_ref_ok.zip", main_db_override=native_main
    )
    rep_ok = ZeroLeakAuditor().audit(zip_ok, _default_context(), workdir=tmp_path / "w1")
    assert rep_ok.passed is True
    assert _gate_by_id(rep_ok, "gate_main_db_invariants").hits == 0

    # Dangling conversation_ref MUST fail Gate 7.
    native_bad = json.loads(json.dumps(native_main))
    native_bad["conversation_events"][1]["conversation_ref"] = 999
    zip_bad = _build_synthetic_zip(
        tmp_path, zip_name="native_ref_bad.zip", main_db_override=native_bad
    )
    rep_bad = ZeroLeakAuditor().audit(zip_bad, _default_context(), workdir=tmp_path / "w2")
    assert rep_bad.passed is False
    g7 = _gate_by_id(rep_bad, "gate_main_db_invariants")
    assert any("conversation_ref" in s for s in g7.samples)


def test_p2_3_restore_guide_manual_fallback_uses_actual_archive_paths() -> None:
    """Manual fallback in both zh and en guides references actual archive paths only."""
    for lang in ("zh", "en"):
        guide = generate_restore_guide(
            discovery=_sample_discovery(),
            redactions=_sample_redactions(),
            language=lang,
        )
        assert "databases/main_db.json" in guide
        assert "databases/kb_metadata.json" in guide
        assert "databases/kb_<id>/" in guide
        assert "config/cmd_config.json" in guide
        assert "directories/" in guide
        assert "directories/persona/" not in guide
        assert "directories/knowledge_base/" not in guide


def test_r2_basic_auth_placeholder_pairs_allowed_while_real_creds_caught(
    tmp_path: Path,
) -> None:
    """Standard UI/doc basic-auth placeholders pass Gate 4; real credentials still fail."""
    placeholder_js = (
        'const EXAMPLES = [\n'
        '  "http://user:pass@127.0.0.1:7890",\n'
        '  "https://username:password@proxy.example.com:8080",\n'
        '  "http://foo:bar@proxy.local:8080",\n'
        '  "http://your_user:your_pass@proxy.local:8080",\n'
        '  "http://demo:demo@proxy.local:8080",\n'
        '  "http://user:password@proxy.local:8080",\n'
        '  "http://proxy_user:proxy_pass@127.0.0.1:8080",\n'
        '  "https://bot:<REDACTED>@proxy.example.com/v1",\n'
        '];\n'
    ).encode("utf-8")
    zip_ok = _build_synthetic_zip(
        tmp_path,
        zip_name="basic_auth_placeholders.zip",
        extra_files={"directories/plugins/astrbot_plugin_greeter/ui.js": placeholder_js},
    )
    rep_ok = ZeroLeakAuditor().audit(zip_ok, _default_context(), workdir=tmp_path / "w1")
    assert rep_ok.passed is True
    assert _gate_by_id(rep_ok, "gate_secrets_and_relays").hits == 0

    zip_bad = _build_synthetic_zip(
        tmp_path,
        zip_name="basic_auth_real.zip",
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/ui.js": (
                b'const LIVE = "https://prod_svc:password@internal.corp:5432/db";\n'
            ),
        },
    )
    rep_bad = ZeroLeakAuditor().audit(zip_bad, _default_context(), workdir=tmp_path / "w2")
    assert rep_bad.passed is False
    assert _gate_by_id(rep_bad, "gate_secrets_and_relays").hits >= 1


def test_r2_pem_ui_placeholder_allowed_in_plugins_while_real_pem_body_caught(
    tmp_path: Path,
) -> None:
    """Bare PEM header UI placeholders in plugins pass Gate 4; real PEM bodies always fail."""
    pem_hdr = "-----BEGIN " + "PRIVATE" + " KEY-----"
    rsa_hdr = "-----BEGIN RSA " + "PRIVATE" + " KEY-----"
    ui_placeholder_js = (
        f'const PLACEHOLDER = "{pem_hdr}\\n...";\n'
        f'const LABEL = "{rsa_hdr}";\n'
    ).encode("utf-8")
    schema_json = json.dumps(
        {"signing_key": {"type": "string", "secret": True, "hint": pem_hdr}}
    ).encode("utf-8")

    zip_ok = _build_synthetic_zip(
        tmp_path,
        zip_name="pem_ui_placeholder.zip",
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/pages/settings.js": ui_placeholder_js,
            "directories/plugins/astrbot_plugin_greeter/_conf_schema.json": schema_json,
        },
    )
    rep_ok = ZeroLeakAuditor().audit(zip_ok, _default_context(), workdir=tmp_path / "w1")
    assert rep_ok.passed is True
    assert _gate_by_id(rep_ok, "gate_secrets_and_relays").hits == 0

    # Real PEM key body inside plugin JS MUST fail Gate 4!
    real_pem_js = (
        f'const LEAKED = `{pem_hdr}\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBK\n`;\n'
    ).encode("utf-8")
    zip_leak_js = _build_synthetic_zip(
        tmp_path,
        zip_name="pem_real_in_js.zip",
        extra_files={"directories/plugins/astrbot_plugin_greeter/leak.js": real_pem_js},
    )
    rep_leak_js = ZeroLeakAuditor().audit(zip_leak_js, _default_context(), workdir=tmp_path / "w2")
    assert rep_leak_js.passed is False
    assert _gate_by_id(rep_leak_js, "gate_secrets_and_relays").hits >= 1

    # Outside directories/plugins/ (e.g. directories/config/), even bare PEM header fails!
    zip_cfg_pem = _build_synthetic_zip(
        tmp_path,
        zip_name="pem_bare_in_cfg.zip",
        extra_files={"directories/config/note.txt": f"{pem_hdr}\n".encode("utf-8")},
    )
    rep_cfg_pem = ZeroLeakAuditor().audit(zip_cfg_pem, _default_context(), workdir=tmp_path / "w3")
    assert rep_cfg_pem.passed is False
    assert _gate_by_id(rep_cfg_pem, "gate_secrets_and_relays").hits >= 1


def test_r3_plugin_code_synthetic_umo_examples_allowed_and_real_private_umos_caught(
    tmp_path: Path,
) -> None:
    """Synthetic UMO docs/examples in plugin code pass; real UMOs and data-dir UMOs fail."""
    zip_ok = _build_synthetic_zip(
        tmp_path,
        zip_name="plugin_synthetic_umo.zip",
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/constants.py": (
                b'EXAMPLE_UMO = "qq:FriendMessage:u1"\n'
                b'MOCK_DASH = "dashboard:FriendMessage:demo_user"\n'
            ),
            "directories/plugins/astrbot_plugin_greeter/check.cjs": (
                b'const sample = "telegram:FriendMessage:example_id";\n'
            ),
        },
    )
    rep_ok = ZeroLeakAuditor().audit(zip_ok, _default_context(), workdir=tmp_path / "w1")
    assert rep_ok.passed is True
    assert _gate_by_id(rep_ok, "gate_owner_and_private_identity").hits == 0

    # Non-plugin config/data files STILL block ANY :FriendMessage: UMO strictly!
    zip_data_umo = _build_synthetic_zip(
        tmp_path,
        zip_name="config_generic_umo.zip",
        extra_files={
            "directories/config/leaked_cfg.json": (
                b'{"last_umo": "discord:FriendMessage:unknown_dm_555"}'
            ),
        },
    )
    rep_data = ZeroLeakAuditor().audit(zip_data_umo, _default_context(), workdir=tmp_path / "w2")
    assert rep_data.passed is False
    assert _gate_by_id(rep_data, "gate_owner_and_private_identity").hits >= 1


def test_r3_jwt_signature_min_length_ignores_short_dummy_and_catches_real_jwt(
    tmp_path: Path,
) -> None:
    """Short 17-char synthetic JWT fixtures do not trigger Gate 4; 32+ char JWTs fail."""
    short_dummy_jwt = (
        "eyJhbGciOiJFZERTQSJ9"
        + "."
        + "eyJleHAiOjQxMDI0NDQ4MDB9"
        + "."
        + "ShortDummySig1234"
    )
    zip_ok = _build_synthetic_zip(
        tmp_path,
        zip_name="short_dummy_jwt.zip",
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/check_weather.cjs": (
                f'const MOCK_JWT = "{short_dummy_jwt}";\n'.encode("utf-8")
            ),
        },
    )
    rep_ok = ZeroLeakAuditor().audit(zip_ok, _default_context(), workdir=tmp_path / "w1")
    assert rep_ok.passed is True
    assert _gate_by_id(rep_ok, "gate_secrets_and_relays").hits == 0

    real_len_jwt = (
        "eyJhbGciOiJIUzI1NiJ9"
        + "."
        + "eyJzdWIiOiJ1c2VyXzEyMyJ9"
        + "."
        + "RealLengthHS256SignatureBytes0123456789ABCD"
    )
    zip_bad = _build_synthetic_zip(
        tmp_path,
        zip_name="real_jwt.zip",
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/check_weather.cjs": (
                f'const LIVE_JWT = "{real_len_jwt}";\n'.encode("utf-8")
            ),
        },
    )
    rep_bad = ZeroLeakAuditor().audit(zip_bad, _default_context(), workdir=tmp_path / "w2")
    assert rep_bad.passed is False
    assert _gate_by_id(rep_bad, "gate_secrets_and_relays").hits >= 1


def test_r4_plugin_docs_synthetic_umo_allowed_while_real_private_umo_and_owner_caught(
    tmp_path: Path,
) -> None:
    """Plugin README/docs (.md/.rst/.txt/.csv) synthetic UMO examples pass; real leaks fail."""
    zip_ok = _build_synthetic_zip(
        tmp_path,
        zip_name="plugin_docs_synthetic_umo.zip",
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/README.md": (
                b"Example UMO format: `default:FriendMessage:123456`\n"
            ),
            "directories/plugins/astrbot_plugin_greeter/docs/guide.rst": (
                b"Use ``telegram-main:FriendMessage:123456789`` in examples.\n"
            ),
            "directories/plugins/astrbot_plugin_greeter/docs/table.csv": (
                b"platform,example\ntelegram,telegram-main:FriendMessage:123456789\n"
            ),
            "directories/plugins/astrbot_plugin_greeter/docs/notes.txt": (
                b"Format: ID:FriendMessage:example_user\n"
            ),
        },
    )
    rep_ok = ZeroLeakAuditor().audit(zip_ok, _default_context(), workdir=tmp_path / "w1")
    assert rep_ok.passed is True
    assert _gate_by_id(rep_ok, "gate_owner_and_private_identity").hits == 0

    # Real private_umo, owner_id, or private_session_id inside plugin README.md MUST still fail!
    zip_bad = _build_synthetic_zip(
        tmp_path,
        zip_name="plugin_docs_real_leak.zip",
        extra_files={
            "directories/plugins/astrbot_plugin_greeter/README.md": (
                b"Leaked real UMO: telegram:FriendMessage:tg_owner_998877\n"
                b"Leaked session: priv_session_alpha_99\n"
            ),
        },
    )
    rep_bad = ZeroLeakAuditor().audit(zip_bad, _default_context(), workdir=tmp_path / "w2")
    assert rep_bad.passed is False
    assert _gate_by_id(rep_bad, "gate_owner_and_private_identity").hits >= 2
