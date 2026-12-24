"""Wave 8B regression tests for adapter security, architecture invariants, and performance.

Covers every finding in Wave 8B Worker 2/6:
- Arch #651 P0-1: FolderAdapter BuildResult.artifacts contract & encrypted flag
- Arch #651 P0-3 + Sec #653 M-7: NTFS junction & allowed_root containment across adapters
- Arch #651 P1-7 & P2: Folder SQLite text_factory, journal_mode=DELETE, BOM, corrupt configs, pop
- Sec #653 H-4: UTF-16LE/BE BOM, alternating-NUL UTF-16, and NUL-padded binary scanning
- Sec #653 H-5: Gate 7 abconf_*.json admins_id == ['astrbot'] + UTF-8 BOM + fail-closed parse
- Sec #653 H-6: Cross-platform bare numeric ID collision & distinct bot instance matching
- Sec #653 M-6: SQLite UTF-16LE/BE freelist + OS path freelist + URL-decoded & Base64 secrets
- Sec #653 L-2: Discovery data_summary filename secret & custom_denylist redaction
- Perf #652 P1-2: Single-pass plugin_data discovery rule_selected_bytes parity
- Perf #652 P1-3: Large-string local-slice parity, version cache, & skipped private json.loads
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import zipfile
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import pytest

from astrbot_deadman.adapters.astrbot.adapter import (
    AstrBotAdapter,
    _compute_included_dir_bytes,
)
from astrbot_deadman.adapters.astrbot.auditor import (
    AuditContext,
    ZeroLeakAuditor,
)
from astrbot_deadman.adapters.astrbot.config_scrubber import (
    VALUE_SECRET_PATTERNS,
    CompiledTextScrubber,
    is_harvestable_secret,
    scrub_config_file,
    scrub_text_value,
)
from astrbot_deadman.adapters.astrbot.db_scrubber import (
    ScrubContext,
    sanitize_plugin_code_dir,
    scrub_main_db,
    scrub_plugin_data,
)
from astrbot_deadman.adapters.astrbot.discovery import (
    _compute_dir_size_safe,
    _compute_rule_plugin_data_size_safe,
    _open_sqlite_readonly,
    _sanitize_summary_rel_path,
    _scan_plugin_data_dir_safe,
    discover_astrbot_context,
)
from astrbot_deadman.adapters.astrbot.plugin_rules.loader import (
    PluginDataRule,
    PluginRule,
)
from astrbot_deadman.adapters.astrbot.umo import is_private_whitelisted
from astrbot_deadman.adapters.base import (
    SecurityPathError,
    detect_text_encoding,
    ensure_within_root,
    is_junction,
    is_symlink_or_junction,
    parse_checksums_file,
)
from astrbot_deadman.adapters.folder import FolderAdapter
from astrbot_deadman.core.config import (
    ArchiveConfig,
    AstrBotAdapterConfig,
    DeadmanConfig,
    ProfileConfig,
)
from astrbot_deadman.core.interfaces import SecretStore

# Synthetic tokens built via string concatenation so repo leak scanners stay at 0 hits.
_FAKE_SK = "sk" + "-proj-ZergTestSecretKey1234567890abcdef"
_FAKE_GHP = "gh" + "p_ZergTestToken1234567890abcdefghij"
_FAKE_AWS = "AK" + "IAIOSFODNN7EXAMPLE"
_FAKE_TG = "123456789" + ":" + "AAZergTestBotToken0123456789abcdefg"
_FAKE_SLACK = "xo" + "xb-123456789012-1234567890123-ZergTestSlackToken012345"
_FAKE_DISCORD = "M" + ("A" * 24) + "." + "AbCdEf" + "." + ("B" * 28)
_FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlplcmcifQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
_FAKE_CRED_URL = "https://" + "svc_user:ZergPass99" + "@vault.internal.invalid/api"
_FAKE_WIN_PATH = "C:" + "\\Users\\" + "alice_dev\\Desktop\\secret.txt"
_FAKE_DENY = "ZERG_SECRET_CODENAME_42"


class _MemSecrets(SecretStore):
    name = "memory"

    def __init__(self, initial: Optional[Dict[str, str]] = None) -> None:
        self._data: Dict[str, str] = dict(initial or {})

    def available(self) -> bool:
        return True

    def get(self, key: str) -> Optional[str]:
        return self._data.get(key)

    def set(self, key: str, value: str) -> None:
        self._data[key] = value

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def exists(self, key: str) -> bool:
        return bool(self._data.get(key))


def _try_windows_junction(link_path: Path, target_dir: Path) -> bool:
    if sys.platform != "win32":
        return False
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0 and link_path.exists()


def _make_clean_astrbot_zip(
    dst_zip: Path,
    extra_members: Optional[Dict[str, bytes]] = None,
    *,
    main_db: Optional[Dict[str, Any]] = None,
    cmd_cfg: Optional[Dict[str, Any]] = None,
) -> Path:
    """Build a minimal valid AstrBot v1.1 ZIP archive with exact manifest checksums."""
    members: Dict[str, bytes] = {
        "config/cmd_config.json": json.dumps(
            cmd_cfg if cmd_cfg is not None else {"admins_id": ["astrbot"]},
            indent=2,
        ).encode("utf-8"),
        "databases/main_db.json": json.dumps(
            main_db
            if main_db is not None
            else {
                "conversations_v3": [],
                "conversation_events": [],
                "platform_message_history": [],
                "platform_sessions": [],
                "api_keys": [],
                "attachments": [],
                "webchat_threads": [],
                "chatui_projects": [],
                "session_project_relations": [],
                "interactive_views": [],
                "interactive_view_actions": [],
                "dashboard_trusted_devices": [],
            },
            indent=2,
        ).encode("utf-8"),
    }
    if extra_members:
        members.update(extra_members)

    checksums = {
        k: f"sha256:{hashlib.sha256(v).hexdigest()}" for k, v in sorted(members.items())
    }
    manifest = {
        "version": "1.1",
        "astrbot_version": "4.30.0",
        "checksums": checksums,
    }
    with zipfile.ZipFile(dst_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for k, v in sorted(members.items()):
            zf.writestr(k, v)
        zf.writestr("manifest.json", json.dumps(manifest, indent=2).encode("utf-8"))
    return dst_zip


# ---------------------------------------------------------------------------
# 1. Arch #651 P0-1: FolderAdapter artifacts contract & encryption flag
# ---------------------------------------------------------------------------


def test_p0_1_folder_adapter_artifacts_contract_and_encryption(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "hello.txt").write_text("clean text content\n", encoding="utf-8")

    # Unencrypted build: artifacts contains ONLY the archive ZIP (no metadata files!).
    cfg_plain = DeadmanConfig()
    cfg_plain.archive.adapter = "folder"
    cfg_plain.archive.folder.source_dir = str(src)
    cfg_plain.archive.encryption_enabled = False
    cfg_plain.validate()

    adapter = FolderAdapter()
    res_plain = adapter.build(cfg_plain, tmp_path / "w_plain", tmp_path / "o_plain")
    assert res_plain.encrypted is False
    assert res_plain.artifacts == [res_plain.primary_archive]
    artifact_names = {p.name for p in res_plain.artifacts}
    assert "SHA256SUMS.txt" not in artifact_names
    assert "audit-report.json" not in artifact_names
    assert "RESTORE-GUIDE.md" not in artifact_names
    assert "decrypt_archive.py" not in artifact_names

    # Encrypted + split build: artifacts contains ONLY .enc.partNNN files, encrypted=True,
    # and decrypt_archive.py is still written and checksum-verified!
    (src / "big.bin").write_bytes(os.urandom(int(1.4 * 1024 * 1024)))
    store = _MemSecrets({"archive_passphrase": "Strong-Passphrase-For-Zerg-Test!"})
    cfg_enc = DeadmanConfig()
    cfg_enc.archive.adapter = "folder"
    cfg_enc.archive.folder.source_dir = str(src)
    cfg_enc.archive.encryption_enabled = True
    cfg_enc.archive.max_single_file_mib = 1
    cfg_enc.archive.split_size_mib = 1
    cfg_enc.validate()

    enc_adapter = FolderAdapter(secret_store=store)
    res_enc = enc_adapter.build(cfg_enc, tmp_path / "w_enc", tmp_path / "o_enc")
    assert res_enc.encrypted is True
    assert res_enc.is_split is True
    assert len(res_enc.artifacts) >= 2
    assert all(".zip.enc.part" in p.name for p in res_enc.artifacts)
    enc_names = {p.name for p in res_enc.artifacts}
    assert "decrypt_archive.py" not in enc_names
    assert "SHA256SUMS.txt" not in enc_names
    assert "audit-report.json" not in enc_names
    assert "RESTORE-GUIDE.md" not in enc_names

    decrypt_helper = tmp_path / "o_enc" / "decrypt_archive.py"
    assert decrypt_helper.is_file()
    assert enc_adapter.verify_restore(res_enc, cfg_enc, tmp_path / "w_enc").passed is True

    # Tampering with decrypt_archive.py must still be caught via SHA256SUMS.txt verification!
    decrypt_helper.write_text("# tampered\n", encoding="utf-8")
    tampered = enc_adapter.verify_restore(res_enc, cfg_enc, tmp_path / "w_enc")
    assert tampered is not None and tampered.passed is False
    assert any("decrypt_archive.py" in e for e in tampered.errors)


# ---------------------------------------------------------------------------
# 2. Arch #651 P1-7 & P2: Folder SQLite text_factory, journal_mode=DELETE, UTF-8 BOM
# ---------------------------------------------------------------------------


def test_p1_7_and_p2_folder_sqlite_text_factory_wal_delete_and_bom(tmp_path: Path) -> None:
    src = tmp_path / "src_sql"
    src.mkdir()

    # UTF-8 BOM .deadmanignore
    (src / ".deadmanignore").write_bytes(b"\xef\xbb\xbfignored_bom.txt\n")
    (src / "ignored_bom.txt").write_text("should be ignored", encoding="utf-8")

    # WAL-mode SQLite DB with non-UTF-8 bytes in a TEXT column + secret in another row.
    db_path = src / "mixed.db"
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
        # Store invalid UTF-8 bytes in a TEXT-affinity column using CAST(... AS TEXT) / raw blob
        conn.execute("INSERT INTO items VALUES (1, ?)", (b"\xff\xfe\xfdnon-utf8-bytes",))
        conn.execute("INSERT INTO items VALUES (2, ?)", (f"secret token {_FAKE_SK}",))
        conn.commit()

    cfg = DeadmanConfig()
    cfg.archive.adapter = "folder"
    cfg.archive.folder.source_dir = str(src)
    cfg.archive.folder.pii_mode = "scrub_and_audit"
    cfg.validate()

    adapter = FolderAdapter()
    workdir = tmp_path / "work"
    outdir = tmp_path / "out"
    res = adapter.build(cfg, workdir, outdir)
    report = adapter.audit(res, cfg, workdir)
    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]

    with zipfile.ZipFile(res.primary_archive, "r") as zf:
        assert "ignored_bom.txt" not in zf.namelist()
        archived_db_bytes = zf.read("mixed.db")
        # Header bytes 18..20 must be (1, 1) (legacy DELETE journal), NOT (2, 2) (WAL)!
        assert archived_db_bytes[18:20] == b"\x01\x01"
        assert _FAKE_SK.encode("utf-8") not in archived_db_bytes

    # UTF-8 BOM SHA256SUMS.txt parses cleanly via parse_checksums_file!
    bom_sums = tmp_path / "SHA256SUMS_bom.txt"
    bom_sums.write_bytes(b"\xef\xbb\xbf" + res.checksums_path.read_bytes())
    parsed_sums = parse_checksums_file(bom_sums)
    assert res.primary_archive.name in parsed_sums


# ---------------------------------------------------------------------------
# 3. Sec #653 H-4: UTF-16LE/BE BOM, BOM-less UTF-16, and NUL-padded binary blobs
# ---------------------------------------------------------------------------


def test_h4_utf16_and_nul_binary_cannot_bypass_folder_or_zero_leak_auditor(
    tmp_path: Path,
) -> None:
    # Sanity check detect_text_encoding
    assert detect_text_encoding(b"\xff\xfe" + "hello".encode("utf-16-le")) == "utf-16-le"
    assert detect_text_encoding(b"\xfe\xff" + "hello".encode("utf-16-be")) == "utf-16-be"
    assert detect_text_encoding("secret=sk-proj-abc".encode("utf-16-le")) == "utf-16-le"
    assert detect_text_encoding("secret=sk-proj-abc".encode("utf-16-be")) == "utf-16-be"
    assert detect_text_encoding(b"\x00\x00\x00\x00\x00\x00raw_bin") is None

    # A. FolderAdapter scan_only MUST fail on UTF-16LE BOM, UTF-16BE BOM, BOM-less UTF-16LE,
    #    and NUL-padded unknown binary files!
    for label, payload in (
        ("utf16le_bom.txt", b"\xff\xfe" + f"key={_FAKE_SK}\n".encode("utf-16-le")),
        ("utf16be_bom.txt", b"\xfe\xff" + f"key={_FAKE_SK}\n".encode("utf-16-be")),
        ("utf16le_nobom.txt", f"notes key={_FAKE_SK}\n".encode("utf-16-le")),
        ("nul_blob.dat", b"\x00" * 64 + f"key={_FAKE_SK}".encode("utf-16-le")),
    ):
        src = tmp_path / f"folder_{label}"
        src.mkdir()
        (src / label).write_bytes(payload)
        cfg = DeadmanConfig()
        cfg.archive.adapter = "folder"
        cfg.archive.folder.source_dir = str(src)
        cfg.archive.folder.pii_mode = "scan_only"
        cfg.validate()
        adapter = FolderAdapter()
        res = adapter.build(cfg, tmp_path / f"w_{label}", tmp_path / f"o_{label}")
        rep = adapter.audit(res, cfg, tmp_path / f"w_{label}")
        assert rep.passed is False, f"FolderAdapter scan_only missed {label}"

    # B. FolderAdapter scrub_and_audit scrubs UTF-16LE text cleanly and passes audit!
    src_scrub = tmp_path / "folder_scrub_utf16"
    src_scrub.mkdir()
    (src_scrub / "notes.txt").write_bytes(
        b"\xff\xfe" + f"key={_FAKE_SK} home={_FAKE_WIN_PATH}\n".encode("utf-16-le")
    )
    cfg_s = DeadmanConfig()
    cfg_s.archive.adapter = "folder"
    cfg_s.archive.folder.source_dir = str(src_scrub)
    cfg_s.archive.folder.pii_mode = "scrub_and_audit"
    cfg_s.validate()
    res_s = FolderAdapter().build(cfg_s, tmp_path / "ws", tmp_path / "os")
    rep_s = FolderAdapter().audit(res_s, cfg_s, tmp_path / "ws")
    assert rep_s.passed is True, [g.to_dict() for g in rep_s.gates if not g.passed]

    # C. ZeroLeakAuditor MUST fail Gates 3, 4, and 6 on UTF-16LE/BE & NUL-padded binary!
    owner_id = "100010001"
    priv_umo = f"onebot_qq:FriendMessage:{owner_id}"
    secret_body = (
        f"secret={_FAKE_SK} owner={owner_id} umo={priv_umo} "
        f"home={_FAKE_WIN_PATH} deny={_FAKE_DENY}\n"
    )
    audit_ctx = AuditContext(
        owner_ids={owner_id},
        private_umos={priv_umo},
        harvested_secrets={_FAKE_SK},
        os_usernames={"alice_dev"},
        custom_denylist=[_FAKE_DENY],
    )

    for case_name, fname, content in (
        (
            "utf16le_bom",
            "directories/plugin_data/p/notes.txt",
            b"\xff\xfe" + secret_body.encode("utf-16-le"),
        ),
        (
            "utf16be_bom",
            "directories/plugin_data/p/notes.txt",
            b"\xfe\xff" + secret_body.encode("utf-16-be"),
        ),
        (
            "utf16le_nobom",
            "directories/plugin_data/p/notes.txt",
            secret_body.encode("utf-16-le"),
        ),
        (
            "nul_binary_u8",
            "directories/plugin_data/p/cache.dat",
            b"\x00" * 64 + secret_body.encode("utf-8"),
        ),
        (
            "nul_binary_u16",
            "directories/plugin_data/p/cache.dat",
            b"\x00" * 64 + secret_body.encode("utf-16-le"),
        ),
    ):
        zpath = _make_clean_astrbot_zip(tmp_path / f"h4_{case_name}.zip", {fname: content})
        rep = ZeroLeakAuditor().audit(zpath, audit_ctx, workdir=tmp_path / f"wa_{case_name}")
        assert rep.passed is False, f"ZeroLeakAuditor missed {case_name}"
        failed = {g.gate_id for g in rep.gates if not g.passed}
        assert "gate_owner_and_private_identity" in failed, f"Gate 3 missed {case_name}"
        assert "gate_secrets_and_relays" in failed, f"Gate 4 missed {case_name}"
        assert "gate_os_paths_and_denylist" in failed, f"Gate 6 missed {case_name}"


# ---------------------------------------------------------------------------
# 4. Sec #653 H-5: Gate 7 abconf_*.json admins_id == ["astrbot"]
# ---------------------------------------------------------------------------


def test_h5_gate7_enforces_abconf_admins_id_in_all_policies(tmp_path: Path) -> None:
    owner_id = "100010001"
    owner_umo = f"qq_main:FriendMessage:{owner_id}"

    for policy in ("strip_all", "whitelist_only", "keep_all"):
        audit_ctx = AuditContext(
            owner_ids={owner_id},
            private_umos={owner_umo},
            private_chat_policy=policy,
            retained_private_umos={owner_umo} if policy != "strip_all" else set(),
        )

        # Leaked admins_id inside directories/config/abconf_profile1.json MUST fail Gate 7!
        bad_ab = json.dumps({"admins_id": [owner_id]}).encode("utf-8")
        z_bad = _make_clean_astrbot_zip(
            tmp_path / f"h5_bad_{policy}.zip",
            {"directories/config/abconf_profile1.json": bad_ab},
        )
        rep_bad = ZeroLeakAuditor().audit(z_bad, audit_ctx, workdir=tmp_path / f"w_{policy}")
        assert rep_bad.passed is False
        assert "gate_main_db_invariants" in {g.gate_id for g in rep_bad.gates if not g.passed}

        # UTF-8 BOM + leaked admins_id MUST ALSO fail Gate 7!
        z_bom_bad = _make_clean_astrbot_zip(
            tmp_path / f"h5_bom_bad_{policy}.zip",
            {"directories/config/abconf_profile2.json": b"\xef\xbb\xbf" + bad_ab},
        )
        rep_bom_bad = ZeroLeakAuditor().audit(
            z_bom_bad, audit_ctx, workdir=tmp_path / f"wb_{policy}"
        )
        assert rep_bom_bad.passed is False
        assert "gate_main_db_invariants" in {
            g.gate_id for g in rep_bom_bad.gates if not g.passed
        }

        # Corrupt JSON in abconf_*.json MUST fail closed on Gate 7!
        z_corrupt = _make_clean_astrbot_zip(
            tmp_path / f"h5_corrupt_{policy}.zip",
            {"directories/config/abconf_broken.json": b"\xef\xbb\xbf{invalid"},
        )
        rep_corrupt = ZeroLeakAuditor().audit(
            z_corrupt, audit_ctx, workdir=tmp_path / f"wc_{policy}"
        )
        assert rep_corrupt.passed is False
        assert "gate_main_db_invariants" in {
            g.gate_id for g in rep_corrupt.gates if not g.passed
        }

        # Valid UTF-8 BOM abconf_*.json with admins_id=["astrbot"] PASSES!
        z_ok = _make_clean_astrbot_zip(
            tmp_path / f"h5_ok_{policy}.zip",
            {
                "directories/config/abconf_profile1.json": (
                    b"\xef\xbb\xbf" + json.dumps({"admins_id": ["astrbot"]}).encode("utf-8")
                )
            },
        )
        rep_ok = ZeroLeakAuditor().audit(z_ok, audit_ctx, workdir=tmp_path / f"wok_{policy}")
        assert rep_ok.passed is True, [g.to_dict() for g in rep_ok.gates if not g.passed]


# ---------------------------------------------------------------------------
# 5. Sec #653 H-6: Cross-platform bare numeric ID collision & distinct bot instances
# ---------------------------------------------------------------------------


def test_h6_distinct_bot_instances_and_cross_platform_bare_id_collision(
    tmp_path: Path,
) -> None:
    # A. umo.py: Two distinct configured bot instances sharing platform_type MUST NOT collide!
    ptypes = {
        "qq_bot_a": "aiocqhttp",
        "qq_bot_b": "aiocqhttp",
        "tg_main": "telegram",
    }
    wl = ["qq_bot_a:FriendMessage:123456789"]
    assert is_private_whitelisted("qq_bot_a:FriendMessage:123456789", wl, platform_types=ptypes)
    assert not is_private_whitelisted(
        "qq_bot_b:FriendMessage:123456789", wl, platform_types=ptypes
    )
    assert not is_private_whitelisted(
        "123456789", wl, platform_id="qq_bot_b", platform_types=ptypes
    )
    # Generic platform-type lookup from plugin DBs storing "aiocqhttp" still works!
    assert is_private_whitelisted(
        "123456789", wl, platform_id="aiocqhttp", platform_types=ptypes
    )
    # When one instance is literally named "aiocqhttp" AND another is "qq_bot_b", NO collision!
    ptypes_lit = {"aiocqhttp": "aiocqhttp", "qq_bot_b": "aiocqhttp"}
    assert not is_private_whitelisted(
        "qq_bot_b:FriendMessage:123456789",
        ["aiocqhttp:FriendMessage:123456789"],
        platform_types=ptypes_lit,
    )

    # B. ZeroLeakAuditor: whitelisting telegram:FriendMessage:123456789 MUST NEVER let a bare
    #    123456789 pass in unscoped plugin_data text, wrong-platform SQLite, or wrong main_db!
    tg_umo = "telegram:FriendMessage:123456789"
    qq_umo = "onebot_qq:FriendMessage:123456789"
    audit_ctx = AuditContext(
        owner_ids={"123456789"},
        private_umos={tg_umo, qq_umo},
        private_session_ids={"123456789"},
        private_chat_policy="whitelist_only",
        platform_types={"telegram": "telegram", "onebot_qq": "aiocqhttp"},
        retained_private_umos={tg_umo},
    )

    # B1. Leaked bare 123456789 in unscoped plugin_data/p/log.txt -> Gate 3 HARD FAILS!
    z_log = _make_clean_astrbot_zip(
        tmp_path / "h6_bare_log.zip",
        {"directories/plugin_data/p/log.txt": b"onebot_qq user 123456789 sent hello\n"},
    )
    rep_log = ZeroLeakAuditor().audit(z_log, audit_ctx, workdir=tmp_path / "w_log")
    assert rep_log.passed is False
    assert "gate_owner_and_private_identity" in {g.gate_id for g in rep_log.gates if not g.passed}

    # B2. Leaked bare 123456789 in SQLite row scoped to onebot_qq -> Gate 3 HARD FAILS!
    bad_db = tmp_path / "h6_bad.db"
    with closing(sqlite3.connect(str(bad_db))) as conn:
        conn.execute("CREATE TABLE msgs (id INTEGER PRIMARY KEY, platform TEXT, user_id TEXT)")
        conn.execute("INSERT INTO msgs VALUES (1, 'onebot_qq', '123456789')")
        conn.commit()
    z_bad_db = _make_clean_astrbot_zip(
        tmp_path / "h6_bad_db.zip",
        {"directories/plugin_data/p/msgs.db": bad_db.read_bytes()},
    )
    rep_bad_db = ZeroLeakAuditor().audit(z_bad_db, audit_ctx, workdir=tmp_path / "w_bad_db")
    assert rep_bad_db.passed is False
    assert "gate_owner_and_private_identity" in {
        g.gate_id for g in rep_bad_db.gates if not g.passed
    }

    # B3. Leaked bare 123456789 in databases/main_db.json platform_message_history with onebot_qq!
    z_bad_main = _make_clean_astrbot_zip(
        tmp_path / "h6_bad_main.zip",
        main_db={
            "conversations_v3": [],
            "conversation_events": [],
            "platform_message_history": [
                {
                    "platform_id": "onebot_qq",
                    "user_id": "123456789",
                    "sender_id": "123456789",
                    "content": "leaked qq dm",
                }
            ],
            "api_keys": [],
            "attachments": [],
            "webchat_threads": [],
            "chatui_projects": [],
            "session_project_relations": [],
            "interactive_views": [],
            "interactive_view_actions": [],
            "dashboard_trusted_devices": [],
        },
    )
    rep_bad_main = ZeroLeakAuditor().audit(z_bad_main, audit_ctx, workdir=tmp_path / "w_bad_main")
    assert rep_bad_main.passed is False
    failed_main = {g.gate_id for g in rep_bad_main.gates if not g.passed}
    assert "gate_owner_and_private_identity" in failed_main
    assert "gate_main_db_invariants" in failed_main

    # B4. Legitimate telegram-scoped SQLite row + telegram main_db row + full telegram UMO PASSES!
    good_db = tmp_path / "h6_good.db"
    with closing(sqlite3.connect(str(good_db))) as conn:
        conn.execute("CREATE TABLE msgs (id INTEGER PRIMARY KEY, platform TEXT, user_id TEXT)")
        conn.execute("INSERT INTO msgs VALUES (1, 'telegram', '123456789')")
        conn.commit()
    z_good = _make_clean_astrbot_zip(
        tmp_path / "h6_good.zip",
        {
            "directories/plugin_data/p/msgs.db": good_db.read_bytes(),
            "directories/plugin_data/p/ref.txt": f"retained={tg_umo}\n".encode("utf-8"),
        },
        main_db={
            "conversations_v3": [
                {"id": 1, "conversation_id": "c1", "umo": tg_umo, "title": "TG DM"}
            ],
            "conversation_events": [],
            "platform_message_history": [
                {
                    "platform_id": "telegram",
                    "user_id": tg_umo,
                    "sender_id": "123456789",
                    "content": "retained tg dm",
                }
            ],
            "api_keys": [],
            "attachments": [],
            "webchat_threads": [],
            "chatui_projects": [],
            "session_project_relations": [],
            "interactive_views": [],
            "interactive_view_actions": [],
            "dashboard_trusted_devices": [],
        },
    )
    rep_good = ZeroLeakAuditor().audit(z_good, audit_ctx, workdir=tmp_path / "w_good")
    assert rep_good.passed is True, [g.to_dict() for g in rep_good.gates if not g.passed]


# ---------------------------------------------------------------------------
# 6. Sec #653 M-6: SQLite UTF-16LE/BE freelist + OS path freelist + URL/Base64 secrets
# ---------------------------------------------------------------------------


def test_m6_sqlite_utf16_freelist_os_path_and_url_b64_encoded_secrets(tmp_path: Path) -> None:
    audit_ctx = AuditContext(
        owner_ids={"100010001"},
        private_umos={"discord:FriendMessage:987654321"},
        harvested_secrets={_FAKE_SK},
        os_usernames={"alice_dev"},
    )

    # A. Un-vacuumed UTF-16LE SQLite DB with secret, private UMO, and OS path in freelist!
    for label, row_val in (
        ("utf16_secret", "sk" + "-proj-UnharvestedFreelistKey9876543210abc"),
        ("utf16_umo", "discord:FriendMessage:555666777"),
        ("utf16_os_path", _FAKE_WIN_PATH),
    ):
        db = tmp_path / f"m6_{label}.db"
        with closing(sqlite3.connect(str(db))) as conn:
            conn.execute("PRAGMA encoding = 'UTF-16le'")
            conn.execute("PRAGMA secure_delete = OFF")
            conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
            conn.execute("INSERT INTO notes VALUES (1, ?)", (row_val,))
            conn.commit()
            conn.execute("DELETE FROM notes WHERE id = 1")
            conn.commit()  # Deliberately NO VACUUM!
        z = _make_clean_astrbot_zip(
            tmp_path / f"m6_{label}.zip",
            {"directories/plugin_data/p/notes.db": db.read_bytes()},
        )
        rep = ZeroLeakAuditor().audit(z, audit_ctx, workdir=tmp_path / f"w_{label}")
        assert rep.passed is False, f"Gate 5 missed {label}"
        assert "gate_sqlite_integrity_and_fts" in {g.gate_id for g in rep.gates if not g.passed}

    # B. Un-vacuumed UTF-8 SQLite DB containing ONLY a deleted OS path in freelist -> Gate 5 fails!
    db_path_u8 = tmp_path / "m6_u8_path.db"
    with closing(sqlite3.connect(str(db_path_u8))) as conn:
        conn.execute("PRAGMA secure_delete = OFF")
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
        conn.execute("INSERT INTO notes VALUES (1, ?)", (_FAKE_WIN_PATH,))
        conn.commit()
        conn.execute("DELETE FROM notes WHERE id = 1")
        conn.commit()
    z_u8_path = _make_clean_astrbot_zip(
        tmp_path / "m6_u8_path.zip",
        {"directories/plugin_data/p/notes.db": db_path_u8.read_bytes()},
    )
    rep_u8_path = ZeroLeakAuditor().audit(z_u8_path, audit_ctx, workdir=tmp_path / "w_u8_path")
    assert rep_u8_path.passed is False
    assert "gate_sqlite_integrity_and_fts" in {
        g.gate_id for g in rep_u8_path.gates if not g.passed
    }

    # C. URL-encoded secret & URL-encoded private UMO -> Gate 4 & Gate 3 fail!
    url_enc_secret = urllib.parse.quote(_FAKE_SK, safe="")
    url_enc_umo = urllib.parse.quote("discord:FriendMessage:987654321", safe="")
    z_url = _make_clean_astrbot_zip(
        tmp_path / "m6_url.zip",
        {
            "directories/plugin_data/p/urls.txt": (
                f"k={url_enc_secret}&u={url_enc_umo}\n".encode("utf-8")
            )
        },
    )
    rep_url = ZeroLeakAuditor().audit(z_url, audit_ctx, workdir=tmp_path / "w_url")
    assert rep_url.passed is False
    failed_url = {g.gate_id for g in rep_url.gates if not g.passed}
    assert "gate_secrets_and_relays" in failed_url
    assert "gate_owner_and_private_identity" in failed_url

    # D. Base64-encoded harvested secret at offsets 0, 1, 2 (and URL-safe Base64) -> Gate 4 fails!
    for pad_idx, prefix in enumerate((b"", b"X", b"XY")):
        b64_payload = base64.b64encode(prefix + _FAKE_SK.encode("utf-8") + b"tail").decode("ascii")
        z_b64 = _make_clean_astrbot_zip(
            tmp_path / f"m6_b64_{pad_idx}.zip",
            {"directories/plugin_data/p/b64.txt": f"blob={b64_payload}\n".encode("utf-8")},
        )
        rep_b64 = ZeroLeakAuditor().audit(z_b64, audit_ctx, workdir=tmp_path / f"w_b64_{pad_idx}")
        assert rep_b64.passed is False, f"Gate 4 missed Base64 offset {pad_idx}"
        assert "gate_secrets_and_relays" in {g.gate_id for g in rep_b64.gates if not g.passed}

    b64_umo = base64.urlsafe_b64encode(b"A" + b"discord:FriendMessage:987654321" + b"Z").decode(
        "ascii"
    )
    z_b64_umo = _make_clean_astrbot_zip(
        tmp_path / "m6_b64_umo.zip",
        {"directories/plugin_data/p/b64u.txt": f"blob={b64_umo}\n".encode("utf-8")},
    )
    rep_b64_umo = ZeroLeakAuditor().audit(z_b64_umo, audit_ctx, workdir=tmp_path / "w_b64_umo")
    assert rep_b64_umo.passed is False
    assert "gate_owner_and_private_identity" in {
        g.gate_id for g in rep_b64_umo.gates if not g.passed
    }


# ---------------------------------------------------------------------------
# 7. Arch #651 P0-3 & Sec #653 M-7: NTFS junction escape & allowed_root containment
# ---------------------------------------------------------------------------


def test_p0_3_and_m7_junction_and_allowed_root_escape_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    (outside / "exfil.txt").write_text("EXFILTRATED_OUTSIDE_DATA", encoding="utf-8")

    data_dir = tmp_path / "astrbot_data"
    plug_dir = data_dir / "plugins" / "demo_plug"
    pdata_dir = data_dir / "plugin_data" / "demo_plug"
    plug_dir.mkdir(parents=True)
    pdata_dir.mkdir(parents=True)
    (plug_dir / "main.py").write_text("# clean plugin\n", encoding="utf-8")
    (pdata_dir / "clean.txt").write_text("clean data\n", encoding="utf-8")

    junc_code = plug_dir / "escape_junc"
    junc_data = pdata_dir / "escape_junc"
    real_junc = _try_windows_junction(junc_code, outside) and _try_windows_junction(
        junc_data, outside
    )

    if real_junc:
        # 1. sanitize_plugin_code_dir blocks NTFS junction escaping root!
        dst_code = tmp_path / "staged_code"
        rep_code = sanitize_plugin_code_dir(
            "demo_plug", plug_dir, dst_code, allowed_root=data_dir
        )
        assert (dst_code / "main.py").is_file()
        assert not (dst_code / "escape_junc" / "exfil.txt").exists()
        assert rep_code.files_skipped >= 1

        # 2. scrub_plugin_data (generic_scrub & rule) blocks NTFS junction escaping root!
        dst_data = tmp_path / "staged_data"
        scrub_plugin_data(
            "demo_plug",
            "generic_scrub",
            pdata_dir,
            dst_data,
            ctx=ScrubContext(),
            allowed_root=data_dir,
        )
        assert (dst_data / "clean.txt").is_file()
        assert not (dst_data / "escape_junc" / "exfil.txt").exists()

        # 3. discovery & adapter byte-counting helpers skip external junctions!
        clean_size = (pdata_dir / "clean.txt").stat().st_size
        code_size = (plug_dir / "main.py").stat().st_size
        skipped_calls: List[Tuple[str, str]] = []
        tot_b, _summary, _rule_b = _scan_plugin_data_dir_safe(
            pdata_dir,
            data_dir,
            sensitive_ids=(),
            on_symlink_skip=lambda n, k: skipped_calls.append((n, k)),
        )
        assert tot_b == clean_size
        assert ("escape_junc", "dir") in skipped_calls
        assert _compute_dir_size_safe(pdata_dir, data_dir) == clean_size
        assert _compute_included_dir_bytes(plug_dir, data_dir) == code_size
    else:
        # Non-Windows fallback: verify allowed_root + junction check contract directly.
        junc_code.mkdir()
        (junc_code / "exfil.txt").write_text("EXFIL", encoding="utf-8")
        orig_is_junc = getattr(Path, "is_junction", None)
        monkeypatch.setattr(
            Path,
            "is_junction",
            lambda self: self == junc_code or (orig_is_junc(self) if orig_is_junc else False),
            raising=False,
        )
        monkeypatch.setattr(
            os,
            "readlink",
            lambda p: str(outside) if Path(p) == junc_code else (_ for _ in ()).throw(OSError()),
        )
        dst_code = tmp_path / "staged_code_sim"
        sanitize_plugin_code_dir("demo_plug", plug_dir, dst_code, allowed_root=data_dir)
        assert not (dst_code / "escape_junc" / "exfil.txt").exists()

    # M-7: Direct calls with allowed_root reject a src_*_dir sitting outside allowed_root!
    with pytest.raises(SecurityPathError):
        sanitize_plugin_code_dir("outside", outside, tmp_path / "out_c", allowed_root=data_dir)
    with pytest.raises(SecurityPathError):
        scrub_plugin_data(
            "outside",
            "generic_scrub",
            outside,
            tmp_path / "out_d",
            ctx=ScrubContext(),
            allowed_root=data_dir,
        )


def test_windows_ntfs_junction_py310_py311_lstat_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Windows NTFS junctions are detected and blocked even without os.path.isjunction.

    Python 3.10 and 3.11 lack ``os.path.isjunction`` / ``Path.is_junction``; forcing
    ``os.path.isjunction = None`` exercises the exact ``os.lstat().st_reparse_tag``
    fallback used on those interpreters.
    """
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    (outside / "exfil.txt").write_text("EXFILTRATED_OUTSIDE_DATA", encoding="utf-8")

    data_dir = tmp_path / "astrbot_data"
    plug_dir = data_dir / "plugins" / "demo_plug"
    pdata_dir = data_dir / "plugin_data" / "demo_plug"
    plug_dir.mkdir(parents=True)
    pdata_dir.mkdir(parents=True)
    (plug_dir / "main.py").write_text("# clean plugin\n", encoding="utf-8")
    (pdata_dir / "clean.txt").write_text("clean data\n", encoding="utf-8")

    junc_code = plug_dir / "escape_junc"
    junc_data = pdata_dir / "escape_junc"
    real_junc = _try_windows_junction(junc_code, outside) and _try_windows_junction(
        junc_data, outside
    )

    monkeypatch.setattr(os.path, "isjunction", None, raising=False)

    if real_junc:
        assert is_junction(junc_code) is True
        assert is_symlink_or_junction(junc_code) is True
        assert is_junction(plug_dir) is False
        assert is_symlink_or_junction(plug_dir) is False

        with pytest.raises(SecurityPathError):
            ensure_within_root(junc_code, data_dir)

        dst_code = tmp_path / "staged_code_310"
        rep_code = sanitize_plugin_code_dir(
            "demo_plug", plug_dir, dst_code, allowed_root=data_dir
        )
        assert (dst_code / "main.py").is_file()
        assert not (dst_code / "escape_junc" / "exfil.txt").exists()
        assert rep_code.files_skipped >= 1

        dst_data = tmp_path / "staged_data_310"
        scrub_plugin_data(
            "demo_plug",
            "generic_scrub",
            pdata_dir,
            dst_data,
            ctx=ScrubContext(),
            allowed_root=data_dir,
        )
        assert (dst_data / "clean.txt").is_file()
        assert not (dst_data / "escape_junc" / "exfil.txt").exists()

        clean_size = (pdata_dir / "clean.txt").stat().st_size
        code_size = (plug_dir / "main.py").stat().st_size
        skipped: List[Tuple[str, str]] = []
        tot_b, _summary, _rule_b = _scan_plugin_data_dir_safe(
            pdata_dir,
            data_dir,
            sensitive_ids=(),
            on_symlink_skip=lambda n, k: skipped.append((n, k)),
        )
        assert tot_b == clean_size
        assert ("escape_junc", "dir") in skipped
        assert _compute_dir_size_safe(pdata_dir, data_dir) == clean_size
        assert _compute_included_dir_bytes(plug_dir, data_dir) == code_size

        folder_cfg = DeadmanConfig(base_dir=tmp_path)
        folder_cfg.archive.adapter = "folder"
        folder_cfg.archive.folder.source_dir = str(plug_dir)
        folder_summary = FolderAdapter().discover(folder_cfg)
        assert folder_summary.estimated_size_bytes == code_size
    else:
        # POSIX fallback: verify the Windows lstat st_reparse_tag branch directly.
        fake_junc = tmp_path / "sim_junction"
        fake_junc.mkdir()

        class _FakeStat:
            st_reparse_tag = 0xA0000003
            st_file_attributes = 0x410
            st_mode = 0o040755

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(Path, "is_junction", None, raising=False)
        monkeypatch.setattr(
            os,
            "lstat",
            lambda p, *a, **kw: _FakeStat() if Path(p) == fake_junc else os.stat(p),
        )
        assert is_junction(fake_junc) is True
        assert is_symlink_or_junction(fake_junc) is True
        assert is_junction(plug_dir) is False


# ---------------------------------------------------------------------------
# 8. Sec #653 L-2 & Arch P2: data_summary filename redaction & SQLite PRAGMA close
# ---------------------------------------------------------------------------


def test_l2_discovery_summary_redacts_secret_tokens_and_denylist_and_closes_conn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sanitized = _sanitize_summary_rel_path(
        f"sub/backup_{_FAKE_SK}/dump_{_FAKE_GHP}_{_FAKE_DENY}.json",
        sorted_sensitive_ids=["100010001"],
        custom_denylist=[_FAKE_DENY],
    )
    assert _FAKE_SK not in sanitized
    assert _FAKE_GHP not in sanitized
    assert _FAKE_DENY not in sanitized

    # End-to-end discovery_context redacts both tokens and custom_denylist in data_summary.
    data_dir = tmp_path / "ab_data"
    pdata = data_dir / "plugin_data" / "my_plug"
    pdata.mkdir(parents=True)
    (pdata / f"dump_{_FAKE_SK}_{_FAKE_DENY}.txt").write_text("hi", encoding="utf-8")
    cfg = DeadmanConfig(
        archive=ArchiveConfig(
            adapter="astrbot",
            custom_denylist=[_FAKE_DENY],
            astrbot=AstrBotAdapterConfig(data_dir=str(data_dir)),
        )
    )
    ctx = discover_astrbot_context(cfg)
    plug = next(p for p in ctx.summary.plugins if p.plugin_id == "my_plug")
    assert plug.data_summary is not None
    top_names = [f["name"] for f in plug.data_summary["top_files"]]
    assert len(top_names) == 1
    assert _FAKE_SK not in top_names[0]
    assert _FAKE_DENY not in top_names[0]

    # Arch P2: _open_sqlite_readonly closes connection if PRAGMA raises.
    closed_flag = {"closed": False}

    class _FakeConn:
        text_factory: Any = None
        row_factory: Any = None

        def execute(self, sql: str) -> None:
            if "PRAGMA" in sql:
                raise sqlite3.OperationalError("simulated pragma error")

        def close(self) -> None:
            closed_flag["closed"] = True

    dummy_db = tmp_path / "dummy.db"
    dummy_db.write_bytes(b"")
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: _FakeConn())
    with pytest.raises(sqlite3.OperationalError):
        _open_sqlite_readonly(dummy_db)
    assert closed_flag["closed"] is True


# ---------------------------------------------------------------------------
# 9. Perf #652 P1-2: Single-pass discovery rule_selected_bytes parity
# ---------------------------------------------------------------------------


def test_p1_2_single_pass_discovery_rule_selected_bytes_exact_parity(tmp_path: Path) -> None:
    root = tmp_path / "data"
    pdir = root / "plugin_data" / "demo_rule_plug"
    (pdir / "cache").mkdir(parents=True)
    (pdir / "logs").mkdir(parents=True)
    (pdir / "nested").mkdir(parents=True)

    (pdir / "keep.db").write_bytes(b"A" * 1234)
    (pdir / "keep.db-wal").write_bytes(b"W" * 999)  # SQLite sidecar ignored by both
    (pdir / "private_diary.json").write_bytes(b"P" * 567)
    (pdir / "nested" / "state.json").write_bytes(b"S" * 345)
    (pdir / "nested" / "ignored.bin").write_bytes(b"B" * 789)
    (pdir / "cache" / "keep.db").write_bytes(b"C" * 2000)  # inside _RULE_SIZE_SKIP_DIRS!
    (pdir / "logs" / "state.json").write_bytes(b"L" * 1500)  # inside _RULE_SIZE_SKIP_DIRS!

    rule = PluginRule(
        schema_version=1,
        plugin_id="demo_rule_plug",
        display_name="Demo",
        data_rules=PluginDataRule(
            default_action="deny",
            include_globs=("*.db", "**/*.json", "*.json"),
            exclude_globs=("*.bin",),
            exclude_globs_when_stripping_private=("private_*.json",),
        ),
    )

    for policy in ("strip_all", "whitelist_only", "keep_all"):
        expected = _compute_rule_plugin_data_size_safe(
            pdir, root, rule, private_chat_policy=policy
        )
        total_bytes, summary, single_pass_rule_bytes = _scan_plugin_data_dir_safe(
            pdir,
            root,
            sensitive_ids=(),
            rule=rule,
            private_chat_policy=policy,
        )
        assert single_pass_rule_bytes == expected, f"Mismatch for policy={policy}"
        assert summary["total_bytes"] == total_bytes
        assert total_bytes > single_pass_rule_bytes


# ---------------------------------------------------------------------------
# 10. Perf #652 P1-3: Large-string local-slice parity, version cache, & skipped json.loads
# ---------------------------------------------------------------------------


def test_p1_3_large_string_local_slice_regex_parity_and_scrubber_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    long_sk = "sk" + "-proj-" + ("Ab12Cd34" * 75)  # 608-char secret exceeding +512 window!
    b64_audio_prefix = "data:audio/wav;base64," + ("UklGR" * 10000)
    samples = [
        # Huge base64 audio blob with ZERO secrets
        b64_audio_prefix,
        # Secrets at index 0, middle, end, adjacent to alnum (negative \b), and >512 chars!
        (
            f"{_FAKE_SK} "
            + ("A" * 5000)
            + f" tg={_FAKE_TG} aws={_FAKE_AWS} noAWS=x{_FAKE_AWS}y "
            + ("B" * 5000)
            + f" slack={_FAKE_SLACK} discord={_FAKE_DISCORD} jwt={_FAKE_JWT} "
            + f"cred={_FAKE_CRED_URL} long={long_sk} "
            + ("C" * 5000)
            + f" {_FAKE_GHP}"
        ),
        # Dense colons/dots in large JSON payload + 1 real telegram token
        ("{\"time\": \"12:34:56\", \"ver\": \"1.2.3\"}," * 400) + f" tok={_FAKE_TG} end",
    ]

    scrubber = CompiledTextScrubber()
    for text in samples:
        sink_fast: Set[str] = set()
        got_text, got_reasons = scrubber.scrub(text, harvested_secrets_sink=sink_fast)

        # Reference: naive full-string regex pass over VALUE_SECRET_PATTERNS.
        ref_text = text
        sink_ref: Set[str] = set()
        ref_reasons: List[str] = []
        for rule_name, pattern in VALUE_SECRET_PATTERNS:
            matches = list(pattern.finditer(ref_text))
            if matches:
                for m in matches:
                    if is_harvestable_secret(m.group(0)):
                        sink_ref.add(m.group(0))
                ref_text = pattern.sub("<REDACTED_SECRET>", ref_text)
                ref_reasons.append(f"value_token:{rule_name}")

        assert got_text == ref_text
        assert sink_fast == sink_ref
        assert got_reasons == ref_reasons

    # Verify ScrubContext version counter increments & invalidates cleanly.
    sctx = ScrubContext(owner_ids={"100010001"})
    v0 = sctx._cache_version
    sc1 = sctx._get_compiled_scrubber()
    assert sctx._get_compiled_scrubber() is sc1
    sctx.invalidate_scrub_cache()
    assert sctx._cache_version == v0 + 1
    sc2 = sctx._get_compiled_scrubber()
    assert sc2 is not sc1

    # Verify scrub_main_db skips json.loads() on dropped private conversation_events rows!
    db_path = tmp_path / "data_v4.db"
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.executescript(
            """
            CREATE TABLE conversations_v3 (
                id INTEGER PRIMARY KEY,
                conversation_id TEXT,
                umo TEXT,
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
                payload TEXT
            );
            """
        )
        conn.execute(
            "INSERT INTO conversations_v3 VALUES "
            "(1, 'c-grp', 'qq:GroupMessage:888001', 'Grp', 1, 'e1', NULL)"
        )
        conn.execute(
            "INSERT INTO conversations_v3 VALUES "
            "(2, 'c-priv', 'qq:FriendMessage:100010001', 'DM', 1, 'e2', NULL)"
        )
        conn.execute(
            "INSERT INTO conversation_events VALUES (1, 'e1', 1, 1, 'message.appended', ?)",
            (json.dumps({"text": "kept group payload"}),),
        )
        conn.execute(
            "INSERT INTO conversation_events VALUES (2, 'e2', 2, 1, 'message.appended', ?)",
            (json.dumps({"text": "DROPPED_PRIVATE_PAYLOAD_SHOULD_NOT_BE_PARSED"}),),
        )
        conn.commit()

    parsed_payloads: List[str] = []
    real_json_loads = json.loads

    def _spy_loads(s: str, *args: Any, **kwargs: Any) -> Any:
        if isinstance(s, str):
            parsed_payloads.append(s)
        return real_json_loads(s, *args, **kwargs)

    monkeypatch.setattr("astrbot_deadman.adapters.astrbot.db_scrubber.json.loads", _spy_loads)
    res = scrub_main_db(
        db_path,
        ctx=ScrubContext(owner_ids={"100010001"}, whitelist_groups={"888001"}),
        workdir=tmp_path,
    )
    assert res.stats["conversation_events"] == {"before": 2, "after": 1, "removed": 1}
    assert len(res.tables["conversation_events"]) == 1
    assert not any("DROPPED_PRIVATE_PAYLOAD" in s for s in parsed_payloads)


# ---------------------------------------------------------------------------
# 11. Arch #651 P2: Corrupt optional configs tolerated & harvest memory popped
# ---------------------------------------------------------------------------


def test_p2_corrupt_optional_configs_and_harvest_pop_after_audit(tmp_path: Path) -> None:
    data_dir = tmp_path / "astrbot_corrupt"
    cfg_dir = data_dir / "config"
    cfg_dir.mkdir(parents=True)

    (data_dir / "cmd_config.json").write_text(
        json.dumps({"admins_id": ["100010001"], "provider": [{"key": [_FAKE_SK]}]}),
        encoding="utf-8",
    )
    # Corrupt optional configs MUST log a warning and be skipped without crashing build!
    (data_dir / "mcp_server.json").write_text("{corrupt mcp json", encoding="utf-8")
    (cfg_dir / "abconf_broken.json").write_text("{corrupt abconf", encoding="utf-8")
    (cfg_dir / "broken_plugin_config.json").write_text("{corrupt plugin cfg", encoding="utf-8")

    # Standalone scrub_config_file on optional corrupt JSON also succeeds cleanly!
    standalone_res = scrub_config_file(
        cfg_dir / "broken_plugin_config.json",
        tmp_path / "out_standalone.json",
        archive_rel_path="directories/config/broken_plugin_config.json",
    )
    assert standalone_res.data == {}
    assert not (tmp_path / "out_standalone.json").exists()

    cfg = DeadmanConfig(
        profile=ProfileConfig(bot_name="CorruptTestBot"),
        archive=ArchiveConfig(
            adapter="astrbot",
            astrbot=AstrBotAdapterConfig(
                data_dir=str(data_dir),
                verify_sandbox_import=False,
            ),
        ),
    )
    adapter = AstrBotAdapter()
    workdir = tmp_path / "work"
    outdir = tmp_path / "out"
    result = adapter.build(cfg, workdir, outdir)

    # Harvest cached in RAM right after build...
    assert len(adapter._last_harvest_by_archive) == 1
    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True, [g.to_dict() for g in report.gates if not g.passed]
    # ...and POPPED immediately after audit() finishes so secrets are not retained in RAM!
    assert len(adapter._last_harvest_by_archive) == 0


# ---------------------------------------------------------------------------
# 12. Perf #686 Regression Guard: Strict O(N) on 200k repeated dots/colons/anchors
# ---------------------------------------------------------------------------


def test_p1_3_strict_linear_time_on_200k_repeated_dots_colons_and_anchors() -> None:
    """Pathological 200KB repeated dots/colons/sk- must stay < 50ms & still catch real tokens."""
    scrubber = CompiledTextScrubber()

    for label, payload in (
        ("200k_dots", "." * 200_000),
        ("200k_colons", ":" * 200_000),
        ("200k_sk_run", ("sk" + "-!") * 50_000),
        ("200k_sk_spaced", ("sk" + "- ") * 50_000),
    ):
        t0 = time.perf_counter()
        out, reasons = scrubber.scrub(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert out == payload
        assert reasons == []
        assert elapsed_ms < 50.0, f"{label} took {elapsed_ms:.2f}ms (expected < 50ms)"

    # Also verify scrub_text_value() directly on 200k dots and colons.
    for label, payload in (("dots", "." * 200_000), ("colons", ":" * 200_000)):
        t0 = time.perf_counter()
        out, reasons = scrub_text_value(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert out == payload
        assert reasons == []
        assert elapsed_ms < 50.0, f"scrub_text_value({label}) took {elapsed_ms:.2f}ms"

    # Real Telegram, Discord, and OpenAI tokens embedded inside >4KB base64 blobs are still caught!
    b64_pad = "data:audio/wav;base64," + ("UklGRiQAAABXQVZF" * 400)
    mixed = f"{b64_pad} tg={_FAKE_TG} dc={_FAKE_DISCORD} sk={_FAKE_SK} {b64_pad}"
    scrubbed, reasons = scrub_text_value(mixed)
    assert _FAKE_TG not in scrubbed
    assert _FAKE_DISCORD not in scrubbed
    assert _FAKE_SK not in scrubbed
    assert "value_token:telegram_bot_token" in reasons
    assert "value_token:discord_bot_token" in reasons
    assert "value_token:api_key_sk" in reasons

