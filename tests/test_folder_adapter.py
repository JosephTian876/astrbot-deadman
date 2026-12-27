"""Comprehensive unit and integration tests for adapters/base.py and adapters/folder.py."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pytest

from astrbot_deadman.adapters.base import (
    AdapterRegistry,
    DiskSpaceError,
    SecurityPathError,
    check_free_disk_space,
    compute_file_sha256,
    ensure_within_root,
    get_adapter,
    is_sqlite_file,
    list_adapters,
    parse_checksums_file,
    reassemble_split_archive,
    safe_snapshot_sqlite,
    scan_secret_patterns,
    scrub_secret_patterns,
    split_archive_if_needed,
    write_checksums_file,
)
from astrbot_deadman.adapters.folder import FolderAdapter, is_default_safety_excluded
from astrbot_deadman.core.config import DeadmanConfig
from astrbot_deadman.core.interfaces import ArchiveAdapter, SecretStore
from astrbot_deadman.core.models import AuditReport, BuildResult, DiscoverySummary, VerifyResult

# ---------------------------------------------------------------------------
# Helpers (zero hardcoded real credentials or personal paths)
# ---------------------------------------------------------------------------


def _fake_ghp() -> str:
    return "gh" + "p_" + ("A1b2C3d4E5" * 3) + "XyZ9"


def _fake_github_pat() -> str:
    return "github_" + "pat_" + ("Z9y8X7w6V5" * 3)


def _fake_sk() -> str:
    return "sk" + "-proj-" + ("q1W2e3R4t5" * 3)


def _fake_google_key() -> str:
    return "AI" + "za" + ("AbCdEfGhIjKlMnOpQrStUvWxYz012345678")


def _fake_aws_key() -> str:
    return "AK" + "IA" + "IOSFODNN7EXAMPLE"


def _fake_slack_token() -> str:
    return "xo" + "xb-" + "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"


def _fake_tg_token() -> str:
    return "123456789:" + "AA" + ("BcDeFgHiJkLmNoPqRsTuVwXyZ01234567")


def _fake_lark_id() -> str:
    return "cli" + "_a1b2c3d4e5f60789"


def _fake_hf_token() -> str:
    return "hf" + "_" + ("AbCdEfGhIjKlMnOpQrStUvWxYz")


def _fake_jwt() -> str:
    return (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )


def _fake_pem() -> str:
    header = "-----BEGIN RSA " + "PRIVATE" + " KEY-----"
    footer = "-----END RSA " + "PRIVATE" + " KEY-----"
    return f"{header}\nMIIEFAKEKEYDATA0000000000000000000000000000\n{footer}"


def _fake_url_creds() -> str:
    return "https://" + "serviceuser:SuperSecretPass99" + "@vault.example.internal/repo"


class _MemorySecretStore(SecretStore):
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


def _make_cfg(
    source_dir: Path,
    *,
    pii_mode: str = "scan_only",
    language: str = "en",
    custom_denylist: Optional[List[str]] = None,
    exclude_globs: Optional[List[str]] = None,
    max_single_mib: int = 1800,
    split_size_mib: int = 1800,
    encryption_enabled: bool = False,
) -> DeadmanConfig:
    cfg = DeadmanConfig()
    cfg.profile.language = language
    cfg.archive.adapter = "folder"
    cfg.archive.folder.source_dir = str(source_dir)
    cfg.archive.folder.pii_mode = pii_mode
    cfg.archive.folder.exclude_globs = list(exclude_globs or [])
    cfg.archive.custom_denylist = list(custom_denylist or [])
    cfg.archive.max_single_file_mib = max_single_mib
    cfg.archive.split_size_mib = split_size_mib
    cfg.archive.encryption_enabled = encryption_enabled
    cfg.validate()
    return cfg


def _try_symlink(link_path: Path, target: Path, *, target_is_directory: bool = False) -> bool:
    """Create a symlink if permitted by the OS/user policy; return False if privilege absent."""
    try:
        os.symlink(target, link_path, target_is_directory=target_is_directory)
        return True
    except (OSError, NotImplementedError):
        return False


def _try_windows_junction(link_path: Path, target_dir: Path) -> bool:
    """Create a real Windows NTFS directory junction (works without admin privilege)."""
    if sys.platform != "win32":
        return False
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0 and link_path.exists()


# ---------------------------------------------------------------------------
# 1. adapters/base.py toolkit tests
# ---------------------------------------------------------------------------


def test_ensure_within_root_and_symlink_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()

    inside_file = root / "nested" / "ok.txt"
    inside_file.parent.mkdir(parents=True)
    inside_file.write_text("safe", encoding="utf-8")

    outside_file = outside / "secret.txt"
    outside_file.write_text("top-secret", encoding="utf-8")

    # Valid interior path resolves cleanly.
    resolved = ensure_within_root(inside_file, root)
    assert resolved == inside_file.resolve()

    # Relative parent traversal outside root is rejected.
    with pytest.raises(SecurityPathError):
        ensure_within_root(root / ".." / "outside" / "secret.txt", root)

    # Real symlink escape test (also verifies dangling external symlink).
    escape_link = root / "escape.txt"
    if _try_symlink(escape_link, outside_file):
        with pytest.raises(SecurityPathError):
            ensure_within_root(escape_link, root)

        dangling_link = root / "dangling_escape.txt"
        if _try_symlink(dangling_link, outside / "nonexistent.txt"):
            with pytest.raises(SecurityPathError):
                ensure_within_root(dangling_link, root)

        internal_link = root / "internal_ok.txt"
        if _try_symlink(internal_link, inside_file):
            assert ensure_within_root(internal_link, root) == inside_file.resolve()
    else:
        # On non-elevated Windows, verify REAL OS-level NTFS directory junction escape blocking!
        junction = root / "ext_junction"
        if _try_windows_junction(junction, outside):
            with pytest.raises(SecurityPathError):
                ensure_within_root(junction, root)
            with pytest.raises(SecurityPathError):
                ensure_within_root(junction / "secret.txt", root)

        # Also directly cover the dangling symlink os.readlink guard.
        dangling = root / "dangling_sim.txt"
        orig_is_symlink = Path.is_symlink

        def _fake_is_symlink(self: Path) -> bool:
            if self == dangling:
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
        monkeypatch.setattr(os, "readlink", lambda _p: str(outside / "missing.txt"))
        with pytest.raises(SecurityPathError):
            ensure_within_root(dangling, root)


def test_ensure_within_root_windows_extended_readlink_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Elevated Windows runners return \\\\?\\ prefixes from os.readlink(); normalize safely."""
    from astrbot_deadman.adapters.base import _strip_win_device_prefix

    assert _strip_win_device_prefix(r"\\?\C:\Users\demo\ok.txt") == r"C:\Users\demo\ok.txt"
    assert (
        _strip_win_device_prefix(r"\\?\UNC\fileserver\share\ok.txt")
        == r"\\fileserver\share\ok.txt"
    )
    assert _strip_win_device_prefix(r"\??\C:\Users\demo\ok.txt") == r"C:\Users\demo\ok.txt"
    assert _strip_win_device_prefix("/var/tmp/plain.txt") == "/var/tmp/plain.txt"

    root = tmp_path / "root"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()

    inside_file = root / "nested" / "ok.txt"
    inside_file.parent.mkdir(parents=True)
    inside_file.write_text("safe", encoding="utf-8")

    outside_file = outside / "secret.txt"
    outside_file.write_text("secret", encoding="utf-8")

    internal_sim = root / "internal_sim.txt"
    escape_sim = root / "escape_sim.txt"
    orig_is_symlink = Path.is_symlink

    def _fake_is_symlink(self: Path) -> bool:
        if self in (internal_sim, escape_sim):
            return True
        return orig_is_symlink(self)

    def _fake_readlink(path: object) -> str:
        if Path(str(path)) == internal_sim:
            return "\\\\?\\" + str(inside_file.resolve())
        if Path(str(path)) == escape_sim:
            return "\\\\?\\" + str(outside_file.resolve())
        raise OSError("not a simulated symlink")

    monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
    monkeypatch.setattr(os, "readlink", _fake_readlink)

    assert ensure_within_root(internal_sim, root) == internal_sim.resolve(strict=False)
    with pytest.raises(SecurityPathError):
        ensure_within_root(escape_sim, root)


def test_sqlite_detection_and_live_wal_snapshot(tmp_path: Path) -> None:
    non_db = tmp_path / "readme.txt"
    non_db.write_text("plain text file", encoding="utf-8")
    assert is_sqlite_file(non_db) is False
    assert is_sqlite_file(tmp_path / "missing.db") is False

    db_path = tmp_path / "live.db"
    live_conn = sqlite3.connect(str(db_path))
    try:
        live_conn.execute("PRAGMA journal_mode = WAL")
        live_conn.execute("PRAGMA wal_autocheckpoint = 0")
        live_conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
        live_conn.execute("INSERT INTO notes (body) VALUES ('committed-in-wal-1')")
        live_conn.execute("INSERT INTO notes (body) VALUES ('committed-in-wal-2')")
        live_conn.commit()

        # Keep live_conn open with WAL uncommitted to main db file!
        assert is_sqlite_file(db_path) is True

        snap_path = tmp_path / "snap" / "live_snapshot.db"
        safe_snapshot_sqlite(db_path, snap_path, timeout=5.0)

        # Live connection remains healthy and writable after snapshot.
        live_conn.execute("INSERT INTO notes (body) VALUES ('after-snapshot')")
        live_conn.commit()
    finally:
        live_conn.close()

    # Verify snapshot is completely standalone and contains all WAL-committed rows.
    assert snap_path.is_file()
    assert not Path(f"{snap_path}-wal").exists()
    assert not Path(f"{snap_path}-shm").exists()

    verify_conn = sqlite3.connect(f"{snap_path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        assert verify_conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        rows = [r[0] for r in verify_conn.execute("SELECT body FROM notes ORDER BY id").fetchall()]
        assert rows == ["committed-in-wal-1", "committed-in-wal-2"]
    finally:
        verify_conn.close()


def test_disk_space_and_checksums_and_split_reassemble(tmp_path: Path) -> None:
    ok, free_bytes, needed_bytes = check_free_disk_space(
        tmp_path / "not_created_yet", required_bytes=1024, multiplier=2.5
    )
    assert ok is True
    assert free_bytes > 0
    assert needed_bytes == 2560

    # Absurdly huge requirement must return False cleanly.
    ok_huge, _, huge_needed = check_free_disk_space(
        tmp_path, required_bytes=10**18, multiplier=2.5
    )
    assert ok_huge is False
    assert huge_needed >= 2 * 10**18

    # Create a 2.3 MiB incompressible file and split at 1 MiB threshold.
    blob = tmp_path / "archive.bin"
    payload = os.urandom(int(2.3 * 1024 * 1024))
    blob.write_bytes(payload)
    full_sha = compute_file_sha256(blob)

    # Below threshold -> not split.
    no_split_files, was_split = split_archive_if_needed(blob, max_single_mib=5, split_size_mib=5)
    assert was_split is False
    assert no_split_files == [blob]

    # Above 1 MiB threshold -> split into 3 parts (.part001, .part002, .part003).
    parts, was_split = split_archive_if_needed(blob, max_single_mib=1, split_size_mib=1)
    assert was_split is True
    assert [p.name for p in parts] == [
        "archive.bin.part001",
        "archive.bin.part002",
        "archive.bin.part003",
    ]
    assert sum(p.stat().st_size for p in parts) == len(payload)

    checksums = tmp_path / "SHA256SUMS.txt"
    write_checksums_file(
        checksums,
        parts,
        full_archive_name=blob.name,
        full_archive_sha256=full_sha,
    )
    parsed = parse_checksums_file(checksums)
    assert set(parsed.keys()) == {
        "archive.bin.part001",
        "archive.bin.part002",
        "archive.bin.part003",
        "archive.bin",
    }
    assert parsed["archive.bin"] == full_sha
    for part in parts:
        assert parsed[part.name] == compute_file_sha256(part)

    rebuilt = tmp_path / "rebuilt.bin"
    reassemble_split_archive(parts, rebuilt)
    assert compute_file_sha256(rebuilt) == full_sha
    assert rebuilt.read_bytes() == payload


def test_scan_secret_patterns_all_rules_and_masking() -> None:
    tokens = {
        "openai_anthropic_key": _fake_sk(),
        "google_api_key": _fake_google_key(),
        "github_classic_token": _fake_ghp(),
        "github_fine_grained_pat": _fake_github_pat(),
        "slack_token": _fake_slack_token(),
        "telegram_bot_token": _fake_tg_token(),
        "aws_access_key_id": _fake_aws_key(),
        "lark_app_id": _fake_lark_id(),
        "huggingface_token": _fake_hf_token(),
        "jwt_token": _fake_jwt(),
        "pem_private_key": _fake_pem(),
        "url_credentials": _fake_url_creds(),
    }
    custom_word = "TopSecretProjectCodename"
    sample_text = "\n".join([*tokens.values(), f"mentioning {custom_word.lower()} here"])

    hits = scan_secret_patterns(sample_text, custom_denylist=[custom_word])
    detected_rules = {rule for rule, _ in hits}

    for expected_rule in tokens:
        assert expected_rule in detected_rules, f"Missing expected rule {expected_rule}"
    assert "custom_denylist" in detected_rules

    # CRITICAL: Raw secrets and raw custom denylist terms MUST NEVER appear in masked previews!
    for _rule, preview in hits:
        for raw_val in tokens.values():
            assert raw_val not in preview
        assert custom_word.lower() not in preview.lower()
        assert "SuperSecretPass99" not in preview

    # Scrubbing leaves zero hits.
    scrubbed, reasons = scrub_secret_patterns(sample_text, custom_denylist=[custom_word])
    assert len(reasons) >= len(tokens)
    assert scan_secret_patterns(scrubbed, custom_denylist=[custom_word]) == []


def test_adapter_registry_isolation_and_builtin_folder() -> None:
    # Default registry exposes built-in 'folder' cleanly without circular imports.
    assert "folder" in list_adapters()
    folder_adapter = get_adapter("folder")
    assert isinstance(folder_adapter, FolderAdapter)
    assert folder_adapter.adapter_id == "folder"

    # Isolated custom registry does not leak into global registry.
    class _StubAdapter(ArchiveAdapter):
        @property
        def adapter_id(self) -> str:
            return "stub"

        def discover(self, cfg: Any) -> DiscoverySummary:
            return DiscoverySummary(adapter_id="stub", source_dir=".")

        def build(
            self,
            cfg: Any,
            workdir: Path,
            output_dir: Path,
            progress_cb: Optional[Callable[..., None]] = None,
        ) -> BuildResult:
            raise NotImplementedError

        def audit(self, result: BuildResult, cfg: Any, workdir: Path) -> AuditReport:
            return AuditReport(passed=True)

        def verify_restore(
            self, result: BuildResult, cfg: Any, workdir: Path
        ) -> Optional[VerifyResult]:
            return VerifyResult(passed=True)

    reg = AdapterRegistry()
    assert reg.list_adapters() == []
    reg.register_adapter("stub", _StubAdapter)
    assert reg.list_adapters() == ["stub"]
    assert isinstance(reg.get_adapter("stub"), _StubAdapter)
    assert reg.unregister_adapter("stub") is True
    with pytest.raises(KeyError):
        reg.get_adapter("stub")


# ---------------------------------------------------------------------------
# 2. FolderAdapter tests
# ---------------------------------------------------------------------------


def test_folder_adapter_safety_excludes_and_deadmanignore(tmp_path: Path) -> None:
    src = tmp_path / "src_project"
    src.mkdir()

    # Safe files that MUST be included
    (src / "README.md").write_text("# Demo Project\n", encoding="utf-8")
    (src / "docs").mkdir()
    (src / "docs" / "notes.txt").write_text("Clean documentation.\n", encoding="utf-8")

    # Mandatory safety excludes that MUST ALWAYS be excluded (even if negated in .deadmanignore!)
    (src / ".git").mkdir()
    (src / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (src / "node_modules" / "pkg").mkdir(parents=True)
    (src / "node_modules" / "pkg" / "index.js").write_text("module.exports={}", encoding="utf-8")
    (src / "__pycache__").mkdir()
    (src / "__pycache__" / "mod.pyc").write_bytes(b"\x00\x01\x02")
    (src / ".venv" / "bin").mkdir(parents=True)
    (src / ".venv" / "bin" / "python").write_text("fake", encoding="utf-8")
    (src / "venv" / "lib").mkdir(parents=True)
    (src / "venv" / "lib" / "a.txt").write_text("fake", encoding="utf-8")
    (src / ".env").write_text(f"TOKEN={_fake_ghp()}\n", encoding="utf-8")
    (src / ".env.local").write_text("SECRET=1\n", encoding="utf-8")
    (src / "tls.pem").write_text(_fake_pem(), encoding="utf-8")
    (src / "server.key").write_text("private-key", encoding="utf-8")
    (src / "my_id_rsa_backup").write_text("ssh-key", encoding="utf-8")
    (src / "id_ed25519").write_text("ssh-key", encoding="utf-8")
    (src / "vault.dpapi").write_text("dpapi", encoding="utf-8")
    (src / "vault.sec").write_text("sec", encoding="utf-8")
    (src / "data.db-wal").write_bytes(b"walbytes")
    (src / "data.db-shm").write_bytes(b"shmbytes")
    (src / "data.db-journal").write_bytes(b"journalbytes")
    (src / ".DS_Store").write_bytes(b"ds")
    (src / "Thumbs.db").write_bytes(b"thumbs")

    # .deadmanignore rules (comments, dir patterns, globs, and attempt to un-ignore .env)
    (src / ".deadmanignore").write_text(
        "# Ignore logs and build cache\n"
        "*.log\n"
        "scratch_cache/\n"
        "/root_temp.txt\n"
        "!.env\n",
        encoding="utf-8",
    )
    (src / "app.log").write_text("log line", encoding="utf-8")
    (src / "docs" / "nested.log").write_text("nested log", encoding="utf-8")
    (src / "scratch_cache").mkdir()
    (src / "scratch_cache" / "junk.txt").write_text("junk", encoding="utf-8")
    (src / "root_temp.txt").write_text("excluded at root", encoding="utf-8")
    (src / "docs" / "root_temp.txt").write_text("kept in subdir", encoding="utf-8")
    (src / "extra_excluded.tmp").write_text("excluded via cfg", encoding="utf-8")

    cfg = _make_cfg(src, pii_mode="scan_only", exclude_globs=["*.tmp"])
    adapter = FolderAdapter()
    summary = adapter.discover(cfg)
    assert summary.adapter_id == "folder"
    assert summary.raw_metadata["deadmanignore_found"] is True

    workdir = tmp_path / "work"
    outdir = tmp_path / "out"
    result = adapter.build(cfg, workdir, outdir)
    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True
    assert report.total_hits == 0

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        names = set(zf.namelist())

    assert "README.md" in names
    assert "docs/notes.txt" in names
    assert "docs/root_temp.txt" in names
    # None of the excluded files may appear!
    for forbidden in (
        ".git/config",
        "node_modules/pkg/index.js",
        "__pycache__/mod.pyc",
        ".venv/bin/python",
        "venv/lib/a.txt",
        ".env",
        ".env.local",
        "tls.pem",
        "server.key",
        "my_id_rsa_backup",
        "id_ed25519",
        "vault.dpapi",
        "vault.sec",
        "data.db-wal",
        "data.db-shm",
        "data.db-journal",
        ".DS_Store",
        "Thumbs.db",
        "app.log",
        "docs/nested.log",
        "scratch_cache/junk.txt",
        "root_temp.txt",
        "extra_excluded.tmp",
    ):
        assert forbidden not in names

    # Verify default safety helper directly as well.
    assert is_default_safety_excluded(".env") is True
    assert is_default_safety_excluded("sub/.git/HEAD") is True
    assert is_default_safety_excluded("certs/api.key") is True
    assert is_default_safety_excluded("data/main.db-wal") is True
    assert is_default_safety_excluded("docs/readme.md") is False


def test_folder_adapter_blocks_symlink_escape(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src_safe"
    outside = tmp_path / "outside_secret"
    src.mkdir()
    outside.mkdir()

    (src / "good.txt").write_text("clean content", encoding="utf-8")
    secret_file = outside / "exfiltrate_me.txt"
    secret_file.write_text("EXTERNAL_SECRET_DATA", encoding="utf-8")
    outside_sub = outside / "ext_dir"
    outside_sub.mkdir()
    (outside_sub / "leak.txt").write_text("EXTERNAL_DIR_SECRET", encoding="utf-8")

    # Also test internal symlink targeting safety-excluded .env file!
    (src / ".env").write_text("ENV_SECRET_DO_NOT_LEAK=1\n", encoding="utf-8")

    file_link = src / "sneaky_file.txt"
    dir_link = src / "sneaky_dir"
    env_link = src / "innocent_alias.txt"

    symlink_supported = _try_symlink(file_link, secret_file)
    junction_created = False
    if symlink_supported:
        _try_symlink(dir_link, outside_sub, target_is_directory=True)
        _try_symlink(env_link, src / ".env")
    else:
        # Test a REAL Windows NTFS directory junction pointing outside source_dir!
        junction_created = _try_windows_junction(dir_link, outside_sub)
        # Also simulate a file symlink escape via ensure_within_root.
        file_link.write_text("placeholder", encoding="utf-8")
        orig_ensure = ensure_within_root

        def _fake_ensure(candidate: Path, root: Path) -> Path:
            if Path(candidate).name == "sneaky_file.txt":
                raise SecurityPathError("Simulated symlink escape outside source root")
            return orig_ensure(candidate, root)

        monkeypatch.setattr("astrbot_deadman.adapters.folder.ensure_within_root", _fake_ensure)

    cfg = _make_cfg(src, pii_mode="scan_only")
    adapter = FolderAdapter()
    summary = adapter.discover(cfg)
    assert any("sneaky_file.txt" in w for w in summary.warnings)
    assert "sneaky_file.txt" in summary.raw_metadata["blocked_symlinks"]
    if junction_created:
        assert "sneaky_dir" in summary.raw_metadata["blocked_symlinks"]

    result = adapter.build(cfg, tmp_path / "work", tmp_path / "out")
    assert "sneaky_file.txt" in result.stats["blocked_symlinks"]

    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        names = set(zf.namelist())
        assert "good.txt" in names
        assert "sneaky_file.txt" not in names
        assert "sneaky_dir/leak.txt" not in names
        assert "innocent_alias.txt" not in names
        for member in names:
            data = zf.read(member)
            assert b"EXTERNAL_SECRET_DATA" not in data
            assert b"EXTERNAL_DIR_SECRET" not in data
            assert b"ENV_SECRET_DO_NOT_LEAK" not in data


def test_folder_adapter_live_sqlite_wal_snapshot_and_verify(tmp_path: Path) -> None:
    src = tmp_path / "src_db"
    src.mkdir()
    db_file = src / "app.sqlite3"

    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA wal_autocheckpoint = 0")
        conn.execute("CREATE TABLE memories (id INTEGER PRIMARY KEY, content TEXT)")
        conn.execute("INSERT INTO memories (content) VALUES ('hello from live WAL')")
        conn.commit()

        cfg = _make_cfg(src, pii_mode="scan_only")
        adapter = FolderAdapter()
        workdir = tmp_path / "work"
        outdir = tmp_path / "out"

        result = adapter.build(cfg, workdir, outdir)
        report = adapter.audit(result, cfg, workdir)
        verify = adapter.verify_restore(result, cfg, workdir)
    finally:
        conn.close()

    assert result.stats["sqlite_count"] == 1
    assert report.passed is True
    assert report.scanned_sqlite_files == 1
    assert verify is not None and verify.passed is True
    assert verify.checks["sqlite_checked"] == 1

    # Extract and verify the live WAL row actually made it into the archived snapshot.
    extract_dir = tmp_path / "extracted_db"
    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        assert "app.sqlite3" in zf.namelist()
        assert "app.sqlite3-wal" not in zf.namelist()
        assert "app.sqlite3-shm" not in zf.namelist()
        zf.extract("app.sqlite3", extract_dir)

    snap_conn = sqlite3.connect(str(extract_dir / "app.sqlite3"))
    try:
        rows = snap_conn.execute("SELECT content FROM memories").fetchall()
        assert rows == [("hello from live WAL",)]
    finally:
        snap_conn.close()


def test_folder_adapter_scan_only_fails_closed_on_injected_secrets(tmp_path: Path) -> None:
    src = tmp_path / "src_leaky"
    src.mkdir()

    fake_ghp = _fake_ghp()
    fake_sk = _fake_sk()
    denylist_word = "PrivateFamilyNickname"

    (src / "notes.txt").write_text(f"gh token: {fake_ghp}\n", encoding="utf-8")
    (src / "config.json").write_text(
        json.dumps({"openai_key": fake_sk, "note": f"hello {denylist_word}"}),
        encoding="utf-8",
    )

    db_file = src / "store.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute("CREATE TABLE kv (k TEXT, v TEXT)")
        conn.execute("INSERT INTO kv VALUES ('token', ?)", (fake_sk,))
        conn.commit()
    finally:
        conn.close()

    cfg = _make_cfg(src, pii_mode="scan_only", custom_denylist=[denylist_word])
    adapter = FolderAdapter()
    workdir = tmp_path / "work"
    outdir = tmp_path / "out"

    result = adapter.build(cfg, workdir, outdir)
    assert result.redaction_manifest == []

    report = adapter.audit(result, cfg, workdir)
    assert report.passed is False
    assert report.total_hits >= 3

    secrets_gate = next(g for g in report.gates if g.gate_id == "secrets_and_denylist")
    assert secrets_gate.passed is False
    assert secrets_gate.hits >= 3

    # CRITICAL: Raw secrets MUST NOT leak into audit-report.json or AuditGateResult.samples!
    report_json = result.audit_report_path.read_text(encoding="utf-8")
    assert fake_ghp not in report_json
    assert fake_sk not in report_json
    assert denylist_word not in report_json
    assert denylist_word.lower() not in report_json.lower()


def test_folder_adapter_scrub_and_audit_cleans_text_json_and_sqlite(tmp_path: Path) -> None:
    src = tmp_path / "src_scrub"
    src.mkdir()

    fake_ghp = _fake_ghp()
    fake_sk = _fake_sk()
    fake_pem = _fake_pem()
    denylist_word = "UltraSecretAlias"
    fake_win_path = "C:\\" + "Users\\" + "example\\Documents\\vault"
    fake_unix_path = "/home/" + "example/projects/bot"

    (src / "secrets.txt").write_text(
        f"token={fake_ghp}\n"
        f"home={fake_win_path}\n"
        f"mention={denylist_word}\n"
        f"{fake_pem}\n",
        encoding="utf-8",
    )
    (src / "settings.json").write_text(
        json.dumps(
            {
                "provider": {"api_key": fake_sk, "work_dir": fake_unix_path},
                "owner_alias": denylist_word,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    db_file = src / "memory.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute("CREATE TABLE logs (id INTEGER PRIMARY KEY, msg TEXT)")
        conn.execute("INSERT INTO logs (msg) VALUES (?)", (f"api={fake_sk} user={denylist_word}",))
        conn.execute("INSERT INTO logs (msg) VALUES (?)", (f"path={fake_win_path}",))
        # Also test that a deleted row before snapshot + VACUUM leaves zero freelist residue.
        conn.execute("INSERT INTO logs (msg) VALUES (?)", (f"deleted={fake_ghp}",))
        conn.execute("DELETE FROM logs WHERE id = 3")
        # Also test WITHOUT ROWID table and standalone FTS5 table scrubbing.
        conn.execute("CREATE TABLE kv_norowid (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID")
        conn.execute("INSERT INTO kv_norowid VALUES ('tok', ?)", (fake_ghp,))
        conn.execute("CREATE VIRTUAL TABLE docs_fts USING fts5(title, body)")
        conn.execute(
            "INSERT INTO docs_fts (title, body) VALUES (?, ?)",
            ("note", f"secret {fake_sk} {denylist_word}"),
        )
        conn.commit()
    finally:
        conn.close()

    cfg = _make_cfg(
        src,
        pii_mode="scrub_and_audit",
        custom_denylist=[denylist_word],
        language="zh",
    )
    adapter = FolderAdapter()
    workdir = tmp_path / "work"
    outdir = tmp_path / "out"

    result = adapter.build(cfg, workdir, outdir)
    assert len(result.redaction_manifest) >= 5

    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True
    assert report.total_hits == 0

    verify = adapter.verify_restore(result, cfg, workdir)
    assert verify is not None and verify.passed is True

    # Confirm raw bytes of every archived file (including SQLite DB pages!) contain zero leaks.
    with zipfile.ZipFile(result.primary_archive, "r") as zf:
        for member in zf.namelist():
            raw_bytes = zf.read(member)
            for forbidden in (
                fake_ghp.encode(),
                fake_sk.encode(),
                denylist_word.encode(),
                b"MIIEFAKEKEYDATA",
                fake_win_path.encode(),
                fake_unix_path.encode(),
            ):
                assert forbidden not in raw_bytes, f"Residual secret found in {member}"

    # Confirm RESTORE-GUIDE.md lists redaction locations with ZERO raw secret values.
    guide = result.restore_guide_path.read_text(encoding="utf-8")
    assert "settings.json" in guide
    assert "provider.api_key" in guide
    assert "memory.db" in guide
    for leaked in (fake_ghp, fake_sk, denylist_word, "MIIEFAKEKEYDATA"):
        assert leaked not in guide


def test_folder_adapter_split_archive_dual_checksums_and_verify_restore(tmp_path: Path) -> None:
    src = tmp_path / "src_large"
    src.mkdir()
    # 2.3 MiB random binary payload -> incompressible so ZIP exceeds 1 MiB split threshold!
    (src / "dataset.bin").write_bytes(os.urandom(int(2.3 * 1024 * 1024)))
    (src / "info.txt").write_text("clean metadata\n", encoding="utf-8")

    cfg = _make_cfg(
        src,
        pii_mode="scan_only",
        language="zh",
        max_single_mib=1,
        split_size_mib=1,
    )
    adapter = FolderAdapter()
    workdir = tmp_path / "work"
    outdir = tmp_path / "out"

    result = adapter.build(cfg, workdir, outdir)
    assert result.is_split is True
    part_files = [p for p in result.artifacts if ".part" in p.name]
    assert len(part_files) >= 3
    assert part_files[0].name.endswith(".zip.part001")
    assert part_files[1].name.endswith(".zip.part002")

    # Unsplit archive file should not remain duplicated alongside parts in outdir.
    assert not (outdir / cfg.archive.archive_name).exists()

    # Verify dual SHA256SUMS.txt (every part + full reassembled archive hash).
    sums = parse_checksums_file(result.checksums_path)
    for pf in part_files:
        assert pf.name in sums
        assert sums[pf.name] == compute_file_sha256(pf)
    assert cfg.archive.archive_name in sums
    assert sums[cfg.archive.archive_name] == result.stats["full_archive_sha256"]

    # Audit & verify_restore both reassemble parts and verify 100%.
    report = adapter.audit(result, cfg, workdir)
    assert report.passed is True
    assert report.scanned_files == 2

    verify = adapter.verify_restore(result, cfg, workdir)
    assert verify is not None
    assert verify.passed is True
    assert verify.checks["reassembled"] is True
    assert verify.checks["checksums_matched"] is True
    assert verify.checks["zip_crc_ok"] is True
    assert verify.checks["extracted_files"] == 2

    # Tampering with a part must make verify_restore fail closed.
    raw = part_files[1].read_bytes()
    part_files[1].write_bytes(raw[:-1] + bytes([raw[-1] ^ 0xFF]))
    tampered_verify = adapter.verify_restore(result, cfg, workdir)
    assert tampered_verify is not None
    assert tampered_verify.passed is False
    assert any("SHA-256 mismatch" in err for err in tampered_verify.errors)


def test_folder_adapter_bilingual_restore_guide_and_encryption_mode(tmp_path: Path) -> None:
    src = tmp_path / "src_guide"
    src.mkdir()
    (src / "hello.txt").write_text("clean bilingual archive test\n", encoding="utf-8")

    # 1. Chinese unencrypted guide
    cfg_zh = _make_cfg(src, pii_mode="scan_only", language="zh", encryption_enabled=False)
    adapter = FolderAdapter()
    res_zh = adapter.build(cfg_zh, tmp_path / "w_zh", tmp_path / "o_zh")
    guide_zh = res_zh.restore_guide_path.read_text(encoding="utf-8")
    assert "恢复指南" in guide_zh
    assert "Get-FileHash" in guide_zh
    assert "sha256sum" in guide_zh
    assert "decrypt_archive.py" not in guide_zh

    # 2. English encrypted + split guide & full AEAD round-trip
    (src / "random.bin").write_bytes(os.urandom(int(1.4 * 1024 * 1024)))
    passphrase = "Correct-Horse-Battery-Staple-2026!"
    store = _MemorySecretStore({"archive_passphrase": passphrase})

    cfg_en = _make_cfg(
        src,
        pii_mode="scan_only",
        language="en",
        max_single_mib=1,
        split_size_mib=1,
        encryption_enabled=True,
    )
    enc_adapter = FolderAdapter(secret_store=store)
    res_en = enc_adapter.build(cfg_en, tmp_path / "w_en", tmp_path / "o_en")

    assert res_en.encrypted is True
    assert res_en.is_split is True
    assert (tmp_path / "o_en" / "decrypt_archive.py").is_file()

    guide_en = res_en.restore_guide_path.read_text(encoding="utf-8")
    assert "Generic Folder Archive Restore Guide" in guide_en
    assert "Get-FileHash" in guide_en
    assert "sha256sum" in guide_en
    assert "copy /b" in guide_en
    assert "cat " in guide_en
    assert "decrypt_archive.py" in guide_en
    # Passphrase must NEVER appear in RESTORE-GUIDE.md or audit report!
    assert passphrase not in guide_en
    assert passphrase not in res_en.audit_report_path.read_text(encoding="utf-8")

    # Audit and verify_restore succeed with passphrase, and fail closed without passphrase.
    enc_report = enc_adapter.audit(res_en, cfg_en, tmp_path / "w_en")
    assert enc_report.passed is True
    enc_verify = enc_adapter.verify_restore(res_en, cfg_en, tmp_path / "w_en")
    assert enc_verify is not None and enc_verify.passed is True
    assert enc_verify.checks["reassembled"] is True
    assert enc_verify.checks["decrypted"] is True

    no_pass_adapter = FolderAdapter(secret_store=_MemorySecretStore())
    no_pass_verify = no_pass_adapter.verify_restore(res_en, cfg_en, tmp_path / "w_en")
    assert no_pass_verify is not None and no_pass_verify.passed is False


def test_folder_adapter_disk_space_guard_raises_enospc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src_disk"
    src.mkdir()
    (src / "a.txt").write_text("hello", encoding="utf-8")

    monkeypatch.setattr(
        "astrbot_deadman.adapters.folder.check_free_disk_space",
        lambda _dir, _req, multiplier=2.5: (False, 100, 10_000),
    )

    cfg = _make_cfg(src)
    with pytest.raises(DiskSpaceError):
        FolderAdapter().build(cfg, tmp_path / "work", tmp_path / "out")
