#!/usr/bin/env python3
"""Fast pure-stdlib repository scanner for personal leaks, paths, and real credentials.

Scans tracked and non-ignored source files (respecting .gitignore) and exits non-zero
if any hardcoded secrets, OS user paths, or personal/environment identifiers are found.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Sequence, Set, Tuple

# Safe placeholder usernames permitted in documentation and unit test fixtures.
ALLOWED_PLACEHOLDER_USERS: Set[str] = {
    "admin",
    "alice",
    "bob",
    "charlie",
    "default",
    "demo",
    "example",
    "name",
    "owner",
    "public",
    "runner",
    "test",
    "testuser",
    "user",
    "username",
    "your-user",
    "your_user",
    "yourname",
}

# Binary file extensions to skip quickly.
BINARY_EXTENSIONS: Set[str] = {
    ".7z",
    ".bin",
    ".bmp",
    ".db",
    ".dll",
    ".doc",
    ".docx",
    ".dpapi",
    ".enc",
    ".exe",
    ".gif",
    ".gz",
    ".ico",
    ".jpeg",
    ".jpg",
    ".mp3",
    ".mp4",
    ".ogg",
    ".otf",
    ".pdf",
    ".png",
    ".pyc",
    ".pyd",
    ".pyo",
    ".so",
    ".sqlite",
    ".sqlite3",
    ".tar",
    ".ttf",
    ".wav",
    ".webp",
    ".whl",
    ".woff",
    ".woff2",
    ".zip",
}

FALLBACK_SKIP_DIRS: Set[str] = {
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "htmlcov",
    "node_modules",
    "output",
    "state",
}

IGNORE_PRAGMA_MARKERS: Tuple[str, ...] = (
    "leak-check: ignore",
    "leak-check:ignore",
)

# SHA-256 prefixes (16 hex chars) of normalized personal/dev-environment identifiers.
# Hashed so no private strings ever exist in plaintext inside the public repository.
_HASHED_PERSONAL_DIGESTS: Set[str] = {
    "cd2df529803e15ba",
    "29aba3d00f46bfda",
    "b30d236cbdccb8bb",
    "f69a7463fac0f539",
}

# Secret token regex rules (prefixes split cleanly so this file never self-triggers).
TOKEN_RULES: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    (
        "github-classic-pat",
        re.compile(r"\b" + "gh" + r"p_[A-Za-z0-9]{20,}\b"),
        "Possible GitHub classic personal access token",
    ),
    (
        "github-fine-grained-pat",
        re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}\b"),
        "Possible GitHub fine-grained personal access token",
    ),
    (
        "github-oauth-token",
        re.compile(r"\b" + "gh" + r"[ousr]_[A-Za-z0-9]{20,}\b"),
        "Possible GitHub OAuth/server/refresh token",
    ),
    (
        "api-secret-sk",
        re.compile(r"\b" + "sk" + r"-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
        "Possible API secret key (sk-*)",
    ),
    (
        "google-api-key",
        re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_-]{35}\b"),
        "Possible Google API key",
    ),
    (
        "aws-access-key",
        re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b"),
        "Possible AWS access key ID",
    ),
    (
        "slack-token",
        re.compile(r"\b" + "xo" + r"x[baprs]-[0-9A-Za-z-]{10,}\b"),
        "Possible Slack token",
    ),
    (
        "telegram-bot-token",
        re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
        "Possible Telegram bot token",
    ),
    (
        "private-key-pem",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?" + "PRIVATE" + r" KEY-----"),
        "Private key PEM header detected",
    ),
    (
        "discord-webhook",
        re.compile(r"discord(?:app)?\.com/api/webhooks/\d{10,}/[A-Za-z0-9_-]{20,}"),
        "Possible Discord webhook URL with secret token",
    ),
    (
        "slack-webhook",
        re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"),
        "Possible Slack incoming webhook URL",
    ),
    (
        "feishu-webhook",
        re.compile(r"open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9-]{20,}"),
        "Possible Feishu webhook URL with secret",
    ),
    (
        "dingtalk-webhook",
        re.compile(r"oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9]{20,}"),
        "Possible DingTalk webhook URL with secret",
    ),
    (
        "wecom-webhook",
        re.compile(r"qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9-]{20,}"),
        "Possible WeCom webhook URL with secret",
    ),
)

# OS user home path patterns capturing the username segment.
USER_PATH_RULES: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    (
        "windows-user-path",
        re.compile(r"(?i)[A-Za-z]:(?:\\+|/)Users(?:\\+|/)([A-Za-z0-9._-]+)"),
        "Hardcoded Windows user home path",
    ),
    (
        "macos-user-path",
        re.compile(r"(?<![A-Za-z0-9_])/Users/([A-Za-z0-9._-]+)"),
        "Hardcoded macOS user home path",
    ),
    (
        "linux-user-path",
        re.compile(r"(?<![A-Za-z0-9_])/home/([A-Za-z0-9._-]+)"),
        "Hardcoded Linux user home path",
    ),
)

_ASCII_WORD_RE = re.compile(r"[a-z0-9]+")
_ASCII_IDENT_RE = re.compile(r"[a-z0-9_]+")
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]{2,}")


@dataclass(frozen=True)
class Finding:
    """Single leak/secret scan finding (never retains raw secret payloads)."""

    path: str
    line_no: int
    rule_id: str
    message: str


def _sha256_prefix(term: str) -> str:
    return hashlib.sha256(term.encode("utf-8")).hexdigest()[:16]


def _iter_normalized_tokens(line: str) -> Iterable[str]:
    lowered = line.lower()
    seen: Set[str] = set()
    for pattern in (_ASCII_IDENT_RE, _ASCII_WORD_RE):
        for match in pattern.findall(lowered):
            if match not in seen:
                seen.add(match)
                yield match
    for run in _CJK_RUN_RE.findall(line):
        if run not in seen:
            seen.add(run)
            yield run
        run_len = len(run)
        for window in (2, 3, 4):
            if run_len >= window:
                for idx in range(run_len - window + 1):
                    gram = run[idx : idx + window]
                    if gram not in seen:
                        seen.add(gram)
                        yield gram


def _is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
    except OSError:
        return True
    return b"\x00" in chunk


def _collect_repo_files(root: Path, all_files: bool = False) -> List[Path]:
    """Return candidate files inside root using git index + non-ignored files."""
    if not all_files and (root / ".git").exists():
        try:
            proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(root),
                    "ls-files",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                    "-z",
                ],
                check=True,
                capture_output=True,
            )
            raw_entries = proc.stdout.split(b"\x00")
            files: List[Path] = []
            for entry in raw_entries:
                if not entry:
                    continue
                rel = entry.decode("utf-8", errors="surrogateescape")
                candidate = root / rel
                if candidate.is_file():
                    files.append(candidate)
            return sorted(files)
        except (OSError, subprocess.SubprocessError):
            pass

    discovered: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in FALLBACK_SKIP_DIRS and not d.endswith(".egg-info")
        ]
        base = Path(dirpath)
        for filename in filenames:
            candidate = base / filename
            if candidate.is_file():
                discovered.append(candidate)
    return sorted(discovered)


def _load_extra_denylist(root: Path, denylist_path: Path | None) -> List[str]:
    terms: List[str] = []

    env_raw = os.environ.get("DEADMAN_LEAK_DENYLIST", "")
    if env_raw:
        for item in env_raw.split(","):
            cleaned = item.strip()
            if cleaned:
                terms.append(cleaned)

    candidate_files: List[Path] = []
    default_local = root / ".leak-denylist.local"
    if default_local.is_file():
        candidate_files.append(default_local)
    if denylist_path is not None and denylist_path.is_file():
        candidate_files.append(denylist_path)

    for path in candidate_files:
        try:
            for raw_line in path.read_text(encoding="utf-8").splitlines():
                cleaned = raw_line.strip()
                if cleaned and not cleaned.startswith("#"):
                    terms.append(cleaned)
        except OSError:
            continue

    return terms


def scan_text(
    text: str,
    rel_path: str,
    extra_denylist: Sequence[str] = (),
) -> List[Finding]:
    """Scan text content and return all leak findings."""
    findings: List[Finding] = []
    lowered_extra = [(term, term.lower()) for term in extra_denylist if term.strip()]

    for line_no, line in enumerate(text.splitlines(), start=1):
        # 1. Hashed personal/environment denylist (never skippable via pragma).
        for token in _iter_normalized_tokens(line):
            if _sha256_prefix(token) in _HASHED_PERSONAL_DIGESTS:
                findings.append(
                    Finding(
                        path=rel_path,
                        line_no=line_no,
                        rule_id="personal-identifier",
                        message="Matched protected personal/environment denylist digest",
                    )
                )
                break

        # 2. Explicit custom denylist (never skippable via pragma).
        line_lower = line.lower()
        for _orig, term_lower in lowered_extra:
            if term_lower in line_lower:
                findings.append(
                    Finding(
                        path=rel_path,
                        line_no=line_no,
                        rule_id="custom-denylist",
                        message="Matched custom local denylist entry",
                    )
                )
                break

        # Skip generic token/path patterns on explicitly annotated test fixture lines.
        if any(marker in line for marker in IGNORE_PRAGMA_MARKERS):
            continue

        # 3. Real credential & webhook token rules.
        for rule_id, pattern, description in TOKEN_RULES:
            if pattern.search(line):
                findings.append(
                    Finding(
                        path=rel_path,
                        line_no=line_no,
                        rule_id=rule_id,
                        message=description,
                    )
                )

        # 4. Hardcoded OS user home path rules.
        for rule_id, pattern, description in USER_PATH_RULES:
            for match in pattern.finditer(line):
                username = match.group(1).strip().lower()
                if username not in ALLOWED_PLACEHOLDER_USERS:
                    findings.append(
                        Finding(
                            path=rel_path,
                            line_no=line_no,
                            rule_id=rule_id,
                            message=f"{description} (non-placeholder username)",
                        )
                    )

    return findings


def scan_repository(
    root: Path,
    extra_denylist: Sequence[str] = (),
    all_files: bool = False,
) -> Tuple[int, List[Finding]]:
    """Scan all candidate text files in root and return (scanned_count, findings)."""
    files = _collect_repo_files(root, all_files=all_files)
    scanned = 0
    all_findings: List[Finding] = []

    for path in files:
        if _is_binary_file(path):
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned += 1
        rel_path = path.relative_to(root).as_posix()
        all_findings.extend(scan_text(content, rel_path=rel_path, extra_denylist=extra_denylist))

    return scanned, all_findings


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan repository source files for personal leaks, paths, and real credentials."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory to scan (default: repo root).",
    )
    parser.add_argument(
        "--denylist",
        type=Path,
        default=None,
        help="Optional newline-delimited personal denylist file.",
    )
    parser.add_argument(
        "--all-files",
        action="store_true",
        help="Walk directory tree instead of using git ls-files.",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    extra_terms = _load_extra_denylist(root, args.denylist)
    scanned, findings = scan_repository(root, extra_denylist=extra_terms, all_files=args.all_files)

    if findings:
        for item in findings:
            print(f"{item.path}:{item.line_no}: [{item.rule_id}] {item.message}", file=sys.stderr)
        print(
            f"FAIL: scanned {scanned} files and found {len(findings)} potential leak(s).",
            file=sys.stderr,
        )
        return 1

    print(f"OK: scanned {scanned} files with 0 leak findings.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
