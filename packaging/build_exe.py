#!/usr/bin/env python3
"""Build helper for the standalone PyInstaller Windows executable."""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
from pathlib import Path
from typing import Sequence

PACKAGING_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGING_DIR.parent
SPEC_PATH = PACKAGING_DIR / "astrbot_deadman.spec"
ICON_PATH = PACKAGING_DIR / "icon.ico"
DEFAULT_EXE_NAME = "astrbot-deadman-windows-x64"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_icon(*, force: bool = False) -> Path:
    """Ensure ``packaging/icon.ico`` exists (generating it from ``favicon.svg`` if needed)."""
    if force or not ICON_PATH.is_file():
        from generate_icon import generate_icon

        generate_icon(ICON_PATH)
    return ICON_PATH


def build_executable(
    *,
    distpath: Path,
    workpath: Path,
    exe_name: str = DEFAULT_EXE_NAME,
    clean: bool = True,
    regenerate_icon: bool = False,
) -> Path:
    """Run PyInstaller against ``packaging/astrbot_deadman.spec`` and return the output binary."""
    if str(PACKAGING_DIR) not in sys.path:
        sys.path.insert(0, str(PACKAGING_DIR))
    ensure_icon(force=regenerate_icon)

    distpath = distpath.resolve()
    workpath = workpath.resolve()
    distpath.mkdir(parents=True, exist_ok=True)
    workpath.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--distpath",
        str(distpath),
        "--workpath",
        str(workpath),
    ]
    if clean:
        cmd.append("--clean")
    cmd.append(str(SPEC_PATH))

    env = dict(os.environ)
    env["ASTRBOT_DEADMAN_EXE_NAME"] = exe_name

    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"PyInstaller failed with exit code {proc.returncode}")

    suffix = ".exe" if sys.platform.startswith("win") else ""
    artifact = distpath / f"{exe_name}{suffix}"
    if not artifact.is_file():
        raise FileNotFoundError(f"Expected built executable not found: {artifact}")
    return artifact


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build the standalone astrbot-deadman PyInstaller executable."
    )
    parser.add_argument(
        "--distpath",
        type=Path,
        default=REPO_ROOT / "dist",
        help="Directory where the standalone executable will be placed.",
    )
    parser.add_argument(
        "--workpath",
        type=Path,
        default=REPO_ROOT / "build" / "pyinstaller",
        help="Temporary PyInstaller build work directory.",
    )
    parser.add_argument(
        "--name",
        default=DEFAULT_EXE_NAME,
        help=f"Output binary stem (default: {DEFAULT_EXE_NAME}).",
    )
    parser.add_argument(
        "--no-clean",
        action="store_true",
        help="Reuse existing PyInstaller build cache.",
    )
    parser.add_argument(
        "--regenerate-icon",
        action="store_true",
        help="Force regeneration of packaging/icon.ico from favicon.svg.",
    )
    args = parser.parse_args(argv)

    artifact = build_executable(
        distpath=args.distpath,
        workpath=args.workpath,
        exe_name=args.name,
        clean=not bool(args.no_clean),
        regenerate_icon=bool(args.regenerate_icon),
    )
    size_bytes = artifact.stat().st_size
    size_mib = size_bytes / (1024 * 1024)
    sha256 = _sha256_file(artifact)
    print(f"Built:   {artifact}")
    print(f"Size:    {size_bytes:,} bytes ({size_mib:.2f} MiB)")
    print(f"SHA-256: {sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
