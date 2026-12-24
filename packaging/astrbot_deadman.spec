# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-file specification for standalone Windows astrbot-deadman EXE."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_submodules

SPEC_DIR = Path(SPECPATH).resolve()
REPO_ROOT = SPEC_DIR.parent
SRC_DIR = REPO_ROOT / "src"
PKG_DIR = SRC_DIR / "astrbot_deadman"

# Read version cleanly from __init__.py so embedded Windows metadata never drifts.
_init_text = (PKG_DIR / "__init__.py").read_text(encoding="utf-8")
_ver_match = re.search(r'__version__\s*=\s*"([^"]+)"', _init_text)
APP_VERSION = _ver_match.group(1) if _ver_match else "1.1.1"
_ver_parts = [int(p) for p in re.findall(r"\d+", APP_VERSION)[:4]]
while len(_ver_parts) < 4:
    _ver_parts.append(0)
VERSION_TUPLE = tuple(_ver_parts[:4])

OUTPUT_NAME = os.environ.get("ASTRBOT_DEADMAN_EXE_NAME", "astrbot-deadman-windows-x64").strip()
ICON_PATH = SPEC_DIR / "icon.ico"

def _collect_static_datas(
    src_root: Path,
    dest_root: str,
    *,
    allowed_py_names: frozenset[str] = frozenset(),
) -> list[tuple[str, str]]:
    """Collect runtime static files recursively, excluding __pycache__, *.pyc, and *.py."""
    collected: list[tuple[str, str]] = []
    for path in sorted(src_root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(src_root)
        if "__pycache__" in rel.parts:
            continue
        suffix = path.suffix.lower()
        if suffix in {".pyc", ".pyo"}:
            continue
        if suffix == ".py" and path.name not in allowed_py_names:
            continue
        rel_parent = rel.parent.as_posix()
        dest_dir = dest_root if rel_parent == "." else f"{dest_root}/{rel_parent}"
        collected.append((str(path), dest_dir))
    return collected


# Bundle static runtime assets into top-level _MEIPASS paths matching bundle_asset_path().
datas = [
    *_collect_static_datas(PKG_DIR / "web" / "ui", "web/ui"),
    *_collect_static_datas(
        PKG_DIR / "templates",
        "templates",
        allowed_py_names=frozenset({"standalone_decrypt.py"}),
    ),
    (
        str(PKG_DIR / "adapters" / "astrbot" / "plugin_rules" / "*.json"),
        "adapters/astrbot/plugin_rules",
    ),
    (str(PKG_DIR / "crypto" / "standalone_decrypt.py"), "crypto"),
]
for _notice_name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
    _notice_path = REPO_ROOT / _notice_name
    if _notice_path.is_file():
        datas.append((str(_notice_path), "."))
binaries = []
hiddenimports = sorted(
    set(
        collect_submodules("astrbot_deadman")
        + [
            "astrbot_deadman.adapters.astrbot",
            "astrbot_deadman.adapters.folder",
            "cryptography",
            "cryptography.hazmat.primitives.ciphers.aead",
            "cryptography.hazmat.primitives.kdf.scrypt",
            "cryptography.hazmat.backends.openssl",
            "nacl",
            "nacl.encoding",
            "nacl.public",
            "nacl.bindings",
            "_cffi_backend",
            "yaml",
        ]
    )
)

for optional_pkg in ("cryptography", "nacl"):
    pkg_datas, pkg_bins, pkg_hidden = collect_all(optional_pkg)
    datas += pkg_datas
    binaries += pkg_bins
    hiddenimports += pkg_hidden

hiddenimports = sorted(set(hiddenimports))

version_info = None
if sys.platform.startswith("win"):
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo,
        StringFileInfo,
        StringStruct,
        StringTable,
        VarFileInfo,
        VarStruct,
        VSVersionInfo,
    )

    version_info = VSVersionInfo(
        ffi=FixedFileInfo(
            filevers=VERSION_TUPLE,
            prodvers=VERSION_TUPLE,
            mask=0x3F,
            flags=0x0,
            OS=0x40004,
            fileType=0x1,
            subtype=0x0,
            date=(0, 0),
        ),
        kids=[
            StringFileInfo(
                [
                    StringTable(
                        "040904B0",
                        [
                            StringStruct("CompanyName", "astrbot-deadman"),
                            StringStruct(
                                "FileDescription",
                                "AstrBot Deadman - Cross-Platform Dead-Man's Switch Engine",
                            ),
                            StringStruct("FileVersion", APP_VERSION),
                            StringStruct("InternalName", "astrbot-deadman"),
                            StringStruct("LegalCopyright", "MIT License"),
                            StringStruct("OriginalFilename", f"{OUTPUT_NAME}.exe"),
                            StringStruct("ProductName", "AstrBot Deadman"),
                            StringStruct("ProductVersion", APP_VERSION),
                        ],
                    )
                ]
            ),
            VarFileInfo([VarStruct("Translation", [1033, 1200])]),
        ],
    )

a = Analysis(
    [str(SPEC_DIR / "entrypoint.py")],
    pathex=[str(SRC_DIR)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "pytest",
        "_pytest",
        "ruff",
        "tkinter",
        "_tkinter",
        "matplotlib",
        "numpy",
        "scipy",
        "PIL",
    ],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=OUTPUT_NAME,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON_PATH) if ICON_PATH.is_file() else None,
    version=version_info,
)
