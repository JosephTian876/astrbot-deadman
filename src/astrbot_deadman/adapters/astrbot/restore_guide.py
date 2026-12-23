"""Bilingual RESTORE-GUIDE.md generator for sanitized AstrBot continuity archives.

Produces a clear, self-contained restoration manual (``zh`` or ``en`` with a
bilingual header) dynamically populated from ``DiscoverySummary``,
``List[RedactionEntry]``, and ``BuildResult``/artifact metadata.

Zero raw credentials, API keys, passphrases, or non-whitelisted private group
identifiers are ever written into the generated guide.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple, Union

from astrbot_deadman.adapters.astrbot.auditor import (
    UNIVERSAL_SECRET_PATTERNS,
    mask_sensitive,
)
from astrbot_deadman.adapters.astrbot.umo import mask_private_id
from astrbot_deadman.core.models import (
    PRIVATE_CHAT_POLICIES,
    BuildResult,
    DiscoveredGroup,
    DiscoveredPlugin,
    DiscoveredPrivateChat,
    DiscoverySummary,
    PrivateChatPolicy,
    RedactionEntry,
    format_utc_datetime,
    utc_now,
)

_SPLIT_PART_SUFFIX_RE = re.compile(r"\.part\d+$", re.IGNORECASE)
_ENC_SPLIT_PART_RE = re.compile(r"^(.+)\.part(\d+)\.enc$", re.IGNORECASE)
_VERSION_MAJOR_MINOR_RE = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?")


def _normalize_language(language: str) -> str:
    norm = (language or "zh").strip().lower()
    if norm.startswith("zh"):
        return "zh"
    if norm.startswith("en"):
        return "en"
    raise ValueError(f"Unsupported restore guide language: {language!r} (expected 'zh' or 'en').")


def _escape_md_cell(value: str) -> str:
    """Escape Markdown table separators and collapse newlines safely."""
    cleaned = _sanitize_display_text(value)
    return (
        cleaned.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r\n", " ")
        .replace("\n", " ")
    )


def _sanitize_display_text(value: str) -> str:
    """Defense-in-depth guard ensuring no accidental secret token pattern is rendered."""
    text = str(value)
    for _rule_id, pattern in UNIVERSAL_SECRET_PATTERNS:
        text = pattern.sub(lambda m: mask_sensitive(m.group(0)), text)
    return text


def _parse_version_parts(version: Optional[str]) -> Tuple[str, Optional[str], Optional[str]]:
    """Return (clean_version, major_minor, next_minor_label)."""
    if not version or not version.strip() or version.strip().lower() == "unknown":
        return "unknown", None, None
    clean = version.strip().lstrip("vV")
    match = _VERSION_MAJOR_MINOR_RE.match(clean)
    if not match:
        return clean, None, None
    major = int(match.group(1))
    minor = int(match.group(2))
    return clean, f"{major}.{minor}", f"{major}.{minor + 1}+"


def _classify_artifacts(
    artifact_names: Sequence[str],
    primary_archive_name: str,
    is_split: bool,
    encrypted: bool,
) -> Tuple[List[str], List[str], str, str, bool]:
    """Derive split part names, encrypted target names, and reassembly order.

    Returns:
        (part_names, encrypted_files, reassembled_name, final_zip_name, decrypt_before_merge)
    """
    names = [Path(str(a)).name for a in artifact_names if str(a).strip()]

    # Case 1: Encrypted per-part files like backup.zip.part001.enc, backup.zip.part002.enc
    enc_parts = [n for n in names if _ENC_SPLIT_PART_RE.match(n)]
    if enc_parts:
        plain_parts = [n[:-4] for n in enc_parts]
        reassembled = _SPLIT_PART_SUFFIX_RE.sub("", plain_parts[0])
        return plain_parts, enc_parts, reassembled, reassembled, True

    # Case 2: Split parts like backup.zip.part001 or backup.zip.enc.part001
    split_parts = [n for n in names if _SPLIT_PART_SUFFIX_RE.search(n)]
    if split_parts:
        reassembled = _SPLIT_PART_SUFFIX_RE.sub("", split_parts[0])
        if encrypted or reassembled.lower().endswith(".enc"):
            enc_target = (
                reassembled if reassembled.lower().endswith(".enc") else f"{reassembled}.enc"
            )
            final_zip = enc_target[:-4] if enc_target.lower().endswith(".enc") else reassembled
            return split_parts, [enc_target], reassembled, final_zip, False
        return split_parts, [], reassembled, reassembled, False

    # Case 3: Single file (possibly encrypted) or fallback when explicit artifact list omitted
    base_name = primary_archive_name.strip() or "continuity-backup.zip"
    if encrypted:
        enc_files = [n for n in names if n.lower().endswith(".enc")]
        if enc_files:
            enc_primary = enc_files[0]
            final_zip = enc_primary[:-4] if enc_primary.lower().endswith(".enc") else base_name
        else:
            enc_primary = base_name if base_name.lower().endswith(".enc") else f"{base_name}.enc"
            final_zip = enc_primary[:-4]
        if is_split:
            fallback_parts = [f"{final_zip}.part001", f"{final_zip}.part002"]
            return fallback_parts, [f"{p}.enc" for p in fallback_parts], final_zip, final_zip, True
        return [], [enc_primary], final_zip, final_zip, False

    if is_split:
        fallback_parts = [f"{base_name}.part001", f"{base_name}.part002"]
        return fallback_parts, [], base_name, base_name, False

    return [], [], base_name, base_name, False


def _format_copy_b_command(part_names: Sequence[str], target_name: str) -> str:
    joined = "+".join(f'"{p}"' for p in part_names)
    return f'copy /b {joined} "{target_name}"'


def _format_cat_command(part_names: Sequence[str], target_name: str) -> str:
    joined = " ".join(f'"{p}"' for p in part_names)
    return f'cat {joined} > "{target_name}"'


def _render_overview_section(
    *,
    sec_num: int,
    lang: str,
    bot_name: str,
    brand_name: str,
    clean_version: str,
    major_minor: Optional[str],
    next_minor: Optional[str],
    final_zip_name: str,
    is_split: bool,
    part_count: int,
    encrypted: bool,
    generated_at: str,
    archive_sha256: Optional[str],
) -> List[str]:
    docker_tag = (
        f"soulter/astrbot:v{clean_version}"
        if clean_version != "unknown"
        else "soulter/astrbot:latest"
    )
    mm_label = f"{major_minor}.x" if major_minor else "X.Y.x"
    future_label = next_minor or "X.(Y+1)+"

    lines: List[str] = []
    if lang == "zh":
        mode_split = f"分卷压缩（共 {part_count} 个分卷）" if is_split else "单文件 ZIP 归档"
        mode_enc = (
            "AEAD 加密模式（`aes256gcm-scrypt-v1`）"
            if encrypted
            else "未加密脱敏归档（公开可恢复）"
        )
        lines.extend(
            [
                f"## {sec_num}. 归档总览与 AstrBot 版本锁定",
                "",
                "| 项目 | 说明 |",
                "| :--- | :--- |",
                f"| 生成工具 | `{_escape_md_cell(brand_name)}` |",
                f"| 目标机器人 | `{_escape_md_cell(bot_name)}` |",
                f"| 生成时间 (UTC) | `{_escape_md_cell(generated_at)}` |",
                f"| AstrBot 精确版本 | `{_escape_md_cell(clean_version)}` |",
                f"| 推荐 Docker 镜像标签 | `{docker_tag}` |",
                f"| 归档结构 | {mode_split}（目标文件：`{final_zip_name}`） |",
                f"| 加密状态 | {mode_enc} |",
            ]
        )
        if archive_sha256:
            lines.append(f"| 归档 SHA-256 | `{_escape_md_cell(archive_sha256)}` |")
        lines.extend(
            [
                "",
                (
                    f"> **版本锁定警告（AstrBot `X.Y` 主次版本校验）**："
                    f"AstrBot 内置的备份导入功能会校验备份归档与当前运行实例的主次版本"
                    f"（`{mm_label}`）。"
                    f"最稳妥的方式是使用与备份完全一致的镜像 `{docker_tag}` "
                    "完成导入后再升级。"
                ),
                "",
                f"### 若未来在 AstrBot `{future_label}` 上恢复（手动降级/迁移兜底步骤）",
                "",
                (
                    "1. **优先推荐（容器桥接迁移）**：先启动 "
                    "`docker run -d -p 6185:6185 -v ./astrbot_data:/AstrBot/data "
                    f"{docker_tag}`，通过 Web Dashboard 导入本备份；确认启动正常后，"
                    "再将容器镜像升级到目标新版本，让 AstrBot 自动执行数据库迁移。"
                ),
                "2. **纯手动解包兜底**（若旧镜像不可用）：",
                f"   - 解压 `{final_zip_name}` 并检查根目录 `manifest.json` 确认版本与清单。",
                "   - 先在新版 AstrBot 启动一次生成空白 `data/` 目录，然后停止服务。",
                (
                    "   - 将 `config/cmd_config.json`（及可选的 `config/mcp_server.json`）与 "
                    "`directories/` 下的子目录（如 `directories/config/`、`directories/plugins/`、"
                    "`directories/plugin_data/`、以及可选的 `directories/t2i_templates/`、"
                    "`directories/skills/`）按需复制到新实例的 `data/` 目录。"
                ),
                (
                    "   - 参考 `databases/main_db.json` 中的表结构（如 `personas`、"
                    "`conversations_v3`、`conversation_events`、`platform_message_history`、"
                    "`preferences`）以及知识库文件 `databases/kb_metadata.json` 与 "
                    "`databases/kb_<id>/`（文档与 FAISS 索引），按目标版本兼容结构导入后重启。"
                ),
                "",
            ]
        )
    else:
        mode_split = f"Split archive ({part_count} parts)" if is_split else "Single ZIP archive"
        mode_enc = (
            "AEAD Encrypted (`aes256gcm-scrypt-v1`)"
            if encrypted
            else "Unencrypted sanitized archive (no passphrase required)"
        )
        lines.extend(
            [
                f"## {sec_num}. Archive Overview & Exact AstrBot Version Pin",
                "",
                "| Field | Value |",
                "| :--- | :--- |",
                f"| Generated By | `{_escape_md_cell(brand_name)}` |",
                f"| Bot Profile | `{_escape_md_cell(bot_name)}` |",
                f"| Generated At (UTC) | `{_escape_md_cell(generated_at)}` |",
                f"| Exact AstrBot Version | `{_escape_md_cell(clean_version)}` |",
                f"| Recommended Docker Tag | `{docker_tag}` |",
                f"| Archive Layout | {mode_split} (target: `{final_zip_name}`) |",
                f"| Encryption | {mode_enc} |",
            ]
        )
        if archive_sha256:
            lines.append(f"| Archive SHA-256 | `{_escape_md_cell(archive_sha256)}` |")
        lines.extend(
            [
                "",
                (
                    f"> **Version Pin Warning (AstrBot `X.Y` Major-Minor Import Lock)**: "
                    f"AstrBot's built-in backup importer enforces a matching major-minor "
                    f"(`{mm_label}`) version check. Always prefer importing into "
                    f"`{docker_tag}` first."
                ),
                "",
                f"### Manual Fallback If Restoring on a Future AstrBot `{future_label}` Release",
                "",
                (
                    "1. **Recommended (Staged Docker Upgrade)**: Start "
                    "`docker run -d -p 6185:6185 -v ./astrbot_data:/AstrBot/data "
                    f"{docker_tag}`, import the archive via the Web Dashboard, verify health, "
                    "and then upgrade the container image so AstrBot runs official migrations."
                ),
                "2. **Manual Extraction Fallback** (if the pinned image is unavailable):",
                f"   - Extract `{final_zip_name}` and inspect `manifest.json`.",
                "   - Initialize a fresh AstrBot instance once to create `data/`, then stop it.",
                (
                    "   - Copy `config/cmd_config.json` (and optional `config/mcp_server.json`) "
                    "along with subdirectories under `directories/` (`directories/config/`, "
                    "`directories/plugins/`, `directories/plugin_data/`, and optional "
                    "`directories/t2i_templates/`, `directories/skills/`) into your `data/` "
                    "directory."
                ),
                (
                    "   - Import compatible tables from `databases/main_db.json` "
                    "(e.g. `personas`, `conversations_v3`, `conversation_events`, "
                    "`platform_message_history`, `preferences`) as well as "
                    "`databases/kb_metadata.json` and `databases/kb_<id>/` for knowledge bases, "
                    "then restart AstrBot."
                ),
                "",
            ]
        )
    return lines


def _render_integrity_and_split_section(
    *,
    sec_num: int,
    lang: str,
    checksums_filename: str,
    is_split: bool,
    part_names: Sequence[str],
    reassembled_name: str,
    decrypt_before_merge: bool,
) -> List[str]:
    lines: List[str] = []
    if lang == "zh":
        lines.extend(
            [
                f"## {sec_num}. 完整性校验" + ("与分卷合并" if is_split else ""),
                "",
                f"在导入或解压之前，请务必使用 `{checksums_filename}` 校验所有文件的 SHA-256：",
                "",
                "**Linux / macOS**：",
                "```bash",
                f"sha256sum -c {checksums_filename}",
                f"# macOS 若无 sha256sum 可使用：shasum -a 256 -c {checksums_filename}",
                "```",
                "",
                "**Windows (PowerShell)**：",
                "```powershell",
                f"Get-Content {checksums_filename} | ForEach-Object {{",
                '  if ($_ -match "^([0-9a-fA-F]{64})\\s+\\*?(.+)$") {',
                "    $expected = $matches[1].ToLower()",
                "    $file = $matches[2].Trim()",
                "    if (Test-Path $file) {",
                "      $actual = (Get-FileHash -Algorithm SHA256 -Path $file).Hash.ToLower()",
                '      if ($actual -eq $expected) { Write-Host "OK: $file" }',
                '      else { Write-Error "MISMATCH: $file" }',
                "    }",
                "  }",
                "}",
                "```",
                "",
            ]
        )
        if is_split:
            if decrypt_before_merge:
                lines.append(
                    "> **顺序提示**：当前分卷为逐卷加密文件（`.partNNN.enc`）。"
                    "请先按照下一节的解密命令解出所有 `.partNNN` 分卷，再执行以下合并命令。"
                )
                lines.append("")
            lines.extend(
                [
                    "### 分卷合并命令（一行还原完整归档）",
                    "",
                    "**Windows (CMD)**：",
                    "```cmd",
                    _format_copy_b_command(part_names, reassembled_name),
                    "```",
                    "",
                    "**Linux / macOS**：",
                    "```bash",
                    _format_cat_command(part_names, reassembled_name),
                    "```",
                    "",
                    (
                        f"合并得到 `{reassembled_name}` 后，请再次核对其 SHA-256 是否与 "
                        f"`{checksums_filename}` 中的完整归档哈希一致。"
                    ),
                    "",
                ]
            )
    else:
        title_suffix = " & Split Reassembly" if is_split else ""
        lines.extend(
            [
                f"## {sec_num}. Integrity Verification{title_suffix}",
                "",
                f"Verify the SHA-256 checksums in `{checksums_filename}` before restoring:",
                "",
                "**Linux / macOS**:",
                "```bash",
                f"sha256sum -c {checksums_filename}",
                f"# On macOS without GNU coreutils: shasum -a 256 -c {checksums_filename}",
                "```",
                "",
                "**Windows (PowerShell)**:",
                "```powershell",
                f"Get-Content {checksums_filename} | ForEach-Object {{",
                '  if ($_ -match "^([0-9a-fA-F]{64})\\s+\\*?(.+)$") {',
                "    $expected = $matches[1].ToLower()",
                "    $file = $matches[2].Trim()",
                "    if (Test-Path $file) {",
                "      $actual = (Get-FileHash -Algorithm SHA256 -Path $file).Hash.ToLower()",
                '      if ($actual -eq $expected) { Write-Host "OK: $file" }',
                '      else { Write-Error "MISMATCH: $file" }',
                "    }",
                "  }",
                "}",
                "```",
                "",
            ]
        )
        if is_split:
            if decrypt_before_merge:
                lines.append(
                    "> **Order of Operations**: Each split volume is encrypted (`.partNNN.enc`). "
                    "Decrypt all `.partNNN.enc` volumes using the next section first, then run "
                    "the reassembly command below."
                )
                lines.append("")
            lines.extend(
                [
                    "### Split Archive Reassembly (1-Line Merge)",
                    "",
                    "**Windows (CMD)**:",
                    "```cmd",
                    _format_copy_b_command(part_names, reassembled_name),
                    "```",
                    "",
                    "**Linux / macOS**:",
                    "```bash",
                    _format_cat_command(part_names, reassembled_name),
                    "```",
                    "",
                    (
                        f"After reassembling `{reassembled_name}`, re-check its SHA-256 against "
                        f"the full-archive entry in `{checksums_filename}`."
                    ),
                    "",
                ]
            )
    return lines


def _render_decryption_section(
    *,
    sec_num: int,
    lang: str,
    encrypted_files: Sequence[str],
    decrypt_script_name: str,
) -> List[str]:
    primary_enc = encrypted_files[0] if encrypted_files else "continuity-backup.zip.enc"
    multi_enc = len(encrypted_files) > 1
    lines: List[str] = []

    if lang == "zh":
        lines.extend(
            [
                f"## {sec_num}. 解密归档文件（AEAD 加密模式）",
                "",
                (
                    "本归档已启用可选的 **AEAD 流式认证加密**（`aes256gcm-scrypt-v1`）。"
                    "解密口令 **从未** 保存在代码仓库、Release 或本指南中，请通过归档所有者"
                    "预留的 **可信交接渠道** 获取解密口令。"
                ),
                "",
                (
                    "可使用随 Release 附带的零依赖脚本（仅需 Python 3.10+ 与 "
                    "`pip install cryptography`）或 `astrbot-deadman` CLI 解密"
                    "（口令通过交互提示输入，请勿写入命令行参数）："
                ),
                "",
                "```bash",
                f"python {decrypt_script_name} {primary_enc}",
                "# 或使用 CLI：",
                f"astrbot-deadman decrypt {primary_enc}",
                "```",
                "",
            ]
        )
        if multi_enc:
            lines.extend(
                [
                    "当前包含多个加密分卷，请依次解密全部 `.enc` 文件：",
                    "",
                    "```bash",
                    *[f"python {decrypt_script_name} {fname}" for fname in encrypted_files],
                    "```",
                    "",
                ]
            )
    else:
        lines.extend(
            [
                f"## {sec_num}. Decrypting the Archive (AEAD Encrypted Mode)",
                "",
                (
                    "This archive was built with optional **AEAD streaming encryption** "
                    "(`aes256gcm-scrypt-v1`). The passphrase is **never** stored in the "
                    "repository, Release assets, or this guide — obtain it from the archive "
                    "owner's **trusted handover channel**."
                ),
                "",
                (
                    "Decrypt offline using the bundled zero-dependency script (requires only "
                    "Python 3.10+ and `pip install cryptography`) or the `astrbot-deadman` CLI "
                    "(the passphrase is entered interactively so it never appears in shell "
                    "history):"
                ),
                "",
                "```bash",
                f"python {decrypt_script_name} {primary_enc}",
                "# Or via CLI:",
                f"astrbot-deadman decrypt {primary_enc}",
                "```",
                "",
            ]
        )
        if multi_enc:
            lines.extend(
                [
                    "Multiple encrypted volumes are present; decrypt each `.enc` file:",
                    "",
                    "```bash",
                    *[f"python {decrypt_script_name} {fname}" for fname in encrypted_files],
                    "```",
                    "",
                ]
            )
    return lines


def _render_redactions_section(
    *,
    sec_num: int,
    lang: str,
    redactions: Sequence[RedactionEntry],
) -> List[str]:
    seen = set()
    ordered: List[RedactionEntry] = []
    for entry in sorted(
        redactions,
        key=lambda e: (e.file_path.lower(), e.key_path.lower(), e.reason.lower()),
    ):
        sig = (entry.file_path, entry.key_path, entry.reason, entry.value_type)
        if sig not in seen:
            seen.add(sig)
            ordered.append(entry)

    lines: List[str] = []
    if lang == "zh":
        lines.extend(
            [
                f"## {sec_num}. 需要您自行填写的配置项（已安全脱敏）",
                "",
                (
                    "以下配置键在打包时已清空或重置为安全占位值，本清单 **仅列出键名与类型，"
                    "绝不包含任何原始密钥**。恢复后请按表逐项填入您自己的凭据或配置："
                ),
                "",
            ]
        )
        if not ordered:
            lines.extend(["（本次打包未记录需要手动回填的脱敏配置键。）", ""])
            return lines
        lines.extend(
            [
                "| 文件 | 配置路径 | 脱敏原因 | 预期类型 |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
    else:
        lines.extend(
            [
                f"## {sec_num}. Configuration Keys Requiring Your Own Values",
                "",
                (
                    "The following keys were scrubbed or reset during sanitization. This table "
                    "lists **key names and expected types only — zero real secret values are "
                    "ever written**. Populate your own credentials after restoring:"
                ),
                "",
            ]
        )
        if not ordered:
            lines.extend(["_(No redacted configuration keys were recorded for this build.)_", ""])
            return lines
        lines.extend(
            [
                "| File | Key Path | Reason | Expected Type |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )

    for entry in ordered:
        lines.append(
            f"| `{_escape_md_cell(entry.file_path)}` "
            f"| `{_escape_md_cell(entry.key_path)}` "
            f"| {_escape_md_cell(entry.reason)} "
            f"| `{_escape_md_cell(entry.value_type)}` |"
        )
    lines.append("")
    return lines


def _render_private_chat_policy_lines(
    *,
    lang: str,
    private_chat_policy: PrivateChatPolicy,
    retained_private_chats: Sequence[DiscoveredPrivateChat],
    retained_private_chat_count: int,
) -> List[str]:
    """Render policy-accurate private-chat & WebChat retention summary (masked IDs only)."""
    lines: List[str] = []
    if lang == "zh":
        if private_chat_policy == "strip_all":
            lines.append("- **所有私聊与 WebChat 会话**：已彻底清除（`strip_all`）")
            return lines
        if private_chat_policy == "whitelist_only":
            lines.append(
                f"- **私聊与 WebChat 保留策略**：仅保留白名单私聊（`whitelist_only`），"
                f"已保留 `{retained_private_chat_count}` 个会话"
                "（未列入白名单的私聊及全部 API 密钥、凭据、管理员 ID 与本机路径仍已彻底脱敏清除；"
                "二进制附件未打包）"
            )
            if retained_private_chats:
                lines.extend(
                    [
                        "",
                        "| 平台 | 脱敏会话标识 | 名称 | 类型 |",
                        "| :--- | :--- | :--- | :--- |",
                    ]
                )
                for chat in sorted(
                    retained_private_chats,
                    key=lambda c: (not c.is_owner, c.platform_id, c.masked_id or c.umo),
                ):
                    masked = chat.masked_id or mask_private_id(chat.session_id or chat.umo)
                    label = chat.display_name or "-"
                    kind = (
                        "WebChat"
                        if chat.is_webchat
                        else ("主人私聊" if chat.is_owner else "私聊")
                    )
                    lines.append(
                        f"| `{_escape_md_cell(chat.platform_id)}` "
                        f"| `{_escape_md_cell(masked)}` "
                        f"| {_escape_md_cell(label)} "
                        f"| {kind} |"
                    )
            return lines
        # keep_all
        lines.append(
            f"- **私聊与 WebChat 保留策略**：保留全部私聊与 WebChat 会话（`keep_all`），"
            f"已保留 `{retained_private_chat_count}` 个会话"
            "（所有 API 密钥、平台令牌、管理员凭据、Cookie 与本机路径仍已彻底脱敏清除；"
            "二进制附件未打包）"
        )
        return lines

    # English
    if private_chat_policy == "strip_all":
        lines.append("- **All Private DMs & WebChat Threads**: Completely purged (`strip_all`)")
        return lines
    if private_chat_policy == "whitelist_only":
        lines.append(
            f"- **Private DM & WebChat Policy**: Whitelist only (`whitelist_only`), "
            f"retained `{retained_private_chat_count}` session(s) "
            "(all non-whitelisted DMs plus all API keys, credentials, admin IDs, and OS home "
            "paths remain strictly stripped; binary attachments are omitted)"
        )
        if retained_private_chats:
            lines.extend(
                [
                    "",
                    "| Platform | Masked Session ID | Display Name | Type |",
                    "| :--- | :--- | :--- | :--- |",
                ]
            )
            for chat in sorted(
                retained_private_chats,
                key=lambda c: (not c.is_owner, c.platform_id, c.masked_id or c.umo),
            ):
                masked = chat.masked_id or mask_private_id(chat.session_id or chat.umo)
                label = chat.display_name or "-"
                kind = (
                    "WebChat"
                    if chat.is_webchat
                    else ("Owner DM" if chat.is_owner else "Private DM")
                )
                lines.append(
                    f"| `{_escape_md_cell(chat.platform_id)}` "
                    f"| `{_escape_md_cell(masked)}` "
                    f"| {_escape_md_cell(label)} "
                    f"| {kind} |"
                )
        return lines
    lines.append(
        f"- **Private DM & WebChat Policy**: Keep all private DMs & WebChat sessions "
        f"(`keep_all`), retained `{retained_private_chat_count}` session(s) "
        "(all API keys, platform tokens, admin credentials, cookies, and OS home paths "
        "remain strictly stripped; binary attachments are omitted)"
    )
    return lines


def _render_scope_section(
    *,
    sec_num: int,
    lang: str,
    discovery: Optional[DiscoverySummary],
    anonymized_group_count: Optional[int],
    private_chat_policy: PrivateChatPolicy = "strip_all",
    retained_private_chats: Sequence[DiscoveredPrivateChat] = (),
    retained_private_chat_count: int = 0,
) -> List[str]:
    lines: List[str] = []
    plugins: List[DiscoveredPlugin] = list(discovery.plugins) if discovery else []
    groups: List[DiscoveredGroup] = list(discovery.groups) if discovery else []

    whitelisted_groups = [g for g in groups if g.whitelisted]
    non_whitelisted_count = (
        anonymized_group_count
        if anonymized_group_count is not None
        else (
            int(discovery.raw_metadata["anonymized_group_count"])
            if discovery and "anonymized_group_count" in discovery.raw_metadata
            else sum(1 for g in groups if not g.whitelisted)
        )
    )

    policy_counts: Dict[str, int] = {
        "rule": 0,
        "generic_scrub": 0,
        "holdback": 0,
        "exclude": 0,
    }
    for p in plugins:
        if p.effective_policy in policy_counts:
            policy_counts[p.effective_policy] += 1

    if lang == "zh":
        lines.extend(
            [
                f"## {sec_num}. 插件与群组保留范围摘要",
                "",
                f"### {sec_num}.1 群组范围（白名单保留 vs 匿名化/剔除）",
                "",
                f"- **已保留白名单群组**：`{len(whitelisted_groups)}` 个",
                (
                    "- **非白名单群组（已匿名化或剔除，不列出原始群号与群名）**："
                    f"`{non_whitelisted_count}` 个"
                ),
                *_render_private_chat_policy_lines(
                    lang=lang,
                    private_chat_policy=private_chat_policy,
                    retained_private_chats=retained_private_chats,
                    retained_private_chat_count=retained_private_chat_count,
                ),
                "",
            ]
        )
        if whitelisted_groups:
            lines.extend(
                [
                    "| 平台 | 群组 ID | 群组名称 | 消息数 |",
                    "| :--- | :--- | :--- | ---: |",
                ]
            )
            for grp in sorted(whitelisted_groups, key=lambda g: (g.platform_id, g.group_id)):
                display = grp.display_name or "-"
                lines.append(
                    f"| `{_escape_md_cell(grp.platform_id)}` "
                    f"| `{_escape_md_cell(grp.group_id)}` "
                    f"| {_escape_md_cell(display)} "
                    f"| {grp.message_count} |"
                )
            lines.append("")
        else:
            lines.extend(["（未配置显式保留的白名单群组。）", ""])

        lines.extend(
            [
                f"### {sec_num}.2 四级插件处置策略总览",
                "",
                f"- `rule`（声明式规则深度脱敏）：`{policy_counts['rule']}`",
                f"- `generic_scrub`（通用递归脱敏 + 零泄漏审计）："
                f"`{policy_counts['generic_scrub']}`",
                (
                    "- `holdback`（保留干净代码与脱敏配置，安全暂扣未知 `plugin_data/`）："
                    f"`{policy_counts['holdback']}`"
                ),
                f"- `exclude`（完全排除代码、配置与数据）：`{policy_counts['exclude']}`",
                "",
                (
                    "> **为什么 `holdback` 插件的 `plugin_data/` 被安全省略？** "
                    "未知第三方插件的数据目录结构不可预测，可能包含私聊记录、Cookie、令牌"
                    "或本地 SQLite 数据库。为确保零隐私泄漏，默认保留其干净的插件源码"
                    "（已剔除运行时 `.db`/`.env`）与脱敏后的配置，恢复后该插件将以干净"
                    "初始状态重新运行。"
                ),
                "",
            ]
        )
        if plugins:
            lines.extend(
                [
                    "| 插件 ID | 策略层级 | 代码 | 配置 | 插件数据 | 说明 |",
                    "| :--- | :--- | :---: | :---: | :---: | :--- |",
                ]
            )
            for p in sorted(plugins, key=lambda x: x.plugin_id.lower()):
                is_exc = p.effective_policy == "exclude"
                code_flag = "已排除" if is_exc else ("保留" if p.has_code else "-")
                cfg_flag = "已排除" if is_exc else ("已脱敏" if p.has_config else "-")
                if is_exc:
                    data_flag = "已排除"
                    note = "代码、配置与数据均未打包"
                elif p.effective_policy == "holdback":
                    data_flag = "已安全省略" if p.has_data else "-"
                    note = "未知插件数据已安全暂扣（`holdback`）"
                elif p.effective_policy == "rule":
                    data_flag = "规则脱敏" if p.has_data else "-"
                    rule_label = p.matched_rule or p.plugin_id
                    note = f"按声明式规则 `{rule_label}` 脱敏"
                else:
                    data_flag = "通用脱敏" if p.has_data else "-"
                    note = "已执行通用文本/JSON/SQLite 脱敏"
                lines.append(
                    f"| `{_escape_md_cell(p.plugin_id)}` "
                    f"| `{p.effective_policy}` "
                    f"| {code_flag} "
                    f"| {cfg_flag} "
                    f"| {data_flag} "
                    f"| {_escape_md_cell(note)} |"
                )
            lines.append("")
        else:
            lines.extend(["（未发现第三方插件或未提供插件清单。）", ""])
    else:
        lines.extend(
            [
                f"## {sec_num}. Plugin & Group Scope Summary",
                "",
                f"### {sec_num}.1 Group Scope (Whitelisted Preserved vs Anonymized)",
                "",
                f"- **Whitelisted Groups Preserved**: `{len(whitelisted_groups)}`",
                (
                    "- **Non-Whitelisted Groups (Anonymized / Omitted; raw IDs & names "
                    f"withheld)**: `{non_whitelisted_count}`"
                ),
                *_render_private_chat_policy_lines(
                    lang=lang,
                    private_chat_policy=private_chat_policy,
                    retained_private_chats=retained_private_chats,
                    retained_private_chat_count=retained_private_chat_count,
                ),
                "",
            ]
        )
        if whitelisted_groups:
            lines.extend(
                [
                    "| Platform | Group ID | Display Name | Messages |",
                    "| :--- | :--- | :--- | ---: |",
                ]
            )
            for grp in sorted(whitelisted_groups, key=lambda g: (g.platform_id, g.group_id)):
                display = grp.display_name or "-"
                lines.append(
                    f"| `{_escape_md_cell(grp.platform_id)}` "
                    f"| `{_escape_md_cell(grp.group_id)}` "
                    f"| {_escape_md_cell(display)} "
                    f"| {grp.message_count} |"
                )
            lines.append("")
        else:
            lines.extend(["_(No explicitly whitelisted groups were preserved.)_", ""])

        lines.extend(
            [
                f"### {sec_num}.2 4-Tier Plugin Disposition Summary",
                "",
                f"- `rule` (declarative rule-based deep sanitization): `{policy_counts['rule']}`",
                (
                    "- `generic_scrub` (recursive text/JSON/SQLite scrub + audit): "
                    f"`{policy_counts['generic_scrub']}`"
                ),
                (
                    "- `holdback` (clean code + redacted config kept; unknown `plugin_data/` "
                    f"safely omitted): `{policy_counts['holdback']}`"
                ),
                (
                    "- `exclude` (code, config, and data excluded completely): "
                    f"`{policy_counts['exclude']}`"
                ),
                "",
                (
                    "> **Why is `plugin_data/` safely omitted for `holdback` plugins?** "
                    "Unknown third-party plugins may store unschematized private messages, "
                    "cookies, tokens, or runtime SQLite databases inside `plugin_data/`. To "
                    "guarantee zero privacy leaks, `holdback` preserves clean plugin source "
                    "code (stripped of runtime `.db`/`.env` files) and redacted configuration "
                    "so the plugin starts cleanly after restore."
                ),
                "",
            ]
        )
        if plugins:
            lines.extend(
                [
                    "| Plugin ID | Policy Tier | Code | Config | Plugin Data | Notes |",
                    "| :--- | :--- | :---: | :---: | :---: | :--- |",
                ]
            )
            for p in sorted(plugins, key=lambda x: x.plugin_id.lower()):
                is_exc = p.effective_policy == "exclude"
                code_flag = "Excluded" if is_exc else ("Kept" if p.has_code else "-")
                cfg_flag = "Excluded" if is_exc else ("Redacted" if p.has_config else "-")
                if is_exc:
                    data_flag = "Excluded"
                    note = "Code, config, and data omitted"
                elif p.effective_policy == "holdback":
                    data_flag = "Safely Omitted" if p.has_data else "-"
                    note = "Unknown plugin_data/ safely withheld (holdback)"
                elif p.effective_policy == "rule":
                    data_flag = "Rule-Scrubbed" if p.has_data else "-"
                    rule_label = p.matched_rule or p.plugin_id
                    note = f"Sanitized via declarative rule `{rule_label}`"
                else:
                    data_flag = "Generic-Scrubbed" if p.has_data else "-"
                    note = "Recursively scrubbed (text/JSON/SQLite + VACUUM)"
                lines.append(
                    f"| `{_escape_md_cell(p.plugin_id)}` "
                    f"| `{p.effective_policy}` "
                    f"| {code_flag} "
                    f"| {cfg_flag} "
                    f"| {data_flag} "
                    f"| {_escape_md_cell(note)} |"
                )
            lines.append("")
        else:
            lines.extend(["_(No third-party plugins discovered or inventory not provided.)_", ""])

    return lines


def _render_checklist_section(
    *,
    sec_num: int,
    config_sec_num: int,
    lang: str,
    final_zip_name: str,
) -> List[str]:
    if lang == "zh":
        return [
            f"## {sec_num}. 恢复后 5 步检查清单",
            "",
            (
                f"- [ ] **1. 导入备份归档**：启动版本匹配的 AstrBot，在 Web Dashboard 中选择"
                f"「备份与恢复」导入已校验通过的 `{final_zip_name}`"
                "（跨主次版本请参考第 1 节手动迁移步骤）。"
            ),
            (
                "- [ ] **2. 重设 Dashboard 密码**：首次登录后立即修改 Web Dashboard 管理员"
                "用户名与强密码，并按需重新生成 OpenAPI 密钥。"
            ),
            (
                "- [ ] **3. 绑定您自己的 IM 平台与管理员 ID**：配置您自己的 IM 平台适配器凭据"
                "（QQ / Telegram / Discord / 飞书 / 企微等），并在 `admins_id` 中填入您自己的"
                "管理员账号 ID。"
            ),
            (
                f"- [ ] **4. 填入 LLM / Embedding API 密钥**：对照第 {config_sec_num} 节"
                "脱敏配置清单，逐项补齐 LLM、Embedding、Rerank 与各插件所需的 API 密钥及"
                "自定义接口地址。"
            ),
            (
                "- [ ] **5. 重启并验收**：重启 AstrBot，确认插件无报错加载，在测试群聊或控制台"
                "发送消息验证人设、知识库与白名单群组记忆均已正常恢复。"
            ),
            "",
        ]

    return [
        f"## {sec_num}. 5-Step Post-Restore Checklist",
        "",
        (
            f"- [ ] **1. Import Backup**: Start a version-matched AstrBot instance and import "
            f"the verified `{final_zip_name}` via Dashboard -> Backup & Restore (or follow the "
            "Section 1 manual fallback if restoring on a newer major-minor release)."
        ),
        (
            "- [ ] **2. Set a New Dashboard Password**: Sign in immediately and replace the "
            "Dashboard administrator username and password with strong new credentials (and "
            "rotate any OpenAPI keys)."
        ),
        (
            "- [ ] **3. Bind Your Own IM Platform & Admin ID**: Configure your own messaging "
            "platform adapter credentials (QQ / Telegram / Discord / Lark / WeCom / etc.) and "
            "add your own admin ID to `admins_id`."
        ),
        (
            f"- [ ] **4. Fill LLM / Embedding API Keys**: Work through the table in "
            f"Section {config_sec_num} to enter your own LLM, Embedding, Rerank, relay "
            "endpoint, and plugin API keys."
        ),
        (
            "- [ ] **5. Restart & Verify**: Restart AstrBot, verify all retained plugins "
            "initialize cleanly, and send a test message to confirm personas, knowledge bases, "
            "and whitelisted group memory work as expected."
        ),
        "",
    ]


def generate_restore_guide(
    *,
    discovery: Optional[DiscoverySummary] = None,
    redactions: Optional[Sequence[RedactionEntry]] = None,
    build_result: Optional[BuildResult] = None,
    language: str = "zh",
    bot_name: str = "AstrBot",
    brand_name: str = "AstrBot Deadman",
    astrbot_version: Optional[str] = None,
    archive_name: Optional[str] = None,
    artifacts: Optional[Sequence[Union[Path, str]]] = None,
    is_split: Optional[bool] = None,
    encrypted: Optional[bool] = None,
    checksums_filename: Optional[str] = None,
    decrypt_script_name: str = "decrypt_archive.py",
    generated_at_utc: Optional[str] = None,
    archive_sha256: Optional[str] = None,
    anonymized_group_count: Optional[int] = None,
    private_chat_policy: Optional[PrivateChatPolicy] = None,
    retained_private_chats: Optional[Sequence[DiscoveredPrivateChat]] = None,
    retained_private_chat_count: Optional[int] = None,
) -> str:
    """Generate a practical ``RESTORE-GUIDE.md`` in ``zh`` or ``en`` with bilingual header."""
    lang = _normalize_language(language)

    raw_policy = (
        private_chat_policy
        if private_chat_policy is not None
        else (
            str(build_result.stats.get("private_chat_policy") or "strip_all")
            if build_result is not None
            else "strip_all"
        )
    )
    eff_private_policy: PrivateChatPolicy = (
        raw_policy if raw_policy in PRIVATE_CHAT_POLICIES else "strip_all"  # type: ignore[assignment]
    )
    if retained_private_chats is not None:
        eff_retained_chats: List[DiscoveredPrivateChat] = list(retained_private_chats)
    elif discovery is not None and eff_private_policy == "whitelist_only":
        eff_retained_chats = [c for c in discovery.private_chats if c.whitelisted]
    elif discovery is not None and eff_private_policy == "keep_all":
        eff_retained_chats = list(discovery.private_chats)
    else:
        eff_retained_chats = []

    if eff_private_policy == "strip_all":
        eff_retained_count = 0
    elif retained_private_chat_count is not None:
        eff_retained_count = int(retained_private_chat_count)
    elif build_result is not None and "retained_private_chat_count" in build_result.stats:
        eff_retained_count = int(build_result.stats["retained_private_chat_count"])
    elif eff_retained_chats:
        eff_retained_count = len(eff_retained_chats)
    elif discovery is not None and eff_private_policy == "keep_all":
        eff_retained_count = int(discovery.private_chat_count)
    else:
        eff_retained_count = 0

    eff_redactions: Sequence[RedactionEntry] = (
        redactions
        if redactions is not None
        else (build_result.redaction_manifest if build_result is not None else ())
    )
    eff_encrypted = (
        bool(encrypted)
        if encrypted is not None
        else (bool(build_result.encrypted) if build_result is not None else False)
    )
    eff_artifact_names: List[str] = (
        [Path(str(a)).name for a in artifacts]
        if artifacts is not None
        else ([p.name for p in build_result.artifacts] if build_result is not None else [])
    )
    eff_primary_name = (
        archive_name
        if archive_name
        else (
            build_result.primary_archive.name
            if build_result is not None
            else "continuity-backup.zip"
        )
    )
    eff_is_split = (
        bool(is_split)
        if is_split is not None
        else (
            bool(build_result.is_split)
            if build_result is not None
            else any(
                _SPLIT_PART_SUFFIX_RE.search(n) or _ENC_SPLIT_PART_RE.match(n)
                for n in eff_artifact_names
            )
        )
    )
    eff_checksums = (
        checksums_filename
        if checksums_filename
        else (
            build_result.checksums_path.name
            if build_result is not None
            else "SHA256SUMS.txt"
        )
    )
    eff_version_raw = (
        astrbot_version
        if astrbot_version is not None
        else (discovery.detected_version if discovery is not None else None)
    )
    eff_sha256 = (
        archive_sha256
        if archive_sha256 is not None
        else (
            str(build_result.stats["archive_sha256"])
            if build_result is not None and build_result.stats.get("archive_sha256")
            else None
        )
    )
    eff_generated_at = (
        generated_at_utc
        if generated_at_utc
        else (format_utc_datetime(utc_now()) or "")
    )

    clean_version, major_minor, next_minor = _parse_version_parts(eff_version_raw)
    (
        part_names,
        encrypted_files,
        reassembled_name,
        final_zip_name,
        decrypt_before_merge,
    ) = _classify_artifacts(
        artifact_names=eff_artifact_names,
        primary_archive_name=eff_primary_name,
        is_split=eff_is_split,
        encrypted=eff_encrypted,
    )

    safe_bot_name = _sanitize_display_text(bot_name)
    safe_brand_name = _sanitize_display_text(brand_name)

    lines: List[str] = [
        f"# {safe_bot_name} — Continuity Archive Restore Guide / 备份恢复指南",
        "",
    ]
    if lang == "zh":
        if eff_private_policy == "strip_all":
            header_note = (
                "> 本文档由 `astrbot-deadman` 自动生成，已通过独立零泄漏审计，"
                "不含任何原始密钥或隐私数据。"
            )
        else:
            header_note = (
                "> 本文档由 `astrbot-deadman` 自动生成，已通过独立零泄漏审计，"
                "所有 API 密钥、凭据、管理员配置与本机路径均已脱敏清除"
                f"（私聊策略：`{eff_private_policy}`，"
                f"已按用户设置保留 `{eff_retained_count}` 个私聊会话）。"
            )
        lines.extend([header_note, ""])
    else:
        if eff_private_policy == "strip_all":
            header_note = (
                "> Auto-generated by `astrbot-deadman`. Verified by an independent "
                "zero-leak audit; contains zero raw credentials or private user data."
            )
        else:
            header_note = (
                "> Auto-generated by `astrbot-deadman`. Verified by an independent "
                "zero-leak audit; all API keys, credentials, admin IDs, and OS home paths "
                f"remain strictly stripped (private chat policy: `{eff_private_policy}`, "
                f"retained `{eff_retained_count}` session(s) per user setting)."
            )
        lines.extend([header_note, ""])

    sec = 1
    lines.extend(
        _render_overview_section(
            sec_num=sec,
            lang=lang,
            bot_name=safe_bot_name,
            brand_name=safe_brand_name,
            clean_version=clean_version,
            major_minor=major_minor,
            next_minor=next_minor,
            final_zip_name=final_zip_name,
            is_split=eff_is_split,
            part_count=len(part_names),
            encrypted=eff_encrypted,
            generated_at=eff_generated_at,
            archive_sha256=eff_sha256,
        )
    )

    sec += 1
    lines.extend(
        _render_integrity_and_split_section(
            sec_num=sec,
            lang=lang,
            checksums_filename=eff_checksums,
            is_split=eff_is_split,
            part_names=part_names,
            reassembled_name=reassembled_name,
            decrypt_before_merge=decrypt_before_merge,
        )
    )

    if eff_encrypted:
        sec += 1
        lines.extend(
            _render_decryption_section(
                sec_num=sec,
                lang=lang,
                encrypted_files=encrypted_files,
                decrypt_script_name=decrypt_script_name,
            )
        )

    sec += 1
    config_sec_num = sec
    lines.extend(
        _render_redactions_section(
            sec_num=sec,
            lang=lang,
            redactions=eff_redactions,
        )
    )

    sec += 1
    lines.extend(
        _render_scope_section(
            sec_num=sec,
            lang=lang,
            discovery=discovery,
            anonymized_group_count=anonymized_group_count,
            private_chat_policy=eff_private_policy,
            retained_private_chats=eff_retained_chats,
            retained_private_chat_count=eff_retained_count,
        )
    )

    sec += 1
    lines.extend(
        _render_checklist_section(
            sec_num=sec,
            config_sec_num=config_sec_num,
            lang=lang,
            final_zip_name=final_zip_name,
        )
    )

    return "\n".join(lines).rstrip() + "\n"


__all__ = [
    "generate_restore_guide",
]
