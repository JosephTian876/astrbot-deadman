# `astrbot-deadman` (MIT) Architecture & Implementation Plan

> **Positioning**: General-purpose dead-man's switch core engine + pluggable privacy-sanitized archive adapters (first-class **AstrBot multi-platform deep-sanitization adapter** + **generic folder adapter**).  
> **Target Platforms**: Windows desktop (full native UX) + Linux / macOS / Docker headless servers.  
> **License**: MIT License (100% clean-room original code; strict license firewall — never copy GPL/AGPL/BSL code).

---

## Confirmed v1.0 Product Decisions

1. **Repository & Package Name**: `astrbot-deadman` (PyPI / CLI entry point `astrbot-deadman`, Python package `astrbot_deadman`).
2. **Open-Source License**: MIT License (`Copyright (c) 2026 JosephTian876 / astrbot-deadman contributors`).
3. **Optional AEAD Encrypted Archive Mode (Included in v1.0 as Default-OFF Opt-in Switch)**:
   - Public-release continuity archives remain default (unencrypted, deeply sanitized, zero-leak audited) so designated friends/communities can restore with zero passphrase friction.
   - Users archiving private vaults or sensitive folders may opt in to **AEAD Encrypted Archive Mode** (`encryption.enabled = true`, default `false`) via the pluggable `ArchiveCipher` interface (streaming authenticated encryption + memory-hard KDF, paired with offline decryption instructions in `RESTORE-GUIDE.md`).

---

## 1. Open-Source Ecosystem Landscape & License Firewall

Public landscape observations across representative continuity / dead-man's-switch projects:

| Project | License | Strengths Observed | Gaps Addressed by `astrbot-deadman` |
| :--- | :---: | :--- | :--- |
| `eljojo/rememory` | Apache-2.0 | Offline zero-dependency recovery bundle, drill packages, honest threat model | Static bundle without heartbeat, warnings, or automated cloud release |
| `giovantenne/lastsignal` | MIT | 4-stage state machine, post-trigger read-only lock, webhook keepalive, threat model | Single-VPS/SMTP SPOF; 64 KB text-only; no passive liveness or archive sanitization |
| `nomasters/killcord` | Unlicense | Pioneered serverless decoupled release | Archived; requires on-chain gas; no UI, warnings, or sanitization |
| `bkupidura/dead-man-hand` | GPL-3.0 | Split trust architecture | Heavy ops, no Web UI/wizard, no passive liveness, no archive sanitization |
| `adamdecaf/deadcheck` | Apache-2.0 | Decoupled external check timing | Ops alerting only; no archive/release pipeline or Web UI |
| `alpyxn/aeterna` | GPL-3.0 | Consumer-friendly guided UX | Single-VPS SPOF; keys on server disk; no privacy sanitization |
| `ItalyPaleAle/hereditas` | GPL-3.0 | Static hosting + owner veto window | Unmaintained; hard-coupled to Auth0 |
| `circa10a/dead-mans-switch` | MIT | Clear config precedence (CLI > Env > File), single command Web/API/CLI, demo mode | Single-host SPOF; text-only; no passive liveness or archive sanitization |

> **License Firewall (Hard Rule)**: Projects under GPL-3.0, AGPL-3.0, BSL-1.1, or unlicensed repositories are observed strictly for problem-domain analysis. Zero code, templates, styles, or copy are ever derived from them. All code in `astrbot-deadman` is 100% clean-room original MIT code.

---

## 2. Eight Architectural Challenges & Root-Cause Solutions

### Challenge 1: Unknown Third-Party Plugins & Zero-Leak Privacy
- **4-Tier Per-Plugin Policy** (auto-discovered in Web UI with interactive per-plugin selector):
  1. `rule`: Declarative JSON rules in `adapters/astrbot/plugin_rules/<plugin_id>.json` defining exact table/column/JSON sanitization without touching Python code.
  2. `holdback` (**safe default for all unknown plugins**): Packages clean plugin source (stripping runtime `*.db`/`*.sqlite*`/`.env*`/`*cookie*`/`*.log`/media caches) + redacted config, while withholding unknown `plugin_data/` by default and documenting it clearly in UI & `RESTORE-GUIDE.md`.
  3. `generic_scrub` (explicit user opt-in per plugin): Recursively scrubs JSON/text/SQLite data (`PRAGMA secure_delete=ON`, UMO/owner/secret/path redaction, FTS rebuild, `VACUUM`) and enforces the same zero-leak audit gate.
  4. `exclude`: Excludes plugin code, config, data, and primary database references completely.
- **Three-Layer Automatic Config Redaction**:
  1. **Schema-aware**: Reads AstrBot `CONFIG_METADATA_2` and plugin `_conf_schema.json` fields marked `"secret": true`.
  2. **Key/Host/Path Classifier**: Covers all 18 AstrBot messaging platforms, OS username paths, and multi-profile configs (`data/config/abconf_*.json`).
  3. **High-Entropy Token Regex & User Custom Denylist**: Blocks API tokens, bot tokens, JWTs, PEM keys, webhook secrets, and custom keywords across every file and SQLite table in the final archive.

### Challenge 2: Multi-Platform UMO & Complete Database Coverage
- Uses AstrBot's canonical `split(":", 2)` UMO parser across all 18 built-in platforms (handling Telegram topics `#`, WebChat `!`, Feishu/Misskey `%`, WeChat `@`, DingTalk `+/=`, and `unique_session=True` group sub-sessions).
- Dynamically introspects `data_v4.db` tables (including `webchat_threads`, `platform_sessions`, `chatui_projects`, `interactive_views`, `attachments`, `agent_configs`, `preferences`) and removes private conversations cleanly.

### Challenge 3: Atomicity, Heartbeat Tail Delivery & Storage Hygiene
1. **Atomic Release Replacement**: Upload versioned archive assets first, verify HTTP 201 and byte size, and only then remove superseded assets.
2. **Heartbeat Tail Flush & Timestamp-Arbitrated Pause**: Compare `effective_last_alive > cloud.last_alive_utc` to flush throttled activity, and arbitrate pause/resume conflicts across local/mobile using `paused_updated_at_utc`.
3. **SQLite Forensic Hygiene & Symlink Safety**: Enforce `PRAGMA secure_delete = ON` prior to `VACUUM`, resolve `realpath` to prevent symlink escape, enable `ZIP64`, and pre-check 3x free disk headroom.

### Challenge 4: GitHub Platform Constraints
1. **2 GiB Release Asset Limit**: Pre-flight size estimation, optional media/cache slimming, and automatic split volumes above `1.8 GiB` (`.part001`, `.part002`, dual-level `SHA256SUMS.txt`, and merge instructions).
2. **60-Day Actions Auto-Disable**: Cloud workflow updates an isolated `state/cloud_state.json` (`watchdog_keepalive_utc`) after `>= 45` days without commits without ever mutating `last_alive_utc`; local controller inspects workflow state and supports one-click re-enable.
3. **Free Private Repo Minutes Quota (2,000 min/mo)**: Defaults to 3h (`~240 min/mo`) or 6h (`~120 min/mo`) polling with randomized minute offset; UI offers `1h / 3h / 6h / 12h` with live monthly usage estimates.
4. **Fine-Grained PAT Expiration**: Both local and cloud inspect `github-authentication-token-expiration` response headers, display countdown badges, and send staged alerts at `30d / 7d / 1d / expired`.

### Challenge 5: Avoiding False Liveness from Bot Cron Jobs
- Opens AstrBot SQLite databases read-only (`mode=ro` + `busy_timeout`, avoiding WAL-incompatible `immutable=1`), querying only genuine owner-initiated events (`conversation_events` where `type='turn.started'` and `trigger.kind IN ('agent','im_wake')`, excluding `cron`/`subagent`, plus owner `user` messages in `platform_message_history`), parsed strictly in UTC and combined via `max()` with OS input signals.

### Challenge 6: Cross-Platform Desktop & Headless Server Compatibility
- Decouples all OS-specific functionality behind clean ABCs in `core/interfaces.py`:
  - `ActivityProvider` (Win32, macOS `IOHIDSystem`, Linux DBus/X11, AstrBot chat activity, Webhook keepalive)
  - `SchedulerProvider` (Windows Task Scheduler, Linux `systemd --user` / `crontab`, macOS `launchd`, Docker/headless `astrbot-deadman daemon`)
  - `SecretStore` (Env vars, Docker Secrets `/run/secrets/*`, Windows DPAPI, macOS Keychain, Linux Keyring, `0600` encrypted local file)
  - `PopupProvider` (Windows WPF, macOS `osascript`, Linux `zenity`/`kdialog`, headless grace-period notifier)
  - `NotifyChannel` (AstrBot OpenAPI, desktop alerts, SMTP, zero-dependency Webhooks across 10 platforms + custom JSON)
  - `ArchiveCipher` (default-OFF v1.0 opt-in AEAD streaming cipher)
  - `ArchiveAdapter` (AstrBot adapter, Generic Folder adapter, community adapters)
- Headless Web Console with configurable bind host/allowed hosts, token/password auth, and pure GitHub REST API + `PyNaCl` SealedBox repo bootstrap (zero requirement for local `git clone` or `gh` CLI).

### Challenge 7: Cross-Version Restore Resilience
- Multi-source AstrBot version detection (source code -> API -> explicit config).
- Auto-generated bilingual `RESTORE-GUIDE.md` containing exact version/Docker tag, split-archive reassembly & SHA-256 verification commands, redacted key checklist (names only, never values), plugin policy table, optional AEAD decryption steps, and cross-major-version manual restore instructions.

### Challenge 8: Honest Boundaries & Anti-False-Trigger Safeguards
- Explicit threat model and disclaimers in `README.md` and `DISCLAIMER.md` (regex/schema audits cannot inspect visual/audio PII inside raw images or voice clips; not a legal will).
- Safe Demo Mode, post-trigger read-only recovery lock, local countdown veto popup, and cloud 48h offline warning.

---

## 3. Phased Parallel Implementation Roadmap

| Phase | Workstreams (Zero File-Conflict Partitioning) | Exit Criteria |
| :--- | :--- | :--- |
| **Phase 0** Scaffold & Contracts | Repo init (`MIT`, `pyproject.toml`, `.gitignore`, CI, `scripts/check_no_personal_leaks.py`), locked typed contracts in `core/models.py` & `core/interfaces.py`, isolated `.venv` | `pip install -e .[all,dev]` succeeds; `ruff check` = 0; personal-leak scanner = 0; contract tests pass |
| **Phase 1** Core Engine (4 parallel) | ① `core/config.py`, `core/secret_store.py`, `core/state.py`, `crypto/aead.py`<br>② `core/activity.py`<br>③ `core/github_sync.py`<br>④ `core/notifier.py`, `core/scheduler.py`, `core/popup.py`, `core/controller.py` | Zero hardcoded adapter dependencies in `core/`; full cross-platform unit tests & regression tests (PAT expiry, atomic upload failure, cron filter, pause arbitration, AEAD round-trip) pass |
| **Phase 2** Archive Adapters (3 parallel) | ① `adapters/base.py`, `adapters/folder.py`<br>② `adapters/astrbot/` (18-platform UMO, DB/config redaction, 4-tier plugin engine, `plugin_rules/*.json`)<br>③ `adapters/astrbot/auditor.py`, `restore_guide.py` | End-to-end build + audit + restore verification passes; simulated multi-platform & unknown-plugin leak tests 100% blocked; folder adapter + optional AEAD mode pass |
| **Phase 3** Cloud Workflow & Web Console (3 parallel) | ① `templates/deadman-watch.yml` (48h warning, post-release notify, PAT check, 45d keepalive in `cloud_state.json`, configurable schedule, pinned SHAs)<br>② `web/server.py`, `web/discovery.py`, `cli.py`<br>③ `web/ui/` (dark/light themes, 4-step wizard, group/plugin 4-tier picker, PAT badge, webhook tester, ZH/EN i18n, interactive architecture modal, mobile responsive) | Dark/light × ZH/EN × desktop/mobile UI verification with 0 console/layout errors; full workflow logic unit tests pass |
| **Phase 4** Red-Team Audit & Release Docs | Independent security/license/leak red-team audit; bilingual `README.md` / `README_EN.md`, `SECURITY.md`, `DISCLAIMER.md`, `CONTRIBUTING.md`, architecture diagrams | Full `pytest -n auto` 100% green; `ruff` 0 issues; leak scanner 0 hits; ready for review before public push |
