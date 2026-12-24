<div align="center">

# astrbot-deadman

**Cross-Platform Zero-Server Dead-Man's Switch Engine with Deep Privacy-Sanitized Archive Handover for AstrBot & Generic Folders**

[![License: MIT](https://img.shields.io/badge/License-MIT-0F8A5F.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/JosephTian876/astrbot-deadman?color=C92B24&label=Release)](https://github.com/JosephTian876/astrbot-deadman/releases/latest)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-2563EB.svg)](pyproject.toml)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Docker-475569.svg)](#3-minute-quickstart)
[![Zero-Leak Audit](https://img.shields.io/badge/Audit-7%2F7%20Zero--Leak%20Gates-C9353F.svg)](SECURITY.md)

[简体中文](README.md) | **English**

</div>

---

`astrbot-deadman` is an MIT-licensed, cross-platform, zero-server **local + GitHub private vault dual-failover dead-man's switch and privacy-sanitized continuity archive engine**.

If you go unreachable past your configured threshold (default: 72 hours) without vetoing via the local countdown dialog or your phone, `astrbot-deadman` automatically publishes your pre-audited, privacy-sanitized continuity archive (or unlocks an optional AEAD-encrypted release for trusted passphrase holders), notifies designated contacts, and ships a self-contained bilingual `RESTORE-GUIDE.md` so your **AstrBot community companion**—or any designated folder—can continue safely without exposing your private life or credentials.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hero-overview-en-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/hero-overview-en-light.webp" />
    <img src="docs/screenshots/hero-overview-en-dark.webp" alt="astrbot-deadman Black-Box Web Console (auto-adapts to GitHub Dark/Light theme)" width="100%" />
  </picture>
</p>

<p align="center">
  <sub>Black-Box Cockpit Console · Automatically matches your GitHub Dark/Light theme (3D acrylic safety cover, precision 72h dot-matrix chronometer &amp; 4-rivet sealed plaque)</sub>
</p>

<details>
<summary>🎨 Compare Obsidian Dark &amp; Warm Braun Ceramic Light side by side</summary>
<br />
<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/hero-overview-en-dark.webp" alt="Obsidian Tungsten Dark Theme" width="100%" />
      <sub><strong>Obsidian Tungsten Dark</strong></sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/hero-overview-en-light.webp" alt="Warm Braun Alabaster Ceramic Light Theme" width="100%" />
      <sub><strong>Warm Braun Alabaster Ceramic Light</strong></sub>
    </td>
  </tr>
</table>
</details>

---

## When to Use / When NOT to Use

Honest boundaries matter more than feature checklists. Review this table before arming:

| ✅ Great Fit | ❌ NOT Designed For |
| :--- | :--- |
| Preserving an **AstrBot** community bot's group memories, personas, plugin configurations, and restore documentation for trusted friends or successors | **Serving as a legally binding will, estate plan, or fiduciary service** (zero legal standing; see [DISCLAIMER.md](DISCLAIMER.md)) |
| Protecting any local folder (notes, creative projects, operational runbooks) with 48h pre-warnings, 72h failover, and optional AEAD encryption without paying for a VPS | **Publishing raw plaintext password vaults, banking credentials, seed phrases, or unencrypted sensitive DMs** (use a dedicated password manager for credentials; if opting in to keep private chats, pair with `ADME1` AEAD encryption) |
| Desktops that are frequently powered off, or headless Linux / NAS / Docker hosts that need **GitHub Private Vault + Actions** failover | **Redacting PII embedded inside binary media** such as text inside screenshots, photo EXIF metadata, or voiceprints in audio clips (auditors inspect text, JSON, and SQLite—not pixels or audio) |
| Remote veto / pause / resume from **GitHub Mobile App** during travel or holidays without touching your computer | **Sub-minute trigger precision** (GitHub Actions `cron` triggers are best-effort and may queue for 5–45+ minutes under platform load) |

---

## Key Capabilities

- **Zero-Server Dual-Failover + Dual Optional Autostart Switches**: Local OS scheduler (`Task Scheduler` / `systemd --user` / `crontab` / `launchd` / Docker `daemon`) paired with a GitHub Private Vault Actions watchdog. The Web Console's **Autostart & Background Guardian** card offers two independent toggles: **Silent Boot Guardian** (login wake + 15-min heartbeat sync + daily catch-up backup, **0 MB idle RAM**) and an optional **Silent Boot Web Console** (quietly starts the local console port at login with `--no-browser` and never pops open a browser window—ideal for instant bookmark access or persistent external Webhook keepalive). Repositories stay `PRIVATE` until trigger conditions are met and lock `trigger_locked` post-release.
- **AstrBot 18-Platform Universal Sanitizer + 3-Mode Private Chat Policy + 4-Tier Plugin Manager**: Parses Unified Message Origins strictly with `split(":", 2)` across all 18 built-in platforms (including AstrBot 4.30+ canonical UMO group deduplication, collapsed disabled-platform sessions, and Telegram `#`, WebChat `!`, Lark/Misskey `%`, WeChat `@`, DingTalk `+/=`, Matrix `:`, and `unique_session=True` compound IDs). Private chats default to **`strip_all` (zero private chats)**, with optional **`whitelist_only`** (selected DMs only—stranger DMs remain hard-blocked by Audit Gates 3/5/7) or **`keep_all`**—while API keys, tokens, relay hosts, `admins_id`, cookies, OS paths, and custom denylist terms **ALWAYS remain 100% scrubbed**.
- **Smart Plugin Metadata & 4-Tier Disposition**: Automatically extracts localized Chinese/i18n plugin titles and descriptions (`metadata.yaml` + `.astrbot-plugin/i18n/`), detects uninstalled **`Leftover` (`is_orphan_data`)** `plugin_data/` directories, and provides 1-click presets, multi-select batch actions, an expandable `plugin_data/` file drawer, and rich hover tooltips; unknown plugins default safely to **`Plugin Only · No Data` (`holdback`)**.
- **Independent 7-Gate Zero-Leak Audit & ~3.6× Faster SQLite Scrubbing**: Every built archive passes 7 hard-fail black-box gates (manifest SHA-256 integrity, forbidden paths & runtime DBs, policy-scoped owner/private identity verification, credentials including AstrBot OpenAPI `abk_*` keys & relay hosts, SQLite `PRAGMA secure_delete=ON` / `VACUUM` freelist & FTS5 check, OS home paths & custom denylist, main DB chain & security-table invariants), backed by an optimized batched SQLite scrubbing engine (**~3.6× faster** on large AstrBot databases). **Any single hit (`total_hits > 0`) deletes build artifacts and blocks upload.**
- **Generic Folder Adapter (`folder`)**: Package any arbitrary directory with `.deadmanignore`, strict anti-symlink/junction escape enforcement, **automatic runtime self-exclusion** (nested `state_dir`/`secrets_dir`/`output_dir`/`workdir`, `.master_key`, and `local_state.json` are excluded from builds and hard-blocked during audit), read-only snapshots of live WAL SQLite databases, `scan_only` vs `scrub_and_audit` modes, and ZIP64 splitting.
- **Optional AEAD Encrypted Vault Mode (Opt-In, Default OFF)**: Keep public community restores frictionless by default, or opt in to `ADME1` streaming authenticated encryption (`AES-256-GCM` + `scrypt`) for sensitive vaults—automatically bundling a zero-dependency offline decryptor (`decrypt_archive.py`).
- **Cloud 48h Pre-Warning + Post-Release IM Group/DM Farewell & Zero-Double-Send Dedup**: Even when your PC is powered off, GitHub Actions still dispatches 48h offline alerts; after public handover, it notifies configured trusted contacts and **post-release IM group/DM farewell targets** via **AstrBot OpenAPI (all 18 platforms)** or universal **OneBot v11 HTTP** (supporting native `@all` / `@user` mentions with **2-layer automatic fallback** when `@all` quota or permission fails). Built-in **Local ↔ Cloud deduplication** prevents duplicate broadcasts, per-target **`im_token_*` SecretStore isolation** keeps tokens out of plaintext `config.json`, and the console enforces a safe **3-button drill test confirmation dialog** (suppresses mentions & sends mild test text by default).
- **AstrBot Owner Chat Auto-Keepalive**: Ideal for headless servers without keyboard/mouse input—inspects AstrBot SQLite databases read-only (`mode=ro`) for genuine owner-initiated turns (`turn.started` with `trigger.kind IN ('agent', 'im_wake')`), **strictly excluding bot `cron` and `subagent` jobs** to prevent false liveness.
- **10-Platform Zero-Dependency Webhook Hub with Cloud Mentions**: Pure Python stdlib notifications for **Telegram, Discord, Bark, ServerChan, PushPlus, Feishu/Lark, DingTalk, WeCom, ntfy, and Generic JSON**—with **platform-native cloud Webhook mentions** for post-release alerts and automatic loopback URL filtering before cloud secret sync—alongside AstrBot OpenAPI, OneBot v11, desktop toasts, and SMTP email, each individually testable in the Web UI.
- **PAT Expiration Monitor & 60-Day Actions Anti-Disable Watchdog**: Reads GitHub's `github-authentication-token-expiration` header locally and in the cloud for staged `30d / 7d / 1d / expired` alerts. Every ≥45 days without repo commits, the cloud watchdog pings an isolated `state/cloud_state.json` to prevent GitHub's 60-day scheduled workflow auto-disable **without ever touching `last_alive_utc`**.
- **Modular Bilingual Black-Box Web Console + 4-Step Wizard + Demo Mode**: Zero-build native ES-module frontend (zero external CDNs), precision hardware-inspired Dark/Light themes (`中文 / EN` instant toggle), a **unified Scope Picker shared between Wizard Step 1 and the Rules tab**, a **Sticky Floating Save Bar** with dirty-section chips & `Ctrl+S`, a **balanced 3+4 7-Gate Audit Matrix**, an **animated interactive Architecture diagram**, physical flip-up safety cover interlock, live SSE build logs, and zero-side-effect `astrbot-deadman demo` sandbox.

---

## Console & Interactive Gallery

<p align="center">
  <img src="docs/screenshots/motion-cockpit-en.gif" alt="Live motion preview: 3D safety cover interlock, 4/4 arming checklist modal, and atomic Dark-to-Light Braun ceramic theme switch" width="88%" />
</p>
<p align="center">
  <sub>Live Motion Preview: Flip open the 3D Braun-red safety cover → 4/4 Arming Interlock checklist → 1-frame atomic Light Ceramic switch → emerald keepalive pulse</sub>
</p>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/gallery-wizard-en.webp" alt="4-Step Zero-Friction Setup Wizard" width="100%" />
      <br />
      <sub><strong>1. 4-Step Setup Wizard</strong> · Guided visual initialization &amp; 2×2 ready summary, zero hand-edited YAML</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/gallery-scope-plugins-en.webp" alt="3-Mode Private Chat Policy & 4-Tier Plugin Manager" width="100%" />
      <br />
      <sub><strong>2. 3-Mode DMs &amp; 4-Tier Plugin Picker</strong> · Auto-localized plugin metadata, orphan detection &amp; plain-language tooltips</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/gallery-audit-en.webp" alt="7/7 Zero-Leak Audit Matrix" width="100%" />
      <br />
      <sub><strong>3. Independent 7/7 Zero-Leak Audit</strong> · Hard-blocks upload on any single hit; crystal-clear <code>0 leaks</code> verdict</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/gallery-autostart-notify-en.webp" alt="Dual Optional Autostart & 10-Platform Webhook Hub" width="100%" />
      <br />
      <sub><strong>4. Dual Autostart &amp; 10-Platform Notifications</strong> · 0 MB silent guardian, opt-in headless console &amp; multi-channel webhooks</sub>
    </td>
  </tr>
</table>

---

## Dual-Failover Architecture

<p align="center">
  <img src="docs/astrbot-deadman-architecture-en.png" alt="astrbot-deadman dual-failover architecture blueprint" width="100%" />
</p>

---

## Comparison with Existing Open-Source Projects

Different continuity tools solve different problems. This factual comparison outlines where `astrbot-deadman` fits:

| Capability | `astrbot-deadman` (MIT) | Offline Recovery Kits<br>*(e.g. `rememory`)* | Self-Hosted VPS Switches<br>*(e.g. `lastsignal`, `dead-mans-switch`, `aeterna`)* | Ops Heartbeat Monitors<br>*(e.g. `deadcheck`)* |
| :--- | :---: | :---: | :---: | :---: |
| **Zero Dedicated VPS Required** | **Yes** (Local + GitHub Private Vault) | Yes (static bundle) | No (VPS outage / billing lapse = SPOF) | External infra needed |
| **Multi-GB Sanitized Archives & Split Volumes** | **Yes** (ZIP64 + >1.8 GiB splits + dual SHA-256) | Small/medium static files | Mostly short text messages / small payloads | Alerting only |
| **Deep Privacy Redaction & 7-Gate Audit** | **Built-in** (AstrBot 18 platforms + 4-tier plugins + Folder) | N/A | No | No |
| **Passive Liveness Signals** | **OS Idle + AstrBot Owner Chat + Webhook** | None | Manual check-in / email / webhook | Active ping only |
| **Powered-Off Cloud Failover + 48h Warning** | **Yes** (GitHub Actions Watchdog) | No automatic trigger | Dependent on VPS uptime | Alerting only |
| **Optional Streaming AEAD Encryption** | **Yes** (opt-in + zero-dependency decryptor) | Built-in encrypted shares | Partial | N/A |
| **Guided Web Console & Safe Demo Mode** | **Yes** (bilingual UI + 4-step wizard + `demo`) | Offline HTML decryptor | Partial | CLI / API |

---

## 3-Minute Quickstart

### 🚀 Windows Zero-Install One-Click Experience (No Python Required)

> **Windows Beginner One-Click Quickstart: Download `astrbot-deadman-windows-x64.exe` from [Releases](https://github.com/JosephTian876/astrbot-deadman/releases/latest) and double-click to run (no Python installation required).**

1. Download the single-file executable `astrbot-deadman-windows-x64.exe` from [**GitHub Releases**](https://github.com/JosephTian876/astrbot-deadman/releases/latest) (optionally verify its checksum against `SHA256SUMS.txt`).
2. Drop `astrbot-deadman-windows-x64.exe` into any dedicated folder (e.g. `D:\astrbot-deadman\`) and **double-click** it—the detached background server starts silently and opens the bilingual Black-Box Web Console in a native desktop app window.
3. **100% Portable**: `config.json`, `state/`, and `output/` live right next to the `.exe` (never hidden in `%TEMP%`). Every CLI subcommand also works directly (`.\astrbot-deadman-windows-x64.exe demo`, `status`, `discover`, `decrypt`, `tasks install`).

### 0. Explore Risk-Free in Demo Mode (30 Seconds)

Want to inspect the entire workflow before configuring a GitHub token or touching any files?

```bash
# Option A: Portable Windows EXE (no Python required)
.\astrbot-deadman-windows-x64.exe demo

# Option B: Cross-platform Python install
pip install "astrbot-deadman[all]"
astrbot-deadman demo
```

Your browser opens `http://127.0.0.1:18972` with realistic mock data—try the 4-step onboarding wizard, safety cover interlock, 4-tier plugin picker, 7/7 audit viewer, and architecture modal. **Demo mode performs zero writes to your disk or GitHub.**

### 1. Windows Desktop (Full Native UX)

```powershell
# Requires Python 3.10+
pip install "astrbot-deadman[all]"

# Launch the detached Web Console (survives closing your terminal window)
astrbot-deadman console
```

Follow the **4-Step Onboarding Wizard** on first launch:
1. **Data & Privacy Scope**: Auto-discover AstrBot `data/` (or switch to Generic Folder), use the unified Scope Picker (identical across Wizard Step 1 and Rules) to select whitelisted groups, confirm your 3-mode private chat policy (default: strip all), and review every plugin's 4-tier disposition with localized metadata, 1-click presets, and the expandable `plugin_data/` file drawer.
2. **Private Vault & Token**: Create a **private** GitHub repository `<your-username>/<your-private-vault>`, paste a single-repo Fine-Grained PAT, choose your cloud polling cadence (default `3h ≈ 240 min/mo`), and click **One-Click Initialize Private Repo**.
3. **First Dry-Run Build & 7/7 Audit**: Watch live SSE logs verify sanitization, 7/7 zero-leak gates, and restore integrity.
4. **Rehearse & Autostart**: Preview the 5-minute confirmation dialog, send test notifications, and enable **Silent Boot Guardian (0 MB idle)**—plus the optional **Silent Boot Web Console** (quiet login service, no browser popup)—under **Rules → Autostart & Background Guardian** (or via `astrbot-deadman tasks install`). The switch stays safely in **DRILL** mode until you intentionally flip the crimson safety cover to **ARMED**.

### 2. Linux & macOS (Desktop or Headless)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "astrbot-deadman[all]"

# Start Web Console (prints URL cleanly over SSH when --no-browser is set)
astrbot-deadman console --no-browser

# Install native background scheduling (systemd --user / crontab on Linux; launchd on macOS)
astrbot-deadman tasks install

# Or run the single-process foreground daemon + embedded Web Console (ideal for systemd units or containers)
astrbot-deadman daemon --with-console --host 127.0.0.1 --port 18972
```

> **Headless Server Tip**: Servers without mouse/keyboard activity should enable **AstrBot Owner Chat Auto-Keepalive** or **Webhook Keepalive** (`POST /api/webhooks/keepalive`) in the Rules tab.

### 3. Docker / NAS Deployment (Synology / Unraid / TrueNAS / VPS)

This repository ships a multi-stage non-root `Dockerfile` and a documented `docker-compose.yml`:

```bash
git clone https://github.com/JosephTian876/astrbot-deadman.git
cd astrbot-deadman

# 1. Create .env (recommended: chmod 600 .env)
cat <<'EOF' > .env
TZ=UTC
ASTRBOT_DATA_PATH=/srv/astrbot/data
ASTRBOT_DEADMAN_GITHUB_TOKEN=github_pat_REPLACE_ME
ASTRBOT_DEADMAN_CONSOLE_AUTH_TOKEN=replace-with-a-strong-passphrase
# Add your LAN IP or reverse-proxy hostname if accessing remotely:
ASTRBOT_DEADMAN_WEB_ALLOWED_HOSTS=localhost,127.0.0.1
EOF

# 2. Launch daemon + headless Web Console (AstrBot data mounted read-only :ro)
docker compose up -d --build

# 3. Verify healthcheck
docker compose ps
```

> **Security Note**: `docker-compose.yml` binds `127.0.0.1:18972` by default. Access remotely via SSH port-forwarding, Tailscale, or an HTTPS reverse proxy, and keep `ASTRBOT_DEADMAN_WEB_HEADLESS_AUTH_ENABLED=true`.

### CLI Quick Reference

| Command | Description |
| :--- | :--- |
| `astrbot-deadman console` | Launch the detached Web Console (`127.0.0.1:18972`) |
| `astrbot-deadman demo` | Launch the zero-side-effect interactive Demo Mode |
| `astrbot-deadman daemon --with-console --host 0.0.0.0 --port 18972` | Run background tick/backup scheduler + Web Console in one process |
| `astrbot-deadman discover` | Read-only scan of AstrBot or target folder, previewing groups & plugin policies |
| `astrbot-deadman backup-sync` | Run build → 7/7 audit → verify → atomic upload to private Release |
| `astrbot-deadman status` | Display current stage, countdown, liveness signals, and cloud/PAT health |
| `astrbot-deadman heartbeat` | Record a manual keepalive and push to cloud |
| `astrbot-deadman pause` / `resume` | Pause or resume monitoring (timestamp-arbitrated with cloud) |
| `astrbot-deadman arm` / `disarm` | Arm live handover or return to Drill mode |
| `astrbot-deadman unlock-trigger` | Explicitly unlock post-trigger `trigger_locked` read-only state |
| `astrbot-deadman decrypt <file.enc>` | Decrypt an `ADME1` encrypted archive interactively |
| `astrbot-deadman tasks {install\|uninstall\|status} [--scope guardian\|web\|all]` | Manage native OS scheduled tasks (`guardian` tick+backup, `web` silent console autostart, or `all`) |

---

## 3-Mode Private Chat Policy & 4-Tier Plugin Disposition

### 3-Mode Private Chat Policy (Safest Default)

Regardless of which private chat policy you choose, **API keys, bot tokens, private relay hosts, `admins_id` (always reset to `["astrbot"]`), cookies, security tables (`api_keys`, `attachments`, `interactive_views`), OS home paths, and `custom_denylist` terms ALWAYS remain 100% scrubbed**:

| Mode | Config Value | Retained Scope | Audit Gates 3 / 5 / 7 Guarantee | Recommended Use |
| :--- | :--- | :--- | :--- | :--- |
| **Strip All Private Chats**<br>*(Default)* | `strip_all` | Whitelisted group chats & bot persona only; zero IM DMs or WebChat threads | Hard-fails on any owner/private residue across text, SQLite rows, FTS5, and raw freelist pages | Public community handover (safest default) |
| **Keep Selected Private Chats** | `whitelist_only` | Only explicitly whitelisted DMs and their matching plugin memories | Permits selected sessions only; **all non-whitelisted / stranger DMs remain hard-blocked by Gates 3, 5 & 7** | Selective personal continuity (pair with AEAD encryption) |
| **Keep All Private Chats** | `keep_all` | All IM DMs, WebChat threads, and private plugin memories | Records retained count explicitly in audit report while strictly scrubbing secrets, paths, `admins_id`, and security tables | Full personal archive for trusted passphrase holders (strongly pair with AEAD encryption) |

### 4-Tier Third-Party Plugin Disposition & Smart Manager

Because third-party AstrBot plugins store arbitrary schemas in `plugin_data/`, the Web Console automatically extracts localized Chinese/i18n plugin titles and descriptions (`metadata.yaml` + `.astrbot-plugin/i18n/`), flags uninstalled **`Leftover` (`is_orphan_data`)** data directories, and provides **1-click presets** (*Recommended Defaults*, *Exclude Leftovers*, *Set Unknown → Plugin Only*), multi-select **batch actions**, an expandable **`plugin_data/` file drawer**, and per-tier **hover tooltips**:

| Tier | Policy Value (UI Label) | Plugin Code | Plugin Config | `plugin_data/` | Intended Use |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **Tier 1** | `rule`<br>*Rule Sanitize* | Cleaned (strips runtime DBs/logs/cookies) | 3-layer redacted | **Precisely sanitized via declarative JSON rule** | Plugins matched by built-in or user-supplied `plugin_rules/<id>.json` (6 generic policy-aware rules ship out of the box) |
| **Tier 2** | `holdback`<br>*Plugin Only · No Data (Default)* | Cleaned | 3-layer redacted | **Skipped** (omitted from archive; noted in `RESTORE-GUIDE.md`) | **Default for every unknown third-party plugin.** Keeps plugin installable while eliminating unvetted data leaks |
| **Tier 3** | `generic_scrub`<br>*Generic Scrub* | Cleaned | 3-layer redacted | **Explicit opt-in recursive scrubbing** | Scrubs JSON/text/SQLite (enforces private chat policy, anonymizes group IDs, runs `PRAGMA secure_delete=ON` + FTS5 rebuild + `VACUUM`), verified by all 7 audit gates |
| **Tier 4** | `exclude`<br>*Exclude* | **Excluded** | **Excluded** | **Excluded** | Uninstalled leftovers, strictly private, or sensitive plugins; zero residue enforced by Audit Gate 2 |

Want to contribute an exact `rule` for a community AstrBot plugin? You only need a ~20-line JSON file—no Python required. See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Frequently Asked Questions (FAQ)

<details>
<summary><strong>1. Does monitoring stop if I close the browser window or reboot?</strong></summary>

No. The Web Console is purely a control surface. Enabling **Silent Boot Guardian (0 MB idle)** under **Rules → Autostart & Background Guardian** registers native OS schedulers (Windows Task Scheduler, Linux `systemd --user` / `crontab`, macOS `launchd`)—or Docker `daemon`—so liveness checks and periodic archive syncs survive browser closes and reboots. If you also want the local console port or external Webhook keepalive endpoint ready immediately after login, toggle on the optional **Silent Boot Web Console** service (runs silently with `--no-browser`, never opening a browser window).
</details>

<details>
<summary><strong>2. What happens if my computer stays powered off or suffers hardware failure?</strong></summary>

Your private GitHub repository `<your-username>/<your-private-vault>` holds both `state/heartbeat.json` and your latest 7/7-audited private Release. While your machine is offline, GitHub Actions polls on your configured interval (default every 3h): it sends a **cloud 48h offline pre-warning**, and if `trigger_hours + cloud_grace_minutes` elapses with no mobile `keepalive` or `pause`, it automatically publishes the repository and dispatches trusted-contact notices.
</details>

<details>
<summary><strong>3. Could an obscure third-party AstrBot plugin leak private DMs or cookies?</strong></summary>

Not by default. Any plugin without a declarative rule defaults to **`Plugin Only · No Data` (`holdback`)**—its `plugin_data/` is skipped while its code directory is stripped of runtime `.db`/`.sqlite*`/`.env*`/`*cookie*`/`.log` files and its config passes 3-layer redaction. You can also expand any plugin's `plugin_data/` file drawer directly in the Web Console or use the *Exclude Leftovers* preset to remove uninstalled orphan directories. Even if you explicitly opt a plugin into `Generic Scrub` (`generic_scrub`), the resulting archive must pass all **7/7 independent zero-leak audit gates** (including raw binary SQLite freelist scanning) before upload is allowed.
</details>

<details>
<summary><strong>4. What if my archive exceeds GitHub Release's 2 GiB single-asset limit?</strong></summary>

`astrbot-deadman` excludes bulky media caches by default (`include_media_cache: false`) and automatically splits archives larger than `max_single_file_mib` (default `1800 MiB`) into `.part001`, `.part002`, etc. It generates a **dual-level `SHA256SUMS.txt`** (covering every part plus the full reassembled ZIP) and embeds copy-paste reassembly & checksum commands (`copy /b` for Windows, `cat` for Linux/macOS) directly into `RESTORE-GUIDE.md`.
</details>

<details>
<summary><strong>5. How do I handle Fine-Grained PAT expiration and rotation?</strong></summary>

Both local and cloud components inspect GitHub's `github-authentication-token-expiration` header, show a live countdown pill in the Web Console, and fire staged alerts at **30d, 7d, 1d, and expired**. To rotate, mint a new single-repo Fine-Grained PAT (`Contents`, `Administration`, `Workflows`, `Secrets`), paste it in **Seal & Arm → Update Token**, check **Sync `DEADMAN_RELEASE_TOKEN`**, and save—both local secret storage and cloud Actions secrets update in one step.
</details>

<details>
<summary><strong>6. How does a recipient recover an AEAD-encrypted archive years later?</strong></summary>

When `encryption_enabled` is `true`, `astrbot-deadman` first runs the full 7/7 audit on the plaintext ZIP, streams it through `ADME1` (`AES-256-GCM` + `scrypt`), removes the temporary plaintext file, and uploads the `.enc` file alongside a **zero-dependency standalone script (`decrypt_archive.py`)** and step-by-step instructions in `RESTORE-GUIDE.md`. Any machine with Python 3.10+ can decrypt offline:
```bash
pip install cryptography
python decrypt_archive.py continuity-backup.zip.enc
```
The passphrase is prompted interactively (never passed on the CLI) and full SHA-256 integrity is verified automatically. Share the passphrase with trusted recipients out-of-band—lost passphrases cannot be recovered.
</details>

---

## Security, Disclaimer & Contributing

- **Threat Model, 7-Gate Audit & `ADME1` Encryption Spec**: [SECURITY.md](SECURITY.md)
- **Legal Disclaimer & Rehearsal-First Guidance**: [DISCLAIMER.md](DISCLAIMER.md)
- **Contribute a 20-Line Plugin Rule & Local Dev Guide**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Third-Party Open-Source Notices**: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

## License

Released under the [MIT License](LICENSE). 100% clean-room original code.
