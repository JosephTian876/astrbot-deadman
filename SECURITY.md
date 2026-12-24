# Security Policy & Threat Model

`astrbot-deadman` handles sensitive automation: it inspects live bot/folder data, sanitizes private records, stores repository credentials, and—only after verified inactivity—publishes a previously private repository. This document states clearly **what the design protects against**, **what it does NOT protect against**, how the **7-Gate Zero-Leak Auditor** and **optional AEAD (`ADME1`) encryption** work, and how to report vulnerabilities responsibly.

---

## 1. Honest Threat Model

### What `astrbot-deadman` Protects Against

| Threat / Failure Mode | Built-in Mitigation |
| :--- | :--- |
| **Leaking API keys, bot tokens, relay hosts, or webhooks into public archives** | 3-layer automatic config redaction (`CONFIG_METADATA_2` + plugin `_conf_schema.json` + 18-platform key/host/regex scrubbing) followed by independent Gate 4 scanning across all text, JSON, config, and SQLite files. |
| **Leaking private DMs, WebChat threads, or owner identity** | Universal 18-platform `split(":", 2)` UMO filtering defaults to **`strip_all`** (drops all `FriendMessage`, `OtherMessage`, `webchat!`, and private-only platform records, strips `unique_session=True` sender IDs, removes owner IDs, and enforces zero residue in Gates 3, 5 & 7). Users may opt into **`whitelist_only`** (retaining only explicitly selected private chats while stranger DMs stay hard-blocked by Gates 3, 5 & 7) or **`keep_all`**—in all three modes, API keys, tokens, relays, `admins_id`, cookies, security tables, OS paths, and `custom_denylist` remain 100% scrubbed. |
| **Unknown third-party AstrBot plugins leaking unvetted schemas** | All unknown plugins default to **`Plugin Only · No Data` (`holdback`)** (code stripped of runtime `.db`/`.env`/`*cookie*`/`.log` + redacted config; `plugin_data/` completely skipped), and uninstalled leftover `plugin_data/` folders are flagged as `is_orphan_data` for easy exclusion. Opt-in `generic_scrub` still must pass all 7 audit gates. |
| **Forensic recovery of deleted rows from SQLite freelist pages or FTS5 shadow tables** | Every scrubbed SQLite database enforces `PRAGMA secure_delete = ON`, rebuilds/cleans FTS5 shadow tables (`*_content`, `*_data`), runs `VACUUM` through an optimized batched scrubbing engine (~3.6× faster on large databases), and passes raw binary byte scanning in Gate 5. |
| **Symlink / NTFS junction escape or Folder self-inclusion exfiltrating runtime secrets** | Strict `realpath` / containment checks (`ensure_within_root`) block symlink/junction escapes, and `FolderAdapter` automatically self-excludes nested runtime paths (`state_dir`, `secrets_dir`, `output_dir`, `workdir`, `.master_key`, `local_state.json`) during both build and independent audit. |
| **Corrupted or missing cloud backups after mid-upload network drops** | Atomic Release replacement: uploads versioned assets first, verifies HTTP `201` and byte size, and deletes superseded assets only after verification succeeds. |
| **Split-brain pause/resume conflicts, duplicate post-release broadcasts, or post-trigger resets** | `paused_updated_at_utc` last-write-wins arbitration across local/mobile; pre-fire cloud heartbeat re-fetch race veto; Local ↔ Cloud post-release notification deduplication preventing double farewell sends; post-trigger `trigger_locked` read-only lock blocking silent resets until explicit unlock. |
| **Post-release IM token leakage or accidental `@all` group spam during drill testing** | Every post-release IM target token is isolated in `SecretStore` under a validated `im_token_*` key (never persisted in plaintext `config.json`, reserved core keys rejected); query-string `access_token` values are stripped and scrubbed; local/loopback IM endpoints are excluded from cloud secret bundles (`DEADMAN_POST_RELEASE_JSON`); and drill tests default to `suppress_mentions=true` with a safe 3-button confirmation dialog. |
| **Local Web Console CSRF, DNS rebinding, or plaintext secret exposure** | Strict `Host` allowlist (`127.0.0.1`, `localhost`, plus explicitly configured hosts), `HttpOnly; SameSite=Strict` session cookies, mandatory `X-CSRF-Token` on state-changing requests, optional headless login token, and OS-native secret storage (`Env` / Docker Secrets / Windows DPAPI / macOS Keychain / `0600` AES-256-GCM file). |
| **Audit reports or logs re-leaking matched secrets** | All audit hit previews and error messages pass through masking (`sk-****...****`) and secret scrubbing (`scrub_secret`), including URL-encoded forms. |

### What `astrbot-deadman` Does **NOT** Protect Against

> [!WARNING]
> Understand these explicit boundaries before arming a live repository.

1. **PII inside binary media files**: Regex, schema, and SQLite audits **cannot** inspect pixels in images/screenshots, EXIF GPS metadata in photos, or spoken personal information / voiceprints inside audio/video attachments. Keep `include_media_cache: false` (default) and exclude personal media directories unless intentionally sanitized or encrypted.
2. **GitHub account compromise or leaked Fine-Grained PAT**: Anyone with write/admin access to your GitHub account or your vault's PAT can download private releases, alter workflow files, or make the repository public manually. Enable hardware/app 2FA on GitHub, scope your Fine-Grained PAT strictly to **one single private vault repository**, and rotate it before expiration.
3. **Host OS / root compromise**: If malware or an attacker already has local user/admin privileges on the host running `astrbot-deadman`, they can read your live AstrBot data or OS credential store directly.
4. **Unencrypted private-chat opt-in (`whitelist_only` / `keep_all` without AEAD)**: While `strip_all` is the default, explicitly opting to retain selected or all private chats **without** enabling `archive.encryption_enabled = true` means those retained conversations will be readable in plaintext if the repository becomes public (secrets, `admins_id`, cookies, OS paths, and denylist terms remain scrubbed). Pair private-chat retention with `ADME1` AEAD encryption whenever sharing only with trusted recipients.
5. **Weak or lost AEAD encryption passphrases**: When `archive.encryption_enabled = true`, confidentiality relies entirely on passphrase strength and out-of-band handover to trusted recipients. A weak passphrase can be offline brute-forced once published; a lost passphrase makes the encrypted archive permanently unrecoverable.
6. **Irreversibility of public exposure**: Once a GitHub repository is switched from `PRIVATE` to `PUBLIC`, external crawlers or archives may copy it immediately. Reverting the repo back to `PRIVATE` later does not erase already-fetched copies.
7. **GitHub platform availability or Actions cron latency**: Scheduled GitHub Actions workflows are best-effort and may run late or experience platform outages (see [DISCLAIMER.md](DISCLAIMER.md)).

---

## 2. Independent 7-Gate Zero-Leak Audit Architecture

Every AstrBot continuity archive (single ZIP or reassembled split `.partNNN` parts) is verified by `ZeroLeakAuditor` (`src/astrbot_deadman/adapters/astrbot/auditor.py`) **before** optional encryption and **before** any upload or public transition. The auditor is **fail-closed**: unreadable/corrupt archives or any hit in any gate immediately fails the build and deletes staged output artifacts. Each `AuditReport` explicitly records `private_chat_policy` and `retained_private_chat_count` alongside per-gate results.

| # | Gate ID | What It Independently Verifies |
| :---: | :--- | :--- |
| **1** | `gate_manifest_checksums` | Rejects duplicate ZIP members, enforces `manifest.json` schema `>= 1.1`, detects unlisted members, and verifies every listed file's streaming SHA-256 via constant-time `hmac.compare_digest`. *(Always strict across all private-chat modes.)* |
| **2** | `gate_excluded_paths` | Blocks path traversal (`..` / absolute paths), excluded plugin code/configs/data, `.env*`, `*.dpapi`, `*.pem`, `*.key`, SQLite WAL/SHM/journal sidecars (`*-wal`, `*-shm`, `*-journal`), and any runtime `.db`/`.sqlite*` (or disguised `SQLite format 3\x00` magic files) inside `directories/plugins/`. *(Always strict across all private-chat modes.)* |
| **3** | `gate_owner_and_private_identity` | Policy-aware identity scan across all text, JSON, config, and SQLite databases (detected by binary magic header, including inside `directories/plugins/`): under **`strip_all`** (default), blocks all `owner_ids`, private UMOs (`:FriendMessage:`, `webchat!`), and private session IDs; under **`whitelist_only`**, allows only explicitly retained private UMOs/sessions and hard-fails on any non-whitelisted / stranger DM; under **`keep_all`**, logs the explicit policy & retained count while keeping `admins_id` and Gates 1, 2, 4, 6 & 7 security checks strictly enforced. |
| **4** | `gate_secrets_and_relays` | Scans all text, JSON, config, and SQLite databases for harvested config secrets, private relay hosts, cookies, and universal credential/webhook patterns (`sk-`, `AIza`, `gh*`, `github_pat_`, `xox*-`, Telegram bot tokens, AWS keys, HuggingFace tokens, AstrBot OpenAPI `abk_*` keys, JWTs, PEM private keys, `scheme://user:pass@` URLs, Discord/Slack/Feishu/DingTalk/WeCom/generic webhooks). *(Always strict across all private-chat modes.)* |
| **5** | `gate_sqlite_integrity_and_fts` | Opens every archived SQLite file read-only (`?mode=ro` + `PRAGMA query_only=ON`), runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, inspects FTS5 shadow tables (`*_content`, `*_data`), and scans raw binary SQLite pages (UTF-8 and UTF-16LE) for un-vacuumed freelist residue—enforcing zero disallowed/non-whitelisted DM or secret bytes under both `strip_all` and `whitelist_only`. |
| **6** | `gate_os_paths_and_denylist` | Scans all files and SQLite databases for hardcoded OS home paths (`C:\Users\<user>`, `/Users/<user>`, `/home/<user>`) and every user-configured `custom_denylist` keyword. *(Always strict across all private-chat modes.)* |
| **7** | `gate_main_db_invariants` | Parses `databases/main_db.json` and enforces that security tables (`api_keys`, `attachments`, `interactive_views`, `interactive_view_actions`, `dashboard_trusted_devices`) are ALWAYS empty, `cmd_config.json["admins_id"] == ["astrbot"]`, `chatui_projects.workspace_path == ""`, `conversation_events` parent/sequence chains remain structurally valid, and private/WebChat rows in `conversations_v3`, `platform_message_history`, `preferences`, and `webchat_threads` strictly match the active `private_chat_policy` (zero in `strip_all`, zero non-whitelisted DMs in `whitelist_only`). |

---

## 3. Optional AEAD Encrypted Archive Specification (`ADME1`)

Archive encryption is **opt-in and disabled by default** (`archive.encryption_enabled = false`) so public community continuity archives can be restored without passphrase friction. When enabled (`pip install "astrbot-deadman[crypto]"`), `StreamingAeadCipher` (`src/astrbot_deadman/crypto/aead.py`) encrypts the audited archive using the self-describing `ADME1` envelope format:

### Binary Layout

```text
[8 bytes]   Magic: b"ADME1\x00\x00\x00"
[4 bytes]   Header length: uint32 big-endian (1 .. 65,536 bytes)
[N bytes]   UTF-8 JSON header (v=1, scheme, kdf, n, r, p, salt_b64, base_nonce_b64,
            chunk_size, orig_name, orig_size, orig_sha256)
[frames...] Repeated until EOF:
              [4 bytes] chunk_ct_len: uint32 big-endian (plaintext_len + 16)
              [L bytes] AES-256-GCM ciphertext || 16-byte authentication tag
```

### Cryptographic Properties

- **Cipher**: `AES-256-GCM` (`aes256gcm-scrypt-v1`), constant-memory streaming in `1 MiB` default chunks (handles multi-GiB archives safely).
- **KDF**: `scrypt` with `N = 131072` (`2^17`), `r = 8`, `p = 1` (~128 MiB memory cost), random 256-bit salt per archive, and a strict 1 GiB memory DoS cap during header parsing.
- **Unique Nonce Derivation**: 96-bit `base_nonce XOR chunk_index` (capped at `2^32` chunks per NIST SP 800-38D single-key bounds) — zero nonce reuse.
- **Full Header & Framing Authentication**: Per-chunk AAD is `header_bytes || uint64_be(chunk_index) || uint8(is_final)`, rejecting header tampering, chunk reordering, duplication, deletion, truncation, or trailing garbage bytes.
- **End-to-End Plaintext Verification**: Decryption streams to an atomic temporary file, verifies final byte length and SHA-256 against the authenticated header via `hmac.compare_digest`, and replaces the target only on full success.
- **Zero-Dependency Offline Recovery**: Encrypted releases bundle `decrypt_archive.py` (`src/astrbot_deadman/crypto/standalone_decrypt.py`), requiring only Python 3.10+ and `cryptography`. Passphrases are read interactively via `getpass` (or piped stdin) and are **never** accepted as CLI flags.

---

## 4. Secret Storage & Least-Privilege GitHub PAT Guidance

- **Secret Resolution Precedence**: Environment variables (`ASTRBOT_DEADMAN_*`) → Docker Secrets (`/run/secrets/<key>`) → OS native vault (Windows DPAPI / macOS Keychain) → `0600` AES-256-GCM encrypted local file (`state/secrets/*.sec`). Per-target IM farewell credentials (`im_token_*`) and webhook URLs (`webhook_url_*`) are stored exclusively in `SecretStore` (never plaintext `config.json`), and cloud secret bundles enforce GitHub's 48 KiB limit while automatically excluding loopback/LAN-only IM endpoints.
- **Recommended Fine-Grained PAT Scope** (restricted strictly to your single private continuity vault repository `<your-username>/<your-private-vault>`):
  - `Contents`: Read and write (heartbeat, cloud state, Releases, bootstrap files)
  - `Administration`: Read and write (required solely to switch repository visibility from `private` to `public` upon confirmed trigger)
  - `Workflows`: Read and write (deploying/updating `.github/workflows/deadman-watch.yml` and re-enabling disabled workflows)
  - `Secrets`: Read and write (uploading `DEADMAN_RELEASE_TOKEN` and optional notification secrets via `PyNaCl` SealedBox)
  - **All other repositories & account-wide permissions**: **None**.

---

## 5. Supported Versions & Reporting a Vulnerability

| Version | Security Updates |
| :--- | :---: |
| `1.2.x` | ✅ Supported |
| `1.1.x` | ✅ Supported |
| `1.0.x` | ✅ Supported |
| `< 1.0` | ❌ Unsupported |

### Responsible Disclosure

**Please do NOT open a public GitHub Issue for security vulnerabilities** (such as sanitizer bypasses, audit gate false negatives, auth/CSRF bypasses, or cryptographic flaws).

Instead, report privately via **GitHub Security Advisories**:
- https://github.com/JosephTian876/astrbot-deadman/security/advisories/new

Please include:
1. Affected version, OS/deployment mode, and adapter (`astrbot` or `folder`).
2. Minimal synthetic reproduction steps (please do not attach real secrets or private chat exports).
3. Impact assessment and any suggested remediation.

We aim to acknowledge reports within **72 hours**, coordinate a fix and regression test promptly, and credit reporters (unless anonymity is requested) once a patched release is available.
