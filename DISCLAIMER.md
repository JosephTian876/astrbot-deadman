# Disclaimer & Operational Notice

Please read this notice carefully before deploying or arming `astrbot-deadman`.

---

## 1. Not a Legal Will or Estate Planning Instrument

`astrbot-deadman` is a technical open-source continuity and archive-automation tool. **It is NOT a legally binding will, testament, advance directive, power of attorney, or regulated fiduciary service.**

- Do not rely on this software for legal asset transfers, financial directives, medical wishes, or statutory inheritance instructions.
- Consult a qualified legal professional in your jurisdiction for formal estate planning.
- As stated in the [MIT License](LICENSE), this software is provided **"AS IS", WITHOUT WARRANTY OF ANY KIND**, express or implied. The authors and contributors assume no liability for missed triggers, premature/unintended releases, data loss, or privacy exposure arising from misconfiguration, third-party service changes, or unvetted archive contents.

---

## 2. Rehearsal-First Rule (Always Drill Before Arming)

Switching a private GitHub repository to `PUBLIC` is practically **irreversible** once external mirrors or search crawlers index it. Before flipping the safety cover from **DRILL (`armed: false`)** to **ARMED (`armed: true`)**, always complete a full rehearsal:

1. **Start in Demo or Drill Mode**: Explore the interface safely with `astrbot-deadman demo`, then configure your real environment with `armed: false`.
2. **Run a Full Local Build & 7/7 Audit**: Execute `astrbot-deadman backup-sync` (or trigger from the Web Console) and confirm `audit-report.json` shows **7/7 gates PASSED (`total_hits == 0`)**.
3. **Inspect the Built Archive Manually**: Open the generated ZIP locally (or decrypt the `.enc` file if AEAD encryption is enabled) and spot-check `RESTORE-GUIDE.md`, configs, whitelisted groups, and plugin directories to verify nothing personal slipped through—especially binary media or custom folder files.
4. **Rehearse the Restore Path**: Test importing/extracting the archive into an isolated sandbox (and, if using AEAD encryption, test `decrypt_archive.py` with the passphrase you plan to share).
5. **Verify Alerts & Mobile Controls**: Send test notifications across every configured channel (Webhook / IM / SMTP / Desktop), preview the confirmation popup, and practice `keepalive` / `pause` / `resume` in the GitHub Mobile App.

---

## 3. GitHub Actions Scheduling Tolerance & Cloud Caveats

`astrbot-deadman` uses GitHub Actions in your own private repository for zero-server cloud failover. Keep these platform behaviors in mind:

- **Best-Effort Cron Latency**: GitHub Actions `on.schedule` triggers are queued on shared infrastructure. Especially near the top of the hour (UTC `:00`), runs may execute **5 to 45+ minutes later** than scheduled, and in rare high-load incidents a scheduled tick can be skipped until the next cycle. `astrbot-deadman` randomizes the cron minute offset and adds `cloud_grace_minutes` to avoid race conditions, so actual cloud failover occurs within roughly `trigger_hours + cloud_grace_minutes + [0 .. cloud_check_interval_hours]`.
- **Free Private Repository Minutes Quota**: GitHub Free accounts typically include 2,000 Actions minutes/month for private repositories. Default polling (`3h` ≈ ~240 min/mo) or `6h` (~120 min/mo) stays well within quota, whereas `1h` polling (~720 min/mo) consumes more quota. Check your billing usage periodically if you run other private Actions workflows on the same account.
- **60-Day Inactivity Auto-Disable**: GitHub automatically disables scheduled workflows in repositories with no commits for 60 consecutive days. `astrbot-deadman` mitigates this with an automatic **45-day watchdog ping** written to an isolated `state/cloud_state.json` (never modifying `last_alive_utc`), and the local console alerts you with a 1-click re-enable button if a workflow is ever disabled manually or by policy.
- **Fine-Grained PAT Expiration**: If your `DEADMAN_RELEASE_TOKEN` expires and is not rotated after the `30d / 7d / 1d` alerts, the cloud watchdog will be unable to flip repository visibility until a fresh token is synced.
- **Third-Party Platform Terms**: Your use of GitHub repositories, Releases, Actions, and third-party Webhook/SMTP providers remains governed by each provider's Terms of Service and storage/rate limits.

---

## 4. User Responsibility for Content & Privacy

- Even with 3-layer automatic secret scrubbing, 4-tier plugin isolation, and 7 independent audit gates, **automated tools cannot guarantee 100% detection of every conceivable human secret** (e.g., handwritten notes inside photos, sensitive remarks spoken in voice clips, or non-standard domain-specific identifiers omitted from `custom_denylist`).
- Review your whitelisted groups, opt-in `generic_scrub` plugins, `custom_denylist` keywords, and generic folder exclusions carefully before enabling automated uploads or arming the switch.
