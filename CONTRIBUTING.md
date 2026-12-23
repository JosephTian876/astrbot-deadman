# Contributing to `astrbot-deadman`

Thank you for helping make `astrbot-deadman` safer, cleaner, and more useful for the AstrBot and self-hosting communities!

One of the highest-impact ways to contribute requires **zero Python code**: writing a ~20-line declarative JSON sanitization rule for a community AstrBot plugin.

---

## 1. Add a New Plugin Sanitization Rule in ~20 Lines (No Python Needed!)

By default, `astrbot-deadman` puts every unknown AstrBot plugin into **`holdback`** mode (withholding `plugin_data/` to guarantee zero private leaks). When you add a declarative JSON rule file under:

```text
src/astrbot_deadman/adapters/astrbot/plugin_rules/<plugin_id>.json
```

users immediately get **Tier-1 (`rule`)** precision sanitization for that plugin—preserving clean community/group data while stripping owner IDs, private DMs, credentials, and logs.

### Minimal ~20-Line Rule Example

Create `src/astrbot_deadman/adapters/astrbot/plugin_rules/my_community_plugin.json`:

```json
{
  "schema_version": 1,
  "plugin_id": "astrbot_plugin_my_community_plugin",
  "aliases": ["my_community_plugin", "astrbot-plugin-my-community-plugin"],
  "display_name": "My Community Plugin",
  "config_rules": {
    "clear_paths": ["api_key", "admin_ids", "owner_ids"],
    "filter_whitelist_groups": ["whitelist_groups", "enabled_groups"]
  },
  "data_rules": {
    "default_action": "deny",
    "include_globs": ["*.db", "**/*.json"],
    "exclude_globs": ["**/*.log", "**/cache/**", "**/*-wal", "**/*-shm"],
    "json_transforms": [
      {
        "path_glob": "**/*.json",
        "drop_private_keys_in": ["sessions", "umos"],
        "drop_owner_keys_in": ["users"],
        "anonymize_group_keys_in": ["groups"]
      }
    ],
    "sqlite": [
      {
        "path_glob": "**/*.db",
        "truncate_tables": ["private_logs"],
        "delete_where_private": [
          { "table": "records", "umo_column": "umo", "user_column": "user_id", "group_column": "group_id" }
        ],
        "anonymize_group_columns": [
          { "table": "records", "column": "group_id", "is_umo": false }
        ]
      }
    ]
  },
  "main_db_preferences_drop_keys": []
}
```

### Rule Design Principles (Required)

1. **Always fail closed**: Set `"default_action": "deny"` inside `data_rules` and explicitly allow only the file globs you have audited (`include_globs`), while excluding logs, caches, cookies, and SQLite sidecars (`*-wal`, `*-shm`, `*-journal`).
2. **Never hardcode personal IDs or real secrets**: Rules must be 100% generic across all 18 AstrBot platforms (numeric IDs and string IDs alike).
3. **Rebuild FTS5 indexes when scrubbing FTS tables**: If a SQLite database contains FTS5 virtual tables (e.g., `memories_fts`), list them in `"fts_rebuild_tables"` so deleted private rows cannot survive in `*_content` / `*_data` shadow tables.
4. **Verify your rule with `PluginRuleRegistry`**:

```bash
python -c "from astrbot_deadman.adapters.astrbot.plugin_rules.loader import PluginRuleRegistry; r = PluginRuleRegistry.load_default(); print(r.match('my_community_plugin'))"
```

### Supported Rule Schema Fields (`schema_version: 1`)

| Section | Field | Purpose |
| :--- | :--- | :--- |
| Top-level | `plugin_id`, `aliases`, `display_name` | Canonical ID plus folder/hyphenated aliases matched case-insensitively |
| `config_rules` | `clear_paths`, `reset_values`, `filter_whitelist_groups` | Clear secret/owner keys, reset flags (e.g. `enable_private_memory: false`), keep only whitelisted groups |
| `data_rules` | `default_action`, `include_globs`, `exclude_globs`, `reset_json` | Fail-closed file selection (`"deny"`) and static JSON resets |
| `data_rules.json_transforms[]` | `path_glob`, `clear_keys`, `reset_values`, `drop_private_keys_in`, `drop_owner_keys_in`, `anonymize_group_keys_in`, `filter_private_items_in`, `scrub_text_fields` | Targeted key/object/array scrubbing for JSON files in `plugin_data/` |
| `data_rules.sqlite[]` | `path_glob`, `truncate_tables`, `delete_where_private`, `anonymize_group_columns`, `fts_rebuild_tables`, `scrub_text_columns` | Table truncation, private/owner row removal, deterministic group anonymization, FTS5 rebuild, and text column redaction (engine automatically applies `PRAGMA secure_delete=ON` + `VACUUM`) |
| Top-level | `main_db_preferences_drop_keys` | Glob patterns of sensitive preference keys to drop from AstrBot's `data_v4.db` `preferences` table |

See existing built-in examples in `src/astrbot_deadman/adapters/astrbot/plugin_rules/` (e.g. `point_system.json`, `memory_companion.json`, `video_watch.json`).

---

## 2. Local Development Setup

Requires **Python 3.10+**.

```bash
git clone https://github.com/JosephTian876/astrbot-deadman.git
cd astrbot-deadman

python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install --upgrade pip
pip install -e ".[all,dev]"
```

---

## 3. Running Tests, Linter & Zero-Leak Checks

Before opening any Pull Request, run the exact same three verification gates enforced by [CI](.github/workflows/ci.yml):

```bash
# 1. Full unit & integration test suite (parallel)
pytest -n auto

# 2. Ruff lint check (line-length=100, target py310)
ruff check src/ scripts/ tests/ packaging/

# 3. Repository personal-leak & credential scanner (must report 0 findings)
python scripts/check_no_personal_leaks.py
```

---

## 4. Clean-Room & License Firewall Policy (MIT)

`astrbot-deadman` is **100% clean-room original MIT code**.

- **Do NOT copy, port, or derive** code, templates, CSS, or copy from GPL, AGPL, LGPL, BSL, or unlicensed repositories.
- **Zero personal data in commits**: Never commit real tokens, webhook URLs, personal user IDs, group names, or hardcoded local home paths (`C:\Users\<real-name>`, `/home/<real-name>`, `/Users/<real-name>`). Use clearly synthetic test fixtures (e.g. `alice`, `bob`, `user`, `example`) and verify with `python scripts/check_no_personal_leaks.py`.
- **Keep core dependencies lean**: `pyproject.toml` keeps core `dependencies = []` (Python stdlib only); heavy crypto/YAML libraries belong in optional extras (`[crypto]`, `[yaml]`, `[all]`).

---

## 5. Pull Request Checklist

- [ ] Focused scope (one rule, bug fix, or clearly scoped enhancement per PR).
- [ ] Unit/regression tests added for new code paths or plugin rules.
- [ ] `pytest -n auto` passes with 0 failures.
- [ ] `ruff check src/ scripts/ tests/ packaging/` passes with 0 errors.
- [ ] `python scripts/check_no_personal_leaks.py` passes with 0 findings.
