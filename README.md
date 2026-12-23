# astrbot-deadman

A cross-platform, MIT-licensed dead-man's switch engine with pluggable privacy-sanitized archive adapters — built first-class for **AstrBot** deployments and extensible to any generic folder archive.

> Status: Active development — see [ACTION-PLAN.md](ACTION-PLAN.md) for the full architecture and milestone roadmap.

## Highlights

- **Zero mandatory heavy core dependencies** (Python 3.10+ stdlib core; optional `[crypto]` and `[yaml]` extras).
- **Decoupled Cloud Failover**: Local heartbeat + GitHub Actions cloud watchdog, with atomic release uploads, PAT expiration monitoring, 45-day Actions keepalive, and post-trigger read-only lock.
- **Pluggable Archive Adapters**:
  - **AstrBot Adapter**: 18-platform universal UMO sanitization, schema-driven secret scrubbing (`CONFIG_METADATA_2` + `_conf_schema.json`), 4-tier plugin privacy policies (`rule` / `holdback` / `generic_scrub` / `exclude`), `PRAGMA secure_delete=ON` + `VACUUM`, zero-leak audit gate, and offline `RESTORE-GUIDE.md`.
  - **Generic Folder Adapter**: `.deadmanignore`, symlink-escape protection, live SQLite safe snapshots, secret/PII audit, ZIP64 + automatic split volumes.
- **Optional AEAD Encrypted Archive Mode (v1.0 Opt-in)**: Default-OFF streaming authenticated encryption for sensitive vaults.

## License

[MIT License](LICENSE)
