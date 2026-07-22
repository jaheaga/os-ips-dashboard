# Changelog

## 1.0.0 (2026-07-22)

Initial open-source release.

### Features

- Category-based domain blocking using Hagezi/BlocklistProject lists
- Suricata dataset rules for TLS SNI, HTTP Host, and QUIC SNI inspection
- Per-network policies with category exemptions, allowlists, and blocklists
- Whitelist-only mode for strict network segments
- Auto-isolation of compromised hosts via pf table with email alerts
- Real-time web dashboard with event summary, timeline, and top domains/IPs
- Activity page with per-device investigation and CSV export
- SQLite event database with WAL mode for fast queries
- Scheduled HTML email reports (daily/weekly/monthly) with charts
- One-click IDS setup (Suricata configuration, rulesets, blocklists)
- QUIC filtering with three modes (block all, filter by domain, allow all)
- Per-network QUIC block rules via OPNsense MVC firewall
- LAN subnet change utility with config.xml and rule regeneration
- Customizable blocklist sources via category-sources.json
- Suricata unix socket integration for instant dataset reloads
- OPNsense cron job registration for automated updates and reports
- Boot hooks for rule restoration after OPNsense upgrades
