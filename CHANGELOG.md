# Changelog

## 1.3.1 (2026-12-17)

- Packaging fix: keep the package name `os-ips-dashboard-devel`. The 1.3.0
  package was built as `os-ips-dashboard` and conflicts with existing
  installs; use 1.3.1 instead.

## 1.3.0 (2026-12-17) — OPNsense 26.7 compatibility

- **Data moves to `/usr/local/etc/ips-dashboard/`.** OPNsense 26.7.9+ deletes
  every .json/.lst/.txt file in Suricata's `opnsense.rules/` that it didn't
  install — all of the plugin's settings and domain lists. Data is migrated
  automatically on install, service start and boot. Install 1.3.0 before
  upgrading to OPNsense 26.7.
- Package installs on both OPNsense 26.1 (FreeBSD 14) and 26.7 (FreeBSD 15).
- Setup enables only rulesets your OPNsense offers; Settings warns when
  abuse.ch feeds are unavailable (26.7 needs an abuse.ch token).
- No longer overwrites OPNsense's rule-updater.config or old model versions.
- The Unbound boot fix only acts when Unbound failed to start (it disabled
  OPNsense's own DNS blocklist module).
- Fix: allowlist and per-network blocklist rules for plain HTTP never loaded
  (Suricata 8 rejects `nocase` with `http.host`).
- abuse.ch URLhaus/ThreatFox need a free Auth-Key (auth.abuse.ch); on OPNsense
  26.7 enter it in Intrusion Detection > Administration > Download.

## 1.2.0 (2026-12-16)

### Fixes
- Enabling or disabling a category in the dashboard now takes effect right
  away (before, it waited for the next nightly rule update). A reload
  requested while Suricata is still reloading is queued and retried.

### Features
- Setup recommends LAN, VPN (WireGuard/Tailscale/OpenVPN) and VLANs whose
  parent NIC isn't inspected; VLANs on an inspected parent are shown as covered.
- Activity: Type (threat signatures / category blocks) and Severity filters,
  severity column. Dashboard: "Threat Signatures" card.

## 1.1.0 (2026-12-16)

### Security
- The dashboard is only reachable through the OPNsense login. The old
  `/ipsdashboard/` web server passthrough did not check authentication
  and is removed on upgrade. The local service now requires a shared secret.

### Features
- Isolation exemptions (Dashboard > Isolation): don't isolate a device,
  a signature, or a device + signature; "Release & exempt" buttons.
- Tailscale networks are recognized as 100.64.0.0/10, so exit-node
  clients get per-network policies and isolation.

### Fixes
- Isolated hosts stay isolated after a reboot.
- The firewall's own addresses are never isolated.
- Suricata settings moved to `conf.d/ipsdashboard.yaml` (no more editing
  suricata.yaml in place); a health check restarts Suricata if a nightly
  rule update breaks that file.
- Two copies of the dashboard service could fight over the port and fill
  the log; start/stop now clean up stray supervisors. Logs are rotated.
- Starting the service no longer rewrites config.xml and keeps your edits
  to the plugin's cron jobs.
- Upgrades no longer crash pkg when helper files were copied by hand, and
  the post-install steps (rule regeneration, event backfill) always finish.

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
