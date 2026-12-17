# IPS Dashboard for OPNsense

An OPNsense plugin that adds domain-level blocking, per-network policies, auto-isolation, and real-time monitoring on top of Suricata IPS.

This project started as a collection of shell scripts to automate what I was already doing manually on my OPNsense firewalls -- downloading Hagezi blocklists, converting them to Suricata rules, managing per-VLAN exceptions, and checking eve.json for threats. Over time it grew into a full plugin with a dashboard, reporting, and auto-isolation. Figured it might be useful to others running OPNsense with Suricata.

## Features

- **Category blocking** -- Hagezi/BlocklistProject domain lists converted to Suricata datasets (TLS SNI + HTTP Host + QUIC SNI)
- **Per-network policies** -- exempt specific VLANs/VPNs from categories, whitelist-only mode, per-network allowlists/blocklists
- **Auto-isolation** -- monitors eve.json for severity-1 alerts from internal hosts, blocks via pf table, sends email alerts; per-signature / per-device exemptions for false positives; survives reboots
- **Web dashboard** -- real-time event summary, category toggles, allowlist/blocklist management, per-network policy configuration
- **SQLite event database** -- events stored in SQLite for fast queries, retention management, and CSV export
- **Reports** -- scheduled HTML email reports with charts (daily/weekly/monthly), SMTP configuration UI
- **One-click IDS setup** -- Settings page configures Suricata from scratch (interfaces, mode, rulesets, blocklists)
- **QUIC filtering** -- three modes: block all QUIC, filter by domain (SNI inspection), or allow all

## Requirements

- OPNsense 24.7+ with Suricata 8+
- FreeBSD 14+
- Python 3.9+ (included with OPNsense)

## Installation

### From GitHub Releases

```sh
# Download the latest release
fetch https://github.com/jaheaga/os-ips-dashboard/releases/latest/download/os-ips-dashboard-devel-1.3_1.pkg

# Install
pkg add os-ips-dashboard-devel-1.3_1.pkg

# Open the dashboard
# Navigate to Services > IPS Dashboard in the OPNsense menu
```

### From Source

```sh
# Clone the repository
git clone https://github.com/jaheaga/os-ips-dashboard.git

# Build the package (requires the OPNsense plugins tree)
cd /usr && git clone --depth 1 https://github.com/opnsense/plugins.git
cp -r os-ips-dashboard plugins/security/ips-dashboard
cd plugins/security/ips-dashboard
make package

# Install the built package
pkg add work/pkg/os-ips-dashboard-*.pkg
```

## Quick Start

1. Install the plugin and navigate to **Services > IPS Dashboard > Settings**
2. Click **Setup IDS** to configure Suricata with recommended settings
3. Wait for the setup to complete (downloads rulesets and blocklists, ~5 minutes)
4. Switch to the **Dashboard** tab to see real-time blocking activity

## Architecture

```
src/opnsense/scripts/ips-dashboard/
|
+-- lib/                        Shared logic modules
|   +-- config.py               JSON config I/O
|   +-- db.py                   SQLite event database (WAL mode)
|   +-- xml_helpers.py          Atomic config.xml writer
|   +-- eve_parser.py           EVE JSON parser (fallback for pre-SQLite)
|   +-- isolation.py            Host isolation via pf table
|   +-- pf_rules.py             Firewall rule management
|   +-- networks.py             Network discovery from config.xml
|   +-- suricata.py             Rule generation, dataset management
|   +-- category_loader.py      Category source definitions and SID ranges
|   +-- net_helpers.py          Network/domain string helpers
|   +-- reports.py              Report generation and HTML templates
|   +-- mailer.py               SMTP email delivery
|
+-- web/                        Dashboard web server
|   +-- server.py               HTTP server (port 5637), routing
|   +-- handlers/               Request handlers for each feature
|   +-- templates/              HTML templates (dashboard, settings, reports, activity)
|
+-- daemons/                    Background services
|   +-- dashboard.py            HTTP server entry point + report CLI
|   +-- auto_isolate.py         EVE tail-follow, isolation, SQLite ingestion
|
+-- cli/                        CLI tools
|   +-- setup.py                IDS initial configuration
|   +-- categories.py           Category management (enable/disable/update/regenerate)
|   +-- change_lan.py           LAN subnet change utility
|
+-- start.sh / stop.sh          Daemon lifecycle (called by configd)
+-- add_crons.py                OPNsense cron job registration
+-- vlan_manager.py             Per-network policy management
```

### Key Design Decisions

- **Iframe behind the OPNsense login** -- the dashboard is a local Python service (127.0.0.1:5637) reached only through an OPNsense API controller (`/api/ipsdashboard/proxy/`), so the normal OPNsense session, the "Services: IPS Dashboard" privilege, CSRF protection and API keys all apply. The service rejects requests that don't carry a per-install shared secret.
- **SQLite with WAL** -- events are stored in SQLite for fast queries; WAL mode allows concurrent reads during writes
- **No external dependencies** -- all Python code uses stdlib only; no pip packages required
- **Atomic config writes** -- all config.xml modifications use temp file + `os.rename` to prevent corruption
- **Unix socket for Suricata** -- dataset operations use Suricata's unix command socket for instant rule reloads without restart

### Config Files

| File | Location | Purpose |
|------|----------|---------|
| site-config.json | `/usr/local/etc/suricata/opnsense.rules/` | General settings, LAN prefixes, QUIC mode |
| categories.json | `/usr/local/etc/suricata/opnsense.rules/` | Category enable/disable state |
| vlan-policies.json | `/usr/local/etc/suricata/opnsense.rules/` | Per-network policy overrides |
| report-config.json | `/usr/local/etc/suricata/opnsense.rules/` | Report recipients, SMTP, branding |
| events.db | `/var/db/ips-dashboard/` | SQLite event database |
| category-sources.json | `/usr/local/etc/suricata/opnsense.rules/` | Blocklist URLs |

### configd Actions

| Action | Command |
|--------|---------|
| Start services | `configctl ipsdashboard start` |
| Stop services | `configctl ipsdashboard stop` |
| Update blocklists | `configctl ipsdashboard update` |
| Regenerate rules | `configctl ipsdashboard regenerate` |
| Initial IDS setup | `configctl ipsdashboard setup` |
| Check LAN config | `configctl ipsdashboard change-lan` |

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Make your changes
4. Test on an OPNsense VM (see development section below)
5. Submit a pull request

### Development Setup

```sh
# Deploy individual files to a test VM
SCRIPTS=/usr/local/opnsense/scripts/ips-dashboard
scp -r src/opnsense/scripts/ips-dashboard/* root@<VM_IP>:$SCRIPTS/

# Restart services
ssh root@<VM_IP> 'configctl ipsdashboard stop; sleep 1; configctl ipsdashboard start'

# Check dashboard
curl -s http://<VM_IP>:5637/api/summary | python3 -m json.tool
```

### Test Checklist

- [ ] Dashboard loads and shows event data
- [ ] Settings page detects interfaces
- [ ] Category toggles work (enable/disable)
- [ ] Per-network policy changes apply
- [ ] Reports generate and send via SMTP
- [ ] Auto-isolate daemon is running (`pgrep -fl auto_isolate`)
- [ ] SQLite database populates (`sqlite3 /var/db/ips-dashboard/events.db "SELECT COUNT(*) FROM events"`)

## License

BSD 2-Clause License. See [LICENSE](LICENSE) for details.
