"""
IPS Dashboard — Host isolation logic.
Isolate/release IPs via pf table, track state and history,
send alert emails.
"""

import ipaddress
import json
import logging
import os
import subprocess
from datetime import datetime
from html import escape as html_esc

from lib.config import load_site_config, invalidate_site_config_cache, _atomic_json_write
from lib.mailer import send_html_email
from lib.pf_rules import ensure_isolation_rules, _rules_in_pf

log = logging.getLogger(__name__)

# Persistent (not /var/run, which is a tmpfs on OPNsense and empties on reboot,
# silently releasing isolated hosts). Old locations are migrated once.
STATE_DIR = "/var/db/ips-dashboard"
ISOLATED_FILE = os.path.join(STATE_DIR, "isolated_hosts.json")
ISOLATION_HISTORY_FILE = os.path.join(STATE_DIR, "isolation_history.json")
_LEGACY_STATE = {
    "/var/run/isolated_hosts.json": ISOLATED_FILE,
    "/var/log/isolation_history.json": ISOLATION_HISTORY_FILE,
}
PF_TABLE = "ipsdashboard_isolated"

_lan_networks = None
_firewall_ips = None


def _load_lan_networks():
    """Internal networks from site-config as ip_network objects.

    Uses the real CIDRs (subnets_by_prefix, lan_subnet) instead of string
    prefixes, so non-/24 networks such as a Tailscale /10 match correctly.
    """
    cfg = load_site_config(cached=True)
    cidrs = list(cfg.get("subnets_by_prefix", {}).values())
    if cfg.get("lan_subnet"):
        cidrs.append(cfg["lan_subnet"])
    nets = set()
    for c in cidrs:
        try:
            nets.add(ipaddress.ip_network(c, strict=False))
        except ValueError:
            log.warning("Ignoring invalid subnet in site-config: %r", c)
    if not nets:
        # Legacy site-config without CIDRs: fall back to prefix strings
        for p in cfg.get("lan_prefixes", []):
            parts = [x for x in p.split(".") if x]
            if len(parts) == 3:
                nets.add(ipaddress.ip_network(".".join(parts) + ".0/24"))
    return tuple(nets)


def _load_firewall_ips():
    """All IPv4 addresses configured on the firewall's own interfaces."""
    ips = set()
    try:
        out = subprocess.run(["ifconfig", "-a"], capture_output=True, text=True, timeout=10).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "inet":
                ips.add(parts[1])
    except (OSError, subprocess.SubprocessError) as e:
        log.warning("Could not list firewall interface IPs: %s", e)
    cfg = load_site_config(cached=True)
    if cfg.get("lan_ip"):
        ips.add(cfg["lan_ip"])
    return frozenset(ips)


def get_lan_networks():
    global _lan_networks
    if _lan_networks is None:
        _lan_networks = _load_lan_networks()
    return _lan_networks


def get_firewall_ips():
    global _firewall_ips
    if _firewall_ips is None:
        _firewall_ips = _load_firewall_ips()
    return _firewall_ips


def refresh_lan_prefixes():
    """Reload internal networks and firewall IPs (site-config or interfaces changed)."""
    global _lan_networks, _firewall_ips
    invalidate_site_config_cache()
    _lan_networks = _load_lan_networks()
    _firewall_ips = _load_firewall_ips()


def is_lan_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in get_lan_networks())


def is_firewall_ip(ip):
    return ip in get_firewall_ips()


def may_isolate(ip, sid):
    """True if an alert from ip/sid is allowed to trigger auto-isolation."""
    from lib.exemptions import is_exempt
    if not is_lan_ip(ip) or is_firewall_ip(ip):
        return False
    return not is_exempt(ip, sid)


def migrate_state_files():
    """Move isolation state from pre-2.2 locations (idempotent)."""
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    for old, new in _LEGACY_STATE.items():
        if os.path.exists(old) and not os.path.exists(new):
            try:
                with open(old) as f:
                    data = json.load(f)
                _atomic_json_write(new, data)
                os.remove(old)
                log.info("Migrated %s -> %s", old, new)
            except (OSError, json.JSONDecodeError) as e:
                log.warning("Could not migrate %s: %s", old, e)


def load_isolated():
    if os.path.exists(ISOLATED_FILE):
        with open(ISOLATED_FILE) as f:
            return json.load(f)
    return {}


def save_isolated(data):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    _atomic_json_write(ISOLATED_FILE, data)


def log_history(ip, action, reason="", sid=0):
    history = []
    if os.path.exists(ISOLATION_HISTORY_FILE):
        try:
            with open(ISOLATION_HISTORY_FILE) as f:
                history = json.load(f)
        except (json.JSONDecodeError, IOError):
            history = []
    history.append({
        "ip": ip,
        "action": action,
        "reason": reason,
        "sid": sid,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })
    if len(history) > 500:
        history = history[-500:]
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    _atomic_json_write(ISOLATION_HISTORY_FILE, history)


def send_alert_email(ip, reason, sid):
    html_body = f"""
    <div style="font-family:Arial;max-width:500px;margin:0 auto">
        <div style="background:#d9534f;color:#fff;padding:16px;text-align:center;border-radius:6px 6px 0 0">
            <h2 style="margin:0">Alerta de Seguridad</h2>
        </div>
        <div style="background:#fff;padding:20px;border:1px solid #ddd;border-radius:0 0 6px 6px">
            <p><strong>Dispositivo aislado automáticamente:</strong></p>
            <table style="width:100%;border-collapse:collapse;margin:12px 0">
                <tr><td style="padding:6px;color:#666">IP:</td><td style="padding:6px;font-weight:bold">{html_esc(ip)}</td></tr>
                <tr><td style="padding:6px;color:#666">Razón:</td><td style="padding:6px">{html_esc(reason)}</td></tr>
                <tr><td style="padding:6px;color:#666">SID:</td><td style="padding:6px">{sid}</td></tr>
                <tr><td style="padding:6px;color:#666">Hora:</td><td style="padding:6px">{datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</td></tr>
            </table>
            <p style="color:#666;font-size:12px">El dispositivo ha perdido todo acceso a la red. Para liberarlo, acceda al dashboard o ejecute:<br>
            <code>python3 /usr/local/opnsense/scripts/ips-dashboard/daemons/auto_isolate.py --release {html_esc(ip)}</code></p>
        </div>
    </div>
    """
    try:
        return send_html_email(f"[ALERTA] Dispositivo aislado: {ip} - {reason}", html_body)
    except RuntimeError:
        log.info("SMTP not configured, cannot send alert for %s", ip)
        return None
    except Exception as e:
        log.warning("Failed to send alert email for %s: %s", ip, e)
        return None


def isolate_ip(ip, reason, sid):
    if is_firewall_ip(ip):
        log.warning("Refusing to isolate firewall's own address %s (SID %s)", ip, sid)
        return False
    isolated = load_isolated()
    if ip in isolated:
        return False

    result = subprocess.run(["pfctl", "-t", PF_TABLE, "-T", "add", ip], capture_output=True)
    if result.returncode != 0:
        print(f"[ERROR] pfctl add failed for {ip}: {result.stderr.decode()[:200]}")
        return False
    isolated[ip] = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "reason": reason,
        "sid": sid,
    }
    save_isolated(isolated)
    log_history(ip, "isolated", reason, sid)

    try:
        result = send_alert_email(ip, reason, sid)
        if result and result.get("failed"):
            log.warning("Isolation alert email errors for %s: %s", ip, result["errors"])
    except Exception as e:
        log.warning("Isolation alert email failed for %s: %s", ip, e)

    print(f"[ISOLATED] {ip} - {reason} (SID {sid})")
    return True


def release_ip(ip):
    isolated = load_isolated()
    if ip not in isolated:
        print(f"{ip} not in isolation list")
        return False

    info = isolated[ip]
    result = subprocess.run(["pfctl", "-t", PF_TABLE, "-T", "delete", ip], capture_output=True)
    if result.returncode != 0:
        stderr = result.stderr.decode()[:200]
        if "No such entry" not in stderr and "0/0" not in stderr:
            print(f"[ERROR] pfctl delete failed for {ip}: {stderr}")
            return False
        print(f"[WARN] pfctl delete: entry already gone for {ip}")
    log_history(ip, "released", info.get("reason", ""), info.get("sid", 0))
    del isolated[ip]
    save_isolated(isolated)
    print(f"[RELEASED] {ip}")
    return True


def _migrate_from_virusprot():
    """One-time migration: move entries from old 'virusprot' table to the new dedicated table."""
    if not _rules_in_pf():
        log.warning("Skipping virusprot migration — ipsdashboard_isolated rules not loaded in pf")
        return
    try:
        result = subprocess.run(["pfctl", "-t", "virusprot", "-T", "show"], capture_output=True, text=True)
        old_ips = {line.strip() for line in result.stdout.splitlines() if line.strip()}
    except Exception:
        return
    isolated = load_isolated()
    for ip in old_ips:
        if ip in isolated:
            subprocess.run(["pfctl", "-t", PF_TABLE, "-T", "add", ip], capture_output=True)
            subprocess.run(["pfctl", "-t", "virusprot", "-T", "delete", ip], capture_output=True)
            print(f"[MIGRATE] Moved {ip} from virusprot to {PF_TABLE}")


def reconcile_table():
    """Ensure pf table matches isolated_hosts.json — re-add missing entries."""
    migrate_state_files()
    ensure_isolation_rules()
    _migrate_from_virusprot()
    isolated = load_isolated()
    if not isolated:
        return
    try:
        result = subprocess.run(["pfctl", "-t", PF_TABLE, "-T", "show"], capture_output=True, text=True)
        table_ips = {line.strip() for line in result.stdout.splitlines() if line.strip()}
    except Exception:
        return
    for ip in isolated:
        if ip not in table_ips:
            subprocess.run(["pfctl", "-t", PF_TABLE, "-T", "add", ip], capture_output=True)
            print(f"[RECONCILE] Re-added {ip} to {PF_TABLE}")
