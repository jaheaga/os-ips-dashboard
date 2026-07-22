"""
IPS Dashboard — Host isolation logic.
Isolate/release IPs via pf table, track state and history,
send alert emails.
"""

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

ISOLATED_FILE = "/var/run/isolated_hosts.json"
ISOLATION_HISTORY_FILE = "/var/log/isolation_history.json"
PF_TABLE = "ipsdashboard_isolated"

_lan_prefixes = None


def _load_lan_prefixes():
    cfg = load_site_config(cached=True)
    prefixes = cfg.get("lan_prefixes", [])
    return tuple(prefixes) if prefixes else ("192.168.1.",)


def get_lan_prefixes():
    global _lan_prefixes
    if _lan_prefixes is None:
        _lan_prefixes = _load_lan_prefixes()
    return _lan_prefixes


def refresh_lan_prefixes():
    global _lan_prefixes
    invalidate_site_config_cache()
    _lan_prefixes = _load_lan_prefixes()


def is_lan_ip(ip):
    return any(ip.startswith(p) for p in get_lan_prefixes())


def load_isolated():
    if os.path.exists(ISOLATED_FILE):
        with open(ISOLATED_FILE) as f:
            return json.load(f)
    return {}


def save_isolated(data):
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
