"""Dashboard page and API handlers."""

import os
import subprocess
import sys
from datetime import datetime, timedelta

from lib.config import RULES_DIR, SURICATA_RULES_DIR, count_lines as _count_lines
from lib import db

_SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MANUAL_SUPPRESSIONS_FILE = os.path.join(RULES_DIR, "manual-suppressions.conf")


def suppress_sid(sid, src_ip=None):
    if src_ip:
        if "\n" in src_ip or "\r" in src_ip or not all(c in "0123456789./" for c in src_ip):
            return {"ok": False, "msg": "Invalid src_ip"}
        line = f"suppress gen_id 1, sig_id {sid}, track by_src, ip {src_ip}\n"
    else:
        line = f"suppress gen_id 1, sig_id {sid}\n"
    existing = set()
    if os.path.exists(MANUAL_SUPPRESSIONS_FILE):
        with open(MANUAL_SUPPRESSIONS_FILE) as f:
            existing = {l.strip() for l in f if l.strip() and not l.startswith("#")}
    if line.strip() in existing:
        return {"ok": True, "msg": f"SID {sid} already suppressed"}
    with open(MANUAL_SUPPRESSIONS_FILE, "a") as f:
        f.write(line)
    try:
        subprocess.Popen(
            [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), "--regenerate"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        return {"ok": True, "msg": f"SID {sid} suppressed, rules regenerating"}
    except Exception as e:
        return {"ok": True, "msg": f"SID {sid} suppressed, but regenerate failed: {e}"}


def _post_suppress(handler, body):
    sid = body.get("sid")
    src_ip = body.get("src_ip")
    if not sid:
        handler.respond_json({"ok": False, "msg": "Missing sid"}, 400)
        return
    try:
        sid = int(sid)
    except (ValueError, TypeError):
        handler.respond_json({"ok": False, "msg": "Invalid sid: must be numeric"}, 400)
        return
    result = suppress_sid(sid, src_ip)
    handler.respond_json(result)


def list_rules():
    rules = []
    if not os.path.isdir(SURICATA_RULES_DIR):
        return rules
    for f in sorted(os.listdir(SURICATA_RULES_DIR)):
        if f.endswith(".rules"):
            path = os.path.join(SURICATA_RULES_DIR, f)
            try:
                count = _count_lines(path)
            except Exception:
                count = 0
            rules.append({"filename": f, "rules_count": count, "size_kb": os.path.getsize(path) // 1024})
    return rules


_TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")
DASHBOARD_HTML = open(os.path.join(_TEMPLATE_DIR, "dashboard.html")).read()


def _get_dashboard(handler, params):
    handler.respond_html(DASHBOARD_HTML)


def _period_to_range(period):
    now = datetime.now()
    if period == "1h":
        since = now - timedelta(hours=1)
    elif period == "6h":
        since = now - timedelta(hours=6)
    elif period == "24h":
        since = now - timedelta(hours=24)
    elif period == "7d":
        since = now - timedelta(days=7)
    elif period == "30d":
        since = now - timedelta(days=30)
    elif period == "today":
        since = now.replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        since = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return since


def _get_api_summary(handler, params):
    period = params.get("period", ["today"])[0]
    since = _period_to_range(period)
    filter_ip = params.get("ip", [None])[0]
    since_str = since.strftime("%Y-%m-%dT%H:%M:%S")
    handler.respond_json(db.query_summary(since_str, filter_ip=filter_ip, period=period))


def _get_api_events(handler, params):
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    filter_ip = params.get("ip", [None])[0]
    since_str = today.strftime("%Y-%m-%dT%H:%M:%S")
    handler.respond_json(db.query_events(since_str, filter_ip=filter_ip))


def _get_api_rules(handler, params):
    handler.respond_json(list_rules())
