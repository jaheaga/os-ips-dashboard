"""Category management and network status handlers."""

import json
import logging
import os
import re
import subprocess
import sys

_log = logging.getLogger("ipsdashboard.categories")

from lib.category_loader import build_categories
from lib.config import RULES_DIR, load_vlan_policies, save_vlan_policies
from lib.net_helpers import net_prefix as _net_prefix
from vlan_manager import get_status as _get_vlan_status

_SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_VALID_CATEGORIES = set(build_categories().keys()) | {
    "app-media", "app-social", "app-messaging", "app-filetrans", "app-mail",
}
_RE_VLAN = re.compile(r'^[A-Za-z0-9._-]+$')


def _get_api_categories(handler, params):
    try:
        out = subprocess.check_output(
            [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), "--status"],
            timeout=10
        ).decode()
        handler.respond_json(json.loads(out))
    except Exception as e:
        handler.respond_json({"error": str(e)}, 500)


def _get_networks_status(handler, params):
    try:
        data = _get_vlan_status()
        policies = load_vlan_policies()
        for v in data.get("networks", data.get("vlans", [])):
            subnet = v.get("subnet", "")
            net_key = _net_prefix(subnet) if subnet else v.get("vlan_tag", "")
            v["vlan_id"] = net_key
            pol = policies.get(net_key, {})
            v["has_allowlist"] = pol.get("whitelist_only", False)
        handler.respond_json(data)
    except Exception as e:
        handler.respond_json({"error": str(e)}, 500)


def _post_categories_toggle(handler, body):
    cat = body.get("category")
    enabled = body.get("enabled", True)
    if not cat:
        handler.respond_json({"ok": False, "msg": "Missing category"}, 400)
        return
    if cat not in _VALID_CATEGORIES:
        handler.respond_json({"ok": False, "msg": "Unknown category"}, 400)
        return
    try:
        action = "--enable" if enabled else "--disable"
        out = subprocess.check_output(
            [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), action, cat],
            stderr=subprocess.STDOUT, timeout=30
        ).decode()
        handler.respond_json({"ok": True, "msg": out.strip()})
    except subprocess.CalledProcessError as e:
        handler.respond_json({"ok": False, "msg": e.output.decode()[:200]}, 500)


def _post_networks_apply(handler, body):
    changes = body.get("changes", [])
    if not changes:
        handler.respond_json({"ok": False, "msg": "No changes"}, 400)
        return
    try:
        policies = load_vlan_policies()
        for ch in changes:
            subnet = ch.get("subnet", "")
            category = ch.get("category", "")
            blocked = ch.get("blocked", True)
            net_key = _net_prefix(subnet) if subnet else ""
            if not net_key or not category:
                continue
            if not _RE_VLAN.match(net_key) or category not in _VALID_CATEGORIES:
                continue
            if net_key not in policies:
                policies[net_key] = {"label": f"Network {net_key}", "whitelist_only": False, "categories_exempt": []}
            exempt = policies[net_key].get("categories_exempt", [])
            if blocked and category in exempt:
                exempt.remove(category)
            elif not blocked and category not in exempt:
                exempt.append(category)
            policies[net_key]["categories_exempt"] = exempt
        save_vlan_policies(policies)
        log_path = "/var/log/ipsdashboard-regenerate.log"
        with open(log_path, "a") as lf:
            subprocess.Popen(
                [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), "--regenerate"],
                stdout=lf, stderr=lf
            )
        handler.respond_json({"ok": True, "msg": f"Applied {len(changes)} changes. Suricata reloading..."})
    except Exception as e:
        handler.respond_json({"ok": False, "msg": str(e)}, 500)
