"""Allowlist, blocklist, and VLAN list management handlers."""

import json
import os
import re
import subprocess
import sys

from lib.config import RULES_DIR, read_lines as _read_lines, load_vlan_policies, save_vlan_policies
from lib.net_helpers import prefix_to_filesafe as _prefix_to_filesafe

_SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

_RE_VLAN = re.compile(r'^[A-Za-z0-9._-]+$')
_RE_DOMAIN = re.compile(r'^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$')
_RE_LABEL = re.compile(r'^[A-Za-z0-9 ._-]+$')
_MAX_LABEL_LEN = 64


def _validate_vlan(handler, vlan):
    """Validate vlan parameter. Returns False (after sending 400) if invalid."""
    if not vlan or not _RE_VLAN.match(vlan):
        handler.respond_json({"ok": False, "msg": "Invalid network identifier"}, 400)
        return False
    return True


def _validate_domain(handler, domain):
    """Validate a domain string. Returns False (after sending 400) if invalid."""
    if not domain or not _RE_DOMAIN.match(domain) or len(domain) > 253:
        handler.respond_json({"ok": False, "msg": "Invalid domain"}, 400)
        return False
    return True


def _vlan_safe_id(vlan):
    return _prefix_to_filesafe(vlan) if "." in vlan else f"vlan{vlan}"


def _get_api_allowlist(handler, params):
    al_file = os.path.join(RULES_DIR, "allowlist.txt")
    domains = []
    if os.path.exists(al_file):
        domains = _read_lines(al_file)
    handler.respond_json({"domains": domains})


def _get_api_blocklist(handler, params):
    bl_file = os.path.join(RULES_DIR, "custom-blocklist.txt")
    domains = []
    if os.path.exists(bl_file):
        domains = _read_lines(bl_file)
    handler.respond_json({"domains": domains})


def _get_vlan_policies(handler, params):
    handler.respond_json({"policies": load_vlan_policies()})


def _get_vlan_blocklist(handler, params):
    vlan = params.get("vlan", [""])[0]
    if not _validate_vlan(handler, vlan):
        return
    safe_id = _vlan_safe_id(vlan)
    txt_file = os.path.join(RULES_DIR, f"{safe_id}-blocked.txt")
    domains = []
    if os.path.exists(txt_file):
        domains = _read_lines(txt_file)
    handler.respond_json({"vlan": vlan, "domains": domains})


def _get_vlan_allowlist(handler, params):
    vlan = params.get("vlan", [""])[0]
    if not _validate_vlan(handler, vlan):
        return
    safe_id = _vlan_safe_id(vlan)
    txt_file = os.path.join(RULES_DIR, f"{safe_id}-allowed.txt")
    domains = []
    if os.path.exists(txt_file):
        domains = _read_lines(txt_file)
    handler.respond_json({"vlan": vlan, "domains": domains})


def _post_vlan_policy_set(handler, body):
    vlan = body.get("vlan", "")
    if not _validate_vlan(handler, vlan):
        return
    whitelist_only = body.get("whitelist_only", False)
    label = body.get("label", f"VLAN {vlan}")
    if not _RE_LABEL.match(label):
        label = re.sub(r'[^A-Za-z0-9 ._-]', '', label)
    label = label[:_MAX_LABEL_LEN]
    policies = load_vlan_policies()
    if vlan not in policies:
        policies[vlan] = {}
    policies[vlan]["whitelist_only"] = whitelist_only
    policies[vlan]["label"] = label
    save_vlan_policies(policies)
    try:
        log_path = "/var/log/ipsdashboard-regenerate.log"
        with open(log_path, "a") as lf:
            subprocess.Popen(
                [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), "--regenerate"],
                stdout=lf, stderr=lf
            )
    except Exception:
        pass
    action = "enabled" if whitelist_only else "disabled"
    handler.respond_json({"ok": True, "msg": f"Whitelist-only mode {action} for VLAN {vlan}"})


def _post_vlan_list_modify(handler, body, list_type):
    domain = body.get("domain", "").strip().lower()
    vlan = body.get("vlan", "")
    if not domain or not vlan:
        handler.respond_json({"ok": False, "msg": "Missing domain or vlan"}, 400)
        return
    if not _validate_domain(handler, domain):
        return
    if not _validate_vlan(handler, vlan):
        return
    safe_id = _vlan_safe_id(vlan)
    suffix = "blocked" if list_type == "blocklist" else "allowed"
    txt_file = os.path.join(RULES_DIR, f"{safe_id}-{suffix}.txt")
    existing = []
    if os.path.exists(txt_file):
        existing = _read_lines(txt_file)
    is_add = handler.path.endswith("/add")
    if is_add:
        if domain not in existing:
            existing.append(domain)
    else:
        existing = [d for d in existing if d != domain]
    if existing:
        with open(txt_file, "w") as f:
            f.write(f"# VLAN {vlan} {list_type.title()}\n")
            f.write("\n".join(existing) + "\n")
    elif os.path.exists(txt_file):
        os.remove(txt_file)
        lst_file = os.path.join(RULES_DIR, f"{safe_id}-{suffix}-b64.lst")
        if os.path.exists(lst_file):
            os.remove(lst_file)
    try:
        log_path = "/var/log/ipsdashboard-regenerate.log"
        with open(log_path, "a") as lf:
            subprocess.Popen(
                [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), "--rebuild-allowlist", str(vlan)],
                stdout=lf, stderr=lf
            )
    except Exception:
        pass
    handler.respond_json({"ok": True, "msg": f"{domain} {'added to' if is_add else 'removed from'} VLAN {vlan} {list_type}"})


def _post_vlan_blocklist_modify(handler, body):
    _post_vlan_list_modify(handler, body, "blocklist")


def _post_vlan_allowlist_modify(handler, body):
    _post_vlan_list_modify(handler, body, "allowlist")


def _post_list_modify(handler, body):
    domain = body.get("domain", "").strip().lower()
    if not domain:
        handler.respond_json({"ok": False, "msg": "Missing domain"}, 400)
        return
    if not _validate_domain(handler, domain):
        return
    is_allow = "allowlist" in handler.path
    is_add = handler.path.endswith("/add")
    fname = "allowlist.txt" if is_allow else "custom-blocklist.txt"
    fpath = os.path.join(RULES_DIR, fname)
    existing = []
    if os.path.exists(fpath):
        existing = _read_lines(fpath)
    if is_add:
        if domain not in existing:
            existing.append(domain)
    else:
        existing = [d for d in existing if d != domain]
    with open(fpath, "w") as f:
        f.write("\n".join(existing) + "\n")
    handler.respond_json({"ok": True, "msg": f"{domain} {'added to' if is_add else 'removed from'} {'allowlist' if is_allow else 'blocklist'}"})
