#!/usr/local/bin/python3
"""
Suricata Category-Based Domain Blocking Manager
Downloads BlocklistProject category lists, converts to Suricata datasets,
and generates custom-categories.rules with per-category enable/disable.

Usage:
  python3 cli/categories.py --update           Download all lists + regenerate rules
  python3 cli/categories.py --regenerate       Regenerate rules from existing lists (no download)
  python3 cli/categories.py --enable ads       Enable a category
  python3 cli/categories.py --disable ads      Disable a category
  python3 cli/categories.py --status           JSON status of all categories
"""

import json
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib.net_helpers import net_prefix as _net_prefix, prefix_to_filesafe as _prefix_to_filesafe
from lib.config import (
    RULES_DIR,
    load_site_config,
    load_categories_state, save_categories_state,
    load_vlan_policies, save_vlan_policies,
)
from lib.suricata import (
    CATEGORIES, download_list,
    generate_rules, run_install_rules, reload_suricata,
    rebuild_allowlist, rebuild_blocklist, rebuild_global_allowlist,
    rebuild_all_allowlists, regenerate_lock,
)


APP_DETECT = {
    "app-media":     {"rules_file": "opnsense.media_streaming.rules",  "label": "Media Streaming (Netflix, YouTube, etc.)", "type": "appdetect"},
    "app-social":    {"rules_file": "opnsense.social_media.rules",     "label": "Social Media Apps (Facebook, TikTok, etc.)", "type": "appdetect"},
    "app-messaging": {"rules_file": "opnsense.messaging.rules",        "label": "Messaging (WhatsApp, Telegram, etc.)", "type": "appdetect"},
    "app-filetrans": {"rules_file": "opnsense.file_transfer.rules",    "label": "File Transfer (Dropbox, Mega, etc.)", "type": "appdetect"},
    "app-mail":      {"rules_file": "opnsense.mail.rules",             "label": "Mail Services (Gmail app, Outlook, etc.)", "type": "appdetect"},
}


def _default_categories_state():
    state = {cat: {"enabled": cat == "adult", "domains": 0, "updated": ""} for cat in CATEGORIES}
    for app in APP_DETECT:
        state[app] = {"enabled": False, "rules": 0, "updated": ""}
    return state


def cmd_update():
    migrate_vlan_policies()
    with regenerate_lock():
        state = load_categories_state() or _default_categories_state()
        print(f"Updating {len(CATEGORIES)} category blocklists...")
        failures = []
        for cat in CATEGORIES:
            if cat not in state:
                state[cat] = {"enabled": False, "domains": 0, "updated": ""}
            count = download_list(cat)
            if count > 0:
                state[cat]["domains"] = count
                state[cat]["updated"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            else:
                failures.append(cat)
        save_categories_state(state)
        rebuild_all_allowlists()
        generate_rules(state)
        run_install_rules()
        reload_suricata()
    if failures:
        print(f"Done with {len(failures)} failed downloads: {', '.join(failures)}")
        sys.exit(1)
    print("Done.")


def toggle_appdetect(app_key, enable):
    info = APP_DETECT[app_key]
    rules_path = os.path.join(RULES_DIR, info["rules_file"])
    if not os.path.exists(rules_path):
        print(f"Rule file not found: {rules_path}")
        return 0

    with open(rules_path) as f:
        lines = f.readlines()

    count = 0
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if enable:
            if stripped.startswith("#alert ") or stripped.startswith("#drop "):
                activated = stripped[1:]
                activated = activated.replace("alert ", "drop ", 1)
                new_lines.append(activated + "\n")
                count += 1
            else:
                new_lines.append(line)
        else:
            if stripped.startswith("alert ") or stripped.startswith("drop "):
                new_lines.append("#" + line)
                count += 1
            else:
                new_lines.append(line)

    with open(rules_path, "w") as f:
        f.writelines(new_lines)
    return count


def cmd_enable(category):
    if category in APP_DETECT:
        state = load_categories_state() or _default_categories_state()
        count = toggle_appdetect(category, True)
        state[category] = state.get(category, {})
        state[category]["enabled"] = True
        state[category]["rules"] = count
        save_categories_state(state)
        reload_suricata()
        print(f"App-detect '{category}' enabled ({count} rules activated).")
        return
    if category not in CATEGORIES:
        print(f"Unknown category: {category}. Available: {', '.join(list(CATEGORIES.keys()) + list(APP_DETECT.keys()))}")
        sys.exit(1)
    with regenerate_lock():
        state = load_categories_state() or _default_categories_state()
        state.setdefault(category, {"enabled": False, "domains": 0, "updated": ""})
        state[category]["enabled"] = True
        save_categories_state(state)
        generate_rules(state)
        reload_suricata()
    print(f"Category '{category}' enabled.")


def cmd_disable(category):
    if category in APP_DETECT:
        state = load_categories_state() or _default_categories_state()
        count = toggle_appdetect(category, False)
        state[category] = state.get(category, {})
        state[category]["enabled"] = False
        state[category]["rules"] = count
        save_categories_state(state)
        reload_suricata()
        print(f"App-detect '{category}' disabled ({count} rules deactivated).")
        return
    if category not in CATEGORIES:
        print(f"Unknown category: {category}. Available: {', '.join(list(CATEGORIES.keys()) + list(APP_DETECT.keys()))}")
        sys.exit(1)
    with regenerate_lock():
        state = load_categories_state() or _default_categories_state()
        state.setdefault(category, {"enabled": False, "domains": 0, "updated": ""})
        state[category]["enabled"] = False
        save_categories_state(state)
        generate_rules(state)
        reload_suricata()
    print(f"Category '{category}' disabled.")


def cmd_status():
    state = load_categories_state()
    result = []
    for cat, info in CATEGORIES.items():
        cat_state = state.get(cat, {})
        lst_file = os.path.join(RULES_DIR, f"{cat}-domains-b64.lst")
        file_exists = os.path.exists(lst_file)
        result.append({
            "category": cat,
            "label": info["label"],
            "type": "blocklist",
            "enabled": cat_state.get("enabled", False),
            "domains": cat_state.get("domains", 0),
            "updated": cat_state.get("updated", "never"),
            "sid_tls": info["sid_tls"],
            "sid_http": info["sid_http"],
            "sid_quic": info["sid_quic"],
            "file_exists": file_exists,
        })
    for app, info in APP_DETECT.items():
        app_state = state.get(app, {})
        rules_path = os.path.join(RULES_DIR, info["rules_file"])
        file_exists = os.path.exists(rules_path)
        rule_count = 0
        active_count = 0
        if file_exists:
            with open(rules_path) as f:
                for line in f:
                    s = line.strip()
                    if s.startswith("alert ") or s.startswith("drop "):
                        active_count += 1
                        rule_count += 1
                    elif s.startswith("#alert ") or s.startswith("#drop "):
                        rule_count += 1
        result.append({
            "category": app,
            "label": info["label"],
            "type": "appdetect",
            "enabled": active_count > 0,
            "domains": rule_count,
            "active_rules": active_count,
            "updated": app_state.get("updated", "built-in"),
            "sid_tls": 0,
            "sid_http": 0,
            "file_exists": file_exists,
        })
    print(json.dumps(result, indent=2))


def migrate_vlan_policies():
    """Migrate numeric VLAN ID keys to subnet prefix keys in vlan-policies.json and rename files."""
    policies = load_vlan_policies()
    if not policies:
        return False
    has_numeric = any(k.isdigit() for k in policies)
    if not has_numeric:
        return False

    cfg = load_site_config()
    by_tag = cfg.get("vlan_subnets_by_tag", {})
    lan_subnet = cfg.get("lan_subnet", "")

    new_policies = {}
    renames = {}

    for key, policy in policies.items():
        if not key.isdigit():
            new_policies[key] = policy
            continue
        subnet = by_tag.get(key, "")
        if not subnet and key == "0" and lan_subnet:
            subnet = lan_subnet
        if not subnet:
            print(f"Warning: cannot migrate policy key '{key}' — no matching network in site-config.json. Dropping.")
            continue
        prefix = _net_prefix(subnet)
        renames[key] = prefix
        new_policies[prefix] = policy
        vs = cfg.get("vlan_subnets", {})
        if vs.get(prefix):
            new_policies[prefix]["label"] = vs[prefix]

    for old_id, prefix in renames.items():
        safe = _prefix_to_filesafe(prefix)
        for suffix in ["-allowed.txt", "-allowed-b64.lst", "-blocked.txt", "-blocked-b64.lst"]:
            old_path = os.path.join(RULES_DIR, f"vlan{old_id}{suffix}")
            new_path = os.path.join(RULES_DIR, f"{safe}{suffix}")
            if os.path.exists(old_path) and not os.path.exists(new_path):
                os.rename(old_path, new_path)
                print(f"Migrated {old_path} → {new_path}")

    save_vlan_policies(new_policies)
    print(f"Migrated vlan-policies.json: {len(renames)} numeric keys → prefix keys")
    return True


def cmd_regenerate():
    migrate_vlan_policies()
    with regenerate_lock():
        state = load_categories_state() or _default_categories_state()
        rebuild_all_allowlists()
        generate_rules(state)
        run_install_rules()
        reload_suricata()
    print("Done.")


def cmd_rebuild_allowlist(net_key):
    with regenerate_lock():
        rebuild_allowlist(net_key)
        rebuild_blocklist(net_key)
        state = load_categories_state() or _default_categories_state()
        generate_rules(state)
        run_install_rules()
        reload_suricata()


def cmd_rebuild_no_reload(net_key):
    """Rebuild .lst files for a network (or 'global') without triggering Suricata reload."""
    if net_key == "global":
        rebuild_global_allowlist()
    else:
        rebuild_allowlist(net_key)
        rebuild_blocklist(net_key)


if __name__ == "__main__":
    if "--update" in sys.argv:
        cmd_update()
    elif "--migrate" in sys.argv:
        if migrate_vlan_policies():
            print("Migration complete. Run --regenerate to rebuild rules.")
        else:
            print("No migration needed — policies already use prefix keys.")
    elif "--regenerate" in sys.argv:
        cmd_regenerate()
    elif "--rebuild-no-reload" in sys.argv:
        idx = sys.argv.index("--rebuild-no-reload")
        cmd_rebuild_no_reload(sys.argv[idx + 1])
    elif "--rebuild-allowlist" in sys.argv:
        idx = sys.argv.index("--rebuild-allowlist")
        cmd_rebuild_allowlist(sys.argv[idx + 1])
    elif "--enable" in sys.argv:
        idx = sys.argv.index("--enable")
        cmd_enable(sys.argv[idx + 1])
    elif "--disable" in sys.argv:
        idx = sys.argv.index("--disable")
        cmd_disable(sys.argv[idx + 1])
    elif "--status" in sys.argv:
        cmd_status()
    else:
        print(__doc__)
