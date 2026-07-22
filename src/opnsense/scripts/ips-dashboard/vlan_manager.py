#!/usr/local/bin/python3
"""
Per-VLAN Category Manager for Suricata
Reads suppress rules in threshold.config to report per-VLAN category states.

Usage:
  python3 vlan_manager.py --status                    Show all VLAN category states
  python3 vlan_manager.py --sync-config               Sync site config from config.xml
"""

import json
import os
import re
import sys

THRESHOLD_CONF = "/usr/local/etc/suricata/threshold.config"

from lib.networks import discover_networks, sync_site_config  # noqa: E402


def get_vlans():
    """Get VLANs — dynamic from config.xml"""
    return discover_networks()


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.category_loader import build_categories_simple

CATEGORIES = build_categories_simple()

SPECIAL_IPS = {}


def parse_threshold():
    """Parse threshold.config and return set of (sid, subnet) that are suppressed"""
    suppressed = set()
    if not os.path.exists(THRESHOLD_CONF):
        return suppressed
    with open(THRESHOLD_CONF) as f:
        for line in f:
            line = line.strip()
            if line.startswith("suppress") and "track by_src" in line:
                m = re.search(r'sig_id\s+(\d+).*ip\s+(\S+)', line)
                if m:
                    sid = int(m.group(1))
                    ip = m.group(2)
                    suppressed.add((sid, ip))
    return suppressed


def get_status():
    """Get per-network category status (VLANs + VPNs)"""
    suppressed = parse_threshold()
    result = {"vlans": [], "networks": [], "special_ips": []}

    for subnet, info in get_vlans().items():
        net_cats = []
        for cat_key, cat_info in CATEGORIES.items():
            all_suppressed = all((sid, subnet) in suppressed for sid in cat_info["sids"])
            net_cats.append({
                "category": cat_key,
                "label": cat_info["label"],
                "blocked": not all_suppressed,
                "sids": cat_info["sids"],
            })
        entry = {
            "subnet": subnet,
            "name": info["name"],
            "short": info["short"],
            "type": info.get("type", "vlan"),
            "vlan_tag": info.get("vlan_tag", ""),
            "categories": net_cats,
        }
        result["vlans"].append(entry)
        result["networks"].append(entry)

    for ip, info in SPECIAL_IPS.items():
        ip_cats = []
        for cat_key, cat_info in CATEGORIES.items():
            all_suppressed = all((sid, ip) in suppressed for sid in cat_info["sids"])
            ip_cats.append({
                "category": cat_key,
                "label": cat_info["label"],
                "blocked": not all_suppressed,
                "sids": cat_info["sids"],
            })
        result["special_ips"].append({
            "ip": ip,
            "name": info["name"],
            "short": info["short"],
            "categories": ip_cats,
        })

    return result


if __name__ == "__main__":
    if "--sync-config" in sys.argv:
        cfg = sync_site_config()
        print(json.dumps(cfg, indent=2))
    elif "--status" in sys.argv:
        print(json.dumps(get_status(), indent=2))
    else:
        print(__doc__)
