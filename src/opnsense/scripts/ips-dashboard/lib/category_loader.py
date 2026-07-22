#!/usr/local/bin/python3
"""
Shared category loader for IPS Dashboard.
Loads categories from category-sources.json, auto-assigns SIDs.
SIDs are persisted on first assignment so they never change when categories are added/removed.
Used by: cli/categories.py, vlan_manager.py, suricata_reports.py, auto_isolate.py
"""
import copy
import json
import os
import re

from lib.config import RULES_DIR, _atomic_json_write
CATEGORY_SOURCES_FILE = os.path.join(RULES_DIR, "category-sources.json")
HAGEZI_BASE = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard"
SID_BASE = 9001001
SID_QUIC_BASE = 8800001

_KEY_RE = re.compile(r'^[a-z0-9][a-z0-9\-]*$')
_REQUIRED_KEYS = {"url", "label"}

DEFAULT_CATEGORIES = {
    "adult": {"url": f"{HAGEZI_BASE}/nsfw-onlydomains.txt", "label": "Adult / NSFW", "memcap": "100mb"},
    "badhost": {"url": f"{HAGEZI_BASE}/hoster-onlydomains.txt", "label": "Badware Hosters", "memcap": "20mb"},
    "doh-vpn": {"url": f"{HAGEZI_BASE}/doh-vpn-proxy-bypass-onlydomains.txt", "label": "DoH / VPN / Proxy Bypass", "memcap": "20mb"},
    "dyndns": {"url": f"{HAGEZI_BASE}/dyndns-onlydomains.txt", "label": "Dynamic DNS", "memcap": "20mb"},
    "fraud": {"url": f"{HAGEZI_BASE}/fake-onlydomains.txt", "label": "Fraud / Scams / Fake", "memcap": "20mb"},
    "gambling": {"url": f"{HAGEZI_BASE}/gambling-onlydomains.txt", "label": "Gambling", "memcap": "250mb"},
    "piracy": {"url": f"{HAGEZI_BASE}/anti.piracy-onlydomains.txt", "label": "Piracy", "memcap": "30mb"},
    "popupads": {"url": f"{HAGEZI_BASE}/popupads-onlydomains.txt", "label": "Pop-up Ads", "memcap": "60mb"},
    "social": {"url": f"{HAGEZI_BASE}/social-onlydomains.txt", "label": "Social Networks", "memcap": "20mb"},
    "threat": {"url": f"{HAGEZI_BASE}/tif.mini-onlydomains.txt", "label": "Threat Intelligence", "memcap": "200mb"},
    "tiktok": {"url": f"{HAGEZI_BASE}/native.tiktok.extended-onlydomains.txt", "label": "TikTok (telemetry + app)", "memcap": "20mb"},
    "urlshort": {"url": f"{HAGEZI_BASE}/urlshortener-onlydomains.txt", "label": "URL Shorteners", "memcap": "20mb"},
}

_last_good_sources = None


def _validate_category_entry(key, entry):
    if not _KEY_RE.match(key):
        return False
    if not isinstance(entry, dict):
        return False
    if not _REQUIRED_KEYS.issubset(entry.keys()):
        return False
    return True


def load_category_sources():
    global _last_good_sources
    try:
        with open(CATEGORY_SOURCES_FILE) as f:
            cfg = json.load(f)
    except FileNotFoundError:
        return copy.deepcopy(DEFAULT_CATEGORIES)
    except (json.JSONDecodeError, ValueError) as e:
        print(f"WARNING: category-sources.json is malformed ({e}), using last-known-good or defaults")
        return dict(_last_good_sources) if _last_good_sources else copy.deepcopy(DEFAULT_CATEGORIES)

    cats = cfg.get("categories", DEFAULT_CATEGORIES)
    valid = {}
    for key, entry in cats.items():
        if _validate_category_entry(key, entry):
            valid[key] = entry
        else:
            print(f"WARNING: skipping invalid category '{key}' in category-sources.json")
    if not valid:
        print("WARNING: no valid categories in category-sources.json, using defaults")
        return dict(_last_good_sources) if _last_good_sources else copy.deepcopy(DEFAULT_CATEGORIES)
    _last_good_sources = valid
    return valid


def _save_category_sources(sources):
    try:
        with open(CATEGORY_SOURCES_FILE) as f:
            cfg = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        cfg = {}
    cfg["categories"] = sources
    _atomic_json_write(CATEGORY_SOURCES_FILE, cfg)


def build_categories():
    sources = load_category_sources()
    cats = {}
    sid = SID_BASE
    sid_quic = SID_QUIC_BASE
    dirty = False
    used_sids = set()
    used_quic_sids = set()

    for key in sorted(sources.keys()):
        info = sources[key]
        if "sid_tls" in info and "sid_http" in info and "sid_quic" in info:
            used_sids.add(info["sid_tls"])
            used_sids.add(info["sid_http"])
            used_quic_sids.add(info["sid_quic"])

    for key in sorted(sources.keys()):
        info = sources[key]
        if "sid_tls" in info and "sid_http" in info and "sid_quic" in info:
            cat_sid_tls = info["sid_tls"]
            cat_sid_http = info["sid_http"]
            cat_sid_quic = info["sid_quic"]
        else:
            while sid in used_sids or (sid + 1) in used_sids:
                sid += 2
            while sid_quic in used_quic_sids:
                sid_quic += 1
            cat_sid_tls = sid
            cat_sid_http = sid + 1
            cat_sid_quic = sid_quic
            used_sids.update({sid, sid + 1})
            used_quic_sids.add(sid_quic)
            sources[key]["sid_tls"] = cat_sid_tls
            sources[key]["sid_http"] = cat_sid_http
            sources[key]["sid_quic"] = cat_sid_quic
            sid += 2
            sid_quic += 1
            dirty = True

        cats[key] = {
            "url": info["url"],
            "sid_tls": cat_sid_tls,
            "sid_http": cat_sid_http,
            "sid_quic": cat_sid_quic,
            "memcap": info.get("memcap", "20mb"),
            "label": info["label"],
            "type": "blocklist",
        }

    if dirty:
        try:
            _save_category_sources(sources)
        except OSError as e:
            print(f"WARNING: could not persist SIDs to category-sources.json: {e}")

    return cats


def build_categories_simple():
    cats = build_categories()
    return {k: {"sids": [v["sid_tls"], v["sid_http"], v["sid_quic"]], "label": v["label"]} for k, v in cats.items()}


def build_sid_ranges():
    cats = build_categories()
    ranges = {}
    for key in sorted(cats.keys()):
        info = cats[key]
        ranges[range(info["sid_tls"], info["sid_http"] + 1)] = info["label"]
        ranges[range(info["sid_quic"], info["sid_quic"] + 1)] = info["label"]
    return ranges


def get_max_sid():
    cats = build_categories()
    if not cats:
        return SID_BASE
    return max(v["sid_http"] for v in cats.values()) + 1


def get_exclude_sids():
    max_sid = get_max_sid()
    sids = set(range(SID_BASE, max_sid))
    cats = build_categories()
    if cats:
        max_quic = max(v["sid_quic"] for v in cats.values()) + 1
        sids.update(range(SID_QUIC_BASE, max_quic))
    sids.update(range(51000000, 51100000))
    return sids
