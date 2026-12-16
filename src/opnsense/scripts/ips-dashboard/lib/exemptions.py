"""
IPS Dashboard — Auto-isolation exemptions.

Controls which alerts may NOT trigger auto-isolation. This is separate from
Suricata suppression (threshold.config / manual-suppressions.conf), which
only hides alerts: a suppressed drop rule still drops traffic.

Stored in RULES_DIR/isolation-exemptions.json (installRules.py only purges
*.rules there, so JSON is safe):

    {
      "sids":    [{"sid": 2034805, "note": "..."}],              # never isolate on this SID, any host
      "ip_sids": [{"ip": "192.168.0.145", "sid": 2034805, "note": "..."}],  # this host + this SID
      "ips":     [{"ip": "192.168.0.10", "note": "..."}]          # never isolate this host
    }
"""

import ipaddress
import json
import logging
import os
import re

from lib.config import RULES_DIR, _atomic_json_write

log = logging.getLogger(__name__)

EXEMPTIONS_FILE = os.path.join(RULES_DIR, "isolation-exemptions.json")
LEGACY_SUPPRESS_FILES = (
    "/usr/local/etc/suricata/rules/suppress.rules",
    os.path.join(RULES_DIR, "suppress.rules"),
)
_LEGACY_LINE_RE = re.compile(r"^suppress\s+gen_id\s+1\s*,\s*sig_id\s+(\d+)\s*$")
_MAX_NOTE = 200

_cache = None
_cache_mtime = None


def _empty():
    return {"sids": [], "ip_sids": [], "ips": []}


def _valid_ip(ip):
    try:
        return isinstance(ip, str) and ipaddress.ip_address(ip).version == 4
    except ValueError:
        return False


def _valid_sid(sid):
    return isinstance(sid, int) and not isinstance(sid, bool) and 0 < sid < 2**32


def _clean_note(note):
    note = str(note or "").replace("\n", " ").strip()
    return note[:_MAX_NOTE]


def _normalize(data):
    """Drop malformed entries and duplicates; never raise on bad input."""
    out = _empty()
    if not isinstance(data, dict):
        return out
    seen = set()
    for e in data.get("sids", []) or []:
        if isinstance(e, dict) and _valid_sid(e.get("sid")) and e["sid"] not in seen:
            seen.add(e["sid"])
            out["sids"].append({"sid": e["sid"], "note": _clean_note(e.get("note"))})
    seen = set()
    for e in data.get("ip_sids", []) or []:
        if isinstance(e, dict) and _valid_ip(e.get("ip")) and _valid_sid(e.get("sid")):
            key = (e["ip"], e["sid"])
            if key not in seen:
                seen.add(key)
                out["ip_sids"].append({"ip": e["ip"], "sid": e["sid"], "note": _clean_note(e.get("note"))})
    seen = set()
    for e in data.get("ips", []) or []:
        if isinstance(e, dict) and _valid_ip(e.get("ip")) and e["ip"] not in seen:
            seen.add(e["ip"])
            out["ips"].append({"ip": e["ip"], "note": _clean_note(e.get("note"))})
    return out


def load_exemptions(cached=True):
    """Return the exemptions dict. Re-reads the file when its mtime changes."""
    global _cache, _cache_mtime
    try:
        mtime = os.path.getmtime(EXEMPTIONS_FILE)
    except OSError:
        mtime = None
    if cached and _cache is not None and mtime == _cache_mtime:
        return _cache
    data = _empty()
    if mtime is not None:
        try:
            with open(EXEMPTIONS_FILE) as f:
                data = _normalize(json.load(f))
        except (OSError, json.JSONDecodeError, ValueError) as e:
            log.warning("Could not read %s (%s); keeping previous exemptions", EXEMPTIONS_FILE, e)
            if _cache is not None:
                return _cache
    _cache, _cache_mtime = data, mtime
    return data


def save_exemptions(data):
    global _cache, _cache_mtime
    data = _normalize(data)
    _atomic_json_write(EXEMPTIONS_FILE, data)
    _cache, _cache_mtime = data, os.path.getmtime(EXEMPTIONS_FILE)
    return data


def is_exempt(ip, sid):
    data = load_exemptions()
    if any(e["sid"] == sid for e in data["sids"]):
        return True
    if any(e["ip"] == ip for e in data["ips"]):
        return True
    return any(e["ip"] == ip and e["sid"] == sid for e in data["ip_sids"])


def add_exemption(scope, ip=None, sid=None, note=""):
    """scope: 'sid' | 'ip_sid' | 'ip'. Returns (ok, message)."""
    data = load_exemptions(cached=False)
    if scope == "sid":
        if not _valid_sid(sid):
            return False, "Invalid SID"
        data["sids"].append({"sid": sid, "note": note})
    elif scope == "ip_sid":
        if not _valid_ip(ip) or not _valid_sid(sid):
            return False, "Invalid IP or SID"
        data["ip_sids"].append({"ip": ip, "sid": sid, "note": note})
    elif scope == "ip":
        if not _valid_ip(ip):
            return False, "Invalid IP"
        data["ips"].append({"ip": ip, "note": note})
    else:
        return False, "Invalid scope"
    save_exemptions(data)
    return True, "Exemption added"


def remove_exemption(scope, ip=None, sid=None):
    data = load_exemptions(cached=False)
    key = {"sid": "sids", "ip_sid": "ip_sids", "ip": "ips"}.get(scope)
    if not key:
        return False, "Invalid scope"
    def matches(e):
        if scope == "sid":
            return e["sid"] == sid
        if scope == "ip":
            return e["ip"] == ip
        return e["ip"] == ip and e["sid"] == sid

    before = len(data[key])
    data[key] = [e for e in data[key] if not matches(e)]
    if len(data[key]) == before:
        return False, "Exemption not found"
    save_exemptions(data)
    return True, "Exemption removed"


def migrate_legacy_suppress():
    """Import SIDs from the old rules/suppress.rules into the JSON and delete the old files.

    The old file sat in Suricata's rules staging dir, so installRules.py loaded it as a
    rules file and Suricata logged a parse error on every reload. Returns the number of
    SIDs migrated, or -1 if no legacy file was found.
    """
    found = False
    sids = []
    for path in LEGACY_SUPPRESS_FILES:
        if not os.path.exists(path):
            continue
        found = True
        try:
            with open(path) as f:
                for line in f:
                    m = _LEGACY_LINE_RE.match(line.strip())
                    if m:
                        sids.append(int(m.group(1)))
        except OSError as e:
            log.warning("Could not read legacy %s: %s", path, e)
            return 0
    if not found:
        return -1
    data = load_exemptions(cached=False)
    for sid in sids:
        data["sids"].append({"sid": sid, "note": "Migrated from suppress.rules"})
    save_exemptions(data)
    for path in LEGACY_SUPPRESS_FILES:
        try:
            os.remove(path)
        except OSError:
            pass
    log.info("Migrated %d SIDs from legacy suppress.rules", len(set(sids)))
    return len(set(sids))
