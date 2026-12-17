"""
IPS Dashboard — Configuration file loaders and savers.
Centralized JSON config I/O for site-config, categories state,
VLAN policies, and report config.
"""

import copy
import json
import os

from lib.datadir import DATA_DIR, SURICATA_RULES_DIR  # noqa: E402

# Plugin data (configs, datasets, lists). Historically this was Suricata's
# opnsense.rules/ directory, hence the name; OPNsense 26.7.9+ purges foreign
# files there, so it now points at DATA_DIR. Use SURICATA_RULES_DIR for the
# installed *.rules files.
RULES_DIR = DATA_DIR
SITE_CONFIG_FILE = os.path.join(RULES_DIR, "site-config.json")
CATEGORIES_STATE_FILE = os.path.join(RULES_DIR, "categories.json")
VLAN_POLICIES_FILE = os.path.join(RULES_DIR, "vlan-policies.json")
REPORT_CONFIG_FILE = os.path.join(RULES_DIR, "report-config.json")


_site_config_cache = None
_site_config_mtime = 0


def load_site_config(cached=False):
    global _site_config_cache, _site_config_mtime
    if cached and _site_config_cache is not None:
        try:
            current_mtime = os.path.getmtime(SITE_CONFIG_FILE)
        except OSError:
            current_mtime = 0
        if current_mtime != _site_config_mtime:
            _site_config_cache = None
    if cached and _site_config_cache is not None:
        return copy.deepcopy(_site_config_cache)
    try:
        with open(SITE_CONFIG_FILE) as f:
            cfg = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        cfg = {"site_name": "", "lan_ip": "", "lan_subnet": "", "lan_prefixes": [], "vlan_subnets": {}, "vlan_subnets_by_tag": {}}
    if cached:
        _site_config_cache = copy.deepcopy(cfg)
        try:
            _site_config_mtime = os.path.getmtime(SITE_CONFIG_FILE)
        except OSError:
            _site_config_mtime = 0
    return cfg


def invalidate_site_config_cache():
    global _site_config_cache
    _site_config_cache = None


def _atomic_json_write(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, path)


def save_site_config(cfg):
    _atomic_json_write(SITE_CONFIG_FILE, cfg)


def load_categories_state():
    if os.path.exists(CATEGORIES_STATE_FILE):
        with open(CATEGORIES_STATE_FILE) as f:
            return json.load(f)
    return {}


def save_categories_state(state):
    _atomic_json_write(CATEGORIES_STATE_FILE, state)


def load_vlan_policies():
    if os.path.exists(VLAN_POLICIES_FILE):
        with open(VLAN_POLICIES_FILE) as f:
            return json.load(f)
    return {}


def save_vlan_policies(policies):
    _atomic_json_write(VLAN_POLICIES_FILE, policies)


def load_report_config():
    if os.path.exists(REPORT_CONFIG_FILE):
        with open(REPORT_CONFIG_FILE) as f:
            return json.load(f)
    return {"smtp": {}, "recipients": [], "schedule": {}, "content": {}, "branding": {}}


def save_report_config(config):
    _atomic_json_write(REPORT_CONFIG_FILE, config)
    os.chmod(REPORT_CONFIG_FILE, 0o600)


def read_lines(path):
    """Read non-empty, non-comment lines from a text file."""
    with open(path) as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]


def count_lines(path):
    """Count non-empty, non-comment lines in a file."""
    with open(path) as f:
        return sum(1 for line in f if line.strip() and not line.startswith("#"))
