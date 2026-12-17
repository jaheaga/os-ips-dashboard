"""
IPS Dashboard — data directory and its one-time migration.

Until 2.3 all plugin state (configs, domain datasets, allow/blocklists) lived in
/usr/local/etc/suricata/opnsense.rules/. From OPNsense 26.7.9 on, Suricata's
installRules.py deletes every .json/.lst/.txt/.csv/... file in that directory it
did not install itself, i.e. all of ours. Data now lives in DATA_DIR; Suricata
reads the datasets from there via absolute `load` paths in our rules.

migrate() moves only file names the plugin owns (OPNsense's own dataset files
in opnsense.rules/ on 26.7 are left alone) and is safe to run repeatedly.
"""

import fnmatch
import os
import shutil
import sys

DATA_DIR = "/usr/local/etc/ips-dashboard"
SURICATA_RULES_DIR = "/usr/local/etc/suricata/opnsense.rules"

OWNED_PATTERNS = (
    "site-config.json", "categories.json", "vlan-policies.json", "report-config.json",
    "category-sources.json", "isolation-exemptions.json",
    "manual-suppressions.conf", "custom-blocklist.txt",
    "allowlist.txt", "allowlist-b64.lst",
    "*-domains-b64.lst",
    "net-*-allowed.txt", "net-*-allowed-b64.lst", "net-*-blocked.txt", "net-*-blocked-b64.lst",
    ".reload-pending",
)


def is_owned(name):
    return any(fnmatch.fnmatchcase(name, p) for p in OWNED_PATTERNS)


def migrate(verbose=True):
    """Move plugin-owned files from opnsense.rules/ to DATA_DIR. Returns number moved."""
    os.makedirs(DATA_DIR, mode=0o750, exist_ok=True)
    moved = 0
    if not os.path.isdir(SURICATA_RULES_DIR):
        return 0
    for name in sorted(os.listdir(SURICATA_RULES_DIR)):
        src = os.path.join(SURICATA_RULES_DIR, name)
        if not is_owned(name) or not os.path.isfile(src):
            continue
        dst = os.path.join(DATA_DIR, name)
        if os.path.exists(dst):
            # Already migrated earlier; the copy in DATA_DIR is authoritative.
            if os.path.getmtime(dst) >= os.path.getmtime(src):
                os.remove(src)
                continue
        shutil.move(src, dst)
        moved += 1
    for name in ("report-config.json",):
        p = os.path.join(DATA_DIR, name)
        if os.path.exists(p):
            os.chmod(p, 0o600)
    if verbose and moved:
        print(f"Moved {moved} IPS Dashboard data files from {SURICATA_RULES_DIR} to {DATA_DIR}")
    return moved


if __name__ == "__main__":
    n = migrate()
    sys.exit(0 if n >= 0 else 1)
