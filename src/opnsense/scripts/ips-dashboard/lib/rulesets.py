"""
IPS Dashboard — Suricata rulesets to enable, filtered by what this OPNsense offers.

Ruleset names change between OPNsense releases (26.7 removed emerging-policy,
emerging-icmp_info and abuse.ch.sslipblacklist, renamed opnsense.uncategorized
to opnsense.adult, and URLhaus/ThreatFox need an abuse.ch token). Enabling a
name the running version doesn't know leaves a dead entry that never downloads.
"""

import json
import subprocess

# Candidates; only those this firewall can install are used.
RULESETS = [
    "emerging-malware.rules", "emerging-worm.rules", "botcc.portgrouped.rules",
    "emerging-exploit_kit.rules", "emerging-phishing.rules", "botcc.rules",
    "abuse.ch.feodotracker.rules", "abuse.ch.sslblacklist.rules",
    "abuse.ch.sslipblacklist.rules", "abuse.ch.threatfox.rules",
    "abuse.ch.urlhaus.rules", "emerging-exploit.rules", "emerging-dns.rules",
    "emerging-policy.rules", "opnsense.file_transfer.rules", "opnsense.mail.rules",
    "opnsense.media_streaming.rules", "opnsense.messaging.rules",
    "opnsense.social_media.rules", "opnsense.uncategorized.rules", "opnsense.adult.rules",
    "emerging-sql.rules", "emerging-scan.rules",
]
DROP_RULESETS = [
    "abuse.ch.feodotracker.rules", "abuse.ch.sslblacklist.rules",
    "abuse.ch.sslipblacklist.rules", "abuse.ch.threatfox.rules",
    "abuse.ch.urlhaus.rules",
    "emerging-malware.rules", "emerging-exploit.rules", "emerging-exploit_kit.rules",
    "botcc.rules", "botcc.portgrouped.rules", "emerging-dns.rules",
]
ALERT_RULESETS = [
    "emerging-phishing.rules", "emerging-worm.rules", "emerging-policy.rules",
]


LIST_SCRIPT = "/usr/local/opnsense/scripts/suricata/listInstallableRulesets.py"


def installable_rulesets():
    """Set of ruleset filenames this OPNsense can download, or None if unknown.

    Runs OPNsense's own script directly: on 26.7 `configctl ids
    list.installablerulesets` answers "Action not allowed or missing" even for
    root, while the script itself works.
    """
    for cmd in (["/usr/local/bin/python3", LIST_SCRIPT],
                ["configctl", "ids", "list.installablerulesets"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
            items = json.loads(out).get("items", {})
            if items:
                return set(items.keys())
        except (OSError, subprocess.SubprocessError, ValueError, AttributeError):
            continue
    return None


def available(names, installable=None):
    """Filter names to those installable here (keeps order). Unknown -> unchanged."""
    if installable is None:
        installable = installable_rulesets()
    if not installable:
        return list(names)
    return [n for n in names if n in installable]


STAGING_DIR = "/usr/local/etc/suricata/rules"


def missing_abuse_ch(installable=None):
    """abuse.ch drop feeds that are offered here but have no downloaded rules.

    abuse.ch retired the anonymous URLhaus/ThreatFox downloads; on current
    OPNsense they need an abuse.ch Auth-Key (IDS > Administration > Download).
    Without it the download fails and the feed silently provides nothing.
    """
    import os
    wanted = [n for n in DROP_RULESETS if n.startswith("abuse.ch.")]
    offered = available(wanted, installable)
    missing = []
    for name in offered:
        path = os.path.join(STAGING_DIR, name)
        try:
            empty = os.path.getsize(path) == 0
        except OSError:
            empty = True
        if empty:
            missing.append(name)
    return missing
