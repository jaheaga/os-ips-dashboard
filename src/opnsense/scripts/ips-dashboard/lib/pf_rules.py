"""
IPS Dashboard — Idempotent pf isolation rules.
Ensures the [IPSD] block rules for ipsdashboard_isolated table
exist in config.xml and are loaded into pf.
"""

import logging
import subprocess
import uuid
import xml.etree.ElementTree as ET

from lib.xml_helpers import safe_write_xml

CONFIG_XML = "/conf/config.xml"
PF_TABLE = "ipsdashboard_isolated"

ISO_DESCS = [
    "[IPSD] Block traffic FROM isolated hosts",
    "[IPSD] Block traffic TO isolated hosts",
]

log = logging.getLogger(__name__)


def _rules_in_pf():
    """Check whether ipsdashboard_isolated rules are loaded in the running pf ruleset."""
    try:
        result = subprocess.run(
            ["pfctl", "-sr"], capture_output=True, text=True, timeout=10
        )
        return PF_TABLE in result.stdout
    except Exception:
        return False


def ensure_isolation_rules():
    """Idempotent: add [IPSD] block rules to config.xml if missing, reload pf.

    Returns True if rules were already present or successfully added.
    """
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()

    opn = root.find("OPNsense")
    if opn is None:
        opn = ET.SubElement(root, "OPNsense")
    fw = opn.find("Firewall")
    if fw is None:
        fw = ET.SubElement(opn, "Firewall")
    filt = fw.find("Filter")
    if filt is None:
        filt = ET.SubElement(fw, "Filter")
        filt.set("version", "1.0.4")
    rules_el = filt.find("rules")
    if rules_el is None:
        rules_el = ET.SubElement(filt, "rules")

    existing = {rule.findtext("description", "") for rule in rules_el.findall("rule")}
    wanted = [
        (f"<{PF_TABLE}>", "any", ISO_DESCS[0]),
        ("any", f"<{PF_TABLE}>", ISO_DESCS[1]),
    ]
    missing = [(src, dst, desc) for src, dst, desc in wanted if desc not in existing]

    if not missing:
        if not _rules_in_pf():
            subprocess.run(
                ["configctl", "filter", "reload"], capture_output=True, timeout=30
            )
        return True

    for src, dst, desc in missing:
        log.info("Adding isolation rule: %s", desc)
        r = ET.SubElement(rules_el, "rule")
        r.set("uuid", str(uuid.uuid4()))
        ET.SubElement(r, "enabled").text = "1"
        ET.SubElement(r, "statetype").text = "keep"
        ET.SubElement(r, "sequence").text = "1"
        ET.SubElement(r, "action").text = "block"
        ET.SubElement(r, "quick").text = "1"
        ET.SubElement(r, "interfacenot").text = "0"
        ET.SubElement(r, "direction").text = "in"
        ET.SubElement(r, "ipprotocol").text = "inet"
        ET.SubElement(r, "log").text = "1"
        ET.SubElement(r, "description").text = desc
        ET.SubElement(r, "source_not").text = "0"
        ET.SubElement(r, "source_net").text = src
        ET.SubElement(r, "destination_not").text = "0"
        ET.SubElement(r, "destination_net").text = dst

    safe_write_xml(tree, CONFIG_XML)
    subprocess.run(["configctl", "filter", "reload"], capture_output=True, timeout=30)
    return True
