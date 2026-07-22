#!/usr/local/bin/python3
"""
IPS Dashboard Setup — Configure Suricata IDS for domain blocking.
Writes IDS config to config.xml (netmap IPS, LAN interface, ET Open rulesets).
Skips if already configured. Safe to run multiple times.

Usage:
  configctl ipsdashboard setup
  python3 setup.py              # configure and start
  python3 setup.py --check      # check status only (no changes)
"""
import json
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import uuid

CONFIG_XML = "/conf/config.xml"


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib.xml_helpers import safe_write_xml
from lib.pf_rules import ensure_isolation_rules

RULESETS = [
    "emerging-dns.rules",
    "emerging-exploit.rules",
    "emerging-malware.rules",
    "emerging-phishing.rules",
    "emerging-policy.rules",
    "emerging-scan.rules",
    "emerging-sql.rules",
    "emerging-worm.rules",
]


def check_status():
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()
    ids = root.find("OPNsense/IDS")
    if ids is None:
        return {"configured": False, "enabled": False, "mode": None, "interfaces": None, "rulesets": 0}
    gen = ids.find("general")
    if gen is None:
        return {"configured": False, "enabled": False, "mode": None, "interfaces": None, "rulesets": 0}
    enabled = gen.findtext("enabled", "0") == "1"
    mode = gen.findtext("mode", "")
    interfaces = gen.findtext("interfaces", "")
    files = ids.find("files")
    ruleset_count = len(files.findall("file")) if files is not None else 0
    return {
        "configured": enabled and mode and interfaces,
        "enabled": enabled,
        "mode": mode,
        "interfaces": interfaces,
        "rulesets": ruleset_count,
    }


def _check_suricata_version():
    """Check that Suricata >= 8 is installed (required for dataset domain transform)."""
    try:
        out = subprocess.check_output(["suricata", "-V"], stderr=subprocess.STDOUT, timeout=5).decode()
        import re as _re
        m = _re.search(r'(\d+)\.(\d+)', out)
        if m:
            major = int(m.group(1))
            if major < 8:
                return False, f"Suricata {m.group(0)} detected — version 8+ required for dataset domain transform"
            return True, f"Suricata {m.group(0)}"
    except Exception as e:
        return False, f"Could not check Suricata version: {e}"
    return True, "unknown"


def setup_ids(force=False):
    desired_mode = os.environ.get("IPSDASHBOARD_IDS_MODE", "netmap")
    desired_ifaces = os.environ.get("IPSDASHBOARD_IDS_INTERFACES", "lan")

    ok, version_msg = _check_suricata_version()
    if not ok:
        print(json.dumps({"status": "error", "message": version_msg}))
        return

    status = check_status()
    if status["configured"] and not force:
        if status["mode"] == desired_mode and status["interfaces"] == desired_ifaces:
            print(json.dumps({
                "status": "already_configured",
                "message": f"Suricata IDS already configured: mode={status['mode']}, interfaces={status['interfaces']}, rulesets={status['rulesets']}",
            }))
            return

    print(json.dumps({"status": "configuring", "message": f"Configuring Suricata IDS ({desired_mode}, {desired_ifaces})..."}))

    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()

    opn = root.find("OPNsense")
    if opn is None:
        opn = ET.SubElement(root, "OPNsense")

    ids = opn.find("IDS")
    if ids is None:
        ids = ET.SubElement(opn, "IDS")
    ids.set("version", "1.1.2")
    ids.set("description", "Intrusion detection")
    ids.set("persisted_at", str(time.time()))

    for tag in ["rules", "policies", "userDefinedRules", "fileTags"]:
        if ids.find(tag) is None:
            ET.SubElement(ids, tag)

    files_el = ids.find("files")
    if files_el is None:
        files_el = ET.SubElement(ids, "files")

    existing_files = {f.findtext("filename") for f in files_el.findall("file")}
    added = 0
    for name in RULESETS:
        if name not in existing_files:
            f = ET.SubElement(files_el, "file")
            f.set("uuid", str(uuid.uuid4()))
            ET.SubElement(f, "filename").text = name
            ET.SubElement(f, "enabled").text = "1"
            added += 1

    gen = ids.find("general")
    if gen is None:
        gen = ET.SubElement(ids, "general")

    settings = {
        "enabled": "1",
        "mode": desired_mode,
        "divert_listeners": "1",
        "promisc": "1",
        "interfaces": desired_ifaces,
        "homenet": "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12",
        "defaultPacketSize": "",
        "AlertLogrotate": "W0D23",
        "AlertSaveLogs": "4",
        "MPMAlgo": "hs",
        "syslog": "0",
        "syslog_eve": "0",
        "LogPayload": "0",
        "verbosity": "",
    }

    for key, val in settings.items():
        el = gen.find(key)
        if el is None:
            el = ET.SubElement(gen, key)
        el.text = val

    if gen.find("detect") is None:
        detect = ET.SubElement(gen, "detect")
        for tag in ["Profile", "toclient_groups", "toserver_groups"]:
            ET.SubElement(detect, tag)

    if gen.find("eveLog") is None:
        eveLog = ET.SubElement(gen, "eveLog")
        http = ET.SubElement(eveLog, "http")
        ET.SubElement(http, "enable").text = "0"
        ET.SubElement(http, "extended").text = "0"
        ET.SubElement(http, "dumpAllHeaders")
        tls = ET.SubElement(eveLog, "tls")
        ET.SubElement(tls, "enable").text = "0"
        ET.SubElement(tls, "extended").text = "0"
        ET.SubElement(tls, "sessionResumption").text = "0"
        ET.SubElement(tls, "custom")

    # Create IDS policies (drop/alert) if none exist with [IPSD] prefix
    policies_el = ids.find("policies")
    existing_policies = [p.findtext("description", "") for p in policies_el.findall("policy")]
    has_ipsd_policies = any("IPS Dashboard" in d for d in existing_policies)

    if not has_ipsd_policies:
        # Build UUID lookup: filename → uuid
        file_uuid_map = {}
        for f in files_el.findall("file"):
            file_uuid_map[f.findtext("filename", "")] = f.get("uuid", "")

        DROP_RULESETS = [
            "abuse.ch.feodotracker.rules", "abuse.ch.sslblacklist.rules",
            "abuse.ch.sslipblacklist.rules", "abuse.ch.threatfox.rules",
            "abuse.ch.urlhaus.rules",
            "emerging-malware.rules", "emerging-exploit.rules", "emerging-exploit_kit.rules",
        ]
        ALERT_RULESETS = [
            "emerging-dns.rules", "emerging-phishing.rules", "emerging-policy.rules",
            "emerging-scan.rules", "emerging-sql.rules", "emerging-worm.rules",
        ]

        drop_uuids = [file_uuid_map[f] for f in DROP_RULESETS if f in file_uuid_map]
        alert_uuids = [file_uuid_map[f] for f in ALERT_RULESETS if f in file_uuid_map]

        if drop_uuids:
            p = ET.SubElement(policies_el, "policy")
            p.set("uuid", str(uuid.uuid4()))
            ET.SubElement(p, "enabled").text = "1"
            ET.SubElement(p, "prio").text = "0"
            ET.SubElement(p, "action").text = "alert"
            ET.SubElement(p, "rulesets").text = ",".join(drop_uuids)
            ET.SubElement(p, "content")
            ET.SubElement(p, "new_action").text = "drop"
            ET.SubElement(p, "description").text = "IPS Dashboard: Block high-confidence threats"

        if alert_uuids:
            p = ET.SubElement(policies_el, "policy")
            p.set("uuid", str(uuid.uuid4()))
            ET.SubElement(p, "enabled").text = "1"
            ET.SubElement(p, "prio").text = "1"
            ET.SubElement(p, "action").text = "alert"
            ET.SubElement(p, "rulesets").text = ",".join(alert_uuids)
            ET.SubElement(p, "content")
            ET.SubElement(p, "new_action").text = "alert"
            ET.SubElement(p, "description").text = "IPS Dashboard: Alert only — review in dashboard"

    safe_write_xml(tree, CONFIG_XML)

    ensure_isolation_rules()

    subprocess.run(["service", "configd", "restart"], capture_output=True)
    time.sleep(2)

    # Enable Suricata unix socket for instant dataset operations
    confd = "/usr/local/etc/suricata/conf.d"
    os.makedirs(confd, exist_ok=True)
    socket_conf = os.path.join(confd, "unix-command.yaml")
    if not os.path.exists(socket_conf):
        with open(socket_conf, "w") as f:
            f.write("unix-command:\n  enabled: yes\n  filename: /var/run/suricata-command.socket\n")

    try:
        result = subprocess.run(["configctl", "ids", "update"], capture_output=True, text=True, timeout=600)
        if result.returncode != 0:
            print(json.dumps({"status": "error", "message": f"ids update failed: {result.stderr[-200:]}"}))
            return
    except subprocess.TimeoutExpired:
        print(json.dumps({"status": "error", "message": "ids update timed out after 600s"}))
        return

    # Ensure unix-command is in suricata.yaml (template may not render conf.d includes)
    suricata_yaml = "/usr/local/etc/suricata/suricata.yaml"
    with open(suricata_yaml) as f:
        yaml_content = f.read()
    if "unix-command" not in yaml_content:
        yaml_content = yaml_content.replace(
            "\ninclude:",
            "\nunix-command:\n  enabled: yes\n  filename: /var/run/suricata-command.socket\n\ninclude:"
        )
        with open(suricata_yaml, "w") as f:
            f.write(yaml_content)

    subprocess.run(["configctl", "ids", "start"], capture_output=True, timeout=120)

    time.sleep(5)
    result = subprocess.run(["configctl", "ids", "status"], capture_output=True, text=True, timeout=10)
    ids_status = result.stdout.strip() if result.returncode == 0 else "unknown"

    print(json.dumps({
        "status": "configured",
        "message": f"Suricata IDS configured: {desired_mode} IPS, {desired_ifaces}, {len(RULESETS)} rulesets. Status: {ids_status}",
        "rulesets_added": added,
    }))


def check_quic_rules():
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()
    rules_el = root.find("OPNsense/Firewall/Filter/rules")
    existing = set()
    if rules_el is not None:
        for rule in rules_el.findall("rule"):
            desc = rule.findtext("description", "")
            if "[IPSD]" in desc and "QUIC" in desc:
                existing.add(rule.findtext("interface", ""))

    script_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, script_dir)
    from lib.networks import discover_networks
    networks = discover_networks()

    result = []
    for subnet, info in networks.items():
        iface = info["short"]
        name = info["name"]
        ntype = info.get("type", "vlan")
        has_rule = iface in existing
        result.append({
            "interface": iface,
            "name": name,
            "subnet": subnet,
            "type": ntype,
            "has_quic_rule": has_rule,
        })
    return result


def create_quic_rules(interfaces=None):
    status = check_quic_rules()
    if interfaces is None:
        to_create = [s for s in status if not s["has_quic_rule"]]
    else:
        to_create = [s for s in status if not s["has_quic_rule"] and s["interface"] in interfaces]

    if not to_create:
        return {"ok": True, "msg": "All QUIC rules already exist", "created": 0}

    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()

    fw = root.find("OPNsense/Firewall")
    if fw is None:
        opn = root.find("OPNsense")
        if opn is None:
            opn = ET.SubElement(root, "OPNsense")
        fw = ET.SubElement(opn, "Firewall")

    filt = fw.find("Filter")
    if filt is None:
        filt = ET.SubElement(fw, "Filter")
        filt.set("version", "1.0.4")
        filt.set("description", "Firewall rules (new)")

    import time as _t
    filt.set("persisted_at", str(_t.time()))

    rules_el = filt.find("rules")
    if rules_el is None:
        rules_el = ET.SubElement(filt, "rules")

    seq = 50
    created = 0
    for net in to_create:
        iface = net["interface"]
        name = net["name"]
        r = ET.SubElement(rules_el, "rule")
        r.set("uuid", str(uuid.uuid4()))
        ET.SubElement(r, "enabled").text = "1"
        ET.SubElement(r, "statetype").text = "keep"
        ET.SubElement(r, "state-policy")
        ET.SubElement(r, "sequence").text = str(seq)
        ET.SubElement(r, "action").text = "block"
        ET.SubElement(r, "quick").text = "1"
        ET.SubElement(r, "interfacenot").text = "0"
        ET.SubElement(r, "interface").text = iface
        ET.SubElement(r, "direction").text = "in"
        ET.SubElement(r, "ipprotocol").text = "inet"
        ET.SubElement(r, "protocol").text = "UDP"
        for tag in ["icmptype", "icmp6type", "gateway", "replyto"]:
            ET.SubElement(r, tag)
        ET.SubElement(r, "disablereplyto").text = "0"
        ET.SubElement(r, "log").text = "1"
        ET.SubElement(r, "allowopts").text = "0"
        ET.SubElement(r, "nosync").text = "0"
        ET.SubElement(r, "nopfsync").text = "0"
        for tag in ["statetimeout", "udp-first", "udp-multiple", "udp-single",
                     "max-src-nodes", "max-src-states", "max-src-conn", "max",
                     "max-src-conn-rate", "max-src-conn-rates", "overload",
                     "adaptivestart", "adaptiveend", "prio", "set-prio", "set-prio-low",
                     "tag", "tagged", "tcpflags1", "tcpflags2"]:
            ET.SubElement(r, tag)
        ET.SubElement(r, "tcpflags_any").text = "0"
        for tag in ["categories", "sched", "tos", "shaper1", "shaper2"]:
            ET.SubElement(r, tag)
        ET.SubElement(r, "description").text = f"[IPSD] {name} Block QUIC (UDP 443)"
        ET.SubElement(r, "source_not").text = "0"
        ET.SubElement(r, "source_net").text = iface
        ET.SubElement(r, "source_port")
        ET.SubElement(r, "destination_not").text = "0"
        ET.SubElement(r, "destination_net").text = "any"
        ET.SubElement(r, "destination_port").text = "https"
        seq += 1
        created += 1

    safe_write_xml(tree, CONFIG_XML)
    subprocess.run(["configctl", "filter", "reload"], capture_output=True, timeout=30)

    names = [n["name"] for n in to_create]
    return {"ok": True, "msg": f"Created {created} QUIC block rules: {', '.join(names)}", "created": created}


def remove_quic_rules():
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()
    rules_el = root.find("OPNsense/Firewall/Filter/rules")
    if rules_el is None:
        return {"ok": True, "msg": "No firewall rules found", "removed": 0}

    to_remove = []
    for rule in rules_el.findall("rule"):
        desc = rule.findtext("description", "")
        if "[IPSD]" in desc and "QUIC" in desc:
            to_remove.append(rule)

    for rule in to_remove:
        rules_el.remove(rule)

    if to_remove:
        safe_write_xml(tree, CONFIG_XML)
        subprocess.run(["configctl", "filter", "reload"], capture_output=True, timeout=30)

    return {"ok": True, "msg": f"Removed {len(to_remove)} QUIC block rules", "removed": len(to_remove)}


SITE_CONFIG = "/usr/local/etc/suricata/opnsense.rules/site-config.json"


def get_quic_mode():
    try:
        with open(SITE_CONFIG) as f:
            cfg = json.load(f)
        return cfg.get("quic_mode", "block_all")
    except (FileNotFoundError, json.JSONDecodeError):
        return "block_all"


def set_quic_mode(mode):
    try:
        with open(SITE_CONFIG) as f:
            cfg = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        cfg = {}

    old_mode = cfg.get("quic_mode", "block_all")
    cfg["quic_mode"] = mode

    with open(SITE_CONFIG, "w") as f:
        json.dump(cfg, f, indent=2)

    result = {"ok": True, "mode": mode, "previous": old_mode}

    if mode == "block_all" and old_mode != "block_all":
        cr = create_quic_rules()
        result["firewall"] = cr.get("msg", "")
    elif mode == "filter_by_domain" and old_mode == "block_all":
        rr = remove_quic_rules()
        result["firewall"] = rr.get("msg", "")
    elif mode == "allow_all":
        rr = remove_quic_rules()
        result["firewall"] = rr.get("msg", "")

    return result


def generate_quic_csv(interfaces=None):
    status = check_quic_rules()
    if interfaces is None:
        to_gen = [s for s in status if not s["has_quic_rule"]]
    else:
        to_gen = [s for s in status if s["interface"] in interfaces]

    header = "@uuid;enabled;statetype;state-policy;sequence;action;quick;interfacenot;interface;direction;ipprotocol;protocol;icmptype;icmp6type;source_net;source_not;source_port;destination_net;destination_not;destination_port;divert-to;gateway;replyto;disablereplyto;log;allowopts;nosync;nopfsync;statetimeout;udp-first;udp-multiple;udp-single;max-src-nodes;max-src-states;max-src-conn;max;max-src-conn-rate;max-src-conn-rates;overload;adaptivestart;adaptiveend;prio;set-prio;set-prio-low;tag;tagged;tcpflags1;tcpflags2;tcpflags_any;categories;sched;tos;shaper1;shaper2;description"
    tail = ";;;;0;1;0;0;0;;;;;;;;;;;;;;;;;;;;;0;;;;;;"
    lines = [header]
    seq = 50
    for net in to_gen:
        uid = str(uuid.uuid4())
        desc = f"[IPSD] {net['name']} Block QUIC (UDP 443)"
        lines.append(f'{uid};1;keep;;{seq};block;1;0;{net["interface"]};in;inet;UDP;;;{net["interface"]};0;;any;0;https{tail}"{desc}"')
        seq += 1
    return "\n".join(lines)


if __name__ == "__main__":
    if "--check" in sys.argv:
        print(json.dumps(check_status(), indent=2))
    elif "--check-quic" in sys.argv:
        print(json.dumps(check_quic_rules(), indent=2))
    elif "--create-quic" in sys.argv:
        print(json.dumps(create_quic_rules()))
    elif "--remove-quic" in sys.argv:
        print(json.dumps(remove_quic_rules()))
    elif "--get-quic-mode" in sys.argv:
        print(json.dumps({"mode": get_quic_mode()}))
    elif "--set-quic-mode" in sys.argv:
        idx = sys.argv.index("--set-quic-mode")
        mode = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else "block_all"
        print(json.dumps(set_quic_mode(mode)))
    elif "--quic-csv" in sys.argv:
        print(generate_quic_csv())
    else:
        setup_ids(force="--force" in sys.argv)
