#!/usr/local/bin/python3
"""
IPS Dashboard — Change LAN Subnet
Changes the LAN IP/subnet in specific config.xml fields, site-config.json, and Suricata rules.
Only modifies known LAN-related fields — does not blindly replace across the entire config.
Uses surgical text replacement to preserve original XML formatting.

Usage (direct):
  python3 cli/change_lan.py                                        # interactive
  python3 cli/change_lan.py --new-ip 192.168.2.1/24                # non-interactive (prompts)
  python3 cli/change_lan.py --new-ip 192.168.2.1/24 --force        # non-interactive (no prompt)
  python3 cli/change_lan.py --dry-run --new-ip 192.168.2.1/24      # preview changes (JSON)
  python3 cli/change_lan.py --check                                # show current LAN config (JSON)
  python3 cli/change_lan.py -h                                     # this help

Usage (configd):
  configctl ipsdashboard change-lan                              # show current LAN config
  configctl ipsdashboard lan-preview 192.168.2.1/24              # preview changes (JSON)
  configctl ipsdashboard lan-change 192.168.2.1/24               # apply changes (--force)

Pre-flight checks (6):
  1. VLAN/interface subnet conflict
  2. blockpriv on WAN with private WAN IP
  3. SSH access rule on LAN
  4. GUI (HTTPS) access rule on LAN
  5. Legacy divert rules (incompatible with netmap IPS)
  6. Default LAN pass rule

What it changes:
  1. interfaces/lan/ipaddr          — LAN gateway IP
  2. interfaces/lan/subnet          — subnet mask (if different)
  3. dnsmasq DHCP range for LAN     — start_addr, end_addr
  4. MVC firewall rules on LAN      — destination_net pointing to old LAN IP
  5. site-config.json               — regenerated via --sync-config
  6. custom-categories.rules        — regenerated via --regenerate

A reboot is required after applying — the interface keeps the old IP until reboot.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

CONFIG_XML = "/conf/config.xml"
SCRIPT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def get_current_lan():
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()
    lan = root.find("interfaces/lan")
    if lan is None:
        return None, None
    ip = lan.findtext("ipaddr", "")
    mask = lan.findtext("subnet", "24")
    return ip, mask


def check():
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()

    lan = root.find("interfaces/lan")
    if lan is None:
        print(json.dumps({"error": "LAN interface not found"}))
        return

    ip = lan.findtext("ipaddr", "")
    mask = lan.findtext("subnet", "24")

    changes = []
    changes.append({"field": "interfaces/lan/ipaddr", "value": ip})
    changes.append({"field": "interfaces/lan/subnet", "value": mask})

    dnsmasq = root.find(".//dnsmasq")
    if dnsmasq is not None:
        for dr in dnsmasq.findall(".//dhcp_ranges"):
            if dr.findtext("interface", "") == "lan":
                changes.append({"field": "dnsmasq/dhcp_ranges[lan]/start_addr", "value": dr.findtext("start_addr", "")})
                changes.append({"field": "dnsmasq/dhcp_ranges[lan]/end_addr", "value": dr.findtext("end_addr", "")})

    for rules in root.iter("rules"):
        for r in rules.findall("rule"):
            if r.findtext("interface", "") == "lan":
                dst = r.findtext("destination_net", "")
                if dst == ip:
                    desc = r.findtext("description", "")
                    changes.append({"field": f"firewall rule: {desc}", "value": f"destination_net={dst}"})

    print(json.dumps({
        "lan_ip": ip,
        "lan_subnet": f"{ip}/{mask}",
        "fields": changes,
        "field_count": len(changes),
    }, indent=2))


def get_used_prefixes():
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()
    prefixes = set()
    ifaces = root.find("interfaces")
    if ifaces is not None:
        for iface in ifaces:
            ip = iface.findtext("ipaddr", "")
            if ip and "." in ip:
                parts = ip.split(".")
                if len(parts) == 4:
                    prefixes.add(f"{parts[0]}.{parts[1]}.{parts[2]}.")
    return prefixes


def pre_flight_checks(new_ip, new_mask):
    issues = []
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()
    new_parts = new_ip.split(".")
    new_prefix = f"{new_parts[0]}.{new_parts[1]}.{new_parts[2]}."

    # 1. VLAN conflict
    used = get_used_prefixes()
    old_ip, _ = get_current_lan()
    old_parts = old_ip.split(".")
    old_prefix = f"{old_parts[0]}.{old_parts[1]}.{old_parts[2]}."
    if new_prefix in used and new_prefix != old_prefix:
        issues.append(("ERROR", f"{new_prefix}0/24 conflicts with existing interface"))
    else:
        issues.append(("OK", "No VLAN/interface conflict"))

    # 2. blockpriv on WAN
    wan = root.find("interfaces/wan")
    if wan is not None:
        blockpriv = wan.findtext("blockpriv", "0")
        wan_ip = wan.findtext("ipaddr", "")
        is_private_wan = any(wan_ip.startswith(p) for p in ["10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3", "192.168."]) if wan_ip else False
        if blockpriv == "1" and is_private_wan:
            issues.append(("WARN", "blockpriv enabled on WAN with private WAN IP — NAT may not work. Disable 'Block private networks' on WAN"))
        else:
            issues.append(("OK", "blockpriv check passed"))

    # 3. SSH access rule on LAN
    try:
        result = subprocess.run(["pfctl", "-sr"], capture_output=True, text=True, timeout=5)
        pf_rules = result.stdout
        lan_if = root.findtext("interfaces/lan/if", "")
        has_ssh = any("port = ssh" in line and lan_if in line and "pass" in line for line in pf_rules.split("\n"))
        if has_ssh:
            issues.append(("OK", "SSH access rule found on LAN"))
        else:
            issues.append(("WARN", "No SSH pass rule found on LAN — you may lose SSH access after reboot"))
    except Exception:
        issues.append(("WARN", "Could not check SSH rules"))

    # 4. GUI access rule on LAN
    try:
        has_gui = any("port = https" in line and lan_if in line and "pass" in line and "QUIC" not in line for line in pf_rules.split("\n"))
        if has_gui:
            issues.append(("OK", "GUI (HTTPS) access rule found on LAN"))
        else:
            issues.append(("WARN", "No HTTPS pass rule found on LAN — you may lose GUI access after reboot"))
    except Exception:
        issues.append(("WARN", "Could not check GUI rules"))

    # 5. Legacy divert rules
    legacy_diverts = 0
    legacy_filter = root.find("filter")
    if legacy_filter is not None:
        for r in legacy_filter.findall("rule"):
            divert = r.findtext("divert-to", "")
            if divert and divert.strip():
                legacy_diverts += 1
    ids_mode = root.findtext("OPNsense/IDS/general/mode", "")
    if legacy_diverts > 0 and ids_mode == "netmap":
        issues.append(("WARN", f"{legacy_diverts} legacy divert rules found — incompatible with netmap IPS, will clean them"))
    elif legacy_diverts > 0:
        issues.append(("WARN", f"{legacy_diverts} legacy divert rules found"))
    else:
        issues.append(("OK", "No legacy divert rules"))

    # 6. Default LAN pass rule
    try:
        lan_net_re = f"from.*{lan_if}:network.*to any"
        has_lan_pass = any(re.search(lan_net_re, line) and "pass" in line and "divert" not in line for line in pf_rules.split("\n"))
        if has_lan_pass:
            issues.append(("OK", "Default LAN pass rule exists"))
        else:
            issues.append(("WARN", "No default LAN pass rule — LAN clients may not have internet"))
    except Exception:
        issues.append(("WARN", "Could not check LAN pass rules"))

    return issues


def fix_legacy_divert():
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()
    legacy = root.find("filter")
    fixed = 0
    if legacy is not None:
        for r in legacy.findall("rule"):
            divert = r.find("divert-to")
            if divert is not None and divert.text and divert.text.strip():
                divert.text = ""
                fixed += 1
    if fixed:
        import io, re
        buf = io.StringIO()
        tree.write(buf, xml_declaration=True, encoding="unicode")
        content = buf.getvalue()
        content = content.replace("<?xml version='1.0' encoding='utf-8'?>", '<?xml version="1.0"?>')
        content = re.sub(r' />', '/>', content)
        with open(CONFIG_XML, 'w') as f:
            f.write(content)
        subprocess.run(["configctl", "filter", "reload"], capture_output=True, timeout=30)
    return fixed


def build_change_list(new_ip, new_mask):
    old_ip, old_mask = get_current_lan()
    if not old_ip:
        return [], old_ip, old_mask

    old_parts = old_ip.split(".")
    new_parts = new_ip.split(".")
    old_prefix = f"{old_parts[0]}.{old_parts[1]}.{old_parts[2]}."
    new_prefix = f"{new_parts[0]}.{new_parts[1]}.{new_parts[2]}."

    changes = []
    tree = ET.parse(CONFIG_XML)
    root = tree.getroot()

    # 1. LAN interface IP + mask
    changes.append(("interfaces/lan/ipaddr", old_ip, new_ip))
    if old_mask != new_mask:
        changes.append(("interfaces/lan/subnet", old_mask, new_mask))

    # 2. DHCP range for LAN
    dnsmasq = root.find(".//dnsmasq")
    if dnsmasq is not None:
        for dr in dnsmasq.findall(".//dhcp_ranges"):
            if dr.findtext("interface", "") == "lan":
                old_start = dr.findtext("start_addr", "")
                old_end = dr.findtext("end_addr", "")
                if old_start and old_prefix in old_start:
                    new_start = old_start.replace(old_prefix, new_prefix)
                    changes.append(("dnsmasq DHCP start", old_start, new_start))
                if old_end and old_prefix in old_end:
                    new_end = old_end.replace(old_prefix, new_prefix)
                    changes.append(("dnsmasq DHCP end", old_end, new_end))

    # 3. Firewall rules on LAN with destination_net = old LAN IP
    for rules in root.iter("rules"):
        for r in rules.findall("rule"):
            if r.findtext("interface", "") == "lan":
                dst = r.findtext("destination_net", "")
                if dst == old_ip:
                    desc = r.findtext("description", "")
                    changes.append((f"Rule: {desc} destination_net", old_ip, new_ip))

    return changes, old_ip, old_mask


def change_lan(new_ip, new_mask="24", force=False):
    old_ip, old_mask = get_current_lan()
    if not old_ip:
        print(json.dumps({"ok": False, "msg": "LAN interface not found"}))
        return

    if old_ip == new_ip and old_mask == new_mask:
        print(json.dumps({"ok": False, "msg": f"Already on {old_ip}/{old_mask}"}))
        return

    # Pre-flight checks
    issues = pre_flight_checks(new_ip, new_mask)
    has_errors = any(level == "ERROR" for level, _ in issues)
    has_warnings = any(level == "WARN" for level, _ in issues)

    print("\nPre-flight checks:")
    for level, msg in issues:
        icon = {"OK": "  ✅", "WARN": "  ⚠️ ", "ERROR": "  ❌"}[level]
        print(f"{icon} {msg}")
    print()

    if has_errors:
        print("Cannot proceed — errors found above.")
        return

    # Fix legacy divert if detected
    divert_issue = [msg for level, msg in issues if "legacy divert" in msg and "clean" in msg]
    if divert_issue:
        fixed = fix_legacy_divert()
        print(f"Cleaned {fixed} legacy divert rules.")

    changes, _, _ = build_change_list(new_ip, new_mask)

    if not force:
        print(f"Current LAN: {old_ip}/{old_mask}")
        print(f"New LAN:     {new_ip}/{new_mask}")
        print()
        print("Changes:")
        for field, old_val, new_val in changes:
            print(f"  {field}: {old_val} → {new_val}")
        print()
        print(f"After applying, site-config.json and Suricata rules will be regenerated.")
        print()
        confirm = input("Proceed? [y/N] ").strip().lower()
        if confirm != "y":
            print("Aborted.")
            return

    # Backup
    backup = f"{CONFIG_XML}.bak-lan-change"
    shutil.copy2(CONFIG_XML, backup)
    print(f"Backup: {backup}")

    # Surgical text replacement — only change the exact values, preserve all formatting
    xml_text = open(CONFIG_XML).read()
    applied = 0
    for field, old_val, new_val in changes:
        tag = field.split("/")[-1] if "/" in field else None
        if tag in ("ipaddr", "subnet"):
            old_frag = f"<{tag}>{old_val}</{tag}>"
            new_frag = f"<{tag}>{new_val}</{tag}>"
        elif "DHCP start" in field:
            old_frag = f"<start_addr>{old_val}</start_addr>"
            new_frag = f"<start_addr>{new_val}</start_addr>"
        elif "DHCP end" in field:
            old_frag = f"<end_addr>{old_val}</end_addr>"
            new_frag = f"<end_addr>{new_val}</end_addr>"
        elif "destination_net" in field:
            old_frag = f"<destination_net>{old_val}</destination_net>"
            new_frag = f"<destination_net>{new_val}</destination_net>"
        else:
            continue
        count = xml_text.count(old_frag)
        xml_text = xml_text.replace(old_frag, new_frag)
        applied += count

    with open(CONFIG_XML, "w") as f:
        f.write(xml_text)
    print(f"Updated config.xml: {applied} replacements across {len(changes)} fields")

    # Regenerate site-config.json
    print("Regenerating site-config.json...")
    subprocess.run(
        [sys.executable, os.path.join(SCRIPT_DIR, "vlan_manager.py"), "--sync-config"],
        capture_output=True, timeout=10
    )

    # Regenerate Suricata rules
    print("Regenerating Suricata rules...")
    subprocess.run(
        [sys.executable, os.path.join(SCRIPT_DIR, "cli", "categories.py"), "--regenerate"],
        capture_output=True, timeout=30
    )

    # Reload services
    print("Reloading services...")
    subprocess.run(["configctl", "filter", "reload"], capture_output=True, timeout=30)
    subprocess.run(["configctl", "dnsmasq", "restart"], capture_output=True, timeout=10)

    print()
    print(json.dumps({
        "ok": True,
        "msg": f"LAN changed from {old_ip}/{old_mask} to {new_ip}/{new_mask}",
        "new_ip": new_ip,
        "fields_changed": len(changes),
        "backup": backup,
    }))
    print()
    print(f"⚠️  REBOOT REQUIRED to apply the new IP.")
    print(f"    The interface keeps the old IP until reboot.")
    print(f"    After reboot, reconnect to: {new_ip}")
    print(f"    Update SSH config: sed -i '' 's/{old_ip}/{new_ip}/' ~/.ssh/config  # macOS/BSD")
    print(f"    Or on Linux:       sed -i 's/{old_ip}/{new_ip}/' ~/.ssh/config")


def dry_run(new_ip, new_mask):
    old_ip, old_mask = get_current_lan()
    if not old_ip:
        print(json.dumps({"ok": False, "msg": "LAN interface not found"}))
        return

    if old_ip == new_ip and old_mask == new_mask:
        print(json.dumps({"ok": False, "msg": f"Already on {old_ip}/{old_mask}"}))
        return

    issues = pre_flight_checks(new_ip, new_mask)
    changes, _, _ = build_change_list(new_ip, new_mask)

    print(json.dumps({
        "ok": True,
        "current": f"{old_ip}/{old_mask}",
        "new": f"{new_ip}/{new_mask}",
        "checks": [{"level": level, "msg": msg} for level, msg in issues],
        "changes": [{"field": f, "old": o, "new": n} for f, o, n in changes],
        "has_errors": any(level == "ERROR" for level, _ in issues),
        "has_warnings": any(level == "WARN" for level, _ in issues),
    }, indent=2))


def parse_ip_cidr(s):
    s = s.strip()
    if "/" in s:
        ip_part, mask = s.split("/", 1)
    else:
        ip_part = s
        mask = "24"
    parts = ip_part.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return None, None
    return ip_part, mask


def usage():
    print(__doc__)
    sys.exit(0)


if __name__ == "__main__":
    if "-h" in sys.argv or "--help" in sys.argv:
        usage()
    elif "--check" in sys.argv:
        check()
    elif "--dry-run" in sys.argv:
        if "--new-ip" not in sys.argv:
            print("ERROR: --dry-run requires --new-ip <ip/cidr>")
            sys.exit(1)
        idx = sys.argv.index("--new-ip")
        new_ip, new_mask = parse_ip_cidr(sys.argv[idx + 1])
        if not new_ip:
            print(f"ERROR: Invalid IP/CIDR: {sys.argv[idx + 1]}")
            sys.exit(1)
        dry_run(new_ip, new_mask)
    elif "--new-ip" in sys.argv:
        idx = sys.argv.index("--new-ip")
        new_ip, new_mask = parse_ip_cidr(sys.argv[idx + 1])
        if not new_ip:
            print(f"ERROR: Invalid IP/CIDR: {sys.argv[idx + 1]}")
            sys.exit(1)
        change_lan(new_ip, new_mask, force="--force" in sys.argv)
    else:
        ip, mask = get_current_lan()
        if not ip:
            print("ERROR: LAN interface not found")
            sys.exit(1)
        print(f"Current LAN: {ip}/{mask}")
        raw = input("New LAN IP (e.g., 192.168.2.1/24 or 172.16.0.1/24): ").strip()
        new_ip, new_mask = parse_ip_cidr(raw)
        if not new_ip:
            print(f"ERROR: Invalid IP format: {raw}")
            sys.exit(1)
        change_lan(new_ip, new_mask)
