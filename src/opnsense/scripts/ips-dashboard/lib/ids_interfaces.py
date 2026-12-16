"""
IPS Dashboard — which OPNsense interfaces Suricata should inspect.

Shared by the Settings wizard (web/handlers/settings.py) and cli/setup.py so
both recommend the same set.

Rules (verified on opnsense-test, 2026-12-16):
- LAN is always recommended. A bridged LAN is recommended as the bridge.
- VPN interfaces (WireGuard, Tailscale, OpenVPN) are recommended: traffic from
  VPN clients — including Tailscale exit-node clients — never crosses the LAN
  NIC. Suricata netmap IPS starts fine on wg/tun interfaces.
- VLANs: Suricata in netmap mode with promiscuous mode on the VLAN's *parent*
  NIC already sees and blocks the tagged traffic (the parent drops it before
  the VLAN interface ever sees it). Adding the VLAN interface as well only
  inspects allowed traffic twice. So a VLAN is recommended only when its
  parent NIC is not itself an assigned interface (OPNsense can only run
  Suricata on assigned interfaces).
- WAN and loopback/pf pseudo-interfaces are never recommended.
"""

import xml.etree.ElementTree as ET

CONFIG_XML = "/conf/config.xml"
_VPN_PREFIXES = ("wg", "tun", "tailscale", "ovpn")
_SKIP_DEVICES = ("lo0", "pflog0", "pfsync0", "enc0")


def _vlan_parents(root):
    """Map VLAN device name -> parent NIC, from both the MVC and legacy VLAN sections."""
    parents = {}
    for v in root.findall(".//vlans/vlan"):
        dev = v.findtext("vlanif", "")
        parent = v.findtext("if", "")
        if dev and parent:
            parents[dev] = parent
    return parents


def detect_interfaces(config_xml=CONFIG_XML):
    tree = ET.parse(config_xml)
    root = tree.getroot()
    interfaces_el = root.find("interfaces")
    if interfaces_el is None:
        return []

    vlan_parent = _vlan_parents(root)
    assigned_devices = {c.findtext("if", ""): c.tag for c in interfaces_el}

    result = []
    for child in interfaces_el:
        name = child.tag
        device = child.findtext("if", "")
        descr = child.findtext("descr", "")
        ip = child.findtext("ipaddr", "")
        subnet = child.findtext("subnet", "")
        enabled = child.findtext("enable", "0")

        if device in _SKIP_DEVICES or name == "lo0":
            continue

        is_bridge = "bridge" in device.lower()
        bridge_members = []
        if is_bridge:
            for br in root.findall(".//bridges/bridge"):
                members_text = br.findtext("members", "")
                if br.findtext("bridgeif", "") == device and members_text:
                    bridge_members = [m.strip() for m in members_text.split(",") if m.strip()]

        is_vpn = device.startswith(_VPN_PREFIXES)
        parent = vlan_parent.get(device, "")
        is_vlan = bool(parent) or "vlan" in device.lower()
        covered_by = ""
        if is_vlan and parent and parent in assigned_devices:
            covered_by = assigned_devices[parent]

        if name == "wan":
            recommended = False
            reason = "WAN side is not inspected"
        elif name == "lan":
            recommended = True
            reason = "LAN"
        elif is_vpn:
            recommended = True
            reason = "VPN clients (incl. Tailscale exit nodes) do not pass the LAN NIC"
        elif is_vlan and covered_by:
            recommended = False
            reason = f"Covered by parent interface {covered_by.upper()} (netmap + promiscuous sees tagged traffic)"
        elif is_vlan:
            recommended = True
            reason = "VLAN on a NIC that is not assigned; inspect the VLAN itself"
        else:
            recommended = False
            reason = ""
        if enabled != "1":
            recommended = False

        ip_display = ""
        if ip and ip not in ("dhcp", "dhcp6", "pppoe"):
            ip_display = f"{ip}/{subnet}" if subnet else ip
        elif ip in ("dhcp", "dhcp6", "pppoe"):
            ip_display = ip.upper()

        result.append({
            "name": name,
            "device": device,
            "description": descr or name.upper(),
            "ip": ip_display,
            "enabled": enabled == "1",
            "recommended": recommended,
            "reason": reason,
            "is_bridge": is_bridge,
            "bridge_members": bridge_members,
            "is_vpn": is_vpn,
            "is_vlan": is_vlan,
            "vlan_parent": parent,
            "covered_by": covered_by,
        })
    return result


def default_ids_interfaces(config_xml=CONFIG_XML):
    """Comma-separated OPNsense interface names to inspect by default."""
    names = sorted(i["name"] for i in detect_interfaces(config_xml) if i["recommended"])
    if "lan" in names:
        names.remove("lan")
        names.insert(0, "lan")
    return ",".join(names) or "lan"
