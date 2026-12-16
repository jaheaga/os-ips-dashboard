"""
IPS Dashboard — Network discovery and site config sync.
Reads OPNsense config.xml to discover VLANs, VPNs, and LAN,
then syncs the result to site-config.json.
"""

import ipaddress
import json
import subprocess
import xml.etree.ElementTree as ET

from lib.config import load_site_config, save_site_config, invalidate_site_config_cache

CONFIG_XML = "/conf/config.xml"


def _read_live_ip(if_name):
    """Read IPv4 address and prefix length from a live interface via ifconfig."""
    try:
        out = subprocess.check_output(["ifconfig", if_name], timeout=5).decode()
        for line in out.split("\n"):
            line = line.strip()
            if line.startswith("inet ") and "127.0.0.1" not in line:
                parts = line.split()
                ip = parts[1]
                mask_hex = ""
                for i, p in enumerate(parts):
                    if p == "netmask":
                        mask_hex = parts[i + 1]
                        break
                if ip and mask_hex:
                    mask_int = int(mask_hex, 16)
                    prefix_len = bin(mask_int).count("1")
                    return ip, str(prefix_len)
    except Exception:
        pass
    return "", ""


TAILSCALE_RANGE = ipaddress.ip_network("100.64.0.0/10")


def _p2p_network(if_name, ip):
    """Prefix length to use for a /31 or /32 VPN interface address."""
    try:
        if "tailscale" in if_name and ipaddress.ip_address(ip) in TAILSCALE_RANGE:
            return "10", 10
    except ValueError:
        pass
    return "24", 24


def discover_networks():
    """Read all monitored networks (VLANs + VPNs) from OPNsense config.xml"""
    networks = {}
    try:
        tree = ET.parse(CONFIG_XML)
        root = tree.getroot()
        interfaces = root.find('interfaces')
        if interfaces is None:
            return networks
        for iface in interfaces:
            tag = iface.tag
            if tag in ('wan', 'lo0'):
                continue
            ip = iface.findtext('ipaddr', '')
            subnet = iface.findtext('subnet', '')
            descr = iface.findtext('descr', '')
            enabled = iface.findtext('enable', '0')
            if_name = iface.findtext('if', '')
            if enabled != '1':
                continue
            is_vpn = any(v in if_name for v in ("wg", "tun", "tailscale", "ovpn"))
            if (not ip or not subnet or '.' not in ip) and is_vpn:
                ip, subnet = _read_live_ip(if_name)
            if not ip or not subnet or '.' not in ip:
                continue
            parts = ip.split('.')
            try:
                subnet_int = int(subnet)
            except ValueError:
                subnet = "24"
                subnet_int = 24
            if subnet_int >= 31:
                # Point-to-point VPN address. Tailscale hands every node a /32
                # out of 100.64.0.0/10 (CGNAT); use the whole tailnet range so
                # exit-node clients get policies and isolation. Other p2p VPNs
                # keep the historical /24 approximation.
                subnet, subnet_int = _p2p_network(if_name, ip)
            ip_int = sum(int(p) << (24 - 8 * i) for i, p in enumerate(parts))
            mask = (0xFFFFFFFF << (32 - int(subnet))) & 0xFFFFFFFF
            net_int = ip_int & mask
            net_addr = ".".join(str((net_int >> (24 - 8 * i)) & 0xFF) for i in range(4))
            net = f"{net_addr}/{subnet}"
            name = descr if descr else tag.upper()
            ntype = "vpn" if is_vpn else "vlan"
            if tag == "lan":
                ntype = "lan"
            vlan_tag = if_name.rsplit("vlan", 1)[-1] if "vlan" in if_name else ""
            networks[net] = {"name": name, "short": tag, "ip": ip, "type": ntype, "vlan_tag": vlan_tag}

        wg_servers = []
        for wg_path in ["OPNsense/wireguard/server/servers", "OPNsense/wireguard/server"]:
            container = root.find(wg_path)
            if container is None:
                continue
            if container.tag == "server":
                wg_servers.append(container)
            else:
                wg_servers.extend(container.findall("server"))
        for srv in wg_servers:
                enabled = srv.findtext("enabled", "0")
                tunnel = srv.findtext("tunneladdress", "")
                name = srv.findtext("name", "WireGuard")
                if enabled == "1" and tunnel and "/" in tunnel:
                    parts = tunnel.split("/")[0].split(".")
                    tun_mask = int(tunnel.split("/")[1])
                    if tun_mask >= 31:
                        tun_mask = 24
                    ip_int = sum(int(p) << (24 - 8 * i) for i, p in enumerate(parts))
                    mask_int = (0xFFFFFFFF << (32 - tun_mask)) & 0xFFFFFFFF
                    net_int = ip_int & mask_int
                    net_addr = ".".join(str((net_int >> (24 - 8 * i)) & 0xFF) for i in range(4))
                    net = f"{net_addr}/{tun_mask}"
                    if net not in networks:
                        wg_iface_tag = "wg"
                        wg_if_name = name
                        for iface in interfaces:
                            if_val = iface.findtext("if", "")
                            if if_val == wg_if_name or "wg" in if_val:
                                wg_iface_tag = iface.tag
                                break
                        wg_group = interfaces.find("wireguard")
                        if wg_group is not None and wg_group.findtext("enable", "0") == "1":
                            wg_iface_tag = "wireguard"
                        networks[net] = {"name": name, "short": wg_iface_tag, "ip": tunnel.split("/")[0], "type": "vpn", "vlan_tag": "wg"}
    except (FileNotFoundError, ET.ParseError) as e:
        if isinstance(e, ET.ParseError):
            print(f"WARNING: config.xml parse error: {e}")
    return networks


def sync_site_config():
    """Update site-config.json from current OPNsense config.xml"""
    try:
        networks = discover_networks()
    except ET.ParseError as e:
        print(f"WARNING: config.xml parse error in discover_networks: {e}")
        networks = {}
    if not networks:
        return load_site_config()
    lan_ip = None
    lan_subnet = None
    prefixes = []
    vlan_subnets = {}
    by_tag = {}
    by_prefix = {}

    try:
        tree = ET.parse(CONFIG_XML)
        root = tree.getroot()
    except (ET.ParseError, FileNotFoundError) as e:
        print(f"WARNING: cannot parse config.xml for LAN info: {e}")
        root = None

    if root is not None:
        lan_el = root.find("interfaces/lan")
        if lan_el is not None:
            lan_ip = lan_el.findtext("ipaddr", "")
            if lan_ip and "." in lan_ip and all(p.isdigit() for p in lan_ip.split(".")):
                mask = lan_el.findtext("subnet", "24")
                parts = lan_ip.split(".")
                try:
                    mask_int = int(mask)
                except ValueError:
                    mask_int = 24
                    mask = "24"
                ip_int = sum(int(p) << (24 - 8 * i) for i, p in enumerate(parts))
                mask_bits = (0xFFFFFFFF << (32 - mask_int)) & 0xFFFFFFFF
                net_int = ip_int & mask_bits
                net_addr = ".".join(str((net_int >> (24 - 8 * i)) & 0xFF) for i in range(4))
                lan_subnet = f"{net_addr}/{mask}"
                lan_prefix = f"{parts[0]}.{parts[1]}.{parts[2]}."
                prefixes.append(lan_prefix)
                vlan_subnets[lan_prefix] = "LAN"
                by_prefix[lan_prefix] = lan_subnet
            else:
                print(f"WARNING: LAN ipaddr is '{lan_ip}' (not a dotted-quad), skipping LAN block")
                lan_ip = None

    for subnet, info in networks.items():
        if info["short"] == "lan":
            continue
        parts = info["ip"].split(".")
        prefix = f"{parts[0]}.{parts[1]}.{parts[2]}."
        prefixes.append(prefix)
        by_prefix[prefix] = subnet
        if_name = info.get("short", "")
        ntype = info.get("type", "vlan")

        if ntype == "vpn":
            label = info["name"]
            by_tag[info["short"]] = subnet
        else:
            tag = ""
            if root is not None:
                iface_el = root.find(f"interfaces/{if_name}")
                if iface_el is not None:
                    vlan_if = iface_el.findtext("if", "")
                    tag = vlan_if.rsplit("vlan", 1)[-1] if "vlan" in vlan_if else ""
                    if tag:
                        by_tag[tag] = subnet
            label = f"VLAN {tag} ({info['name']})" if tag else info["name"]
        vlan_subnets[prefix] = label

    fqdn = ""
    if root is not None:
        hostname = root.findtext("system/hostname", "")
        domain = root.findtext("system/domain", "")
        fqdn = f"{hostname}.{domain}" if domain else hostname

    cfg = load_site_config()
    cfg["site_name"] = cfg.get("site_name") or fqdn
    cfg["lan_ip"] = lan_ip or cfg.get("lan_ip", "")
    cfg["lan_subnet"] = lan_subnet or cfg.get("lan_subnet", "")
    cfg["lan_prefixes"] = prefixes
    cfg["vlan_subnets"] = vlan_subnets
    cfg["vlan_subnets_by_tag"] = by_tag
    cfg["subnets_by_prefix"] = by_prefix

    save_site_config(cfg)
    invalidate_site_config_cache()
    return cfg
