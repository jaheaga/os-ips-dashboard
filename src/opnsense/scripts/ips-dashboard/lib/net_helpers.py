"""Shared helpers for network prefix key management and domain normalization.
Used by cli/categories.py, suricata-dashboard.py, and others."""

import ipaddress
import os


def net_prefix(subnet_or_ip):
    """Extract /24 prefix from subnet CIDR or IP. '192.168.10.0/24' → '192.168.10.'"""
    ip = subnet_or_ip.split("/")[0] if "/" in subnet_or_ip else subnet_or_ip
    parts = ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}." if len(parts) >= 3 else ""


def ip_in_network(ip_str, cidr_str):
    """Check if an IP address is within a CIDR network (handles any prefix length)."""
    try:
        return ipaddress.ip_address(ip_str) in ipaddress.ip_network(cidr_str, strict=False)
    except ValueError:
        return False


def prefix_to_filesafe(prefix):
    """'192.168.10.' → 'net-192-168-10'"""
    return "net-" + prefix.rstrip(".").replace(".", "-")


def filesafe_to_prefix(safe_name):
    """'net-192-168-10' → '192.168.10.'"""
    return safe_name.replace("net-", "", 1).replace("-", ".") + "."


def normalize_domain(d):
    """Lowercase, strip whitespace and trailing dot."""
    return d.lower().strip().rstrip(".")


def sanitize_domain_for_rule(d):
    """Remove characters that could break Suricata rule syntax.
    Only allows a-z, 0-9, dots, and hyphens."""
    import re
    return re.sub(r'[^a-z0-9.\-]', '', d.lower().strip())
