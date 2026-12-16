"""Small input validators shared by web handlers."""

import ipaddress


def is_ipv4(value):
    """True for a single dotted-quad IPv4 address (no CIDR, no hostnames)."""
    if not isinstance(value, str) or "/" in value:
        return False
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False
