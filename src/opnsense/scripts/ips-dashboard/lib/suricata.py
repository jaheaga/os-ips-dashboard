"""
IPS Dashboard — Suricata rule generation engine.
Generates custom-categories.rules, threshold.config, manages datasets,
and triggers Suricata reload via SIGUSR2.
"""

import base64
import contextlib
import fcntl
import os
import re
import signal
import subprocess
import tempfile
from datetime import datetime

from lib.net_helpers import (
    net_prefix as _net_prefix,
    prefix_to_filesafe as _prefix_to_filesafe,
    filesafe_to_prefix as _filesafe_to_prefix,
    normalize_domain as _normalize_domain,
    sanitize_domain_for_rule as _sanitize_rule_domain,
)
from lib.category_loader import build_categories
from lib.config import load_site_config, load_vlan_policies, RULES_DIR, invalidate_site_config_cache
RULES_SOURCE_DIR = "/usr/local/etc/suricata/rules"
RULES_FILE = os.path.join(RULES_SOURCE_DIR, "custom-categories.rules")
THRESHOLD_FILE = "/usr/local/etc/suricata/threshold.config"
SURICATA_SOCKET = "/var/run/suricata-command.socket"
INSTALL_RULES_SCRIPT = "/usr/local/opnsense/scripts/suricata/installRules.py"

SID_BLOCKLIST_BASE = 9100000
SID_WHITELIST_BASE = 9200000
SID_PASS_BASE = 9300000
SID_ALLOWLIST_BASE = 9400000

CATEGORIES = build_categories()

REGENERATE_LOCK = os.path.join(RULES_DIR, ".regenerate.lock")
_DOMAIN_RE = re.compile(r'^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$')


@contextlib.contextmanager
def regenerate_lock():
    """Exclusive flock around regenerate/update sequences to prevent interleaving."""
    os.makedirs(os.path.dirname(REGENERATE_LOCK), exist_ok=True)
    fd = open(REGENERATE_LOCK, "w")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        fd.close()


def _atomic_file_write(path, content):
    """Write content to path atomically via tmp+fsync+rename in the same directory."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _get_vlan_subnet(net_key):
    """Convert a network key (prefix like '192.168.10.' or legacy numeric) to subnet CIDR."""
    key = str(net_key)
    if "/" in key:
        return key
    cfg = load_site_config(cached=True)
    if "." in key:
        by_prefix = cfg.get("subnets_by_prefix", {})
        if key in by_prefix:
            return by_prefix[key]
        for tag, subnet in cfg.get("vlan_subnets_by_tag", {}).items():
            if _net_prefix(subnet) == key:
                return subnet
        return None
    by_tag = cfg.get("vlan_subnets_by_tag", {})
    return by_tag.get(key)


def _read_domains_from_b64(lst_path):
    """Read and decode domains from a b64 list file."""
    domains = []
    if os.path.exists(lst_path) and os.path.getsize(lst_path) > 0:
        with open(lst_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        domains.append(base64.b64decode(line).decode())
                    except Exception:
                        pass
    return sorted(domains)


def download_list(category):
    info = CATEGORIES[category]
    url = info["url"]
    raw_file = f"/tmp/blocklist-{category}-raw.txt"
    lst_file = os.path.join(RULES_DIR, f"{category}-domains-b64.lst")

    print(f"  Downloading {info['label']}...", end=" ", flush=True)
    ret = subprocess.run(["fetch", "-q", "-o", raw_file, url], capture_output=True)
    if ret.returncode != 0:
        print(f"FAILED: {ret.stderr.decode()[:100]}")
        return 0

    # F2: validate raw content before parsing — reject garbage (captive portal, HTML error)
    raw_lines = []
    with open(raw_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and not line.startswith("!"):
                raw_lines.append(line)

    if raw_lines:
        sample = raw_lines[:min(20, len(raw_lines))]
        plausible = 0
        for s in sample:
            token = s
            if token.startswith("0.0.0.0 "):
                token = token.split()[1].strip()
            elif token.startswith("||"):
                token = token.lstrip("|").rstrip("^").strip()
            if _DOMAIN_RE.match(token.lower()):
                plausible += 1
        if plausible < len(sample) * 0.5:
            print(f"REJECTED: <50% of sample lines are valid domains")
            try:
                os.remove(raw_file)
            except OSError:
                pass
            return 0

    raw_domains = []
    dropped = 0
    for line in raw_lines:
        if line.startswith("0.0.0.0 "):
            domain = line.split()[1].strip()
        elif line.startswith("||"):
            domain = line.lstrip("|").rstrip("^").strip()
        else:
            domain = line
        if domain and domain != "0.0.0.0":
            clean = _sanitize_rule_domain(domain)
            if clean and _DOMAIN_RE.match(clean):
                raw_domains.append(clean)
            else:
                dropped += 1
    if dropped:
        print(f"  ({dropped} non-domain lines dropped)")

    domains = sorted(set(raw_domains))

    old_count = 0
    if os.path.exists(lst_file) and os.path.getsize(lst_file) > 0:
        with open(lst_file) as f:
            old_count = sum(1 for line in f if line.strip())

    if old_count > 0 and len(domains) < old_count * 0.5:
        print(f"REJECTED: new count {len(domains)} is >50% smaller than old count {old_count}")
        try:
            os.remove(raw_file)
        except OSError:
            pass
        return 0

    content = "".join(base64.b64encode(d.encode()).decode() + "\n" for d in domains)
    _atomic_file_write(lst_file, content)

    try:
        os.remove(raw_file)
    except OSError:
        pass
    print(f"{len(domains)} domains")
    return len(domains)


def generate_threshold_config(policies):
    tlines = [
        "# AUTO GENERATED by cli/categories.py from vlan-policies.json",
        "# Do not edit manually — changes will be overwritten on next regenerate.",
        "",
    ]
    for net_key in sorted(policies.keys()):
        policy = policies[net_key]
        exempt = policy.get("categories_exempt", [])
        if not exempt:
            continue
        subnet = _get_vlan_subnet(net_key)
        if not subnet:
            print(f"WARNING: threshold config skipping net_key '{net_key}' — not in site-config")
            continue
        label = policy.get("label", net_key)
        tlines.append(f"# {label} ({subnet})")
        for cat_key in exempt:
            if cat_key in CATEGORIES:
                info = CATEGORIES[cat_key]
                tlines.append(f"suppress gen_id 1, sig_id {info['sid_tls']}, track by_src, ip {subnet}")
                tlines.append(f"suppress gen_id 1, sig_id {info['sid_http']}, track by_src, ip {subnet}")
                tlines.append(f"suppress gen_id 1, sig_id {info['sid_quic']}, track by_src, ip {subnet}")
        if policy.get("whitelist_only"):
            tlines.append(f"# whitelist SIDs also suppressed for {subnet}")
        tlines.append("")
    manual_file = os.path.join(RULES_DIR, "manual-suppressions.conf")
    if os.path.exists(manual_file):
        tlines.append("# ── Manual suppressions (from dashboard) ──")
        with open(manual_file) as mf:
            for line in mf:
                line = line.strip()
                if line and not line.startswith("#"):
                    tlines.append(line)
        tlines.append("")
    _atomic_file_write(THRESHOLD_FILE, "\n".join(tlines) + "\n")
    print(f"Generated {THRESHOLD_FILE} from vlan-policies.json")


def generate_rules(state):
    try:
        from lib.networks import sync_site_config
        sync_site_config()
    except Exception as e:
        print(f"WARNING: sync_site_config failed before rule generation: {e}")
    invalidate_site_config_cache()

    lines = [
        "# AUTO GENERATED by cli/categories.py",
        "# Do not edit manually — changes will be overwritten on next update.",
        "#",
        "# custom-categories.rules — Category-based domain blocking",
        f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "#",
        "",
    ]

    policies = load_vlan_policies()
    skipped_nets = []
    pass_sid = SID_PASS_BASE

    lines.append("# ── Per-VLAN PASS rules (exempt VLANs from specific categories) ──")
    lines.append("# Generated from vlan-policies.json categories_exempt")
    lines.append("# Pass rules prevent drops. Suppress rules (threshold.config) only hide alerts.")
    lines.append("")
    for net_key in sorted(policies.keys()):
        policy = policies[net_key]
        exempt = policy.get("categories_exempt", [])
        if not exempt:
            continue
        subnet = _get_vlan_subnet(net_key)
        if not subnet:
            skipped_nets.append(net_key)
            continue
        label = policy.get("label", net_key)
        lines.append(f"# {label} ({subnet}) — exempt from: {', '.join(exempt)}")
        for cat_key in exempt:
            if cat_key not in CATEGORIES:
                continue
            info = CATEGORIES[cat_key]
            cat_state = state.get(cat_key, {})
            if not cat_state.get("enabled", False):
                continue
            lst_file = os.path.join(RULES_DIR, f"{cat_key}-domains-b64.lst")
            memcap = info["memcap"]
            lines.append(f'pass tls {subnet} any -> any any (msg:"PASS {info["label"]} for {label}"; tls.sni; domain; dataset:isset,{cat_key}-domains,type string,load {lst_file},memcap {memcap}; sid:{pass_sid}; rev:1;)')
            pass_sid += 1
            lines.append(f'pass http {subnet} any -> any any (msg:"PASS {info["label"]} for {label}"; http.host; domain; dataset:isset,{cat_key}-domains,type string,load {lst_file},memcap {memcap}; sid:{pass_sid}; rev:1;)')
            pass_sid += 1
            lines.append(f'pass quic {subnet} any -> any any (msg:"PASS {info["label"]} QUIC for {label}"; quic.sni; domain; dataset:isset,{cat_key}-domains,type string,load {lst_file},memcap {memcap}; sid:{pass_sid}; rev:1;)')
            pass_sid += 1
        lines.append("")

    allow_sid = SID_ALLOWLIST_BASE
    for f_name in sorted(os.listdir(RULES_DIR)):
        if f_name.startswith("net-") and f_name.endswith("-allowed-b64.lst"):
            safe_name = f_name.replace("-allowed-b64.lst", "")
            net_key = _filesafe_to_prefix(safe_name)
            policy = policies.get(net_key, {})
            if policy.get("whitelist_only"):
                continue
            lst_path = os.path.join(RULES_DIR, f_name)
            domains = _read_domains_from_b64(lst_path)
            if not domains:
                continue
            subnet = _get_vlan_subnet(net_key)
            if not subnet:
                skipped_nets.append(net_key)
                continue
            label = policy.get("label", net_key)
            lines.append(f"# {label} ({subnet}) — per-network allowlist ({len(domains)} domains)")
            for domain in domains:
                safe_d = _sanitize_rule_domain(domain)
                if not safe_d:
                    continue
                lines.append(f'pass tls {subnet} any -> any any (msg:"PASS allowlist: {safe_d}"; tls.sni; content:"{safe_d}"; endswith; nocase; sid:{allow_sid}; rev:1;)')
                allow_sid += 1
                lines.append(f'pass http {subnet} any -> any any (msg:"PASS allowlist: {safe_d}"; http.host; content:"{safe_d}"; endswith; nocase; sid:{allow_sid}; rev:1;)')
                allow_sid += 1
                lines.append(f'pass quic {subnet} any -> any any (msg:"PASS allowlist: {safe_d}"; quic.sni; content:"{safe_d}"; endswith; nocase; sid:{allow_sid}; rev:1;)')
                allow_sid += 1
            lines.append("")

    global_allow_lst = os.path.join(RULES_DIR, "allowlist-b64.lst")
    domains = _read_domains_from_b64(global_allow_lst)
    if domains:
        lines.append(f"# Global allowlist — applies to all networks ({len(domains)} domains)")
        for domain in domains:
            safe_d = _sanitize_rule_domain(domain)
            if not safe_d:
                continue
            lines.append(f'pass tls any any -> any any (msg:"PASS global: {safe_d}"; tls.sni; content:"{safe_d}"; endswith; nocase; sid:{allow_sid}; rev:1;)')
            allow_sid += 1
            lines.append(f'pass http any any -> any any (msg:"PASS global: {safe_d}"; http.host; content:"{safe_d}"; endswith; nocase; sid:{allow_sid}; rev:1;)')
            allow_sid += 1
            lines.append(f'pass quic any any -> any any (msg:"PASS global: {safe_d}"; quic.sni; content:"{safe_d}"; endswith; nocase; sid:{allow_sid}; rev:1;)')
            allow_sid += 1
        lines.append("")

    generate_threshold_config(policies)

    for cat, info in CATEGORIES.items():
        cat_state = state.get(cat, {})
        enabled = cat_state.get("enabled", False)
        domains = cat_state.get("domains", 0)
        lst_file = os.path.join(RULES_DIR, f"{cat}-domains-b64.lst")
        memcap = info["memcap"]

        if enabled and not os.path.exists(lst_file):
            print(f"WARNING: {cat} enabled but {lst_file} missing — commenting out rule")
            enabled = False

        prefix = "" if enabled else "#"
        lines.append(f"# Category: {info['label']} ({domains} domains) — {'ENABLED' if enabled else 'DISABLED'}")
        lines.append(f'{prefix}drop tls any any -> any any (msg:"{info["label"]} - TLS SNI Block"; tls.sni; domain; dataset:isset,{cat}-domains,type string,load {lst_file},memcap {memcap}; sid:{info["sid_tls"]}; rev:1;)')
        lines.append(f'{prefix}drop http any any -> any any (msg:"{info["label"]} - HTTP Host Block"; http.host; domain; dataset:isset,{cat}-domains,type string,load {lst_file},memcap {memcap}; sid:{info["sid_http"]}; rev:1;)')
        lines.append(f'{prefix}drop quic any any -> any any (msg:"{info["label"]} - QUIC SNI Block"; quic.sni; domain; dataset:isset,{cat}-domains,type string,load {lst_file},memcap {memcap}; sid:{info["sid_quic"]}; rev:1;)')
        lines.append("")

    lines.append("")
    lines.append("# ── Per-VLAN Whitelist Rules (isnotset = block everything NOT in the list) ──")
    lines.append("")

    wl_sid = SID_WHITELIST_BASE
    for net_key in sorted(policies.keys()):
        policy = policies[net_key]
        if not policy.get("whitelist_only"):
            continue
        subnet = _get_vlan_subnet(net_key)
        if not subnet:
            skipped_nets.append(net_key)
            continue
        safe_name = _prefix_to_filesafe(net_key)
        lst_file = os.path.join(RULES_DIR, f"{safe_name}-allowed-b64.lst")
        if not os.path.exists(lst_file):
            with open(lst_file, "w") as fh:
                fh.write("")
        dataset_name = f"{safe_name}-allowed"
        label = policy.get("label", net_key)
        lines.append(f"# {label} — whitelist-only mode")
        lines.append(f'drop tls {subnet} any -> any any (msg:"{label} non-whitelisted domain blocked"; tls.sni; domain; dataset:isnotset,{dataset_name},type string,load {lst_file},memcap 5mb; sid:{wl_sid}; rev:1;)')
        wl_sid += 1
        lines.append(f'drop http {subnet} any -> any any (msg:"{label} non-whitelisted HTTP blocked"; http.host; domain; dataset:isnotset,{dataset_name},type string,load {lst_file},memcap 5mb; sid:{wl_sid}; rev:1;)')
        wl_sid += 1
        lines.append(f'drop quic {subnet} any -> any any (msg:"{label} non-whitelisted QUIC blocked"; quic.sni; domain; dataset:isnotset,{dataset_name},type string,load {lst_file},memcap 5mb; sid:{wl_sid}; rev:1;)')
        wl_sid += 1
        lines.append("")

    bl_sid = SID_BLOCKLIST_BASE
    lines.append("# ── Per-Network Custom Blocklists (individual content rules per domain) ──")
    lines.append("")
    for f_name in sorted(os.listdir(RULES_DIR)):
        if f_name.startswith("net-") and f_name.endswith("-blocked-b64.lst"):
            safe_name = f_name.replace("-blocked-b64.lst", "")
            net_key = _filesafe_to_prefix(safe_name)
            lst_path = os.path.join(RULES_DIR, f_name)
            domains = _read_domains_from_b64(lst_path)
            if not domains:
                continue
            subnet = _get_vlan_subnet(net_key)
            if not subnet:
                skipped_nets.append(net_key)
                continue
            label = net_key
            lines.append(f"# {label} — custom blocklist ({len(domains)} domains)")
            for domain in domains:
                safe_d = _sanitize_rule_domain(domain)
                if not safe_d:
                    continue
                lines.append(f'drop tls {subnet} any -> any any (msg:"BLOCK custom: {safe_d}"; tls.sni; content:"{safe_d}"; endswith; nocase; sid:{bl_sid}; rev:1;)')
                bl_sid += 1
                lines.append(f'drop http {subnet} any -> any any (msg:"BLOCK custom: {safe_d}"; http.host; content:"{safe_d}"; endswith; nocase; sid:{bl_sid}; rev:1;)')
                bl_sid += 1
                lines.append(f'drop quic {subnet} any -> any any (msg:"BLOCK custom: {safe_d}"; quic.sni; content:"{safe_d}"; endswith; nocase; sid:{bl_sid}; rev:1;)')
                bl_sid += 1
            lines.append("")

    ranges = [
        ("blocklist", SID_BLOCKLIST_BASE, bl_sid),
        ("whitelist", SID_WHITELIST_BASE, wl_sid),
        ("pass", SID_PASS_BASE, pass_sid),
        ("allowlist", SID_ALLOWLIST_BASE, allow_sid),
    ]
    for i, (name_a, _, end_a) in enumerate(ranges):
        for name_b, start_b, _ in ranges[i + 1:]:
            assert end_a <= start_b, f"SID range overlap: {name_a} end {end_a} >= {name_b} start {start_b}"

    _atomic_file_write(RULES_FILE, "\n".join(lines))
    active = sum(1 for c in state if state[c].get('enabled'))
    if skipped_nets:
        unique_skipped = sorted(set(skipped_nets))
        print(f"WARNING: policies skipped for {len(unique_skipped)} networks missing from site-config: {', '.join(unique_skipped)}")
    print(f"Generated {RULES_FILE} with {active} active categories")
    # Copy staging -> opnsense.rules/ (what Suricata actually loads). Without
    # this, a reload after enable/disable picked up the old rules file.
    run_install_rules()


def run_install_rules():
    """Run OPNsense's installRules.py to register our rules file.

    This copies custom-categories.rules from the staging dir into
    opnsense.rules/ and adds it to installed_rules.yaml automatically.
    """
    result = subprocess.run(
        ["/usr/local/bin/python3", INSTALL_RULES_SCRIPT],
        capture_output=True, text=True, timeout=60
    )
    if result.returncode != 0:
        print(f"Warning: installRules.py failed: {result.stderr[:200]}")
    else:
        print("installRules.py completed — rules registered")


def rebuild_allowlist(net_key):
    safe = _prefix_to_filesafe(net_key)
    txt_file = os.path.join(RULES_DIR, f"{safe}-allowed.txt")
    lst_file = os.path.join(RULES_DIR, f"{safe}-allowed-b64.lst")
    if not os.path.exists(txt_file):
        print(f"No allowlist source file: {txt_file}")
        return 0
    domains = set()
    with open(txt_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                domains.add(_normalize_domain(line))
    encoded = sorted(base64.b64encode(d.encode()).decode() for d in domains if d)
    _atomic_file_write(lst_file, "\n".join(encoded) + "\n")
    print(f"Rebuilt {lst_file}: {len(encoded)} entries from {len(domains)} domains")
    return len(encoded)


def rebuild_blocklist(net_key):
    safe = _prefix_to_filesafe(net_key)
    txt_file = os.path.join(RULES_DIR, f"{safe}-blocked.txt")
    lst_file = os.path.join(RULES_DIR, f"{safe}-blocked-b64.lst")
    if not os.path.exists(txt_file):
        if os.path.exists(lst_file):
            os.remove(lst_file)
        return 0
    domains = set()
    with open(txt_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                domains.add(_normalize_domain(line))
    domains.discard("")
    if not domains:
        return 0
    encoded = sorted(base64.b64encode(d.encode()).decode() for d in domains)
    _atomic_file_write(lst_file, "\n".join(encoded) + "\n")
    print(f"Rebuilt {lst_file}: {len(encoded)} entries from {len(domains)} domains")
    return len(encoded)


def rebuild_global_allowlist():
    txt_file = os.path.join(RULES_DIR, "allowlist.txt")
    lst_file = os.path.join(RULES_DIR, "allowlist-b64.lst")
    if not os.path.exists(txt_file):
        return 0
    domains = set()
    with open(txt_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                domains.add(_normalize_domain(line))
    domains.discard("")
    if not domains:
        return 0
    encoded = sorted(base64.b64encode(d.encode()).decode() for d in domains)
    _atomic_file_write(lst_file, "\n".join(encoded) + "\n")
    print(f"Rebuilt {lst_file}: {len(encoded)} entries from {len(domains)} domains")
    return len(encoded)


def rebuild_all_allowlists():
    count = 0
    n = rebuild_global_allowlist()
    if n > 0:
        count += 1
    for f in os.listdir(RULES_DIR):
        if f.startswith("net-") and f.endswith("-allowed.txt"):
            safe_name = f.replace("-allowed.txt", "")
            net_key = _filesafe_to_prefix(safe_name)
            n = rebuild_allowlist(net_key)
            if n > 0:
                count += 1
        elif f.startswith("net-") and f.endswith("-blocked.txt"):
            safe_name = f.replace("-blocked.txt", "")
            net_key = _filesafe_to_prefix(safe_name)
            n = rebuild_blocklist(net_key)
            if n > 0:
                count += 1
    return count


def _socket_command(cmd):
    """Send a command to Suricata via suricatasc and return the parsed response."""
    import json as _json
    result = subprocess.run(
        ["suricatasc", "-c", cmd, SURICATA_SOCKET],
        capture_output=True, text=True, timeout=10
    )
    if result.returncode != 0:
        raise RuntimeError(f"suricatasc failed: {result.stderr[:200]}")
    return _json.loads(result.stdout.strip())


RELOAD_PENDING = os.path.join(RULES_DIR, ".reload-pending")


def _socket_reload():
    """Ask Suricata for a non-blocking rule reload. True if accepted.

    Suricata answers NOK while a previous reload is still running; the
    request is then simply lost, so callers must retry."""
    resp = _socket_command("ruleset-reload-nonblocking")
    return resp.get("return") == "OK"


def reload_suricata():
    if os.path.exists(SURICATA_SOCKET):
        try:
            if _socket_reload():
                print("Suricata rule reload triggered via socket (OK)")
                _clear_reload_pending()
            else:
                # A reload is already running. Leave a marker: the auto_isolate
                # daemon retries until Suricata accepts (retry_pending_reload).
                with open(RELOAD_PENDING, "w") as f:
                    f.write(datetime.now().isoformat())
                print("Suricata is busy reloading; reload queued and will be retried automatically")
            return
        except Exception as e:
            print(f"Warning: socket reload failed ({e}), falling back to SIGUSR2")
    try:
        out = subprocess.check_output(["pgrep", "-x", "suricata"]).decode().strip().split("\n")
        pid = int(out[0])
        os.kill(pid, signal.SIGUSR2)
        _clear_reload_pending()
        print("Suricata rule reload triggered via SIGUSR2 (takes 60-120s for large datasets)")
    except Exception as e:
        print(f"Warning: could not reload Suricata: {e}")


def _clear_reload_pending():
    try:
        os.remove(RELOAD_PENDING)
    except OSError:
        pass


def retry_pending_reload():
    """Called periodically by the auto_isolate daemon. Returns True if a queued reload was sent."""
    if not os.path.exists(RELOAD_PENDING) or not os.path.exists(SURICATA_SOCKET):
        return False
    try:
        if _socket_reload():
            _clear_reload_pending()
            return True
    except Exception:
        pass
    return False
