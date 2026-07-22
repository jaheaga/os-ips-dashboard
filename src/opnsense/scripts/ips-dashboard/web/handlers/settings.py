"""Settings page and IDS configuration handlers."""

import json
import os
import subprocess
import sys
import threading
import time
import uuid
import xml.etree.ElementTree as ET

from datetime import datetime

from lib.config import RULES_DIR, count_lines as _count_lines, load_site_config, save_site_config
from lib import db
from lib.xml_helpers import safe_write_xml as _shared_safe_write_xml
from lib.networks import sync_site_config

_SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


SETUP_PROGRESS_FILE = "/tmp/ipsdashboard-setup-progress.json"
_setup_lock = threading.Lock()

RULESETS = [
    "emerging-malware.rules", "emerging-worm.rules", "botcc.portgrouped.rules",
    "emerging-exploit_kit.rules", "emerging-phishing.rules", "botcc.rules",
    "abuse.ch.feodotracker.rules", "abuse.ch.sslblacklist.rules",
    "abuse.ch.sslipblacklist.rules", "abuse.ch.threatfox.rules",
    "abuse.ch.urlhaus.rules", "emerging-exploit.rules", "emerging-dns.rules",
    "emerging-policy.rules", "opnsense.file_transfer.rules", "opnsense.mail.rules",
    "opnsense.media_streaming.rules", "opnsense.messaging.rules",
    "opnsense.social_media.rules", "opnsense.uncategorized.rules",
    "emerging-sql.rules", "emerging-scan.rules",
]




def safe_write_xml(root, path="/conf/config.xml"):
    backup = path + ".pre-ipsdashboard-setup"
    if not os.path.exists(backup) and os.path.exists(path):
        import shutil
        shutil.copy2(path, backup)
    _shared_safe_write_xml(root, path)

def detect_interfaces():
    tree = ET.parse("/conf/config.xml")
    root = tree.getroot()
    interfaces_el = root.find("interfaces")
    if interfaces_el is None:
        return []

    result = []
    for child in interfaces_el:
        name = child.tag
        device = child.findtext("if", "")
        descr = child.findtext("descr", "")
        ip = child.findtext("ipaddr", "")
        subnet = child.findtext("subnet", "")
        enabled = child.findtext("enable", "0")

        if device in ("lo0", "pflog0", "pfsync0") or name in ("lo0",):
            continue

        is_bridge = "bridge" in device.lower()
        bridge_members = []
        if is_bridge:
            for br in root.findall(".//bridges/bridge"):
                members_text = br.findtext("members", "")
                br_if = br.findtext("bridgeif", "")
                if br_if == device and members_text:
                    bridge_members = [m.strip() for m in members_text.split(",") if m.strip()]

        is_vpn = device.startswith(("wg", "tun", "tailscale", "ovpn"))
        is_vlan = "vlan" in device.lower()
        recommended = (name == "lan" and not is_bridge) or is_vpn
        if is_bridge and name == "lan":
            recommended = True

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
            "is_bridge": is_bridge,
            "bridge_members": bridge_members,
            "is_vpn": is_vpn,
            "is_vlan": is_vlan,
        })
    return result


def get_ids_status():
    running = False
    pid = None
    try:
        out = subprocess.check_output(["pgrep", "-x", "suricata"], stderr=subprocess.DEVNULL).decode().strip()
        if out:
            running = True
            pid = out.split("\n")[0]
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

    configured = False
    mode = ""
    interfaces = ""
    homenet = ""
    promisc = False
    ips_mode = False
    divert_listeners = False
    policies = []
    rulesets = []
    try:
        tree = ET.parse("/conf/config.xml")
        root = tree.getroot()
        gen = root.find(".//OPNsense/IDS/general")
        if gen is not None:
            enabled = gen.findtext("enabled", "0")
            configured = enabled == "1"
            mode = gen.findtext("mode", "")
            interfaces = gen.findtext("interfaces", "")
            homenet = gen.findtext("homenet", "")
            promisc = gen.findtext("promisc", "0") == "1"
            ips_mode = gen.findtext("ips", "0") == "1"
            divert_listeners = gen.findtext("divert_listeners", "0") == "1"

        ids = root.find(".//OPNsense/IDS")
        if ids is not None:
            for p in ids.findall(".//policies/policy"):
                policies.append({
                    "action": p.findtext("action", ""),
                    "description": p.findtext("description", ""),
                    "enabled": p.findtext("enabled", "0") == "1",
                    "rulesets": p.findtext("rulesets", ""),
                })
            for f_el in ids.findall(".//files/file"):
                fname = f_el.findtext("filename", "")
                fenabled = f_el.findtext("enabled", "0") == "1"
                if fname:
                    rulesets.append({"filename": fname, "enabled": fenabled})
    except Exception:
        pass

    rule_count = 0
    rules_by_file = []
    if os.path.isdir(RULES_DIR):
        for f in sorted(os.listdir(RULES_DIR)):
            if f.endswith(".rules"):
                try:
                    path = os.path.join(RULES_DIR, f)
                    count = _count_lines(path)
                    rule_count += count
                    rules_by_file.append({"filename": f, "active_rules": count, "size_kb": os.path.getsize(path) // 1024})
                except Exception:
                    pass

    blocklists = []
    cat_state_file = os.path.join(RULES_DIR, "categories.json")
    if os.path.exists(cat_state_file):
        try:
            with open(cat_state_file) as f:
                cat_state = json.load(f)
            for cat_key, state in cat_state.items():
                lst_file = os.path.join(RULES_DIR, f"{cat_key}-domains-b64.lst")
                blocklists.append({
                    "category": cat_key,
                    "enabled": state.get("enabled", False),
                    "domains": state.get("domains", 0),
                    "updated": state.get("updated", ""),
                    "file_exists": os.path.exists(lst_file),
                })
        except (json.JSONDecodeError, IOError):
            pass

    ipdivert_loaded = False
    try:
        out = subprocess.check_output(["kldstat"], stderr=subprocess.DEVNULL).decode()
        ipdivert_loaded = "ipdivert" in out
    except Exception:
        pass

    has_backup = os.path.exists("/conf/config.xml.pre-ipsdashboard-setup")

    return {
        "configured": configured,
        "running": running,
        "pid": pid,
        "mode": mode,
        "interfaces": interfaces,
        "homenet": homenet,
        "promisc": promisc,
        "ips_mode": ips_mode,
        "divert_listeners": divert_listeners,
        "policies": policies,
        "rulesets": rulesets,
        "rule_count": rule_count,
        "rules_by_file": rules_by_file,
        "blocklists": blocklists,
        "ipdivert_loaded": ipdivert_loaded,
        "has_backup": has_backup,
    }


def _update_progress(step, total, message, done=False, error=None):
    data = {
        "step": step,
        "total": total,
        "message": message,
        "done": done,
        "error": error,
        "pid": os.getpid(),
        "timestamp": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
    }
    tmp = SETUP_PROGRESS_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.rename(tmp, SETUP_PROGRESS_FILE)


def write_ids_config(iface_list, mode="netmap"):
    tree = ET.parse("/conf/config.xml")
    root = tree.getroot()
    ifaces_str = ",".join(iface_list)

    opn = root.find("OPNsense")
    if opn is None:
        opn = ET.SubElement(root, "OPNsense")

    ids = opn.find("IDS")
    if ids is None:
        ids = ET.SubElement(opn, "IDS")
        ids.set("version", "1.1.2")
        ids.set("description", "Intrusion detection")

    gen = ids.find("general")
    if gen is None:
        gen = ET.SubElement(ids, "general")

    settings = {
        "enabled": "1",
        "mode": mode,
        "divert_listeners": "1",
        "promisc": "1",
        "interfaces": ifaces_str,
        "homenet": "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12",
        "defaultPacketSize": "1518",
        "AlertLogrotate": "W",
        "AlertSaveLogs": "4",
        "MPMAlgo": "hs",
        "syslog": "1",
        "syslog_eve": "0",
        "LogPayload": "0",
        "verbosity": "",
        "ips": "1",
    }
    for key, val in settings.items():
        el = gen.find(key)
        if el is None:
            el = ET.SubElement(gen, key)
        el.text = val

    if gen.find("detect") is None:
        detect = ET.SubElement(gen, "detect")
        ET.SubElement(detect, "Profile")
        ET.SubElement(detect, "toclient_groups")
        ET.SubElement(detect, "toserver_groups")

    if gen.find("eveLog") is None:
        eve_log = ET.SubElement(gen, "eveLog")
        http_el = ET.SubElement(eve_log, "http")
        ET.SubElement(http_el, "enable").text = "0"
        ET.SubElement(http_el, "extended").text = "0"
        ET.SubElement(http_el, "dumpAllHeaders")
        tls_el = ET.SubElement(eve_log, "tls")
        ET.SubElement(tls_el, "enable").text = "0"
        ET.SubElement(tls_el, "extended").text = "0"
        ET.SubElement(tls_el, "sessionResumption").text = "0"
        ET.SubElement(tls_el, "custom")

    for tag in ["rules", "userDefinedRules"]:
        if ids.find(tag) is None:
            ET.SubElement(ids, tag)

    files_el = ids.find("files")
    if files_el is None:
        files_el = ET.SubElement(ids, "files")

    existing_files = {f.findtext("filename") for f in files_el.findall("file")}
    for name in RULESETS:
        if name not in existing_files:
            f = ET.SubElement(files_el, "file")
            f.set("uuid", str(uuid.uuid4()))
            ET.SubElement(f, "filename").text = name
            ET.SubElement(f, "enabled").text = "1"

    policies = ids.find("policies")
    if policies is None:
        policies = ET.SubElement(ids, "policies")
    if not policies.findall("policy"):
        file_uuid_map = {}
        for f_el in files_el.findall("file"):
            file_uuid_map[f_el.findtext("filename", "")] = f_el.get("uuid", "")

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

        drop_uuids = [file_uuid_map[f] for f in DROP_RULESETS if f in file_uuid_map]
        alert_uuids = [file_uuid_map[f] for f in ALERT_RULESETS if f in file_uuid_map]

        if drop_uuids:
            p1 = ET.SubElement(policies, "policy")
            p1.set("uuid", str(uuid.uuid4()))
            ET.SubElement(p1, "enabled").text = "1"
            ET.SubElement(p1, "prio").text = "0"
            ET.SubElement(p1, "action").text = "alert"
            ET.SubElement(p1, "rulesets").text = ",".join(drop_uuids)
            ET.SubElement(p1, "content")
            ET.SubElement(p1, "new_action").text = "drop"
            ET.SubElement(p1, "description").text = "IPS Dashboard: High-confidence threat blocking"

        if alert_uuids:
            p2 = ET.SubElement(policies, "policy")
            p2.set("uuid", str(uuid.uuid4()))
            ET.SubElement(p2, "enabled").text = "1"
            ET.SubElement(p2, "prio").text = "1"
            ET.SubElement(p2, "action").text = "alert"
            ET.SubElement(p2, "rulesets").text = ",".join(alert_uuids)
            ET.SubElement(p2, "content")
            ET.SubElement(p2, "new_action").text = "alert"
            ET.SubElement(p2, "description").text = "IPS Dashboard: Alert only - review in dashboard"

    ids.set("persisted_at", str(time.time()))
    safe_write_xml(root)
    return ifaces_str


def _ensure_suricata_yaml():
    yaml_path = "/usr/local/etc/suricata/suricata.yaml"
    if not os.path.exists(yaml_path):
        return
    with open(yaml_path) as f:
        content = f.read()
    if "threshold-file" not in content:
        content = content.replace(
            "reference-config-file: /usr/local/etc/suricata/reference.config",
            "reference-config-file: /usr/local/etc/suricata/reference.config\nthreshold-file: /usr/local/etc/suricata/threshold.config"
        )
        with open(yaml_path, "w") as f:
            f.write(content)

    installed_path = "/usr/local/etc/suricata/installed_rules.yaml"
    if os.path.exists(installed_path):
        with open(installed_path) as f:
            installed = f.read()
        if "custom-categories.rules" not in installed:
            with open(installed_path, "a") as f:
                f.write(" - custom-categories.rules\n")

    updater_lines = ["# autogenerated by IPS Dashboard setup\n"]
    for name in RULESETS:
        updater_lines.append(f"\n[{name}]")
        updater_lines.append("enabled=1")
    with open("/usr/local/etc/suricata/rule-updater.config", "w") as fh:
        fh.write("\n".join(updater_lines) + "\n")


def _run_setup(iface_list, mode):
    if mode == "reenable":
        _run_reenable()
        return
    total = 7
    try:
        _update_progress(1, total, "Loading ipdivert kernel module...")
        subprocess.run(["kldload", "ipdivert"], capture_output=True)
        loader_path = "/boot/loader.conf.local"
        try:
            with open(loader_path) as f:
                content = f.read()
        except FileNotFoundError:
            content = ""
        if "ipdivert" not in content:
            with open(loader_path, "a") as f:
                f.write('ipdivert_load="YES"\n')

        _update_progress(2, total, "Writing IDS configuration...")
        os.makedirs(RULES_DIR, exist_ok=True)
        ifaces_str = write_ids_config(iface_list, mode)
        subprocess.run(["service", "configd", "restart"], capture_output=True)
        time.sleep(2)

        _update_progress(3, total, "Regenerating Suricata config templates...")
        result = subprocess.run(
            ["configctl", "template", "reload", "OPNsense/IDS"],
            capture_output=True, text=True, timeout=60
        )
        if result.returncode != 0:
            _update_progress(3, total, f"Template reload failed: {result.stderr[-200:]}", done=True, error="template_reload")
            return

        _ensure_suricata_yaml()

        _update_progress(4, total, "Downloading ET Open rulesets (this takes ~2 minutes)...")
        result = subprocess.run(
            ["configctl", "ids", "update"],
            capture_output=True, text=True, timeout=600
        )
        if result.returncode != 0:
            _update_progress(4, total, f"Rule download failed: {result.stderr[-200:]}", done=True, error="ids_update")
            return

        _update_progress(5, total, "Starting Suricata...")
        result = subprocess.run(["configctl", "ids", "start"], capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            _update_progress(5, total, f"Suricata start failed: {result.stderr[-200:]}", done=True, error="ids_start")
            return
        time.sleep(3)
        try:
            subprocess.check_output(["pgrep", "-x", "suricata"], stderr=subprocess.DEVNULL)
        except subprocess.CalledProcessError:
            _update_progress(5, total, "Suricata not running after start", done=True, error="suricata_not_running")
            return

        _update_progress(6, total, "Downloading Hagezi blocklists (this takes ~5 minutes)...")
        result = subprocess.run(
            [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), "--update"],
            capture_output=True, text=True, timeout=900
        )
        if result.returncode != 0:
            _update_progress(6, total, f"Blocklist download failed: {result.stderr[-200:]}", done=True, error="blocklist_update")
            return

        _update_progress(7, total, "Generating category rules...")
        result = subprocess.run(
            [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), "--regenerate"],
            capture_output=True, text=True, timeout=120
        )
        if result.returncode != 0:
            _update_progress(7, total, f"Rule generation failed: {result.stderr[-200:]}", done=True, error="regenerate")
            return

        rule_count = 0
        if os.path.isdir(RULES_DIR):
            for f in os.listdir(RULES_DIR):
                if f.endswith(".rules"):
                    rule_count += _count_lines(os.path.join(RULES_DIR, f))
        if rule_count == 0:
            _update_progress(7, total, "Setup completed but no rules loaded — check network connectivity", done=True, error="zero_rules")
            return

        _update_progress(total, total, f"Setup complete! Suricata IPS is active with {rule_count} rules.", done=True)

    except subprocess.TimeoutExpired as e:
        _update_progress(0, total, f"Setup timed out: {str(e)}", done=True, error=str(e))
    except Exception as e:
        _update_progress(0, total, f"Setup failed: {str(e)}", done=True, error=str(e))


def _run_reenable():
    total = 3
    try:
        _update_progress(1, total, "Re-enabling IDS in config.xml...")
        tree = ET.parse("/conf/config.xml")
        root = tree.getroot()
        gen = root.find(".//OPNsense/IDS/general")
        if gen is not None:
            en = gen.find("enabled")
            if en is not None:
                en.text = "1"
            safe_write_xml(root)
        subprocess.run(["service", "configd", "restart"], capture_output=True)
        time.sleep(1)

        _update_progress(2, total, "Reloading templates...")
        subprocess.run(["configctl", "template", "reload", "OPNsense/IDS"],
                        capture_output=True, text=True, timeout=60)

        _update_progress(3, total, "Starting Suricata...")
        subprocess.run(["configctl", "ids", "start"], capture_output=True, text=True, timeout=120)
        time.sleep(3)

        _update_progress(total, total, "Suricata IPS re-enabled!", done=True)
    except Exception as e:
        _update_progress(0, total, f"Re-enable failed: {str(e)}", done=True, error=str(e))


def disable_ids():
    try:
        subprocess.run(["configctl", "ids", "stop"], capture_output=True, text=True, timeout=30)
    except Exception:
        pass
    try:
        tree = ET.parse("/conf/config.xml")
        root = tree.getroot()
        gen = root.find(".//OPNsense/IDS/general")
        if gen is not None:
            en = gen.find("enabled")
            if en is not None:
                en.text = "0"
            safe_write_xml(root)
            subprocess.run(["service", "configd", "restart"], capture_output=True)
            time.sleep(1)
            subprocess.run(["configctl", "template", "reload", "OPNsense/IDS"], capture_output=True, timeout=30)
        return {"ok": True, "msg": "Suricata IPS disabled. Configuration preserved for re-enable."}
    except Exception as e:
        return {"ok": False, "msg": f"Disable failed: {e}"}


def reset_ids():
    try:
        subprocess.run(["configctl", "ids", "stop"], capture_output=True, text=True, timeout=30)
    except Exception:
        pass

    tree = ET.parse("/conf/config.xml")
    root = tree.getroot()

    ids = root.find(".//OPNsense/IDS")
    if ids is not None:
        ids_parent = root.find(".//OPNsense")
        ids_parent.remove(ids)

    fw_rules = root.find(".//OPNsense/Firewall/Filter/rules")
    if fw_rules is not None:
        for rule in list(fw_rules.findall("rule")):
            desc = rule.findtext("description", "")
            if "[IPSD]" in desc:
                fw_rules.remove(rule)

    _shared_safe_write_xml(root)

    backup = "/conf/config.xml.pre-ipsdashboard-setup"
    if os.path.exists(backup):
        os.remove(backup)

    if os.path.isdir(RULES_DIR):
        for f in os.listdir(RULES_DIR):
            fpath = os.path.join(RULES_DIR, f)
            if f.endswith("-b64.lst") or f in ("categories.json", "custom-categories.rules", "category-sources.json"):
                try:
                    os.remove(fpath)
                except OSError:
                    pass

    if os.path.exists(SETUP_PROGRESS_FILE):
        os.remove(SETUP_PROGRESS_FILE)

    subprocess.run(["service", "configd", "restart"], capture_output=True)
    time.sleep(1)
    subprocess.run(["configctl", "template", "reload", "OPNsense/IDS"], capture_output=True, timeout=30)

    return {"ok": True, "msg": "Full reset complete. IDS configuration and IPS Dashboard firewall rules removed."}

_TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")
SETTINGS_HTML = open(os.path.join(_TEMPLATE_DIR, "settings.html")).read()


def _get_settings_page(handler, params):
    handler.respond_html(SETTINGS_HTML)


def _get_api_settings(handler, params):
    handler.respond_json(load_site_config())


def _get_detect_interfaces(handler, params):
    try:
        handler.respond_json({"interfaces": detect_interfaces()})
    except Exception as e:
        handler.respond_json({"error": str(e)}, 500)


def _get_ids_status(handler, params):
    try:
        handler.respond_json(get_ids_status())
    except Exception as e:
        handler.respond_json({"error": str(e)}, 500)


def _get_setup_progress(handler, params):
    if os.path.exists(SETUP_PROGRESS_FILE):
        try:
            with open(SETUP_PROGRESS_FILE) as f:
                handler.respond_json(json.load(f))
        except (json.JSONDecodeError, IOError):
            handler.respond_json({"step": 0, "total": 7, "message": "Reading progress...", "done": False})
    else:
        handler.respond_json({"step": 0, "total": 7, "message": "Not started", "done": False})


def _is_progress_stale(prog):
    pid = prog.get("pid")
    if pid is not None:
        try:
            os.kill(pid, 0)
        except (OSError, ProcessLookupError):
            return True
    ts = prog.get("timestamp", "")
    if ts:
        try:
            started = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S")
            if (datetime.now() - started).total_seconds() > 1800:
                return True
        except ValueError:
            pass
    return False


_VALID_MODES = {"netmap", "reenable"}


def _post_setup_ids(handler, body):
    iface_list = body.get("interfaces", ["lan"])
    mode = body.get("mode", "netmap")
    if mode not in _VALID_MODES:
        handler.respond_json({"ok": False, "msg": f"Invalid mode: {mode}"}, 400)
        return
    if mode != "reenable":
        valid_ifaces = {iface["name"] for iface in detect_interfaces()}
        invalid = [i for i in iface_list if i not in valid_ifaces]
        if invalid:
            handler.respond_json({"ok": False, "msg": f"Unknown interfaces: {', '.join(invalid)}"}, 400)
            return
    if not _setup_lock.acquire(blocking=False):
        handler.respond_json({"ok": False, "msg": "Setup already in progress"}, 409)
        return
    if os.path.exists(SETUP_PROGRESS_FILE):
        try:
            with open(SETUP_PROGRESS_FILE) as f:
                prog = json.load(f)
            if not prog.get("done", True) and not _is_progress_stale(prog):
                _setup_lock.release()
                handler.respond_json({"ok": False, "msg": "Setup already in progress"}, 409)
                return
        except (json.JSONDecodeError, IOError):
            pass
    _update_progress(0, 7, "Starting setup...", done=False)
    def _setup_with_lock(ifaces, m):
        try:
            _run_setup(ifaces, m)
        finally:
            _setup_lock.release()
    t = threading.Thread(target=_setup_with_lock, args=(iface_list, mode), daemon=True)
    t.start()
    handler.respond_json({"ok": True, "msg": "Setup started"})


def _post_disable_ids(handler, body):
    if not _setup_lock.acquire(blocking=False):
        handler.respond_json({"ok": False, "msg": "Setup in progress, cannot disable"}, 409)
        return
    try:
        result = disable_ids()
        handler.respond_json(result)
    finally:
        _setup_lock.release()


def _post_reset_ids(handler, body):
    if not _setup_lock.acquire(blocking=False):
        handler.respond_json({"ok": False, "msg": "Setup in progress, cannot reset"}, 409)
        return
    try:
        result = reset_ids()
        handler.respond_json(result)
    finally:
        _setup_lock.release()


def _post_settings(handler, body):
    ALLOWED_SETTINGS = {"site_name", "quic_mode", "event_retention_days"}
    current = load_site_config()
    for key in ALLOWED_SETTINGS:
        if key in body:
            current[key] = body[key]
    save_site_config(current)
    handler.respond_json({"ok": True, "msg": "Settings saved"})


def _post_settings_sync(handler, body):
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(sync_site_config)
        try:
            cfg = future.result(timeout=10)
            handler.respond_json({"ok": True, "config": cfg, "msg": "Synced from OPNsense"})
        except concurrent.futures.TimeoutError:
            handler.respond_json({"ok": False, "msg": "Sync timed out after 10s"}, 500)
        except Exception as e:
            handler.respond_json({"ok": False, "msg": str(e)[:200]}, 500)


def _get_db_stats(handler, params):
    stats = db.query_db_stats()
    cfg = load_site_config()
    stats["retention_days"] = cfg.get("event_retention_days", 30)
    handler.respond_json(stats)


def _post_db_vacuum(handler, body):
    new_size = db.vacuum()
    handler.respond_json({
        "ok": True,
        "msg": f"VACUUM complete. DB size: {round(new_size / 1048576, 1)} MB",
    })
