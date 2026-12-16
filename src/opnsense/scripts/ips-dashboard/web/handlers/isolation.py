"""Device isolation status, release, and isolation-exemption handlers."""

import json
import os

from lib.exemptions import add_exemption, load_exemptions, remove_exemption
from lib.isolation import ISOLATED_FILE, ISOLATION_HISTORY_FILE, load_isolated, release_ip
from web.validators import is_ipv4


def _read_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path) as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default


def _get_isolation_status(handler, params):
    isolated = [{"ip": ip, **info} for ip, info in _read_json(ISOLATED_FILE, {}).items()]
    history = _read_json(ISOLATION_HISTORY_FILE, [])
    handler.respond_json({"isolated": isolated, "history": history})


def _post_isolation_release(handler, body):
    """Release a host. Optional body.exempt: 'ip_sid' (this device + this SID) or
    'sid' (this SID on all devices) — prevents the same alert re-isolating it."""
    ip = str(body.get("ip", "")).strip()
    if not is_ipv4(ip):
        handler.respond_json({"ok": False, "msg": "Invalid IP address"}, 400)
        return
    exempt = body.get("exempt")
    if exempt not in (None, "", "ip_sid", "sid"):
        handler.respond_json({"ok": False, "msg": "Invalid exempt scope"}, 400)
        return
    sid = load_isolated().get(ip, {}).get("sid")
    released = release_ip(ip)
    if not released:
        handler.respond_json({"ok": False, "msg": f"{ip} not in isolation list"})
        return
    msg = f"{ip} released from isolation"
    if exempt and isinstance(sid, int) and sid > 0:
        ok, _ = add_exemption(exempt, ip=ip, sid=sid, note=f"Added on release of {ip}")
        if ok:
            scope = "this device" if exempt == "ip_sid" else "all devices"
            msg += f"; SID {sid} will no longer isolate {scope}"
    handler.respond_json({"ok": True, "msg": msg})


def _get_isolation_exemptions(handler, params):
    handler.respond_json({"ok": True, "exemptions": load_exemptions(cached=False)})


def _parse_exemption(body):
    scope = body.get("scope")
    ip = str(body.get("ip", "") or "").strip() or None
    sid = body.get("sid")
    if isinstance(sid, str) and sid.strip().isdigit():
        sid = int(sid.strip())
    if ip is not None and not is_ipv4(ip):
        return None, None, None, "Invalid IP address"
    return scope, ip, sid, None


def _post_isolation_exemption_add(handler, body):
    scope, ip, sid, err = _parse_exemption(body)
    if err:
        handler.respond_json({"ok": False, "msg": err}, 400)
        return
    ok, msg = add_exemption(scope, ip=ip, sid=sid, note=str(body.get("note", "")))
    handler.respond_json({"ok": ok, "msg": msg}, 200 if ok else 400)


def _post_isolation_exemption_remove(handler, body):
    scope, ip, sid, err = _parse_exemption(body)
    if err:
        handler.respond_json({"ok": False, "msg": err}, 400)
        return
    ok, msg = remove_exemption(scope, ip=ip, sid=sid)
    handler.respond_json({"ok": ok, "msg": msg}, 200 if ok else 404)
