"""Device isolation status and release handlers."""

import json
import os

from lib.isolation import release_ip


def _get_isolation_status(handler, params):
    isolated_file = "/var/run/isolated_hosts.json"
    history_file = "/var/log/isolation_history.json"
    isolated = []
    if os.path.exists(isolated_file):
        try:
            data = json.loads(open(isolated_file).read())
            for ip, info in data.items():
                isolated.append({"ip": ip, **info})
        except (json.JSONDecodeError, IOError):
            pass
    history = []
    if os.path.exists(history_file):
        try:
            history = json.loads(open(history_file).read())
        except (json.JSONDecodeError, IOError):
            pass
    handler.respond_json({"isolated": isolated, "history": history})


def _post_isolation_release(handler, body):
    ip = body.get("ip", "").strip()
    parts = ip.split(".") if ip else []
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        handler.respond_json({"ok": False, "msg": "Invalid IP address"}, 400)
        return
    try:
        released = release_ip(ip)
        if released:
            handler.respond_json({"ok": True, "msg": f"{ip} released from isolation"})
        else:
            handler.respond_json({"ok": False, "msg": f"{ip} not in isolation list"})
    except Exception as e:
        handler.respond_json({"ok": False, "msg": str(e)})
