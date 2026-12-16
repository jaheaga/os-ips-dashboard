"""
Web server and routing for the IPS Dashboard dashboard.
"""

import errno
import hmac
import json
import logging
import os
import secrets
import sys
import threading
import time
import uuid

_SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _SCRIPTS_DIR)

from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

LISTEN_PORT = 5637

# Requests must come through the OPNsense API proxy
# (controllers/OPNsense/IpsDashboard/Api/ProxyController.php), which enforces the
# OPNsense login, ACL and CSRF, and adds this shared secret.
SECRET_FILE = "/var/db/ips-dashboard/proxy.secret"
SECRET_HEADER = "X-IpsDashboard-Proxy-Secret"
_proxy_secret = None

# Handlers do read-modify-write on JSON/list files; serialize all mutations.
_POST_LOCK = threading.Lock()


def _load_or_create_secret():
    os.makedirs(os.path.dirname(SECRET_FILE), mode=0o700, exist_ok=True)
    try:
        with open(SECRET_FILE) as f:
            value = f.read().strip()
        if len(value) >= 32:
            return value
    except OSError:
        pass
    value = secrets.token_urlsafe(48)
    fd = os.open(SECRET_FILE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value + "\n")
    os.rename(SECRET_FILE + ".tmp", SECRET_FILE)
    return value
_log = logging.getLogger("ipsdashboard-dashboard")

from web.handlers.dashboard import (
    _get_dashboard, _get_api_summary, _get_api_events, _get_api_rules,
    _post_suppress,
)
from web.handlers.settings import (
    _get_settings_page, _get_api_settings,
    _get_detect_interfaces, _get_ids_status, _get_setup_progress,
    _post_setup_ids, _post_disable_ids, _post_reset_ids,
    _post_settings, _post_settings_sync,
    _get_db_stats, _post_db_vacuum,
)
from web.handlers.categories import (
    _get_api_categories, _get_networks_status,
    _post_categories_toggle, _post_networks_apply,
)
from web.handlers.allowlist import (
    _get_api_allowlist, _get_api_blocklist,
    _get_vlan_policies, _get_vlan_blocklist, _get_vlan_allowlist,
    _post_vlan_policy_set, _post_vlan_blocklist_modify,
    _post_vlan_allowlist_modify, _post_list_modify,
)
from web.handlers.reports import (
    HAS_REPORTS,
    _get_reports_page, _get_report_config, _get_report_preview,
    _post_report_config, _post_report_test_smtp, _post_report_send,
)
from web.handlers.isolation import (
    _get_isolation_status,
    _post_isolation_release,
    _get_isolation_exemptions,
    _post_isolation_exemption_add,
    _post_isolation_exemption_remove,
)
from web.handlers.category_sources import (
    _get_api_category_sources,
    _post_api_category_sources,
    _post_api_category_sources_update,
)
from web.handlers.investigate import (
    _get_activity_page,
    _get_api_activity,
    _get_api_activity_device,
    _get_api_activity_export,
)


# ── Routing tables ─────────────────────────────────────────────────

ROUTES_GET = {
    "/": _get_dashboard,
    "/settings": _get_settings_page,
    "/api/settings": _get_api_settings,
    "/api/summary": _get_api_summary,
    "/api/events": _get_api_events,
    "/api/rules": _get_api_rules,
    "/api/categories": _get_api_categories,
    "/api/allowlist": _get_api_allowlist,
    "/api/blocklist": _get_api_blocklist,
    "/api/isolation/status": _get_isolation_status,
    "/api/isolation/exemptions": _get_isolation_exemptions,
    "/api/vlan-policies": _get_vlan_policies,
    "/api/vlan-blocklist": _get_vlan_blocklist,
    "/api/vlan-allowlist": _get_vlan_allowlist,
    "/api/networks/status": _get_networks_status,
    "/api/settings/detect-interfaces": _get_detect_interfaces,
    "/api/settings/ids-status": _get_ids_status,
    "/api/settings/setup-progress": _get_setup_progress,
    "/api/settings/db-stats": _get_db_stats,
    "/api/category-sources": _get_api_category_sources,
    "/activity": _get_activity_page,
    "/api/activity": _get_api_activity,
    "/api/activity/device": _get_api_activity_device,
    "/api/activity/export": _get_api_activity_export,
}
if HAS_REPORTS:
    ROUTES_GET["/reports"] = _get_reports_page
    ROUTES_GET["/api/report/config"] = _get_report_config
    ROUTES_GET["/api/report/preview"] = _get_report_preview

ROUTES_POST = {
    "/api/suppress": _post_suppress,
    "/api/categories/toggle": _post_categories_toggle,
    "/api/isolation/release": _post_isolation_release,
    "/api/isolation/exemptions/add": _post_isolation_exemption_add,
    "/api/isolation/exemptions/remove": _post_isolation_exemption_remove,
    "/api/vlan-policy/set": _post_vlan_policy_set,
    "/api/vlan-blocklist/add": _post_vlan_blocklist_modify,
    "/api/vlan-blocklist/remove": _post_vlan_blocklist_modify,
    "/api/vlan-allowlist/add": _post_vlan_allowlist_modify,
    "/api/vlan-allowlist/remove": _post_vlan_allowlist_modify,
    "/api/allowlist/add": _post_list_modify,
    "/api/allowlist/remove": _post_list_modify,
    "/api/blocklist/add": _post_list_modify,
    "/api/blocklist/remove": _post_list_modify,
    "/api/networks/apply": _post_networks_apply,
    "/api/settings/setup-ids": _post_setup_ids,
    "/api/settings/disable-ids": _post_disable_ids,
    "/api/settings/reset-ids": _post_reset_ids,
    "/api/settings": _post_settings,
    "/api/settings/sync": _post_settings_sync,
    "/api/settings/db-vacuum": _post_db_vacuum,
    "/api/category-sources": _post_api_category_sources,
    "/api/category-sources/update": _post_api_category_sources_update,
}
if HAS_REPORTS:
    ROUTES_POST["/api/report/config"] = _post_report_config
    ROUTES_POST["/api/report/test-smtp"] = _post_report_test_smtp
    ROUTES_POST["/api/report/send"] = _post_report_send


MAX_BODY_SIZE = 1_048_576


class DashboardHandler(BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, format, *args):
        pass

    def _send_hardening_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")

    def respond_json(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self._send_hardening_headers()
        self.end_headers()
        self.wfile.write(body)

    def respond_html(self, html, code=200):
        body = html.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", len(body))
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self._send_hardening_headers()
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self):
        supplied = self.headers.get(SECRET_HEADER, "")
        if _proxy_secret and supplied and hmac.compare_digest(supplied, _proxy_secret):
            return True
        self.respond_json({"ok": False, "msg": "Forbidden"}, 403)
        return False

    def do_GET(self):
        if not self._authorized():
            return
        try:
            self._handle_get()
        except Exception:
            err_id = uuid.uuid4().hex[:8]
            _log.exception("GET %s error_id=%s", self.path, err_id)
            self.respond_json({"ok": False, "msg": f"Internal error (ref: {err_id})"}, 500)

    def _handle_get(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        route_fn = ROUTES_GET.get(parsed.path)
        if route_fn:
            route_fn(self, params)
        else:
            self.send_error(404)

    def do_POST(self):
        if not self._authorized():
            return
        try:
            with _POST_LOCK:
                self._handle_post()
        except json.JSONDecodeError:
            self.respond_json({"ok": False, "msg": "Invalid JSON in request body"}, 400)
        except Exception:
            err_id = uuid.uuid4().hex[:8]
            _log.exception("POST %s error_id=%s", self.path, err_id)
            self.respond_json({"ok": False, "msg": f"Internal error (ref: {err_id})"}, 500)

    def _handle_post(self):
        route_fn = ROUTES_POST.get(self.path)
        if not route_fn:
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > MAX_BODY_SIZE:
            self.respond_json({"ok": False, "msg": "Request body too large"}, 413)
            return
        body = json.loads(self.rfile.read(length)) if length else {}
        route_fn(self, body)


def run_server():
    global _proxy_secret
    _proxy_secret = _load_or_create_secret()
    ThreadingHTTPServer.daemon_threads = True
    try:
        server = ThreadingHTTPServer(("127.0.0.1", LISTEN_PORT), DashboardHandler)
    except OSError as e:
        if e.errno != errno.EADDRINUSE:
            raise
        # Another instance owns the port. One line instead of a traceback, and
        # a pause so a supervisor restart loop can't flood the log.
        _log.error("Port %d already in use; another dashboard instance is running", LISTEN_PORT)
        print(f"Port {LISTEN_PORT} already in use; exiting", flush=True)
        time.sleep(60)
        sys.exit(1)
    print(f"Suricata Dashboard running on http://127.0.0.1:{LISTEN_PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
