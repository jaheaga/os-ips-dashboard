"""Activity page and API handlers."""

import csv
import io
import os
from datetime import datetime, timedelta

from lib import db

_TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")
ACTIVITY_HTML = open(os.path.join(_TEMPLATE_DIR, "activity.html")).read()

_EXPORT_COLUMNS = [
    "timestamp", "event_type", "action", "sid", "signature", "category",
    "severity", "src_ip", "dest_ip", "dest_port", "domain", "proto",
]


def _parse_filters(params):
    q = params.get("q", [None])[0]
    ip = params.get("ip", [None])[0]
    category = params.get("category", [None])[0]
    sid = params.get("sid", [None])[0]
    action = params.get("action", [None])[0]
    since = params.get("since", [None])[0]
    until = params.get("until", [None])[0]
    kind = params.get("type", [None])[0]
    severity = params.get("severity", [None])[0]
    if kind not in ("category", "threat"):
        kind = None
    if severity not in ("1", "2", "3"):
        severity = None

    if not since:
        since = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%S")

    return {
        "q": q, "ip": ip, "category": category, "sid": sid,
        "action": action, "since": since, "until": until,
        "kind": kind, "severity": severity,
    }


def _get_activity_page(handler, params):
    handler.respond_html(ACTIVITY_HTML)


def _get_api_activity(handler, params):
    filters = _parse_filters(params)
    try:
        page = int(params.get("page", ["1"])[0])
        per_page = min(int(params.get("per_page", ["50"])[0]), 200)
    except (ValueError, TypeError):
        handler.respond_json({"error": "page and per_page must be integers"}, 400)
        return

    sid = filters["sid"]
    if sid:
        try:
            int(sid)
        except (ValueError, TypeError):
            handler.respond_json({"error": "sid must be an integer"}, 400)
            return

    result = db.query_investigate(
        q=filters["q"], ip=filters["ip"],
        category=filters["category"], sid=sid,
        since=filters["since"], until=filters["until"],
        action=filters["action"],
        page=page, per_page=per_page,
        kind=filters["kind"], severity=filters["severity"],
    )
    handler.respond_json(result)


def _get_api_activity_device(handler, params):
    ip = params.get("ip", [None])[0]
    if not ip:
        handler.respond_json({"error": "Missing ip parameter"}, 400)
        return
    since = params.get("since", [None])[0]
    until = params.get("until", [None])[0]
    result = db.query_device_summary(ip, since=since, until=until)
    handler.respond_json(result)


def _get_api_activity_export(handler, params):
    filters = _parse_filters(params)
    rows = db.query_export(
        q=filters["q"], ip=filters["ip"],
        category=filters["category"], sid=filters["sid"],
        since=filters["since"], until=filters["until"],
        action=filters["action"],
        kind=filters["kind"], severity=filters["severity"],
    )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(_EXPORT_COLUMNS)
    for r in rows:
        writer.writerow(r)

    body = buf.getvalue().encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "text/csv; charset=utf-8")
    handler.send_header("Content-Disposition", "attachment; filename=ipsdashboard-events.csv")
    handler.send_header("Content-Length", len(body))
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "SAMEORIGIN")
    handler.end_headers()
    handler.wfile.write(body)
