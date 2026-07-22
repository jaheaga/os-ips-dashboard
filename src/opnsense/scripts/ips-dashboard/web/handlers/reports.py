"""Report page and email report handlers."""

import os
from datetime import datetime, timedelta

from lib.config import load_report_config, save_report_config

_TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")
REPORTS_HTML = open(os.path.join(_TEMPLATE_DIR, "reports.html")).read()

try:
    from lib.reports import (
        build_report_html, send_report, test_smtp, _finalize_report_data,
    )
    from lib import db
    HAS_REPORTS = True
except ImportError:
    HAS_REPORTS = False


def _get_reports_page(handler, params):
    handler.respond_html(REPORTS_HTML)


def _get_report_config(handler, params):
    cfg = load_report_config()
    smtp = cfg.get("smtp", {})
    if "password_b64" in smtp:
        smtp["password_set"] = bool(smtp.pop("password_b64"))
    handler.respond_json(cfg)


def _get_report_preview(handler, params):
    period = params.get("period", ["daily"])[0]
    config = load_report_config()
    now = datetime.now()
    if period == "1h":
        since = now - timedelta(hours=1)
        label = f"Last Hour — {now.strftime('%H:%M %b %d, %Y')}"
    elif period == "6h":
        since = now - timedelta(hours=6)
        label = f"Last 6 Hours — {now.strftime('%b %d, %Y')}"
    elif period == "24h":
        since = now - timedelta(hours=24)
        label = f"Last 24 Hours — {now.strftime('%b %d, %Y')}"
    elif period == "today":
        since = now.replace(hour=0, minute=0, second=0, microsecond=0)
        label = f"Today — {now.strftime('%A, %B %d, %Y')}"
    elif period == "weekly":
        since = now - timedelta(days=7)
        label = f"Weekly Report — {since.strftime('%b %d')} to {now.strftime('%b %d, %Y')}"
    elif period == "monthly":
        since = now - timedelta(days=30)
        label = f"Monthly Report — {since.strftime('%b %d')} to {now.strftime('%b %d, %Y')}"
    else:
        since = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)
        label = f"Daily Report — {since.strftime('%A, %B %d, %Y')}"
    since_str = since.strftime("%Y-%m-%dT%H:%M:%S")
    until_str = now.strftime("%Y-%m-%dT%H:%M:%S")
    data = db.query_report_data(since_str, until_str, config)
    _finalize_report_data(data, config)
    html = build_report_html(data, label, config)
    handler.respond_html(html)


def _post_report_config(handler, body):
    save_report_config(body)
    handler.respond_json({"ok": True, "msg": "Report settings saved"})


def _post_report_test_smtp(handler, body):
    result = test_smtp(body)
    handler.respond_json(result)


def _post_report_send(handler, body):
    period = body.get("period", "daily")
    try:
        send_report(period)
        handler.respond_json({"ok": True, "msg": f"Report ({period}) sent to all configured recipients"})
    except Exception as e:
        handler.respond_json({"ok": False, "msg": str(e)[:200]})
