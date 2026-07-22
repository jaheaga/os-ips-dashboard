#!/usr/local/bin/python3
"""
Suricata IPS Dashboard — entry point.

Starts the web server on port 5637, or sends email reports via CLI flags.
"""

import logging
import logging.handlers
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

LOG_FILE = "/var/log/ipsdashboard-dashboard.log"


def _configure_logging():
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    try:
        handler = logging.handlers.RotatingFileHandler(
            LOG_FILE, maxBytes=2_000_000, backupCount=3
        )
    except OSError:
        handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(name)s %(levelname)s %(message)s", datefmt="%Y-%m-%dT%H:%M:%S"
    ))
    root.addHandler(handler)

from web.server import run_server, HAS_REPORTS

if HAS_REPORTS:
    from lib.reports import send_report


if __name__ == "__main__":
    _configure_logging()
    if "--report" in sys.argv:
        if not HAS_REPORTS:
            logging.error("--report requested but reports module not available (missing dependencies?)")
            sys.exit(1)
        idx = sys.argv.index("--report")
        period = sys.argv[idx + 1] if idx + 1 < len(sys.argv) else "daily"
        send_report(period)
    else:
        run_server()
