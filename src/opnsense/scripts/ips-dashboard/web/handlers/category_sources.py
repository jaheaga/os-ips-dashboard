"""Category Sources management API handlers."""

import os
import re
import subprocess
import sys

from lib.category_loader import (
    CATEGORY_SOURCES_FILE, load_category_sources, _save_category_sources,
)
from lib.config import RULES_DIR

_SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_KEY_RE = re.compile(r'^[a-z0-9][a-z0-9\-]*$')
_LOG_FILE = "/var/log/ipsdashboard-regenerate.log"


def _get_api_category_sources(handler, params):
    handler.respond_json({"categories": load_category_sources()})


def _post_api_category_sources(handler, body):
    cats = body.get("categories")
    if not isinstance(cats, dict):
        handler.respond_json({"ok": False, "msg": "Missing 'categories' object"}, 400)
        return

    for key, entry in cats.items():
        if not _KEY_RE.match(key):
            handler.respond_json({"ok": False, "msg": f"Invalid category key: {key}"}, 400)
            return
        if not isinstance(entry, dict):
            handler.respond_json({"ok": False, "msg": f"Invalid entry for '{key}'"}, 400)
            return
        if not entry.get("label", "").strip():
            handler.respond_json({"ok": False, "msg": f"Empty label for '{key}'"}, 400)
            return
        if not entry.get("url", "").strip():
            handler.respond_json({"ok": False, "msg": f"Empty URL for '{key}'"}, 400)
            return

    needs_download = False
    for key in cats:
        lst_path = os.path.join(RULES_DIR, f"{key}-domains-b64.lst")
        if not os.path.exists(lst_path):
            needs_download = True
            break

    _save_category_sources(cats)

    action = "--update" if needs_download else "--regenerate"
    try:
        lf = open(_LOG_FILE, "a")
        subprocess.Popen(
            [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), action],
            stdout=lf, stderr=lf,
        )
        lf.close()
    except OSError:
        pass

    if needs_download:
        handler.respond_json({"ok": True, "msg": "Saved. Downloading new category lists...", "downloading": True})
    else:
        handler.respond_json({"ok": True, "msg": "Saved. Regenerating rules...", "downloading": False})


def _post_api_category_sources_update(handler, body):
    try:
        lf = open(_LOG_FILE, "a")
        subprocess.Popen(
            [sys.executable, os.path.join(_SCRIPTS_DIR, "cli", "categories.py"), "--update"],
            stdout=lf, stderr=lf,
        )
        lf.close()
        handler.respond_json({"ok": True, "msg": "Downloading all category lists..."})
    except OSError as e:
        handler.respond_json({"ok": False, "msg": str(e)}, 500)
