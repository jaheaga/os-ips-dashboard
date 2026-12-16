#!/usr/local/bin/python3
"""
Suricata Auto-Isolation Script for OPNsense
Monitors eve.json for high-severity alerts from LAN IPs.
When triggered, adds the IP to pf's virusprot table (blocks all traffic).
Sends email notification to admin.
Writes all alert/drop events to SQLite for dashboard queries.

Usage:
  python3 auto_isolate.py          # Run as daemon (monitor mode)
  python3 auto_isolate.py --list   # List currently isolated IPs
  python3 auto_isolate.py --release <IP>  # Release an isolated IP
  python3 auto_isolate.py --backfill     # Import existing eve.json files into DB

Install: nohup python3 /usr/local/opnsense/scripts/ips-dashboard/daemons/auto_isolate.py &
"""

import json
import logging
import logging.handlers
import os
import sys
import time

EVE_LOG = "/var/log/suricata/eve.json"
LOG_FILE = "/var/log/ipsdashboard-isolate.log"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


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
from lib.category_loader import get_exclude_sids
from lib.isolation import (
    may_isolate, load_isolated, isolate_ip, release_ip,
    refresh_lan_prefixes, reconcile_table,
)
from lib.exemptions import migrate_legacy_suppress
from lib.suricata import retry_pending_reload
from lib import db
from lib.eve_parser import _find_rotated_logs

EXCLUDE_SIDS = get_exclude_sids()
_log = logging.getLogger("auto_isolate")


def _reinstall_rules():
    """Drop a removed legacy file from Suricata's installed rule set."""
    try:
        from lib.suricata import run_install_rules
        run_install_rules()
    except Exception as e:
        _log.warning("installRules.py after migration failed: %s", e)


def _restore_position(f):
    """Seek to saved position if file inode matches. Returns True if resumed."""
    current_inode = os.fstat(f.fileno()).st_ino
    saved_inode = db.get_ingest_state("file_inode")
    saved_offset = db.get_ingest_state("file_offset")
    if saved_inode and saved_offset:
        try:
            if int(saved_inode) == current_inode:
                offset = int(saved_offset)
                file_size = os.fstat(f.fileno()).st_size
                if offset <= file_size:
                    f.seek(offset)
                    _log.info("Resumed from offset %d (inode %d)", offset, current_inode)
                    return True
                else:
                    _log.info("Saved offset %d > file size %d, starting from beginning", offset, file_size)
        except (ValueError, OSError):
            pass
    return False


def _save_position(f):
    """Save current file inode and offset to ingest_state."""
    try:
        inode = os.fstat(f.fileno()).st_ino
        offset = f.tell()
        db.save_ingest_state("file_inode", inode)
        db.save_ingest_state("file_offset", offset)
    except OSError:
        pass


def monitor():
    _log.info("Auto-isolation monitor started. Watching %s", EVE_LOG)
    db.init_db()
    db.cleanup_drop_events()
    writer = db.EventWriter()
    reconcile_table()
    migrated = migrate_legacy_suppress()
    if migrated >= 0:
        _log.info("Legacy suppress.rules migrated to isolation exemptions (%d SIDs)", migrated)
        _reinstall_rules()
    last_reconcile = time.time()
    last_cleanup = time.time()
    last_reload_retry = 0

    while True:
        if not os.path.exists(EVE_LOG):
            _log.info("Waiting for %s...", EVE_LOG)
            while not os.path.exists(EVE_LOG):
                time.sleep(10)

        with open(EVE_LOG) as f:
            inode = os.fstat(f.fileno()).st_ino
            if not _restore_position(f):
                f.seek(0, 2)

            while True:
                line = f.readline()
                if not line:
                    writer.flush()
                    _save_position(f)

                    try:
                        if not os.path.exists(EVE_LOG) or os.stat(EVE_LOG).st_ino != inode:
                            _log.info("Log rotated, reopening %s", EVE_LOG)
                            refresh_lan_prefixes()
                            break
                    except OSError:
                        break

                    now = time.time()
                    if now - last_reload_retry > 10:
                        last_reload_retry = now
                        if retry_pending_reload():
                            _log.info("Queued Suricata rule reload sent")
                    if now - last_reconcile > 60:
                        refresh_lan_prefixes()
                        reconcile_table()
                        last_reconcile = now
                    if now - last_cleanup > 3600:
                        db.cleanup_old_events()
                        last_cleanup = now

                    time.sleep(1)
                    continue

                try:
                    ev = json.loads(line.strip())
                    etype = ev.get("event_type", "")

                    if etype == "alert":
                        writer.insert_event(ev)

                    if etype != "alert":
                        continue
                    alert = ev.get("alert", {})
                    severity = alert.get("severity", 99)
                    action = alert.get("action", "")
                    sid = alert.get("signature_id", 0)
                    signature = alert.get("signature", "")
                    src_ip = ev.get("src_ip", "")

                    if severity == 1 and action == "blocked" and sid not in EXCLUDE_SIDS and may_isolate(src_ip, sid):
                        isolate_ip(src_ip, signature, sid)

                except (json.JSONDecodeError, KeyError):
                    continue

                if writer.should_flush():
                    writer.flush()
                    _save_position(f)


def backfill():
    """Import existing eve.json and rotated log files into the database."""
    db.init_db()
    writer = db.EventWriter(batch_size=500)
    total = 0

    rotated = _find_rotated_logs()
    all_files = rotated + ([EVE_LOG] if os.path.exists(EVE_LOG) else [])

    if not all_files:
        print("No eve.json files found to backfill.")
        return

    for log_file in all_files:
        count = 0
        print(f"Processing {log_file}...")
        try:
            from lib.eve_parser import _open_maybe_compressed
            with _open_maybe_compressed(log_file) as f:
                for line in f:
                    try:
                        ev = json.loads(line.strip())
                        if ev.get("event_type") == "alert":
                            writer.insert_event(ev)
                            count += 1
                    except (json.JSONDecodeError, KeyError):
                        continue
        except (OSError, IOError) as e:
            print(f"  Error reading {log_file}: {e}")
            continue
        writer.flush()
        total += count
        print(f"  Imported {count} events")

    writer.close()
    print(f"Backfill complete: {total} events imported")


if __name__ == "__main__":
    _configure_logging()
    if "--list" in sys.argv:
        isolated = load_isolated()
        if not isolated:
            print("No isolated hosts")
        else:
            for ip, info in isolated.items():
                print(f"  {ip} - {info['reason']} (since {info['timestamp']})")
    elif "--release" in sys.argv:
        idx = sys.argv.index("--release")
        release_ip(sys.argv[idx + 1])
    elif "--backfill" in sys.argv:
        backfill()
    else:
        monitor()
