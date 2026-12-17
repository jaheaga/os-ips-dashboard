#!/bin/sh
# Follow-up work after package install/upgrade. Launched detached by
# +POST_INSTALL via daemon(8): running configd-dependent commands inside the
# pkg script either crashes pkg or gets the background job killed mid-way
# (seen on upgrades: regenerate never ran, rules missing from opnsense.rules).
SCRIPTS=/usr/local/opnsense/scripts/ips-dashboard
DB=/var/db/ips-dashboard/events.db
DATA_DIR=/usr/local/etc/ips-dashboard
RULES_DIR=/usr/local/etc/suricata/opnsense.rules

echo "=== $(date) post-install tasks start ==="

# The package's generated post-install restarts configd; wait until it
# answers a real action (configctl exits 0 even on errors, so check output).
i=0
until [ -S /var/run/configd.socket ] && configctl ids status 2>/dev/null | grep -q "suricata"; do
    i=$((i + 1)); [ $i -ge 60 ] && { echo "configd not responding after 60s, continuing anyway"; break; }
    sleep 1
done
sleep 2

run() { echo "--- $*"; "$@" 2>&1; echo "    (exit $?)"; }

run configctl template reload OPNsense/IDS
run configctl webgui restart
run configctl ipsdashboard start
if [ -f $DATA_DIR/categories.json ]; then
    run configctl ipsdashboard regenerate
    # Make sure the rules file reached opnsense.rules even if configd dropped the call
    [ -f $RULES_DIR/custom-categories.rules ] || run /usr/local/bin/python3 $SCRIPTS/cli/categories.py --regenerate
fi
if [ ! -f $DB ] || [ "$(sqlite3 $DB 'SELECT COUNT(*) FROM events' 2>/dev/null)" = "0" ]; then
    echo "Backfilling events from eve.json into SQLite..."
    /usr/local/bin/python3 $SCRIPTS/daemons/auto_isolate.py --backfill 2>&1 || true
fi
echo "=== $(date) post-install tasks complete ==="
