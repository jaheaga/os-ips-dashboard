#!/bin/sh
# Start IPS Dashboard services
SCRIPT_DIR=/usr/local/opnsense/scripts/ips-dashboard
PYTHON=/usr/local/bin/python3
# daemon -o captures stdout into $LOG; unbuffered so lines land immediately
export PYTHONUNBUFFERED=1
LOG=/var/log/ipsdashboard.log

DASHBOARD_PID=/var/run/ipsdashboard-dashboard.pid
AUTOISOLATE_PID=/var/run/ipsdashboard-autoisolate.pid

DATA_DIR=/usr/local/etc/ips-dashboard
mkdir -p $DATA_DIR
# Move pre-1.3 data out of opnsense.rules/ (OPNsense 26.7.9+ purges it there)
$PYTHON $SCRIPT_DIR/lib/datadir.py

# Copy default category-sources.json if not present
if [ ! -f $DATA_DIR/category-sources.json ]; then
    cp $SCRIPT_DIR/category-sources.json $DATA_DIR/category-sources.json 2>/dev/null
fi

# Ensure conf.d/ipsdashboard.yaml has valid YAML header (nightly template reload can strip it)
IPSDASHBOARD_YAML=/usr/local/etc/suricata/conf.d/ipsdashboard.yaml
if [ -f $IPSDASHBOARD_YAML ] && ! head -1 $IPSDASHBOARD_YAML | grep -q "^%YAML"; then
    TMPF=$(mktemp)
    printf '%%YAML 1.1\n---\n' > $TMPF
    cat $IPSDASHBOARD_YAML >> $TMPF
    mv $TMPF $IPSDASHBOARD_YAML
    chmod 700 $IPSDASHBOARD_YAML
fi

# Stop any running instance (including orphaned supervisors)
/bin/sh $SCRIPT_DIR/stop.sh >/dev/null

# -H: reopen the output file on SIGHUP (sent by newsyslog via reopen-logs.sh)
daemon -r -R 5 -H -P $DASHBOARD_PID -o $LOG $PYTHON $SCRIPT_DIR/daemons/dashboard.py
daemon -r -R 5 -H -P $AUTOISOLATE_PID -o $LOG $PYTHON $SCRIPT_DIR/daemons/auto_isolate.py

$PYTHON $SCRIPT_DIR/add_crons.py >> $LOG 2>&1
$PYTHON $SCRIPT_DIR/vlan_manager.py --sync-config >> $LOG 2>&1

echo "IPS Dashboard services started"
