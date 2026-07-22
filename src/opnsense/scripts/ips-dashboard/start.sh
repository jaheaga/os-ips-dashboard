#!/bin/sh
# Start IPS Dashboard services
SCRIPT_DIR=/usr/local/opnsense/scripts/ips-dashboard
PYTHON=/usr/local/bin/python3
LOG=/var/log/ipsdashboard.log

DASHBOARD_PID=/var/run/ipsdashboard-dashboard.pid
AUTOISOLATE_PID=/var/run/ipsdashboard-autoisolate.pid

DATA_DIR=/usr/local/etc/suricata/opnsense.rules
mkdir -p $DATA_DIR

# Copy default category-sources.json if not present
if [ ! -f $DATA_DIR/category-sources.json ]; then
    cp $SCRIPT_DIR/category-sources.json $DATA_DIR/category-sources.json 2>/dev/null
fi

# Ensure Suricata unix socket is enabled for instant dataset operations
SURICATA_YAML=/usr/local/etc/suricata/suricata.yaml
if [ -f $SURICATA_YAML ] && ! grep -q "unix-command" $SURICATA_YAML 2>/dev/null; then
    sed -i '' '/^include:/i\
unix-command:\
  enabled: yes\
  filename: /var/run/suricata-command.socket\
' $SURICATA_YAML
fi

# Stop existing daemons via pidfiles, fall back to pkill for first upgrade
for pidfile in $DASHBOARD_PID $AUTOISOLATE_PID; do
    if [ -f "$pidfile" ]; then
        kill $(cat "$pidfile") 2>/dev/null
        rm -f "$pidfile"
    fi
done
pkill -f "suricata-dashboard\.py" 2>/dev/null
pkill -f "daemons/dashboard\.py" 2>/dev/null
pkill -f "auto_isolate\.py" 2>/dev/null
sleep 1

daemon -r -R 5 -P $DASHBOARD_PID -o $LOG $PYTHON $SCRIPT_DIR/daemons/dashboard.py
daemon -r -R 5 -P $AUTOISOLATE_PID -o $LOG $PYTHON $SCRIPT_DIR/daemons/auto_isolate.py

$PYTHON $SCRIPT_DIR/add_crons.py >> $LOG 2>&1
$PYTHON $SCRIPT_DIR/vlan_manager.py --sync-config >> $LOG 2>&1

echo "IPS Dashboard services started"
