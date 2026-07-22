#!/bin/sh
# Stop IPS Dashboard services
DASHBOARD_PID=/var/run/ipsdashboard-dashboard.pid
AUTOISOLATE_PID=/var/run/ipsdashboard-autoisolate.pid

for pidfile in $DASHBOARD_PID $AUTOISOLATE_PID; do
    if [ -f "$pidfile" ]; then
        kill $(cat "$pidfile") 2>/dev/null
        rm -f "$pidfile"
    fi
done
# Fallback for daemons started without pidfiles (pre-upgrade)
pkill -f "suricata-dashboard\.py" 2>/dev/null
pkill -f "daemons/dashboard\.py" 2>/dev/null
pkill -f "auto_isolate\.py" 2>/dev/null
echo "IPS Dashboard services stopped"
