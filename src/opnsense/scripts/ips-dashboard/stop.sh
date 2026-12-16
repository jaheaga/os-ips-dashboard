#!/bin/sh
# Stop IPS Dashboard services.
# Daemons run under daemon(8) supervisors (-r restarts the child). Kill the
# supervisor first, otherwise it respawns the child. Supervisors whose pidfile
# was lost are found as the parent of our python processes; leaving one alive
# made two supervisors fight over port 5637 and flood the log with
# "Address already in use" tracebacks every 5 seconds.
DASHBOARD_PID=/var/run/ipsdashboard-dashboard.pid
AUTOISOLATE_PID=/var/run/ipsdashboard-autoisolate.pid
PATTERNS='daemons/dashboard\.py|daemons/auto_isolate\.py|suricata-dashboard\.py|auto_isolate\.py'

for pidfile in $DASHBOARD_PID $AUTOISOLATE_PID; do
    if [ -f "$pidfile" ]; then
        kill $(cat "$pidfile") 2>/dev/null
        rm -f "$pidfile"
    fi
done

for pid in $(pgrep -f "$PATTERNS"); do
    ppid=$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')
    if [ -n "$ppid" ] && [ "$ppid" != "1" ] && ps -o command= -p "$ppid" 2>/dev/null | grep -q '^daemon:'; then
        kill "$ppid" 2>/dev/null
    fi
done
pkill -f "$PATTERNS" 2>/dev/null

# Wait (max 10s) for the port and processes to go away
i=0
while [ $i -lt 20 ] && pgrep -qf "$PATTERNS"; do
    sleep 0.5; i=$((i + 1))
done
pkill -9 -f "$PATTERNS" 2>/dev/null
echo "IPS Dashboard services stopped"
