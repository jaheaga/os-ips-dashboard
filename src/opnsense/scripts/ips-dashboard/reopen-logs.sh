#!/bin/sh
# Called by newsyslog after rotating /var/log/ipsdashboard.log: tell the daemon(8)
# supervisors (started with -H) to reopen their output file.
for pidfile in /var/run/ipsdashboard-dashboard.pid /var/run/ipsdashboard-autoisolate.pid; do
    [ -f "$pidfile" ] && kill -HUP "$(cat "$pidfile")" 2>/dev/null
done
exit 0
