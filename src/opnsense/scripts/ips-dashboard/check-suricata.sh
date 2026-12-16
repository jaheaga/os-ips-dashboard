#!/bin/sh
# Health check: restart Suricata if it crashed after a nightly rule reload.
# Only acts if IPS Dashboard is configured (conf.d/ipsdashboard.yaml exists).

IPSDASHBOARD_YAML=/usr/local/etc/suricata/conf.d/ipsdashboard.yaml
LOG=/var/log/ipsdashboard.log

[ -f $IPSDASHBOARD_YAML ] || exit 0
pgrep -x suricata > /dev/null 2>&1 && exit 0

echo "$(date) Suricata not running — health check restarting" >> $LOG

# Fix YAML header if stripped
if ! head -1 $IPSDASHBOARD_YAML | grep -q "^%YAML"; then
    TMPF=$(mktemp)
    printf '%%YAML 1.1\n---\n' > $TMPF
    cat $IPSDASHBOARD_YAML >> $TMPF
    mv $TMPF $IPSDASHBOARD_YAML
    chmod 700 $IPSDASHBOARD_YAML
    echo "$(date) Fixed missing YAML header in ipsdashboard.yaml" >> $LOG
fi

configctl ids start >> $LOG 2>&1
