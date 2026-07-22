#!/bin/sh
pgrep -f auto_isolate > /dev/null && exit 0 || exit 1
