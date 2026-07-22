#!/bin/sh
sockstat -P tcp -p 5637 | grep -q 5637 && exit 0 || exit 1
