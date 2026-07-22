"""
IPS Dashboard — EVE JSON log parser.
Batch parser and summarizer for Suricata eve.json events.
"""

import bz2
import glob
import gzip
import json
import os
from collections import Counter, defaultdict, deque
from datetime import datetime

EVE_LOG = "/var/log/suricata/eve.json"
EVE_LOG_PREV = "/var/log/suricata/eve.json.0"


def _open_maybe_compressed(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt")
    if path.endswith(".bz2"):
        return bz2.open(path, "rt")
    return open(path)


def _find_rotated_logs():
    """Find rotated eve.json files (eve.json.0, eve.json.1.gz, etc.) sorted oldest-first."""
    pattern = os.path.join(os.path.dirname(EVE_LOG), "eve.json.*")
    files = glob.glob(pattern)
    files.sort(key=lambda f: os.path.getmtime(f))
    return files


def parse_eve(since=None, max_events=50000):
    buf = deque(maxlen=max_events)
    log_files = []
    if since:
        for rotated in _find_rotated_logs():
            log_files.append(rotated)
    if os.path.exists(EVE_LOG):
        log_files.append(EVE_LOG)
    total_matched = 0
    for log_file in log_files:
        try:
            f = _open_maybe_compressed(log_file)
        except (OSError, IOError):
            continue
        with f:
            for line in f:
                try:
                    ev = json.loads(line.strip())
                    if since:
                        ts = ev.get("timestamp", "")[:19]
                        try:
                            evt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S")
                            if evt < since:
                                continue
                        except ValueError:
                            continue
                    etype = ev.get("event_type", "")
                    if etype in ("alert", "drop"):
                        alert = ev.get("alert", {})
                        tls = ev.get("tls", {})
                        http = ev.get("http", {})
                        quic = ev.get("quic", {})
                        domain = tls.get("sni", "") or http.get("hostname", "") or quic.get("sni", "")
                        buf.append({
                            "timestamp": ev.get("timestamp", "")[:19],
                            "event_type": etype,
                            "action": alert.get("action", etype),
                            "sid": alert.get("signature_id", 0),
                            "signature": alert.get("signature", ev.get("drop", {}).get("reason", "flow drop")),
                            "category": alert.get("category", ""),
                            "severity": alert.get("severity", 0),
                            "src_ip": ev.get("src_ip", ""),
                            "dest_ip": ev.get("dest_ip", ""),
                            "dest_port": ev.get("dest_port", 0),
                            "domain": domain,
                            "proto": ev.get("proto", ""),
                        })
                        total_matched += 1
                except (json.JSONDecodeError, KeyError):
                    continue
    events = list(buf)
    truncated = total_matched > max_events
    return events, truncated


def summarize(events, filter_ip=None, period="today", truncated=False):
    if filter_ip:
        events = [e for e in events if e["src_ip"] == filter_ip or e["dest_ip"] == filter_ip]
    alerts = [e for e in events if e["event_type"] == "alert"]
    drops = [e for e in events if e["action"] == "blocked" or e["event_type"] == "drop"]
    domains = Counter(e["domain"] for e in events if e["domain"])
    sids = Counter((e["sid"], e["signature"]) for e in alerts if e["sid"])
    src_ips = Counter(e["src_ip"] for e in events)
    dest_ips = Counter(e["dest_ip"] for e in events)

    sig_last_seen = {}
    domain_last_seen = {}
    for e in events:
        if e["sid"]:
            sig_last_seen[e["sid"]] = e["timestamp"]
        if e["domain"]:
            domain_last_seen[e["domain"]] = e["timestamp"]

    timeline = defaultdict(int)
    for e in events:
        ts = e["timestamp"]
        if period == "1h":
            key = ts[14:16] if len(ts) > 15 else "00"
        elif period in ("6h", "24h", "today"):
            key = ts[11:13] if len(ts) > 12 else "00"
        elif period == "7d":
            key = ts[0:10] if len(ts) > 9 else "unknown"
        elif period == "30d":
            key = ts[0:10] if len(ts) > 9 else "unknown"
        else:
            key = ts[11:13] if len(ts) > 12 else "00"
        timeline[key] += 1

    return {
        "total_alerts": len(alerts),
        "total_drops": len(drops),
        "total_events": len(events),
        "unique_sids": len(sids),
        "unique_domains": len(domains),
        "top_domains": [
            {"domain": d, "count": c, "last_seen": domain_last_seen.get(d, "")}
            for d, c in domains.most_common(20)
        ],
        "top_sids": [
            {"sid": s, "signature": sig, "count": c, "last_seen": sig_last_seen.get(s, "")}
            for (s, sig), c in sids.most_common(20)
        ],
        "top_src_ips": [
            {"ip": ip, "count": c} for ip, c in src_ips.most_common(15)
        ],
        "top_dest_ips": [
            {"ip": ip, "count": c} for ip, c in dest_ips.most_common(15)
        ],
        "timeline": dict(sorted(timeline.items())),
        "timeline_type": "minutes" if period == "1h" else ("hours" if period in ("6h", "24h", "today") else "days"),
        "filter_ip": filter_ip,
        "truncated": truncated,
    }
