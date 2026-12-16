"""
IPS Dashboard — SQLite event database.
Schema, ingestion writer, dashboard queries, and retention cleanup.
WAL mode for concurrent read/write between auto_isolate (writer)
and dashboard (reader).
"""

import logging
import os
import sqlite3
import time
from datetime import datetime, timedelta

from lib.config import load_site_config

DB_PATH = "/var/db/ips-dashboard/events.db"

_log = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY,
    timestamp TEXT    NOT NULL,
    event_type TEXT   NOT NULL,
    action    TEXT    NOT NULL,
    sid       INTEGER NOT NULL DEFAULT 0,
    signature TEXT    NOT NULL DEFAULT '',
    category  TEXT    NOT NULL DEFAULT '',
    severity  INTEGER NOT NULL DEFAULT 0,
    src_ip    TEXT    NOT NULL DEFAULT '',
    dest_ip   TEXT    NOT NULL DEFAULT '',
    dest_port INTEGER NOT NULL DEFAULT 0,
    domain    TEXT    NOT NULL DEFAULT '',
    proto     TEXT    NOT NULL DEFAULT '',
    flow_id   INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_dst ON events(dest_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_domain ON events(domain) WHERE domain != '';
CREATE INDEX IF NOT EXISTS idx_events_sid ON events(sid) WHERE sid != 0;
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action, timestamp);

CREATE TABLE IF NOT EXISTS ingest_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""



# Events from our own category/domain rules (blocklists, per-network lists,
# app-detect). Everything else is a threat signature (ET Open, abuse.ch, ...).
CATEGORY_SID_SQL = "(sid BETWEEN 8800000 AND 9999999 OR sid BETWEEN 51000000 AND 51099999)"


def _kind_severity_clauses(kind, severity, clauses, params):
    if kind == "category":
        clauses.append(CATEGORY_SID_SQL)
    elif kind == "threat":
        clauses.append("NOT " + CATEGORY_SID_SQL)
    if severity:
        clauses.append("severity BETWEEN 1 AND ?")
        params.append(int(severity))

def _connect(readonly=False):
    if readonly:
        uri = f"file:{DB_PATH}?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
    else:
        conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA cache_size=-4000")
    return conn


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(_SCHEMA)
    conn.close()
    _log.info("Database initialized at %s", DB_PATH)


def is_available():
    if not os.path.exists(DB_PATH):
        return False
    try:
        conn = _connect(readonly=True)
        row = conn.execute(
            "SELECT value FROM ingest_state WHERE key = 'file_offset'"
        ).fetchone()
        conn.close()
        return row is not None
    except Exception:
        return False


class EventWriter:
    def __init__(self, batch_size=100):
        self._batch = []
        self._batch_size = batch_size
        self._conn = None
        self._last_flush = time.monotonic()

    def _ensure_conn(self):
        if self._conn is None:
            self._conn = _connect()

    def insert_event(self, ev):
        alert = ev.get("alert", {})
        tls = ev.get("tls", {})
        http = ev.get("http", {})
        quic = ev.get("quic", {})
        domain = tls.get("sni", "") or http.get("hostname", "") or quic.get("sni", "")

        self._batch.append((
            ev.get("timestamp", "")[:19],
            "alert",
            alert.get("action", "allowed"),
            alert.get("signature_id", 0),
            alert.get("signature", ""),
            alert.get("category", ""),
            alert.get("severity", 0),
            ev.get("src_ip", ""),
            ev.get("dest_ip", ""),
            ev.get("dest_port", 0),
            domain,
            ev.get("proto", ""),
            ev.get("flow_id", 0),
        ))
        if len(self._batch) >= self._batch_size:
            self.flush()

    def flush(self):
        if not self._batch:
            self._last_flush = time.monotonic()
            return
        self._ensure_conn()
        try:
            self._conn.executemany(
                "INSERT INTO events (timestamp, event_type, action, sid, signature, "
                "category, severity, src_ip, dest_ip, dest_port, domain, proto, flow_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                self._batch,
            )
            self._conn.commit()
        except sqlite3.Error:
            _log.exception("Failed to flush %d events to DB", len(self._batch))
            self._conn = None
        self._batch.clear()
        self._last_flush = time.monotonic()

    def should_flush(self):
        return self._batch and time.monotonic() - self._last_flush >= 2.0

    def close(self):
        self.flush()
        if self._conn:
            self._conn.close()
            self._conn = None


def save_ingest_state(key, value):
    conn = _connect()
    conn.execute(
        "INSERT OR REPLACE INTO ingest_state (key, value) VALUES (?, ?)",
        (key, str(value)),
    )
    conn.commit()
    conn.close()


def get_ingest_state(key, default=None):
    try:
        conn = _connect(readonly=True)
        row = conn.execute(
            "SELECT value FROM ingest_state WHERE key = ?", (key,)
        ).fetchone()
        conn.close()
        return row[0] if row else default
    except Exception:
        return default


def query_summary(since, until=None, filter_ip=None, period="today"):
    conn = _connect(readonly=True)

    params = []
    if until:
        time_clause = "timestamp >= ? AND timestamp < ?"
        params = [since, until]
    else:
        time_clause = "timestamp >= ?"
        params = [since]

    ip_clause = ""
    if filter_ip:
        ip_clause = " AND (src_ip = ? OR dest_ip = ?)"
        params += [filter_ip, filter_ip]

    where = f"WHERE {time_clause}{ip_clause}"

    # All events are alerts; total_drops = blocked, total_alerts = non-blocked
    row = conn.execute(f"""
        SELECT
            COUNT(*) AS total_events,
            SUM(CASE WHEN action != 'blocked' THEN 1 ELSE 0 END) AS total_alerts,
            SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS total_drops,
            COUNT(DISTINCT CASE WHEN sid != 0 THEN sid END) AS unique_sids,
            COUNT(DISTINCT CASE WHEN domain != '' THEN domain END) AS unique_domains,
            SUM(CASE WHEN NOT {CATEGORY_SID_SQL} THEN 1 ELSE 0 END) AS threat_events,
            SUM(CASE WHEN NOT {CATEGORY_SID_SQL} AND action = 'blocked' THEN 1 ELSE 0 END) AS threats_blocked
        FROM events {where}
    """, params).fetchone()

    top_domains = conn.execute(f"""
        SELECT domain, COUNT(*) AS cnt, MAX(timestamp) AS last_seen
        FROM events {where} AND domain != ''
        GROUP BY domain ORDER BY cnt DESC LIMIT 20
    """, params).fetchall()

    top_sids = conn.execute(f"""
        SELECT sid, signature, COUNT(*) AS cnt, MAX(timestamp) AS last_seen
        FROM events {where} AND sid != 0
        GROUP BY sid, signature ORDER BY cnt DESC LIMIT 20
    """, params).fetchall()

    top_src = conn.execute(f"""
        SELECT src_ip, COUNT(*) AS cnt
        FROM events {where}
        GROUP BY src_ip ORDER BY cnt DESC LIMIT 15
    """, params).fetchall()

    top_dst = conn.execute(f"""
        SELECT dest_ip, COUNT(*) AS cnt
        FROM events {where}
        GROUP BY dest_ip ORDER BY cnt DESC LIMIT 15
    """, params).fetchall()

    if period == "1h":
        group_expr = "substr(timestamp, 15, 2)"
        tl_type = "minutes"
    elif period in ("7d", "30d"):
        group_expr = "substr(timestamp, 1, 10)"
        tl_type = "days"
    else:
        group_expr = "substr(timestamp, 12, 2)"
        tl_type = "hours"

    timeline_rows = conn.execute(f"""
        SELECT {group_expr} AS bucket, COUNT(*) AS cnt
        FROM events {where}
        GROUP BY bucket ORDER BY bucket
    """, params).fetchall()

    conn.close()

    return {
        "total_alerts": row[1] or 0,
        "total_drops": row[2] or 0,
        "total_events": row[0] or 0,
        "unique_sids": row[3] or 0,
        "unique_domains": row[4] or 0,
        "threat_events": row[5] or 0,
        "threats_blocked": row[6] or 0,
        "top_domains": [
            {"domain": d, "count": c, "last_seen": ls} for d, c, ls in top_domains
        ],
        "top_sids": [
            {"sid": s, "signature": sig, "count": c, "last_seen": ls}
            for s, sig, c, ls in top_sids
        ],
        "top_src_ips": [{"ip": ip, "count": c} for ip, c in top_src],
        "top_dest_ips": [{"ip": ip, "count": c} for ip, c in top_dst],
        "timeline": dict(timeline_rows),
        "timeline_type": tl_type,
        "filter_ip": filter_ip,
        "truncated": False,
    }


def query_events(since, until=None, filter_ip=None, limit=50):
    conn = _connect(readonly=True)

    params = []
    if until:
        time_clause = "timestamp >= ? AND timestamp < ?"
        params = [since, until]
    else:
        time_clause = "timestamp >= ?"
        params = [since]

    ip_clause = ""
    if filter_ip:
        ip_clause = " AND (src_ip = ? OR dest_ip = ?)"
        params += [filter_ip, filter_ip]

    where = f"WHERE {time_clause}{ip_clause}"
    params.append(limit)

    rows = conn.execute(f"""
        SELECT timestamp, event_type, action, sid, signature, category,
               severity, src_ip, dest_ip, dest_port, domain, proto
        FROM events {where}
        ORDER BY timestamp DESC
        LIMIT ?
    """, params).fetchall()

    conn.close()

    return [
        {
            "timestamp": r[0], "event_type": r[1], "action": r[2],
            "sid": r[3], "signature": r[4], "category": r[5],
            "severity": r[6], "src_ip": r[7], "dest_ip": r[8],
            "dest_port": r[9], "domain": r[10], "proto": r[11],
        }
        for r in rows
    ]


def cleanup_old_events(retention_days=None):
    if retention_days is None:
        cfg = load_site_config(cached=True)
        retention_days = cfg.get("event_retention_days", 30)
    cutoff = (datetime.now() - timedelta(days=retention_days)).strftime("%Y-%m-%dT%H:%M:%S")
    try:
        conn = _connect()
        deleted = conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,)).rowcount
        conn.commit()
        if deleted > 0:
            conn.execute("PRAGMA incremental_vacuum")
            _log.info("Retention cleanup: deleted %d events older than %s", deleted, cutoff)
        conn.close()
        return deleted
    except Exception:
        _log.exception("Retention cleanup failed")
        return 0


def cleanup_drop_events():
    try:
        conn = _connect()
        deleted = conn.execute("DELETE FROM events WHERE event_type = 'drop'").rowcount
        conn.commit()
        if deleted > 0:
            _log.info("Removed %d legacy drop events", deleted)
        conn.close()
        return deleted
    except Exception:
        _log.exception("Drop event cleanup failed")
        return 0


def _escape_like(q):
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def query_report_data(since, until, config):
    conn = _connect(readonly=True)
    content = config.get("content", {})
    where = "WHERE timestamp >= ? AND timestamp < ?"
    params = [since, until]

    row = conn.execute(f"""
        SELECT
            COUNT(*),
            SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END),
            SUM(CASE WHEN action != 'blocked' THEN 1 ELSE 0 END),
            COUNT(DISTINCT CASE WHEN domain != '' THEN domain END),
            COUNT(DISTINCT CASE WHEN sid != 0 THEN sid END)
        FROM events {where}
    """, params).fetchone()

    data = {
        "total_events": row[0] or 0,
        "total_drops": row[1] or 0,
        "total_alerts": row[2] or 0,
        "unique_domains": row[3] or 0,
        "unique_sids": row[4] or 0,
    }

    if content.get("top_domains", True):
        limit = content.get("top_domains_count", 15)
        data["top_domains"] = [
            {"domain": d, "count": c}
            for d, c in conn.execute(f"""
                SELECT domain, COUNT(*) AS cnt FROM events {where} AND domain != ''
                GROUP BY domain ORDER BY cnt DESC LIMIT ?
            """, params + [limit]).fetchall()
        ]

    if content.get("top_signatures", True):
        data["top_signatures"] = [
            {"sid": s, "signature": sig, "count": c}
            for s, sig, c in conn.execute(f"""
                SELECT sid, signature, COUNT(*) AS cnt FROM events {where} AND sid != 0
                GROUP BY sid, signature ORDER BY cnt DESC LIMIT 15
            """, params).fetchall()
        ]

    if content.get("top_source_ips", True):
        data["top_source_ips"] = [
            {"ip": ip, "count": c, "vlan": ""}
            for ip, c in conn.execute(f"""
                SELECT src_ip, COUNT(*) AS cnt FROM events {where}
                GROUP BY src_ip ORDER BY cnt DESC LIMIT 15
            """, params).fetchall()
        ]

    if content.get("per_vlan_breakdown", True):
        all_rows = conn.execute(f"""
            SELECT src_ip, sid FROM events {where}
        """, params).fetchall()
        data["_raw_vlan_rows"] = all_rows

    if content.get("category_stats", True):
        sid_counts = conn.execute(f"""
            SELECT sid, COUNT(*) AS cnt FROM events {where} AND sid != 0
            GROUP BY sid
        """, params).fetchall()
        data["_raw_sid_counts"] = sid_counts

    if content.get("hourly_heatmap", True):
        data["hourly"] = dict(conn.execute(f"""
            SELECT substr(timestamp, 12, 2) AS hour, COUNT(*) AS cnt
            FROM events {where}
            GROUP BY hour ORDER BY hour
        """, params).fetchall())

    conn.close()
    return data


def query_investigate(q=None, ip=None, category=None, sid=None,
                      since=None, until=None, action=None,
                      page=1, per_page=50, kind=None, severity=None):
    conn = _connect(readonly=True)
    clauses = []
    params = []

    if q:
        clauses.append("domain LIKE ? ESCAPE '\\'")
        params.append(f"%{_escape_like(q)}%")
    if ip:
        clauses.append("(src_ip = ? OR dest_ip = ?)")
        params.extend([ip, ip])
    if category:
        clauses.append("category = ?")
        params.append(category)
    if sid:
        clauses.append("sid = ?")
        params.append(int(sid))
    if since:
        clauses.append("timestamp >= ?")
        params.append(since)
    if until:
        clauses.append("timestamp < ?")
        params.append(until)
    if action:
        if action == "blocked":
            clauses.append("action = 'blocked'")
        else:
            clauses.append("action = ?")
            params.append(action)
    _kind_severity_clauses(kind, severity, clauses, params)

    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    offset = (page - 1) * per_page

    total = conn.execute(
        f"SELECT COUNT(*) FROM events {where}", params
    ).fetchone()[0]

    rows = conn.execute(f"""
        SELECT timestamp, event_type, action, sid, signature, category,
               severity, src_ip, dest_ip, dest_port, domain, proto
        FROM events {where}
        ORDER BY timestamp DESC
        LIMIT ? OFFSET ?
    """, params + [per_page, offset]).fetchall()

    conn.close()

    events = [
        {
            "timestamp": r[0], "event_type": r[1], "action": r[2],
            "sid": r[3], "signature": r[4], "category": r[5],
            "severity": r[6], "src_ip": r[7], "dest_ip": r[8],
            "dest_port": r[9], "domain": r[10], "proto": r[11],
        }
        for r in rows
    ]

    pages = max(1, (total + per_page - 1) // per_page)
    return {
        "events": events,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": pages,
        "truncated": total > 100000,
    }


def query_device_summary(ip, since=None, until=None):
    conn = _connect(readonly=True)
    clauses = ["(src_ip = ? OR dest_ip = ?)"]
    params = [ip, ip]
    if since:
        clauses.append("timestamp >= ?")
        params.append(since)
    if until:
        clauses.append("timestamp < ?")
        params.append(until)
    where = "WHERE " + " AND ".join(clauses)

    row = conn.execute(f"""
        SELECT COUNT(*), MIN(timestamp), MAX(timestamp)
        FROM events {where}
    """, params).fetchone()

    top_domains = conn.execute(f"""
        SELECT domain, COUNT(*) AS cnt FROM events {where} AND domain != ''
        GROUP BY domain ORDER BY cnt DESC LIMIT 10
    """, params).fetchall()

    top_sids = conn.execute(f"""
        SELECT sid, signature, COUNT(*) AS cnt FROM events {where} AND sid != 0
        GROUP BY sid, signature ORDER BY cnt DESC LIMIT 10
    """, params).fetchall()

    top_categories = conn.execute(f"""
        SELECT category, COUNT(*) AS cnt FROM events {where} AND category != ''
        GROUP BY category ORDER BY cnt DESC LIMIT 10
    """, params).fetchall()

    conn.close()

    return {
        "ip": ip,
        "total_events": row[0] or 0,
        "first_seen": row[1] or "",
        "last_seen": row[2] or "",
        "top_domains": [{"domain": d, "count": c} for d, c in top_domains],
        "top_sids": [{"sid": s, "signature": sig, "count": c} for s, sig, c in top_sids],
        "top_categories": [{"category": cat, "count": c} for cat, c in top_categories],
    }


def query_export(q=None, ip=None, category=None, sid=None,
                 since=None, until=None, action=None, limit=100000,
                 kind=None, severity=None):
    conn = _connect(readonly=True)
    clauses = []
    params = []

    if q:
        clauses.append("domain LIKE ? ESCAPE '\\'")
        params.append(f"%{_escape_like(q)}%")
    if ip:
        clauses.append("(src_ip = ? OR dest_ip = ?)")
        params.extend([ip, ip])
    if category:
        clauses.append("category = ?")
        params.append(category)
    if sid:
        clauses.append("sid = ?")
        params.append(int(sid))
    if since:
        clauses.append("timestamp >= ?")
        params.append(since)
    if until:
        clauses.append("timestamp < ?")
        params.append(until)
    if action:
        if action == "blocked":
            clauses.append("action = 'blocked'")
        else:
            clauses.append("action = ?")
            params.append(action)
    _kind_severity_clauses(kind, severity, clauses, params)

    where = "WHERE " + " AND ".join(clauses) if clauses else ""

    rows = conn.execute(f"""
        SELECT timestamp, event_type, action, sid, signature, category,
               severity, src_ip, dest_ip, dest_port, domain, proto
        FROM events {where}
        ORDER BY timestamp DESC
        LIMIT ?
    """, params + [limit]).fetchall()

    conn.close()
    return rows


def query_db_stats():
    try:
        size_bytes = os.path.getsize(DB_PATH)
    except OSError:
        size_bytes = 0

    try:
        conn = _connect(readonly=True)
        row_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        oldest = conn.execute("SELECT MIN(timestamp) FROM events").fetchone()[0] or ""
        newest = conn.execute("SELECT MAX(timestamp) FROM events").fetchone()[0] or ""
        conn.close()
    except Exception:
        row_count = 0
        oldest = ""
        newest = ""

    return {
        "size_mb": round(size_bytes / 1048576, 1),
        "row_count": row_count,
        "oldest": oldest,
        "newest": newest,
    }


def vacuum():
    try:
        conn = _connect()
        conn.execute("VACUUM")
        conn.close()
        return os.path.getsize(DB_PATH)
    except Exception:
        _log.exception("VACUUM failed")
        return 0
