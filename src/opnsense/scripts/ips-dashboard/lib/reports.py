"""
IPS Dashboard — Reports Module
Handles report configuration, generation, and email delivery.
"""

import json
import math
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from html import escape as html_esc

EVE_LOG = "/var/log/suricata/eve.json"
EVE_LOG_PREV = "/var/log/suricata/eve.json.0"

from lib.category_loader import build_sid_ranges
from lib.config import RULES_DIR, load_site_config, load_report_config, save_report_config
from lib import db
from lib.mailer import send_html_email
from lib.suricata import SID_BLOCKLIST_BASE, SID_WHITELIST_BASE, SID_PASS_BASE, SID_ALLOWLIST_BASE

SID_CATEGORIES = build_sid_ranges()


def _load_vlan_subnets():
    cfg = load_site_config()
    return cfg.get("vlan_subnets", {}) or {"192.168.1.": "LAN"}

VLAN_SUBNETS = _load_vlan_subnets()


def get_vlan_name(ip):
    for prefix, name in VLAN_SUBNETS.items():
        if ip.startswith(prefix):
            return name
    return "Other"


def get_category_name(sid):
    if SID_WHITELIST_BASE <= sid < SID_PASS_BASE:
        return "Whitelist (non-allowed)"
    if SID_BLOCKLIST_BASE <= sid < SID_WHITELIST_BASE:
        return "Custom Blocklist"
    if SID_PASS_BASE <= sid < SID_ALLOWLIST_BASE:
        return "Category Exemption"
    if SID_ALLOWLIST_BASE <= sid < SID_ALLOWLIST_BASE + 100000:
        return "Allowlist"
    for sid_range, name in SID_CATEGORIES.items():
        if sid in sid_range:
            return name
    return "Other"


def parse_eve_for_report(since, until=None):
    from lib.eve_parser import _find_rotated_logs, _open_maybe_compressed
    events = []
    log_files = _find_rotated_logs() + ([EVE_LOG] if os.path.exists(EVE_LOG) else [])
    for log_file in log_files:
        try:
            f = _open_maybe_compressed(log_file)
        except (OSError, IOError):
            continue
        try:
            with f:
                for line in f:
                    try:
                        ev = json.loads(line.strip())
                        ts_str = ev.get("timestamp", "")[:19]
                        try:
                            ts = datetime.strptime(ts_str, "%Y-%m-%dT%H:%M:%S")
                        except ValueError:
                            continue
                        if ts < since:
                            continue
                        if until and ts >= until:
                            continue
                        etype = ev.get("event_type", "")
                        if etype in ("alert", "drop"):
                            alert = ev.get("alert", {})
                            tls = ev.get("tls", {})
                            http = ev.get("http", {})
                            domain = tls.get("sni", "") or http.get("hostname", "")
                            events.append({
                                "timestamp": ts_str,
                                "ts": ts,
                                "action": alert.get("action", etype),
                                "sid": alert.get("signature_id", 0),
                                "signature": alert.get("signature", ""),
                                "src_ip": ev.get("src_ip", ""),
                                "dest_ip": ev.get("dest_ip", ""),
                                "domain": domain,
                            })
                    except (json.JSONDecodeError, KeyError):
                        continue
        except IOError:
            continue
    return events


def build_report_data(events, config):
    content = config.get("content", {})
    drops = [e for e in events if e["action"] == "blocked" or e.get("event_type") == "drop"]
    alerts = [e for e in events if e.get("action") != "blocked"]

    data = {
        "total_events": len(events),
        "total_drops": len(drops),
        "total_alerts": len(alerts),
        "unique_domains": len(set(e["domain"] for e in events if e["domain"])),
        "unique_sids": len(set(e["sid"] for e in events if e["sid"])),
    }

    if content.get("top_domains", True):
        domains = Counter(e["domain"] for e in events if e["domain"])
        data["top_domains"] = [{"domain": d, "count": c} for d, c in domains.most_common(content.get("top_domains_count", 15))]

    if content.get("top_signatures", True):
        sigs = Counter((e["sid"], e["signature"]) for e in events if e["sid"])
        data["top_signatures"] = [{"sid": s, "signature": sig, "count": c} for (s, sig), c in sigs.most_common(15)]

    if content.get("top_source_ips", True):
        src_ips = Counter(e["src_ip"] for e in events)
        data["top_source_ips"] = [{"ip": ip, "count": c, "vlan": get_vlan_name(ip)} for ip, c in src_ips.most_common(15)]

    if content.get("per_vlan_breakdown", True):
        vlan_stats = defaultdict(lambda: {"total": 0, "categories": Counter()})
        for e in events:
            vlan = get_vlan_name(e["src_ip"])
            vlan_stats[vlan]["total"] += 1
            cat = get_category_name(e["sid"])
            vlan_stats[vlan]["categories"][cat] += 1
        data["per_vlan"] = []
        for vlan_name in sorted(vlan_stats.keys()):
            vs = vlan_stats[vlan_name]
            cats = [{"category": c, "count": n} for c, n in vs["categories"].most_common(10)]
            data["per_vlan"].append({"vlan": vlan_name, "total": vs["total"], "categories": cats})

    if content.get("category_stats", True):
        cat_counts = Counter()
        for e in events:
            cat = get_category_name(e["sid"])
            cat_counts[cat] += 1
        data["category_stats"] = [{"category": c, "count": n} for c, n in cat_counts.most_common(20)]

    if content.get("hourly_heatmap", True):
        hourly = defaultdict(int)
        for e in events:
            h = e["timestamp"][11:13] if len(e["timestamp"]) > 13 else "00"
            hourly[h] += 1
        data["hourly"] = dict(sorted(hourly.items()))

    return data


def _section_heading(title, color="#F05050"):
    return f'<tr><td style="padding:20px 24px 0"><h3 style="margin:0 0 10px;color:#373736;font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;border-bottom:2px solid {color};padding-bottom:6px">{title}</h3></td></tr>'


def _data_table(headers, rows_html):
    hdr = "".join(f'<th style="padding:8px 12px;text-align:{a};font-size:10px;font-weight:600;color:#777777;text-transform:uppercase;letter-spacing:0.4px">{h}</th>' for h, a in headers)
    return f'<tr><td style="padding:0 24px 20px"><table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse"><tr style="background:#F7F7F7">{hdr}</tr>{rows_html}</table></td></tr>'


def _bar_row(label, count, max_count, color, idx, mono=False):
    pct = min(int(count / max(max_count, 1) * 100), 100)
    bg = "#FAFAFA" if idx % 2 == 0 else "#ffffff"
    font = "font-family:Consolas,Monaco,monospace;font-size:12px" if mono else "font-size:13px"
    return (
        f'<tr style="background:{bg}">'
        f'<td style="padding:6px 12px;{font};color:#373736;border-bottom:1px solid #F0F0F0">{label}</td>'
        f'<td style="padding:6px 12px;border-bottom:1px solid #F0F0F0;width:40%">'
        f'<table cellpadding="0" cellspacing="0" style="border-collapse:collapse;width:100%"><tr>'
        f'<td style="width:{pct}%;height:14px;background:{color};border-radius:3px"></td>'
        f'<td style="width:{100-pct}%"></td>'
        f'</tr></table></td>'
        f'<td style="padding:6px 12px;text-align:right;font-weight:600;font-size:12px;color:#373736;border-bottom:1px solid #F0F0F0;white-space:nowrap">{count:,}</td>'
        f'</tr>'
    )


def _hourly_svg(hourly):
    if not hourly:
        return ""
    hours = [hourly.get(f"{h:02d}", 0) for h in range(24)]
    max_v = max(max(hours), 1)
    bar_w = 22
    gap = 4
    w = 24 * (bar_w + gap)
    h = 80
    bars = ""
    labels = ""
    for i, v in enumerate(hours):
        bh = max(int(v / max_v * (h - 20)), 1)
        x = i * (bar_w + gap)
        r = v / max_v if max_v else 0
        cr = int(32 + r * (237 - 32))
        cg = int(52 + r * (64 - 52))
        cb = int(107 + r * (54 - 107))
        bars += f'<rect x="{x}" y="{h - 16 - bh}" width="{bar_w}" height="{bh}" rx="2" fill="rgb({cr},{cg},{cb})"/>'
        if i % 3 == 0:
            labels += f'<text x="{x + bar_w // 2}" y="{h}" text-anchor="middle" font-size="9" fill="#777777">{i:02d}</text>'
    svg = f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" xmlns="http://www.w3.org/2000/svg" style="display:block;margin:0 auto">{bars}<line x1="0" y1="{h - 16}" x2="{w}" y2="{h - 16}" stroke="#E5E5E5" stroke-width="1"/>{labels}</svg>'
    return svg


def _hourly_table_fallback(hourly):
    if not hourly:
        return ""
    hours = [hourly.get(f"{h:02d}", 0) for h in range(24)]
    max_v = max(max(hours), 1)
    cells = ""
    for i, v in enumerate(hours):
        pct = max(int(v / max_v * 100), 2) if v else 2
        r = v / max_v if max_v else 0
        cr = int(32 + r * (237 - 32))
        cg = int(52 + r * (64 - 52))
        cb = int(107 + r * (54 - 107))
        cells += f'<td style="vertical-align:bottom;padding:0 1px;width:{100/24:.1f}%"><div style="height:{pct}%;min-height:2px;background:rgb({cr},{cg},{cb});border-radius:2px 2px 0 0"></div></td>'
    labels = ""
    for i in range(24):
        labels += f'<td style="text-align:center;font-size:8px;color:#777777;padding-top:2px">{i:02d}</td>' if i % 3 == 0 else "<td></td>"
    return f'<table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse"><tr style="height:60px">{cells}</tr><tr>{labels}</tr></table>'


def _category_svg(cat_stats):
    if not cat_stats:
        return ""
    colors = ["#F05050", "#C03E14", "#F0AD4E", "#5cb85c", "#9b59b6", "#3498db", "#e91e63", "#1abc9c", "#f39c12", "#95a5a6"]
    total = sum(c["count"] for c in cat_stats)
    if total == 0:
        return ""
    r, cx, cy = 50, 60, 60
    paths = ""
    legend = ""
    angle = 0
    for i, c in enumerate(cat_stats[:8]):
        color = colors[i % len(colors)]
        pct = c["count"] / total
        sweep = pct * 360
        end_angle = angle + sweep
        large = 1 if sweep > 180 else 0
        x1 = cx + r * math.cos(math.radians(angle - 90))
        y1 = cy + r * math.sin(math.radians(angle - 90))
        x2 = cx + r * math.cos(math.radians(end_angle - 90))
        y2 = cy + r * math.sin(math.radians(end_angle - 90))
        if sweep >= 359.9:
            paths += f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{color}"/>'
        else:
            paths += f'<path d="M{cx},{cy} L{x1:.1f},{y1:.1f} A{r},{r} 0 {large},1 {x2:.1f},{y2:.1f} Z" fill="{color}"/>'
        angle = end_angle
        pct_label = f"{pct*100:.0f}%"
        legend += f'<text x="130" y="{20 + i * 14}" font-size="10" fill="#373736"><tspan fill="{color}">&#9632;</tspan> {html_esc(c["category"][:20])} ({pct_label})</text>'
    svg = f'<svg viewBox="0 0 320 {max(120, 20 + len(cat_stats[:8]) * 14)}" width="320" height="{max(120, 20 + len(cat_stats[:8]) * 14)}" xmlns="http://www.w3.org/2000/svg" style="display:block;margin:0 auto"><circle cx="{cx}" cy="{cy}" r="{r}" fill="#F7F7F7"/>{paths}<circle cx="{cx}" cy="{cy}" r="28" fill="#fff"/>{legend}</svg>'
    return svg


def build_report_html(data, period_label, config, period="daily"):
    branding = config.get("branding", {})
    company = html_esc(branding.get("company_name", "IPS Dashboard"))
    customer = html_esc(branding.get("customer_name", ""))
    content = config.get("content", {})

    subtitle = f"{customer} &mdash; " if customer else ""
    subtitle += html_esc(period_label)

    sections = ""

    # Summary cards — table layout for Outlook
    sections += f"""
    <tr><td style="padding:0">
    <table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;background:#F7F7F7">
    <tr>
        <td width="25%" style="padding:16px 8px;text-align:center"><div style="font-size:28px;font-weight:700;color:#F05050">{data['total_drops']:,}</div><div style="font-size:10px;color:#777777;text-transform:uppercase;letter-spacing:0.5px;margin-top:4px">Blocked</div></td>
        <td width="25%" style="padding:16px 8px;text-align:center"><div style="font-size:28px;font-weight:700;color:#F0AD4E">{data['total_alerts']:,}</div><div style="font-size:10px;color:#777777;text-transform:uppercase;letter-spacing:0.5px;margin-top:4px">Alerts</div></td>
        <td width="25%" style="padding:16px 8px;text-align:center"><div style="font-size:28px;font-weight:700;color:#C03E14">{data['unique_domains']:,}</div><div style="font-size:10px;color:#777777;text-transform:uppercase;letter-spacing:0.5px;margin-top:4px">Domains</div></td>
        <td width="25%" style="padding:16px 8px;text-align:center"><div style="font-size:28px;font-weight:700;color:#5cb85c">{data['unique_sids']:,}</div><div style="font-size:10px;color:#777777;text-transform:uppercase;letter-spacing:0.5px;margin-top:4px">Rules Hit</div></td>
    </tr>
    </table>
    </td></tr>"""

    # Hourly activity chart — only for single-day periods
    if content.get("hourly_heatmap", True) and "hourly" in data and any(data["hourly"].values()) and period in ("daily", "today", "1h", "6h", "24h"):
        svg_chart = _hourly_svg(data["hourly"])
        table_chart = _hourly_table_fallback(data["hourly"])
        sections += _section_heading("Activity by Hour", "#C03E14")
        sections += f"""<tr><td style="padding:0 24px 20px">
        <!--[if mso]>{table_chart}<![endif]-->
        <!--[if !mso]><!-->{svg_chart}<!--<![endif]-->
        </td></tr>"""

    # Category breakdown with pie chart
    if content.get("category_stats", True) and "category_stats" in data:
        cat_stats = data["category_stats"]
        colors_list = ["#F05050", "#C03E14", "#F0AD4E", "#5cb85c", "#9b59b6", "#3498db", "#e91e63", "#1abc9c", "#f39c12", "#95a5a6"]
        svg_chart = _category_svg(cat_stats)
        table_rows = ""
        total = sum(c["count"] for c in cat_stats)
        for i, c in enumerate(cat_stats):
            color = colors_list[i % len(colors_list)]
            pct = f"{c['count']/max(total,1)*100:.0f}%"
            bg = "#FAFAFA" if i % 2 == 0 else "#ffffff"
            table_rows += f'<tr style="background:{bg}"><td style="padding:5px 12px;border-bottom:1px solid #F0F0F0"><table cellpadding="0" cellspacing="0"><tr><td style="width:10px;height:10px;background:{color};border-radius:2px"></td><td style="padding-left:8px;font-size:12px;color:#373736">{html_esc(c["category"])}</td></tr></table></td><td style="padding:5px 12px;text-align:right;font-weight:600;font-size:12px;color:#373736;border-bottom:1px solid #F0F0F0">{c["count"]:,}</td><td style="padding:5px 12px;text-align:right;font-size:11px;color:#777777;border-bottom:1px solid #F0F0F0">{pct}</td></tr>'

        sections += _section_heading("Blocking by Category", "#5cb85c")
        if svg_chart:
            sections += f'<tr><td style="padding:0 24px 10px"><!--[if !mso]><!-->{svg_chart}<!--<![endif]--></td></tr>'
        sections += _data_table([("Category", "left"), ("Count", "right"), ("%", "right")], table_rows)

    # Per-VLAN breakdown
    if content.get("per_vlan_breakdown", True) and "per_vlan" in data:
        rows = ""
        for i, v in enumerate(data["per_vlan"]):
            cat_detail = ", ".join(html_esc(c["category"]) for c in v["categories"][:3])
            bg = "#FAFAFA" if i % 2 == 0 else "#ffffff"
            rows += f'<tr style="background:{bg}"><td style="padding:6px 12px;font-weight:600;font-size:13px;color:#373736;border-bottom:1px solid #F0F0F0">{html_esc(v["vlan"])}</td><td style="padding:6px 12px;text-align:center;font-weight:700;font-size:13px;color:#F05050;border-bottom:1px solid #F0F0F0">{v["total"]:,}</td><td style="padding:6px 12px;font-size:11px;color:#777777;border-bottom:1px solid #F0F0F0">{cat_detail}</td></tr>'
        sections += _section_heading("Blocking Per Network", "#C03E14")
        sections += _data_table([("Network", "left"), ("Blocks", "center"), ("Top Categories", "left")], rows)

    # Top blocked domains with bar chart
    if content.get("top_domains", True) and "top_domains" in data:
        domains = data["top_domains"]
        max_c = domains[0]["count"] if domains else 1
        rows = ""
        for i, d in enumerate(domains):
            rows += _bar_row(html_esc(d["domain"]), d["count"], max_c, "#F05050", i, mono=True)
        sections += _section_heading("Top Blocked Domains", "#F05050")
        sections += _data_table([("Domain", "left"), ("", "left"), ("Blocks", "right")], rows)

    # Top signatures
    if content.get("top_signatures", True) and "top_signatures" in data:
        sigs = data["top_signatures"]
        max_c = sigs[0]["count"] if sigs else 1
        rows = ""
        for i, s in enumerate(sigs):
            rows += _bar_row(html_esc(s["signature"][:50]), s["count"], max_c, "#F0AD4E", i)
        sections += _section_heading("Top Alert Signatures", "#F0AD4E")
        sections += _data_table([("Signature", "left"), ("", "left"), ("Count", "right")], rows)

    # Top source IPs
    if content.get("top_source_ips", True) and "top_source_ips" in data:
        rows = ""
        for i, ip in enumerate(data["top_source_ips"][:10]):
            bg = "#FAFAFA" if i % 2 == 0 else "#ffffff"
            rows += f'<tr style="background:{bg}"><td style="padding:6px 12px;font-family:Consolas,Monaco,monospace;font-size:12px;color:#373736;border-bottom:1px solid #F0F0F0">{html_esc(ip["ip"])}</td><td style="padding:6px 12px;font-size:12px;color:#777777;border-bottom:1px solid #F0F0F0">{html_esc(ip["vlan"])}</td><td style="padding:6px 12px;text-align:right;font-weight:600;font-size:12px;color:#373736;border-bottom:1px solid #F0F0F0">{ip["count"]:,}</td></tr>'
        sections += _section_heading("Top Source Devices", "#9b59b6")
        sections += _data_table([("IP Address", "left"), ("Network", "left"), ("Events", "right")], rows)

    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"></head><body style="margin:0;padding:0;background:#F7F7F7">
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#F7F7F7"><tr><td align="center" style="padding:20px 0">
    <table width="700" cellpadding="0" cellspacing="0" style="background:#ffffff;border-collapse:collapse;border-radius:8px;overflow:hidden;box-shadow:0 2px 12px rgba(55,55,54,0.08)">
        <tr><td style="background:linear-gradient(135deg,#2b2b2a,#373736);padding:28px 24px;text-align:center">
            <h1 style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:22px;color:#E5E5E5;letter-spacing:-0.3px"><span style="color:#F05050">{company}</span> IPS Security Report</h1>
            <p style="margin:8px 0 0;color:#777777;font-size:12px;font-family:Arial,Helvetica,sans-serif">{subtitle}</p>
        </td></tr>
        {sections}
        <tr><td style="padding:18px 24px;text-align:center;color:#999;font-size:11px;font-family:Arial,Helvetica,sans-serif;border-top:1px solid #E5E5E5">{company} IPS &mdash; OPNsense &mdash; Powered by Suricata</td></tr>
    </table>
    </td></tr></table>
    </body></html>"""


def _finalize_report_data(data, config):
    """Post-process query_report_data() output with Python-side mappings."""
    content = config.get("content", {})

    if "top_source_ips" in data:
        for item in data["top_source_ips"]:
            item["vlan"] = get_vlan_name(item["ip"])

    raw_vlan = data.pop("_raw_vlan_rows", None)
    if raw_vlan is not None and content.get("per_vlan_breakdown", True):
        vlan_stats = defaultdict(lambda: {"total": 0, "categories": Counter()})
        for src_ip, sid in raw_vlan:
            vlan = get_vlan_name(src_ip)
            vlan_stats[vlan]["total"] += 1
            vlan_stats[vlan]["categories"][get_category_name(sid)] += 1
        data["per_vlan"] = []
        for vlan_name in sorted(vlan_stats.keys()):
            vs = vlan_stats[vlan_name]
            cats = [{"category": c, "count": n} for c, n in vs["categories"].most_common(10)]
            data["per_vlan"].append({"vlan": vlan_name, "total": vs["total"], "categories": cats})

    raw_sids = data.pop("_raw_sid_counts", None)
    if raw_sids is not None and content.get("category_stats", True):
        cat_counter = Counter()
        for sid, cnt in raw_sids:
            cat_counter[get_category_name(sid)] += cnt
        data["category_stats"] = [
            {"category": c, "count": n} for c, n in cat_counter.most_common(20)
        ]


def send_report(period="daily"):
    config = load_report_config()
    smtp = config.get("smtp", {})
    recipients = config.get("recipients", [])

    if period in ("daily", "weekly", "monthly"):
        to_list = [r["email"] for r in recipients if r.get(period, False)]
    else:
        to_list = [r["email"] for r in recipients]

    if not to_list:
        return {"ok": True, "sent": 0, "failed": 0, "msg": f"No recipients subscribed to {period} reports"}

    now = datetime.now()
    if period == "daily":
        since = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)
        until = now.replace(hour=0, minute=0, second=0, microsecond=0)
        label = f"Daily Report — {since.strftime('%A, %B %d, %Y')}"
    elif period == "weekly":
        since = now - timedelta(days=7)
        until = now
        label = f"Weekly Report — {since.strftime('%b %d')} to {until.strftime('%b %d, %Y')}"
    elif period == "monthly":
        since = now.replace(day=1) - timedelta(days=1)
        since = since.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        until = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        label = f"Monthly Report — {since.strftime('%B %Y')}"
    elif period == "1h":
        since = now - timedelta(hours=1)
        until = now
        label = f"Last Hour — {now.strftime('%H:%M %b %d, %Y')}"
    elif period == "6h":
        since = now - timedelta(hours=6)
        until = now
        label = f"Last 6 Hours — {now.strftime('%b %d, %Y')}"
    elif period == "24h":
        since = now - timedelta(hours=24)
        until = now
        label = f"Last 24 Hours — {now.strftime('%b %d, %Y')}"
    elif period == "today":
        since = now.replace(hour=0, minute=0, second=0, microsecond=0)
        until = now
        label = f"Today — {now.strftime('%A, %B %d, %Y')}"
    else:
        return {"ok": False, "sent": 0, "failed": 0, "msg": f"Unknown period: {period}"}

    since_str = since.strftime("%Y-%m-%dT%H:%M:%S")
    until_str = until.strftime("%Y-%m-%dT%H:%M:%S")
    data = db.query_report_data(since_str, until_str, config)
    _finalize_report_data(data, config)
    html = build_report_html(data, label, config, period)

    subject = f"{config.get('branding', {}).get('company_name', 'IPS Dashboard')} IPS — {label} — {data['total_drops']} blocked"

    try:
        result = send_html_email(subject, html, to=to_list)
    except RuntimeError as e:
        return {"ok": False, "sent": 0, "failed": 0, "msg": str(e)}

    sent = result["sent"]
    failed = result["failed"]
    if failed == 0:
        msg = f"Report sent to {sent} recipient{'s' if sent != 1 else ''}"
    else:
        msg = f"Sent {sent}, failed {failed}: {'; '.join(result['errors'][:3])}"
    return {"ok": failed == 0, "sent": sent, "failed": failed, "msg": msg}


def test_smtp(config):
    smtp = config.get("smtp", {})
    try:
        import base64 as _b64
        import smtplib as _smtp
        import ssl as _ssl
        password = _b64.b64decode(smtp.get("password_b64", "")).decode().strip()
        port = smtp.get("port", 465)
        context = _ssl.create_default_context()
        if port == 587:
            with _smtp.SMTP(smtp["server"], port, timeout=10) as server:
                server.starttls(context=context)
                server.login(smtp.get("username", ""), password)
        else:
            with _smtp.SMTP_SSL(smtp["server"], port, context=context, timeout=10) as server:
                server.login(smtp.get("username", ""), password)
        return {"ok": True, "msg": "SMTP connection successful"}
    except Exception as e:
        return {"ok": False, "msg": str(e)[:200]}
