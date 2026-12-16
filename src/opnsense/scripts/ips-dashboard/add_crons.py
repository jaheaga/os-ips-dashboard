#!/usr/local/bin/python3
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib.xml_helpers import safe_write_xml

tree = ET.parse("/conf/config.xml")
root = tree.getroot()

cron = root.find(".//OPNsense/Cron")
if cron is None:
    cron = root.find(".//cron")
if cron is None:
    print("ERROR: Cron section not found")
    exit(1)

jobs = cron.find("jobs")
if jobs is None:
    jobs = ET.SubElement(cron, "jobs")

new_jobs = [
    {
        "command": "ipsdashboard update",
        "description": "IPS Dashboard: Weekly Hagezi blocklist update",
        "minutes": "0", "hours": "3", "days": "*", "months": "*", "weekdays": "0",
    },
    {
        "command": "ipsdashboard report.daily",
        "description": "IPS Dashboard: Daily security report",
        "minutes": "0", "hours": "7", "days": "*", "months": "*", "weekdays": "*",
    },
    {
        "command": "ipsdashboard report.weekly",
        "description": "IPS Dashboard: Weekly security report",
        "minutes": "0", "hours": "7", "days": "*", "months": "*", "weekdays": "1",
    },
    {
        "command": "ipsdashboard report.monthly",
        "description": "IPS Dashboard: Monthly security report",
        "minutes": "0", "hours": "7", "days": "1", "months": "*", "weekdays": "*",
    },
]

# Only touch config.xml when something is actually missing or obsolete.
# Existing jobs are left as they are, so schedule/enabled edits made in the
# GUI (System > Settings > Cron) survive service restarts.
wanted = {j["command"]: j for j in new_jobs}
existing = [job for job in jobs.findall("job") if job.findtext("origin", "") == "IpsDashboard"]
present = set()
removed = 0
for job in existing:
    cmd = job.findtext("command", "")
    if cmd in wanted and cmd not in present:
        present.add(cmd)
    else:
        jobs.remove(job)  # obsolete command or duplicate
        removed += 1

count = 0
for cmd, j in wanted.items():
    if cmd in present:
        continue
    job = ET.SubElement(jobs, "job")
    job.set("uuid", str(uuid.uuid4()))
    ET.SubElement(job, "origin").text = "IpsDashboard"
    ET.SubElement(job, "enabled").text = "1"
    ET.SubElement(job, "minutes").text = j["minutes"]
    ET.SubElement(job, "hours").text = j["hours"]
    ET.SubElement(job, "days").text = j["days"]
    ET.SubElement(job, "months").text = j["months"]
    ET.SubElement(job, "weekdays").text = j["weekdays"]
    ET.SubElement(job, "who").text = "root"
    ET.SubElement(job, "command").text = j["command"]
    ET.SubElement(job, "parameters")
    ET.SubElement(job, "description").text = j["description"]
    count += 1

if removed > 0 or count > 0:
    safe_write_xml(tree, "/conf/config.xml")
    subprocess.run(["configctl", "template", "reload", "OPNsense/Cron"],
                   capture_output=True, timeout=30)
    print(f"Cron jobs: {count} added, {removed} removed")
else:
    print("Cron jobs: already registered, config.xml unchanged")
