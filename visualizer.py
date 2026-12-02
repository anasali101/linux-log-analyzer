from pathlib import Path
from html import escape
import os
import re
import time
import shutil
from datetime import datetime

# ---------- SYSTEM INFORMATION ----------

def read_cpu():
    def read():
        with open("/proc/stat") as f:
            values = list(map(int, f.readline().split()[1:]))
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        return sum(values), idle

    try:
        total1, idle1 = read()
        time.sleep(0.4)
        total2, idle2 = read()
        difference = total2 - total1
        if difference <= 0:
            return 0
        return round((1 - (idle2 - idle1) / difference) * 100, 1)
    except (OSError, ValueError, IndexError):
        return 0


def read_memory():
    values = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                key, value = line.split(":", 1)
                values[key] = int(value.strip().split()[0])

        total = values["MemTotal"]
        available = values.get("MemAvailable", values.get("MemFree", 0))
        used = total - available
        return total, used, available
    except (OSError, ValueError, KeyError):
        return 0, 0, 0


def read_processes():
    processes = []
    count = 0

    try:
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue

            count += 1
            try:
                name = entry.name
                status = Path(entry.path) / "status"
                process_name = name
                memory_kb = 0

                with status.open() as f:
                    for line in f:
                        if line.startswith("Name:"):
                            process_name = line.split(":", 1)[1].strip()
                        elif line.startswith("VmRSS:"):
                            memory_kb = int(line.split()[1])

                processes.append((process_name, int(name), memory_kb))
            except (OSError, ValueError, IndexError):
                continue
    except OSError:
        pass

    processes.sort(key=lambda item: item[2], reverse=True)
    return count, processes[:5]


def format_mb(kb):
    return f"{kb / 1024:.1f} MB"


cpu = read_cpu()
mem_total, mem_used, mem_available = read_memory()

try:
    disk = shutil.disk_usage("/")
    disk_total = disk.total
    disk_used = disk.used
    disk_free = disk.free
    disk_percent = disk.used / disk.total * 100 if disk.total else 0
except OSError:
    disk_total = disk_used = disk_free = disk_percent = 0

process_count, top_processes = read_processes()
memory_percent = mem_used / mem_total * 100 if mem_total else 0

process_html = "".join(
    f"<tr><td>{escape(name)}</td><td>{pid}</td><td>{format_mb(rss)}</td></tr>"
    for name, pid, rss in top_processes
) or '<tr><td colspan="3">Process information unavailable</td></tr>'

# ---------- LOG ANALYSIS ----------

report = Path("reports/latest-report.txt").read_text(errors="replace")

def get_number(label):
    match = re.search(rf"^{re.escape(label)}:\s*(\d+)", report, re.M)
    return int(match.group(1)) if match else 0

total = get_number("Total log entries")
errors = get_number("Error-related matches")
warnings = get_number("Warning-related matches")
auth = get_number("Authentication failures")
ips = get_number("Unique relevant IP addresses")
custom_matches = get_number("Custom keyword occurrences")

keyword_match = re.search(r"^Custom keyword:\s*(.*)$", report, re.M)
custom_keyword = keyword_match.group(1).strip() if keyword_match else "Not specified"

def get_section(start, end):
    pattern = rf"{re.escape(start)}\n-+\n(.*?)(?=\n{re.escape(end)}|\Z)"
    match = re.search(pattern, report, re.S)
    return match.group(1).strip().splitlines() if match else []

top_error_lines = get_section(
    "TOP 10 MOST FREQUENT ERROR MESSAGES",
    "AUTHENTICATION FAILURE ENTRIES"
)

login_lines = get_section(
    "REPEATED LOGIN FAILURES (USERNAME + IP)",
    "CUSTOM KEYWORD MATCHES"
)

top_error_lines = [
    line for line in top_error_lines
    if line.strip() and line.strip() != "No error messages found."
]

login_lines = [
    line for line in login_lines
    if line.strip() and line.strip() != "No SSH failed-password attempts found."
]

top_error_html = "".join(
    f"<li>{escape(line.strip())}</li>" for line in top_error_lines
) or "<li>No error messages found.</li>"

login_html = "".join(
    f"<li>{escape(line.strip())}</li>" for line in login_lines
) or "<li>No SSH failed-password attempts found.</li>"

section = re.search(
    r"ERROR-RELATED LOG ENTRIES\n-+\n(.*?)(?=\nAUTHENTICATION FAILURE ENTRIES)",
    report, re.S
)

error_lines = section.group(1).strip().splitlines() if section else []
error_lines = [
    line for line in error_lines
    if line and line != "No matching entries."
]

error_html = "".join(
    f"<li>{escape(re.sub(r'^\\d+:', '', line))}</li>"
    for line in error_lines
) or "<li>No matching error entries found.</li>"

maximum = max(errors, warnings, auth, 1)

def bar(label, value):
    width = value / maximum * 100
    return f"""
    <div class="bar-row">
      <span>{label}</span>
      <div class="track"><div class="fill" style="width:{width:.1f}%"></div></div>
      <strong>{value}</strong>
    </div>"""

def health_bar(label, value):
    value = max(0, min(100, value))
    return f"""
    <div class="health-row">
      <div class="health-label"><span>{label}</span><strong>{value:.1f}%</strong></div>
      <div class="track"><div class="fill" style="width:{value}%"></div></div>
    </div>"""

generated = datetime.now().astimezone().strftime("%d %b %Y, %I:%M:%S %p %Z")

# ---------- HTML DASHBOARD ----------

html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Linux Log Analyzer</title>
<style>
*{{box-sizing:border-box}}
body{{margin:0;background:#f1f4f9;color:#202938;font-family:Arial,sans-serif}}
header{{background:#172b4d;color:white;padding:30px 7%}}
header h1{{margin:0 0 8px;font-size:27px}}
header p{{margin:0;color:#cbd5e1}}
main{{max-width:1100px;margin:30px auto;padding:0 20px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px}}
.card,.panel{{background:white;border-radius:12px;padding:22px;box-shadow:0 3px 12px #172b4d12}}
.card span{{color:#64748b;font-size:14px}}
.card h2{{font-size:30px;margin:12px 0 0}}
.panel{{margin-top:22px}}
.panel h2{{font-size:19px;margin-top:0}}
.bar-row{{display:grid;grid-template-columns:145px 1fr 35px;gap:12px;align-items:center;margin:18px 0}}
.track{{height:12px;background:#e8edf5;border-radius:10px;overflow:hidden}}
.fill{{height:100%;background:#1677d2;border-radius:10px}}
.health-row{{margin:20px 0}}
.health-label{{display:flex;justify-content:space-between;margin-bottom:9px}}
table{{width:100%;border-collapse:collapse;margin-top:12px}}
th,td{{padding:12px;text-align:left;border-bottom:1px solid #e8edf5}}
th{{color:#64748b;font-size:13px}}
ul{{padding-left:22px}}
li{{margin:12px 0;line-height:1.5;overflow-wrap:anywhere}}
.note{{color:#64748b;font-size:13px}}
footer{{text-align:center;color:#64748b;padding:28px;font-size:13px}}
@media(max-width:550px){{.bar-row{{grid-template-columns:100px 1fr 30px;gap:7px}}th,td{{padding:8px 5px;font-size:13px}}}}
</style>
</head>
<body>
<header>
<h1>Linux Log Analyzer</h1>
<p>System monitoring and log analysis · Generated {escape(generated)}</p>
</header>
<main>

<section class="panel">
<h2>System Health Snapshot</h2>
<div class="cards">
<div class="card"><span>CPU Usage</span><h2>{cpu}%</h2></div>
<div class="card"><span>Memory Usage</span><h2>{memory_percent:.1f}%</h2></div>
<div class="card"><span>Disk Usage (/)</span><h2>{disk_percent:.1f}%</h2></div>
<div class="card"><span>Running Processes</span><h2>{process_count}</h2></div>
</div>
</section>

<section class="panel">
<h2>Resource Utilization</h2>
{health_bar("CPU", cpu)}
{health_bar("Memory", memory_percent)}
{health_bar("Disk", disk_percent)}
<p class="note">Memory: {format_mb(mem_used)} used of {format_mb(mem_total * 1)} total RAM (approximately).</p>
<p class="note">Disk: {disk_used // (1024**3)} GB used · {disk_free // (1024**3)} GB free · Root filesystem (/).</p>
</section>

<section class="panel">
<h2>Top 5 Processes by Memory Usage</h2>
<table>
<thead><tr><th>Process</th><th>PID</th><th>Memory</th></tr></thead>
<tbody>{process_html}</tbody>
</table>
<p class="note">Process memory values are resident memory (RSS). The process list is a snapshot.</p>
</section>

<section class="panel">
<h2>Log Analysis Summary</h2>
<div class="cards">
<div class="card"><span>Total log entries</span><h2>{total}</h2></div>
<div class="card"><span>Error-related matches</span><h2>{errors}</h2></div>
<div class="card"><span>Warning matches</span><h2>{warnings}</h2></div>
<div class="card"><span>Authentication failures</span><h2>{auth}</h2></div>
<div class="card"><span>Relevant IP addresses</span><h2>{ips}</h2></div>
<div class="card"><span>Custom keyword matches</span><h2>{custom_matches}</h2></div>
</div>
<p class="note">Custom search: {escape(custom_keyword)}</p>
</section>

<section class="panel">
<h2>Event Comparison</h2>
{bar("Errors", errors)}
{bar("Warnings", warnings)}
{bar("Auth failures", auth)}
</section>

<section class="panel">
<h2>Error-related Log Entries</h2>
<p>These are keyword matches, not necessarily separate system failures.</p>
<ul>{error_html}</ul>
</section>

<section class="panel">
<h2>Top 10 Most Frequent Error Messages</h2>
<ul>{top_error_html}</ul>
</section>

<section class="panel">
<h2>Repeated Login Failures by Username and IP</h2>
<ul>{login_html}</ul>
</section>

<section class="panel">
<h2>Interpretation</h2>
<p>The analyzer found {errors} error-related matches, {warnings} warning matches,
and {auth} authentication failure matches in {total} collected log entries.</p>
<p>Zero detected IP addresses means no relevant IPs matched the current
SSH and network-event filter. It does not mean the machine has no network activity.</p>
</section>
</main>
<footer>Linux Log Analyzer · Local report · No external services required</footer>
</body>
</html>"""

Path("reports/latest-report.html").write_text(html, encoding="utf-8")
print("HTML dashboard saved to: reports/latest-report.html")
