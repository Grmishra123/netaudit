"""
NetAudit - Report Generator
Generates HTML and JSON reports from scan results.
"""

import json
import os
from datetime import datetime
from netaudit.scanner import ScanResult


def generate_json(result: ScanResult, output_dir: str = ".") -> str:
    """Export scan result as JSON."""
    data = {
        "scan_info": {
            "target": result.target,
            "ip": result.ip,
            "hostname": result.hostname,
            "profile": result.scan_profile,
            "start": result.scan_start,
            "end": result.scan_end,
            "duration_seconds": result.duration,
            "os_guess": result.os_guess,
            "total_open": result.total_open,
        },
        "open_ports": [
            {
                "port": p.port,
                "service": p.service,
                "banner": p.banner,
                "risk": p.risk,
                "scan_time_ms": p.scan_time,
            }
            for p in result.ports
        ]
    }
    fname = os.path.join(output_dir, f"netaudit_{result.ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    with open(fname, "w") as f:
        json.dump(data, f, indent=2)
    return fname


def generate_html(result: ScanResult, subdomains=None, output_dir: str = ".") -> str:
    """Generate a full HTML security audit report."""
    risk_count = sum(1 for p in result.ports if p.risk)
    risk_level = "HIGH" if risk_count >= 3 else "MEDIUM" if risk_count >= 1 else "LOW"
    risk_color = "#ff4444" if risk_level == "HIGH" else "#ffaa00" if risk_level == "MEDIUM" else "#00ff41"

    ports_rows = ""
    for p in result.ports:
        risk_badge = f'<span class="badge risk">{p.risk[:60]}</span>' if p.risk else '<span class="badge safe">clean</span>'
        ports_rows += f"""
        <tr>
            <td><strong>{p.port}</strong></td>
            <td>{p.service}</td>
            <td class="banner">{p.banner or "—"}</td>
            <td>{risk_badge}</td>
            <td>{p.scan_time} ms</td>
        </tr>"""

    subdomain_rows = ""
    if subdomains:
        for s in subdomains:
            subdomain_rows += f"<tr><td>{s.subdomain}</td><td>{s.ip}</td></tr>"
    subdomain_section = f"""
    <div class="section">
        <h2>Subdomains Found ({len(subdomains)})</h2>
        <table>
            <thead><tr><th>Subdomain</th><th>IP Address</th></tr></thead>
            <tbody>{subdomain_rows}</tbody>
        </table>
    </div>""" if subdomains else ""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NetAudit Report — {result.target}</title>
<style>
  :root {{
    --bg: #0a0a0a; --panel: #0d1a0d; --border: #1a3a1a;
    --green: #00ff41; --dimgreen: #00aa2b; --text: #cccccc;
    --red: #ff4444; --yellow: #ffaa00;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Courier New', monospace; padding: 2rem; }}
  .header {{ border: 1px solid var(--border); padding: 2rem; margin-bottom: 2rem; background: var(--panel); border-radius: 6px; }}
  .header h1 {{ color: var(--green); font-size: 2rem; margin-bottom: 0.5rem; }}
  .header p {{ color: #888; font-size: 0.85rem; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-top: 1.5rem; }}
  .meta-card {{ background: #060f06; border: 1px solid var(--border); border-radius: 4px; padding: 1rem; }}
  .meta-card .label {{ color: #666; font-size: 11px; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 4px; }}
  .meta-card .value {{ color: var(--green); font-size: 1.1rem; font-weight: bold; }}
  .risk-badge {{ display: inline-block; padding: 4px 14px; border-radius: 3px; font-weight: bold; font-size: 0.9rem; color: {risk_color}; border: 1px solid {risk_color}; }}
  .section {{ margin-bottom: 2rem; }}
  .section h2 {{ color: var(--green); font-size: 1rem; margin-bottom: 1rem; padding-bottom: 8px; border-bottom: 1px solid var(--border); text-transform: uppercase; letter-spacing: 2px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ background: #0a110a; color: var(--dimgreen); text-align: left; padding: 8px 12px; border: 1px solid var(--border); font-size: 11px; text-transform: uppercase; letter-spacing: 1px; }}
  td {{ padding: 8px 12px; border: 1px solid var(--border); vertical-align: top; }}
  tr:hover td {{ background: #0a110a; }}
  .banner {{ color: #888; font-size: 11px; max-width: 300px; word-break: break-all; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 11px; }}
  .badge.risk {{ background: rgba(255,68,68,0.1); color: var(--red); border: 1px solid var(--red); }}
  .badge.safe {{ background: rgba(0,255,65,0.1); color: var(--dimgreen); border: 1px solid var(--dimgreen); }}
  .footer {{ text-align: center; color: #333; font-size: 11px; margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--border); }}
</style>
</head>
<body>

<div class="header">
  <h1>⬡ NetAudit Security Report</h1>
  <p>Generated by NetAudit — github.com/Grmishra123</p>
  <div class="meta-grid">
    <div class="meta-card"><div class="label">Target</div><div class="value">{result.target}</div></div>
    <div class="meta-card"><div class="label">IP Address</div><div class="value">{result.ip}</div></div>
    <div class="meta-card"><div class="label">Hostname</div><div class="value">{result.hostname[:24]}</div></div>
    <div class="meta-card"><div class="label">OS Guess</div><div class="value">{result.os_guess}</div></div>
    <div class="meta-card"><div class="label">Open Ports</div><div class="value">{result.total_open}</div></div>
    <div class="meta-card"><div class="label">Scan Duration</div><div class="value">{result.duration}s</div></div>
    <div class="meta-card"><div class="label">Profile</div><div class="value">{result.scan_profile.upper()}</div></div>
    <div class="meta-card"><div class="label">Risk Level</div><div class="value"><span class="risk-badge">{risk_level}</span></div></div>
  </div>
</div>

<div class="section">
  <h2>Open Ports ({result.total_open})</h2>
  <table>
    <thead><tr><th>Port</th><th>Service</th><th>Banner</th><th>Risk</th><th>Response</th></tr></thead>
    <tbody>{ports_rows if ports_rows else '<tr><td colspan="5" style="text-align:center;color:#666">No open ports found</td></tr>'}</tbody>
  </table>
</div>

{subdomain_section}

<div class="footer">
  NetAudit v1.0 · Scan started {result.scan_start} · Completed {result.scan_end}<br>
  Built by Grishab Mishra · For authorized use only
</div>
</body>
</html>"""

    fname = os.path.join(output_dir, f"netaudit_{result.ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
    with open(fname, "w") as f:
        f.write(html)
    return fname
