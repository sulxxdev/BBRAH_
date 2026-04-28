"""
Bug Bounty Agent - PDF Report Generator
Professional pentest-grade PDF reports. Makes you look like a firm.
Uses only stdlib (no reportlab/weasyprint needed).
Generates HTML that can be printed to PDF via browser.
"""

import json
import os
import logging
from datetime import datetime

logger = logging.getLogger(__name__)


def severity_color(sev: str) -> str:
    s = sev.lower()
    if s == "critical": return "#ff0040"
    if s == "high": return "#ff6600"
    if s == "medium": return "#ffaa00"
    if s == "low": return "#00ccff"
    return "#888888"


def severity_badge(sev: str) -> str:
    return f'<span style="background:{severity_color(sev)};color:#000;padding:2px 8px;border-radius:3px;font-weight:bold;font-size:11px">{sev.upper()}</span>'


def generate_pro_report(report_data: dict, output_path: str) -> str:
    """Generate a professional HTML report designed for PDF printing."""
    domain = report_data.get("domain", "unknown")
    findings = report_data.get("findings", [])
    timestamp = report_data.get("timestamp", datetime.now().isoformat())
    scan_date = datetime.fromisoformat(timestamp.split(".")[0]).strftime("%B %d, %Y")

    # Count severities
    sev_counts = {}
    for f in findings:
        s = f.get("severity", "info").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    total_score = sum(f.get("cvss_score", 0) for f in findings)
    avg_score = round(total_score / len(findings), 1) if findings else 0

    # Risk rating
    if sev_counts.get("critical", 0) > 0:
        risk = "CRITICAL"
        risk_color = "#ff0040"
    elif sev_counts.get("high", 0) > 2:
        risk = "HIGH"
        risk_color = "#ff6600"
    elif sev_counts.get("high", 0) > 0:
        risk = "MEDIUM-HIGH"
        risk_color = "#ff8800"
    elif sev_counts.get("medium", 0) > 0:
        risk = "MEDIUM"
        risk_color = "#ffaa00"
    else:
        risk = "LOW"
        risk_color = "#00ccff"

    # Bounty estimate
    total_bounty_low = sum(f.get("bounty_estimate", {}).get("low", 0) for f in findings)
    total_bounty_high = sum(f.get("bounty_estimate", {}).get("high", 0) for f in findings)

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Security Assessment Report - {domain}</title>
<style>
@page {{ size: A4; margin: 20mm; }}
@media print {{ .no-print {{ display: none; }} .page-break {{ page-break-before: always; }} }}

* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: 'Segoe UI', Arial, sans-serif; color: #1a1a2e; background: #fff; line-height: 1.6; font-size: 13px; }}

.cover {{ background: linear-gradient(135deg, #0a0a1a 0%, #1a1a3e 50%, #0d0d2b 100%); color: #e0e0ff; padding: 80px 60px; min-height: 100vh; display: flex; flex-direction: column; justify-content: center; }}
.cover h1 {{ font-size: 36px; color: #00ffcc; margin-bottom: 10px; letter-spacing: 2px; }}
.cover h2 {{ font-size: 22px; color: #8888cc; margin-bottom: 40px; }}
.cover .meta {{ font-size: 14px; color: #6666aa; line-height: 2; }}
.cover .meta strong {{ color: #aaaaee; }}
.cover .classification {{ margin-top: 40px; padding: 15px 25px; border: 2px solid #ff0040; color: #ff0040; display: inline-block; font-weight: bold; font-size: 14px; letter-spacing: 3px; }}

.section {{ padding: 30px 40px; }}
.section h2 {{ font-size: 20px; color: #1a1a3e; border-bottom: 3px solid #00cccc; padding-bottom: 8px; margin-bottom: 20px; }}
.section h3 {{ font-size: 16px; color: #333; margin: 15px 0 8px; }}

.exec-summary {{ background: #f5f5ff; padding: 25px; border-radius: 8px; margin: 15px 0; }}
.risk-box {{ display: inline-block; padding: 10px 25px; background: {risk_color}; color: #fff; font-size: 18px; font-weight: bold; border-radius: 5px; }}

.stats-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin: 20px 0; }}
.stat-card {{ background: #f0f0f8; padding: 15px; border-radius: 8px; text-align: center; }}
.stat-card .number {{ font-size: 28px; font-weight: bold; color: #1a1a3e; }}
.stat-card .label {{ font-size: 11px; color: #666; text-transform: uppercase; letter-spacing: 1px; }}

.finding {{ border: 1px solid #ddd; border-radius: 8px; margin: 15px 0; overflow: hidden; }}
.finding-header {{ padding: 12px 20px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #eee; }}
.finding-body {{ padding: 15px 20px; }}
.finding-body p {{ margin: 8px 0; }}
.finding-body .label {{ font-weight: bold; color: #555; font-size: 11px; text-transform: uppercase; }}
.finding-body .value {{ margin-top: 3px; }}
.finding-body code {{ background: #f0f0f5; padding: 2px 6px; border-radius: 3px; font-size: 12px; }}
.finding-body .impact {{ background: #fff5f5; border-left: 3px solid #ff6600; padding: 10px 15px; margin: 10px 0; font-size: 12px; }}
.finding-body .remediation {{ background: #f0fff0; border-left: 3px solid #00cc66; padding: 10px 15px; margin: 10px 0; font-size: 12px; }}
.finding-body .cvss {{ font-family: monospace; font-size: 11px; color: #666; }}

.footer {{ text-align: center; padding: 20px; color: #999; font-size: 11px; border-top: 1px solid #eee; }}
table {{ width: 100%; border-collapse: collapse; margin: 15px 0; }}
th {{ background: #1a1a3e; color: #fff; padding: 10px; text-align: left; font-size: 12px; }}
td {{ padding: 8px 10px; border-bottom: 1px solid #eee; font-size: 12px; }}
tr:nth-child(even) {{ background: #f8f8fc; }}
</style>
</head>
<body>

<!-- COVER PAGE -->
<div class="cover">
    <h1>SECURITY ASSESSMENT REPORT</h1>
    <h2>{domain}</h2>
    <div class="meta">
        <strong>Date:</strong> {scan_date}<br>
        <strong>Assessor:</strong> Automated Bug Bounty Agent v1.0<br>
        <strong>Methodology:</strong> OWASP Testing Guide v4.2 + Custom Attack Chains<br>
        <strong>Scope:</strong> External web application penetration test<br>
        <strong>Total Findings:</strong> {len(findings)}<br>
        <strong>Overall Risk:</strong> <span style="color:{risk_color};font-weight:bold">{risk}</span><br>
        <strong>Estimated Bounty Range:</strong> ${total_bounty_low:,} - ${total_bounty_high:,} USD
    </div>
    <div class="classification">CONFIDENTIAL</div>
</div>

<!-- EXECUTIVE SUMMARY -->
<div class="section page-break">
    <h2>1. Executive Summary</h2>
    <div class="exec-summary">
        <p>A comprehensive security assessment was conducted against <strong>{domain}</strong> on {scan_date}. 
        The assessment identified <strong>{len(findings)} security findings</strong> across multiple vulnerability categories.</p>
        <p style="margin-top:15px">Overall Risk Rating: <span class="risk-box">{risk}</span></p>
    </div>

    <div class="stats-grid">
        <div class="stat-card">
            <div class="number" style="color:#ff0040">{sev_counts.get('critical', 0)}</div>
            <div class="label">Critical</div>
        </div>
        <div class="stat-card">
            <div class="number" style="color:#ff6600">{sev_counts.get('high', 0)}</div>
            <div class="label">High</div>
        </div>
        <div class="stat-card">
            <div class="number" style="color:#ffaa00">{sev_counts.get('medium', 0)}</div>
            <div class="label">Medium</div>
        </div>
        <div class="stat-card">
            <div class="number" style="color:#00ccff">{sev_counts.get('low', 0) + sev_counts.get('info', 0)}</div>
            <div class="label">Low/Info</div>
        </div>
    </div>

    <h3>Key Metrics</h3>
    <table>
        <tr><td><strong>Total Findings</strong></td><td>{len(findings)}</td></tr>
        <tr><td><strong>Average CVSS Score</strong></td><td>{avg_score}</td></tr>
        <tr><td><strong>HTTP Requests Made</strong></td><td>{report_data.get('request_log', {}).get('total_requests', 'N/A')}</td></tr>
        <tr><td><strong>Attack Chains Discovered</strong></td><td>{report_data.get('chain_count', 0)}</td></tr>
        <tr><td><strong>Estimated Bounty Range</strong></td><td>${total_bounty_low:,} - ${total_bounty_high:,} USD</td></tr>
    </table>
</div>

<!-- FINDINGS SUMMARY TABLE -->
<div class="section page-break">
    <h2>2. Findings Summary</h2>
    <table>
        <tr><th>#</th><th>Severity</th><th>CVSS</th><th>Vulnerability</th><th>Location</th></tr>
"""

    for idx, f in enumerate(findings, 1):
        sev = f.get("severity", "info")
        cvss = f.get("cvss_score", 0)
        loc = f.get("location", "")[:60]
        html += f'        <tr><td>{idx}</td><td>{severity_badge(sev)}</td><td>{cvss}</td><td>{f.get("type","")}</td><td><code>{loc}</code></td></tr>\n'

    html += """    </table>
</div>

<!-- DETAILED FINDINGS -->
<div class="section page-break">
    <h2>3. Detailed Findings</h2>
"""

    for idx, f in enumerate(findings, 1):
        sev = f.get("severity", "info")
        cvss = f.get("cvss_score", 0)
        vector = f.get("cvss_vector", "")
        impact = f.get("business_impact", "")
        bounty = f.get("bounty_estimate", {})

        html += f"""
    <div class="finding">
        <div class="finding-header" style="background:{'#fff0f0' if sev.lower() in ['critical','high'] else '#f8f8fc'}">
            <span><strong>#{idx}</strong> {severity_badge(sev)} {f.get('type','')}</span>
            <span style="font-size:16px;font-weight:bold;color:{severity_color(sev)}">{cvss}</span>
        </div>
        <div class="finding-body">
            <p class="label">Location</p>
            <p class="value"><code>{f.get('location','')}</code></p>

            <p class="label">Evidence</p>
            <p class="value">{f.get('evidence','')}</p>

            <p class="label">Payload</p>
            <p class="value"><code>{f.get('payload','')[:200]}</code></p>

            <p class="label">CVSS 3.1</p>
            <p class="cvss">{vector}</p>

            <div class="impact">
                <p class="label">Business Impact</p>
                <p>{impact}</p>
            </div>

            <div class="remediation">
                <p class="label">Remediation</p>
                <p>{f.get('remediation','')}</p>
            </div>

            <p class="label">Estimated Bounty</p>
            <p class="value">${bounty.get('low',0):,} - ${bounty.get('high',0):,} USD (Top programs: up to ${bounty.get('top',0):,})</p>
        </div>
    </div>
"""

    html += f"""
</div>

<!-- FOOTER -->
<div class="footer">
    <p>Generated by Bug Bounty Agent v1.0 | {scan_date} | {domain}</p>
    <p>This report is confidential and intended for the target organization's security team only.</p>
</div>

</body>
</html>"""

    # Write report
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fp:
        fp.write(html)

    return output_path


def _steps_to_reproduce(f: dict) -> str:
    """Build clear steps to reproduce from finding data."""
    location = f.get("location", "")
    payload  = f.get("payload", "")
    evidence = f.get("evidence", "")
    vuln     = f.get("type", "vulnerability")

    # Build steps based on what we have
    steps = []
    if location:
        method = "POST" if location.upper().startswith("POST") else "GET"
        url    = location.replace("POST ", "").replace("GET ", "").strip()
        steps.append(f"1. Send a {method} request to: {url}")
    if payload and len(payload) > 5:
        steps.append(f"2. Use payload: {payload[:300]}")
    if evidence:
        steps.append(f"3. Observe: {evidence[:200]}")
    steps.append(f"4. Confirm the {vuln} vulnerability is present in the response.")

    return "\n".join(steps) if steps else f"See description above for reproduction details."


def _impact_text(f: dict) -> str:
    """Return business impact text, falling back to a generated one if missing."""
    bi = f.get("business_impact", "")
    if bi and bi != f.get("remediation", ""):
        return bi
    # Generate from vuln type
    vuln = f.get("type", "").lower()
    if "sql" in vuln:
        return "An attacker could read, modify, or delete database records including user credentials and private data."
    if "xss" in vuln:
        return "An attacker could execute malicious scripts in users' browsers, steal session tokens, and perform actions on behalf of victims."
    if "ssrf" in vuln:
        return "An attacker could make the server send requests to internal systems, potentially accessing cloud metadata and internal services."
    if "upload" in vuln:
        return "An attacker could upload malicious files and achieve remote code execution on the server."
    if "idor" in vuln:
        return "An attacker could access or modify other users' data by manipulating object references."
    if "jwt" in vuln:
        return "An attacker could forge authentication tokens and gain unauthorized access to user accounts."
    if "backup" in vuln or "database" in vuln.lower():
        return "Sensitive database contents are publicly exposed, including potentially user credentials and private records."
    if "race" in vuln:
        return "An attacker could exploit timing vulnerabilities to perform unauthorized actions or bypass business logic."
    return f.get("remediation", "This vulnerability poses a security risk to the application and its users.")


def generate_submission_report(report_data: dict, output_path: str) -> str:
    """
    Generate a CLEAN submission report to send to companies.
    No bounty estimates. No internal CVSS vectors. No agent branding.
    Professional, minimal, exactly what bug bounty programs want.
    """
    domain = report_data.get("domain", "unknown")
    findings = report_data.get("findings", [])
    timestamp = report_data.get("timestamp", datetime.now().isoformat())
    scan_date = datetime.fromisoformat(timestamp.split(".")[0]).strftime("%B %d, %Y")

    # Only include critical and high for submission (don't spam companies with info findings)
    submit_findings = [f for f in findings if f.get("severity", "").lower() in ("critical", "high", "medium")]
    submit_findings.sort(key=lambda x: {"critical": 0, "high": 1, "medium": 2}.get(x.get("severity","").lower(), 3))

    sev_counts = {}
    for f in submit_findings:
        s = f.get("severity", "info").lower()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Security Report - {domain}</title>
<style>
@page {{ size: A4; margin: 20mm; }}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: Arial, sans-serif; color: #111; background: #fff; line-height: 1.7; font-size: 13px; }}
h1 {{ font-size: 24px; margin-bottom: 5px; }}
h2 {{ font-size: 16px; margin: 25px 0 10px; border-bottom: 2px solid #111; padding-bottom: 5px; }}
h3 {{ font-size: 14px; margin: 15px 0 5px; }}
.header {{ padding: 30px 40px; border-bottom: 3px solid #111; }}
.header p {{ color: #555; margin-top: 5px; }}
.section {{ padding: 20px 40px; }}
.finding {{ border: 1px solid #ccc; border-radius: 5px; margin: 20px 0; padding: 20px; page-break-inside: avoid; }}
.finding h3 {{ margin-top: 0; }}
.sev {{ display: inline-block; padding: 2px 10px; border-radius: 3px; font-weight: bold; font-size: 12px; color: #fff; margin-bottom: 12px; }}
.sev-critical {{ background: #cc0000; }}
.sev-high {{ background: #e65c00; }}
.sev-medium {{ background: #cc8800; }}
.label {{ font-weight: bold; font-size: 11px; color: #555; text-transform: uppercase; margin-top: 12px; }}
.value {{ margin-top: 3px; }}
code {{ background: #f4f4f4; padding: 2px 6px; border-radius: 3px; font-size: 12px; font-family: monospace; }}
pre {{ background: #f4f4f4; padding: 12px; border-radius: 5px; font-size: 11px; overflow-x: auto; margin-top: 5px; white-space: pre-wrap; }}
.impact {{ background: #fff8f0; border-left: 3px solid #e65c00; padding: 10px 15px; margin: 10px 0; }}
.fix {{ background: #f0fff0; border-left: 3px solid #007700; padding: 10px 15px; margin: 10px 0; }}
table {{ width: 100%; border-collapse: collapse; margin: 10px 0; }}
th {{ background: #111; color: #fff; padding: 8px 10px; text-align: left; font-size: 12px; }}
td {{ padding: 7px 10px; border-bottom: 1px solid #ddd; font-size: 12px; }}
.footer {{ text-align: center; padding: 20px; color: #999; font-size: 11px; border-top: 1px solid #ddd; margin-top: 30px; }}
</style>
</head>
<body>

<div class="header">
    <h1>Security Vulnerability Report</h1>
    <p><strong>Target:</strong> {domain}</p>
    <p><strong>Date:</strong> {scan_date}</p>
    <p><strong>Researcher:</strong> Yoosuf (yxosuf@gmail.com)</p>
    <p><strong>Total Findings:</strong> {len(submit_findings)} ({sev_counts.get('critical',0)} Critical, {sev_counts.get('high',0)} High, {sev_counts.get('medium',0)} Medium)</p>
</div>

<div class="section">
    <h2>Summary</h2>
    <table>
        <tr><th>Severity</th><th>Count</th></tr>
        <tr><td>Critical</td><td>{sev_counts.get('critical', 0)}</td></tr>
        <tr><td>High</td><td>{sev_counts.get('high', 0)}</td></tr>
        <tr><td>Medium</td><td>{sev_counts.get('medium', 0)}</td></tr>
    </table>
</div>

<div class="section">
    <h2>Findings</h2>
"""

    for idx, f in enumerate(submit_findings, 1):
        sev = f.get("severity", "medium").lower()
        sev_class = f"sev-{sev}"

        html += f"""
    <div class="finding">
        <h3>#{idx} — {f.get('type', 'Vulnerability')}</h3>
        <span class="sev {sev_class}">{sev.upper()}</span>

        <p class="label">Affected URL</p>
        <p class="value"><code>{f.get('location', '')}</code></p>

        <p class="label">Description</p>
        <p class="value">{f.get('evidence', '')}</p>

        <p class="label">Steps to Reproduce</p>
        <pre>{_steps_to_reproduce(f)}</pre>

        <div class="impact">
            <p class="label">Impact</p>
            <p>{_impact_text(f)}</p>
        </div>

        <div class="fix">
            <p class="label">Recommended Fix</p>
            <p>{f.get('remediation', 'Apply security best practices for this vulnerability class.')}</p>
        </div>
    </div>
"""

    html += f"""
</div>

<div class="footer">
    <p>Security Report | {domain} | {scan_date}</p>
</div>

</body>
</html>"""

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fp:
        fp.write(html)

    return output_path
