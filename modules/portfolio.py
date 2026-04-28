"""
Bug Bounty Agent - Portfolio Builder
Generate a portfolio page showcasing your findings.
Turn scan results into proof of skills for clients.
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

OUTPUT_DIR = Path(__file__).parent.parent / "output"
DATA_DIR = Path(__file__).parent.parent / "data"


def build_portfolio(hunter_name: str = "Security Researcher", output_path: str = None) -> str:
    """Build a portfolio HTML page from all scan history."""

    # Gather data from all reports
    reports = []
    if OUTPUT_DIR.exists():
        for f in sorted(OUTPUT_DIR.glob("bughunt_*.json"), reverse=True):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                reports.append(data)
            except Exception:
                pass

    # Aggregate stats
    total_findings = sum(r.get("total_findings", 0) for r in reports)
    total_targets = len(set(r.get("domain", "") for r in reports))
    total_critical = sum(len(r.get("critical", [])) for r in reports)
    total_high = sum(len(r.get("high", [])) for r in reports)

    # Unique vuln types found
    vuln_types = set()
    for r in reports:
        for f in r.get("findings", []):
            vuln_types.add(f.get("type", ""))

    # Skills derived from findings
    skill_map = {
        "XSS": "Cross-Site Scripting",
        "SQL": "SQL Injection",
        "SSRF": "Server-Side Request Forgery",
        "JWT": "JWT Security",
        "GraphQL": "GraphQL Security",
        "Upload": "File Upload Security",
        "CSRF": "CSRF Prevention",
        "XXE": "XML Security",
        "SSTI": "Template Injection",
        "NoSQL": "NoSQL Injection",
        "IDOR": "Access Control",
        "Prototype": "Prototype Pollution",
        "Race": "Race Conditions",
        "OAuth": "OAuth Security",
        "Deserialization": "Deserialization",
    }

    skills = set()
    for vt in vuln_types:
        for key, skill in skill_map.items():
            if key.lower() in vt.lower():
                skills.add(skill)

    # Target cards
    target_cards = ""
    for r in reports[:10]:
        domain = r.get("domain", "unknown")
        findings = r.get("total_findings", 0)
        crits = len(r.get("critical", []))
        highs = len(r.get("high", []))
        target_cards += f"""
        <div class="target-card">
            <h3>{domain}</h3>
            <div class="target-stats">
                <span class="crit">{crits} Critical</span>
                <span class="high">{highs} High</span>
                <span class="total">{findings} Total</span>
            </div>
        </div>"""

    # Skills pills
    skill_pills = "".join(f'<span class="skill">{s}</span>' for s in sorted(skills))

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>{hunter_name} - Security Portfolio</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ background: #0a0a1a; color: #e0e0ff; font-family: 'Segoe UI', Arial, sans-serif; }}
.hero {{ background: linear-gradient(135deg, #0d0d2b 0%, #1a1a3e 50%, #0d0d2b 100%); padding: 80px 40px; text-align: center; }}
.hero h1 {{ font-size: 42px; color: #00ffcc; margin-bottom: 10px; }}
.hero p {{ color: #8888cc; font-size: 18px; }}
.stats-bar {{ display: flex; justify-content: center; gap: 40px; margin-top: 30px; }}
.stats-bar .item {{ text-align: center; }}
.stats-bar .num {{ font-size: 36px; color: #fff; font-weight: bold; }}
.stats-bar .label {{ font-size: 12px; color: #6666aa; text-transform: uppercase; }}
.section {{ max-width: 900px; margin: 40px auto; padding: 0 20px; }}
.section h2 {{ color: #00cccc; font-size: 22px; margin-bottom: 20px; border-bottom: 2px solid #333; padding-bottom: 10px; }}
.skills {{ display: flex; flex-wrap: wrap; gap: 10px; }}
.skill {{ background: #1a1a3e; border: 1px solid #00cccc; color: #00cccc; padding: 8px 16px; border-radius: 20px; font-size: 13px; }}
.target-card {{ background: #12122a; border: 1px solid #333; border-radius: 8px; padding: 20px; margin-bottom: 15px; }}
.target-card h3 {{ color: #fff; margin-bottom: 10px; }}
.target-stats {{ display: flex; gap: 15px; }}
.target-stats span {{ padding: 4px 12px; border-radius: 4px; font-size: 12px; font-weight: bold; }}
.crit {{ background: #ff004020; color: #ff0040; border: 1px solid #ff004060; }}
.high {{ background: #ff660020; color: #ff6600; border: 1px solid #ff660060; }}
.total {{ background: #00cccc20; color: #00cccc; border: 1px solid #00cccc60; }}
.methodology {{ background: #12122a; padding: 25px; border-radius: 8px; line-height: 1.8; }}
.methodology li {{ margin: 5px 0; }}
.footer {{ text-align: center; padding: 40px; color: #444; font-size: 12px; }}
</style>
</head>
<body>
<div class="hero">
    <h1>{hunter_name}</h1>
    <p>Bug Bounty Hunter & Security Researcher</p>
    <div class="stats-bar">
        <div class="item"><div class="num">{total_targets}</div><div class="label">Targets Assessed</div></div>
        <div class="item"><div class="num">{total_findings}</div><div class="label">Vulnerabilities Found</div></div>
        <div class="item"><div class="num">{total_critical}</div><div class="label">Critical Bugs</div></div>
        <div class="item"><div class="num">{len(skills)}</div><div class="label">Skill Areas</div></div>
    </div>
</div>

<div class="section">
    <h2>Skills & Expertise</h2>
    <div class="skills">{skill_pills}</div>
</div>

<div class="section">
    <h2>Assessments</h2>
    {target_cards if target_cards else '<p style="color:#666">No assessments yet. Run your first scan!</p>'}
</div>

<div class="section">
    <h2>Methodology</h2>
    <div class="methodology">
        <ul>
            <li>Automated + manual reconnaissance (Wayback, CT logs, GitHub recon)</li>
            <li>WAF fingerprinting with adaptive bypass payload selection</li>
            <li>Context-aware injection testing (XSS, SQLi, SSTI, NoSQL, XXE)</li>
            <li>Authentication flow analysis (JWT, OAuth, 2FA, password reset)</li>
            <li>Business logic testing (payment manipulation, race conditions, IDOR)</li>
            <li>Infrastructure assessment (SSRF, subdomain takeover, deserialization)</li>
            <li>CVSS 3.1 scoring with business impact analysis</li>
            <li>Professional reporting with remediation guidance</li>
        </ul>
    </div>
</div>

<div class="footer">
    Generated by Bug Bounty Agent v1.0 | {datetime.now().strftime('%B %Y')}
</div>
</body>
</html>"""

    if not output_path:
        output_path = str(OUTPUT_DIR / "portfolio.html")

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fp:
        fp.write(html)

    return output_path
