"""
Bug Bounty Agent - Report Generator
Generates professional HTML, Markdown, and JSON reports with CVSS scoring.

Features (from SploitScan + chaos-kitten + bountyplz):
  - Jinja2-powered HTML with interactive UI
  - CVSS base scoring with OWASP API 2023 mapping
  - Collapsible finding sections with severity badges
  - cURL and Python PoC code blocks
  - Markdown output for H1/Bugcrowd submission
  - JSON export for programmatic consumption
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Any, Dict
from dataclasses import dataclass, field, asdict

from jinja2 import Environment, FileSystemLoader, select_autoescape

from config import TEMPLATES_DIR, OUTPUT_DIR, REPORT_TITLE, REPORT_AUTHOR

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    """A structured vulnerability finding."""
    title: str
    severity: str
    category: str
    cwe_id: str = ""
    cve_id: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    owasp_category: str = ""
    description: str = ""
    impact: str = ""
    steps_to_reproduce: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    affected_url: str = ""
    affected_param: str = ""
    payload_used: str = ""
    request_snapshot: str = ""
    response_snapshot: str = ""
    curl_command: str = ""


class CVSSCalculator:
    """Simple CVSS calculator based on severity."""
    
    @staticmethod
    def compute(finding: Finding) -> Finding:
        """Compute CVSS score if not already set."""
        if finding.cvss_score > 0:
            return finding
        
        scores = {
            'critical': (9.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
            'high': (7.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'),
            'medium': (5.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'),
            'low': (3.1, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N'),
            'info': (0.0, ''),
        }
        score, vector = scores.get(finding.severity.lower(), (0.0, ''))
        finding.cvss_score = score
        finding.cvss_vector = vector
        return finding


# HTML Report Template (HackerOne-style)
H1_REPORT_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ report_title }}</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif; line-height: 1.6; max-width: 1200px; margin: 0 auto; padding: 20px; background: #f5f5f5; }
        .header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; margin-bottom: 30px; }
        .header h1 { margin: 0; font-size: 2em; }
        .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin-bottom: 30px; }
        .stat-card { background: white; padding: 20px; border-radius: 8px; text-align: center; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .stat-card.critical { border-top: 4px solid #dc3545; }
        .stat-card.high { border-top: 4px solid #fd7e14; }
        .stat-card.medium { border-top: 4px solid #ffc107; }
        .stat-card.low { border-top: 4px solid #0dcaf0; }
        .stat-card.info { border-top: 4px solid #6c757d; }
        .stat-number { font-size: 2.5em; font-weight: bold; }
        .stat-label { color: #666; font-size: 0.9em; }
        .finding { background: white; border-radius: 8px; margin-bottom: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); overflow: hidden; }
        .finding-header { padding: 15px 20px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; }
        .finding-header.critical { background: #dc3545; color: white; }
        .finding-header.high { background: #fd7e14; color: white; }
        .finding-header.medium { background: #ffc107; color: black; }
        .finding-header.low { background: #0dcaf0; color: white; }
        .finding-header.info { background: #6c757d; color: white; }
        .finding-body { padding: 20px; display: none; }
        .finding.open .finding-body { display: block; }
        .badge { display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 0.8em; font-weight: bold; margin-left: 10px; }
        .badge-cvss { background: #667eea; color: white; }
        code { background: #f4f4f4; padding: 2px 6px; border-radius: 3px; font-family: 'Courier New', monospace; }
        pre { background: #1e1e1e; color: #d4d4d4; padding: 15px; border-radius: 5px; overflow-x: auto; }
        .field { margin-bottom: 15px; }
        .field-label { font-weight: bold; color: #555; }
        details { margin-bottom: 10px; }
        summary { cursor: pointer; color: #667eea; }
    </style>
</head>
<body>
    <div class="header">
        <h1>{{ report_title }}</h1>
        <p><strong>Target:</strong> {{ target_url }} | <strong>Generated:</strong> {{ generated_at }}</p>
        <p><strong>Total Findings:</strong> {{ total_findings }}</p>
    </div>
    
    <div class="summary">
        <div class="stat-card critical">
            <div class="stat-number">{{ severity_counts.critical }}</div>
            <div class="stat-label">Critical</div>
        </div>
        <div class="stat-card high">
            <div class="stat-number">{{ severity_counts.high }}</div>
            <div class="stat-label">High</div>
        </div>
        <div class="stat-card medium">
            <div class="stat-number">{{ severity_counts.medium }}</div>
            <div class="stat-label">Medium</div>
        </div>
        <div class="stat-card low">
            <div class="stat-number">{{ severity_counts.low }}</div>
            <div class="stat-label">Low</div>
        </div>
        <div class="stat-card info">
            <div class="stat-number">{{ severity_counts.info }}</div>
            <div class="stat-label">Info</div>
        </div>
    </div>
    
    <h2>Detailed Findings</h2>
    {% for f in findings %}
    <div class="finding" onclick="this.classList.toggle('open')">
        <div class="finding-header {{ f.severity }}">
            <span><strong>#{{ loop.index }}: {{ f.title }}</strong>
                <span class="badge badge-cvss">CVSS {{ f.cvss_score }}</span>
            </span>
            <span>{{ f.cwe_id }} | {{ f.owasp_category }}</span>
        </div>
        <div class="finding-body">
            <div class="field">
                <div class="field-label">Description</div>
                <p>{{ f.description }}</p>
            </div>
            <div class="field">
                <div class="field-label">Impact</div>
                <p>{{ f.impact }}</p>
            </div>
            <div class="field">
                <div class="field-label">Affected URL</div>
                <code>{{ f.affected_url }}</code>
                {% if f.affected_param %} (Parameter: <code>{{ f.affected_param }}</code>){% endif %}
            </div>
            <details>
                <summary><strong>Steps to Reproduce</strong></summary>
                <pre>{{ f.steps_to_reproduce }}</pre>
            </details>
            {% if f.payload_used %}
            <details>
                <summary><strong>Payload Used</strong></summary>
                <pre>{{ f.payload_used }}</pre>
            </details>
            {% endif %}
            {% if f.curl_command %}
            <details>
                <summary><strong>cURL Command</strong></summary>
                <pre>{{ f.curl_command }}</pre>
            </details>
            {% endif %}
            <div class="field">
                <div class="field-label">Remediation</div>
                <p>{{ f.remediation }}</p>
            </div>
            {% if f.references %}
            <div class="field">
                <div class="field-label">References</div>
                <ul>{% for ref in f.references %}<li><a href="{{ ref }}" target="_blank">{{ ref }}</a></li>{% endfor %}</ul>
            </div>
            {% endif %}
        </div>
    </div>
    {% endfor %}
    
    <script>
        // Auto-open first finding
        document.querySelector('.finding')?.classList.add('open');
    </script>
</body>
</html>
"""

# Markdown Report Template (HackerOne/Bugcrowd ready)
H1_MARKDOWN_TEMPLATE = """# {{ report_title }}

**Target:** {{ target_url }}  
**Generated:** {{ generated_at }}  
**Total Findings:** {{ total_findings }}

## Executive Summary

| Severity | Count |
|----------|-------|
| 🔴 Critical | {{ severity_counts.critical }} |
| 🟠 High | {{ severity_counts.high }} |
| 🟡 Medium | {{ severity_counts.medium }} |
| 🔵 Low | {{ severity_counts.low }} |
| ⚪ Info | {{ severity_counts.info }} |

---

## Detailed Findings

{% for f in findings %}
### #{{ loop.index }}: {{ f.title }}

**Severity:** {{ f.severity.upper() }} | **CVSS:** {{ f.cvss_score }}  
**CWE:** {{ f.cwe_id }} | **OWASP:** {{ f.owasp_category }}

#### Description
{{ f.description }}

#### Impact
{{ f.impact }}

#### Affected Endpoint
- **URL:** `{{ f.affected_url }}`
- **Parameter:** `{{ f.affected_param }}`

#### Steps to Reproduce
{{ f.steps_to_reproduce }}

{% if f.payload_used %}
#### Payload Used
```
{{ f.payload_used }}
```
{% endif %}

{% if f.curl_command %}
#### cURL Proof-of-Concept
```bash
{{ f.curl_command }}
```
{% endif %}

#### Remediation
{{ f.remediation }}

{% if f.references %}
#### References
{% for ref in f.references %}- {{ ref }}
{% endfor %}
{% endif %}

---

{% endfor %}

*Report generated by BBRAH v1.0.0*
"""


class ReportGenerator:
    """
    Generate HackerOne-style security reports in HTML + Markdown.
    
    Features (from SploitScan + chaos-kitten + bountyplz):
      - Jinja2-powered HTML with interactive UI
      - CVSS base scoring with OWASP API 2023 mapping
      - Collapsible finding sections with severity badges
      - cURL and Python PoC code blocks
      - Markdown output for H1/Bugcrowd submission
      - JSON export for programmatic consumption
    """
    
    def __init__(self, template_dir: Optional[str] = None):
        """Jinja2 environment — pattern from SploitScan."""
        self.env = Environment(
            loader=FileSystemLoader(template_dir or "."),
            autoescape=select_autoescape(["html"]),
        )
        self.cvss = CVSSCalculator()
    
    def generate_html(self, findings: List[Finding], target_url: str,
                      report_title: str = "Vulnerability Assessment") -> str:
        """Generate interactive HTML report. Pattern: SploitScan export system."""
        # Compute CVSS for each finding
        findings = [self.cvss.compute(f) for f in findings]
        
        # Severity counts
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        
        # Render with Jinja2
        template = self.env.from_string(H1_REPORT_TEMPLATE)
        return template.render(
            report_title=report_title,
            target_url=target_url,
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"),
            total_findings=len(findings),
            findings=findings,
            severity_counts=severity_counts,
        )
    
    def generate_markdown(self, findings: List[Finding], target_url: str,
                          report_title: str = "Vulnerability Assessment") -> str:
        """Generate Markdown report for H1/Bugcrowd submission."""
        findings = [self.cvss.compute(f) for f in findings]
        
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        
        template = self.env.from_string(H1_MARKDOWN_TEMPLATE)
        return template.render(
            report_title=report_title,
            target_url=target_url,
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC"),
            total_findings=len(findings),
            findings=findings,
            severity_counts=severity_counts,
        )
    
    def generate_json(self, findings: List[Finding], target_url: str) -> str:
        """Generate JSON report for API consumers."""
        findings = [self.cvss.compute(f) for f in findings]
        
        report = {
            "meta": {
                "tool": "BBRAH",
                "version": "1.0.0",
                "generated_at": datetime.now().isoformat(),
                "target": target_url,
                "total_findings": len(findings),
            },
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity,
                    "category": f.category,
                    "cwe_id": f.cwe_id,
                    "cve_id": f.cve_id,
                    "cvss_score": f.cvss_score,
                    "cvss_vector": f.cvss_vector,
                    "owasp_category": f.owasp_category,
                    "description": f.description,
                    "impact": f.impact,
                    "steps_to_reproduce": f.steps_to_reproduce,
                    "remediation": f.remediation,
                    "references": f.references,
                    "affected_url": f.affected_url,
                    "affected_param": f.affected_param,
                    "payload_used": f.payload_used,
                }
                for f in findings
            ],
        }
        return json.dumps(report, indent=2)
    
    def save_report(self, findings: List[Finding], target_url: str,
                    output_dir: str = "bbrah_reports", prefix: str = "bbrah") -> Dict[str, str]:
        """Generate and save all report formats."""
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = f"{prefix}_{target_url.replace('://', '_').replace('/', '_')}_{timestamp}"
        
        files = {}
        for fmt, generator, ext in [
            ("html", self.generate_html, ".html"),
            ("markdown", self.generate_markdown, ".md"),
            ("json", self.generate_json, ".json"),
        ]:
            content = generator(findings, target_url)
            path = out / f"{base}{ext}"
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            files[fmt] = str(path)
        
        return files


def generate_report(scan_data: dict, filename: Optional[str] = None) -> str:
    """Generate an HTML recon report (legacy function)."""
    now = datetime.now()
    target = scan_data.get("target", "unknown")
    
    if not filename:
        safe_target = "".join(c if c.isalnum() else "_" for c in target)
        filename = f"bounty_report_{safe_target}_{now.strftime('%Y%m%d_%H%M%S')}"
    
    template_data = {
        "title": REPORT_TITLE,
        "author": REPORT_AUTHOR,
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "target": target,
        "scan_data": scan_data,
    }
    
    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), autoescape=True)
    template = env.get_template("report.html")
    html = template.render(**template_data)
    
    output_path = OUTPUT_DIR / f"{filename}.html"
    output_path.write_text(html, encoding="utf-8")
    logger.info(f"Report generated: {output_path}")
    return str(output_path)
