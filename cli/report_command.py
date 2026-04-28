"""
BBRAH Report Generation Command
================================
Generates detailed reports with verified findings only.
Supports multiple formats: Markdown, JSON, HTML.
"""

import click
import json
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from modules.learning_core import BrainCore

console = Console()

@click.command()
@click.option('--format', '-f', type=click.Choice(['markdown', 'json', 'html']), default='markdown', help='Output format')
@click.option('--output', '-o', help='Output file path (default: stdout)')
@click.option('--target', '-t', help='Filter by target URL')
@click.option('--include-pending', is_flag=True, help='Include pending (unverified) findings')
@click.option('--include-fp', is_flag=True, help='Include false positives')
def report(format: str, output: str, target: str, include_pending: bool, include_fp: bool):
    """
    Generate detailed vulnerability reports.
    
    By default, only includes TRUE POSITIVE findings.
    Use --include-pending to add unverified findings.
    Use --include-fp to include false positives (not recommended).
    
    Shows full details including:
    - Exact payloads used
    - Request/Response evidence
    - Injection points
    - Verification status
    """
    brain = BrainCore()
    
    # Build status filter
    statuses = ['true_positive']
    if include_pending:
        statuses.append('pending')
    if include_fp:
        statuses.append('false_positive')
    
    status_filter = ','.join(f"'{s}'" for s in statuses)
    
    # Fetch findings
    query = f"""
        SELECT f.*, t.url as target_url 
        FROM findings f
        JOIN targets t ON f.target_id = t.id
        WHERE f.status IN ({status_filter})
        {}
        ORDER BY 
            CASE f.severity 
                WHEN 'critical' THEN 1 
                WHEN 'high' THEN 2 
                WHEN 'medium' THEN 3 
                WHEN 'low' THEN 4 
                ELSE 5 
            END,
            f.created_at DESC
    """.format("AND t.url LIKE ?" if target else "")
    
    params = (f"%{target}%",) if target else ()
    brain._cursor.execute(query, params)
    findings = brain._cursor.fetchall()
    
    if not findings:
        console.print("[yellow]No findings to report![/yellow]")
        return
    
    # Generate report based on format
    if format == 'markdown':
        content = generate_markdown_report(findings, include_pending, include_fp)
    elif format == 'json':
        content = generate_json_report(findings)
    elif format == 'html':
        content = generate_html_report(findings)
    
    # Output
    if output:
        with open(output, 'w', encoding='utf-8') as f:
            f.write(content)
        console.print(f"[green]✓ Report saved to {output}[/green]")
    else:
        console.print(content)
    
    brain.close()

def generate_markdown_report(findings, include_pending: bool, include_fp: bool) -> str:
    """Generate detailed Markdown report."""
    lines = []
    lines.append("# BBRAH Security Assessment Report")
    lines.append(f"\n**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"\n**Total Findings:** {len(findings)}")
    
    # Summary table
    severity_counts = {}
    for f in findings:
        sev = f['severity']
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    lines.append("\n## Summary\n")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ['critical', 'high', 'medium', 'low', 'info']:
        if sev in severity_counts:
            lines.append(f"| {sev.upper()} | {severity_counts[sev]} |")
    
    # Detailed findings
    lines.append("\n## Detailed Findings\n")
    
    for i, f in enumerate(findings, 1):
        status_emoji = "✅" if f['status'] == 'true_positive' else ("⚠️" if f['status'] == 'pending' else "❌")
        lines.append(f"### #{i}: {f['vuln_type'].upper()} {status_emoji}")
        lines.append(f"\n**Target:** `{f['target_url']}`")
        lines.append(f"**Severity:** {f['severity'].upper()}")
        lines.append(f"**Status:** {f['status'].replace('_', ' ').title()}")
        lines.append(f"**Location:** `{f['injection_point']}`")
        
        if f.get('payload_used'):
            lines.append(f"\n#### Payload Used\n```http\n{f['payload_used']}\n```")
        
        if f.get('request_snapshot'):
            lines.append(f"\n#### Request Snapshot\n```\n{f['request_snapshot'][:1000]}{'...' if len(f.get('request_snapshot', '')) > 1000 else ''}\n```")
        
        if f.get('response_snapshot'):
            lines.append(f"\n#### Response Evidence\n```\n{f['response_snapshot'][:1000]}{'...' if len(f.get('response_snapshot', '')) > 1000 else ''}\n```")
        
        lines.append("\n---\n")
    
    return "\n".join(lines)

def generate_json_report(findings) -> str:
    """Generate JSON report with full details."""
    report_data = {
        "generated_at": datetime.now().isoformat(),
        "total_findings": len(findings),
        "findings": [dict(f) for f in findings]
    }
    return json.dumps(report_data, indent=2, default=str)

def generate_html_report(findings) -> str:
    """Generate simple HTML report."""
    html = """<!DOCTYPE html>
<html><head><title>BBRAH Security Report</title>
<style>
body { font-family: Arial, sans-serif; margin: 40px; }
.finding { border: 1px solid #ddd; padding: 20px; margin: 20px 0; border-radius: 5px; }
.critical { border-left: 5px solid red; }
.high { border-left: 5px solid orange; }
.medium { border-left: 5px solid yellow; }
.low { border-left: 5px solid blue; }
.payload { background: #f4f4f4; padding: 10px; font-family: monospace; }
</style></head><body>
<h1>BBRAH Security Assessment Report</h1>
<p>Generated: """ + datetime.now().strftime('%Y-%m-%d %H:%M:%S') + "</p>"
    
    for f in findings:
        html += f"""
<div class="finding {f['severity']}">
<h2>{f['vuln_type'].upper()} - {f['severity'].upper()}</h2>
<p><strong>Target:</strong> {f['target_url']}</p>
<p><strong>Location:</strong> {f['injection_point']}</p>
<p><strong>Status:</strong> {f['status']}</p>
"""
        if f.get('payload_used'):
            html += f"<div class='payload'><strong>Payload:</strong><br>{f['payload_used']}</div>"
        html += "</div>"
    
    html += "</body></html>"
    return html

if __name__ == '__main__':
    report()
