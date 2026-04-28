"""
Bug Bounty Agent - Request/Response Logger
Logs every HTTP exchange for evidence and manual review.
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class RequestLogger:
    """Logs all HTTP requests and responses to a JSONL file."""

    def __init__(self, log_file: str = "output/request_log.jsonl"):
        self.log_path = Path(log_file)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.entries = []
        self.count = 0
        # Clear previous log
        self.log_path.write_text("", encoding="utf-8")

    def log(self, method: str, url: str, status: int,
            request_headers: dict = None, request_body: str = "",
            response_headers: dict = None, response_body: str = "",
            duration_ms: float = 0, finding: str = "", note: str = ""):
        """Log a single request/response pair."""
        self.count += 1
        entry = {
            "id": self.count,
            "timestamp": datetime.now().isoformat(),
            "method": method,
            "url": url,
            "status": status,
            "duration_ms": round(duration_ms, 1),
            "request_headers": request_headers or {},
            "request_body": request_body[:2000] if request_body else "",
            "response_headers": response_headers or {},
            "response_body_size": len(response_body) if response_body else 0,
            "response_body_preview": response_body[:500] if response_body else "",
            "finding": finding,
            "note": note,
        }

        self.entries.append(entry)

        # Append to file
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def log_from_response(self, resp, method: str = "GET", finding: str = "", note: str = ""):
        """Log directly from an httpx response object."""
        self.log(
            method=method,
            url=str(resp.url),
            status=resp.status_code,
            response_headers=dict(resp.headers),
            response_body=resp.content.decode('utf-8', errors='replace')[:2000] if hasattr(resp, 'text') else "",
            finding=finding,
            note=note,
        )

    def get_stats(self) -> dict:
        """Get logging statistics."""
        statuses = {}
        for e in self.entries:
            s = e["status"]
            statuses[s] = statuses.get(s, 0) + 1

        findings_count = sum(1 for e in self.entries if e["finding"])

        return {
            "total_requests": self.count,
            "status_codes": statuses,
            "requests_with_findings": findings_count,
            "log_file": str(self.log_path),
        }

    def export_for_finding(self, finding_type: str) -> list[dict]:
        """Export all requests related to a specific finding type."""
        return [e for e in self.entries if finding_type.lower() in e.get("finding", "").lower()]

    def generate_evidence_report(self, output_dir: str = "output") -> str:
        """Generate an HTML evidence report with all logged requests."""
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        stats = self.get_stats()
        rows = ""
        for e in self.entries:
            finding_badge = f'<span style="color:#ff0040">{e["finding"]}</span>' if e["finding"] else ""
            status_color = "#00ff41" if e["status"] < 400 else "#ffaa00" if e["status"] < 500 else "#ff0040"
            rows += f"""<tr>
                <td>{e['id']}</td>
                <td>{e['method']}</td>
                <td style="word-break:break-all">{e['url'][:80]}</td>
                <td style="color:{status_color}">{e['status']}</td>
                <td>{e['duration_ms']}ms</td>
                <td>{e['response_body_size']}B</td>
                <td>{finding_badge}</td>
            </tr>"""

        html = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Request Log</title>
<style>
body {{ background:#0a0a0f; color:#c0c0c0; font-family:'Courier New',monospace; padding:20px; }}
h1 {{ color:#ff0040; }} h2 {{ color:#ff4060; border-bottom:1px solid #222; padding-bottom:8px; }}
table {{ width:100%; border-collapse:collapse; font-size:0.85em; }}
th {{ text-align:left; color:#ff0040; padding:8px; border-bottom:1px solid #333; text-transform:uppercase; font-size:0.8em; }}
td {{ padding:6px 8px; border-bottom:1px solid #1a1a22; }}
tr:hover td {{ background:rgba(255,0,64,0.03); }}
.stat {{ display:inline-block; background:#111118; border:1px solid #222; padding:15px 25px; margin:5px; text-align:center; }}
.stat .num {{ font-size:1.8em; font-weight:bold; color:#fff; }}
.stat .label {{ color:#666; font-size:0.8em; text-transform:uppercase; }}
</style></head><body>
<h1>// REQUEST LOG</h1>
<p style="color:#666">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | {stats['total_requests']} requests | {stats['requests_with_findings']} with findings</p>
<div>
<div class="stat"><div class="num">{stats['total_requests']}</div><div class="label">Requests</div></div>
<div class="stat"><div class="num">{stats['requests_with_findings']}</div><div class="label">Findings</div></div>
<div class="stat"><div class="num">{len(stats['status_codes'])}</div><div class="label">Status Codes</div></div>
</div>
<h2>// All Requests</h2>
<table><tr><th>#</th><th>Method</th><th>URL</th><th>Status</th><th>Time</th><th>Size</th><th>Finding</th></tr>
{rows}</table>
<p style="color:#333;margin-top:30px">Bug Hunt Agent -- Request Logger</p>
</body></html>"""

        path = out_dir / f"request_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        path.write_text(html, encoding="utf-8")
        return str(path)
