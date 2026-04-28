"""
Bug Bounty Agent - Web UI & API Server
Professional dashboard on port 8001.
View reports, launch scans, track history.
"""

import asyncio
import json
import os
import sys
from datetime import datetime
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent))

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

OUTPUT_DIR = Path(__file__).parent / "output"
DATA_DIR = Path(__file__).parent / "data"


def get_reports() -> list:
    """List all scan reports."""
    reports = []
    if OUTPUT_DIR.exists():
        for f in sorted(OUTPUT_DIR.glob("bughunt_*.json"), reverse=True):
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
                reports.append({
                    "file": f.name,
                    "domain": data.get("domain", "unknown"),
                    "findings": data.get("total_findings", 0),
                    "requests": data.get("total_requests", 0),
                    "timestamp": f.stat().st_mtime,
                })
            except Exception:
                pass
    return reports


def get_report_data(filename: str) -> dict:
    """Load a specific report."""
    path = OUTPUT_DIR / filename
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"error": "Report not found"}


async def homepage(request):
    """Dashboard homepage."""
    reports = get_reports()

    # Get memory stats
    mem_stats = {}
    mem_path = DATA_DIR / "vuln_memory.json"
    if mem_path.exists():
        try:
            db = json.loads(mem_path.read_text(encoding="utf-8"))
            mem_stats = db.get("stats", {})
        except Exception:
            pass

    report_rows = ""
    for r in reports[:20]:
        ts = datetime.fromtimestamp(r["timestamp"]).strftime("%Y-%m-%d %H:%M")
        report_rows += f"""
        <tr onclick="window.location='/report/{r['file']}';" style="cursor:pointer">
            <td>{r['domain']}</td>
            <td>{r['findings']}</td>
            <td>{r['requests']}</td>
            <td>{ts}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Bug Bounty Agent - Dashboard</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ background: #0a0a1a; color: #e0e0ff; font-family: 'Consolas', 'Courier New', monospace; }}
.header {{ background: linear-gradient(90deg, #0d0d2b, #1a1a3e); padding: 20px 30px; border-bottom: 2px solid #00ffcc; }}
.header h1 {{ color: #00ffcc; font-size: 24px; letter-spacing: 2px; }}
.header p {{ color: #6666aa; font-size: 12px; margin-top: 5px; }}
.container {{ padding: 30px; max-width: 1200px; margin: 0 auto; }}
.stats {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 30px; }}
.stat {{ background: #12122a; border: 1px solid #333; border-radius: 8px; padding: 20px; text-align: center; }}
.stat .num {{ font-size: 32px; color: #00ffcc; font-weight: bold; }}
.stat .label {{ font-size: 11px; color: #6666aa; text-transform: uppercase; letter-spacing: 1px; margin-top: 5px; }}
h2 {{ color: #00cccc; margin-bottom: 15px; font-size: 18px; }}
table {{ width: 100%; border-collapse: collapse; background: #12122a; border-radius: 8px; overflow: hidden; }}
th {{ background: #1a1a3e; color: #00ffcc; padding: 12px 15px; text-align: left; font-size: 12px; text-transform: uppercase; letter-spacing: 1px; }}
td {{ padding: 10px 15px; border-bottom: 1px solid #1a1a2e; font-size: 13px; }}
tr:hover {{ background: #1a1a3e; }}
.api-section {{ margin-top: 30px; background: #12122a; padding: 20px; border-radius: 8px; }}
.api-section code {{ background: #0a0a1a; padding: 2px 8px; border-radius: 3px; color: #00ffcc; }}
a {{ color: #00cccc; text-decoration: none; }}
a:hover {{ color: #00ffcc; }}
</style>
</head>
<body>
<div class="header">
    <h1>BUG BOUNTY AGENT</h1>
    <p>v1.0 | {len(reports)} scans | {mem_stats.get('total_findings', 0)} total findings across {mem_stats.get('total_targets', 0)} targets</p>
</div>
<div class="container">
    <div class="stats">
        <div class="stat"><div class="num">{len(reports)}</div><div class="label">Total Scans</div></div>
        <div class="stat"><div class="num">{mem_stats.get('total_findings', 0)}</div><div class="label">Total Findings</div></div>
        <div class="stat"><div class="num">{mem_stats.get('total_targets', 0)}</div><div class="label">Targets</div></div>
        <div class="stat"><div class="num">{mem_stats.get('known_payloads', 0)}</div><div class="label">Known Payloads</div></div>
    </div>

    <h2>Recent Scans</h2>
    <table>
        <tr><th>Target</th><th>Findings</th><th>Requests</th><th>Date</th></tr>
        {report_rows}
    </table>

    <div class="api-section">
        <h2>API Endpoints</h2>
        <p><code>GET /api/reports</code> - List all reports</p>
        <p><code>GET /api/report/&lt;filename&gt;</code> - Get report data</p>
        <p><code>GET /api/memory</code> - Get vulnerability memory stats</p>
        <p><code>GET /api/history</code> - Get scan history</p>
        <p><code>GET /api/history/&lt;domain&gt;</code> - Get target history</p>
    </div>
</div>
</body>
</html>"""
    return HTMLResponse(html)


async def api_reports(request):
    return JSONResponse(get_reports())


async def api_report(request):
    filename = request.path_params["filename"]
    return JSONResponse(get_report_data(filename))


async def api_memory(request):
    mem_path = DATA_DIR / "vuln_memory.json"
    if mem_path.exists():
        return JSONResponse(json.loads(mem_path.read_text(encoding="utf-8")))
    return JSONResponse({"error": "No memory data yet"})


async def api_history(request):
    hist_path = DATA_DIR / "scan_history.json"
    if hist_path.exists():
        return JSONResponse(json.loads(hist_path.read_text(encoding="utf-8")))
    return JSONResponse({"error": "No history yet"})


async def api_target_history(request):
    domain = request.path_params["domain"]
    try:
        from modules.scan_history import get_target_history
        return JSONResponse(get_target_history(domain))
    except Exception as e:
        return JSONResponse({"error": str(e)})


async def report_view(request):
    """View a specific report's HTML version."""
    filename = request.path_params["filename"]
    # Find matching HTML report
    html_name = filename.replace(".json", ".html")
    # Also try PRO report
    pro_name = filename.replace("bughunt_", "report_PRO_")
    pro_path = OUTPUT_DIR / pro_name
    html_path = OUTPUT_DIR / html_name

    if pro_path.exists():
        return HTMLResponse(pro_path.read_text(encoding="utf-8"))
    elif html_path.exists():
        return HTMLResponse(html_path.read_text(encoding="utf-8"))
    else:
        data = get_report_data(filename)
        return JSONResponse(data)


routes = [
    Route("/", homepage),
    Route("/api/reports", api_reports),
    Route("/api/report/{filename}", api_report),
    Route("/api/memory", api_memory),
    Route("/api/history", api_history),
    Route("/api/history/{domain}", api_target_history),
    Route("/report/{filename}", report_view),
]

app = Starlette(routes=routes)

if __name__ == "__main__":
    import uvicorn
    print("Bug Bounty Agent Web UI starting on http://localhost:8001")
    uvicorn.run(app, host="127.0.0.1", port=8001, log_level="info")
