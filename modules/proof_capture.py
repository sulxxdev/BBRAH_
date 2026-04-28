"""
Bug Bounty Agent - Proof of Concept Capture
Captures vulnerability evidence as HTML proof files.
When a real browser is available, this can be extended with screenshot support.
"""

import os as _os, sys as _sys
_os.environ.setdefault("PYTHONUTF8", "1")
if _sys.platform == "win32":
    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        _sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


import asyncio
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS

logger = logging.getLogger(__name__)


def generate_proof_html(finding: dict, response_body: str, response_headers: dict, domain: str) -> str:
    """Generate a standalone HTML proof-of-concept file."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Escape HTML in evidence
    escaped_body = response_body[:5000].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    escaped_headers = "\n".join(f"{k}: {v}" for k, v in response_headers.items())

    # Highlight the payload in the response if present
    payload = finding.get("payload", "")
    if payload and payload in response_body:
        escaped_payload = payload.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        escaped_body = escaped_body.replace(
            escaped_payload,
            f'<mark style="background:#ff0040;color:#fff;padding:2px 4px">{escaped_payload}</mark>'
        )

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>PoC -- {finding['type']} on {domain}</title>
<style>
  body {{ background: #0a0a0f; color: #c0c0c0; font-family: 'Courier New', monospace; padding: 30px; }}
  h1 {{ color: #ff0040; font-size: 1.4em; }}
  h2 {{ color: #ff4060; font-size: 1.1em; margin-top: 25px; border-bottom: 1px solid #222; padding-bottom: 8px; }}
  .meta {{ color: #666; font-size: 0.85em; margin: 10px 0; }}
  .severity {{ display: inline-block; padding: 3px 12px; font-weight: bold; letter-spacing: 1px; }}
  .severity.critical {{ background: #ff0040; color: #fff; }}
  .severity.high {{ background: #ff4444; color: #fff; }}
  .severity.medium {{ background: #ffaa00; color: #000; }}
  .severity.low {{ background: #333; color: #aaa; }}
  .field {{ margin: 10px 0; }}
  .field-label {{ color: #ff0040; font-size: 0.8em; text-transform: uppercase; letter-spacing: 1px; }}
  .field-value {{ background: #111118; border: 1px solid #222; padding: 10px; margin-top: 5px; word-break: break-all; }}
  .code {{ background: #0a0a10; border: 1px solid #1a1a22; padding: 15px; overflow-x: auto; white-space: pre-wrap; font-size: 0.85em; max-height: 400px; overflow-y: auto; }}
  .highlight {{ background: #ff0040; color: #fff; padding: 1px 3px; }}
  .curl {{ background: #0a0a10; border: 1px solid #00ff41; padding: 10px; color: #00ff41; margin: 10px 0; }}
  mark {{ background: #ff0040; color: #fff; padding: 2px 4px; }}
  .footer {{ color: #333; font-size: 0.75em; margin-top: 40px; border-top: 1px solid #111; padding-top: 15px; }}
</style>
</head>
<body>

<h1>// PROOF OF CONCEPT</h1>
<div class="meta">Generated: {timestamp} | Target: {domain}</div>

<div class="field">
  <div class="field-label">Vulnerability</div>
  <div class="field-value">
    <span class="severity {finding['severity']}">{finding['severity'].upper()}</span>
    &nbsp; {finding['type']}
  </div>
</div>

<div class="field">
  <div class="field-label">Location</div>
  <div class="field-value">{finding['location']}</div>
</div>

<div class="field">
  <div class="field-label">Evidence</div>
  <div class="field-value">{finding['evidence']}</div>
</div>

{"<div class='field'><div class='field-label'>Payload</div><div class='field-value'><code>" + payload.replace('<', '&lt;').replace('>', '&gt;') + "</code></div></div>" if payload else ""}

<h2>// Reproduction</h2>
<div class="field-label">cURL Command</div>
<div class="curl">curl -v "{finding['location']}{payload}" -H "User-Agent: Mozilla/5.0"</div>

<h2>// Response Headers</h2>
<div class="code">{escaped_headers}</div>

<h2>// Response Body (first 5000 chars)</h2>
<div class="code">{escaped_body}</div>

<div class="footer">
  Bug Hunt Agent -- Proof of Concept Capture<br>
  This file is evidence for responsible disclosure. Do not share publicly until the vulnerability is fixed.
</div>

</body>
</html>"""
    return html


async def capture_proof(finding: dict, domain: str, output_dir: str = "output") -> Optional[str]:
    """Capture proof for a single finding by replaying the request."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    location = finding.get("location", "")
    payload = finding.get("payload", "")

    if not location:
        return None

    # Handle POST findings (location starts with "POST ")
    is_post = location.startswith("POST ")

    try:
        async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
            if is_post:
                # Extract URL from "POST https://... [field: xxx]"
                parts = location.replace("POST ", "").split(" [field:")
                url = parts[0].strip()
                field = parts[1].strip().rstrip("]") if len(parts) > 1 else "unknown"

                if not url.startswith("http"):
                    url = f"https://{domain}/{url.lstrip('/')}"

                # Send POST with payload in the field
                data = {field: payload} if payload else {}
                resp = await client.post(
                    url,
                    data=data,
                    headers={"User-Agent": USER_AGENTS[0]},
                    follow_redirects=True,
                )
            else:
                # GET request
                url = location

                # Skip non-HTTP locations (e.g. "Multiple forms", "Found in: ...")
                if not url.startswith("http"):
                    # Generate a static PoC without live capture
                    html = generate_proof_html(finding, "(No live response -- finding is conceptual or multi-location)", {}, domain)
                    safe_domain = "".join(c if c.isalnum() else "_" for c in domain)
                    safe_type = "".join(c if c.isalnum() else "_" for c in finding["type"])[:30]
                    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                    filename = f"poc_{safe_domain}_{safe_type}_{ts}.html"
                    path = Path(output_dir) / filename
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(html, encoding="utf-8")
                    return str(path)

                test_url = url
                if payload and "?" in url:
                    test_url = f"{url}{payload}"
                elif payload:
                    test_url = f"{url}?{payload}"
                else:
                    test_url = url

                resp = await client.get(
                    test_url,
                    headers={"User-Agent": USER_AGENTS[0]},
                    follow_redirects=True,
                )

            html = generate_proof_html(finding, resp.content.decode('utf-8', errors='replace'), dict(resp.headers), domain)

            safe_domain = "".join(c if c.isalnum() else "_" for c in domain)
            safe_type = "".join(c if c.isalnum() else "_" for c in finding["type"])[:30]
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"poc_{safe_domain}_{safe_type}_{ts}.html"

            path = out_dir / filename
            path.write_text(html, encoding="utf-8")
            return str(path)

    except Exception as e:
        logger.error(f"Failed to capture proof: {e}")
        return None


async def capture_all_proofs(findings: list[dict], domain: str, output_dir: str = "output") -> list[str]:
    """Capture proof for all findings."""
    paths = []
    for finding in findings:
        path = await capture_proof(finding, domain, output_dir)
        if path:
            paths.append(path)
    return paths
