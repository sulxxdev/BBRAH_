"""
Bug Bounty Agent - Wayback Machine Recon
Find forgotten endpoints, old API versions, deleted pages that still work.
The developers think they removed it. The Wayback Machine remembers everything.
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
import json
import logging
import re
import urllib.parse
from typing import Optional

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS

logger = logging.getLogger(__name__)


async def fetch_wayback_urls(domain: str, limit: int = 500) -> list[str]:
    """
    Pull all known URLs from the Wayback Machine CDX API.
    Uses urllib (no nested httpx client) for stability.
    """
    import urllib.request as _urlreq
    urls = set()
    cdx_url = f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit={limit}"
    try:
        req = _urlreq.Request(cdx_url, headers={"User-Agent": USER_AGENTS[0]})
        def _fetch():
            try:
                with _urlreq.urlopen(req, timeout=25) as r:
                    return r.read()
            except Exception:
                return b""
        raw_bytes = await asyncio.get_running_loop().run_in_executor(None, _fetch)
        if raw_bytes:
            raw = raw_bytes.decode("utf-8", errors="replace")
            try:
                import json as _json
                data = _json.loads(raw)
                for row in data[1:]:
                    if row and row[0]:
                        urls.add(row[0])
            except Exception:
                for line in raw.strip().split("\n")[1:]:
                    line = line.strip()
                    if line and line.startswith("http"):
                        urls.add(line)
    except BaseException:
        pass

    return list(urls)


def categorize_urls(urls: list[str], domain: str) -> dict:
    """
    Categorize wayback URLs into interesting groups.
    """
    categories = {
        "api_endpoints": [],      # /api/*, /v1/*, /v2/*
        "admin_panels": [],       # /admin*, /dashboard*, /manage*
        "config_files": [],       # .env, .config, web.config, .htaccess
        "backup_files": [],       # .bak, .old, .swp, .zip, .tar.gz, .sql
        "auth_endpoints": [],     # /login, /register, /reset, /oauth
        "upload_endpoints": [],   # /upload, /file, /import
        "debug_endpoints": [],    # /debug, /test, /phpinfo, /trace
        "old_versions": [],       # /v1/ when current is /v2/, etc.
        "interesting_params": [], # URLs with juicy query params
        "all_unique": [],         # everything
    }

    seen = set()

    for url in urls:
        # Normalize
        parsed = urllib.parse.urlparse(url)
        path = parsed.path.lower()
        query = parsed.query.lower()
        clean = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        if clean in seen:
            continue
        seen.add(clean)
        categories["all_unique"].append(url)

        # API endpoints
        if re.search(r'/(api|v[0-9]+|graphql|rest|json|xml)(/|$|\?)', path):
            categories["api_endpoints"].append(url)

        # Admin panels
        if re.search(r'/(admin|dashboard|manage|panel|control|staff|internal|backoffice)', path):
            categories["admin_panels"].append(url)

        # Config/sensitive files
        if re.search(r'\.(env|config|ini|yml|yaml|xml|conf|properties|htaccess|htpasswd)$', path):
            categories["config_files"].append(url)
        if re.search(r'/(\.env|\.git|\.svn|\.DS_Store|web\.config|phpinfo)', path):
            categories["config_files"].append(url)

        # Backup files
        if re.search(r'\.(bak|old|swp|swo|save|orig|copy|tmp|temp|backup|zip|tar|gz|rar|sql|dump|db)$', path):
            categories["backup_files"].append(url)

        # Auth endpoints
        if re.search(r'/(login|signin|signup|register|reset|forgot|password|auth|oauth|token|session|logout|sso)', path):
            categories["auth_endpoints"].append(url)

        # Upload endpoints
        if re.search(r'/(upload|file|import|attach|media|image|document|asset)', path):
            categories["upload_endpoints"].append(url)

        # Debug endpoints
        if re.search(r'/(debug|test|phpinfo|trace|info|status|health|metrics|actuator|console|profiler)', path):
            categories["debug_endpoints"].append(url)

        # Interesting query params
        if query:
            juicy_params = ["id", "user", "uid", "pid", "file", "path", "url", "redirect", "next",
                            "page", "doc", "template", "include", "src", "callback", "token", "key",
                            "secret", "password", "pass", "admin", "debug", "action", "cmd", "exec",
                            "query", "search", "q", "data", "input", "output", "download", "upload"]
            for param in juicy_params:
                if param in query:
                    categories["interesting_params"].append(url)
                    break

    return categories


async def probe_forgotten_endpoints(domain: str, wayback_urls: list[str], max_probes: int = 100) -> dict:
    """
    Test if old Wayback Machine URLs still work on the live site.
    Forgotten endpoints = goldmine for hackers.
    """
    results = {
        "alive": [],          # Still responding (200)
        "redirects": [],      # Redirecting somewhere
        "forbidden": [],      # 403 = exists but blocked (worth investigating)
        "errors": [],         # 500 = server-side errors (potential vulns)
        "total_probed": 0,
    }

    # Prioritize interesting URLs
    priority_patterns = [
        r'/(api|admin|config|\.env|\.git|backup|upload|debug|test|internal)',
        r'\.(bak|old|sql|zip|config|env|log)',
        r'[?&](id|user|file|path|url|redirect|token|key|secret|debug)=',
    ]

    def priority_score(url: str) -> int:
        score = 0
        for pattern in priority_patterns:
            if re.search(pattern, url, re.I):
                score += 10
        return score

    sorted_urls = sorted(wayback_urls, key=priority_score, reverse=True)[:max_probes]

    base_url_https = f"https://{domain}"
    base_url_http = f"http://{domain}"

    # Detect which protocol works
    async with httpx.AsyncClient(verify=False, timeout=10) as test_client:
        base_url = base_url_https
        try:
            await test_client.get(base_url_https, headers={"User-Agent": USER_AGENTS[0]})
        except Exception:
            base_url = base_url_http

    sem = asyncio.Semaphore(5)  # Gentle -- don't hammer

    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
        async def probe_one(url: str):
            async with sem:
                try:
                    # Normalize to target's current base
                    parsed = urllib.parse.urlparse(url)
                    path_and_query = parsed.path
                    if parsed.query:
                        path_and_query += f"?{parsed.query}"

                    test_url = f"{base_url}{path_and_query}"

                    resp = await client.get(
                        test_url,
                        headers={"User-Agent": USER_AGENTS[0]},
                        follow_redirects=False,
                    )
                    results["total_probed"] += 1

                    entry = {
                        "url": test_url,
                        "original_wayback": url,
                        "status": resp.status_code,
                        "size": len(resp.content.decode('utf-8', errors='replace')),
                    }

                    if resp.status_code == 200:
                        results["alive"].append(entry)
                    elif resp.status_code in (301, 302, 303, 307, 308):
                        entry["redirect_to"] = resp.headers.get("location", "")
                        results["redirects"].append(entry)
                    elif resp.status_code == 403:
                        results["forbidden"].append(entry)
                    elif resp.status_code >= 500:
                        results["errors"].append(entry)

                except Exception:
                    pass

        await asyncio.gather(*[probe_one(u) for u in sorted_urls])

    return results


async def full_wayback_recon(domain: str) -> dict:
    """Run complete Wayback Machine reconnaissance."""
    # Step 1: Pull all known URLs
    wayback_urls = await fetch_wayback_urls(domain)

    if not wayback_urls:
        return {
            "domain": domain,
            "total_wayback_urls": 0,
            "note": "No Wayback Machine data found for this domain",
        }

    # Step 2: Categorize
    categories = categorize_urls(wayback_urls, domain)

    # Step 3: Probe forgotten endpoints
    probe_results = await probe_forgotten_endpoints(domain, wayback_urls)

    findings = []

    # Report alive forgotten endpoints
    for ep in probe_results["alive"]:
        findings.append({
            "type": "Forgotten Endpoint (Wayback)",
            "severity": "medium",
            "location": ep["url"],
            "evidence": f"Old endpoint still responds (HTTP 200, {ep['size']} bytes). Found via Wayback Machine.",
            "payload": ep["original_wayback"],
            "remediation": "Review if this endpoint should still be accessible. Remove or restrict if deprecated.",
        })

    # Report 403 forbidden (exists but blocked -- worth testing bypass)
    for ep in probe_results["forbidden"]:
        findings.append({
            "type": "Blocked Endpoint (Potential Bypass)",
            "severity": "low",
            "location": ep["url"],
            "evidence": f"Endpoint returns 403 Forbidden. It EXISTS but is restricted. Try bypass techniques.",
            "payload": ep["original_wayback"],
            "remediation": "If this endpoint is deprecated, remove it entirely instead of just blocking.",
        })

    # Report 500 errors (potential vulns)
    for ep in probe_results["errors"]:
        findings.append({
            "type": "Server Error on Old Endpoint",
            "severity": "medium",
            "location": ep["url"],
            "evidence": f"Endpoint returns HTTP {ep['status']}. Server errors may indicate unhandled exceptions or misconfigurations.",
            "payload": ep["original_wayback"],
            "remediation": "Investigate the server error. Remove deprecated endpoints. Fix error handling.",
        })

    # Highlight sensitive categories
    for cat_name, cat_urls in [
        ("Backup Files", categories["backup_files"]),
        ("Config Files", categories["config_files"]),
        ("Debug Endpoints", categories["debug_endpoints"]),
    ]:
        if cat_urls:
            findings.append({
                "type": f"Wayback: {cat_name} Discovered",
                "severity": "high" if "Backup" in cat_name or "Config" in cat_name else "medium",
                "location": f"{len(cat_urls)} URLs found",
                "evidence": f"Wayback Machine reveals {len(cat_urls)} {cat_name.lower()}: {', '.join(cat_urls[:5])}",
                "payload": "",
                "remediation": f"Review and remove exposed {cat_name.lower()} from production.",
            })

    return {
        "domain": domain,
        "total_wayback_urls": len(wayback_urls),
        "categories": {k: len(v) for k, v in categories.items()},
        "api_endpoints": categories["api_endpoints"][:20],
        "admin_panels": categories["admin_panels"][:10],
        "config_files": categories["config_files"][:10],
        "backup_files": categories["backup_files"][:10],
        "auth_endpoints": categories["auth_endpoints"][:10],
        "upload_endpoints": categories["upload_endpoints"][:10],
        "debug_endpoints": categories["debug_endpoints"][:10],
        "interesting_params": categories["interesting_params"][:20],
        "probe_results": {
            "alive": len(probe_results["alive"]),
            "forbidden": len(probe_results["forbidden"]),
            "errors": len(probe_results["errors"]),
            "total_probed": probe_results["total_probed"],
        },
        "findings": findings,
    }
