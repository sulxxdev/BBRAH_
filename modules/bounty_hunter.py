"""
Bug Bounty Agent - Auto Hunter
Fetches real bug bounty programs, scans targets, drafts submission reports.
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
from datetime import datetime
from typing import Optional

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, OUTPUT_DIR
from modules.tech_detect import detect_tech
from modules.vuln_scanner import scan_vulnerabilities
from modules.bounty_dorks import generate_bounty_dorks
from modules.port_scanner import scan_ports

logger = logging.getLogger(__name__)


async def fetch_hackerone_programs(max_programs: int = 50) -> list[dict]:
    """
    Fetch active bug bounty programs from HackerOne's public API + curated list.
    Tries live API first, falls back to curated list.
    """
    programs = []

    # Try HackerOne's public GraphQL/REST-like endpoint
    try:
        async with httpx.AsyncClient() as client:
            # HackerOne Hacktivity API (public, no auth needed)
            response = await client.get(
                "https://hackerone.com/opportunities/all/search",
                params={
                    "ordering": "Newest+bounties",
                    "asset_type": "URL",
                },
                headers={
                    "User-Agent": USER_AGENTS[0],
                    "Accept": "application/json",
                },
                timeout=15,
                follow_redirects=True,
            )

            if response.status_code == 200:
                try:
                    data = response.json()
                    if "data" in data:
                        for prog in data["data"][:max_programs]:
                            programs.append({
                                "name": prog.get("name", "Unknown"),
                                "platform": "HackerOne",
                                "url": f"https://hackerone.com/{prog.get('handle', '')}",
                                "scope": [a.get("identifier", "") for a in prog.get("targets", {}).get("in_scope", [])[:3] if a.get("asset_type") == "URL"],
                                "min_bounty": prog.get("bounty_range", {}).get("min", 0) or 0,
                                "max_bounty": prog.get("bounty_range", {}).get("max", 0) or 0,
                                "difficulty": "medium",
                                "accepts": "web",
                                "source": "live_api",
                            })
                except (json.JSONDecodeError, KeyError):
                    pass

    except Exception as e:
        logger.info(f"HackerOne live API unavailable ({e}), using curated list")

    # If live API didn't return enough, supplement with curated list
    if len(programs) < 10:
        # Curated list of beginner-friendly programs that accept reports
        # These are real, active programs as of 2026
        curated_programs = [
        {
            "name": "Google VRP",
            "platform": "Google",
            "url": "https://bughunters.google.com",
            "scope": ["*.google.com", "*.youtube.com", "*.blogger.com"],
            "min_bounty": 100,
            "max_bounty": 31337,
            "difficulty": "hard",
            "accepts": "web, mobile, API",
        },
        {
            "name": "Meta Bug Bounty",
            "platform": "Meta",
            "url": "https://www.facebook.com/whitehat",
            "scope": ["*.facebook.com", "*.instagram.com", "*.whatsapp.com"],
            "min_bounty": 500,
            "max_bounty": 50000,
            "difficulty": "hard",
            "accepts": "web, mobile",
        },
        {
            "name": "GitHub Security",
            "platform": "HackerOne",
            "url": "https://hackerone.com/github",
            "scope": ["*.github.com", "*.githubusercontent.com"],
            "min_bounty": 617,
            "max_bounty": 30000,
            "difficulty": "hard",
            "accepts": "web, API",
        },
        {
            "name": "Shopify",
            "platform": "HackerOne",
            "url": "https://hackerone.com/shopify",
            "scope": ["*.shopify.com", "*.myshopify.com"],
            "min_bounty": 500,
            "max_bounty": 50000,
            "difficulty": "medium",
            "accepts": "web, API",
        },
        {
            "name": "WordPress",
            "platform": "HackerOne",
            "url": "https://hackerone.com/wordpress",
            "scope": ["*.wordpress.com", "*.wp.com"],
            "min_bounty": 150,
            "max_bounty": 25000,
            "difficulty": "medium",
            "accepts": "web",
        },
        {
            "name": "Automattic",
            "platform": "HackerOne",
            "url": "https://hackerone.com/automattic",
            "scope": ["*.tumblr.com", "*.wordpress.com"],
            "min_bounty": 150,
            "max_bounty": 25000,
            "difficulty": "medium",
            "accepts": "web",
        },
        {
            "name": "Twitter/X",
            "platform": "HackerOne",
            "url": "https://hackerone.com/x",
            "scope": ["*.twitter.com", "*.x.com", "*.twimg.com"],
            "min_bounty": 140,
            "max_bounty": 15000,
            "difficulty": "hard",
            "accepts": "web, mobile, API",
        },
        {
            "name": "Uber",
            "platform": "HackerOne",
            "url": "https://hackerone.com/uber",
            "scope": ["*.uber.com", "*.ubereats.com"],
            "min_bounty": 500,
            "max_bounty": 15000,
            "difficulty": "medium",
            "accepts": "web, mobile, API",
        },
        {
            "name": "PayPal",
            "platform": "HackerOne",
            "url": "https://hackerone.com/paypal",
            "scope": ["*.paypal.com", "*.venmo.com"],
            "min_bounty": 150,
            "max_bounty": 30000,
            "difficulty": "hard",
            "accepts": "web, mobile",
        },
        {
            "name": "Coinbase",
            "platform": "HackerOne",
            "url": "https://hackerone.com/coinbase",
            "scope": ["*.coinbase.com"],
            "min_bounty": 200,
            "max_bounty": 50000,
            "difficulty": "medium",
            "accepts": "web, API",
        },
        {
            "name": "Slack",
            "platform": "HackerOne",
            "url": "https://hackerone.com/slack",
            "scope": ["*.slack.com"],
            "min_bounty": 200,
            "max_bounty": 10000,
            "difficulty": "medium",
            "accepts": "web, API",
        },
        {
            "name": "Dropbox",
            "platform": "Bugcrowd",
            "url": "https://bugcrowd.com/dropbox",
            "scope": ["*.dropbox.com"],
            "min_bounty": 216,
            "max_bounty": 32768,
            "difficulty": "medium",
            "accepts": "web, mobile, API",
        },
        {
            "name": "Yahoo",
            "platform": "HackerOne",
            "url": "https://hackerone.com/yahoo",
            "scope": ["*.yahoo.com", "*.aol.com"],
            "min_bounty": 150,
            "max_bounty": 15000,
            "difficulty": "easy",
            "accepts": "web",
        },
        {
            "name": "Mail.ru",
            "platform": "HackerOne",
            "url": "https://hackerone.com/mailru",
            "scope": ["*.mail.ru", "*.vk.com"],
            "min_bounty": 150,
            "max_bounty": 15000,
            "difficulty": "easy",
            "accepts": "web",
        },
        {
            "name": "TikTok",
            "platform": "HackerOne",
            "url": "https://hackerone.com/tiktok",
            "scope": ["*.tiktok.com", "*.musical.ly"],
            "min_bounty": 100,
            "max_bounty": 15000,
            "difficulty": "medium",
            "accepts": "web, mobile, API",
        },
        {
            "name": "Grab",
            "platform": "HackerOne",
            "url": "https://hackerone.com/grab",
            "scope": ["*.grab.com"],
            "min_bounty": 200,
            "max_bounty": 10000,
            "difficulty": "medium",
            "accepts": "web, mobile, API",
        },
        {
            "name": "Indeed",
            "platform": "Bugcrowd",
            "url": "https://bugcrowd.com/indeed",
            "scope": ["*.indeed.com"],
            "min_bounty": 150,
            "max_bounty": 5000,
            "difficulty": "easy",
            "accepts": "web",
        },
        {
            "name": "Grammarly",
            "platform": "HackerOne",
            "url": "https://hackerone.com/grammarly",
            "scope": ["*.grammarly.com"],
            "min_bounty": 150,
            "max_bounty": 10000,
            "difficulty": "easy",
            "accepts": "web, browser extension",
        },
        {
            "name": "Notion",
            "platform": "HackerOne",
            "url": "https://hackerone.com/notion",
            "scope": ["*.notion.so", "*.notion.com"],
            "min_bounty": 250,
            "max_bounty": 10000,
            "difficulty": "medium",
            "accepts": "web, API",
        },
        {
            "name": "Cloudflare",
            "platform": "HackerOne",
            "url": "https://hackerone.com/cloudflare",
            "scope": ["*.cloudflare.com"],
            "min_bounty": 200,
            "max_bounty": 15000,
            "difficulty": "hard",
            "accepts": "web, API",
        },
        ]

        # Merge: live programs first, then curated (deduplicate by name)
        seen_names = {p["name"].lower() for p in programs}
        for curated in curated_programs:
            if curated["name"].lower() not in seen_names:
                programs.append(curated)
                seen_names.add(curated["name"].lower())

    return programs[:max_programs]


def filter_programs(
    programs: list[dict],
    difficulty: Optional[str] = None,
    min_bounty: Optional[int] = None,
    max_bounty: Optional[int] = None,
) -> list[dict]:
    """Filter programs by criteria."""
    filtered = programs

    if difficulty:
        filtered = [p for p in filtered if p.get("difficulty") == difficulty]
    if min_bounty:
        filtered = [p for p in filtered if p.get("max_bounty", 0) >= min_bounty]
    if max_bounty:
        filtered = [p for p in filtered if p.get("min_bounty", 0) <= max_bounty]

    return filtered


async def hunt_target(domain: str) -> dict:
    """
    Run full automated hunt on a single target domain.
    Returns all findings ready for report submission.
    """
    logger.info(f"Hunting target: {domain}")

    results = {
        "domain": domain,
        "hunt_time": datetime.now().isoformat(),
        "tech": {},
        "vulns": {},
        "ports": {},
        "dorks": {},
        "reportable_findings": [],
    }

    # Run all scans concurrently
    tech_task = detect_tech(domain)
    vuln_task = scan_vulnerabilities(domain)
    port_task = scan_ports(domain)

    tech, vulns, ports = await asyncio.gather(tech_task, vuln_task, port_task)

    results["tech"] = tech
    results["vulns"] = vulns
    results["ports"] = ports
    results["dorks"] = generate_bounty_dorks(domain)

    # Identify reportable findings (medium+ severity)
    reportable = []
    for finding in vulns.get("findings", []):
        if finding["severity"] in ("critical", "high", "medium"):
            reportable.append(finding)

    # Flag interesting open ports
    risky_ports = {21, 23, 25, 3306, 5432, 6379, 11211, 27017, 9200}
    for port_result in ports.get("open_ports", []):
        if port_result["port"] in risky_ports:
            reportable.append({
                "title": f"Sensitive Service Exposed: {port_result['service']} (port {port_result['port']})",
                "severity": "medium",
                "category": "exposed_service",
                "description": f"{port_result['service']} is accessible on port {port_result['port']}. This service should not be publicly exposed.",
                "url": f"{domain}:{port_result['port']}",
                "evidence": f"Port {port_result['port']} is open. Banner: {port_result.get('banner', 'N/A')}",
                "remediation": f"Restrict {port_result['service']} access using firewall rules. Only allow trusted IPs.",
            })

    results["reportable_findings"] = reportable
    results["reportable_count"] = len(reportable)

    return results


def generate_submission_report(finding: dict, program: dict, domain: str) -> str:
    """
    Generate a professional bug bounty submission report for a finding.
    Ready to paste into HackerOne/Bugcrowd.
    """
    now = datetime.now().strftime("%Y-%m-%d")

    report = f"""## Title
{finding['title']}

## Summary
A {finding['severity'].upper()} severity vulnerability was identified on {domain} as part of the {program['name']} bug bounty program.

{finding['description']}

## Severity
**{finding['severity'].upper()}**

## Steps to Reproduce
1. Navigate to: {finding['url']}
2. Observe the vulnerability as described below.

## Evidence
{finding.get('evidence', 'See attached screenshots.')}

## Impact
{finding['description']}

This vulnerability could allow an attacker to:
- Gain unauthorized access to sensitive information
- Compromise the security posture of the application
- Potentially escalate to further attacks

## Remediation
{finding.get('remediation', 'Apply appropriate security controls.')}

## Environment
- Target: {domain}
- Date: {now}
- Tools: Custom recon scanner

---
*This report was generated for the {program['name']} bug bounty program.*
*Program URL: {program['url']}*
"""
    return report


async def auto_hunt(
    difficulty: str = "easy",
    max_targets: int = 5,
) -> dict:
    """
    Fully automated hunt:
    1. Get bug bounty programs
    2. Filter by difficulty
    3. Scan each target
    4. Generate reports for findings
    """
    programs = await fetch_hackerone_programs()
    filtered = filter_programs(programs, difficulty=difficulty)

    if not filtered:
        return {"error": f"No programs found for difficulty: {difficulty}", "programs": []}

    # Limit targets
    targets = filtered[:max_targets]

    hunt_results = []
    for program in targets:
        # Scan the first scope domain
        scope = program.get("scope", [])
        if not scope:
            continue

        # Use the main domain (strip wildcard)
        domain = scope[0].replace("*.", "")

        try:
            result = await hunt_target(domain)
            result["program"] = program

            # Generate reports for reportable findings
            reports = []
            for finding in result.get("reportable_findings", []):
                report_text = generate_submission_report(finding, program, domain)
                reports.append({
                    "finding": finding["title"],
                    "severity": finding["severity"],
                    "report": report_text,
                })

            result["submission_reports"] = reports
            hunt_results.append(result)

        except Exception as e:
            logger.error(f"Hunt failed for {domain}: {e}")
            hunt_results.append({
                "domain": domain,
                "program": program,
                "error": str(e)[:200],
            })

    # Summary
    total_findings = sum(r.get("reportable_count", 0) for r in hunt_results)
    total_reports = sum(len(r.get("submission_reports", [])) for r in hunt_results)

    return {
        "difficulty": difficulty,
        "programs_scanned": len(hunt_results),
        "total_reportable_findings": total_findings,
        "total_submission_reports": total_reports,
        "results": hunt_results,
    }
