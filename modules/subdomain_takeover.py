"""
Bug Bounty Agent - Subdomain Takeover Detection
Checks if subdomains point to unclaimed services (dangling CNAMEs).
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
from typing import Optional

import httpx
import dns.resolver

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)

# Known fingerprints for subdomain takeover
# If a CNAME points to one of these AND the response contains the error text,
# the subdomain is likely vulnerable to takeover
TAKEOVER_FINGERPRINTS = {
    "GitHub Pages": {
        "cnames": ["github.io", "github.com"],
        "error_text": "There isn't a GitHub Pages site here.",
        "severity": "high",
    },
    "Heroku": {
        "cnames": ["herokuapp.com", "herokussl.com"],
        "error_text": "No such app",
        "severity": "high",
    },
    "AWS S3": {
        "cnames": ["s3.amazonaws.com", "s3-website"],
        "error_text": "NoSuchBucket",
        "severity": "high",
    },
    "Shopify": {
        "cnames": ["myshopify.com"],
        "error_text": "Sorry, this shop is currently unavailable",
        "severity": "medium",
    },
    "Tumblr": {
        "cnames": ["tumblr.com"],
        "error_text": "There's nothing here.",
        "severity": "medium",
    },
    "Wordpress.com": {
        "cnames": ["wordpress.com"],
        "error_text": "Do you want to register",
        "severity": "medium",
    },
    "Ghost": {
        "cnames": ["ghost.io"],
        "error_text": "Domain is not configured",
        "severity": "medium",
    },
    "Surge.sh": {
        "cnames": ["surge.sh"],
        "error_text": "project not found",
        "severity": "medium",
    },
    "Fastly": {
        "cnames": ["fastly.net"],
        "error_text": "Fastly error: unknown domain",
        "severity": "high",
    },
    "Pantheon": {
        "cnames": ["pantheonsite.io"],
        "error_text": "The gods are wise",
        "severity": "medium",
    },
    "Zendesk": {
        "cnames": ["zendesk.com"],
        "error_text": "Help Center Closed",
        "severity": "medium",
    },
    "Unbounce": {
        "cnames": ["unbouncepages.com"],
        "error_text": "The requested URL was not found",
        "severity": "medium",
    },
    "Azure": {
        "cnames": ["azurewebsites.net", "cloudapp.net", "blob.core.windows.net"],
        "error_text": "Error 404",
        "severity": "high",
    },
    "Bitbucket": {
        "cnames": ["bitbucket.io"],
        "error_text": "Repository not found",
        "severity": "medium",
    },
    "Netlify": {
        "cnames": ["netlify.app", "netlify.com"],
        "error_text": "Not Found - Request ID",
        "severity": "medium",
    },
    "Fly.io": {
        "cnames": ["fly.dev"],
        "error_text": "404 Not Found",
        "severity": "medium",
    },
    "Vercel": {
        "cnames": ["vercel.app", "now.sh"],
        "error_text": "DEPLOYMENT_NOT_FOUND",
        "severity": "medium",
    },
    "Cargo Collective": {
        "cnames": ["cargocollective.com"],
        "error_text": "404 Not Found",
        "severity": "low",
    },
}


async def get_cname(subdomain: str) -> Optional[str]:
    """Resolve the CNAME record for a subdomain."""
    try:
        loop = asyncio.get_event_loop()
        answers = await loop.run_in_executor(
            None, lambda: dns.resolver.resolve(subdomain, "CNAME")
        )
        for rdata in answers:
            return str(rdata.target).rstrip(".")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        return None
    except Exception:
        return None


async def check_takeover(
    subdomain: str,
    sem: asyncio.Semaphore,
) -> Optional[dict]:
    """Check a single subdomain for potential takeover."""
    async with sem:
        cname = await get_cname(subdomain)
        if not cname:
            return None

        cname_lower = cname.lower()

        # Check if CNAME matches any known vulnerable service
        for service, fingerprint in TAKEOVER_FINGERPRINTS.items():
            cname_match = any(cn in cname_lower for cn in fingerprint["cnames"])
            if not cname_match:
                continue

            # CNAME matches -- now check if the service returns an error
            try:
                async with httpx.AsyncClient(verify=False) as client:
                    response = await client.get(
                        f"https://{subdomain}",
                        timeout=REQUEST_TIMEOUT,
                        follow_redirects=True,
                        headers={"User-Agent": USER_AGENTS[0]},
                    )

                    body = response.text.lower()
                    error_text = fingerprint["error_text"].lower()

                    if error_text in body:
                        return {
                            "subdomain": subdomain,
                            "cname": cname,
                            "service": service,
                            "severity": fingerprint["severity"],
                            "vulnerable": True,
                            "evidence": f"CNAME: {cname}, Error text: '{fingerprint['error_text']}' found in response",
                            "remediation": f"Either claim the {service} resource or remove the DNS CNAME record for {subdomain}.",
                        }

            except Exception:
                # Connection failed -- might also indicate takeover
                return {
                    "subdomain": subdomain,
                    "cname": cname,
                    "service": service,
                    "severity": "low",
                    "vulnerable": "possible",
                    "evidence": f"CNAME points to {cname} ({service}) but connection failed. May be unclaimed.",
                    "remediation": f"Verify if the {service} resource exists. If not, remove the CNAME or claim it.",
                }

        return None


async def scan_takeover(subdomains: list[str]) -> dict:
    """
    Scan a list of subdomains for takeover vulnerabilities.

    Args:
        subdomains: List of subdomain strings to check.

    Returns:
        Dictionary with vulnerable subdomains.
    """
    sem = asyncio.Semaphore(MAX_CONCURRENT)

    tasks = [check_takeover(sub, sem) for sub in subdomains]
    results = await asyncio.gather(*tasks)

    vulnerable = [r for r in results if r is not None]
    confirmed = [r for r in vulnerable if r.get("vulnerable") is True]
    possible = [r for r in vulnerable if r.get("vulnerable") == "possible"]

    return {
        "total_checked": len(subdomains),
        "vulnerable_confirmed": len(confirmed),
        "vulnerable_possible": len(possible),
        "findings": vulnerable,
        "confirmed": confirmed,
        "possible": possible,
    }
