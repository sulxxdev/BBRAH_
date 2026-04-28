"""
Bug Bounty Agent - Certificate Transparency Scanner
Find every subdomain that ever had a TLS cert issued.
Hidden staging servers, internal APIs, forgotten services.
"""

import asyncio
import logging
import re
import os
import sys

# Force UTF-8 on Windows
os.environ.setdefault("PYTHONUTF8", "1")
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import httpx

from config import REQUEST_TIMEOUT, MAX_CONCURRENT

logger = logging.getLogger(__name__)

CT_SOURCES = [
    "https://crt.sh/?q=%.{domain}&output=json",
]


async def hunt_cert_transparency(domain: str) -> dict:
    """Query certificate transparency logs for subdomains."""
    results = {"findings": [], "tested": 0, "subdomains": [], "total_certs": 0}

    async with httpx.AsyncClient(verify=False, timeout=55) as client:
        # Query crt.sh
        try:
            url = f"https://crt.sh/?q=%.{domain}&output=json"
            resp = await client.get(url)
            results["tested"] += 1

            if resp.status_code == 200:
                certs = resp.json()
                results["total_certs"] = len(certs)

                # Extract unique subdomains
                subs = set()
                for cert in certs:
                    name = cert.get("name_value", "")
                    for line in name.split("\n"):
                        line = line.strip().lower()
                        if line.endswith(f".{domain}") or line == domain:
                            if "*" not in line:
                                subs.add(line)

                results["subdomains"] = sorted(subs)

                # Look for interesting subdomains
                interesting_patterns = {
                    "staging": "Staging server found via CT logs",
                    "dev": "Development server found via CT logs",
                    "test": "Test server found via CT logs",
                    "admin": "Admin panel found via CT logs",
                    "internal": "Internal service found via CT logs",
                    "api-dev": "Dev API found via CT logs",
                    "api-staging": "Staging API found via CT logs",
                    "vpn": "VPN endpoint found via CT logs",
                    "mail": "Mail server found via CT logs",
                    "db": "Database server found via CT logs",
                    "jenkins": "Jenkins CI found via CT logs",
                    "gitlab": "GitLab found via CT logs",
                    "grafana": "Grafana dashboard found via CT logs",
                    "kibana": "Kibana dashboard found via CT logs",
                    "jira": "Jira found via CT logs",
                    "confluence": "Confluence found via CT logs",
                }

                for sub in subs:
                    prefix = sub.replace(f".{domain}", "").lower()
                    for pattern, desc in interesting_patterns.items():
                        if pattern in prefix:
                            # Report as finding without live probing (avoids nested httpx crashes)
                            results["findings"].append({
                                "type": "Interesting Subdomain (CT Logs)",
                                "severity": "medium",
                                "location": f"https://{sub}",
                                "evidence": f"{desc}. Found in certificate transparency logs. Manual verification recommended.",
                                "payload": sub,
                                "remediation": "Review if this subdomain should be publicly accessible. Restrict access to internal services.",
                            })
                            break

                if len(subs) > 0:
                    results["findings"].append({
                        "type": "Certificate Transparency Recon",
                        "severity": "info",
                        "location": domain,
                        "evidence": f"Found {len(subs)} unique subdomains from {len(certs)} certificates in CT logs.",
                        "payload": ", ".join(list(subs)[:20]),
                        "remediation": "Review all subdomains. Remove or restrict access to internal/deprecated services.",
                    })

        except Exception as e:
            logger.debug(f"CT scan: {e}")

    return results
