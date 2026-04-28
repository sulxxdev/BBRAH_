"""
Bug Bounty Agent - Subdomain Enumeration
Discovers subdomains using DNS bruteforce + public APIs (crt.sh, etc.)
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

from config import REQUEST_TIMEOUT, MAX_CONCURRENT, USER_AGENTS

logger = logging.getLogger(__name__)

# Common subdomain wordlist (top 200+)
COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "dns", "dns1", "dns2", "mx", "mx1", "mx2", "ntp", "ntp1",
    "admin", "administrator", "app", "apps", "api", "api2", "api3",
    "dev", "development", "staging", "stage", "stg", "test", "testing",
    "qa", "uat", "sandbox", "demo", "preview", "beta", "alpha",
    "prod", "production", "live",
    "portal", "dashboard", "panel", "console", "manage", "management",
    "login", "auth", "sso", "oauth", "identity", "id", "accounts",
    "cms", "blog", "news", "forum", "community", "support", "help",
    "docs", "doc", "documentation", "wiki", "kb", "knowledge",
    "shop", "store", "cart", "checkout", "pay", "payment", "billing",
    "cdn", "static", "assets", "media", "images", "img", "files", "upload",
    "download", "dl",
    "db", "database", "sql", "mysql", "postgres", "mongo", "redis", "elastic",
    "search", "elasticsearch",
    "git", "gitlab", "github", "bitbucket", "svn", "repo",
    "ci", "cd", "jenkins", "travis", "drone", "bamboo", "teamcity",
    "docker", "k8s", "kubernetes", "container", "registry",
    "grafana", "prometheus", "kibana", "logstash", "monitor", "monitoring",
    "nagios", "zabbix", "status", "health", "healthcheck",
    "vpn", "remote", "gateway", "proxy", "lb", "loadbalancer",
    "firewall", "waf", "ids", "ips",
    "backup", "bak", "old", "new", "temp", "tmp", "cache",
    "internal", "intranet", "extranet", "private", "public",
    "corp", "corporate", "office", "hq",
    "web", "web1", "web2", "web3", "server", "server1", "server2",
    "node", "node1", "node2", "worker", "worker1",
    "m", "mobile", "mobi",
    "secure", "ssl", "tls", "https",
    "chat", "irc", "slack", "teams", "zoom",
    "crm", "erp", "hr", "jira", "confluence", "trello",
    "analytics", "tracking", "stats", "metrics",
    "s3", "aws", "azure", "gcp", "cloud",
    "email", "newsletter", "list", "subscribe",
    "autodiscover", "autoconfig",
    "calendar", "cal", "meet", "meeting",
    "v1", "v2", "v3",
    "go", "link", "links", "redirect", "url", "r",
    "wp", "wordpress", "drupal", "joomla",
    "cpanel", "whm", "plesk", "webmin",
    "ns", "ns3", "ns4",
    "relay", "edge", "origin",
    "data", "reports", "report",
    "service", "services", "microservice",
    "socket", "ws", "websocket", "wss",
    "feed", "rss", "atom",
    "maps", "map", "geo", "location",
    "sentry", "error", "errors", "crash",
    "lab", "labs", "research",
    "partner", "partners", "vendor", "vendors",
    "client", "clients", "customer", "customers",
    "ticket", "tickets", "issue", "issues",
    "vault", "secrets", "config", "configuration",
]


async def enumerate_crtsh(domain: str) -> list[str]:
    """Query crt.sh for subdomains from SSL certificate transparency logs."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    subdomains = set()

    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(url, timeout=20, follow_redirects=True)
            if response.status_code == 200:
                data = response.json()
                for entry in data:
                    name = entry.get("name_value", "")
                    for line in name.split("\n"):
                        line = line.strip().lower()
                        if line.endswith(f".{domain}") or line == domain:
                            # Remove wildcards
                            line = line.lstrip("*.")
                            if line:
                                subdomains.add(line)
    except Exception as e:
        logger.error(f"crt.sh query failed: {e}")

    return sorted(subdomains)


async def dns_resolve(subdomain: str, sem: asyncio.Semaphore) -> Optional[dict]:
    """Try to resolve a subdomain via DNS."""
    async with sem:
        try:
            loop = asyncio.get_event_loop()
            answers = await loop.run_in_executor(
                None, lambda: dns.resolver.resolve(subdomain, "A")
            )
            ips = [str(rdata) for rdata in answers]
            return {
                "subdomain": subdomain,
                "ips": ips,
                "resolved": True,
            }
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return None
        except dns.resolver.LifetimeTimeout:
            return None
        except Exception:
            return None


async def bruteforce_subdomains(domain: str) -> list[dict]:
    """Bruteforce common subdomains via DNS resolution."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)
    candidates = [f"{sub}.{domain}" for sub in COMMON_SUBDOMAINS]

    tasks = [dns_resolve(sub, sem) for sub in candidates]
    results = await asyncio.gather(*tasks)

    return [r for r in results if r is not None]


async def enumerate_subdomains(domain: str) -> dict:
    """
    Full subdomain enumeration: crt.sh + DNS bruteforce.
    """
    logger.info(f"Starting subdomain enumeration for {domain}")

    # Run both methods concurrently
    crtsh_task = enumerate_crtsh(domain)
    brute_task = bruteforce_subdomains(domain)

    crtsh_results, brute_results = await asyncio.gather(crtsh_task, brute_task)

    # Merge results
    all_subdomains = {}

    # Add crt.sh results
    for sub in crtsh_results:
        all_subdomains[sub] = {"subdomain": sub, "source": "crt.sh", "ips": [], "resolved": False}

    # Add/update with brute results
    for result in brute_results:
        sub = result["subdomain"]
        if sub in all_subdomains:
            all_subdomains[sub]["ips"] = result["ips"]
            all_subdomains[sub]["resolved"] = True
            all_subdomains[sub]["source"] += " + dns"
        else:
            all_subdomains[sub] = {
                "subdomain": sub,
                "source": "dns_brute",
                "ips": result["ips"],
                "resolved": True,
            }

    # Resolve crt.sh-only entries
    sem = asyncio.Semaphore(MAX_CONCURRENT)
    unresolved = [s for s, d in all_subdomains.items() if not d["resolved"]]
    if unresolved:
        resolve_tasks = [dns_resolve(sub, sem) for sub in unresolved]
        resolve_results = await asyncio.gather(*resolve_tasks)
        for r in resolve_results:
            if r:
                all_subdomains[r["subdomain"]]["ips"] = r["ips"]
                all_subdomains[r["subdomain"]]["resolved"] = True

    # Sort and categorize
    resolved = sorted(
        [v for v in all_subdomains.values() if v["resolved"]],
        key=lambda x: x["subdomain"],
    )
    unresolved_list = sorted(
        [v for v in all_subdomains.values() if not v["resolved"]],
        key=lambda x: x["subdomain"],
    )

    return {
        "domain": domain,
        "total_found": len(all_subdomains),
        "resolved": len(resolved),
        "unresolved": len(unresolved_list),
        "crtsh_count": len(crtsh_results),
        "bruteforce_count": len(brute_results),
        "subdomains": resolved,
        "unresolved_subdomains": unresolved_list,
    }
