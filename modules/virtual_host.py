"""
Bug Bounty Agent - Virtual Host Discovery
Find hidden sites, staging environments, and internal apps hosted on the same IP.
Brute-forces Host header with common vhost patterns to discover hidden virtual hosts.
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
import hashlib
import logging
import socket
import urllib.parse

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)

# Prefixes to try as virtual hosts
VHOST_PREFIXES = [
    "dev", "staging", "stage", "stg", "test", "testing", "qa",
    "uat", "preprod", "pre-prod", "beta", "alpha", "demo",
    "admin", "administrator", "panel", "dashboard", "manage",
    "internal", "intranet", "private", "corp", "corporate",
    "api", "api-dev", "api-staging", "api-internal", "api-v2",
    "app", "portal", "gateway", "proxy",
    "mail", "smtp", "webmail", "email",
    "git", "gitlab", "github", "bitbucket", "svn",
    "jenkins", "ci", "cd", "build", "deploy",
    "grafana", "prometheus", "kibana", "elastic", "monitoring",
    "jira", "confluence", "wiki", "docs", "documentation",
    "vault", "secrets", "config", "consul",
    "redis", "db", "database", "mysql", "postgres", "mongo",
    "docker", "k8s", "kubernetes", "rancher",
    "vpn", "openvpn", "wireguard",
    "status", "health", "metrics", "debug",
    "old", "legacy", "backup", "archive",
    "cdn", "static", "assets", "media", "images",
    "shop", "store", "ecommerce", "payment", "billing",
    "support", "help", "helpdesk", "ticket",
    "sso", "auth", "login", "oauth", "identity",
    "sandbox", "playground", "lab",
    "www", "www2", "web", "site",
    "m", "mobile", "wap",
]

# Full domain patterns to try (without the base domain suffix)
VHOST_FULL_PATTERNS = [
    "localhost",
    "127.0.0.1",
]


def _fingerprint_response(resp: httpx.Response) -> str:
    """Create a fingerprint of a response for comparison."""
    body = resp.content[:4096] if resp.content else b""
    key = f"{resp.status_code}:{len(resp.content or b'')}:{hashlib.md5(body).hexdigest()}"
    return key


async def _resolve_ip(domain: str) -> str:
    """Resolve domain to IP."""
    try:
        loop = asyncio.get_event_loop()
        infos = await loop.getaddrinfo(domain, None)
        for info in infos:
            ip = info[4][0]
            if ":" not in ip:  # prefer IPv4
                return ip
        return infos[0][4][0] if infos else ""
    except Exception:
        return ""


async def hunt_virtual_hosts(domain: str, subdomains: list = None) -> dict:
    """
    Discover hidden virtual hosts on the same IP address.
    Uses Host header brute-forcing and response fingerprint comparison.
    """
    results = {"findings": [], "tested": 0, "discovered_vhosts": [], "target_ip": ""}

    # Resolve target IP
    ip = await _resolve_ip(domain)
    results["target_ip"] = ip
    if not ip:
        return results

    # Get baseline response (default vhost)
    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=8) as c:
            baseline_resp = await c.get(base_url, headers={"User-Agent": USER_AGENTS[0]})
    except Exception:
        base_url = f"http://{domain}"
        try:
            async with httpx.AsyncClient(verify=False, timeout=8) as c:
                baseline_resp = await c.get(base_url, headers={"User-Agent": USER_AGENTS[0]})
        except Exception:
            return results

    baseline_fp = _fingerprint_response(baseline_resp)
    baseline_len = len(baseline_resp.content or b"")

    # Get a "definitely wrong" vhost baseline (to detect default/catch-all)
    try:
        async with httpx.AsyncClient(verify=False, timeout=8) as c:
            garbage_resp = await c.get(
                base_url,
                headers={"Host": "xz9garbage-definitely-not-real.invalid", "User-Agent": USER_AGENTS[0]}
            )
        garbage_fp = _fingerprint_response(garbage_resp)
    except Exception:
        garbage_fp = ""

    # Build candidate list
    candidates = []
    parts = domain.split(".")
    base_domain = ".".join(parts[-2:]) if len(parts) >= 2 else domain

    for prefix in VHOST_PREFIXES:
        candidates.append(f"{prefix}.{base_domain}")
        if domain != base_domain:
            candidates.append(f"{prefix}.{domain}")

    for full in VHOST_FULL_PATTERNS:
        candidates.append(full)

    # Add subdomains from other recon phases
    if subdomains:
        for sub in subdomains:
            if sub not in candidates and sub != domain:
                candidates.append(sub)

    # Deduplicate
    candidates = list(dict.fromkeys(candidates))

    # Scan with concurrency
    sem = asyncio.Semaphore(MAX_CONCURRENT)
    discovered = []

    async def check_vhost(vhost: str):
        async with sem:
            try:
                # Connect to the IP but send the vhost as Host header
                # We use the base_url (which resolves to the IP) but override Host
                async with httpx.AsyncClient(verify=False, timeout=8) as c:
                    resp = await c.get(
                        base_url,
                        headers={"Host": vhost, "User-Agent": USER_AGENTS[0]},
                        timeout=8,
                    )

                fp = _fingerprint_response(resp)
                content_len = len(resp.content or b"")

                # A vhost is interesting if:
                # 1. Different from baseline (not the default page)
                # 2. Different from garbage (not a catch-all)
                # 3. Not a simple redirect or error
                if (fp != baseline_fp and fp != garbage_fp and
                        resp.status_code not in (400, 404, 502, 503) and
                        content_len > 50):

                    body_preview = resp.content.decode("utf-8", errors="replace")[:200]
                    title_match = __import__("re").search(r"<title>([^<]+)</title>", body_preview, __import__("re").I)
                    title = title_match.group(1).strip() if title_match else ""

                    return {
                        "vhost": vhost,
                        "status": resp.status_code,
                        "content_length": content_len,
                        "title": title,
                        "fingerprint": fp,
                    }
            except Exception:
                pass
            return None

    tasks = [check_vhost(c) for c in candidates]
    task_results = await asyncio.gather(*tasks, return_exceptions=True)
    results["tested"] = len(candidates)

    for r in task_results:
        if r and not isinstance(r, Exception):
            discovered.append(r)

    # Deduplicate by fingerprint
    seen_fps = set()
    for d in discovered:
        if d["fingerprint"] not in seen_fps:
            seen_fps.add(d["fingerprint"])
            results["discovered_vhosts"].append(d)

            # Determine severity
            vhost = d["vhost"]
            severity = "medium"
            if any(kw in vhost for kw in ["admin", "internal", "intranet", "private",
                                           "staging", "dev", "jenkins", "grafana",
                                           "vault", "debug", "config"]):
                severity = "high"

            results["findings"].append({
                "type": "Hidden Virtual Host Discovered",
                "severity": severity,
                "location": f"{base_url} (Host: {vhost})",
                "evidence": (
                    f"Vhost '{vhost}' returns unique content (status: {d['status']}, "
                    f"size: {d['content_length']}b"
                    f"{', title: ' + d['title'] if d['title'] else ''}). "
                    f"Different from default and catch-all responses."
                ),
                "payload": f"Host: {vhost}",
                "remediation": "Review if this vhost should be publicly accessible. Restrict to internal network if needed.",
                "confidence": 70,
            })

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(hunt_virtual_hosts(target))
    print(f"Discovered: {len(result['discovered_vhosts'])} vhosts, IP: {result['target_ip']}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper()}] {f['type']}: {f['evidence'][:80]}")
