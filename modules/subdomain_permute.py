"""
Bug Bounty Agent - Subdomain Permutation/Mutation Engine
Generates smart subdomain candidates from known subdomains by applying
permutations, word insertions, number increments, and environment suffixes.
Like altdns / dnsgen but pure Python, zero dependencies.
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

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)

# Environment/stage words to insert
ENV_WORDS = [
    "dev", "staging", "stage", "stg", "test", "testing", "qa",
    "uat", "preprod", "pre", "prod", "production",
    "beta", "alpha", "demo", "sandbox", "lab",
    "internal", "private", "corp", "local",
    "old", "new", "legacy", "backup", "bak", "tmp",
    "v1", "v2", "v3", "api", "api2",
]

# Separators
SEPARATORS = ["-", ".", ""]

# Number suffixes
NUMBER_RANGE = range(0, 10)


def _split_subdomain(subdomain: str, base_domain: str) -> list[str]:
    """Split subdomain into its parts (excluding the base domain)."""
    if subdomain.endswith("." + base_domain):
        prefix = subdomain[: -(len(base_domain) + 1)]
    else:
        prefix = subdomain.split(".")[0]
    return [p for p in re.split(r"[-.]", prefix) if p]


def generate_permutations(known_subdomains: list[str], base_domain: str, max_output: int = 5000) -> list[str]:
    """
    Generate subdomain permutation candidates from known subdomains.
    
    Strategies:
    1. Word insertion: dev-{existing}, {existing}-staging, etc.
    2. Number mutation: api1 -> api2, api3, etc.
    3. Separator swap: dev-api -> dev.api, devapi
    4. Word swap: if we see "dev-api", try "staging-api", "test-api"
    5. Suffix/prefix increment: server1 -> server2, server3
    """
    candidates = set()

    # Extract unique words from all known subdomains
    all_words = set()
    for sub in known_subdomains:
        parts = _split_subdomain(sub, base_domain)
        all_words.update(parts)

    for sub in known_subdomains:
        parts = _split_subdomain(sub, base_domain)
        if not parts:
            continue

        prefix = sub.split("." + base_domain)[0] if base_domain in sub else sub.split(".")[0]

        # Strategy 1: Prepend/append environment words
        for word in ENV_WORDS:
            for sep in SEPARATORS:
                candidates.add(f"{word}{sep}{prefix}.{base_domain}")
                candidates.add(f"{prefix}{sep}{word}.{base_domain}")

        # Strategy 2: Number mutation
        # Find trailing numbers and increment
        num_match = re.search(r"(\d+)$", prefix)
        if num_match:
            base_prefix = prefix[: num_match.start()]
            for n in NUMBER_RANGE:
                candidates.add(f"{base_prefix}{n}.{base_domain}")

        # Also try adding numbers if none exist
        if not num_match:
            for n in range(1, 5):
                candidates.add(f"{prefix}{n}.{base_domain}")
                candidates.add(f"{prefix}-{n}.{base_domain}")

        # Strategy 3: Separator swap
        if "-" in prefix:
            # dash to dot
            candidates.add(f"{prefix.replace('-', '.')}.{base_domain}")
            # dash to nothing
            candidates.add(f"{prefix.replace('-', '')}.{base_domain}")
        if len(parts) > 1:
            for sep in SEPARATORS:
                candidates.add(f"{sep.join(parts)}.{base_domain}")

        # Strategy 4: Word swap with environment words
        for i, part in enumerate(parts):
            if part.lower() in ENV_WORDS:
                for word in ENV_WORDS:
                    if word != part.lower():
                        new_parts = parts.copy()
                        new_parts[i] = word
                        candidates.add(f"{'-'.join(new_parts)}.{base_domain}")

        # Strategy 5: Cross-pollinate words between subdomains
        for word in all_words:
            if word not in parts and len(word) > 1:
                for sep in ["-", "."]:
                    candidates.add(f"{word}{sep}{prefix}.{base_domain}")
                    candidates.add(f"{prefix}{sep}{word}.{base_domain}")

        if len(candidates) >= max_output:
            break

    # Remove known subdomains and the base domain itself
    candidates -= set(known_subdomains)
    candidates.discard(base_domain)
    candidates.discard(f".{base_domain}")

    # Clean up
    result = []
    for c in sorted(candidates):
        c = c.strip().lower()
        if c and c.endswith(f".{base_domain}") and not c.startswith(".") and ".." not in c:
            result.append(c)
        if len(result) >= max_output:
            break

    return result


async def _resolve_subdomain(domain: str, timeout: float = 5.0) -> dict | None:
    """Try to resolve a subdomain via DNS."""
    try:
        loop = asyncio.get_event_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(domain, None),
            timeout=timeout
        )
        ips = list(set(info[4][0] for info in infos))
        return {"domain": domain, "ips": ips} if ips else None
    except Exception:
        return None


async def _http_check(client: httpx.AsyncClient, domain: str) -> dict | None:
    """Quick HTTP check on a resolved subdomain."""
    for scheme in ["https", "http"]:
        try:
            resp = await client.get(
                f"{scheme}://{domain}/",
                headers={"User-Agent": USER_AGENTS[0]},
                timeout=6,
                follow_redirects=True,
            )
            title = ""
            body = resp.content.decode("utf-8", errors="replace")[:1000]
            m = re.search(r"<title>([^<]+)</title>", body, re.I)
            if m:
                title = m.group(1).strip()

            return {
                "domain": domain,
                "scheme": scheme,
                "status": resp.status_code,
                "title": title,
                "content_length": len(resp.content or b""),
            }
        except Exception:
            continue
    return None


# ──────────────────────────────────────────────
# MAIN ENTRY POINT
# ──────────────────────────────────────────────

async def hunt_subdomain_permutations(domain: str, known_subdomains: list = None,
                                       resolve: bool = True, http_check: bool = True,
                                       max_candidates: int = 2000) -> dict:
    """
    Generate and optionally resolve subdomain permutations.
    """
    results = {
        "findings": [],
        "tested": 0,
        "candidates_generated": 0,
        "resolved": [],
        "live_hosts": [],
    }

    if not known_subdomains:
        known_subdomains = [domain]

    # Generate permutations
    candidates = generate_permutations(known_subdomains, domain, max_output=max_candidates)
    results["candidates_generated"] = len(candidates)

    if not resolve:
        results["findings"].append({
            "type": "Subdomain Permutations Generated",
            "severity": "info",
            "location": domain,
            "evidence": f"Generated {len(candidates)} permutation candidates from {len(known_subdomains)} known subdomains.",
            "payload": ", ".join(candidates[:20]),
            "remediation": "Resolve these candidates to find hidden subdomains.",
            "confidence": 50,
        })
        return results

    # Resolve candidates
    sem = asyncio.Semaphore(50)  # DNS resolution can handle high concurrency

    async def resolve_with_sem(candidate: str):
        async with sem:
            return await _resolve_subdomain(candidate, timeout=5.0)

    tasks = [resolve_with_sem(c) for c in candidates]
    dns_results = await asyncio.gather(*tasks, return_exceptions=True)
    results["tested"] = len(candidates)

    resolved_domains = []
    for r in dns_results:
        if r and not isinstance(r, Exception):
            resolved_domains.append(r)

    results["resolved"] = resolved_domains

    # HTTP check on resolved domains
    if http_check and resolved_domains:
        async with httpx.AsyncClient(verify=False, timeout=8) as client:
            http_tasks = [_http_check(client, d["domain"]) for d in resolved_domains[:100]]
            http_results = await asyncio.gather(*http_tasks, return_exceptions=True)

            for hr in http_results:
                if hr and not isinstance(hr, Exception):
                    results["live_hosts"].append(hr)

    # Generate findings
    for host in results["live_hosts"]:
        severity = "medium"
        if any(kw in host["domain"] for kw in ["admin", "internal", "staging", "dev", "test",
                                                  "jenkins", "debug", "private"]):
            severity = "high"

        results["findings"].append({
            "type": "Subdomain Discovered (Permutation)",
            "severity": severity,
            "location": f"{host['scheme']}://{host['domain']}",
            "evidence": (
                f"Status: {host['status']}, Size: {host['content_length']}b"
                f"{', Title: ' + host['title'] if host['title'] else ''}"
            ),
            "payload": host["domain"],
            "remediation": "Review if this subdomain should be publicly accessible.",
            "confidence": 85,
        })

    for resolved in resolved_domains:
        if resolved["domain"] not in [h["domain"] for h in results["live_hosts"]]:
            results["findings"].append({
                "type": "Subdomain Resolves (No HTTP)",
                "severity": "info",
                "location": resolved["domain"],
                "evidence": f"DNS resolves to {', '.join(resolved['ips'][:3])} but no HTTP response.",
                "payload": resolved["domain"],
                "remediation": "Check for non-HTTP services on this host.",
                "confidence": 60,
            })

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(hunt_subdomain_permutations(target, resolve=False))
    print(f"Candidates: {result['candidates_generated']}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper()}] {f['type']}: {f['evidence'][:80]}")
