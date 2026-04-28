"""
Bug Bounty Agent - ASN/IP Range Mapper
Maps a domain's full IP address space via ASN lookups.
Discovers all IP ranges owned by the target organization — expands attack surface.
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
import ipaddress
import json
import logging
import re

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS

logger = logging.getLogger(__name__)


async def _resolve_domain(domain: str) -> list[str]:
    """Resolve domain to IP addresses."""
    ips = []
    try:
        loop = asyncio.get_event_loop()
        infos = await loop.getaddrinfo(domain, None)
        ips = list(set(info[4][0] for info in infos))
    except Exception:
        pass
    return ips


async def _query_ip_to_asn(client: httpx.AsyncClient, ip: str) -> dict:
    """Query Team Cymru or similar for ASN info from an IP."""
    result = {"ip": ip, "asn": "", "asn_name": "", "prefix": "", "country": ""}

    # Try BGPView API
    try:
        resp = await client.get(f"https://api.bgpview.io/ip/{ip}", timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            prefixes = data.get("data", {}).get("prefixes", [])
            if prefixes:
                p = prefixes[0]
                result["asn"] = str(p.get("asn", {}).get("asn", ""))
                result["asn_name"] = p.get("asn", {}).get("name", "")
                result["prefix"] = p.get("prefix", "")
                result["country"] = p.get("asn", {}).get("country_code", "")
                return result
    except Exception:
        pass

    # Fallback: ip-api.com
    try:
        resp = await client.get(f"http://ip-api.com/json/{ip}?fields=as,org,isp,query", timeout=8)
        if resp.status_code == 200:
            data = resp.json()
            as_str = data.get("as", "")
            if as_str:
                asn_match = re.match(r"AS(\d+)", as_str)
                if asn_match:
                    result["asn"] = asn_match.group(1)
                    result["asn_name"] = data.get("org", data.get("isp", ""))
    except Exception:
        pass

    return result


async def _get_asn_prefixes(client: httpx.AsyncClient, asn: str) -> list[dict]:
    """Get all IP prefixes announced by an ASN."""
    prefixes = []

    try:
        resp = await client.get(f"https://api.bgpview.io/asn/{asn}/prefixes", timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            for p in data.get("data", {}).get("ipv4_prefixes", []):
                prefixes.append({
                    "prefix": p.get("prefix", ""),
                    "name": p.get("name", ""),
                    "description": p.get("description", ""),
                    "parent_prefix": p.get("parent", {}).get("prefix", ""),
                })
            for p in data.get("data", {}).get("ipv6_prefixes", []):
                prefixes.append({
                    "prefix": p.get("prefix", ""),
                    "name": p.get("name", ""),
                    "description": p.get("description", ""),
                    "ipv6": True,
                })
    except Exception:
        pass

    return prefixes


async def _get_asn_peers(client: httpx.AsyncClient, asn: str) -> list[dict]:
    """Get ASN peers and upstreams."""
    peers = []
    try:
        resp = await client.get(f"https://api.bgpview.io/asn/{asn}/peers", timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            for peer_type in ["ipv4_peers", "ipv6_peers"]:
                for p in data.get("data", {}).get(peer_type, [])[:20]:
                    peers.append({
                        "asn": str(p.get("asn", "")),
                        "name": p.get("name", ""),
                        "description": p.get("description", ""),
                    })
    except Exception:
        pass
    return peers


async def _get_org_asns(client: httpx.AsyncClient, org_name: str) -> list[dict]:
    """Search for other ASNs belonging to the same organization."""
    asns = []
    if not org_name:
        return asns

    # Use first significant word from org name for search
    search_term = org_name.split(",")[0].split("(")[0].strip()
    if len(search_term) < 3:
        return asns

    try:
        resp = await client.get(
            f"https://api.bgpview.io/search?query_term={search_term}",
            timeout=10
        )
        if resp.status_code == 200:
            data = resp.json()
            for asn_info in data.get("data", {}).get("asns", [])[:10]:
                asns.append({
                    "asn": str(asn_info.get("asn", "")),
                    "name": asn_info.get("name", ""),
                    "description": asn_info.get("description", ""),
                    "country": asn_info.get("country_code", ""),
                })
    except Exception:
        pass

    return asns


def _count_ips_in_prefix(prefix: str) -> int:
    """Count the number of IPs in a CIDR prefix."""
    try:
        net = ipaddress.ip_network(prefix, strict=False)
        return net.num_addresses
    except Exception:
        return 0


# ──────────────────────────────────────────────
# MAIN ENTRY POINT
# ──────────────────────────────────────────────

async def hunt_asn_mapping(domain: str) -> dict:
    """
    Full ASN/IP range mapping for a domain.
    Resolves IPs -> finds ASN -> maps all prefixes -> discovers org's full IP space.
    """
    results = {
        "findings": [],
        "tested": 0,
        "domain_ips": [],
        "primary_asn": {},
        "all_prefixes": [],
        "total_ips": 0,
        "org_asns": [],
        "peers": [],
    }

    # Resolve domain
    ips = await _resolve_domain(domain)
    results["domain_ips"] = ips
    if not ips:
        return results

    async with httpx.AsyncClient(
        verify=False, timeout=REQUEST_TIMEOUT,
        headers={"User-Agent": USER_AGENTS[0]},
    ) as client:

        # 1. Get ASN for each IP
        asn_results = []
        for ip in ips[:5]:
            asn_info = await _query_ip_to_asn(client, ip)
            if asn_info["asn"]:
                asn_results.append(asn_info)
            results["tested"] += 1

        if not asn_results:
            return results

        primary = asn_results[0]
        results["primary_asn"] = primary

        # 2. Get all prefixes for the ASN
        prefixes = await _get_asn_prefixes(client, primary["asn"])
        results["all_prefixes"] = prefixes
        results["tested"] += 1

        # 3. Count total IPs
        total = sum(_count_ips_in_prefix(p["prefix"]) for p in prefixes if p.get("prefix") and not p.get("ipv6"))
        results["total_ips"] = total

        # 4. Get organization's other ASNs
        org_asns = await _get_org_asns(client, primary["asn_name"])
        results["org_asns"] = org_asns
        results["tested"] += 1

        # 5. Get peers
        peers = await _get_asn_peers(client, primary["asn"])
        results["peers"] = peers[:10]
        results["tested"] += 1

        # Generate findings
        if prefixes:
            ipv4_prefixes = [p for p in prefixes if not p.get("ipv6")]
            results["findings"].append({
                "type": "ASN IP Range Mapped",
                "severity": "info",
                "location": f"AS{primary['asn']} ({primary['asn_name']})",
                "evidence": (
                    f"Domain {domain} -> {', '.join(ips[:3])} -> AS{primary['asn']} "
                    f"({primary['asn_name']}, {primary['country']}). "
                    f"{len(ipv4_prefixes)} IPv4 prefixes, {total:,} total IPs."
                ),
                "payload": ", ".join(p["prefix"] for p in ipv4_prefixes[:10]),
                "remediation": "Scan all IP ranges for exposed services and assets.",
                "confidence": 95,
            })

            # Flag large ranges (lots of attack surface)
            for p in ipv4_prefixes:
                ip_count = _count_ips_in_prefix(p["prefix"])
                if ip_count >= 256:
                    results["findings"].append({
                        "type": "Large IP Range in Scope",
                        "severity": "info",
                        "location": p["prefix"],
                        "evidence": f"{p['prefix']} ({ip_count:,} IPs). Desc: {p.get('description', p.get('name', 'N/A'))}",
                        "payload": p["prefix"],
                        "remediation": "Enumerate services across this range for additional attack surface.",
                        "confidence": 90,
                    })

        if len(org_asns) > 1:
            other_asns = [a for a in org_asns if a["asn"] != primary["asn"]]
            if other_asns:
                results["findings"].append({
                    "type": "Additional Organization ASNs",
                    "severity": "info",
                    "location": primary["asn_name"],
                    "evidence": (
                        f"Organization '{primary['asn_name']}' has {len(other_asns)} additional ASN(s): "
                        + ", ".join(f"AS{a['asn']} ({a['name']})" for a in other_asns[:5])
                    ),
                    "payload": ", ".join(f"AS{a['asn']}" for a in other_asns[:5]),
                    "remediation": "Investigate additional ASNs for in-scope assets.",
                    "confidence": 80,
                })

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(hunt_asn_mapping(target))
    print(f"ASN: {result['primary_asn']}, Prefixes: {len(result['all_prefixes'])}, Total IPs: {result['total_ips']:,}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper()}] {f['type']}: {f['evidence'][:80]}")
