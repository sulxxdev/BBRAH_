"""
Bug Bounty Agent - DNS Recon Module
Zone transfer, reverse DNS, OS fingerprinting, ASN mapping, virtual hosts.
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
import socket
import struct

import httpx

from config import REQUEST_TIMEOUT, MAX_CONCURRENT

logger = logging.getLogger(__name__)


async def attempt_zone_transfer(domain: str) -> dict:
    """Attempt DNS zone transfer (AXFR). Misconfigured DNS = entire zone leaked."""
    results = {"findings": [], "tested": 0, "records": []}
    
    # Get nameservers
    try:
        import subprocess
        proc = await asyncio.create_subprocess_exec(
            "nslookup", "-type=NS", domain,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        output = stdout.decode(errors="ignore")
        results["tested"] += 1
        
        ns_servers = re.findall(r"nameserver\s*=\s*(\S+)", output, re.I)
        if not ns_servers:
            ns_servers = re.findall(r"(\S+\.(?:ns|dns)\S*)", output, re.I)
        
        # Try AXFR on each nameserver
        for ns in ns_servers[:3]:
            ns = ns.rstrip(".")
            try:
                proc2 = await asyncio.create_subprocess_exec(
                    "nslookup", "-type=AXFR", domain, ns,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                )
                stdout2, _ = await asyncio.wait_for(proc2.communicate(), timeout=15)
                output2 = stdout2.decode(errors="ignore")
                results["tested"] += 1
                
                # If we got records back, zone transfer worked
                records = re.findall(r"(\S+\.\s+\d+\s+IN\s+\w+\s+\S+)", output2)
                if len(records) > 5:
                    results["records"] = records[:50]
                    results["findings"].append({
                        "type": "DNS Zone Transfer",
                        "severity": "critical",
                        "location": f"NS: {ns}",
                        "evidence": f"Zone transfer successful on {ns}! Got {len(records)} DNS records. Entire internal network map exposed.",
                        "payload": f"nslookup -type=AXFR {domain} {ns}",
                        "remediation": "Disable zone transfers to unauthorized IPs. Configure allow-transfer ACL in DNS server.",
                    })
            except Exception:
                pass
    except Exception as e:
        logger.debug(f"Zone transfer: {e}")
    
    return results


async def reverse_dns_lookup(domain: str) -> dict:
    """Reverse DNS lookup on target IP."""
    results = {"findings": [], "tested": 0, "ptr_records": []}
    
    try:
        ip = socket.gethostbyname(domain)
        results["tested"] += 1
        
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            results["ptr_records"].append({"ip": ip, "hostname": hostname})
            results["tested"] += 1
            
            if hostname.lower() != domain.lower():
                results["findings"].append({
                    "type": "Reverse DNS Mismatch",
                    "severity": "info",
                    "location": ip,
                    "evidence": f"IP {ip} resolves to '{hostname}' (forward: {domain}). May indicate shared hosting or CDN.",
                    "payload": f"PTR {ip} = {hostname}",
                    "remediation": "Ensure PTR records match forward DNS. Review if shared hosting exposes other tenants.",
                })
        except socket.herror:
            pass
    except Exception:
        pass
    
    return results


async def virtual_host_discovery(domain: str) -> dict:
    """Discover virtual hosts on the same IP."""
    results = {"findings": [], "tested": 0, "vhosts": []}
    
    try:
        ip = socket.gethostbyname(domain)
    except Exception:
        return results
    
    # Common vhost names to test
    vhost_prefixes = [
        "admin", "api", "dev", "staging", "test", "beta", "internal",
        "mail", "webmail", "portal", "dashboard", "app", "cms",
        "blog", "shop", "store", "mobile", "m", "cdn", "static",
        "img", "images", "assets", "media", "upload", "files",
        "old", "new", "v2", "legacy", "backup",
    ]
    
    # Get baseline response for the real domain
    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
        try:
            baseline = await client.get(f"https://{domain}", follow_redirects=True)
            baseline_len = len(baseline.text)
        except Exception:
            try:
                baseline = await client.get(f"http://{domain}", follow_redirects=True)
                baseline_len = len(baseline.text)
            except Exception:
                return results
        
        for prefix in vhost_prefixes:
            vhost = f"{prefix}.{domain}"
            try:
                resp = await client.get(
                    f"https://{ip}",
                    headers={"Host": vhost},
                    follow_redirects=True,
                    timeout=5,
                )
                results["tested"] += 1
                
                # If response is different from baseline and not an error
                if resp.status_code == 200 and abs(len(resp.content.decode('utf-8', errors='replace')) - baseline_len) > 500:
                    results["vhosts"].append(vhost)
                    results["findings"].append({
                        "type": "Virtual Host Discovered",
                        "severity": "medium",
                        "location": f"https://{vhost} (IP: {ip})",
                        "evidence": f"Virtual host '{vhost}' returns different content ({len(resp.content.decode('utf-8', errors='replace'))} bytes vs baseline {baseline_len} bytes).",
                        "payload": f"Host: {vhost}",
                        "remediation": "Review if virtual host should be publicly accessible. Restrict internal vhosts.",
                    })
            except Exception:
                pass
    
    return results


async def os_fingerprint(domain: str) -> dict:
    """OS fingerprinting via TTL and server headers."""
    results = {"findings": [], "tested": 0, "os_guess": "Unknown"}
    
    try:
        ip = socket.gethostbyname(domain)
        
        # TTL-based OS detection
        import subprocess
        proc = await asyncio.create_subprocess_exec(
            "ping", "-n", "1", "-w", "3000", ip,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        output = stdout.decode(errors="ignore")
        results["tested"] += 1
        
        ttl_match = re.search(r"TTL[=:](\d+)", output, re.I)
        if ttl_match:
            ttl = int(ttl_match.group(1))
            if ttl <= 64:
                os_guess = "Linux/Unix (TTL ~64)"
            elif ttl <= 128:
                os_guess = "Windows (TTL ~128)"
            elif ttl <= 255:
                os_guess = "Network Device / Solaris (TTL ~255)"
            else:
                os_guess = f"Unknown (TTL={ttl})"
            results["os_guess"] = os_guess
        
        # Also check server header
        async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
            resp = await client.get(f"https://{domain}", follow_redirects=True)
            results["tested"] += 1
            server = resp.headers.get("server", "")
            x_powered = resp.headers.get("x-powered-by", "")
            
            if server or x_powered:
                results["findings"].append({
                    "type": "Server Information Disclosure",
                    "severity": "info",
                    "location": domain,
                    "evidence": f"OS: {results['os_guess']}. Server: {server}. X-Powered-By: {x_powered}.",
                    "payload": f"TTL + Server headers",
                    "remediation": "Remove Server and X-Powered-By headers. They help attackers fingerprint your stack.",
                })
    except Exception as e:
        logger.debug(f"OS fingerprint: {e}")
    
    return results


async def asn_lookup(domain: str) -> dict:
    """ASN and IP range discovery."""
    results = {"findings": [], "tested": 0, "asn": None, "ip_range": None}
    
    try:
        ip = socket.gethostbyname(domain)
        
        # Query Team Cymru for ASN info (free, public)
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            # Use ip-api.com (free, no key needed)
            resp = await client.get(f"http://ip-api.com/json/{ip}")
            results["tested"] += 1
            
            if resp.status_code == 200:
                data = resp.json()
                results["asn"] = data.get("as", "")
                results["ip_range"] = data.get("query", ip)
                org = data.get("org", "")
                isp = data.get("isp", "")
                country = data.get("country", "")
                
                results["findings"].append({
                    "type": "ASN/Infrastructure Information",
                    "severity": "info",
                    "location": domain,
                    "evidence": f"IP: {ip} | ASN: {results['asn']} | ISP: {isp} | Org: {org} | Country: {country}",
                    "payload": f"ip-api.com lookup on {ip}",
                    "remediation": "Review if infrastructure details should be this visible. Consider CDN/proxy to hide origin.",
                })
    except Exception as e:
        logger.debug(f"ASN lookup: {e}")
    
    return results


async def full_dns_recon(domain: str) -> dict:
    """Run all DNS recon modules."""
    zone, rdns, vhost, osf, asn = await asyncio.gather(
        attempt_zone_transfer(domain),
        reverse_dns_lookup(domain),
        virtual_host_discovery(domain),
        os_fingerprint(domain),
        asn_lookup(domain),
    )
    
    all_findings = []
    total_tested = 0
    for result in [zone, rdns, vhost, osf, asn]:
        all_findings.extend(result.get("findings", []))
        total_tested += result.get("tested", 0)
    
    return {
        "findings": all_findings,
        "tested": total_tested,
        "zone_transfer": zone,
        "reverse_dns": rdns,
        "virtual_hosts": vhost.get("vhosts", []),
        "os_guess": osf.get("os_guess", "Unknown"),
        "asn": asn.get("asn"),
    }
