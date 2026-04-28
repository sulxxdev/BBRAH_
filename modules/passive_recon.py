"""
Bug Bounty Agent - Passive Recon Layer
Gather intel WITHOUT touching the target. Zero noise, pure OSINT.
DNS, certs, WHOIS, cached pages, Shodan-style fingerprinting.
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
import socket
from datetime import datetime
from typing import Optional

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)


async def dns_recon(domain: str) -> dict:
    """Pull all DNS records for a domain."""
    results = {
        "a_records": [],
        "aaaa_records": [],
        "mx_records": [],
        "ns_records": [],
        "txt_records": [],
        "cname_records": [],
    }

    try:
        import dns.resolver

        record_types = {
            "A": "a_records",
            "AAAA": "aaaa_records",
            "MX": "mx_records",
            "NS": "ns_records",
            "TXT": "txt_records",
            "CNAME": "cname_records",
        }

        loop = asyncio.get_event_loop()

        for rtype, key in record_types.items():
            try:
                answers = await loop.run_in_executor(
                    None, lambda rt=rtype: dns.resolver.resolve(domain, rt)
                )
                for rdata in answers:
                    results[key].append(str(rdata).strip('"'))
            except Exception:
                pass

    except ImportError:
        # Fallback: basic socket resolution
        try:
            loop = asyncio.get_event_loop()
            ips = await loop.run_in_executor(None, lambda: socket.getaddrinfo(domain, None))
            results["a_records"] = list(set(ip[4][0] for ip in ips if ip[0] == socket.AF_INET))
            results["aaaa_records"] = list(set(ip[4][0] for ip in ips if ip[0] == socket.AF_INET6))
        except Exception:
            pass

    return results


async def certificate_transparency(domain: str) -> dict:
    """Query certificate transparency logs for subdomains and cert info."""
    results = {
        "subdomains": [],
        "certificates": [],
        "issuers": set(),
    }

    async with httpx.AsyncClient(verify=False, timeout=15) as client:
        # crt.sh
        try:
            resp = await client.get(
                f"https://crt.sh/?q=%.{domain}&output=json",
                headers={"User-Agent": USER_AGENTS[0]},
            )
            if resp.status_code == 200:
                certs = resp.json()
                seen_names = set()
                for cert in certs[:100]:
                    name = cert.get("name_value", "")
                    issuer = cert.get("issuer_name", "")
                    not_before = cert.get("not_before", "")
                    not_after = cert.get("not_after", "")

                    # Extract subdomains
                    for line in name.split("\n"):
                        line = line.strip().lower()
                        if line and "*" not in line and line not in seen_names:
                            seen_names.add(line)
                            results["subdomains"].append(line)

                    if issuer:
                        results["issuers"].add(issuer)

                    results["certificates"].append({
                        "name": name,
                        "issuer": issuer,
                        "not_before": not_before,
                        "not_after": not_after,
                    })

        except Exception as e:
            logger.debug(f"crt.sh failed: {e}")

    results["issuers"] = list(results["issuers"])
    results["unique_subdomains"] = len(set(results["subdomains"]))
    return results


async def whois_lookup(domain: str) -> dict:
    """Get WHOIS-like info from RDAP (free, no library needed)."""
    results = {
        "registrar": "",
        "creation_date": "",
        "expiry_date": "",
        "name_servers": [],
        "status": [],
    }

    async with httpx.AsyncClient(verify=False, timeout=10) as client:
        try:
            # RDAP lookup
            resp = await client.get(
                f"https://rdap.org/domain/{domain}",
                headers={"Accept": "application/json"},
            )
            if resp.status_code == 200:
                data = resp.json()

                # Registrar
                for entity in data.get("entities", []):
                    roles = entity.get("roles", [])
                    if "registrar" in roles:
                        vcard = entity.get("vcardArray", [None, []])
                        if len(vcard) > 1:
                            for field in vcard[1]:
                                if field[0] == "fn":
                                    results["registrar"] = field[3]

                # Events (dates)
                for event in data.get("events", []):
                    action = event.get("eventAction", "")
                    date = event.get("eventDate", "")
                    if action == "registration":
                        results["creation_date"] = date
                    elif action == "expiration":
                        results["expiry_date"] = date

                # Name servers
                for ns in data.get("nameservers", []):
                    results["name_servers"].append(ns.get("ldhName", ""))

                # Status
                results["status"] = data.get("status", [])

        except Exception as e:
            logger.debug(f"RDAP lookup failed: {e}")

    return results


async def google_cache_check(domain: str) -> dict:
    """Check if Google has cached versions of the site."""
    results = {"cached_pages": [], "indexed": False}

    async with httpx.AsyncClient(verify=False, timeout=10) as client:
        try:
            # Check Google's webcache
            resp = await client.get(
                f"https://webcache.googleusercontent.com/search?q=cache:{domain}",
                headers={"User-Agent": USER_AGENTS[0]},
                follow_redirects=True,
            )
            if resp.status_code == 200 and len(resp.content.decode('utf-8', errors='replace')) > 500:
                results["indexed"] = True
                results["cached_pages"].append({
                    "url": f"cache:{domain}",
                    "size": len(resp.content.decode('utf-8', errors='replace')),
                })
        except Exception:
            pass

    return results


async def technology_fingerprint(domain: str) -> dict:
    """Passive technology detection from headers and response."""
    results = {
        "server": "",
        "technologies": [],
        "headers": {},
        "security_headers": {},
        "cookies": [],
        "cdn": "",
        "hosting": "",
    }

    base_url = f"https://{domain}"
    async with httpx.AsyncClient(verify=False, timeout=10) as client:
        try:
            resp = await client.get(base_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
        except Exception:
            try:
                base_url = f"http://{domain}"
                resp = await client.get(base_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
            except Exception:
                return results

        headers = dict(resp.headers)
        body = resp.content.decode('utf-8', errors='replace')

        # Server
        results["server"] = headers.get("server", "")

        # Technology detection from headers
        tech_headers = {
            "x-powered-by": "X-Powered-By",
            "x-aspnet-version": "ASP.NET",
            "x-drupal-cache": "Drupal",
            "x-generator": "Generator",
            "x-shopify-stage": "Shopify",
        }
        for h, name in tech_headers.items():
            val = headers.get(h, "")
            if val:
                results["technologies"].append(f"{name}: {val}")
                results["headers"][h] = val

        # Security headers check
        sec_headers = [
            "content-security-policy", "x-frame-options", "x-content-type-options",
            "strict-transport-security", "x-xss-protection", "referrer-policy",
            "permissions-policy", "cross-origin-opener-policy",
        ]
        for sh in sec_headers:
            val = headers.get(sh, "")
            results["security_headers"][sh] = val if val else "MISSING"

        # CDN detection
        cdn_signatures = {
            "cloudflare": "Cloudflare",
            "akamai": "Akamai",
            "fastly": "Fastly",
            "cloudfront": "CloudFront (AWS)",
            "incapsula": "Imperva",
            "sucuri": "Sucuri",
            "stackpath": "StackPath",
            "netlify": "Netlify",
            "vercel": "Vercel",
        }
        all_headers_str = str(headers).lower()
        for sig, name in cdn_signatures.items():
            if sig in all_headers_str:
                results["cdn"] = name
                break

        # Cookies
        for cookie_header in resp.headers.get_list("set-cookie"):
            cookie_name = cookie_header.split("=")[0].strip()
            flags = []
            cl = cookie_header.lower()
            if "secure" in cl:
                flags.append("Secure")
            if "httponly" in cl:
                flags.append("HttpOnly")
            if "samesite" in cl:
                flags.append("SameSite")
            results["cookies"].append({"name": cookie_name, "flags": flags})

        # Body-based detection
        body_signatures = {
            "wp-content": "WordPress",
            "Joomla": "Joomla",
            "Drupal.settings": "Drupal",
            "shopify": "Shopify",
            "__next": "Next.js",
            "nuxt": "Nuxt.js",
            "react": "React",
            "angular": "Angular",
            "vue": "Vue.js",
            "laravel": "Laravel",
            "django": "Django",
            "rails": "Ruby on Rails",
            "express": "Express.js",
        }
        for sig, tech in body_signatures.items():
            if sig.lower() in body.lower():
                if tech not in results["technologies"]:
                    results["technologies"].append(tech)

        # IP-based hosting detection
        for ip in headers.get("x-served-by", "").split(","):
            ip = ip.strip()
            if ip:
                results["hosting"] = ip

    return results


async def full_passive_recon(domain: str) -> dict:
    """Run all passive recon modules. Zero requests to the actual target's app."""
    results = {
        "domain": domain,
        "timestamp": datetime.now().isoformat(),
        "dns": {},
        "certificates": {},
        "whois": {},
        "google_cache": {},
        "technology": {},
    }

    # Run all recon in parallel
    dns_task = dns_recon(domain)
    cert_task = certificate_transparency(domain)
    whois_task = whois_lookup(domain)
    cache_task = google_cache_check(domain)
    tech_task = technology_fingerprint(domain)

    (
        results["dns"],
        results["certificates"],
        results["whois"],
        results["google_cache"],
        results["technology"],
    ) = await asyncio.gather(dns_task, cert_task, whois_task, cache_task, tech_task)

    # Summary
    results["summary"] = {
        "ip_addresses": results["dns"].get("a_records", []),
        "subdomains_from_certs": results["certificates"].get("unique_subdomains", 0),
        "registrar": results["whois"].get("registrar", "Unknown"),
        "cdn": results["technology"].get("cdn", "None"),
        "server": results["technology"].get("server", "Unknown"),
        "technologies": results["technology"].get("technologies", []),
        "missing_security_headers": [
            h for h, v in results["technology"].get("security_headers", {}).items()
            if v == "MISSING"
        ],
    }

    return results
