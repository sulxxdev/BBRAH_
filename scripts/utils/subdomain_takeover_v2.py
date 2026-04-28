import os, sys
os.environ["PYTHONIOENCODING"] = "utf-8"
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

"""
subdomain_takeover_v2.py - Subdomain Takeover Detection Engine
Checks subdomains against 40+ service fingerprints to identify potential takeover vulnerabilities.
"""

import asyncio
import json
import socket
import re
from dataclasses import dataclass, field, asdict
from typing import Optional
from datetime import datetime

import httpx

# ---------------------------------------------------------------------------
# Service Fingerprint Database (40+ services)
# ---------------------------------------------------------------------------

@dataclass
class ServiceFingerprint:
    """Represents a cloud service fingerprint for takeover detection."""
    name: str
    cname_patterns: list          # regex patterns matching CNAME records
    response_fingerprints: list   # strings to look for in HTTP response body
    nxdomain_vulnerable: bool = False  # True if NXDOMAIN alone means vulnerable
    http_status: Optional[int] = None  # expected HTTP status when dangling
    severity: str = "high"        # high / medium / low
    description: str = ""
    documentation: str = ""

FINGERPRINTS: list[ServiceFingerprint] = [
    ServiceFingerprint(
        name="AWS S3",
        cname_patterns=[r"\.s3[.-].*\.amazonaws\.com$", r"\.s3\.amazonaws\.com$", r"\.s3-website[.-].*\.amazonaws\.com$"],
        response_fingerprints=["The specified bucket does not exist", "NoSuchBucket"],
        http_status=404,
        severity="high",
        description="S3 bucket deleted but DNS still points to it. Attacker can claim the bucket name.",
    ),
    ServiceFingerprint(
        name="GitHub Pages",
        cname_patterns=[r"\.github\.io$", r"\.github\.com$"],
        response_fingerprints=["There isn't a GitHub Pages site here", "For root URLs (like http://example.com/)"],
        http_status=404,
        severity="high",
        description="GitHub Pages repo removed/unpublished but CNAME still points to github.io.",
    ),
    ServiceFingerprint(
        name="Heroku",
        cname_patterns=[r"\.herokuapp\.com$", r"\.herokussl\.com$", r"\.herokudns\.com$"],
        response_fingerprints=["No such app", "no-such-app", "herokucdn.com/error-pages/no-such-app"],
        severity="high",
        description="Heroku app deleted but CNAME persists.",
    ),
    ServiceFingerprint(
        name="Netlify",
        cname_patterns=[r"\.netlify\.app$", r"\.netlify\.com$", r"\.bitballoon\.com$"],
        response_fingerprints=["Not Found - Request ID", "Page not found"],
        nxdomain_vulnerable=True,
        severity="high",
        description="Netlify site removed; NXDOMAIN or 'Not Found' fingerprint.",
    ),
    ServiceFingerprint(
        name="Azure (Web App)",
        cname_patterns=[r"\.azurewebsites\.net$", r"\.cloudapp\.azure\.com$", r"\.azure-api\.net$",
                        r"\.azurefd\.net$", r"\.trafficmanager\.net$", r"\.blob\.core\.windows\.net$"],
        response_fingerprints=["Web App - Unavailable", "Error 404 - Web app not found",
                               "Azure Web Apps", "404 Web Site not found"],
        severity="high",
        description="Azure Web App deleted but custom domain DNS still active.",
    ),
    ServiceFingerprint(
        name="Bitbucket",
        cname_patterns=[r"\.bitbucket\.io$", r"\.bitbucket\.org$"],
        response_fingerprints=["Repository not found", "The page you have requested does not exist"],
        http_status=404,
        severity="high",
        description="Bitbucket Pages repo removed.",
    ),
    ServiceFingerprint(
        name="Shopify",
        cname_patterns=[r"\.myshopify\.com$", r"shops\.myshopify\.com$"],
        response_fingerprints=["Sorry, this shop is currently unavailable",
                               "Only one step left!", "sorry, this shop is currently unavailable"],
        severity="medium",
        description="Shopify store closed but domain DNS remains.",
    ),
    ServiceFingerprint(
        name="Tumblr",
        cname_patterns=[r"\.tumblr\.com$", r"domains\.tumblr\.com$"],
        response_fingerprints=["There's nothing here.", "Whatever you were looking for doesn't currently exist"],
        severity="medium",
        description="Tumblr blog removed but CNAME persists.",
    ),
    ServiceFingerprint(
        name="Ghost",
        cname_patterns=[r"\.ghost\.io$"],
        response_fingerprints=["The thing you were looking for is no longer here", "404"],
        http_status=404,
        severity="medium",
        description="Ghost blog removed.",
    ),
    ServiceFingerprint(
        name="Surge.sh",
        cname_patterns=[r"\.surge\.sh$"],
        response_fingerprints=["project not found", "404 - Not Found"],
        nxdomain_vulnerable=True,
        severity="high",
        description="Surge project removed; anyone can claim the subdomain.",
    ),
    ServiceFingerprint(
        name="Readme.io",
        cname_patterns=[r"\.readme\.io$", r"\.readmessl\.com$"],
        response_fingerprints=["Project doesnt exist", "Project not found"],
        severity="medium",
        description="Readme.io project removed.",
    ),
    ServiceFingerprint(
        name="Pantheon",
        cname_patterns=[r"\.pantheonsite\.io$", r"\.pantheon\.io$"],
        response_fingerprints=["404 error unknown site", "The gods are wise"],
        http_status=404,
        severity="high",
        description="Pantheon site removed.",
    ),
    ServiceFingerprint(
        name="Cargo Collective",
        cname_patterns=[r"\.cargocollective\.com$", r"cname\.cargo\.site$"],
        response_fingerprints=["404 Not Found"],
        severity="medium",
        description="Cargo site removed.",
    ),
    ServiceFingerprint(
        name="Feedpress",
        cname_patterns=[r"redirect\.feedpress\.me$", r"\.feedpress\.me$"],
        response_fingerprints=["The feed has not been found"],
        severity="medium",
        description="Feedpress feed removed.",
    ),
    ServiceFingerprint(
        name="Freshdesk",
        cname_patterns=[r"\.freshdesk\.com$"],
        response_fingerprints=["There is no helpdesk here", "May be this is still fresh"],
        severity="medium",
        description="Freshdesk helpdesk removed.",
    ),
    ServiceFingerprint(
        name="Helpjuice",
        cname_patterns=[r"\.helpjuice\.com$"],
        response_fingerprints=["We could not find what you're looking for"],
        severity="medium",
        description="Helpjuice knowledge base removed.",
    ),
    ServiceFingerprint(
        name="Helpscout",
        cname_patterns=[r"\.helpscoutdocs\.com$"],
        response_fingerprints=["No settings were found for this company"],
        severity="medium",
        description="Helpscout Docs site removed.",
    ),
    ServiceFingerprint(
        name="Intercom",
        cname_patterns=[r"custom\.intercom\.help$", r"\.intercom\.help$"],
        response_fingerprints=["Uh oh. That page doesn't exist", "This page is reserved for"],
        severity="medium",
        description="Intercom help center removed.",
    ),
    ServiceFingerprint(
        name="JetBrains (YouTrack)",
        cname_patterns=[r"\.myjetbrains\.com$", r"\.youtrack\.cloud$"],
        response_fingerprints=["is not a registered InCloud YouTrack"],
        severity="medium",
        description="JetBrains YouTrack instance removed.",
    ),
    ServiceFingerprint(
        name="Mashery",
        cname_patterns=[r"\.mashery\.com$"],
        response_fingerprints=["Unrecognized domain"],
        severity="medium",
        description="Mashery API portal removed.",
    ),
    ServiceFingerprint(
        name="Ngrok",
        cname_patterns=[r"\.ngrok\.io$", r"\.ngrok\.app$"],
        response_fingerprints=["Tunnel .* not found", "ERR_NGROK_", "ngrok"],
        nxdomain_vulnerable=True,
        severity="high",
        description="Ngrok tunnel no longer active.",
    ),
    ServiceFingerprint(
        name="Statuspage",
        cname_patterns=[r"\.statuspage\.io$", r"\.atlassian\.net$"],
        response_fingerprints=["You are being <a href=\"https://www.atlassian.com/software/statuspage",
                               "Status page not found"],
        severity="medium",
        description="Statuspage.io status page removed.",
    ),
    ServiceFingerprint(
        name="Teamwork",
        cname_patterns=[r"\.teamwork\.com$"],
        response_fingerprints=["Oops - We didn't find your site"],
        severity="medium",
        description="Teamwork site removed.",
    ),
    ServiceFingerprint(
        name="Unbounce",
        cname_patterns=[r"\.unbouncepages\.com$", r"unbouncepages\.com$"],
        response_fingerprints=["The requested URL was not found on this server", "The page you're looking for"],
        severity="medium",
        description="Unbounce landing page removed.",
    ),
    ServiceFingerprint(
        name="UserVoice",
        cname_patterns=[r"\.uservoice\.com$"],
        response_fingerprints=["This UserVoice subdomain is currently available"],
        severity="high",
        description="UserVoice feedback portal removed.",
    ),
    ServiceFingerprint(
        name="Zendesk",
        cname_patterns=[r"\.zendesk\.com$", r"\.zd-[a-z]+\.com$"],
        response_fingerprints=["Help Center Closed", "Oops, this help center no longer exists"],
        severity="medium",
        description="Zendesk help center removed.",
    ),
    ServiceFingerprint(
        name="Vercel",
        cname_patterns=[r"\.vercel\.app$", r"cname\.vercel-dns\.com$", r"\.now\.sh$"],
        response_fingerprints=["The deployment could not be found", "DEPLOYMENT_NOT_FOUND"],
        nxdomain_vulnerable=True,
        severity="high",
        description="Vercel deployment removed.",
    ),
    ServiceFingerprint(
        name="Fly.io",
        cname_patterns=[r"\.fly\.dev$", r"\.shw\.io$"],
        response_fingerprints=["404 Not Found", "this application has not been deployed"],
        nxdomain_vulnerable=True,
        severity="high",
        description="Fly.io app removed.",
    ),
    ServiceFingerprint(
        name="DigitalOcean (App Platform)",
        cname_patterns=[r"\.ondigitalocean\.app$"],
        response_fingerprints=["App not found", "404"],
        severity="medium",
        description="DigitalOcean App Platform app removed.",
    ),
    ServiceFingerprint(
        name="WordPress.com",
        cname_patterns=[r"\.wordpress\.com$"],
        response_fingerprints=["Do you want to register", "doesn't exist"],
        severity="medium",
        description="WordPress.com blog removed.",
    ),
    ServiceFingerprint(
        name="Agile CRM",
        cname_patterns=[r"\.agilecrm\.com$", r"cname\.agilecrm\.com$"],
        response_fingerprints=["Sorry, this page is no longer available"],
        severity="medium",
        description="Agile CRM portal removed.",
    ),
    ServiceFingerprint(
        name="Anima",
        cname_patterns=[r"\.animaapp\.io$"],
        response_fingerprints=["404 - Page not found", "If you're the project owner"],
        severity="medium",
        description="Anima project removed.",
    ),
    ServiceFingerprint(
        name="Campaign Monitor",
        cname_patterns=[r"\.createsend\.com$", r"cname\.createsend\.com$"],
        response_fingerprints=["Trying to access your account?", "Double check the URL"],
        severity="medium",
        description="Campaign Monitor page removed.",
    ),
    ServiceFingerprint(
        name="Canny",
        cname_patterns=[r"\.canny\.io$"],
        response_fingerprints=["Company Not Found", "There is no such company"],
        severity="medium",
        description="Canny feedback board removed.",
    ),
    ServiceFingerprint(
        name="Discourse",
        cname_patterns=[r"\.discourse\.group$", r"\.hosted-by-discourse\.com$"],
        response_fingerprints=["Oops - The page doesn't exist"],
        severity="medium",
        description="Discourse forum removed.",
    ),
    ServiceFingerprint(
        name="Dreamhost",
        cname_patterns=[r"\.dreamhosters\.com$"],
        response_fingerprints=["DreamHost - page not found", "The site you're looking for"],
        severity="medium",
        description="Dreamhost site removed.",
    ),
    ServiceFingerprint(
        name="Tilda",
        cname_patterns=[r"\.tilda\.ws$"],
        response_fingerprints=["Please renew your subscription"],
        severity="medium",
        description="Tilda website expired.",
    ),
    ServiceFingerprint(
        name="SmartJobBoard",
        cname_patterns=[r"\.smartjobboard\.com$"],
        response_fingerprints=["This job board website is either expired"],
        severity="medium",
        description="SmartJobBoard site expired.",
    ),
    ServiceFingerprint(
        name="Strikingly",
        cname_patterns=[r"\.strikinglydns\.com$", r"\.s\.strikinglydns\.com$"],
        response_fingerprints=["page not found", "But if you're looking to build your own website"],
        severity="medium",
        description="Strikingly site removed.",
    ),
    ServiceFingerprint(
        name="Uptimerobot",
        cname_patterns=[r"\.uptimerobot\.com$"],
        response_fingerprints=["page not found", "is not a registered status page"],
        severity="low",
        description="UptimeRobot status page removed.",
    ),
    ServiceFingerprint(
        name="Webflow",
        cname_patterns=[r"\.webflow\.io$", r"proxy-ssl\.webflow\.com$"],
        response_fingerprints=["The page you are looking for doesn't exist", "page-not-found"],
        severity="medium",
        description="Webflow site removed.",
    ),
    ServiceFingerprint(
        name="Wix",
        cname_patterns=[r"\.wixsite\.com$", r"\.wixdns\.net$"],
        response_fingerprints=["Error ConnectYourDomain occurred"],
        severity="medium",
        description="Wix site removed or not connected.",
    ),
    ServiceFingerprint(
        name="Landingi",
        cname_patterns=[r"\.landingi\.com$"],
        response_fingerprints=["It looks like you're lost"],
        severity="medium",
        description="Landingi landing page removed.",
    ),
]


# ---------------------------------------------------------------------------
# Result Models
# ---------------------------------------------------------------------------

@dataclass
class CNAMERecord:
    subdomain: str
    cname: str
    resolved: bool = True

@dataclass
class TakeoverResult:
    subdomain: str
    cname: Optional[str]
    service: Optional[str]
    vulnerable: bool
    confidence: str  # "confirmed", "likely", "possible", "not_vulnerable"
    severity: str
    evidence: str
    http_status: Optional[int] = None
    response_snippet: str = ""
    description: str = ""
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


# ---------------------------------------------------------------------------
# DNS Resolution
# ---------------------------------------------------------------------------

async def resolve_cname(subdomain: str) -> CNAMERecord:
    """Resolve CNAME for a subdomain using socket (no external deps)."""
    loop = asyncio.get_event_loop()
    try:
        result = await loop.run_in_executor(None, socket.getfqdn, subdomain)
        # Also try getaddrinfo for CNAME chain
        try:
            infos = await loop.run_in_executor(
                None, lambda: socket.getaddrinfo(subdomain, None, socket.AF_INET)
            )
            # getaddrinfo doesn't return CNAME directly, use alternative
        except socket.gaierror:
            pass

        # Use a raw DNS approach via socket
        try:
            cname = await loop.run_in_executor(None, socket.gethostbyname_ex, subdomain)
            # cname = (hostname, aliases, addresses)
            aliases = cname[1]
            canonical = cname[0]
            if canonical != subdomain and canonical != subdomain + ".":
                return CNAMERecord(subdomain=subdomain, cname=canonical, resolved=True)
            elif aliases:
                return CNAMERecord(subdomain=subdomain, cname=aliases[0], resolved=True)
            else:
                return CNAMERecord(subdomain=subdomain, cname=canonical, resolved=True)
        except socket.herror:
            return CNAMERecord(subdomain=subdomain, cname="", resolved=False)
        except socket.gaierror:
            return CNAMERecord(subdomain=subdomain, cname="", resolved=False)
    except Exception:
        return CNAMERecord(subdomain=subdomain, cname="", resolved=False)


async def resolve_cname_via_dns(subdomain: str) -> CNAMERecord:
    """
    Enhanced CNAME resolution using raw DNS query over UDP (RFC 1035).
    Falls back to socket-based resolution.
    """
    loop = asyncio.get_event_loop()
    try:
        cname = await _raw_dns_cname_query(subdomain)
        if cname:
            return CNAMERecord(subdomain=subdomain, cname=cname, resolved=True)
    except Exception:
        pass
    return await resolve_cname(subdomain)


def _build_dns_query(domain: str, qtype: int = 5) -> bytes:
    """Build a minimal DNS query packet. qtype=5 is CNAME, 1 is A."""
    import struct
    import random
    txn_id = random.randint(0, 65535)
    flags = 0x0100  # standard query, recursion desired
    header = struct.pack("!HHHHHH", txn_id, flags, 1, 0, 0, 0)
    question = b""
    for label in domain.rstrip(".").split("."):
        question += struct.pack("!B", len(label)) + label.encode()
    question += b"\x00"
    question += struct.pack("!HH", qtype, 1)  # QTYPE, QCLASS IN
    return header + question, txn_id


def _parse_dns_response(data: bytes, txn_id: int) -> Optional[str]:
    """Parse DNS response and extract CNAME answer."""
    import struct
    if len(data) < 12:
        return None
    resp_id, flags, qdcount, ancount = struct.unpack("!HHHH", data[:8])
    if resp_id != txn_id:
        return None
    # Skip header (12 bytes), skip question section
    offset = 12
    for _ in range(qdcount):
        while offset < len(data):
            length = data[offset]
            if length == 0:
                offset += 1
                break
            if (length & 0xC0) == 0xC0:
                offset += 2
                break
            offset += 1 + length
        offset += 4  # QTYPE + QCLASS

    # Parse answers
    for _ in range(ancount):
        if offset >= len(data):
            break
        # Name (possibly compressed)
        if (data[offset] & 0xC0) == 0xC0:
            offset += 2
        else:
            while offset < len(data) and data[offset] != 0:
                offset += 1 + data[offset]
            offset += 1
        if offset + 10 > len(data):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset+10])
        offset += 10
        if rtype == 5:  # CNAME
            name = _decode_dns_name(data, offset)
            return name
        offset += rdlength
    return None


def _decode_dns_name(data: bytes, offset: int) -> str:
    """Decode a DNS name from response data, handling compression."""
    labels = []
    seen = set()
    while offset < len(data):
        if offset in seen:
            break
        seen.add(offset)
        length = data[offset]
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:
            import struct
            pointer = struct.unpack("!H", data[offset:offset+2])[0] & 0x3FFF
            rest = _decode_dns_name(data, pointer)
            labels.append(rest)
            break
        offset += 1
        labels.append(data[offset:offset+length].decode(errors="replace"))
        offset += length
    return ".".join(labels)


async def _raw_dns_cname_query(domain: str, nameserver: str = "8.8.8.8") -> Optional[str]:
    """Send raw DNS CNAME query via UDP."""
    loop = asyncio.get_event_loop()
    query, txn_id = _build_dns_query(domain, qtype=5)

    def _do_query():
        import socket as _socket
        sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        sock.settimeout(3.0)
        try:
            sock.sendto(query, (nameserver, 53))
            data, _ = sock.recvfrom(1024)
            return _parse_dns_response(data, txn_id)
        finally:
            sock.close()

    return await loop.run_in_executor(None, _do_query)


async def check_nxdomain(subdomain: str) -> bool:
    """Check if a subdomain resolves to NXDOMAIN."""
    loop = asyncio.get_event_loop()
    try:
        await loop.run_in_executor(None, socket.gethostbyname, subdomain)
        return False
    except socket.gaierror as e:
        if e.errno in (socket.EAI_NONAME, 11001, 8):
            return True
        return False
    except Exception:
        return False


# ---------------------------------------------------------------------------
# HTTP Fingerprint Checking
# ---------------------------------------------------------------------------

async def fetch_page(client: httpx.AsyncClient, subdomain: str) -> tuple[Optional[int], str]:
    """Fetch HTTP(S) page content for fingerprinting."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{subdomain}"
        try:
            resp = await client.get(url, follow_redirects=True, timeout=10.0)
            body = resp.text[:10000]  # first 10KB is enough for fingerprinting
            return resp.status_code, body
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout,
                httpx.RemoteProtocolError, httpx.TooManyRedirects):
            continue
        except Exception:
            continue
    return None, ""


def match_fingerprint(cname: str, http_status: Optional[int], body: str,
                      is_nxdomain: bool) -> list[TakeoverResult]:
    """Match response against all service fingerprints."""
    matches = []
    body_lower = body.lower()

    for fp in FINGERPRINTS:
        cname_match = any(re.search(pat, cname, re.IGNORECASE) for pat in fp.cname_patterns) if cname else False
        body_match = any(sig.lower() in body_lower for sig in fp.response_fingerprints)

        if cname_match and body_match:
            confidence = "confirmed"
        elif cname_match and is_nxdomain and fp.nxdomain_vulnerable:
            confidence = "confirmed"
        elif cname_match and fp.http_status and http_status == fp.http_status:
            confidence = "likely"
        elif cname_match:
            confidence = "possible"
        elif body_match and is_nxdomain:
            confidence = "possible"
        else:
            continue

        snippet = ""
        for sig in fp.response_fingerprints:
            idx = body.lower().find(sig.lower())
            if idx >= 0:
                start = max(0, idx - 50)
                end = min(len(body), idx + len(sig) + 50)
                snippet = body[start:end]
                break

        matches.append(TakeoverResult(
            subdomain="",  # filled by caller
            cname=cname,
            service=fp.name,
            vulnerable=(confidence in ("confirmed", "likely")),
            confidence=confidence,
            severity=fp.severity,
            evidence=f"CNAME match: {cname_match}, Body match: {body_match}, NXDOMAIN: {is_nxdomain}",
            http_status=http_status,
            response_snippet=snippet,
            description=fp.description,
        ))

    return matches


# ---------------------------------------------------------------------------
# Core Scanner
# ---------------------------------------------------------------------------

@dataclass
class ScanConfig:
    """Configuration for subdomain takeover scanning."""
    concurrency: int = 20
    timeout: float = 10.0
    user_agent: str = "Mozilla/5.0 (BountyAgent/SubdomainTakeover/2.0)"
    follow_redirects: bool = True
    verify_ssl: bool = False


async def check_subdomain(client: httpx.AsyncClient, subdomain: str,
                          semaphore: asyncio.Semaphore) -> list[TakeoverResult]:
    """Check a single subdomain for takeover vulnerability."""
    async with semaphore:
        results = []

        # Step 1: Resolve CNAME
        cname_record = await resolve_cname_via_dns(subdomain)
        cname = cname_record.cname if cname_record.resolved else ""

        # Step 2: Check NXDOMAIN
        is_nxdomain = await check_nxdomain(subdomain)

        # Step 3: If NXDOMAIN, check services that are vulnerable to NXDOMAIN alone
        if is_nxdomain:
            for fp in FINGERPRINTS:
                if fp.nxdomain_vulnerable:
                    cname_match = any(re.search(pat, cname, re.IGNORECASE)
                                      for pat in fp.cname_patterns) if cname else False
                    if cname_match:
                        results.append(TakeoverResult(
                            subdomain=subdomain,
                            cname=cname,
                            service=fp.name,
                            vulnerable=True,
                            confidence="confirmed",
                            severity=fp.severity,
                            evidence=f"CNAME points to {fp.name} and subdomain is NXDOMAIN",
                            http_status=None,
                            description=fp.description,
                        ))
            if results:
                return results

        # Step 4: Fetch page and match fingerprints
        http_status, body = await fetch_page(client, subdomain)
        matches = match_fingerprint(cname, http_status, body, is_nxdomain)

        if matches:
            for m in matches:
                m.subdomain = subdomain
            results.extend(matches)
        else:
            # No match - report as not vulnerable
            results.append(TakeoverResult(
                subdomain=subdomain,
                cname=cname or None,
                service=None,
                vulnerable=False,
                confidence="not_vulnerable",
                severity="info",
                evidence=f"No fingerprint match. CNAME={cname}, Status={http_status}, NXDOMAIN={is_nxdomain}",
                http_status=http_status,
            ))

        return results


async def scan_subdomains(subdomains: list[str],
                          config: ScanConfig = None) -> list[TakeoverResult]:
    """
    Scan a list of subdomains for potential takeover vulnerabilities.

    Args:
        subdomains: List of subdomain strings to check
        config: Optional scan configuration

    Returns:
        List of TakeoverResult objects
    """
    if config is None:
        config = ScanConfig()

    semaphore = asyncio.Semaphore(config.concurrency)
    all_results = []

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(config.timeout),
        follow_redirects=config.follow_redirects,
        verify=config.verify_ssl,
        headers={"User-Agent": config.user_agent},
    ) as client:
        tasks = [check_subdomain(client, sub.strip(), semaphore)
                 for sub in subdomains if sub.strip()]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for r in results:
            if isinstance(r, Exception):
                continue
            all_results.extend(r)

    return all_results


# ---------------------------------------------------------------------------
# Subdomain Enumeration (passive, no external tools)
# ---------------------------------------------------------------------------

async def enumerate_subdomains_passive(domain: str,
                                       client: httpx.AsyncClient) -> list[str]:
    """
    Passively enumerate subdomains using public sources (crt.sh, etc.).
    """
    subdomains = set()

    # Source 1: crt.sh (Certificate Transparency)
    try:
        resp = await client.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=15.0,
        )
        if resp.status_code == 200:
            entries = resp.json()
            for entry in entries:
                name = entry.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lower()
                    if line.endswith(f".{domain}") or line == domain:
                        if "*" not in line:
                            subdomains.add(line)
    except Exception:
        pass

    # Source 2: HackerTarget
    try:
        resp = await client.get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            timeout=10.0,
        )
        if resp.status_code == 200 and "error" not in resp.text.lower():
            for line in resp.text.strip().split("\n"):
                parts = line.split(",")
                if parts and parts[0].strip():
                    sub = parts[0].strip().lower()
                    if sub.endswith(f".{domain}") or sub == domain:
                        subdomains.add(sub)
    except Exception:
        pass

    # Source 3: AlienVault OTX
    try:
        resp = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=10.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            for record in data.get("passive_dns", []):
                hostname = record.get("hostname", "").lower()
                if hostname.endswith(f".{domain}") or hostname == domain:
                    subdomains.add(hostname)
    except Exception:
        pass

    return sorted(subdomains)


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def generate_report(results: list[TakeoverResult]) -> dict:
    """Generate a structured report from scan results."""
    vulnerable = [r for r in results if r.vulnerable]
    possible = [r for r in results if r.confidence == "possible"]
    safe = [r for r in results if not r.vulnerable and r.confidence != "possible"]

    report = {
        "scan_time": datetime.utcnow().isoformat(),
        "total_checked": len(results),
        "vulnerable_count": len(vulnerable),
        "possible_count": len(possible),
        "safe_count": len(safe),
        "services_fingerprinted": len(FINGERPRINTS),
        "vulnerable": [asdict(r) for r in vulnerable],
        "possible": [asdict(r) for r in possible],
        "safe_count_detail": len(safe),
        "summary": [],
    }

    for v in vulnerable:
        report["summary"].append(
            f"[{v.severity.upper()}] {v.subdomain} -> {v.service} "
            f"(confidence: {v.confidence}) - {v.description}"
        )

    return report


def print_report(report: dict) -> None:
    """Print a human-readable report."""
    print("\n" + "=" * 70)
    print("  SUBDOMAIN TAKEOVER SCAN REPORT")
    print("=" * 70)
    print(f"  Scan Time:        {report['scan_time']}")
    print(f"  Total Checked:    {report['total_checked']}")
    print(f"  Fingerprints DB:  {report['services_fingerprinted']} services")
    print(f"  Vulnerable:       {report['vulnerable_count']}")
    print(f"  Possible:         {report['possible_count']}")
    print(f"  Safe:             {report['safe_count']}")
    print("-" * 70)

    if report["vulnerable"]:
        print("\n  [!] VULNERABLE SUBDOMAINS:")
        for v in report["vulnerable"]:
            print(f"\n    Subdomain:   {v['subdomain']}")
            print(f"    Service:     {v['service']}")
            print(f"    CNAME:       {v['cname']}")
            print(f"    Severity:    {v['severity']}")
            print(f"    Confidence:  {v['confidence']}")
            print(f"    Evidence:    {v['evidence']}")
            if v['response_snippet']:
                print(f"    Snippet:     {v['response_snippet'][:100]}")
            print(f"    Description: {v['description']}")
    else:
        print("\n  [+] No confirmed vulnerable subdomains found.")

    if report["possible"]:
        print("\n  [?] POSSIBLE TAKEOVERS (manual verification needed):")
        for p in report["possible"]:
            print(f"    - {p['subdomain']} -> {p['service']} ({p['evidence'][:80]})")

    print("\n" + "=" * 70)


# ---------------------------------------------------------------------------
# Main Entry Point
# ---------------------------------------------------------------------------

async def run_full_scan(domain: str, subdomains: list[str] = None,
                        config: ScanConfig = None,
                        enumerate: bool = True) -> dict:
    """
    Run a full subdomain takeover scan.

    Args:
        domain: The target domain
        subdomains: Optional list of subdomains. If None, will enumerate.
        config: Scan configuration
        enumerate: Whether to passively enumerate subdomains first

    Returns:
        Report dictionary
    """
    if config is None:
        config = ScanConfig()

    print(f"[*] Starting subdomain takeover scan for: {domain}")
    print(f"[*] Fingerprint database: {len(FINGERPRINTS)} services loaded")

    if subdomains is None and enumerate:
        print("[*] Enumerating subdomains passively...")
        async with httpx.AsyncClient(
            verify=False,
            headers={"User-Agent": config.user_agent},
        ) as client:
            subdomains = await enumerate_subdomains_passive(domain, client)
        print(f"[*] Found {len(subdomains)} subdomains via passive enumeration")

    if not subdomains:
        print("[!] No subdomains to scan.")
        return generate_report([])

    print(f"[*] Scanning {len(subdomains)} subdomains (concurrency: {config.concurrency})...")
    results = await scan_subdomains(subdomains, config)
    report = generate_report(results)
    print_report(report)

    return report


async def main():
    """CLI entry point."""
    import argparse
    parser = argparse.ArgumentParser(description="Subdomain Takeover Scanner v2")
    parser.add_argument("domain", help="Target domain to scan")
    parser.add_argument("-s", "--subdomains", help="File with subdomain list (one per line)")
    parser.add_argument("-c", "--concurrency", type=int, default=20,
                        help="Number of concurrent checks")
    parser.add_argument("-o", "--output", help="Output file for JSON report")
    parser.add_argument("--no-enumerate", action="store_true",
                        help="Skip passive subdomain enumeration")
    args = parser.parse_args()

    config = ScanConfig(concurrency=args.concurrency)

    subdomains = None
    if args.subdomains:
        with open(args.subdomains, "r") as f:
            subdomains = [line.strip() for line in f if line.strip()]

    report = await run_full_scan(
        domain=args.domain,
        subdomains=subdomains,
        config=config,
        enumerate=not args.no_enumerate,
    )

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[*] Report saved to {args.output}")


if __name__ == "__main__":
    asyncio.run(main())
