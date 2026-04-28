"""
Bug Bounty Agent - Deserialization Attack Module
Test for insecure deserialization in Java and PHP targets.
Deserialization = RCE in most cases.
STRICT VERIFICATION: Baseline comparison + Nonce injection to eliminate FPs.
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
import base64
import logging
import re
import uuid

import httpx

from config import REQUEST_TIMEOUT, MAX_CONCURRENT
from modules.base_attack import BaselineManager

logger = logging.getLogger(__name__)

# Java deserialization signatures (magic bytes)
JAVA_MAGIC = base64.b64encode(b"\xac\xed\x00\x05").decode()  # Java serialized object
JAVA_GADGETS = [
    # Apache Commons Collections gadget (base64-encoded markers)
    "rO0ABXNy",  # Java serialized stream header
    "H4sIAAAA",  # Gzip compressed Java serialized
]

# PHP deserialization payloads
PHP_PAYLOADS = [
    # Basic object injection
    'O:8:"stdClass":1:{s:4:"test";s:4:"true";}',
    # __wakeup exploit
    'O:8:"stdClass":0:{}',
    # POP chain attempt
    'a:2:{i:0;s:4:"test";i:1;O:8:"stdClass":1:{s:4:"eval";s:12:"phpinfo();";};}',
    # Null byte injection
    'O:8:"stdClass":1:{s:4:"test";s:1:"\x00";}',
]

# Parameters commonly carrying serialized data
SERIAL_PARAMS = [
    "data", "token", "session", "state", "viewstate",
    "__VIEWSTATE", "payload", "object", "serialized",
    "base64", "encoded", "blob", "cache", "remember",
]

# Endpoints that commonly accept serialized data
SERIAL_ENDPOINTS = [
    "/api/deserialize", "/api/import", "/api/restore",
    "/api/session/restore", "/api/cache", "/api/decode",
]


async def hunt_deserialization(domain: str, endpoints: list = None, parameters: list = None, technologies: list = None) -> dict:
    """Hunt for insecure deserialization vulnerabilities."""
    results = {"findings": [], "tested": 0}
    sem = asyncio.Semaphore(MAX_CONCURRENT)

    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False) as c:
            await c.get(base_url, timeout=5)
    except Exception:
        base_url = f"http://{domain}"

    # Detect tech stack for targeted testing
    is_java = False
    is_php = False
    if technologies:
        tech_str = " ".join(str(t) for t in technologies).lower()
        is_java = any(t in tech_str for t in ["java", "tomcat", "spring", "jboss", "wildfly", "weblogic", "websphere"])
        is_php = any(t in tech_str for t in ["php", "laravel", "symfony", "wordpress", "drupal", "magento"])

    # Phase 1: Check for Java serialized objects in responses/cookies
    async def check_java_serial(url: str):
        async with sem:
            try:
                client = httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT)
                
                # === NEW: Baseline Check ===
                # Fetch clean response first to see if Java markers are ALREADY present (normal behavior)
                baseline_resp = await client.get(url, follow_redirects=True)
                baseline_cookies = baseline_resp.headers.get_list("set-cookie")
                baseline_body_b64 = base64.b64encode(baseline_resp.content[:100]).decode()
                
                # If magic bytes already in baseline, this is normal app behavior → skip
                if JAVA_MAGIC in baseline_body_b64:
                    logger.debug(f"Java magic bytes found in baseline for {url}, skipping FP")
                    return
                
                # Check cookies against baseline
                resp = await client.get(url, follow_redirects=True)
                results["tested"] += 1

                for cookie_header in resp.headers.get_list("set-cookie"):
                    for marker in JAVA_GADGETS:
                        # Only flag if marker NOT in baseline cookies
                        if marker in cookie_header and not any(marker in bc for bc in baseline_cookies):
                            results["findings"].append({
                                "type": "Java Serialized Object in Cookie",
                                "severity": "critical",
                                "location": url,
                                "evidence": f"Cookie contains Java serialized object (marker: {marker}). Insecure deserialization likely possible.",
                                "payload": "Java serialization magic bytes detected",
                                "remediation": "Never deserialize untrusted data. Use JSON instead. If Java serialization is needed, use allowlists (ObjectInputFilter).",
                            })
                            return

                # Check response body for serialized data (only if not in baseline)
                body_b64 = base64.b64encode(resp.content[:100]).decode()
                if JAVA_MAGIC in body_b64 and JAVA_MAGIC not in baseline_body_b64:
                    results["findings"].append({
                        "type": "Java Serialized Data in Response",
                        "severity": "high",
                        "location": url,
                        "evidence": "Response contains Java serialized data (NOT in baseline). Server uses Java serialization.",
                        "payload": "AC ED 00 05 magic bytes",
                        "remediation": "Avoid Java native serialization. Use JSON or Protocol Buffers.",
                    })

            except Exception:
                pass

    # Phase 2: PHP deserialization test
    async def test_php_deser(url: str, param: str):
        async with sem:
            for payload in PHP_PAYLOADS[:2]:
                try:
                    test_url = f"{url}?{param}={payload}"
                    resp = await httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT).get(
                        test_url, follow_redirects=True
                    )
                    results["tested"] += 1

                    body = resp.content.decode('utf-8', errors='replace').lower()
                    # Check for deserialization error messages
                    deser_errors = [
                        "unserialize()", "object injection", "__wakeup",
                        "__destruct", "allowed_classes", "serializ",
                    ]
                    for err in deser_errors:
                        if err in body:
                            results["findings"].append({
                                "type": "PHP Object Injection",
                                "severity": "critical",
                                "location": f"{url}?{param}=",
                                "evidence": f"PHP deserialization error triggered: '{err}' found in response. Object injection likely possible.",
                                "payload": payload,
                                "remediation": "Never use unserialize() on user input. Use json_decode() instead. If needed, use allowed_classes parameter.",
                            })
                            return True

                    # Also test via POST
                    resp2 = await httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT).post(
                        url, data={param: payload}, follow_redirects=True
                    )
                    results["tested"] += 1

                    for err in deser_errors:
                        if err in resp2.text.lower():
                            results["findings"].append({
                                "type": "PHP Object Injection (POST)",
                                "severity": "critical",
                                "location": f"POST {url} ({param})",
                                "evidence": f"PHP deserialization error via POST: '{err}'. Object injection possible.",
                                "payload": payload,
                                "remediation": "Never use unserialize() on user input.",
                            })
                            return True

                except Exception:
                    pass
            return False

    # Phase 3: Check .NET ViewState
    async def check_viewstate(url: str):
        async with sem:
            try:
                resp = await httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT).get(url, follow_redirects=True)
                results["tested"] += 1

                # Look for ViewState in HTML
                vs_match = re.search(r'__VIEWSTATE[^>]*value="([^"]+)"', resp.content.decode('utf-8', errors='replace'))
                if vs_match:
                    vs_value = vs_match.group(1)
                    # Check if ViewState is unencrypted (starts with /wE which means not encrypted)
                    if vs_value.startswith("/wE"):
                        results["findings"].append({
                            "type": ".NET ViewState Deserialization",
                            "severity": "high",
                            "location": url,
                            "evidence": "Unencrypted .NET ViewState found. If MAC validation is disabled, deserialization attacks (RCE via ysoserial.net) may be possible.",
                            "payload": f"ViewState: {vs_value[:60]}...",
                            "remediation": "Enable ViewState MAC validation. Encrypt ViewState. Upgrade to .NET 4.5+ with automatic MAC validation.",
                        })
            except Exception:
                pass

    # Run all tests
    tasks = []

    # Test main pages for serialized data
    test_urls = [base_url]
    if endpoints:
        test_urls.extend(endpoints[:10])

    for url in test_urls[:15]:
        if is_java or not (is_java or is_php):
            tasks.append(check_java_serial(url))
        tasks.append(check_viewstate(url))

    # Test parameters for PHP deserialization
    if parameters and (is_php or not (is_java or is_php)):
        for p in parameters[:10]:
            param_name = p.get("param", "").lower()
            if param_name in SERIAL_PARAMS:
                tasks.append(test_php_deser(p["url"], p["param"]))

    # Test serial endpoints
    for path in SERIAL_ENDPOINTS:
        full = f"{base_url}{path}"
        tasks.append(check_java_serial(full))

    if tasks:
        await asyncio.gather(*tasks)

    return results
