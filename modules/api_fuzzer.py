"""
Bug Bounty Agent - Deep API Fuzzing Engine
REST endpoint discovery + deep parameter fuzzing.
Discovers hidden endpoints, parameters, HTTP methods, and content-type mismatches.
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
import random
import re
import string
import urllib.parse

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)

# Common API path patterns to discover
API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/v3",
    "/rest", "/rest/v1", "/rest/v2",
    "/graphql", "/graphiql",
    "/swagger.json", "/openapi.json", "/api-docs",
    "/swagger/v1/swagger.json", "/v2/api-docs", "/v3/api-docs",
    "/_api", "/__api",
    "/api/health", "/api/status", "/api/info", "/api/version",
    "/api/users", "/api/user", "/api/accounts",
    "/api/admin", "/api/internal",
    "/api/config", "/api/settings", "/api/debug",
    "/api/search", "/api/upload", "/api/download",
    "/api/auth", "/api/login", "/api/register", "/api/token",
    "/api/password/reset", "/api/password/forgot",
    "/api/payment", "/api/checkout", "/api/orders",
    "/api/messages", "/api/notifications",
]

# HTTP methods to test
HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]

# Common parameter names to fuzz
COMMON_PARAMS = [
    "id", "user_id", "userId", "uid", "account_id",
    "email", "username", "name", "phone",
    "page", "limit", "offset", "skip", "sort", "order",
    "q", "query", "search", "filter", "keyword",
    "token", "api_key", "apikey", "key", "secret",
    "callback", "redirect", "url", "next", "return",
    "file", "path", "filename", "dir",
    "type", "format", "output", "action", "cmd",
    "admin", "role", "permission", "debug", "test",
    "include", "fields", "expand", "populate",
    "price", "amount", "quantity", "discount",
]

# Content types to test for type confusion
CONTENT_TYPES = [
    "application/json",
    "application/x-www-form-urlencoded",
    "application/xml",
    "text/xml",
    "multipart/form-data",
    "text/plain",
]

# Dangerous parameter values for injection testing
FUZZ_VALUES = {
    "integer_overflow": ["0", "-1", "9999999999", "2147483647", "-2147483648", "0.1"],
    "string_special": ["", " ", "null", "undefined", "NaN", "Infinity", "true", "false", "[]", "{}"],
    "injection_probes": [
        "'", '"', "<", ">", "{{7*7}}", "${7*7}", "`id`",
        "../../../etc/passwd", "AAAA%00", "%0d%0a",
    ],
    "type_juggling": [0, "0", False, None, [], "", "0e1", "true", "1"],
}


def _random_str(length: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase, k=length))


async def _discover_api_endpoints(client: httpx.AsyncClient, base_url: str) -> list[dict]:
    """Discover API endpoints by probing common paths."""
    discovered = []
    sem = asyncio.Semaphore(MAX_CONCURRENT)

    async def check_path(path: str):
        async with sem:
            url = f"{base_url}{path}"
            try:
                resp = await client.get(url, timeout=8)
                if resp.status_code not in (404, 405, 502, 503):
                    content_type = resp.headers.get("content-type", "")
                    is_api = any(t in content_type for t in ["json", "xml", "api"])
                    body = resp.content.decode("utf-8", errors="replace")[:500]

                    return {
                        "path": path,
                        "url": url,
                        "status": resp.status_code,
                        "content_type": content_type,
                        "is_api": is_api,
                        "body_preview": body[:100],
                        "size": len(resp.content or b""),
                    }
            except Exception:
                pass
            return None

    tasks = [check_path(p) for p in API_PATHS]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    for r in results:
        if r and not isinstance(r, Exception):
            discovered.append(r)

    return discovered


async def _fuzz_methods(client: httpx.AsyncClient, url: str) -> list[dict]:
    """Test which HTTP methods are allowed on an endpoint."""
    findings = []
    allowed_methods = []

    for method in HTTP_METHODS:
        try:
            resp = await client.request(method, url, timeout=8)
            if resp.status_code not in (404, 405, 501):
                allowed_methods.append((method, resp.status_code))
        except Exception:
            pass

    # Dangerous methods
    dangerous = {"PUT", "DELETE", "PATCH"}
    found_dangerous = [m for m, _ in allowed_methods if m in dangerous]

    if found_dangerous:
        findings.append({
            "type": "Dangerous HTTP Methods Allowed",
            "severity": "medium",
            "location": url,
            "evidence": f"Methods allowed: {', '.join(m + '(' + str(s) + ')' for m, s in allowed_methods)}",
            "payload": ", ".join(found_dangerous),
            "remediation": "Restrict HTTP methods. Require authentication for PUT/DELETE/PATCH.",
            "confidence": 65,
        })

    return findings


async def _fuzz_parameters(client: httpx.AsyncClient, url: str, known_params: list = None) -> list[dict]:
    """Discover hidden parameters and test for injection."""
    findings = []
    params_to_test = list(COMMON_PARAMS)
    if known_params:
        params_to_test = list(set(params_to_test + known_params))

    # Phase 1: Parameter discovery
    discovered_params = []
    for param in params_to_test[:30]:
        try:
            # Test with a value and see if response changes
            resp_with = await client.get(f"{url}?{param}=test123", timeout=8)
            resp_without = await client.get(url, timeout=8)

            if resp_with.status_code != resp_without.status_code:
                discovered_params.append({"param": param, "impact": "status_change",
                                           "detail": f"{resp_without.status_code} -> {resp_with.status_code}"})
            elif len(resp_with.content or b"") != len(resp_without.content or b""):
                size_diff = abs(len(resp_with.content or b"") - len(resp_without.content or b""))
                if size_diff > 50:
                    discovered_params.append({"param": param, "impact": "content_change",
                                               "detail": f"Size diff: {size_diff}b"})
        except Exception:
            continue

    if discovered_params:
        findings.append({
            "type": "Hidden API Parameters Discovered",
            "severity": "medium",
            "location": url,
            "evidence": f"Found {len(discovered_params)} responsive params: " +
                        ", ".join(f"{p['param']}({p['impact']})" for p in discovered_params[:5]),
            "payload": ", ".join(p["param"] for p in discovered_params),
            "remediation": "Review hidden parameters for authorization bypass or data exposure.",
            "confidence": 60,
        })

    # Phase 2: Type juggling / Mass assignment
    for param_info in discovered_params[:5]:
        param = param_info["param"]

        # Test privilege escalation params
        if param in ("admin", "role", "permission", "is_admin", "debug", "test"):
            for value in ["true", "1", "admin", "root"]:
                try:
                    resp = await client.get(f"{url}?{param}={value}", timeout=8)
                    if resp.status_code == 200:
                        body = resp.content.decode("utf-8", errors="replace")
                        if any(kw in body.lower() for kw in ["admin", "privilege", "elevated", "debug"]):
                            findings.append({
                                "type": f"Privilege Escalation Parameter ({param})",
                                "severity": "high",
                                "location": f"{url}?{param}={value}",
                                "evidence": f"Parameter '{param}={value}' returns privileged content.",
                                "payload": f"{param}={value}",
                                "remediation": "Enforce server-side authorization. Don't trust client parameters.",
                                "confidence": 55,
                            })
                            break
                except Exception:
                    pass

    return findings


async def _fuzz_content_type(client: httpx.AsyncClient, url: str) -> list[dict]:
    """Test content-type confusion on POST endpoints."""
    findings = []
    test_body = {"test": "value", "id": 1}

    responses = {}
    for ct in CONTENT_TYPES[:4]:
        try:
            if "json" in ct:
                resp = await client.post(url, json=test_body, headers={"Content-Type": ct}, timeout=8)
            elif "xml" in ct:
                xml_body = '<?xml version="1.0"?><root><test>value</test><id>1</id></root>'
                resp = await client.post(url, content=xml_body, headers={"Content-Type": ct}, timeout=8)
            else:
                resp = await client.post(url, data=test_body, headers={"Content-Type": ct}, timeout=8)

            responses[ct] = {"status": resp.status_code, "size": len(resp.content or b"")}
        except Exception:
            pass

    # Check for type confusion (different responses for different content types)
    statuses = set(r["status"] for r in responses.values())
    if len(statuses) > 1 and 200 in statuses:
        # Some content types work, others don't — potential type confusion
        working = [ct for ct, r in responses.items() if r["status"] == 200]
        if "application/xml" in working or "text/xml" in working:
            findings.append({
                "type": "API Accepts XML (XXE Risk)",
                "severity": "high",
                "location": url,
                "evidence": f"Endpoint accepts XML content type. Responses: {responses}",
                "payload": "Content-Type: application/xml",
                "remediation": "Restrict to application/json if XML is not needed. Disable external entities.",
                "confidence": 60,
            })

    return findings


async def _fuzz_version_bypass(client: httpx.AsyncClient, base_url: str, api_path: str) -> list[dict]:
    """Test API version bypass (v2 endpoint may lack auth that v1 has)."""
    findings = []
    versions = ["v1", "v2", "v3", "v4", "v0", "v1.0", "v2.0", "latest", "beta", "internal"]

    # Extract the path after version
    version_match = re.search(r"/v\d+/?(.*)", api_path)
    if not version_match:
        return findings

    remaining = version_match.group(1)

    for ver in versions:
        new_path = re.sub(r"/v\d+/?", f"/{ver}/", api_path)
        if new_path == api_path:
            continue

        try:
            resp = await client.get(f"{base_url}{new_path}", timeout=8)
            if resp.status_code == 200:
                original = await client.get(f"{base_url}{api_path}", timeout=8)

                if resp.status_code != original.status_code or len(resp.content) != len(original.content):
                    findings.append({
                        "type": f"API Version Bypass ({ver})",
                        "severity": "medium",
                        "location": f"{base_url}{new_path}",
                        "evidence": (
                            f"Version '{ver}' returns different response than original. "
                            f"Original: {original.status_code}/{len(original.content)}b, "
                            f"Bypass: {resp.status_code}/{len(resp.content)}b"
                        ),
                        "payload": new_path,
                        "remediation": f"Ensure consistent auth across all API versions. Disable unused versions.",
                        "confidence": 55,
                    })
        except Exception:
            continue

    return findings


# ──────────────────────────────────────────────
# MAIN ENTRY POINT
# ──────────────────────────────────────────────

async def hunt_api_fuzz(domain: str, endpoints: list = None, parameters: list = None) -> dict:
    """
    Full API fuzzing scan.
    Discovers endpoints, fuzzes methods/params/content-types, tests version bypass.
    """
    results = {"findings": [], "tested": 0, "discovered_endpoints": [], "hidden_params": []}

    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=8) as c:
            await c.get(base_url)
    except Exception:
        base_url = f"http://{domain}"

    async with httpx.AsyncClient(
        verify=False, follow_redirects=True, timeout=REQUEST_TIMEOUT,
        headers={"User-Agent": USER_AGENTS[0]},
    ) as client:

        # 1. Discover API endpoints
        discovered = await _discover_api_endpoints(client, base_url)
        results["discovered_endpoints"] = discovered
        results["tested"] += len(API_PATHS)

        # Add user-provided endpoints
        api_endpoints = [d["url"] for d in discovered]
        if endpoints:
            for ep in endpoints[:20]:
                if ep not in api_endpoints and "/api" in ep.lower():
                    api_endpoints.append(ep)

        for d in discovered:
            if d.get("is_api"):
                results["findings"].append({
                    "type": "API Endpoint Discovered",
                    "severity": "info",
                    "location": d["url"],
                    "evidence": f"Status: {d['status']}, Type: {d['content_type']}, Size: {d['size']}b",
                    "payload": d["path"],
                    "remediation": "Ensure proper authentication and rate limiting.",
                    "confidence": 90,
                })

        # 2. Fuzz methods on discovered endpoints
        for url in api_endpoints[:10]:
            method_findings = await _fuzz_methods(client, url)
            results["findings"].extend(method_findings)
            results["tested"] += len(HTTP_METHODS)

        # 3. Fuzz parameters
        known_params = [p.get("param", p.get("name", "")) for p in (parameters or []) if p.get("param") or p.get("name")]
        for url in api_endpoints[:8]:
            param_findings = await _fuzz_parameters(client, url, known_params)
            results["findings"].extend(param_findings)
            results["tested"] += len(COMMON_PARAMS)

        # 4. Content-type fuzzing
        for url in api_endpoints[:5]:
            ct_findings = await _fuzz_content_type(client, url)
            results["findings"].extend(ct_findings)
            results["tested"] += len(CONTENT_TYPES)

        # 5. Version bypass
        for d in discovered:
            if re.search(r"/v\d+/", d["path"]):
                ver_findings = await _fuzz_version_bypass(client, base_url, d["path"])
                results["findings"].extend(ver_findings)
                results["tested"] += 1

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(hunt_api_fuzz(target))
    print(f"Findings: {len(result['findings'])}, Endpoints: {len(result['discovered_endpoints'])}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper()}] {f['type']}: {f['evidence'][:80]}")
