"""
Bug Bounty Agent - BOLA (Broken Object Level Authorization) Scanner
API-specific IDOR testing. Tests if changing object IDs in API endpoints
exposes other users' data without proper authorization checks.
OWASP API Security #1 vulnerability.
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
import json
import logging
import re
import urllib.parse

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)

# Patterns that indicate an object ID in a URL path
ID_PATTERNS = [
    (r"/(\d+)(?:/|$)", "numeric"),           # /users/123
    (r"/([a-f0-9]{24})(?:/|$)", "mongo_id"),  # MongoDB ObjectID
    (r"/([a-f0-9-]{36})(?:/|$)", "uuid"),     # UUID
    (r"/([a-f0-9]{8}-[a-f0-9]{4})", "uuid_partial"),
    (r"/([a-zA-Z0-9_-]{20,})(?:/|$)", "token_id"),  # Base64/JWT-style IDs
]

# Parameters that typically reference objects
OBJECT_PARAMS = [
    "id", "user_id", "userId", "uid", "account_id", "accountId",
    "order_id", "orderId", "invoice_id", "invoiceId",
    "doc_id", "docId", "document_id", "file_id", "fileId",
    "message_id", "messageId", "msg_id",
    "project_id", "projectId", "org_id", "orgId",
    "team_id", "teamId", "workspace_id",
    "customer_id", "customerId",
    "transaction_id", "transactionId",
    "report_id", "reportId",
    "ticket_id", "ticketId",
    "comment_id", "commentId",
]

# ID manipulation strategies
def _generate_id_variants(original_id: str, id_type: str) -> list[str]:
    """Generate variant IDs to test BOLA."""
    variants = []

    if id_type == "numeric":
        try:
            num = int(original_id)
            variants.extend([
                str(num + 1), str(num - 1), str(num + 2),
                str(max(1, num - 100)), str(num + 100),
                "0", "1", "-1",
            ])
        except ValueError:
            pass

    elif id_type == "mongo_id":
        # MongoDB ObjectID: increment the counter part (last 6 hex chars)
        if len(original_id) == 24:
            base = original_id[:18]
            try:
                counter = int(original_id[18:], 16)
                variants.extend([
                    base + format(counter + 1, "06x"),
                    base + format(counter - 1, "06x"),
                    base + format(counter + 2, "06x"),
                    "000000000000000000000000",
                    "aaaaaaaaaaaaaaaaaaaaaaaa",
                ])
            except ValueError:
                pass

    elif id_type in ("uuid", "uuid_partial"):
        # UUID: increment last segment
        parts = original_id.split("-")
        if len(parts) >= 2:
            try:
                last = int(parts[-1], 16)
                parts_copy = parts.copy()
                parts_copy[-1] = format(last + 1, "0" + str(len(parts[-1])) + "x")
                variants.append("-".join(parts_copy))
                parts_copy[-1] = format(max(0, last - 1), "0" + str(len(parts[-1])) + "x")
                variants.append("-".join(parts_copy))
            except ValueError:
                pass
        variants.append("00000000-0000-0000-0000-000000000000")

    elif id_type == "token_id":
        # For opaque tokens, we can try common test IDs
        variants.extend(["test", "admin", "1", "0"])

    return variants[:6]  # Limit variants per ID


def _extract_ids_from_url(url: str) -> list[dict]:
    """Extract object IDs from a URL."""
    ids = []
    parsed = urllib.parse.urlparse(url)
    path = parsed.path

    for pattern, id_type in ID_PATTERNS:
        for match in re.finditer(pattern, path):
            ids.append({
                "value": match.group(1),
                "type": id_type,
                "position": match.start(1),
                "in": "path",
            })

    # Also check query parameters
    params = urllib.parse.parse_qs(parsed.query)
    for param_name in OBJECT_PARAMS:
        if param_name in params:
            val = params[param_name][0]
            ids.append({
                "value": val,
                "type": "numeric" if val.isdigit() else "token_id",
                "position": -1,
                "in": "query",
                "param": param_name,
            })

    return ids


def _replace_id_in_url(url: str, original_id: str, new_id: str, location: str = "path",
                        param_name: str = None) -> str:
    """Replace an ID in a URL with a new value."""
    if location == "path":
        return url.replace(f"/{original_id}", f"/{new_id}", 1)
    elif location == "query" and param_name:
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        if param_name in params:
            params[param_name] = [new_id]
        new_query = urllib.parse.urlencode(params, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(query=new_query))
    return url


def _response_fingerprint(resp: httpx.Response) -> str:
    """Fingerprint a response for comparison."""
    body = resp.content[:4096] if resp.content else b""
    return hashlib.md5(f"{resp.status_code}:{len(resp.content)}:{body}".encode()).hexdigest()


async def _test_bola_endpoint(client: httpx.AsyncClient, url: str, method: str = "GET") -> list[dict]:
    """Test a single endpoint for BOLA by manipulating object IDs."""
    findings = []

    # Get original response
    try:
        if method == "GET":
            original_resp = await client.get(url, timeout=REQUEST_TIMEOUT)
        else:
            original_resp = await client.request(method, url, timeout=REQUEST_TIMEOUT)
    except Exception:
        return findings

    if original_resp.status_code in (404, 405, 500, 502, 503):
        return findings

    original_fp = _response_fingerprint(original_resp)
    original_body = original_resp.content.decode("utf-8", errors="replace")

    # Extract IDs from the URL
    ids = _extract_ids_from_url(url)
    if not ids:
        return findings

    for id_info in ids:
        variants = _generate_id_variants(id_info["value"], id_info["type"])

        for variant in variants:
            new_url = _replace_id_in_url(
                url, id_info["value"], variant,
                id_info["in"], id_info.get("param")
            )
            if new_url == url:
                continue

            try:
                if method == "GET":
                    test_resp = await client.get(new_url, timeout=REQUEST_TIMEOUT)
                else:
                    test_resp = await client.request(method, new_url, timeout=REQUEST_TIMEOUT)
            except Exception:
                continue

            test_fp = _response_fingerprint(test_resp)
            test_body = test_resp.content.decode("utf-8", errors="replace")

            # Analysis
            if test_resp.status_code == 200:
                if test_fp != original_fp and len(test_body) > 50:
                    # Different data returned — potential BOLA
                    # Check if it contains user-like data
                    has_user_data = bool(re.search(
                        r'"(?:email|name|username|phone|address|password|token|secret)"',
                        test_body, re.I
                    ))

                    severity = "critical" if has_user_data else "high"
                    confidence = 80 if has_user_data else 60

                    findings.append({
                        "type": "BOLA (Broken Object Level Authorization)",
                        "severity": severity,
                        "location": new_url,
                        "evidence": (
                            f"ID changed from '{id_info['value']}' to '{variant}' returns different data "
                            f"(status: {test_resp.status_code}, size: {len(test_body)}b). "
                            f"{'Contains user data fields.' if has_user_data else 'Different content returned.'}"
                        ),
                        "payload": f"{id_info['value']} -> {variant}",
                        "remediation": (
                            "Implement object-level authorization checks. "
                            "Verify the authenticated user owns the requested object. "
                            "Use UUIDs instead of sequential IDs to reduce enumeration."
                        ),
                        "confidence": confidence,
                    })
                    break  # Found BOLA for this ID, move to next

                elif test_fp == original_fp:
                    # Same data for different ID — might be returning own data always (false positive)
                    pass

            elif test_resp.status_code in (401, 403):
                # Properly blocked — authorization is working
                pass

            elif test_resp.status_code == 200 and original_resp.status_code in (401, 403):
                # Original was blocked but variant isn't — authorization bypass
                findings.append({
                    "type": "BOLA Authorization Bypass",
                    "severity": "critical",
                    "location": new_url,
                    "evidence": (
                        f"Original ID '{id_info['value']}' returned {original_resp.status_code} "
                        f"but variant '{variant}' returned 200. Authorization check bypassed."
                    ),
                    "payload": f"{id_info['value']} -> {variant}",
                    "remediation": "Fix authorization logic. Check is likely only validating resource existence, not ownership.",
                    "confidence": 85,
                })
                break

    return findings


async def _test_bola_parameter(client: httpx.AsyncClient, url: str, param: str, value: str) -> list[dict]:
    """Test BOLA via query/body parameter manipulation."""
    findings = []

    id_type = "numeric" if value.isdigit() else "token_id"
    variants = _generate_id_variants(value, id_type)

    try:
        original_resp = await client.get(f"{url}?{param}={value}", timeout=REQUEST_TIMEOUT)
    except Exception:
        return findings

    if original_resp.status_code not in (200, 201, 301, 302):
        return findings

    original_fp = _response_fingerprint(original_resp)

    for variant in variants[:4]:
        try:
            test_resp = await client.get(f"{url}?{param}={variant}", timeout=REQUEST_TIMEOUT)
            test_fp = _response_fingerprint(test_resp)
            test_body = test_resp.content.decode("utf-8", errors="replace")

            if test_resp.status_code == 200 and test_fp != original_fp and len(test_body) > 50:
                has_user_data = bool(re.search(r'"(?:email|name|username|phone|token)"', test_body, re.I))

                findings.append({
                    "type": f"BOLA via Parameter ({param})",
                    "severity": "critical" if has_user_data else "high",
                    "location": f"{url}?{param}={variant}",
                    "evidence": (
                        f"Changing {param} from '{value}' to '{variant}' returns different data. "
                        f"{'Contains PII.' if has_user_data else ''}"
                    ),
                    "payload": f"{param}={value} -> {param}={variant}",
                    "remediation": "Validate user authorization for the requested object.",
                    "confidence": 75 if has_user_data else 55,
                })
                break
        except Exception:
            continue

    return findings


# ──────────────────────────────────────────────
# MAIN ENTRY POINT
# ──────────────────────────────────────────────

async def hunt_bola(domain: str, endpoints: list = None, parameters: list = None) -> dict:
    """
    Full BOLA/IDOR scan on API endpoints.
    Tests path IDs, query parameter IDs, and method-based access control.
    """
    results = {"findings": [], "tested": 0, "ids_found": 0}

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

        # 1. Test endpoints with IDs in path
        if endpoints:
            for ep in endpoints[:25]:
                ids = _extract_ids_from_url(ep)
                results["ids_found"] += len(ids)

                if ids:
                    bola_findings = await _test_bola_endpoint(client, ep)
                    results["findings"].extend(bola_findings)
                    results["tested"] += 1

        # 2. Test parameters that look like object references
        if parameters:
            for param_info in parameters[:20]:
                param = param_info.get("param", param_info.get("name", ""))
                url = param_info.get("url", base_url)

                if param.lower() in [p.lower() for p in OBJECT_PARAMS]:
                    # Get a sample value
                    try:
                        resp = await client.get(url, timeout=8)
                        body = resp.content.decode("utf-8", errors="replace")
                        # Try to extract an ID value from the response
                        id_match = re.search(rf'"{param}"\s*:\s*"?(\w+)"?', body)
                        if id_match:
                            value = id_match.group(1)
                            param_findings = await _test_bola_parameter(client, url, param, value)
                            results["findings"].extend(param_findings)
                    except Exception:
                        pass
                    results["tested"] += 1

        # 3. Common API BOLA paths
        bola_test_paths = [
            "/api/users/1", "/api/users/2",
            "/api/user/1", "/api/user/2",
            "/api/account/1", "/api/accounts/1",
            "/api/orders/1", "/api/orders/2",
            "/api/v1/users/1", "/api/v1/users/2",
        ]

        for path in bola_test_paths:
            url = f"{base_url}{path}"
            try:
                resp = await client.get(url, timeout=6)
                if resp.status_code == 200:
                    bola_findings = await _test_bola_endpoint(client, url)
                    results["findings"].extend(bola_findings)
                    results["tested"] += 1
            except Exception:
                continue

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(hunt_bola(target))
    print(f"Findings: {len(result['findings'])}, IDs found: {result['ids_found']}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper()}] {f['type']}: {f['evidence'][:80]}")
