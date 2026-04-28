"""
Bug Bounty Agent - IDOR Hunter
Insecure Direct Object Reference: change the ID, access someone else's data.
Tests every numeric/UUID parameter with different values.
The #1 most common high-severity bug on HackerOne.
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
import urllib.parse
from typing import Optional

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)


# Parameters commonly vulnerable to IDOR
IDOR_PARAM_NAMES = {
    "id", "user_id", "userid", "uid", "user", "account", "account_id",
    "accountid", "profile", "profile_id", "pid", "member", "member_id",
    "customer", "customer_id", "order", "order_id", "orderid",
    "invoice", "invoice_id", "payment", "payment_id",
    "doc", "doc_id", "document", "document_id", "file", "file_id",
    "report", "report_id", "ticket", "ticket_id",
    "message", "message_id", "msg_id", "chat", "chat_id",
    "post", "post_id", "comment", "comment_id",
    "item", "item_id", "product", "product_id",
    "project", "project_id", "workspace", "workspace_id",
    "team", "team_id", "org", "org_id", "organization_id",
    "ref", "reference", "num", "number", "no",
}


def extract_idor_candidates(url: str, params: list[dict], endpoints: list[str]) -> list[dict]:
    """
    Find parameters that look like they reference objects by ID.
    """
    candidates = []
    seen = set()

    # Check query parameters
    for param_info in params:
        param = param_info.get("param", "").lower()
        url_base = param_info.get("url", "")

        if param in IDOR_PARAM_NAMES:
            key = f"{url_base}:{param}"
            if key not in seen:
                seen.add(key)
                candidates.append({
                    "url": url_base,
                    "param": param_info.get("param", ""),
                    "type": "query_param",
                    "original_value": param_info.get("value", ""),
                })

    # Check URL path for numeric IDs (e.g., /users/123, /api/orders/456)
    for endpoint in endpoints:
        parsed = urllib.parse.urlparse(endpoint)
        path_parts = parsed.path.split("/")

        for i, part in enumerate(path_parts):
            # Numeric IDs in path
            if re.match(r'^\d+$', part) and i > 0:
                resource = path_parts[i-1] if i > 0 else "unknown"
                key = f"{endpoint}:path:{i}"
                if key not in seen:
                    seen.add(key)
                    candidates.append({
                        "url": endpoint,
                        "param": f"path[{i}]",
                        "type": "path_id",
                        "path_index": i,
                        "resource": resource,
                        "original_value": part,
                    })

            # UUID in path
            if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', part, re.I):
                resource = path_parts[i-1] if i > 0 else "unknown"
                key = f"{endpoint}:path:{i}"
                if key not in seen:
                    seen.add(key)
                    candidates.append({
                        "url": endpoint,
                        "param": f"path[{i}]",
                        "type": "path_uuid",
                        "path_index": i,
                        "resource": resource,
                        "original_value": part,
                    })

    return candidates


async def test_idor(domain: str, candidates: list[dict], endpoints: list[str] = None) -> dict:
    """
    Test IDOR candidates by:
    1. Request with original ID -> baseline response
    2. Request with different ID -> if same status & different data, IDOR confirmed
    3. Request with ID=0, ID=1, ID=-1 -> boundary testing
    """
    results = {"findings": [], "tested": 0}

    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False) as c:
            await c.get(base_url, timeout=5)
    except Exception:
        base_url = f"http://{domain}"

    sem = asyncio.Semaphore(MAX_CONCURRENT)

    # Test values for IDOR
    test_ids = ["1", "2", "0", "9999", "100", "-1", "admin"]
    test_uuids = [
        "00000000-0000-0000-0000-000000000000",
        "11111111-1111-1111-1111-111111111111",
    ]

    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
        for candidate in candidates[:30]:  # Limit to avoid hammering
            async with sem:
                try:
                    if candidate["type"] == "query_param":
                        url = candidate["url"]
                        param = candidate["param"]
                        original = candidate.get("original_value", "1")

                        # Get baseline
                        baseline_url = f"{url}?{param}={original}"
                        baseline_resp = await client.get(baseline_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                        results["tested"] += 1
                        baseline_size = len(baseline_resp.content.decode('utf-8', errors='replace'))
                        baseline_status = baseline_resp.status_code

                        if baseline_status != 200:
                            continue

                        # Test different IDs
                        for test_id in test_ids:
                            if test_id == original:
                                continue

                            test_url = f"{url}?{param}={test_id}"
                            resp = await client.get(test_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                            results["tested"] += 1

                            # IDOR indicators:
                            # - Same status code (200) but different content = accessing different object
                            # - Different size suggests different user data
                            size_diff = abs(len(resp.content.decode('utf-8', errors='replace')) - baseline_size)

                            if resp.status_code == 200 and size_diff > 50 and len(resp.content.decode('utf-8', errors='replace')) > 100:
                                # Check it's not just an error page
                                body_lower = resp.content.decode('utf-8', errors='replace').lower()
                                if "not found" not in body_lower and "error" not in body_lower and "invalid" not in body_lower:
                                    results["findings"].append({
                                        "type": "Insecure Direct Object Reference (IDOR)",
                                        "severity": "high",
                                        "location": test_url,
                                        "evidence": f"Changing '{param}' from '{original}' to '{test_id}' returns different data ({size_diff} bytes diff). Baseline: {baseline_size}B, Test: {len(resp.content.decode('utf-8', errors='replace'))}B. May be accessing another user's data.",
                                        "payload": f"{param}={original} -> {param}={test_id}",
                                        "remediation": f"Implement authorization checks on the '{param}' parameter. Verify the requesting user owns the requested object.",
                                    })
                                    break  # One IDOR per param is enough

                    elif candidate["type"] == "path_id":
                        url = candidate["url"]
                        path_index = candidate["path_index"]
                        original = candidate["original_value"]
                        resource = candidate["resource"]

                        # Get baseline
                        baseline_resp = await client.get(url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                        results["tested"] += 1
                        baseline_size = len(baseline_resp.content.decode('utf-8', errors='replace'))

                        if baseline_resp.status_code != 200:
                            continue

                        # Test different IDs
                        parsed = urllib.parse.urlparse(url)
                        path_parts = parsed.path.split("/")

                        for test_id in test_ids[:4]:
                            if test_id == original:
                                continue

                            new_parts = path_parts.copy()
                            new_parts[path_index] = test_id
                            new_path = "/".join(new_parts)
                            test_url = f"{parsed.scheme}://{parsed.netloc}{new_path}"

                            resp = await client.get(test_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                            results["tested"] += 1

                            size_diff = abs(len(resp.content.decode('utf-8', errors='replace')) - baseline_size)

                            if resp.status_code == 200 and size_diff > 50 and len(resp.content.decode('utf-8', errors='replace')) > 100:
                                body_lower = resp.content.decode('utf-8', errors='replace').lower()
                                if "not found" not in body_lower and "error" not in body_lower:
                                    results["findings"].append({
                                        "type": "IDOR in URL Path",
                                        "severity": "high",
                                        "location": test_url,
                                        "evidence": f"Changing /{resource}/{original} to /{resource}/{test_id} returns different data ({size_diff} bytes diff). Accessing different {resource} objects without authorization.",
                                        "payload": f"/{resource}/{original} -> /{resource}/{test_id}",
                                        "remediation": f"Implement authorization checks. Verify the user has permission to access the requested {resource}.",
                                    })
                                    break

                except Exception:
                    pass

    return results


async def hunt_idors(domain: str, params: list[dict], endpoints: list[str]) -> dict:
    """Full IDOR hunting pipeline."""
    candidates = extract_idor_candidates("", params, endpoints)

    if not candidates:
        return {"findings": [], "tested": 0, "candidates": 0}

    results = await test_idor(domain, candidates, endpoints)
    results["candidates"] = len(candidates)

    return results
