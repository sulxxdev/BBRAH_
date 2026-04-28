"""
Bug Bounty Agent - Race Condition Module
Send 100+ concurrent requests to find TOCTOU bugs.
Double-spend, duplicate rewards, bypass limits.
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
import time
from collections import Counter

import httpx

from config import REQUEST_TIMEOUT, MAX_CONCURRENT

logger = logging.getLogger(__name__)

# Endpoints commonly vulnerable to race conditions
RACE_TARGETS = {
    "coupon_redeem": {
        "paths": ["/api/coupon", "/api/voucher", "/api/redeem", "/coupon/apply",
                  "/api/v1/coupon", "/checkout/coupon", "/apply-coupon"],
        "methods": ["POST"],
        "desc": "Coupon/voucher double-redeem",
    },
    "money_transfer": {
        "paths": ["/api/transfer", "/api/send", "/api/payment", "/api/withdraw",
                  "/transfer", "/api/v1/transfer", "/api/transactions"],
        "methods": ["POST"],
        "desc": "Double-spend on money transfer",
    },
    "like_vote": {
        "paths": ["/api/like", "/api/vote", "/api/upvote", "/api/rate",
                  "/api/favorite", "/api/v1/like", "/like"],
        "methods": ["POST"],
        "desc": "Vote/like manipulation",
    },
    "signup_bonus": {
        "paths": ["/api/register", "/api/signup", "/api/bonus", "/api/reward",
                  "/register", "/api/v1/register"],
        "methods": ["POST"],
        "desc": "Signup bonus duplication",
    },
    "follow": {
        "paths": ["/api/follow", "/api/subscribe", "/api/connect",
                  "/api/v1/follow", "/follow"],
        "methods": ["POST"],
        "desc": "Follow count manipulation",
    },
    "item_purchase": {
        "paths": ["/api/purchase", "/api/buy", "/api/order", "/api/checkout",
                  "/api/v1/purchase", "/checkout", "/api/cart/checkout"],
        "methods": ["POST"],
        "desc": "Item purchase race (buy more than stock)",
    },
}

CONCURRENT_REQUESTS = 50  # Send this many at once


async def hunt_race_conditions(domain: str, endpoints: list = None, forms: list = None) -> dict:
    """Full race condition hunting pipeline."""
    results = {"findings": [], "tested": 0, "endpoints_found": 0}
    
    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False) as c:
            await c.get(base_url, timeout=5)
    except Exception:
        base_url = f"http://{domain}"

    # Phase 1: Discover race-candidate endpoints
    candidate_endpoints = []
    
    for category, info in RACE_TARGETS.items():
        for path in info["paths"]:
            full_url = f"{base_url}{path}"
            candidate_endpoints.append({
                "url": full_url,
                "category": category,
                "desc": info["desc"],
                "methods": info["methods"],
            })

    # Also check user-provided endpoints
    if endpoints:
        for ep in endpoints[:20]:
            ep_lower = ep.lower()
            race_keywords = ["coupon", "redeem", "transfer", "payment", "like",
                           "vote", "follow", "subscribe", "purchase", "buy",
                           "checkout", "apply", "claim", "reward", "bonus"]
            if any(kw in ep_lower for kw in race_keywords):
                candidate_endpoints.append({
                    "url": ep,
                    "category": "custom",
                    "desc": "User-discovered endpoint with race-prone keyword",
                    "methods": ["POST", "GET"],
                })

    # Phase 2: Probe which endpoints exist
    live_endpoints = []
    
    async def probe_endpoint(ep: dict):
        try:
            async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
                # Try OPTIONS first (less intrusive)
                resp = await client.options(ep["url"])
                results["tested"] += 1
                if resp.status_code not in [404, 405]:
                    live_endpoints.append(ep)
                    return

                # Try GET
                resp = await client.get(ep["url"], follow_redirects=True)
                results["tested"] += 1
                if resp.status_code not in [404]:
                    live_endpoints.append(ep)
        except Exception:
            pass

    await asyncio.gather(*[probe_endpoint(ep) for ep in candidate_endpoints[:30]])
    results["endpoints_found"] = len(live_endpoints)

    # Phase 3: Race condition test on live endpoints
    async def race_test(ep: dict):
        url = ep["url"]
        category = ep["category"]
        desc = ep["desc"]
        
        try:
            # Step 1: Get baseline (single request)
            async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
                baseline = await client.post(url, json={}, follow_redirects=True)
                results["tested"] += 1
                baseline_status = baseline.status_code
                baseline_body = baseline.text

            # Step 2: Fire concurrent requests
            async def single_request(i: int):
                try:
                    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as c:
                        resp = await c.post(url, json={}, follow_redirects=True)
                        results["tested"] += 1
                        return {
                            "status": resp.status_code,
                            "length": len(resp.content.decode('utf-8', errors='replace')),
                            "body_preview": resp.content.decode('utf-8', errors='replace')[:200],
                        }
                except Exception as e:
                    return {"status": 0, "error": str(e)}

            # Fire all at once
            race_results = await asyncio.gather(
                *[single_request(i) for i in range(CONCURRENT_REQUESTS)]
            )

            # Step 3: Analyze results
            statuses = Counter(r["status"] for r in race_results if "status" in r)
            lengths = [r.get("length", 0) for r in race_results if r.get("length")]
            
            success_count = statuses.get(200, 0) + statuses.get(201, 0)
            error_count = statuses.get(500, 0) + statuses.get(429, 0)

            # Multiple successes where only one should be possible
            if success_count > 1 and baseline_status in [200, 201]:
                # Check if responses vary (indicates state was changed multiple times)
                unique_lengths = len(set(lengths))
                
                if unique_lengths > 1:
                    results["findings"].append({
                        "type": f"Race Condition ({desc})",
                        "severity": "high",
                        "location": url,
                        "evidence": f"{success_count}/{CONCURRENT_REQUESTS} concurrent requests succeeded. {unique_lengths} different response sizes detected. State may have been modified multiple times.",
                        "payload": f"{CONCURRENT_REQUESTS} concurrent POST requests",
                        "remediation": "Implement mutex/locking on state-changing operations. Use database-level constraints. Add idempotency keys.",
                    })

            # Server crashed under load (500 errors)
            if error_count > CONCURRENT_REQUESTS * 0.3:
                results["findings"].append({
                    "type": f"Race Condition DoS ({desc})",
                    "severity": "medium",
                    "location": url,
                    "evidence": f"{error_count}/{CONCURRENT_REQUESTS} requests returned errors. Server may not handle concurrent access safely.",
                    "payload": f"{CONCURRENT_REQUESTS} concurrent requests",
                    "remediation": "Implement proper concurrency controls and rate limiting.",
                })

            # No rate limiting detected
            if success_count > 10 and statuses.get(429, 0) == 0:
                results["findings"].append({
                    "type": "Missing Rate Limiting (Race-Prone Endpoint)",
                    "severity": "medium",
                    "location": url,
                    "evidence": f"Endpoint accepted {success_count} concurrent requests without rate limiting. Endpoint type: {desc}.",
                    "payload": f"{CONCURRENT_REQUESTS} concurrent requests, 0 rate-limited",
                    "remediation": "Add rate limiting to state-changing endpoints. Implement per-user request throttling.",
                })

        except Exception:
            pass

    # Only race-test the first few live endpoints to avoid hammering
    for ep in live_endpoints[:5]:
        await race_test(ep)

    return results
