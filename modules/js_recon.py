"""
Bug Bounty Agent - JS Framework Auto-Recon
Detect React/Angular/Vue, extract API routes from bundles,
find hidden admin panels in SPAs.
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
from typing import Optional

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════
# API KEY SMART FILTER -- Eliminate false positives
# ═══════════════════════════════════════════════

# Known safe patterns to SKIP (not real secrets)
SAFE_PATTERNS = [
    # Sentry DSN / release IDs
    re.compile(r'^[0-9a-f]{32}$', re.I),                  # 32-char hex (Sentry release hash)
    re.compile(r'SENTRY_RELEASE', re.I),                    # Sentry release var
    # GTM container IDs
    re.compile(r'^GTM-[A-Z0-9]+$', re.I),                  # GTM-XXXXXXX
    # Google Analytics
    re.compile(r'^UA-\d+-\d+$'),                            # UA-XXXXX-X
    re.compile(r'^G-[A-Z0-9]+$'),                           # G-XXXXXXXXXX
    # Base64 encoded JSON blobs (JWT-like, not secrets)
    re.compile(r'^eyJ[A-Za-z0-9_-]{20,}'),                 # starts with eyJ = base64 {"
    # Alphabet/charset/sequential strings
    re.compile(r'^[0-9a-f]+$', re.I),                       # pure hex (hashes, not keys)
    re.compile(r'^0123456789'),                              # sequential digits
    re.compile(r'^abcdef', re.I),                            # sequential alpha
    re.compile(r'^[A-Za-z0-9+/]+=*$'),                     # pure base64 padding (generic hash)
    # Facebook Pixel IDs (purely numeric)
    re.compile(r'^\d{10,20}$'),                              # 10-20 digit numeric ID
]

# Only flag values matching REAL key prefixes
REAL_KEY_PREFIXES = [
    "sk_live_",       # Stripe live secret key
    "sk_test_",       # Stripe test secret key
    "AKIA",           # AWS Access Key ID
    "ghp_",           # GitHub personal access token
    "gho_",           # GitHub OAuth token
    "xox",            # Slack tokens (xoxb-, xoxp-, xoxs-, xoxa-)
    "Bearer ",        # Bearer tokens
    "api_key=",       # Explicit API key params
    "apikey=",        # Explicit API key params
    "access_token=",  # Explicit access tokens
    "sk-",            # OpenAI API keys
    "rk_live_",       # Stripe restricted key
    "rk_test_",       # Stripe restricted test key
    "SG.",            # SendGrid API key
    "AIza",           # Google API key
    "ya29.",          # Google OAuth token
    "AKID",           # Alibaba Cloud Access Key
    "key-",           # Mailgun/generic key prefix
]

# Context patterns that indicate non-sensitive usage
SAFE_CONTEXT_PATTERNS = [
    re.compile(r'//\s*.*$', re.M),                          # inside a comment
    re.compile(r'/\*.*?\*/', re.S),                          # inside block comment
    re.compile(r'test|example|sample|dummy|placeholder|mock|demo', re.I),
    re.compile(r'\.test\.|\.spec\.|\.example\.', re.I),     # test file paths
]


def is_likely_real_key(value: str, context: str = "") -> bool:
    """
    Determine if a hardcoded value is likely a REAL API key/secret.
    Returns True if it looks like a real key, False if it's a known safe pattern.

    Args:
        value: The extracted string value
        context: Surrounding code context (a few lines around the match)
    """
    if not value or len(value) < 8:
        return False

    stripped = value.strip().strip("'\"")

    # Check if it matches a known REAL key prefix -> flag it
    for prefix in REAL_KEY_PREFIXES:
        if stripped.startswith(prefix):
            return True

    # Check if it matches known SAFE patterns -> skip it
    for pattern in SAFE_PATTERNS:
        if pattern.match(stripped):
            return False

    # Check surrounding context for test/example indicators
    if context:
        for ctx_pattern in SAFE_CONTEXT_PATTERNS:
            if ctx_pattern.search(context):
                return False

    # If it's a generic long hex/alphanum string without a real prefix, skip it
    # (This was the main source of false positives -- 40+ char hex strings)
    if re.match(r'^[0-9a-f]{32,}$', stripped, re.I):
        return False  # Pure hex hash, not a key

    if re.match(r'^[A-Za-z0-9]{40,}$', stripped):
        # Long alphanum without a known prefix -- likely a hash or ID, not a key
        return False

    # Default: if none of the real prefixes matched and it's not obviously safe,
    # be conservative and skip to avoid false positives
    return False


# Framework detection signatures
FRAMEWORK_SIGNATURES = {
    "React": {
        "body": ["__NEXT_DATA__", "react-root", "_reactRootContainer", "data-reactroot", "react.production.min"],
        "files": ["/static/js/main.", "/bundle.js", "/app.js"],
        "source_maps": ["/static/js/main.js.map", "/static/js/bundle.js.map"],
    },
    "Next.js": {
        "body": ["__NEXT_DATA__", "_next/static", "next/router"],
        "files": ["/_next/static/chunks/", "/_next/static/"],
        "source_maps": [],
    },
    "Angular": {
        "body": ["ng-version", "ng-app", "angular.min.js", "ng-controller", "Zone.__load_patch"],
        "files": ["/main.js", "/polyfills.js", "/runtime.js"],
        "source_maps": ["/main.js.map"],
    },
    "Vue.js": {
        "body": ["__vue__", "data-v-", "vue.min.js", "vue-router", "__VUE__"],
        "files": ["/js/app.js", "/js/chunk-vendors.js"],
        "source_maps": ["/js/app.js.map", "/js/chunk-vendors.js.map"],
    },
    "Svelte": {
        "body": ["svelte-", "__svelte"],
        "files": ["/build/bundle.js"],
        "source_maps": ["/build/bundle.js.map"],
    },
    "jQuery": {
        "body": ["jquery.min.js", "jQuery"],
        "files": [],
        "source_maps": [],
    },
    "Ember": {
        "body": ["ember-application", "ember.min.js", "ember-view"],
        "files": ["/assets/vendor.js", "/assets/app.js"],
        "source_maps": ["/assets/app.js.map"],
    },
}


async def detect_framework(domain: str) -> dict:
    """Detect which JS framework the target uses."""
    results = {
        "domain": domain,
        "frameworks": [],
        "spa_detected": False,
        "source_maps_exposed": [],
    }

    base_url = f"https://{domain}"
    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
        try:
            resp = await client.get(base_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
        except Exception:
            base_url = f"http://{domain}"
            try:
                resp = await client.get(base_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
            except Exception:
                return results

        body = resp.content.decode('utf-8', errors='replace')

        for framework, sigs in FRAMEWORK_SIGNATURES.items():
            detected = False
            for sig in sigs["body"]:
                if sig.lower() in body.lower():
                    detected = True
                    break

            if detected:
                results["frameworks"].append(framework)

                # Check for exposed source maps
                for sm in sigs.get("source_maps", []):
                    try:
                        sm_resp = await client.get(f"{base_url}{sm}", headers={"User-Agent": USER_AGENTS[0]})
                        if sm_resp.status_code == 200 and len(sm_resp.content.decode('utf-8', errors='replace')) > 100:
                            results["source_maps_exposed"].append({
                                "url": f"{base_url}{sm}",
                                "size": len(sm_resp.content.decode('utf-8', errors='replace')),
                                "framework": framework,
                            })
                    except Exception:
                        pass

        # SPA detection: if main page loads minimal HTML with JS bundles
        if len(body) < 5000 and ('<div id="root"' in body or '<div id="app"' in body or "__NEXT_DATA__" in body):
            results["spa_detected"] = True

    return results


async def extract_api_routes(domain: str, js_urls: list[str] = None) -> dict:
    """Extract API routes and hidden endpoints from JavaScript bundles."""
    results = {
        "domain": domain,
        "api_routes": [],
        "admin_routes": [],
        "auth_routes": [],
        "hidden_endpoints": [],
        "hardcoded_values": [],
        "js_files_analyzed": 0,
    }

    base_url = f"https://{domain}"

    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as client:
        # If no JS URLs provided, find them
        if not js_urls:
            try:
                resp = await client.get(base_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
            except Exception:
                base_url = f"http://{domain}"
                try:
                    resp = await client.get(base_url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)
                except Exception:
                    return results

            body = resp.content.decode('utf-8', errors='replace')
            js_urls = re.findall(r'src=["\']([^"\']*\.js(?:\?[^"\']*)?)["\']', body, re.I)
            js_urls = [f"{base_url}{u}" if u.startswith("/") else u for u in js_urls]

            # Also check common bundle paths
            common_bundles = [
                "/static/js/main.js", "/static/js/bundle.js", "/app.js",
                "/main.js", "/js/app.js", "/dist/app.js",
                "/_next/static/chunks/pages/index.js",
                "/assets/app.js", "/build/bundle.js",
            ]
            for cb in common_bundles:
                full = f"{base_url}{cb}"
                if full not in js_urls:
                    js_urls.append(full)

        sem = asyncio.Semaphore(MAX_CONCURRENT)

        async def analyze_js(url: str):
            async with sem:
                try:
                    resp = await client.get(url, headers={"User-Agent": USER_AGENTS[0]})
                    if resp.status_code != 200 or len(resp.content.decode('utf-8', errors='replace')) < 100:
                        return

                    content = resp.content.decode('utf-8', errors='replace')
                    results["js_files_analyzed"] += 1

                    # Extract API routes
                    api_patterns = [
                        r'["\']/(api/[v]?\d*/?\w+/?[\w/-]*)["\']',
                        r'["\']/(graphql)["\']',
                        r'fetch\(["\']([^"\']+)["\']',
                        r'axios\.\w+\(["\']([^"\']+)["\']',
                        r'\.get\(["\']([^"\']+)["\']',
                        r'\.post\(["\']([^"\']+)["\']',
                        r'\.put\(["\']([^"\']+)["\']',
                        r'\.delete\(["\']([^"\']+)["\']',
                        r'["\']/(v[123]/[^"\']+)["\']',
                    ]

                    for pattern in api_patterns:
                        matches = re.findall(pattern, content)
                        for match in matches:
                            if match.startswith("/") or match.startswith("http"):
                                route = match
                            else:
                                route = f"/{match}"

                            if len(route) > 3 and route not in [r["route"] for r in results["api_routes"]]:
                                entry = {"route": route, "source": url.split("/")[-1][:30]}

                                # Categorize
                                rl = route.lower()
                                if any(a in rl for a in ["/admin", "/dashboard", "/manage", "/internal", "/staff"]):
                                    results["admin_routes"].append(entry)
                                elif any(a in rl for a in ["/auth", "/login", "/token", "/session", "/oauth", "/register"]):
                                    results["auth_routes"].append(entry)
                                else:
                                    results["api_routes"].append(entry)

                    # Extract hardcoded values (API keys, secrets, URLs)
                    # Uses smart filtering to eliminate false positives
                    sensitive_patterns = {
                        "API Key": r'["\']([A-Za-z0-9_\-]{20,})["\']',
                        "Base URL": r'baseURL\s*[:=]\s*["\']([^"\']+)["\']',
                        "API Base": r'API_(?:URL|BASE|ENDPOINT)\s*[:=]\s*["\']([^"\']+)["\']',
                        "Internal URL": r'["\'](https?://(?:internal|staging|dev|test|api)\.[^"\']+)["\']',
                    }

                    for name, pattern in sensitive_patterns.items():
                        for m in re.finditer(pattern, content):
                            match = m.group(1)
                            if len(match) < 10 or match in ("undefined", "null"):
                                continue

                            if name == "API Key":
                                # Get surrounding context (100 chars each side)
                                start = max(0, m.start() - 100)
                                end = min(len(content), m.end() + 100)
                                context = content[start:end]

                                if not is_likely_real_key(match, context):
                                    continue  # Smart filter says skip

                            results["hardcoded_values"].append({
                                "type": name,
                                "value": match[:80],
                                "source": url.split("/")[-1][:30],
                            })

                except Exception:
                    pass

        await asyncio.gather(*[analyze_js(u) for u in js_urls[:15]])

    # Deduplicate
    results["api_routes"] = list({r["route"]: r for r in results["api_routes"]}.values())
    results["admin_routes"] = list({r["route"]: r for r in results["admin_routes"]}.values())
    results["auth_routes"] = list({r["route"]: r for r in results["auth_routes"]}.values())

    results["total_routes"] = len(results["api_routes"]) + len(results["admin_routes"]) + len(results["auth_routes"])

    return results


async def full_js_recon(domain: str) -> dict:
    """Run complete JS framework recon."""
    framework_results = await detect_framework(domain)
    route_results = await extract_api_routes(domain)

    return {
        "domain": domain,
        "frameworks": framework_results.get("frameworks", []),
        "spa_detected": framework_results.get("spa_detected", False),
        "source_maps": framework_results.get("source_maps_exposed", []),
        "api_routes": route_results.get("api_routes", []),
        "admin_routes": route_results.get("admin_routes", []),
        "auth_routes": route_results.get("auth_routes", []),
        "hardcoded_values": route_results.get("hardcoded_values", []),
        "total_routes": route_results.get("total_routes", 0),
        "js_files_analyzed": route_results.get("js_files_analyzed", 0),
    }
