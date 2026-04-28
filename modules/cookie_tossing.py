"""
Bug Bounty Agent - Cookie Tossing Attack Scanner
#10 technique of 2024 — hijacking OAuth flows via subdomain cookie injection.
Cookie tossing: a subdomain sets a cookie for the parent domain, overriding
the legitimate cookie and hijacking sessions/OAuth flows.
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

import httpx

from config import REQUEST_TIMEOUT, USER_AGENTS, MAX_CONCURRENT

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────
# COOKIE ANALYSIS
# ──────────────────────────────────────────────

# Sensitive cookie names that are high-value tossing targets
SENSITIVE_COOKIES = [
    "session", "sessionid", "session_id", "sid",
    "token", "access_token", "auth_token", "jwt",
    "csrf", "csrftoken", "_csrf", "xsrf",
    "oauth_state", "state", "nonce",
    "connect.sid", "JSESSIONID", "PHPSESSID",
    "ASP.NET_SessionId", "_session_id",
    "remember_me", "remember_token",
    "sso_token", "sso_session",
]

# OAuth-specific parameters that use cookies
OAUTH_COOKIE_PARAMS = [
    "oauth_state", "state", "nonce", "code_verifier",
    "pkce_verifier", "csrf_token",
]


def _analyze_cookie_security(cookie_header: str, domain: str) -> dict:
    """Analyze a Set-Cookie header for tossing vulnerabilities."""
    result = {
        "name": "",
        "domain_scope": "",
        "secure": False,
        "httponly": False,
        "samesite": "none",
        "path": "/",
        "tossable": False,
        "toss_risk": "low",
        "issues": [],
    }

    parts = cookie_header.split(";")
    if not parts:
        return result

    # Parse name=value
    name_value = parts[0].strip()
    if "=" in name_value:
        result["name"] = name_value.split("=", 1)[0].strip()

    # Parse attributes
    for part in parts[1:]:
        part = part.strip().lower()
        if part.startswith("domain="):
            result["domain_scope"] = part.split("=", 1)[1].strip().lstrip(".")
        elif part == "secure":
            result["secure"] = True
        elif part == "httponly":
            result["httponly"] = True
        elif part.startswith("samesite="):
            result["samesite"] = part.split("=", 1)[1].strip()
        elif part.startswith("path="):
            result["path"] = part.split("=", 1)[1].strip()

    # Cookie tossing analysis
    cookie_name_lower = result["name"].lower()

    # Risk 1: Cookie domain is set to parent domain (allows subdomain tossing)
    if result["domain_scope"]:
        if result["domain_scope"] == domain or result["domain_scope"].endswith(f".{domain}"):
            result["tossable"] = True
            result["issues"].append(f"Domain scope '{result['domain_scope']}' allows subdomain tossing")

    # Risk 2: No __Host- prefix (prevents domain/path override)
    if not result["name"].startswith("__Host-"):
        result["issues"].append("Missing __Host- prefix — vulnerable to domain override")
        result["tossable"] = True

    # Risk 3: No __Secure- prefix
    if not result["name"].startswith("__Secure-") and not result["name"].startswith("__Host-"):
        result["issues"].append("Missing __Secure- prefix — can be set over HTTP")

    # Risk 4: No Secure flag
    if not result["secure"]:
        result["issues"].append("No Secure flag — cookie can be set via HTTP subdomain")
        result["tossable"] = True

    # Determine overall risk based on cookie sensitivity
    is_sensitive = any(s in cookie_name_lower for s in SENSITIVE_COOKIES)
    is_oauth = any(s in cookie_name_lower for s in OAUTH_COOKIE_PARAMS)

    if result["tossable"] and is_oauth:
        result["toss_risk"] = "critical"
    elif result["tossable"] and is_sensitive:
        result["toss_risk"] = "high"
    elif result["tossable"]:
        result["toss_risk"] = "medium"

    return result


# ──────────────────────────────────────────────
# OAUTH FLOW ANALYSIS
# ──────────────────────────────────────────────

async def _analyze_oauth_flow(client: httpx.AsyncClient, base_url: str, domain: str) -> dict:
    """Analyze OAuth flows for cookie-based state management."""
    result = {
        "oauth_detected": False,
        "providers": [],
        "state_in_cookie": False,
        "state_cookie_name": "",
        "csrf_in_cookie": False,
        "nonce_in_cookie": False,
        "findings": [],
    }

    oauth_paths = [
        "/auth/login", "/oauth/authorize", "/login/oauth",
        "/auth/google", "/auth/github", "/auth/facebook",
        "/login/google", "/login/github", "/login/facebook",
        "/api/auth/login", "/sso/login",
        "/.well-known/openid-configuration",
    ]

    for path in oauth_paths:
        try:
            resp = await client.get(
                f"{base_url}{path}",
                follow_redirects=False,
                timeout=8,
            )

            # Check for OAuth redirects
            location = resp.headers.get("location", "")
            if any(p in location.lower() for p in ["oauth", "authorize", "accounts.google", "github.com/login"]):
                result["oauth_detected"] = True

                # Detect provider
                if "google" in location.lower():
                    result["providers"].append("Google")
                elif "github" in location.lower():
                    result["providers"].append("GitHub")
                elif "facebook" in location.lower():
                    result["providers"].append("Facebook")
                elif "microsoft" in location.lower():
                    result["providers"].append("Microsoft")

            # Check cookies set during OAuth flow
            set_cookies = [v for k, v in resp.headers.items() if k.lower() == "set-cookie"]
            for sc in set_cookies:
                sc_lower = sc.lower()
                cookie_analysis = _analyze_cookie_security(sc, domain)

                if any(s in cookie_analysis["name"].lower() for s in ["state", "oauth_state"]):
                    result["state_in_cookie"] = True
                    result["state_cookie_name"] = cookie_analysis["name"]
                    if cookie_analysis["tossable"]:
                        result["findings"].append({
                            "type": "OAuth State Cookie Tossable",
                            "severity": "critical",
                            "location": f"{base_url}{path}",
                            "evidence": (
                                f"OAuth state stored in cookie '{cookie_analysis['name']}' "
                                f"with domain scope allowing subdomain tossing. "
                                f"Issues: {'; '.join(cookie_analysis['issues'])}"
                            ),
                            "payload": (
                                f"Attacker controls subdomain -> sets '{cookie_analysis['name']}' "
                                f"for parent domain -> hijacks OAuth flow state"
                            ),
                            "remediation": (
                                "Use __Host- cookie prefix for OAuth state. "
                                "Bind state to session server-side. Use PKCE."
                            ),
                            "confidence": 80,
                        })

                if any(s in cookie_analysis["name"].lower() for s in ["csrf", "xsrf", "_csrf"]):
                    result["csrf_in_cookie"] = True
                    if cookie_analysis["tossable"]:
                        result["findings"].append({
                            "type": "CSRF Cookie Tossable",
                            "severity": "high",
                            "location": f"{base_url}{path}",
                            "evidence": (
                                f"CSRF token in tossable cookie '{cookie_analysis['name']}'. "
                                f"Issues: {'; '.join(cookie_analysis['issues'])}"
                            ),
                            "payload": "Subdomain cookie tossing can override CSRF token -> CSRF protection bypass",
                            "remediation": "Use __Host- prefix for CSRF cookies. Double-submit with request header.",
                            "confidence": 75,
                        })

                if "nonce" in cookie_analysis["name"].lower():
                    result["nonce_in_cookie"] = True

        except Exception:
            continue

    return result


# ──────────────────────────────────────────────
# SUBDOMAIN COOKIE SCOPE ANALYSIS
# ──────────────────────────────────────────────

async def _check_subdomain_cookie_scope(client: httpx.AsyncClient, base_url: str, domain: str) -> list[dict]:
    """Check all cookies for subdomain tossing vulnerabilities."""
    findings = []

    try:
        resp = await client.get(base_url, timeout=REQUEST_TIMEOUT)
        set_cookies = [v for k, v in resp.headers.items() if k.lower() == "set-cookie"]

        for sc in set_cookies:
            analysis = _analyze_cookie_security(sc, domain)

            if analysis["toss_risk"] in ("critical", "high"):
                findings.append({
                    "type": f"Cookie Tossing Risk ({analysis['toss_risk'].upper()})",
                    "severity": analysis["toss_risk"],
                    "location": base_url,
                    "evidence": (
                        f"Cookie '{analysis['name']}' is tossable. "
                        f"Domain: {analysis['domain_scope'] or 'not set'}. "
                        f"Secure: {analysis['secure']}. "
                        f"Issues: {'; '.join(analysis['issues'][:3])}"
                    ),
                    "payload": f"Subdomain sets '{analysis['name']}' for .{domain} -> overrides legitimate cookie",
                    "remediation": (
                        f"Use __Host-{analysis['name']} prefix (forces Secure, no Domain, Path=/). "
                        "This completely prevents cookie tossing."
                    ),
                    "confidence": 70,
                })
            elif analysis["toss_risk"] == "medium" and analysis["tossable"]:
                findings.append({
                    "type": "Cookie Tossing Risk (MEDIUM)",
                    "severity": "medium",
                    "location": base_url,
                    "evidence": f"Cookie '{analysis['name']}' tossable: {'; '.join(analysis['issues'][:2])}",
                    "payload": f"Subdomain can override '{analysis['name']}'",
                    "remediation": f"Add __Host- prefix to '{analysis['name']}' cookie.",
                    "confidence": 55,
                })

    except Exception:
        pass

    # Check login/auth pages for additional cookies
    auth_paths = ["/login", "/auth/login", "/signin", "/api/auth/session"]
    for path in auth_paths:
        try:
            resp = await client.get(f"{base_url}{path}", timeout=8)
            set_cookies = [v for k, v in resp.headers.items() if k.lower() == "set-cookie"]

            for sc in set_cookies:
                analysis = _analyze_cookie_security(sc, domain)
                if analysis["toss_risk"] in ("critical", "high"):
                    findings.append({
                        "type": f"Auth Cookie Tossable ({analysis['name']})",
                        "severity": analysis["toss_risk"],
                        "location": f"{base_url}{path}",
                        "evidence": f"Auth cookie '{analysis['name']}' at {path} is tossable. {'; '.join(analysis['issues'][:2])}",
                        "payload": f"Override auth cookie via subdomain tossing -> session hijack",
                        "remediation": f"Use __Host- prefix. Set SameSite=Strict for auth cookies.",
                        "confidence": 75,
                    })
        except Exception:
            continue

    return findings


# ──────────────────────────────────────────────
# COOKIE JAR OVERFLOW TEST
# ──────────────────────────────────────────────

async def _check_cookie_jar_overflow(client: httpx.AsyncClient, base_url: str, domain: str) -> dict:
    """
    Check if the app is vulnerable to cookie jar overflow attacks.
    By setting many cookies from a subdomain, the legitimate cookie may be evicted.
    """
    result = {"vulnerable": False, "evidence": "", "cookie_count": 0}

    try:
        resp = await client.get(base_url, timeout=REQUEST_TIMEOUT)
        set_cookies = [v for k, v in resp.headers.items() if k.lower() == "set-cookie"]
        result["cookie_count"] = len(set_cookies)

        # Check if any cookies lack __Host- prefix
        unprotected = []
        for sc in set_cookies:
            name = sc.split("=")[0].strip() if "=" in sc else ""
            if name and not name.startswith("__Host-"):
                unprotected.append(name)

        if unprotected:
            result["vulnerable"] = True
            result["evidence"] = (
                f"{len(unprotected)} cookies without __Host- prefix: "
                f"{', '.join(unprotected[:5])}. "
                f"A subdomain can set 180+ cookies for .{domain} to overflow the cookie jar, "
                f"evicting legitimate cookies."
            )

    except Exception:
        pass

    return result


# ──────────────────────────────────────────────
# MAIN ENTRY POINT
# ──────────────────────────────────────────────

async def hunt_cookie_tossing(domain: str, endpoints: list = None, subdomains: list = None) -> dict:
    """
    Full cookie tossing vulnerability scan.
    Analyzes cookies for tossing risks, OAuth flow hijacking, and cookie jar overflow.
    """
    results = {
        "findings": [],
        "tested": 0,
        "oauth_info": {},
        "cookie_analysis": [],
        "jar_overflow": {},
    }

    base_url = f"https://{domain}"
    try:
        async with httpx.AsyncClient(verify=False, timeout=8) as c:
            await c.get(base_url)
    except Exception:
        base_url = f"http://{domain}"

    async with httpx.AsyncClient(
        verify=False,
        follow_redirects=True,
        timeout=REQUEST_TIMEOUT,
        headers={"User-Agent": USER_AGENTS[0]},
    ) as client:

        # 1. Analyze cookies on main domain
        cookie_findings = await _check_subdomain_cookie_scope(client, base_url, domain)
        results["findings"].extend(cookie_findings)
        results["tested"] += 1

        # 2. Analyze OAuth flows
        oauth_result = await _analyze_oauth_flow(client, base_url, domain)
        results["oauth_info"] = {
            "detected": oauth_result["oauth_detected"],
            "providers": oauth_result["providers"],
            "state_in_cookie": oauth_result["state_in_cookie"],
        }
        results["findings"].extend(oauth_result["findings"])
        results["tested"] += 1

        # 3. Cookie jar overflow
        jar_result = await _check_cookie_jar_overflow(client, base_url, domain)
        results["jar_overflow"] = jar_result
        if jar_result["vulnerable"]:
            results["findings"].append({
                "type": "Cookie Jar Overflow Possible",
                "severity": "medium",
                "location": base_url,
                "evidence": jar_result["evidence"],
                "payload": f"Set 180+ cookies for .{domain} from any subdomain -> evict legitimate cookies",
                "remediation": "Use __Host- prefix for all critical cookies.",
                "confidence": 60,
            })
        results["tested"] += 1

        # 4. If subdomains are known, check if they can be leveraged
        if subdomains:
            # Check for XSS on subdomains (which would enable cookie tossing)
            for sub in subdomains[:5]:
                try:
                    sub_url = f"https://{sub}" if not sub.startswith("http") else sub
                    resp = await client.get(sub_url, timeout=8)
                    # Check if subdomain reflects input (potential XSS for cookie tossing)
                    test_resp = await client.get(f"{sub_url}/?q=cookie_toss_test", timeout=8)
                    body = test_resp.content.decode("utf-8", errors="replace")
                    if "cookie_toss_test" in body:
                        results["findings"].append({
                            "type": "Subdomain Reflection (Cookie Tossing Vector)",
                            "severity": "medium",
                            "location": sub_url,
                            "evidence": f"Subdomain {sub} reflects input. Can be used to set cookies for .{domain}",
                            "payload": f"XSS on {sub} -> document.cookie = 'session=attacker; domain=.{domain}'",
                            "remediation": "Fix XSS on subdomain. Use __Host- cookies on parent domain.",
                            "confidence": 50,
                        })
                except Exception:
                    continue

    return results


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    result = asyncio.run(hunt_cookie_tossing(target))
    print(f"Findings: {len(result['findings'])}, OAuth: {result['oauth_info']}")
    for f in result["findings"]:
        print(f"  [{f['severity'].upper()}] {f['type']}: {f['evidence'][:80]}")
