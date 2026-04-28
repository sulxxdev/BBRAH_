"""
Bug Bounty Agent - Authenticated Scanner
Logs into the target and scans authenticated endpoints.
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


async def detect_login_form(domain: str, client: httpx.AsyncClient) -> Optional[dict]:
    """Auto-detect login form on the target."""
    base_url = f"https://{domain}"
    try:
        await client.get(base_url, timeout=5)
    except Exception:
        base_url = f"http://{domain}"

    login_paths = ["/login", "/signin", "/auth/login", "/user/login", "/account/login",
                   "/admin/login", "/wp-login.php", "/", "/login.jsp", "/login.php",
                   "/login.html", "/auth", "/session/new"]

    for path in login_paths:
        url = f"{base_url}{path}"
        try:
            resp = await client.get(url, headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=True)

            if resp.status_code != 200:
                continue

            body = resp.content.decode('utf-8', errors='replace')

            # Find form with password field
            forms = re.findall(r'<form[^>]*action=["\']([^"\']*)["\'][^>]*>(.*?)</form>', body, re.I | re.S)
            if not forms:
                forms = re.findall(r'<form[^>]*>(.*?)</form>', body, re.I | re.S)
                forms = [("", f) for f in forms]

            for action, form_body in forms:
                if 'type="password"' in form_body or "type='password'" in form_body:
                    # Found a login form
                    username_field = None
                    password_field = None
                    hidden_fields = {}

                    inputs = re.findall(r'<input[^>]*>', form_body, re.I)
                    for inp in inputs:
                        name_match = re.search(r'name=["\']([^"\']+)["\']', inp, re.I)
                        type_match = re.search(r'type=["\']([^"\']+)["\']', inp, re.I)
                        value_match = re.search(r'value=["\']([^"\']*)["\']', inp, re.I)

                        if not name_match:
                            continue

                        name = name_match.group(1)
                        input_type = type_match.group(1).lower() if type_match else "text"
                        value = value_match.group(1) if value_match else ""

                        if input_type == "password":
                            password_field = name
                        elif input_type == "hidden":
                            hidden_fields[name] = value
                        elif input_type in ("text", "email") and not username_field:
                            username_field = name

                    if password_field:
                        form_action = action if action else url
                        if not form_action.startswith("http"):
                            from urllib.parse import urljoin
                            form_action = urljoin(url, form_action)

                        # Detect method
                        method_match = re.search(r'method=["\']([^"\']+)["\']', body, re.I)
                        method = method_match.group(1).upper() if method_match else "POST"

                        return {
                            "login_url": url,
                            "form_action": form_action,
                            "method": method,
                            "username_field": username_field or "username",
                            "password_field": password_field,
                            "hidden_fields": hidden_fields,
                            "base_url": base_url,
                        }

        except Exception:
            continue

    return None


async def attempt_login(
    form_info: dict,
    username: str,
    password: str,
    client: httpx.AsyncClient,
) -> Optional[dict]:
    """Attempt to login with given credentials."""
    data = dict(form_info["hidden_fields"])
    data[form_info["username_field"]] = username
    data[form_info["password_field"]] = password

    try:
        if form_info["method"] == "POST":
            resp = await client.post(
                form_info["form_action"],
                data=data,
                headers={"User-Agent": USER_AGENTS[0]},
                follow_redirects=True,
            )
        else:
            resp = await client.get(
                form_info["form_action"],
                params=data,
                headers={"User-Agent": USER_AGENTS[0]},
                follow_redirects=True,
            )

        # Check if login succeeded
        body = resp.content.decode('utf-8', errors='replace').lower()
        cookies = dict(client.cookies)

        # Signs of failed login
        fail_signs = ["invalid", "incorrect", "wrong", "failed", "error", "try again",
                      "bad credentials", "login failed", "authentication failed"]
        is_failed = any(s in body for s in fail_signs)

        # Signs of success
        success_signs = ["dashboard", "welcome", "logout", "sign out", "my account",
                         "profile", "settings", "home"]
        is_success = any(s in body for s in success_signs) and not is_failed

        # Also check if we got session cookies
        has_session = bool(cookies) or "set-cookie" in {k.lower() for k in resp.headers}

        if is_success or (has_session and not is_failed):
            return {
                "success": True,
                "cookies": cookies,
                "redirect_url": str(resp.url),
                "username": username,
            }

    except Exception as e:
        logger.error(f"Login attempt failed: {e}")

    return None


async def scan_authenticated(
    domain: str,
    username: str,
    password: str,
) -> dict:
    """
    Full authenticated scan:
    1. Detect login form
    2. Login
    3. Crawl authenticated pages
    4. Test for auth bugs (IDOR, privilege escalation, etc.)
    """
    results = {
        "domain": domain,
        "login_detected": False,
        "login_success": False,
        "authenticated_endpoints": [],
        "findings": [],
        "pages_crawled": 0,
    }

    async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT, follow_redirects=True) as client:
        # Step 1: Detect login form
        form_info = await detect_login_form(domain, client)
        if not form_info:
            results["error"] = "Could not detect login form"
            return results

        results["login_detected"] = True
        results["login_url"] = form_info["login_url"]
        results["form_info"] = {
            "action": form_info["form_action"],
            "username_field": form_info["username_field"],
            "password_field": form_info["password_field"],
        }

        # Step 2: Login
        login_result = await attempt_login(form_info, username, password, client)
        if not login_result:
            results["error"] = "Login failed with provided credentials"
            return results

        results["login_success"] = True
        results["session_cookies"] = login_result["cookies"]

        # Step 3: Crawl authenticated pages
        base_url = form_info["base_url"]
        visited = set()
        auth_endpoints = []

        async def crawl_auth(url: str, depth: int = 0):
            if url in visited or depth > 3 or len(visited) > 30:
                return
            visited.add(url)

            try:
                resp = await client.get(url, headers={"User-Agent": USER_AGENTS[0]})
                body = resp.content.decode('utf-8', errors='replace')

                auth_endpoints.append({
                    "url": url,
                    "status": resp.status_code,
                    "size": len(body),
                    "title": re.search(r'<title>([^<]+)</title>', body, re.I).group(1) if re.search(r'<title>([^<]+)</title>', body, re.I) else "",
                })

                # Find more links
                links = re.findall(r'href=["\']([^"\'#]+)["\']', body, re.I)
                for link in links:
                    if link.startswith("/"):
                        full = f"{base_url}{link}"
                    elif link.startswith("http") and domain in link:
                        full = link
                    else:
                        continue

                    if full not in visited:
                        await crawl_auth(full, depth + 1)

            except Exception:
                pass

        await crawl_auth(login_result["redirect_url"])
        # Also try common auth pages
        for path in ["/dashboard", "/account", "/profile", "/settings", "/admin",
                     "/user", "/my-account", "/api/user", "/api/me", "/api/profile"]:
            await crawl_auth(f"{base_url}{path}")

        results["authenticated_endpoints"] = auth_endpoints
        results["pages_crawled"] = len(visited)

        # Step 4: Test for auth bugs
        # Test IDOR on endpoints with IDs
        for ep in auth_endpoints:
            url = ep["url"]
            # Look for numeric IDs in URL
            id_matches = re.findall(r'/(\d+)(?:/|$|\?)', url)
            for original_id in id_matches:
                # Try accessing adjacent IDs
                tampered_url = url.replace(f"/{original_id}", f"/{int(original_id) + 1}")
                try:
                    resp = await client.get(tampered_url, headers={"User-Agent": USER_AGENTS[0]})
                    if resp.status_code == 200 and len(resp.content.decode('utf-8', errors='replace')) > 100:
                        results["findings"].append({
                            "type": "Potential IDOR (Authenticated)",
                            "severity": "high",
                            "location": tampered_url,
                            "evidence": f"Accessing ID {int(original_id)+1} (instead of {original_id}) returns data. May expose other users' resources.",
                            "payload": f"Original: {original_id}, Tampered: {int(original_id)+1}",
                            "remediation": "Implement proper authorization checks. Verify the authenticated user owns the requested resource.",
                        })
                except Exception:
                    pass

        # Test if logged-in pages are accessible without auth
        async with httpx.AsyncClient(verify=False, timeout=REQUEST_TIMEOUT) as no_auth_client:
            for ep in auth_endpoints[:10]:
                try:
                    resp = await no_auth_client.get(ep["url"], headers={"User-Agent": USER_AGENTS[0]}, follow_redirects=False)
                    if resp.status_code == 200 and abs(len(resp.content.decode('utf-8', errors='replace')) - ep["size"]) < 100:
                        results["findings"].append({
                            "type": "Missing Authentication",
                            "severity": "high",
                            "location": ep["url"],
                            "evidence": "Authenticated page accessible without login. No auth check on this endpoint.",
                            "payload": "Accessed without session cookie",
                            "remediation": "Add authentication middleware. Check session/token on every protected endpoint.",
                        })
                except Exception:
                    pass

    return results
